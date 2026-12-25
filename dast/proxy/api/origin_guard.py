"""
Origin guard — ASGI middleware that keeps the dashboard reachable only from itself.

The dashboard binds to 127.0.0.1 and has no login, so the only thing stopping an
arbitrary website open in the operator's browser from driving it is the browser's
same-origin policy. That policy is not enough on its own:

  * Many routes parse the body with ``await request.json()``, which ignores the
    Content-Type. A cross-site ``text/plain`` POST is a "simple request" (no CORS
    preflight), so a hostile page could import findings, start scans, or fire
    Repeater/Intruder requests into the local network.
  * WebSockets are not covered by CORS at all. Without an Origin check any page
    could open ``/ws`` and read every captured request (cookies, auth headers).
  * DNS rebinding lets a hostile domain resolve to 127.0.0.1 and read GET routes.

  * A cross-site GET cannot be read, but its timing and its success can: a page
    could search the captured traffic one guess at a time.

Three checks close all of them:

  1. Host header must be a loopback name (defeats DNS rebinding).
  2. For state-changing methods and WebSocket handshakes, a present ``Origin``
     header must equal the dashboard's own origin (``http://<Host>``).
  3. ``Sec-Fetch-Site``, which browsers set and pages cannot, must not name another
     site. Only opening the dashboard itself or the CA download from a link is allowed.

Requests without an Origin header (curl, the desktop launcher's health checks,
same-origin GETs) are allowed — browsers always send Origin on cross-origin
POSTs and on WebSocket handshakes, which is exactly the traffic we must reject.

Every HTTP response (including this guard's own 403s) also carries a
Content-Security-Policy. Its ``frame-ancestors 'none'`` (with
``X-Frame-Options: DENY``) stops clickjacking: a framed dashboard's own clicks
would pass the Origin check. The other directives limit what a script injection
in the dashboard could do next — ``object-src`` and ``base-uri`` close the plugin
and base-tag paths, ``form-action`` and ``connect-src`` keep data on this origin
(the UI's WebSockets are same-origin), and ``img-src`` stops a remote image URL
from leaking captured traffic to a third party. ``script-src`` is deliberately
absent: ``index.html`` relies on inline ``<script>`` blocks and ``onclick=``
handlers, so a ``script-src`` without ``'unsafe-inline'`` would break the
dashboard and one with it would protect nothing. The existing unit tests for
hostile content cover the script-injection case instead.

The loopback trust above assumes loopback traffic is local. The proxy keeps that
true when it is bound off-loopback by refusing to relay non-loopback clients to
local addresses (``ProxyServer._refuse_local_target``).
"""

from __future__ import annotations

from typing import Awaitable, Callable, Iterable, Optional

from dast.utils.logger import get_logger

logger = get_logger(__name__)

_LOOPBACK_HOSTNAMES = frozenset({"127.0.0.1", "localhost", "[::1]", "::1"})
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
# What a link on another site may open.
_LINKABLE_PATHS = frozenset({"/", "/ca.crt"})
_FRAME_ANCESTORS = b"frame-ancestors 'none'"
# The policy sent on responses that carry no CSP of their own. See the module docstring.
_CSP = b"; ".join((
    _FRAME_ANCESTORS,
    b"object-src 'none'",
    b"base-uri 'self'",
    b"form-action 'self'",
    b"img-src 'self'",
    b"connect-src 'self'",
    # Inline style attributes throughout index.html need this; styles cannot exfiltrate.
    b"style-src 'self' 'unsafe-inline'",
))

Scope = dict
Receive = Callable[[], Awaitable[dict]]
Send = Callable[[dict], Awaitable[None]]


def _header(scope: Scope, name: bytes) -> Optional[str]:
    for key, value in scope.get("headers") or []:
        if key.lower() == name:
            return value.decode("latin-1")
    return None


def _hostname(host_header: str) -> str:
    """Strip the port from a Host header value, keeping IPv6 brackets."""
    if host_header.startswith("["):
        closing = host_header.find("]")
        return host_header[: closing + 1] if closing != -1 else host_header
    return host_header.rsplit(":", 1)[0] if ":" in host_header else host_header


def is_allowed_host(host_header: Optional[str], allowed_hostnames: Iterable[str]) -> bool:
    if not host_header:
        return False
    return _hostname(host_header.strip().lower()) in allowed_hostnames


def is_allowed_origin(origin: Optional[str], host_header: Optional[str]) -> bool:
    """True when no Origin is sent, or it is exactly this dashboard's own origin."""
    if origin is None:
        return True
    if not host_header:
        return False
    return origin.strip().lower() == f"http://{host_header.strip().lower()}"


def is_foreign_fetch(site: Optional[str], mode: Optional[str], path: str) -> bool:
    """True when the browser says that a page of another site made the request.
    "same-site" is another port of this machine: another application."""
    if site is None or site.strip().lower() in ("same-origin", "none"):
        return False
    return not ((mode or "").strip().lower() == "navigate" and path in _LINKABLE_PATHS)


def with_frame_headers(headers: Iterable) -> list:
    """Response headers plus the anti-framing and Content-Security-Policy headers.
    An existing X-Frame-Options is kept. A response that already sets a CSP keeps
    it (only ``frame-ancestors 'none'`` is added if missing); every other response
    gets the dashboard's full policy."""
    out = list(headers)
    names = {key.lower() for key, _ in out}
    if b"x-frame-options" not in names:
        out.append((b"x-frame-options", b"DENY"))
    if b"x-content-type-options" not in names:
        out.append((b"x-content-type-options", b"nosniff"))
    for i, (key, value) in enumerate(out):
        if key.lower() == b"content-security-policy":
            if b"frame-ancestors" not in value.lower():
                out[i] = (key, value.rstrip(b"; ") + b"; " + _FRAME_ANCESTORS)
            break
    else:
        out.append((b"content-security-policy", _CSP))
    return out


def _frame_headers_send(send: Send) -> Send:
    async def _send(message: dict) -> None:
        if message.get("type") == "http.response.start":
            message = {**message, "headers": with_frame_headers(message.get("headers") or [])}
        await send(message)
    return _send


class OriginGuardMiddleware:
    """Reject non-loopback Host headers and cross-origin state-changing requests."""

    def __init__(self, app, extra_allowed_hostnames: Iterable[str] = ()) -> None:
        self.app = app
        self.allowed_hostnames = _LOOPBACK_HOSTNAMES | {h.lower() for h in extra_allowed_hostnames}

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        scope_type = scope.get("type")
        if scope_type not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return

        if scope_type == "http":
            send = _frame_headers_send(send)

        host_header = _header(scope, b"host")
        origin = _header(scope, b"origin")
        path = scope.get("path", "")

        if not is_allowed_host(host_header, self.allowed_hostnames):
            logger.warning("Dashboard request rejected — non-loopback Host", host=host_header, path=path)
            await self._reject(scope, receive, send)
            return

        needs_origin_check = scope_type == "websocket" or scope.get("method", "GET") not in _SAFE_METHODS
        if needs_origin_check and not is_allowed_origin(origin, host_header):
            logger.warning("Dashboard request rejected — cross-origin", origin=origin, path=path)
            await self._reject(scope, receive, send)
            return

        if is_foreign_fetch(_header(scope, b"sec-fetch-site"), _header(scope, b"sec-fetch-mode"), path):
            logger.warning("Dashboard request rejected — made by another site", path=path)
            await self._reject(scope, receive, send)
            return

        await self.app(scope, receive, send)

    @staticmethod
    async def _reject(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "websocket":
            # Closing before accept makes the server answer the handshake with 403.
            await receive()
            await send({"type": "websocket.close", "code": 1008})
            return
        body = b'{"error":"forbidden"}'
        await send({
            "type": "http.response.start",
            "status": 403,
            "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
        })
        await send({"type": "http.response.body", "body": body})
