"""
Out-of-band (OOB) interaction listener — detects blind SSRF, XXE, and
command injection that produce DNS/HTTP callbacks rather than inline
evidence.

Usage:
    async with CollaboratorService() as col:
        token = col.issue_token()          # unique per check
        payload = f"http://{col.host}:{col.port}/{token}"
        # ... inject payload into request ...
        await asyncio.sleep(2)
        hit = col.was_hit(token)

The service binds a random high port and listens for plain-text HTTP
GET requests. Each inbound request path is treated as the token.

A second backend with the same interface lives in
``dast/scanners/interactsh_collaborator.py`` (an interactsh server the target
CAN reach when it cannot reach the scanner host); ``dast/scanners/oob_backend.py``
picks between them. Agents that need more than ``host``/``port``/``issue_token``/
``was_hit`` go through the module-level helpers below (``callback_url``,
``callback_host``, ``supports``, ``settle_seconds``, ``sync``, ``hit_protocols``)
so both backends — and lightweight test doubles — work unchanged.
"""

from __future__ import annotations

import asyncio
import random
import re
from typing import Any, Optional, Set
from urllib.parse import unquote, urlparse

from dast.utils.logger import get_logger

logger = get_logger(__name__)

# Redirect-chain targets (5-B-2) are restricted to internal/private space — the
# collaborator must never become an open redirect to attacker infrastructure.
# External `to` values get a 403 and no redirect.
_INTERNAL_HOSTNAME_RE = re.compile(
    r"^(localhost|127\.|10\.|192\.168\.|169\.254\.|100\.100\.100\.|"
    r"172\.(1[6-9]|2\d|3[01])\.|\[::1\]|.*\.internal|.*\.localhost)",
    re.IGNORECASE,
)


def _is_internal_redirect_target(to_url: str) -> bool:
    """True when ``to_url`` is an http(s) URL to private/internal space."""
    try:
        parsed = urlparse(to_url)
    except Exception:  # noqa: BLE001 — malformed values just fail the gate
        return False
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    return bool(_INTERNAL_HOSTNAME_RE.match(parsed.hostname.lower()))


def _backend_method(collaborator: Any, name: str) -> Any:
    """The bound method ``name`` when the collaborator's CLASS defines it.

    Looked up on the type (not the instance) so a MagicMock or a minimal test
    double never yields an auto-created attribute that would be formatted into
    a payload as garbage."""
    if collaborator is None or getattr(type(collaborator), name, None) is None:
        return None
    method = getattr(collaborator, name, None)
    return method if callable(method) else None


def callback_host(collaborator: Any, token: str) -> str:
    """The hostname to embed for ``token``.

    Local backend: the shared listener host (the token travels in the path).
    interactsh: ``<token>.<correlation-id><nonce>.<domain>`` so even a DNS-only
    callback is attributable to the exact probe."""
    method = _backend_method(collaborator, "callback_host")
    if method is not None:
        return str(method(token))
    return str(getattr(collaborator, "host", ""))


def callback_url(collaborator: Any, token: str) -> str:
    """The full HTTP callback URL for ``token`` (host and path both carry it
    on interactsh; path only on the local listener)."""
    method = _backend_method(collaborator, "callback_url")
    if method is not None:
        return str(method(token))
    return f"http://{collaborator.host}:{collaborator.port}/{token}"


def supports(collaborator: Any, feature: str, default: bool = False) -> bool:
    """Capability flag (``redirect`` = can serve the 5-B-2 302, ``dns`` = sees
    DNS-only callbacks). Unknown backends get ``default``."""
    value = getattr(type(collaborator), f"supports_{feature}", None)
    return default if value is None else bool(value)


def settle_seconds(collaborator: Any, default: float) -> float:
    """Settle window before a token check: the agent's own ``default``, raised to
    the backend's minimum (interactsh adds a server round-trip + poll)."""
    value = getattr(type(collaborator), "min_settle_seconds", None)
    try:
        return max(float(default), float(value)) if value is not None else float(default)
    except (TypeError, ValueError):
        return float(default)


async def sync(collaborator: Any) -> None:
    """Pull pending callbacks NOW (interactsh polls on an interval; a settled
    check should not wait for the next tick). No-op for the local listener."""
    method = _backend_method(collaborator, "sync")
    if method is None:
        return
    try:
        await method()
    except Exception as exc:  # noqa: BLE001 — a failed sync just means "check what we have"
        logger.warning("Collaborator sync failed", error=str(exc))


def hit_protocols(collaborator: Any, token: str) -> Optional[Set[str]]:
    """Protocols that carried ``token`` ({"dns"}, {"dns","http"}, ...), or None when
    the backend cannot tell (the local listener only ever sees HTTP)."""
    method = _backend_method(collaborator, "hit_protocols")
    if method is None:
        return None
    try:
        return set(method(token))
    except Exception as exc:  # noqa: BLE001
        logger.warning("Collaborator hit_protocols failed", error=str(exc))
        return None


class CollaboratorService:
    # Capability flags read by agents via supports()/settle_seconds().
    supports_redirect = True    # serves the 5-B-2 redirect-chain 302
    supports_dns = False        # plain HTTP listener: no DNS-only callbacks
    min_settle_seconds = 0.0    # callbacks land in-process, no extra round-trip

    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self._host = host
        self._requested_port = port
        self._port: int = 0
        self._server: Optional[asyncio.Server] = None
        self._hits: Set[str] = set()

    @property
    def host(self) -> str:
        return self._host

    @property
    def port(self) -> int:
        return self._port

    def issue_token(self) -> str:
        return f"dast{random.randint(100000, 999999)}"

    def callback_host(self, token: str) -> str:
        return self._host

    def callback_url(self, token: str) -> str:
        return f"http://{self._host}:{self._port}/{token}"

    def was_hit(self, token: str) -> bool:
        """True when a callback carrying ``token`` arrived.

        Matches the exact path OR any sub-path under it: XXE payload templates fetch
        resources BENEATH the callback URL (``CALLBACK_URL/xxe.dtd``), which the
        listener records as ``<token>/xxe.dtd`` — exact membership would silently
        miss every such hit. SSRF-style tokens (whole path) still match exactly."""
        if token in self._hits:
            return True
        prefix = f"{token}/"
        return any(path.startswith(prefix) for path in self._hits)

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle,
            host=self._host,
            port=self._requested_port,
        )
        self._port = self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def __aenter__(self) -> "CollaboratorService":
        await self.start()
        return self

    async def __aexit__(self, *_) -> None:
        await self.stop()

    async def _handle(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            data = await asyncio.wait_for(reader.read(512), timeout=2.0)
            line = data.decode("utf-8", errors="replace").split("\n")[0]
            # Parse first line: "GET /TOKEN HTTP/1.1" or "GET /redirect/TOKEN?to=… HTTP/1.1"
            parts = line.strip().split()
            if len(parts) >= 2:
                target_path = parts[1].lstrip("/")
                if target_path:
                    self._hits.add(target_path)
                    # 5-B-2 redirect-chain: also record the bare token so
                    # was_hit(token) matches both the initial /redirect/<token>
                    # fetch and the followed /follow/<token> second stage.
                    base = target_path.split("?", 1)[0]
                    segment = base.split("/", 1)
                    if len(segment) == 2 and segment[0] in ("redirect", "follow") and segment[1]:
                        self._hits.add(segment[1])
                if target_path.startswith("redirect/") and "?to=" in target_path:
                    # Serve the 302 the redirect-chain payloads rely on: the
                    # target's SSRF allowlist sees the collaborator (external),
                    # the server-side fetch follows to the internal `to` target.
                    # `to` is restricted to internal/private space — never an
                    # open redirect to the outside.
                    _, _, to_value = target_path.partition("?to=")
                    to_url = unquote(to_value)
                    if _is_internal_redirect_target(to_url):
                        writer.write(
                            f"HTTP/1.0 302 Found\r\nLocation: {to_url}\r\n"
                            "Content-Length: 0\r\n\r\n".encode()
                        )
                    else:
                        logger.debug("Collaborator: refused external redirect target",
                                     to=to_url[:120])
                        writer.write(b"HTTP/1.0 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                    await writer.drain()
                    return
            writer.write(b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
        except Exception as exc:
            logger.debug("Collaborator: callback handling failed", error=str(exc))
        finally:
            try:
                writer.close()
            except Exception as exc:
                logger.debug("Collaborator: writer close failed", error=str(exc))
