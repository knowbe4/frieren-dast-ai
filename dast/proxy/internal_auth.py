"""
Proof that a request sent through the proxy really comes from Frieren.

Frieren's own components tag the requests they send through the proxy with
internal headers (``x-dast-source``, ``x-dast-crawler``, ``x-dast-payload``).
A tagged request skips intercept and match & replace and is labelled in history
by its tag. Page JavaScript on a target can set the same headers on its own
fetch/XHR, so the proxy honours them only when the request proves it is ours;
otherwise it removes them and treats the request as ordinary browser traffic.

Two proofs, both checked at the connection level so nothing secret ever travels
inside a request that could reach a target:

* HTTP clients (scanner, agents, plugins, copilot tools, replay, the MCP
  server) send a per-run random secret as proxy credentials. ``with_proxy_auth``
  adds ``frieren:<secret>@`` to the proxy URL, so httpx sends
  ``Proxy-Authorization`` to the proxy only: on the CONNECT request for https
  (the whole tunnel is then trusted) or on the proxied request for http. It is
  never sent when there is no proxy, and the proxy never forwards it.
* Browsers Frieren launches (the copilot's agent browser, the SPA crawler)
  connect to a second, loopback-only listener of the same proxy
  (``browser_proxy_server``). Chromium cannot send proxy credentials up front,
  and a request header would follow redirects into bypassed (raw-tunnelled)
  hosts, so for browsers the listener itself is the proof. Page script cannot
  choose which listener its requests use.

In-process senders read the registry kept here. Separate processes (the
``dast-ai mcp`` server) read the secret from a 0600 file under
``~/.dast-ai/run/`` that the running proxy writes for its port and removes on
stop. The secret never appears in a request header, history entry, log line or
API response.
"""

from __future__ import annotations

import base64
import hmac
import os
import secrets
import threading
from pathlib import Path
from typing import Dict, MutableMapping, Optional
from urllib.parse import quote, urlsplit, urlunsplit

from dast.utils.logger import get_logger

logger = get_logger(__name__)

INTERNAL_HEADERS = ("x-dast-source", "x-dast-crawler", "x-dast-payload")
PROXY_AUTH_HEADER = "proxy-authorization"
_PROXY_USER = "frieren"
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_RUN_DIR = Path.home() / ".dast-ai" / "run"
_WARNED_HOSTS_MAX = 512

_lock = threading.RLock()
_secret: Optional[str] = None
# proxy listener port -> loopback port of its browser listener (0 when none)
_live: Dict[int, int] = {}
_published: Dict[int, Path] = {}
_last_browser_port = 0
_warned_hosts: set = set()


def secret() -> str:
    """This process's proxy secret, created on first use."""
    global _secret
    with _lock:
        if _secret is None:
            _secret = secrets.token_urlsafe(32)
        return _secret


def _expected_header(value: str) -> str:
    raw = f"{_PROXY_USER}:{value}".encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def proxy_authorization_ok(presented: Optional[str]) -> bool:
    """Constant-time check of a ``Proxy-Authorization`` value against the secret."""
    if not presented:
        return False
    expected = _expected_header(secret())
    return hmac.compare_digest(presented.encode("utf-8"), expected.encode("utf-8"))


def _key_path(port: int) -> Path:
    return _RUN_DIR / f"proxy-{int(port)}.key"


def _publish(port: int) -> None:
    path = _key_path(port)
    try:
        _RUN_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(_RUN_DIR, 0o700)
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                     0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(secret())
        _published[port] = path
    except OSError as exc:
        logger.warning("Could not publish the proxy credential for other Frieren processes",
                       port=port, error=str(exc))


def _unpublish(port: int) -> None:
    path = _published.pop(port, None)
    if path is None:
        return
    try:
        if path.read_text().strip() == secret():
            path.unlink()
    except OSError:
        pass


def register_proxy(port: int, browser_port: int = 0, publish: bool = False) -> None:
    """Record a live proxy listener of this process (and its browser listener).
    ``publish`` also writes the secret for separate Frieren processes."""
    global _last_browser_port
    secret()
    with _lock:
        _live[int(port)] = int(browser_port or 0)
        if browser_port:
            _last_browser_port = int(browser_port)
        if publish:
            _publish(int(port))


def unregister_proxy(port: int) -> None:
    with _lock:
        _live.pop(int(port), None)
        _unpublish(int(port))


def preferred_browser_port() -> int:
    """The browser listener port used last in this process, so a rebound proxy
    keeps the port an already-running browser was launched with."""
    with _lock:
        return _last_browser_port


def _credential_for_port(port: int) -> Optional[str]:
    with _lock:
        if port in _live:
            return _secret
    try:
        value = _key_path(port).read_text().strip()
    except (OSError, ValueError):
        return None
    if len(value) < 32 or not all(c.isalnum() or c in "-_" for c in value):
        return None
    return value


def with_proxy_auth(proxy_url: Optional[str]) -> Optional[str]:
    """``proxy_url`` with Frieren's proxy credentials when it points at a Frieren
    proxy on this machine; unchanged otherwise (no proxy, another proxy, or a URL
    that already carries credentials). Use it where the httpx client is built;
    never log or return the result."""
    if not proxy_url:
        return proxy_url
    try:
        parts = urlsplit(proxy_url)
        host, port = parts.hostname, parts.port
    except ValueError:
        return proxy_url
    if parts.scheme != "http" or "@" in parts.netloc or host not in _LOOPBACK_HOSTS or not port:
        return proxy_url
    value = _credential_for_port(port)
    if not value:
        return proxy_url
    netloc = f"{_PROXY_USER}:{quote(value, safe='')}@{parts.netloc}"
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))


def browser_proxy_server(proxy_port: int) -> str:
    """Proxy server URL for a browser Frieren launches: the browser listener of
    the proxy on ``proxy_port`` when it runs in this process, else that port."""
    with _lock:
        browser_port = _live.get(int(proxy_port), 0)
    return f"http://127.0.0.1:{browser_port or int(proxy_port)}"


def strip_untrusted(headers: MutableMapping[str, str], host: str = "") -> None:
    """Remove internal headers from a request without proof (lower-cased keys).
    Logs once per host, header names only."""
    found = [name for name in INTERNAL_HEADERS if headers.pop(name, None) is not None]
    if not found:
        return
    key = (host or "").lower()
    with _lock:
        if key in _warned_hosts or len(_warned_hosts) >= _WARNED_HOSTS_MAX:
            return
        _warned_hosts.add(key)
    logger.warning("Ignored Frieren internal headers sent without proof; "
                   "treating the request as ordinary browser traffic",
                   host=host, headers=",".join(found))
