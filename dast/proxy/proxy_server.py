"""
HTTP/HTTPS proxy server with full MITM interception.

HTTP:  forwards via httpx, records full req/resp in SessionStore.
HTTPS: on CONNECT, responds 200 then upgrades the browser connection to TLS
       using a per-domain cert signed by the Frieren DAST-AI CA. The decrypted request
       is forwarded to the real server over a separate TLS connection, response
       returned and recorded in SessionStore.

The CA cert must be installed once in the browser/OS trust store:
  - Path printed at startup
  - macOS:  sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ~/.dast-ai/ca.crt
  - Firefox: about:preferences#privacy → Certificates → Import
  - Chrome/Edge: uses OS trust store (macOS command above covers it)
"""

import asyncio
import ipaddress
import ssl
import tempfile
import os
import time
from typing import Optional
from urllib.parse import urlparse

import httpx

from dast.proxy import internal_auth
from dast.proxy.cert_authority import CertAuthority
from dast.proxy.session_store import SessionStore
from dast.proxy.ws_capture import register_active
from dast.proxy.ws_relay import is_websocket_upgrade, relay_websocket
from dast.scanners.active_checks import (
    is_relay_blocked_ip,
    is_self_targeting_url_async,
    relay_destination_verdict,
)
from dast.utils import scan_window
from dast.utils.logger import get_logger
from dast.utils.tasks import spawn_tracked

logger = get_logger(__name__)

_HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "proxy-connection",
    # httpx decompresses automatically — strip so browser doesn't double-decode
    "content-encoding",
    # Strip so origin always returns plain identity-encoded body
    "accept-encoding",
    # Strip so Firefox never upgrades to HTTP/3 (QUIC/UDP) which bypasses proxy
    "alt-svc",
}

# Internal headers injected by internal tools; stripped before forwarding to origin.
# Honoured only for requests that prove they come from Frieren (dast/proxy/internal_auth.py).
_CRAWLER_HEADER  = "x-dast-crawler"
_SOURCE_HEADER   = "x-dast-source"    # "scanner" | "passive" — set by active_checks/_send
_PAYLOAD_HEADER  = "x-dast-payload"   # injected payload string for history display

# Strip from requests so the server always returns a full 200 instead of 304.
# Firefox may have a cached gzip-encoded version from before the proxy was
# active — a 304 would tell it to use that stale cache, causing decode errors.
_STRIP_FROM_REQUEST = {
    "if-modified-since",
    "if-none-match",
    "if-range",
    "if-unmodified-since",
    "if-match",
}


class ProxyServer:
    def __init__(
        self,
        store: SessionStore,
        ca: CertAuthority,
        settings=None,
        host: str = "127.0.0.1",
        port: int = 8080,
        intercept_store=None,
        publish_credential: bool = False,
    ):
        self._store = store
        self._ca = ca
        self._settings = settings
        self._host = host
        self._port = port
        self._intercept_store = intercept_store
        self._server: Optional[asyncio.Server] = None
        # Loopback-only listener for browsers Frieren launches itself: connections
        # there are trusted to carry internal headers (see internal_auth).
        self._browser_server: Optional[asyncio.Server] = None
        # Write the proxy credential for separate Frieren processes (the MCP server).
        self._publish_credential = publish_credential
        # In-flight connection handler tasks. Tracked so stop() can cancel them:
        # long-lived CONNECT tunnels never close on their own, and on Python 3.12+
        # Server.wait_closed() blocks until every connection is gone — so without
        # this, Ctrl+C would hang forever and leave the port bound.
        self._conn_tasks: set[asyncio.Task] = set()
        # WebSocket frames relayed through this proxy land in the store's bounded
        # capture; registering it lets the WS injection agent (which only gets a
        # CheckTarget) read captured messages and re-check live scope.
        self._ws_capture = getattr(store, "ws_capture", None)
        register_active(self._ws_capture, settings)

    async def start(self, max_port_attempts: int = 10) -> None:
        """
        Bind the proxy listener, falling back to the next port if the
        requested one is already in use (e.g. a previous run of this same
        proxy still shutting down, or another instance already running).

        The browser's manual-proxy setting is not auto-updated, so a silent
        fallback would break interception without any visible sign of why —
        the caller must surface the effective port (self._port after this
        returns) to the user loudly.
        """
        requested_port = self._port
        last_error: Optional[OSError] = None
        for attempt in range(max_port_attempts):
            port = requested_port + attempt
            try:
                self._server = await asyncio.start_server(
                    self._on_client, self._host, port
                )
                self._port = port
                await self._start_browser_listener()
                internal_auth.register_proxy(
                    self._listen_port(), self._browser_listen_port(),
                    publish=self._publish_credential)
                if attempt > 0:
                    logger.warning(
                        "Proxy port was busy — fell back to next free port",
                        requested_port=requested_port, actual_port=port,
                    )
                else:
                    logger.info("Proxy listening", host=self._host, port=self._port)
                return
            except OSError as exc:
                last_error = exc
                logger.warning(
                    "Proxy port unavailable, trying next", port=port, error=str(exc)
                )
        raise OSError(
            f"Could not bind proxy to any port in range "
            f"{requested_port}-{requested_port + max_port_attempts - 1}"
        ) from last_error

    async def _start_browser_listener(self) -> None:
        """Bind the browser listener, reusing this process's previous port so a
        browser launched before a proxy rebind keeps working."""
        for port in dict.fromkeys((internal_auth.preferred_browser_port(), 0)):
            try:
                self._browser_server = await asyncio.start_server(
                    self._on_browser_client, "127.0.0.1", port)
                return
            except OSError as exc:
                logger.debug("Browser listener port unavailable", port=port, error=str(exc))
        logger.warning("Could not bind the browser listener; Frieren's browsers will be "
                       "recorded as ordinary proxy traffic")

    def _browser_listen_port(self) -> int:
        if self._browser_server and self._browser_server.sockets:
            return self._browser_server.sockets[0].getsockname()[1]
        return 0

    async def stop(self) -> None:
        if not self._server:
            return
        internal_auth.unregister_proxy(self._listen_port())
        self._server.close()
        if self._browser_server is not None:
            self._browser_server.close()
        # Cancel any in-flight connections (open CONNECT tunnels would otherwise
        # keep wait_closed() blocked forever) before waiting, with a hard ceiling
        # so shutdown can never hang and strand the listening port.
        conn_tasks = list(self._conn_tasks)
        for task in conn_tasks:
            task.cancel()
        try:
            await asyncio.wait_for(self._server.wait_closed(), timeout=3.0)
        except (asyncio.TimeoutError, Exception) as exc:
            logger.warning("Proxy listener close timed out", error=str(exc))
        # Drive the cancelled connection tasks to completion so they are not
        # garbage-collected while still pending ("Task was destroyed but it is
        # pending!" noise on shutdown). Bounded so shutdown can never hang.
        if conn_tasks:
            try:
                await asyncio.wait_for(
                    asyncio.gather(*conn_tasks, return_exceptions=True), timeout=3.0)
            except (asyncio.TimeoutError, Exception) as exc:
                logger.warning("Proxy connection drain timed out", error=str(exc))
        if self._browser_server is not None:
            try:
                await asyncio.wait_for(self._browser_server.wait_closed(), timeout=3.0)
            except (asyncio.TimeoutError, Exception) as exc:
                logger.warning("Browser listener close timed out", error=str(exc))
            self._browser_server = None
        self._server = None

    # ------------------------------------------------------------------
    # Relay guard for non-loopback clients
    # ------------------------------------------------------------------
    # The dashboard binds to loopback and trusts loopback traffic. Once this
    # listener is bound off-loopback, a LAN client could otherwise ask the proxy
    # to fetch http://127.0.0.1:<dashboard_port>/api/... and get the whole local
    # API. For such clients the proxy refuses any destination that resolves to
    # loopback or the any-address (every port) or to this host's own addresses
    # on Frieren's ports. Loopback clients are not affected.

    def _listen_port(self) -> int:
        """The port actually bound (``self._port`` is 0 when the OS picked one)."""
        if self._server and self._server.sockets:
            return self._server.sockets[0].getsockname()[1]
        return self._port

    async def _refuse_local_target(
        self, writer: asyncio.StreamWriter, host: str, port: int,
    ) -> bool:
        """Answer 403 and return True when a remote client's destination is local."""
        verdict = await relay_destination_verdict(host, port, (self._listen_port(),))
        if verdict is None:
            return False
        await self._write_refusal(writer, host, port, verdict)
        return True

    async def _refuse_connected_addr(
        self, writer: asyncio.StreamWriter, host: str, port: int, server_addr,
    ) -> bool:
        """After an upstream connect that did its own DNS lookup: answer 403 and
        return True when the address really reached is local (or unknown)."""
        if server_addr and not is_relay_blocked_ip(str(server_addr[0]), port, (self._listen_port(),)):
            return False
        await self._write_refusal(writer, host, port, "local-after-connect")
        return True

    @staticmethod
    async def _write_bad_request(writer: asyncio.StreamWriter) -> None:
        try:
            writer.write(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n"
                         b"connection: close\r\n\r\n")
            await writer.drain()
        except Exception:
            pass

    @staticmethod
    async def _write_refusal(writer: asyncio.StreamWriter, host: str, port: int, reason: str) -> None:
        logger.warning("Proxy refused a request to a local address",
                       peer=writer.get_extra_info("peername"), host=host, port=port, reason=reason)
        body = b"Forbidden: this proxy does not relay this request to a local address.\n"
        try:
            writer.write(
                b"HTTP/1.1 403 Forbidden\r\n"
                b"content-type: text/plain\r\n"
                b"content-length: " + str(len(body)).encode() + b"\r\n"
                b"connection: close\r\n\r\n" + body
            )
            await writer.drain()
        except Exception:
            pass

    def _guarded_transport(self) -> httpx.AsyncHTTPTransport:
        """httpx transport whose connections are refused when the connected
        address is local (checked before any request byte is sent)."""
        transport = httpx.AsyncHTTPTransport(verify=False)
        pool = getattr(transport, "_pool", None)
        inner = getattr(pool, "_network_backend", None)
        if inner is None:
            # httpx/httpcore internals moved: the destination pre-check still applies.
            logger.warning("Proxy relay guard: cannot check connected addresses on this httpx version")
            return transport
        pool._network_backend = _RelayGuardBackend(inner, (self._listen_port(),))
        return transport

    # ------------------------------------------------------------------
    # Connection dispatcher
    # ------------------------------------------------------------------

    async def _on_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """start_server callback. Run the connection handler in a task that is
        STRONGLY referenced in ``_conn_tasks`` for its whole life, so the task is not
        garbage-collected while pending (the "Task was destroyed but it is pending!"
        noise) — asyncio only holds the connection task weakly, and the start_tls
        transport swap can drop that hold mid-session. spawn_tracked registers the task
        at creation and discards it (and logs any error) on completion."""
        spawn_tracked(self._handle_connection(reader, writer),
                      name="proxy-conn", registry=self._conn_tasks)

    async def _on_browser_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """start_server callback of the browser listener (see _on_client)."""
        spawn_tracked(self._handle_connection(reader, writer, browser_listener=True),
                      name="proxy-conn", registry=self._conn_tasks)

    async def _handle_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
        browser_listener: bool = False,
    ) -> None:
        peer = writer.get_extra_info("peername")
        try:
            request_line = await reader.readline()
            if not request_line:
                logger.debug("Empty request line", peer=peer)
                return

            line = request_line.decode("utf-8", errors="replace").strip()
            parts = line.split(" ", 2)
            if len(parts) < 2:
                logger.debug("Malformed request line", line=line, peer=peer)
                return

            method, target = parts[0], parts[1]
            headers = await _read_headers(reader)
            logger.info("Request received", method=method, target=target, peer=peer)

            # A client that is not on loopback (proxy bound to 0.0.0.0 / a LAN IP)
            # must not be relayed into this machine: see _refuse_local_target.
            remote = not _is_loopback_peer(peer)
            # The browser listener only speaks proxy requests. An origin-form request
            # there is something else reaching the port (e.g. a page fetch relayed by
            # the main listener) and is never trusted.
            if browser_listener and method != "CONNECT" and not target.lower().startswith(
                    ("http://", "https://")):
                await self._write_bad_request(writer)
                return
            # Proof that the request comes from Frieren (internal_auth): the browser
            # listener, or the proxy credential on this request / CONNECT.
            trusted = not remote and (
                browser_listener
                or internal_auth.proxy_authorization_ok(headers.get(internal_auth.PROXY_AUTH_HEADER)))
            if method == "CONNECT":
                await self._handle_connect(reader, writer, target, headers, remote=remote,
                                           trusted=trusted)
            else:
                await self._handle_http(reader, writer, method, target, headers, remote=remote,
                                        trusted=trusted)

        except (ConnectionResetError, asyncio.IncompleteReadError, BrokenPipeError) as e:
            logger.debug("Connection closed by client", peer=peer, error=str(e))
        except Exception as e:
            logger.warning("Proxy connection error", peer=peer, error=str(e), exc_info=True)
        finally:
            # (registration/discard in _conn_tasks is handled by spawn_tracked in _on_client)
            # Bounded: after a CONNECT start_tls() upgrade the raw transport's
            # protocol is swapped for SSLProtocol, so this writer's closed-future
            # never resolves and an unbounded wait leaked one pending task per
            # MITM'd HTTPS (and relayed wss://) connection.
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Plain HTTP
    # ------------------------------------------------------------------

    async def _refuse_outside_window(self, writer: asyncio.StreamWriter, url: str) -> None:
        logger.warning("Request refused: outside the authorised testing window", url=url[:200])
        body = scan_window.closed_reason().encode("utf-8", "replace")
        writer.write(b"HTTP/1.1 503 Service Unavailable\r\ncontent-type: text/plain\r\n"
                     b"x-dast-window: closed\r\nconnection: close\r\ncontent-length: "
                     + str(len(body)).encode() + b"\r\n\r\n" + body)
        await writer.drain()

    async def _handle_http(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        method: str,
        url: str,
        headers: dict,
        scheme: str = "http",
        remote: bool = True,
        trusted: bool = False,
    ) -> None:
        # The proxy credential is consumed here (never stored, intercepted or
        # forwarded; inside a tunnel it proves nothing). Internal tags on a request
        # without proof are removed, so it is handled like any browser request.
        headers.pop(internal_auth.PROXY_AUTH_HEADER, None)
        if not trusted:
            try:
                _tag_host = urlparse(url).hostname or ""
            except ValueError:
                _tag_host = ""
            internal_auth.strip_untrusted(headers, _tag_host)

        # Checked before anything else (WebSocket relay, intercept, history) and
        # per request, so every request on a kept-alive tunnel is covered.
        if remote:
            try:
                _parsed = urlparse(url)
                _host = _parsed.hostname or ""
                _port = _parsed.port or (443 if _parsed.scheme in ("https", "wss") else 80)
            except ValueError:
                _host, _port = "", 0
            if await self._refuse_local_target(writer, _host, _port):
                return
        # Frieren's own requests never go to its dashboard through here, whatever a site
        # or a model told them. Browsers name the page that posts in Origin, which the
        # dashboard checks; a post without one was redirected or made by a tool.
        elif (trusted or (method not in ("GET", "HEAD", "OPTIONS") and "origin" not in headers)) \
                and await is_self_targeting_url_async(url):
            await self._write_refusal(writer, urlparse(url).hostname or "", urlparse(url).port or 0,
                                      "frieren-port")
            return

        # Outside the authorised hours nothing Frieren itself generates leaves. This
        # is the last net: the queue, the tools and the runs stop on their own.
        # "replay" is one request the operator sent by hand.
        _tag = headers.get(_SOURCE_HEADER) or (
            "crawler" if headers.get(_CRAWLER_HEADER) is not None else "")
        if _tag not in ("", "replay") and not scan_window.is_open():
            await self._refuse_outside_window(writer, url)
            return

        # WebSocket handshakes are relayed as a raw upgraded socket — httpx
        # cannot speak WS and would strip the Upgrade header (hop-by-hop).
        if is_websocket_upgrade(method, headers):
            await relay_websocket(
                reader, writer, url, headers,
                store=self._store, settings=self._settings, capture=self._ws_capture,
                # The relay resolves the host again: check the address it reached.
                refuse_upstream=(
                    (lambda w, addr: self._refuse_connected_addr(w, _host, _port, addr))
                    if remote else None),
            )
            return

        content_length = int(headers.get("content-length", 0))
        body = await reader.read(content_length) if content_length > 0 else None

        from urllib.parse import urlparse as _urlparse
        _path = _urlparse(url).path

        # ── Intercept mode ─────────────────────────────────────────────────
        # Pause the request and wait for user action (forward/drop/edit).
        # Only intercepts in-scope, non-scanner, non-hidden requests.
        _ic = self._intercept_store
        if (
            _ic is not None
            and _ic.enabled
            and method != "CONNECT"
            and headers.get(_SOURCE_HEADER) is None   # skip agent/scanner probes
            and headers.get(_CRAWLER_HEADER) is None  # skip SPA crawler
            and not (self._settings and self._settings.is_hidden(_path))
            and (not self._settings or self._settings.is_in_scope(url))
        ):
            _ic_host = _urlparse(url).netloc
            pending = _ic.add(method, url, _ic_host, _path, headers, body)
            try:
                await asyncio.wait_for(pending._event.wait(), timeout=300.0)
            except asyncio.TimeoutError:
                # Remove it from the queue too — otherwise a stale item stays in
                # the Intercept UI forever after its connection is gone.
                logger.warning("Intercepted request timed out — dropping", url=url)
                _ic.drop(pending.id)
                pending.action = "drop"

            if pending.action == "drop":
                logger.info("Intercepted request dropped", url=url)
                try:
                    writer.write(
                        b"HTTP/1.1 200 OK\r\n"
                        b"content-type: text/plain\r\n"
                        b"content-length: 0\r\n"
                        b"connection: close\r\n\r\n"
                    )
                    await writer.drain()
                except Exception:
                    pass
                return

            # Apply user edits — may have changed method, url, headers, body
            method  = pending.method
            url     = pending.url
            headers = pending.headers
            body    = pending.body
            _path   = _urlparse(url).path
            logger.info("Intercepted request forwarded", url=url, modified=(pending.action == "forward_modified"))
            _pending_req = pending  # keep reference for response phase
        else:
            _pending_req = None
        # ── End request intercept ──────────────────────────────────────────

        # ── Match & Replace (request phase) ───────────────────────────────────
        _mr_fired = []
        if self._settings and headers.get(_SOURCE_HEADER) is None and headers.get(_CRAWLER_HEADER) is None:
            _req_enc = headers.get("content-encoding", "identity")
            url, headers, body, _mr_fired = self._settings.apply_to_request(
                url, headers, body, method=method, content_encoding=_req_enc)
            _path = _urlparse(url).path
            # Body may have changed size — keep content-length in sync so the
            # upstream server doesn't hang waiting for bytes that will never arrive.
            if body is not None and "content-length" in headers:
                headers["content-length"] = str(len(body))
        # ── End Match & Replace ────────────────────────────────────────────────

        hidden = self._settings and self._settings.is_hidden(_path)
        out_of_scope = self._settings and not self._settings.is_in_scope(url)
        # Internal x-dast-source header overrides the entry source tag
        dast_source = headers.get(_SOURCE_HEADER, None)
        # x-dast-crawler header marks entries from the SPA crawler
        is_crawler = headers.get(_CRAWLER_HEADER) is not None
        if hidden:
            entry_id = None
        elif out_of_scope:
            # Keep source="out-of-scope" (the authoritative scope tag every deny/scope
            # consumer keys on) but record the x-dast-source as the entry ORIGIN, so a
            # tool-originated out-of-scope request (e.g. a copilot PUT to an out-of-scope
            # S3 host) is attributed to its tool instead of looking like stray traffic —
            # dual-label, without changing what the request is excluded from.
            entry_id = self._store.new_entry(
                method, url, dict(headers), body,
                source="out-of-scope", origin=dast_source,
            )
        else:
            source = "crawler" if is_crawler else (dast_source or "proxy")
            entry_id = self._store.new_entry(
                method, url, dict(headers), body, source=source
            )

        forward_headers = {
            k: v for k, v in headers.items()
            if k not in _HOP_BY_HOP and k not in _STRIP_FROM_REQUEST
            and k not in (_CRAWLER_HEADER, _SOURCE_HEADER, _PAYLOAD_HEADER)  # strip internal tags before forwarding
        }
        start = time.time()
        try:
            async with httpx.AsyncClient(
                follow_redirects=False,
                timeout=httpx.Timeout(connect=10, read=60, write=10, pool=10),
                verify=False,
                # Remote clients: re-check the address actually connected to, so a
                # second DNS answer (rebinding) or an edited URL cannot reach a local
                # socket. None keeps httpx's default transport for loopback clients.
                transport=self._guarded_transport() if remote else None,
            ) as client:
                async with client.stream(
                    method=method, url=url,
                    headers=forward_headers, content=body,
                ) as resp:
                    # SSE: pipe directly without buffering so the browser receives
                    # events in real time and feature-flag SDKs work correctly.
                    if "text/event-stream" in resp.headers.get("content-type", ""):
                        resp_header_pairs = [
                            (k, v) for k, v in resp.headers.multi_items()
                            if k.lower() not in _HOP_BY_HOP
                        ]
                        resp_header_pairs.append(("connection", "close"))
                        header_lines = "\r\n".join(f"{k}: {v}" for k, v in resp_header_pairs)
                        writer.write(
                            f"HTTP/1.1 {resp.status_code} {resp.reason_phrase}\r\n"
                            f"{header_lines}\r\n\r\n".encode()
                        )
                        await writer.drain()
                        async for chunk in resp.aiter_bytes():
                            if chunk:
                                writer.write(chunk)
                                await writer.drain()
                        return

                    body_bytes = await resp.aread()

            duration_ms = (time.time() - start) * 1000
            logger.debug("Response", method=method, url=url, status=resp.status_code, ms=round(duration_ms))

            resp_status = resp.status_code
            resp_reason = resp.reason_phrase

            # ── Match & Replace (response phase) ──────────────────────────────
            # Track which response rules FIRED (3-I trace) so we use the modified
            # headers when writing back to the client (below) and can attribute
            # the rewrite on the history entry. Crawler traffic is now excluded
            # too — aligned with the request-phase gate above.
            _resp_mr_applied = False
            if self._settings and headers.get(_SOURCE_HEADER) is None and headers.get(_CRAWLER_HEADER) is None:
                resp_headers_dict = dict(resp.headers.multi_items())
                modified_headers, body_bytes, _resp_fired = self._settings.apply_to_response(
                    url, dict(resp_headers_dict), body_bytes,
                    method=method, status=resp_status,
                    content_encoding=resp.headers.get("content-encoding", "identity"),
                )
                if modified_headers != resp_headers_dict:
                    _resp_mr_applied = True
                    resp_headers_dict = modified_headers
                if _resp_fired:
                    _mr_fired = list(dict.fromkeys(list(_mr_fired) + list(_resp_fired)))
                    _resp_mr_applied = True
            # ── End Match & Replace ────────────────────────────────────────────

            # ── Response intercept phase ───────────────────────────────────────
            if (
                _ic is not None
                and _ic.enabled
                and _ic.intercept_response
                and _pending_req is not None
                and headers.get(_SOURCE_HEADER) is None
                and headers.get(_CRAWLER_HEADER) is None
            ):
                resp_headers_for_ic = dict(resp.headers.multi_items())
                pending_resp = _ic.begin_response_intercept(
                    _pending_req, resp_status, resp_headers_for_ic, body_bytes
                )
                try:
                    await asyncio.wait_for(pending_resp._resp_event.wait(), timeout=300.0)
                except asyncio.TimeoutError:
                    pending_resp.resp_action = "forward"

                if pending_resp.resp_action != "drop":
                    resp_status  = pending_resp.resp_status or resp_status
                    resp_reason  = "OK"
                    body_bytes   = pending_resp.resp_body or body_bytes
                    # Rebuild resp headers from the (possibly edited) dict
                    resp.headers._list = [  # type: ignore[attr-defined]
                        (k.encode(), v.encode())
                        for k, v in pending_resp.resp_headers.items()
                    ]
                    logger.info("Intercepted response forwarded", url=url, modified=(pending_resp.resp_action == "forward_modified"))
            # ── End response intercept ─────────────────────────────────────────

            if entry_id:
                # Build headers dict preserving multiple set-cookie values as a list
                # so the session store cookie jar sees all of them.
                # Use modified headers if response match-replace fired.
                resp_headers_for_store: dict = {}
                set_cookies = []
                header_source = (
                    resp_headers_dict.items() if _resp_mr_applied
                    else resp.headers.multi_items()
                )
                for k, v in header_source:
                    if k.lower() == "set-cookie":
                        set_cookies.append(v)
                    else:
                        resp_headers_for_store[k.lower()] = v
                if set_cookies:
                    resp_headers_for_store["set-cookie"] = set_cookies
                self._store.complete_entry(
                    entry_id,
                    status=resp_status,
                    response_headers=resp_headers_for_store,
                    response_body=body_bytes,
                    duration_ms=duration_ms,
                )
                # Rewrite trace (3-I): which match&replace rules fired on this
                # exchange — replaces the old header-diff heuristic entirely.
                if _mr_fired:
                    try:
                        entry = self._store.get_entry(entry_id)
                        if entry is not None:
                            entry.rewritten_by = list(dict.fromkeys(
                                list(entry.rewritten_by or []) + list(_mr_fired)))
                    except Exception as _rw_exc:
                        logger.debug("recording rewritten_by failed",
                                     url=url, error=str(_rw_exc))
            elif (hidden and not out_of_scope and dast_source is None
                  and method == "GET" and resp_status == 200 and body_bytes
                  and _path.lower().endswith((".js", ".mjs"))):
                # .js is hidden from history by default, which used to starve
                # the passive JS route extractor of every bundle.
                self._store.observe_hidden_script(
                    url, dict(headers), resp_status,
                    resp.headers.get("content-type", ""), body_bytes)

            # Use multi_items() to preserve duplicate headers (e.g. Set-Cookie).
            # A plain dict comprehension would collapse them, dropping all but
            # the last — which breaks CSRF tokens and CloudFront cookies.
            # Always strip content-length: httpx decompresses the body so the
            # original length is wrong, and we append our own correct value below.
            # When response match-replace fired, use the modified headers dict
            # instead of the original httpx headers.
            if _resp_mr_applied:
                resp_header_pairs = [
                    (k, v) for k, v in resp_headers_dict.items()
                    if k.lower() not in _HOP_BY_HOP and k.lower() != "content-length"
                ]
            else:
                resp_header_pairs = [
                    (k, v) for k, v in resp.headers.multi_items()
                    if k.lower() not in _HOP_BY_HOP and k.lower() != "content-length"
                ]
            # 304/204/1xx must not carry a body or content-length
            no_body = resp_status in (204, 304) or 100 <= resp_status < 200
            if not no_body:
                resp_header_pairs.append(("content-length", str(len(body_bytes))))
            resp_header_pairs.append(("connection", "close"))
            header_lines = "\r\n".join(f"{k}: {v}" for k, v in resp_header_pairs)
            writer.write(
                f"HTTP/1.1 {resp_status} {resp_reason}\r\n"
                f"{header_lines}\r\n\r\n".encode()
            )
            if not no_body:
                writer.write(body_bytes)
            await writer.drain()

        except Exception as e:
            logger.debug("HTTP forward error", url=url, error=str(e))
            try:
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\nconnection: close\r\n\r\n")
                await writer.drain()
            except Exception:
                pass

    # ------------------------------------------------------------------
    # HTTPS MITM via CONNECT
    # ------------------------------------------------------------------

    async def _handle_connect(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        target: str,
        headers: dict,
        remote: bool = True,
        trusted: bool = False,
    ) -> None:
        host = target.split(":")[0]
        try:
            port = int(target.split(":")[1]) if ":" in target else 443
        except ValueError:
            port = 443

        logger.info("CONNECT tunnel", host=host, port=port)

        # Check the host/port this code will actually use, not a re-parse of it.
        if remote and await self._refuse_local_target(writer, host, port):
            return

        # Bypassed hosts: raw TCP pipe, no MITM
        if self._settings and self._settings.is_bypassed(host):
            logger.debug("Bypassing host", host=host)
            await self._tcp_tunnel(reader, writer, host, port, remote=remote)
            return

        # Acknowledge the CONNECT tunnel
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
        logger.debug("CONNECT 200 sent", host=host)

        # Pause reading so the browser's TLS ClientHello (sent right after the
        # 200) stays in the kernel buffer during the executor call.  start_tls()
        # internally resumes reading, which delivers those bytes to SSLProtocol.
        writer.transport.pause_reading()

        # Browsers tunnel plain ws:// (and some clients plain http://) through
        # CONNECT too. Peek — without consuming — at the first tunnelled byte: a
        # TLS ClientHello starts with 0x16; anything else is cleartext HTTP that
        # must be served directly instead of failing a TLS handshake.
        first_byte = await _peek_first_byte(writer)
        if first_byte is not None and first_byte != 0x16:
            logger.info("CONNECT tunnel carries cleartext HTTP", host=host, port=port)
            writer.transport.resume_reading()
            await self._handle_https_session(reader, writer, host, port, scheme="http",
                                             remote=remote, trusted=trusted)
            return

        # Build per-domain SSL context (CPU-bound, run in thread pool).
        cert_pem, key_pem = self._ca.get_leaf_cert(host)
        loop = asyncio.get_running_loop()
        ssl_ctx = await loop.run_in_executor(
            None, _build_server_ssl_ctx, cert_pem, key_pem
        )
        logger.debug("SSL context ready", host=host)

        # Upgrade the existing TCP transport to TLS in-place via start_tls().
        # A fresh StreamReaderProtocol+StreamReader pair receives decrypted bytes.
        # start_tls() returns the application-level SSL transport we write through.
        tls_reader = asyncio.StreamReader()
        tls_proto = _TLSReaderProtocol(tls_reader)
        try:
            logger.info("Starting TLS handshake", host=host)
            ssl_transport = await loop.start_tls(
                writer.transport,
                tls_proto,
                ssl_ctx,
                server_side=True,
                ssl_handshake_timeout=15,
            )
            logger.info("TLS handshake complete", host=host)
        except Exception as e:
            logger.warning("TLS handshake failed", host=host, error=str(e))
            return

        tls_writer = asyncio.StreamWriter(ssl_transport, tls_proto, tls_reader, loop)

        try:
            await self._handle_https_session(tls_reader, tls_writer, host, port, remote=remote,
                                             trusted=trusted)
        finally:
            try:
                tls_writer.close()
                await tls_writer.wait_closed()
            except Exception:
                pass

    async def _handle_https_session(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        host: str,
        port: int,
        scheme: str = "https",
        remote: bool = True,
        trusted: bool = False,
    ) -> None:
        """Handle one or more HTTP requests inside a CONNECT tunnel (decrypted
        TLS, or cleartext when ``scheme`` is "http"). ``trusted`` is the proof
        established on the CONNECT; it covers every request in the tunnel."""
        default_port = 443 if scheme == "https" else 80
        request_count = 0
        while True:
            try:
                request_line = await asyncio.wait_for(reader.readline(), timeout=30)
            except asyncio.TimeoutError:
                logger.debug("HTTPS session timeout", host=host, requests=request_count)
                break
            except Exception as e:
                logger.debug("HTTPS session read error", host=host, error=str(e))
                break

            if not request_line or request_line == b"\r\n":
                logger.debug("HTTPS session closed", host=host, requests=request_count)
                break

            line = request_line.decode("utf-8", errors="replace").strip()
            parts = line.split(" ", 2)
            if len(parts) < 2:
                logger.debug("Malformed HTTPS request line", host=host, line=line)
                break

            method, path = parts[0], parts[1]
            headers = await _read_headers(reader)
            request_count += 1

            url = f"{scheme}://{host}{':' + str(port) if port != default_port else ''}{path}"
            logger.info("Tunnelled request", method=method, url=url)

            await self._handle_http(reader, writer, method, url, headers, scheme=scheme,
                                    remote=remote, trusted=trusted)

            # A relayed WebSocket owns the socket until it closes — no further
            # HTTP requests can follow on this tunnel.
            if is_websocket_upgrade(method, headers):
                break

            conn = headers.get("connection", "").lower()
            if conn == "close" or parts[2:] == ["HTTP/1.0"]:
                break

    async def _tcp_tunnel(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        host: str,
        port: int,
        remote: bool = True,
    ) -> None:
        """Raw TCP pipe for bypassed hosts — no MITM, no recording."""
        try:
            rem_reader, rem_writer = await asyncio.open_connection(host, port)
        except Exception as e:
            logger.debug("Bypass tunnel connect failed", host=host, error=str(e))
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\nconnection: close\r\n\r\n")
            await writer.drain()
            return

        # The connect did its own DNS lookup: check the address it really reached.
        if remote and await self._refuse_connected_addr(
                writer, host, port, rem_writer.get_extra_info("peername")):
            rem_writer.close()
            return

        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()

        async def pipe(src, dst):
            try:
                while True:
                    data = await src.read(65536)
                    if not data:
                        break
                    dst.write(data)
                    await dst.drain()
            except Exception:
                pass
            finally:
                try:
                    dst.close()
                except Exception:
                    pass

        await asyncio.gather(
            pipe(reader, rem_writer),
            pipe(rem_reader, writer),
            return_exceptions=True,
        )
        try:
            rem_writer.close()
            await rem_writer.wait_closed()
        except Exception:
            pass


# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------

def _is_loopback_peer(peer) -> bool:
    """True when the client socket's address is loopback. Unknown means remote."""
    try:
        ip = ipaddress.ip_address(str(peer[0]).split("%", 1)[0])
    except (TypeError, IndexError, ValueError):
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback


class _RelayRefusedError(OSError):
    """Raised when an upstream connection for a remote client reached a local address."""


class _RelayGuardBackend:
    """httpcore network backend wrapper: after each TCP connect, refuse (and close)
    the stream when the address actually connected to is local. Closes the gap
    between the destination pre-check and httpx's own DNS lookup."""

    def __init__(self, inner, extra_ports: "tuple[int, ...]") -> None:
        self._inner = inner
        self._extra_ports = extra_ports

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        stream = await self._inner.connect_tcp(
            host, port, timeout=timeout, local_address=local_address,
            socket_options=socket_options,
        )
        server_addr = stream.get_extra_info("server_addr")
        if not server_addr or is_relay_blocked_ip(str(server_addr[0]), port, self._extra_ports):
            await stream.aclose()
            logger.warning("Proxy refused a remote client's request to a local address",
                           host=host, port=port, reason="local-after-connect")
            raise _RelayRefusedError(f"connection to {host}:{port} reached a local address")
        return stream

    async def connect_unix_socket(self, path, timeout=None, socket_options=None):
        raise _RelayRefusedError("unix sockets are not relayed for remote clients")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


async def _read_headers(reader: asyncio.StreamReader) -> dict:
    headers: dict = {}
    repeated_proof = False
    while True:
        hline = await reader.readline()
        if hline in (b"\r\n", b"\n", b""):
            break
        if b":" in hline:
            k, _, v = hline.decode("utf-8", errors="replace").partition(":")
            key = k.strip().lower()
            if key == internal_auth.PROXY_AUTH_HEADER and key in headers:
                repeated_proof = True
            headers[key] = v.strip()
    if repeated_proof:
        headers[internal_auth.PROXY_AUTH_HEADER] = ""   # a repeated credential never proves anything
    return headers


async def _peek_first_byte(
    writer: asyncio.StreamWriter, timeout: float = 15.0, interval: float = 0.01,
) -> Optional[int]:
    """Return the first pending byte on the (read-paused) client socket without
    consuming it, or None on timeout/close/error. Uses MSG_PEEK on a dup of the
    transport's socket so the byte stays in the kernel buffer for start_tls()."""
    import socket as _socket
    transport_sock = writer.get_extra_info("socket")
    if transport_sock is None:
        return None
    try:
        peek_sock = transport_sock.dup()
    except OSError as exc:
        logger.debug("CONNECT peek: dup failed", error=str(exc))
        return None
    try:
        peek_sock.setblocking(False)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data = peek_sock.recv(1, _socket.MSG_PEEK)
            except (BlockingIOError, InterruptedError):
                await asyncio.sleep(interval)
                continue
            except OSError as exc:
                logger.debug("CONNECT peek failed", error=str(exc))
                return None
            return data[0] if data else None
        return None
    finally:
        peek_sock.close()


def _build_server_ssl_ctx(cert_pem: bytes, key_pem: bytes) -> ssl.SSLContext:
    """Build an SSLContext for the proxy-to-browser TLS connection."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    # Force HTTP/1.1 — we don't implement HTTP/2 framing, so if the browser
    # negotiates h2 via ALPN it would send binary frames we can't parse.
    ctx.set_alpn_protocols(["http/1.1"])
    with tempfile.NamedTemporaryFile(delete=False, suffix=".pem") as cf:
        cf.write(cert_pem)
        cert_path = cf.name
    with tempfile.NamedTemporaryFile(delete=False, suffix=".pem") as kf:
        kf.write(key_pem)
        key_path = kf.name
    try:
        ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    finally:
        os.unlink(cert_path)
        os.unlink(key_path)
    return ctx


class _TLSReaderProtocol(asyncio.StreamReaderProtocol):
    """StreamReaderProtocol that returns None from eof_received().

    asyncio.StreamReaderProtocol.eof_received() returns True, which tells the
    SSL layer to keep the transport open after the peer sends close_notify.
    The SSL layer logs a warning when this happens.  Returning None (falsy)
    lets SSL close the transport normally.
    """

    def eof_received(self):
        super().eof_received()
        return None

