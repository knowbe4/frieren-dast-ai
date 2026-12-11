"""
Internal headers (x-dast-source / x-dast-crawler / x-dast-payload) are honoured only
for requests that prove they come from Frieren (dast/proxy/internal_auth.py).

Page JavaScript on a target can set these headers on its own fetch/XHR. Without
proof they are removed and the request is handled like any browser request:
intercept and match & replace apply and history records it as "proxy". With proof
(the proxy credential on the request or CONNECT, or the browser listener) today's
behaviour is kept. The credential itself never reaches the target or history.

Real ProxyServer on loopback, local upstream servers; every awaited socket
operation has a timeout.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import ssl
from urllib.parse import urlsplit

import httpx
import pytest

from dast.proxy import internal_auth
from dast.proxy.proxy_server import ProxyServer
from dast.proxy.session_store import SessionStore

_T = 5.0


def _valid_proxy_auth() -> str:
    raw = f"frieren:{internal_auth.secret()}".encode()
    return "Basic " + base64.b64encode(raw).decode()


class _Settings:
    def __init__(self, bypass: bool = False) -> None:
        self.bypass = bypass
        self.req_calls = 0
        self.resp_calls = 0

    def is_in_scope(self, url: str) -> bool:
        return True

    def is_hidden(self, path: str) -> bool:
        return False

    def is_bypassed(self, host: str) -> bool:
        return self.bypass

    def apply_to_request(self, url, headers, body, method="GET", content_encoding="identity"):
        self.req_calls += 1
        headers = dict(headers)
        headers["x-mr-req"] = "1"
        return url, headers, body, ["req-rule"]

    def apply_to_response(self, url, headers, body, method="GET", status=200,
                          content_encoding="identity"):
        self.resp_calls += 1
        headers = dict(headers)
        headers["x-mr-resp"] = "1"
        return headers, body, ["resp-rule"]


class _Pending:
    def __init__(self, method, url, headers, body) -> None:
        self.id = "p1"
        self.method, self.url, self.headers, self.body = method, url, headers, body
        self.action = "forward"
        self._event = asyncio.Event()
        self._event.set()
        self._resp_event = asyncio.Event()
        self._resp_event.set()
        self.resp_action = "forward"
        self.resp_status = None
        self.resp_body = None
        self.resp_headers: dict = {}


class _Intercept:
    enabled = True
    intercept_response = True

    def __init__(self) -> None:
        self.requests: list = []
        self.responses: list = []

    def add(self, method, url, host, path, headers, body):
        pending = _Pending(method, url, dict(headers), body)
        self.requests.append(pending)
        return pending

    def begin_response_intercept(self, pending, status, headers, body):
        pending.resp_headers = dict(headers)
        self.responses.append(pending)
        return pending

    def drop(self, pending_id) -> None:
        pass


class _Upstream:
    """Records each request head; answers 200 (or an SSE / 403 reply)."""

    def __init__(self, content_type: str = "text/plain", status: bytes = b"200 OK",
                 ssl_ctx=None) -> None:
        self.heads: list[bytes] = []
        self.content_type = content_type
        self.status = status
        self.ssl_ctx = ssl_ctx
        self.server: asyncio.Server | None = None
        self.port = 0

    async def start(self) -> None:
        self.server = await asyncio.start_server(self._on, "127.0.0.1", 0, ssl=self.ssl_ctx)
        self.port = self.server.sockets[0].getsockname()[1]

    async def _on(self, reader, writer) -> None:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), _T)
            self.heads.append(head)
            for line in head.split(b"\r\n"):
                if line.lower().startswith(b"content-length:"):
                    length = int(line.split(b":", 1)[1])
                    if length:
                        await asyncio.wait_for(reader.readexactly(length), _T)
            body = b"data: hi\n\n" if "event-stream" in self.content_type else b"ok"
            writer.write(b"HTTP/1.1 " + self.status + b"\r\ncontent-type: "
                         + self.content_type.encode() + b"\r\ncontent-length: "
                         + str(len(body)).encode() + b"\r\nconnection: close\r\n\r\n" + body)
            await asyncio.wait_for(writer.drain(), _T)
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError, ssl.SSLError):
            pass
        finally:
            writer.close()

    async def stop(self) -> None:
        self.server.close()
        await asyncio.wait_for(self.server.wait_closed(), _T)


async def _start_proxy(settings=None, intercept=None, ca=None):
    store = SessionStore()
    proxy = ProxyServer(store, ca=ca, settings=settings or _Settings(), host="127.0.0.1",
                        port=0, intercept_store=intercept)
    await asyncio.wait_for(proxy.start(), _T)
    return proxy, proxy._listen_port(), store


async def _exchange(port: int, data: bytes) -> bytes:
    reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), _T)
    try:
        writer.write(data)
        await asyncio.wait_for(writer.drain(), _T)
        return await asyncio.wait_for(reader.read(), _T)
    finally:
        writer.close()


def _plain_request(upstream_port: int, extra: str = "", path: str = "/p") -> bytes:
    return (f"GET http://127.0.0.1:{upstream_port}{path} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{upstream_port}\r\n{extra}Connection: close\r\n\r\n").encode()


_TAGS = "x-dast-source: agent\r\nx-dast-crawler: crawl-1\r\nx-dast-payload: <p>\r\n"


def _only_entry(store: SessionStore):
    entries = store.all_entries()
    assert len(entries) == 1, entries
    return entries[0]


def _assert_nothing_internal(head: bytes) -> None:
    low = head.lower()
    assert b"x-dast-" not in low
    assert b"proxy-authorization" not in low
    assert internal_auth.secret().encode() not in head


# ── untrusted: tags without proof ────────────────────────────────────────────

@pytest.mark.asyncio
async def test_untrusted_tags_are_stripped_and_request_is_ordinary_traffic():
    settings, intercept = _Settings(), _Intercept()
    upstream = _Upstream()
    await upstream.start()
    proxy, port, store = await _start_proxy(settings, intercept)
    try:
        resp = await _exchange(port, _plain_request(upstream.port, _TAGS))
        assert resp.startswith(b"HTTP/1.1 200")
        # intercept applied in both phases, match & replace in both phases
        assert len(intercept.requests) == 1 and len(intercept.responses) == 1
        assert not any(k.startswith("x-dast-") for k in intercept.requests[0].headers)
        assert settings.req_calls == 1 and settings.resp_calls == 1
        assert b"x-mr-req: 1" in upstream.heads[0].lower()
        assert b"x-mr-resp: 1" in resp.lower()
        entry = _only_entry(store)
        assert entry.source == "proxy"
        assert entry.probe_payload is None
        assert not any(k.startswith("x-dast-") for k in entry.request_headers)
        _assert_nothing_internal(upstream.heads[0])
    finally:
        await proxy.stop()
        await upstream.stop()


@pytest.mark.asyncio
@pytest.mark.parametrize("proof", [
    "wrong",
    "empty",
    "duplicate",
    "lowercase-scheme",
    "extra-space",
    "trailing-junk",
    "raw-secret",
])
async def test_wrong_or_malformed_proof_is_untrusted(proof):
    valid = _valid_proxy_auth()
    lines = {
        "wrong": "Proxy-Authorization: " + "Basic " + base64.b64encode(b"frieren:nope").decode(),
        "empty": "Proxy-Authorization: ",
        "duplicate": f"Proxy-Authorization: {valid}\r\nProxy-Authorization: {valid}",
        "lowercase-scheme": "Proxy-Authorization: basic " + valid.split(" ", 1)[1],
        "extra-space": "Proxy-Authorization: Basic  " + valid.split(" ", 1)[1],
        "trailing-junk": f"Proxy-Authorization: {valid}x",
        "raw-secret": f"Proxy-Authorization: {internal_auth.secret()}",
    }
    settings, intercept = _Settings(), _Intercept()
    upstream = _Upstream()
    await upstream.start()
    proxy, port, store = await _start_proxy(settings, intercept)
    try:
        await _exchange(port, _plain_request(upstream.port, lines[proof] + "\r\n" + _TAGS))
        assert _only_entry(store).source == "proxy"
        assert len(intercept.requests) == 1 and settings.req_calls == 1
        _assert_nothing_internal(upstream.heads[0])
    finally:
        await proxy.stop()
        await upstream.stop()


@pytest.mark.asyncio
async def test_untrusted_tags_log_once_per_host_without_values(monkeypatch):
    events: list = []

    class _Log:
        def warning(self, event, **kw):
            events.append((event, kw))

    monkeypatch.setattr(internal_auth, "logger", _Log())
    monkeypatch.setattr(internal_auth, "_warned_hosts", set())
    upstream = _Upstream()
    await upstream.start()
    proxy, port, _store = await _start_proxy()
    try:
        for _ in range(3):
            await _exchange(port, _plain_request(upstream.port, _TAGS))
        assert len(events) == 1
        _event, kw = events[0]
        assert kw["host"] == "127.0.0.1"
        assert "agent" not in json.dumps(kw) and "<p>" not in json.dumps(kw)
    finally:
        await proxy.stop()
        await upstream.stop()


# ── trusted: proxy credential ────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_trusted_plain_http_keeps_todays_behaviour_and_hides_the_credential():
    settings, intercept = _Settings(), _Intercept()
    upstream = _Upstream()
    await upstream.start()
    proxy, port, store = await _start_proxy(settings, intercept)
    try:
        extra = f"Proxy-Authorization: {_valid_proxy_auth()}\r\n" + _TAGS
        await _exchange(port, _plain_request(upstream.port, extra))
        assert intercept.requests == [] and intercept.responses == []
        assert settings.req_calls == 0 and settings.resp_calls == 0
        entry = _only_entry(store)
        assert entry.source == "crawler"           # crawler tag wins, as today
        assert entry.probe_payload == "<p>"
        assert "proxy-authorization" not in entry.request_headers
        assert internal_auth.secret() not in json.dumps(entry.request_headers)
        _assert_nothing_internal(upstream.heads[0])
    finally:
        await proxy.stop()
        await upstream.stop()


@pytest.mark.asyncio
async def test_credential_never_reaches_history_archive_or_har(tmp_path):
    from dast.proxy.har_export import entries_to_har
    from dast.proxy.traffic_store import TrafficStore

    upstream = _Upstream()
    await upstream.start()
    proxy, port, store = await _start_proxy()
    try:
        extra = f"Proxy-Authorization: {_valid_proxy_auth()}\r\nx-dast-source: agent\r\n"
        await _exchange(port, _plain_request(upstream.port, extra))
        entry = _only_entry(store)
        assert entry.source == "agent"
        secret = internal_auth.secret()
        har = json.dumps(entries_to_har([entry]), default=str)
        assert secret not in har and "proxy-authorization" not in har.lower()
        archive = TrafficStore(tmp_path / "traffic.db")
        try:
            archive.archive(entry)
            archive.flush(timeout=_T)
            rows = archive.search("")
            assert rows
            stored = [archive.get(r["archive_id"]) for r in rows]
            assert stored[0]["request_headers"].get("x-dast-source") == "agent"
            dumped = json.dumps(stored, default=str)
            assert secret not in dumped and "proxy-authorization" not in dumped.lower()
        finally:
            archive.close()
    finally:
        await proxy.stop()
        await upstream.stop()


@pytest.mark.asyncio
async def test_connect_tunnel_trust_comes_from_the_connect_only():
    upstream = _Upstream()
    await upstream.start()
    proxy, port, store = await _start_proxy()
    target = f"127.0.0.1:{upstream.port}"
    inner = (f"GET http://{target}/t HTTP/1.1\r\nHost: {target}\r\n"
             f"x-dast-source: agent\r\nConnection: close\r\n").encode()

    async def tunnel(connect_auth: str, inner_auth: str) -> None:
        reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), _T)
        try:
            writer.write(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{connect_auth}\r\n".encode())
            await asyncio.wait_for(writer.drain(), _T)
            assert (await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), _T)).startswith(b"HTTP/1.1 200")
            # path-form request inside the cleartext tunnel
            writer.write(inner.replace(f"http://{target}".encode(), b"") + inner_auth.encode() + b"\r\n")
            await asyncio.wait_for(writer.drain(), _T)
            await asyncio.wait_for(reader.read(), _T)
        finally:
            writer.close()

    try:
        valid = f"Proxy-Authorization: {_valid_proxy_auth()}\r\n"
        await tunnel(valid, "")
        await tunnel("", valid)            # a credential inside the tunnel proves nothing
        sources = [e.source for e in store.all_entries()]
        assert sources == ["agent", "proxy"]
        for head in upstream.heads:
            _assert_nothing_internal(head)
    finally:
        await proxy.stop()
        await upstream.stop()


@pytest.mark.asyncio
async def test_tls_mitm_tunnel_strips_internal_headers_and_credential(tmp_path, monkeypatch):
    from dast.proxy import cert_authority as ca_mod
    from dast.proxy.proxy_server import _build_server_ssl_ctx

    monkeypatch.setattr(ca_mod, "_CA_DIR", tmp_path)
    monkeypatch.setattr(ca_mod, "_CA_KEY_PATH", tmp_path / "ca.key")
    monkeypatch.setattr(ca_mod, "_CA_CERT_PATH", tmp_path / "ca.crt")
    ca = ca_mod.CertAuthority()
    upstream = _Upstream(ssl_ctx=_build_server_ssl_ctx(*ca.get_leaf_cert("localhost")))
    await upstream.start()
    proxy, port, store = await _start_proxy(ca=ca)
    proxy_url = f"http://127.0.0.1:{port}"
    url = f"https://127.0.0.1:{upstream.port}/secure"
    try:
        for client_proxy in (internal_auth.with_proxy_auth(proxy_url), proxy_url):
            async with httpx.AsyncClient(proxy=client_proxy, verify=False, timeout=_T) as client:
                resp = await client.get(url, headers={"x-dast-source": "agent"})
                assert resp.status_code == 200
        assert [e.source for e in store.all_entries()] == ["agent", "proxy"]
        assert len(upstream.heads) == 2
        for head in upstream.heads:
            _assert_nothing_internal(head)
    finally:
        await proxy.stop()
        await upstream.stop()


@pytest.mark.asyncio
async def test_sse_path_strips_internal_headers_and_credential():
    upstream = _Upstream(content_type="text/event-stream")
    await upstream.start()
    proxy, port, _store = await _start_proxy()
    try:
        extra = f"Proxy-Authorization: {_valid_proxy_auth()}\r\n" + _TAGS
        resp = await _exchange(port, _plain_request(upstream.port, extra))
        assert b"text/event-stream" in resp
        _assert_nothing_internal(upstream.heads[0])
    finally:
        await proxy.stop()
        await upstream.stop()


@pytest.mark.asyncio
@pytest.mark.parametrize("trusted", [True, False])
async def test_websocket_handshake_strips_internal_headers_and_credential(trusted):
    upstream = _Upstream(status=b"403 Forbidden")
    await upstream.start()
    proxy, port, store = await _start_proxy()
    target = f"127.0.0.1:{upstream.port}"
    key = base64.b64encode(os.urandom(16)).decode()
    auth = f"Proxy-Authorization: {_valid_proxy_auth()}\r\n" if trusted else ""
    try:
        resp = await _exchange(port, (
            f"GET http://{target}/ws HTTP/1.1\r\nHost: {target}\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
            f"{auth}x-dast-source: agent\r\n\r\n").encode())
        assert resp.startswith(b"HTTP/1.1 403")
        assert _only_entry(store).source == ("agent" if trusted else "proxy")
        _assert_nothing_internal(upstream.heads[0])
    finally:
        await proxy.stop()
        await upstream.stop()


# ── trusted: browser listener ────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_browser_listener_is_trusted_and_rejects_origin_form():
    settings, intercept = _Settings(), _Intercept()
    upstream = _Upstream()
    await upstream.start()
    proxy, port, store = await _start_proxy(settings, intercept)
    try:
        server = internal_auth.browser_proxy_server(port)
        browser_port = urlsplit(server).port
        assert browser_port and browser_port != port
        await _exchange(browser_port, _plain_request(upstream.port, "x-dast-source: copilot\r\n"))
        entry = _only_entry(store)
        assert entry.source == "copilot"
        assert intercept.requests == [] and settings.req_calls == 0
        _assert_nothing_internal(upstream.heads[0])
        # Something that is not a proxy client (e.g. a page fetch relayed to this
        # port) speaks origin-form: refused, never recorded or forwarded.
        resp = await _exchange(browser_port, b"GET /x HTTP/1.1\r\nHost: a\r\n"
                                             b"x-dast-source: agent\r\n\r\n")
        assert resp.startswith(b"HTTP/1.1 400")
        assert len(store.all_entries()) == 1 and len(upstream.heads) == 1
    finally:
        await proxy.stop()
        await upstream.stop()
    # Stopped proxy: browsers fall back to the main port (untrusted).
    assert internal_auth.browser_proxy_server(port) == f"http://127.0.0.1:{port}"


@pytest.mark.asyncio
async def test_agent_browser_launches_on_the_browser_listener(monkeypatch):
    import playwright.async_api as pw_api

    from dast.browser.agent_browser import AgentBrowser

    launched: dict = {}

    class _Ctx:
        async def route(self, *a, **k):
            pass

        async def new_page(self):
            class _Page:
                def on(self, *a, **k):
                    pass
            return _Page()

    class _Browser:
        async def new_context(self, **kwargs):
            launched["context"] = kwargs
            return _Ctx()

    class _Chromium:
        async def launch(self, **kwargs):
            launched["launch"] = kwargs
            return _Browser()

    class _PW:
        chromium = _Chromium()

    class _Manager:
        async def __aenter__(self):
            return _PW()

        async def __aexit__(self, *a):
            return False

    monkeypatch.setattr(pw_api, "async_playwright", lambda: _Manager())
    proxy, port, _store = await _start_proxy()
    try:
        browser = AgentBrowser(proxy_port=port, headless=True)
        await asyncio.wait_for(browser._ensure_page(), _T)
        server = launched["launch"]["proxy"]["server"]
        assert server == internal_auth.browser_proxy_server(port)
        assert urlsplit(server).port != port
        # the tag is a plain label; no secret is attached to page requests
        headers = launched["context"]["extra_http_headers"]
        assert internal_auth.secret() not in json.dumps(headers)
    finally:
        await proxy.stop()


# ── sender helpers ───────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_active_checks_send_is_trusted_through_the_proxy():
    from dast.scanners import active_checks as ac

    settings, intercept = _Settings(), _Intercept()
    upstream = _Upstream()
    await upstream.start()
    proxy, port, store = await _start_proxy(settings, intercept)
    try:
        async with ac._client(f"http://127.0.0.1:{port}", timeout=_T) as client:
            resp = await asyncio.wait_for(ac._send(
                client, "GET", f"http://127.0.0.1:{upstream.port}/probe", {}, None,
                payload="'--", source="agent", pace=False), _T)
        assert resp is not None and resp.status_code == 200
        entry = _only_entry(store)
        assert entry.source == "agent" and entry.probe_payload == "'--"
        assert intercept.requests == [] and settings.req_calls == 0
        _assert_nothing_internal(upstream.heads[0])
    finally:
        await proxy.stop()
        await upstream.stop()


@pytest.mark.asyncio
async def test_copilot_send_request_tool_is_trusted_through_the_proxy():
    from dast.tools.context import ToolContext
    from dast.tools.http_tools import _send_request

    upstream = _Upstream()
    await upstream.start()
    proxy, port, store = await _start_proxy()
    try:
        ctx = ToolContext(proxy_port=port, settings=_Settings(), source_label="copilot")
        result = await asyncio.wait_for(_send_request(
            ctx, {"url": f"http://127.0.0.1:{upstream.port}/c", "method": "GET"}), _T)
        assert result["ok"] is True, result
        assert internal_auth.secret() not in json.dumps(result, default=str)
        assert _only_entry(store).source == "copilot"
        _assert_nothing_internal(upstream.heads[0])
    finally:
        await proxy.stop()
        await upstream.stop()


def test_replay_route_sends_with_a_credential_the_proxy_accepts(monkeypatch):
    from fastapi.testclient import TestClient

    from dast.proxy.dashboard_server import build_app

    port = 1  # registered as a live proxy of this process; nothing listens
    internal_auth.register_proxy(port)
    seen: dict = {}
    real_client = httpx.AsyncClient

    class _Recording(real_client):
        def __init__(self, *args, **kwargs):
            seen["proxy"] = kwargs.get("proxy")
            kwargs.pop("proxy", None)
            kwargs["transport"] = httpx.MockTransport(lambda request: httpx.Response(200))
            super().__init__(*args, **kwargs)

    class _Runner:
        _proxy_port = port

    store = SessionStore()
    entry_id = store.new_entry("GET", "https://example.com/r", {"host": "example.com"}, None)
    store.complete_entry(entry_id, status=200, response_headers={}, response_body=b"",
                         duration_ms=1.0)
    monkeypatch.setattr(httpx, "AsyncClient", _Recording)
    try:
        app = build_app(store=store, scan_queue=asyncio.Queue(), runner=_Runner())
        with TestClient(app, base_url="http://127.0.0.1") as client:
            resp = client.post(f"/api/replay/{entry_id}", json={})
        assert resp.status_code == 200, resp.text
        assert internal_auth.secret() not in resp.text
        parts = urlsplit(seen["proxy"])
        assert (parts.hostname, parts.port) == ("127.0.0.1", port)
        header = "Basic " + base64.b64encode(
            f"{parts.username}:{parts.password}".encode()).decode()
        assert internal_auth.proxy_authorization_ok(header)
    finally:
        internal_auth.unregister_proxy(port)


def test_with_proxy_auth_only_targets_a_frieren_proxy(tmp_path, monkeypatch):
    monkeypatch.setattr(internal_auth, "_RUN_DIR", tmp_path)
    internal_auth.register_proxy(2)
    try:
        authed = internal_auth.with_proxy_auth("http://127.0.0.1:2")
        assert urlsplit(authed).password == internal_auth.secret()
        for unchanged in (None, "", "http://10.0.0.5:2", "http://127.0.0.1:3",
                          "http://user:pw@127.0.0.1:2", "socks5://127.0.0.1:2"):
            assert internal_auth.with_proxy_auth(unchanged) == unchanged
    finally:
        internal_auth.unregister_proxy(2)
    assert internal_auth.with_proxy_auth("http://127.0.0.1:2") == "http://127.0.0.1:2"


def test_published_credential_serves_separate_processes(tmp_path, monkeypatch):
    monkeypatch.setattr(internal_auth, "_RUN_DIR", tmp_path / "run")
    internal_auth.register_proxy(4, publish=True)
    key = tmp_path / "run" / "proxy-4.key"
    try:
        assert key.read_text() == internal_auth.secret()
        assert key.stat().st_mode & 0o777 == 0o600
        assert (tmp_path / "run").stat().st_mode & 0o777 == 0o700
        # A separate process has no in-process registry: it reads the file.
        with internal_auth._lock:
            internal_auth._live.pop(4)
        assert urlsplit(internal_auth.with_proxy_auth("http://127.0.0.1:4")).password \
            == internal_auth.secret()
        key.write_text("short")          # malformed file -> no credential
        assert internal_auth.with_proxy_auth("http://127.0.0.1:4") == "http://127.0.0.1:4"
        key.write_text(internal_auth.secret())
    finally:
        internal_auth.unregister_proxy(4)
    assert not key.exists()
