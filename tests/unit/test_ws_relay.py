"""
WebSocket relay through the MITM proxy.

Round-trips real frames between a websockets client and a local websockets
server through ProxyServer, both via an absolute-form handshake (plain HTTP
proxying) and via a cleartext CONNECT tunnel (how browsers tunnel ws://), and
checks that messages land in the bounded per-connection capture store.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os

import pytest
from websockets.asyncio.client import connect
from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosed

import contextlib

from dast.proxy import ws_relay
from dast.proxy.proxy_server import ProxyServer
from dast.proxy.session_store import SessionStore
from dast.proxy.ws_capture import WebSocketCaptureStore
from dast.proxy.ws_relay import (
    _declared_length,
    build_upstream_handshake,
    is_websocket_upgrade,
    parse_response_head,
    relay_websocket,
)


class _Settings:
    def __init__(self, in_scope: bool = True, hidden: bool = False) -> None:
        self.in_scope = in_scope
        self.hidden = hidden

    def is_in_scope(self, url: str) -> bool:
        return self.in_scope

    def is_hidden(self, path: str) -> bool:
        return self.hidden

    def is_bypassed(self, host: str) -> bool:
        return False


async def _echo(ws) -> None:
    await ws.send("hello-from-server")
    try:
        async for message in ws:
            await ws.send(f"echo:{message}")
    except ConnectionClosed:
        pass  # raw test clients hang up without a close frame


async def _start_proxy(store: SessionStore, settings) -> tuple[ProxyServer, int]:
    proxy = ProxyServer(store, ca=None, settings=settings, host="127.0.0.1", port=0)
    await proxy.start()
    return proxy, proxy._server.sockets[0].getsockname()[1]


def _mask_frame(text: str) -> bytes:
    payload = text.encode()
    mask = os.urandom(4)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    assert len(payload) < 126
    return bytes([0x81, 0x80 | len(payload)]) + mask + masked


async def _read_server_frame(reader: asyncio.StreamReader) -> str:
    head = await reader.readexactly(2)
    length = head[1] & 0x7F
    assert length < 126
    return (await reader.readexactly(length)).decode()


async def _wait_for(predicate, timeout: float = 2.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        if predicate():
            return
        await asyncio.sleep(0.02)


def test_is_websocket_upgrade() -> None:
    assert is_websocket_upgrade("GET", {"upgrade": "websocket", "connection": "keep-alive, Upgrade"})
    assert not is_websocket_upgrade("POST", {"upgrade": "websocket", "connection": "upgrade"})
    assert not is_websocket_upgrade("GET", {"upgrade": "h2c", "connection": "upgrade"})
    assert not is_websocket_upgrade("GET", {"upgrade": "websocket", "connection": "keep-alive"})


def test_upstream_handshake_drops_extensions_and_internal_tags() -> None:
    raw = build_upstream_handshake(
        "http://app.test:8080/ws?room=1",
        {"host": "app.test:8080", "upgrade": "websocket", "connection": "Upgrade",
         "sec-websocket-key": "abc", "sec-websocket-extensions": "permessage-deflate",
         "proxy-connection": "keep-alive", "x-dast-source": "agent", "cookie": "s=1"},
    ).decode()
    assert raw.startswith("GET /ws?room=1 HTTP/1.1\r\nHost: app.test:8080\r\n")
    assert "permessage-deflate" not in raw
    assert "x-dast-source" not in raw and "proxy-connection" not in raw
    assert "cookie: s=1" in raw and "sec-websocket-key: abc" in raw


def test_parse_response_head() -> None:
    status, reason, pairs = parse_response_head(
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nX-A: 1")
    assert status == 101 and reason == "Switching Protocols"
    assert ("Upgrade", "websocket") in pairs
    assert parse_response_head(b"garbage") is None


@pytest.mark.asyncio
async def test_absolute_form_handshake_round_trip_is_captured() -> None:
    store = SessionStore()
    async with serve(_echo, "127.0.0.1", 0) as server:
        ws_port = server.sockets[0].getsockname()[1]
        proxy, proxy_port = await _start_proxy(store, _Settings())
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
            key = base64.b64encode(os.urandom(16)).decode()
            writer.write((
                f"GET http://127.0.0.1:{ws_port}/chat?room=1 HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{ws_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
                f"Sec-WebSocket-Extensions: permessage-deflate\r\n"
                f"Cookie: session=abc\r\n\r\n").encode())
            await writer.drain()
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
            assert head.startswith(b"HTTP/1.1 101")
            assert b"permessage-deflate" not in head.lower()

            assert await asyncio.wait_for(_read_server_frame(reader), 5) == "hello-from-server"
            writer.write(_mask_frame('{"msg":"hi"}'))
            await writer.drain()
            assert await asyncio.wait_for(_read_server_frame(reader), 5) == 'echo:{"msg":"hi"}'
            writer.close()

            capture = store.ws_capture
            await _wait_for(lambda: capture.list_connections()
                            and capture.list_connections()[0].closed_at is not None)
            [conn] = capture.list_connections()
            assert conn.url == f"http://127.0.0.1:{ws_port}/chat?room=1"
            assert conn.ws_url.startswith("ws://")
            assert conn.handshake_headers["cookie"] == "session=abc"
            messages = [(m.direction, m.opcode, m.data) for m in conn.messages]
            assert ("server", "text", "hello-from-server") in messages
            assert ("client", "text", '{"msg":"hi"}') in messages
            assert ("server", "text", 'echo:{"msg":"hi"}') in messages
            assert conn.closed_at is not None

            # The handshake is an ordinary history entry with status 101.
            entry = store.get_entry(conn.entry_id)
            assert entry is not None and entry.response_status == 101
        finally:
            await proxy.stop()


@pytest.mark.asyncio
async def test_connect_tunnel_cleartext_ws_round_trip() -> None:
    """Browsers tunnel ws:// through CONNECT; the proxy must not force TLS."""
    store = SessionStore()
    async with serve(_echo, "127.0.0.1", 0) as server:
        ws_port = server.sockets[0].getsockname()[1]
        proxy, proxy_port = await _start_proxy(store, _Settings())
        try:
            async with connect(f"ws://127.0.0.1:{ws_port}/feed",
                               proxy=f"http://127.0.0.1:{proxy_port}",
                               compression=None, open_timeout=5) as ws:
                assert await asyncio.wait_for(ws.recv(), 5) == "hello-from-server"
                await ws.send(json.dumps({"q": "x"}))
                assert await asyncio.wait_for(ws.recv(), 5) == 'echo:{"q": "x"}'
            await _wait_for(lambda: store.ws_capture.list_connections()
                            and store.ws_capture.list_connections()[0].closed_at)
            [conn] = store.ws_capture.list_connections()
            assert conn.path == "/feed"
            assert any(m.direction == "client" and m.data == '{"q": "x"}' for m in conn.messages)
        finally:
            await proxy.stop()


@pytest.mark.asyncio
async def test_out_of_scope_socket_is_relayed_but_not_captured() -> None:
    store = SessionStore()
    async with serve(_echo, "127.0.0.1", 0) as server:
        ws_port = server.sockets[0].getsockname()[1]
        proxy, proxy_port = await _start_proxy(store, _Settings(in_scope=False))
        try:
            async with connect(f"ws://127.0.0.1:{ws_port}/x",
                               proxy=f"http://127.0.0.1:{proxy_port}",
                               compression=None, open_timeout=5) as ws:
                assert await asyncio.wait_for(ws.recv(), 5) == "hello-from-server"
            assert len(store.ws_capture) == 0
        finally:
            await proxy.stop()


@pytest.mark.asyncio
async def test_non_101_response_is_forwarded() -> None:
    store = SessionStore()

    async def handler(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 4\r\nconnection: close\r\n\r\nnope")
        await writer.drain()
        writer.close()

    origin = await asyncio.start_server(handler, "127.0.0.1", 0)
    origin_port = origin.sockets[0].getsockname()[1]
    proxy, proxy_port = await _start_proxy(store, _Settings())
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
        writer.write((
            f"GET http://127.0.0.1:{origin_port}/ws HTTP/1.1\r\nUpgrade: websocket\r\n"
            "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n").encode())
        await writer.drain()
        data = await asyncio.wait_for(reader.read(), timeout=5)
        assert data.startswith(b"HTTP/1.1 403") and data.endswith(b"nope")
        assert len(store.ws_capture) == 0
        writer.close()
    finally:
        await proxy.stop()
        origin.close()


# -- capture caps -------------------------------------------------------------

def test_capture_caps_messages_bytes_and_connections() -> None:
    capture = WebSocketCaptureStore(max_connections=2, max_messages=3, max_message_bytes=8)
    first = capture.open_connection("http://a.test/ws", {"Cookie": "c=1"})
    for i in range(5):
        capture.add_message(first, "client", "text", f"m{i}".encode())
    assert [m.data for m in first.messages] == ["m2", "m3", "m4"]
    assert first.dropped == 2
    assert [m.index for m in first.messages] == [2, 3, 4]

    big = capture.add_message(first, "server", "text", b"0123456789abcdef")
    assert big.truncated and big.length == 16 and big.data == "01234567"

    binary = capture.add_message(first, "server", "binary", b"\x00\x01")
    assert binary.data == base64.b64encode(b"\x00\x01").decode()

    capture.open_connection("http://a.test/ws2", {})
    capture.open_connection("http://a.test/ws3", {})
    assert len(capture) == 2
    assert capture.get(first.id) is None  # oldest evicted
    assert [c.path for c in capture.find_by_url("ws://a.test/ws3")] == ["/ws3"]


@pytest.mark.asyncio
async def test_relay_caps_large_frame_capture_but_forwards_all_bytes() -> None:
    """A message larger than the capture cap is forwarded intact and stored
    truncated, with its real length."""
    big = "A" * 70000

    async def handler(ws):
        await ws.send(big)
        await ws.wait_closed()

    store = SessionStore()
    async with serve(handler, "127.0.0.1", 0, max_size=None) as server:
        ws_port = server.sockets[0].getsockname()[1]
        proxy, proxy_port = await _start_proxy(store, _Settings())
        try:
            async with connect(f"ws://127.0.0.1:{ws_port}/big",
                               proxy=f"http://127.0.0.1:{proxy_port}",
                               compression=None, max_size=None, open_timeout=5) as ws:
                assert await asyncio.wait_for(ws.recv(), 5) == big
            await _wait_for(lambda: store.ws_capture.list_connections()
                            and store.ws_capture.list_connections()[0].closed_at)
            [conn] = store.ws_capture.list_connections()
            message = next(m for m in conn.messages if m.opcode == "text")
            assert message.length == 70000 and message.truncated
            assert len(message.data) == store.ws_capture.max_message_bytes
        finally:
            await proxy.stop()


def test_store_clear_resets_capture() -> None:
    store = SessionStore()
    store.ws_capture.open_connection("http://a.test/ws", {})
    store.clear()
    assert len(store.ws_capture) == 0


@pytest.mark.asyncio
async def test_wss_through_tls_mitm_round_trip(tmp_path, monkeypatch) -> None:
    """wss:// via CONNECT: the first-byte peek sees a ClientHello (0x16) and the
    proxy still MITMs TLS, then relays the upgraded socket to a TLS origin."""
    import ssl

    from dast.proxy import cert_authority as ca_mod
    from dast.proxy.proxy_server import _build_server_ssl_ctx

    monkeypatch.setattr(ca_mod, "_CA_DIR", tmp_path)
    monkeypatch.setattr(ca_mod, "_CA_KEY_PATH", tmp_path / "ca.key")
    monkeypatch.setattr(ca_mod, "_CA_CERT_PATH", tmp_path / "ca.crt")
    ca = ca_mod.CertAuthority()
    origin_ctx = _build_server_ssl_ctx(*ca.get_leaf_cert("localhost"))
    client_ctx = ssl.create_default_context()
    client_ctx.check_hostname = False
    client_ctx.verify_mode = ssl.CERT_NONE

    store = SessionStore()
    async with serve(_echo, "127.0.0.1", 0, ssl=origin_ctx) as server:
        ws_port = server.sockets[0].getsockname()[1]
        proxy = ProxyServer(store, ca=ca, settings=_Settings(), host="127.0.0.1", port=0)
        await proxy.start()
        proxy_port = proxy._server.sockets[0].getsockname()[1]
        try:
            async with connect(f"wss://127.0.0.1:{ws_port}/secure",
                               proxy=f"http://127.0.0.1:{proxy_port}", ssl=client_ctx,
                               compression=None, open_timeout=10) as ws:
                assert await asyncio.wait_for(ws.recv(), 5) == "hello-from-server"
                await ws.send("ping-1")
                assert await asyncio.wait_for(ws.recv(), 5) == "echo:ping-1"
            await _wait_for(lambda: store.ws_capture.list_connections()
                            and store.ws_capture.list_connections()[0].closed_at)
            [conn] = store.ws_capture.list_connections()
            assert conn.url == f"https://127.0.0.1:{ws_port}/secure"
            assert conn.ws_url.startswith("wss://")
            assert any(m.direction == "client" and m.data == "ping-1" for m in conn.messages)
        finally:
            await proxy.stop()


def test_close_frames_are_stored_as_code_and_reason() -> None:
    capture = WebSocketCaptureStore()
    conn = capture.open_connection("http://a.test/ws", {})
    message = capture.add_message(conn, "server", "close", (1008).to_bytes(2, "big") + b"policy")
    assert message.data == "1008 policy"
    assert capture.add_message(conn, "client", "close", b"").data == ""


# -- direct relay_websocket drive (no sockets) --------------------------------

_UPGRADE_HEADERS = {
    "host": "app.test", "upgrade": "websocket", "connection": "Upgrade",
    "sec-websocket-key": "abc", "sec-websocket-version": "13",
}


class _FakeWriter:
    """Collects written bytes; drain/wait_closed are async no-ops. ``write_exc``/
    ``drain_exc`` make the socket raise, modelling a peer that hangs up."""

    def __init__(self, write_exc=None, drain_exc=None) -> None:
        self.data = bytearray()
        self._write_exc = write_exc
        self._drain_exc = drain_exc

    def write(self, b: bytes) -> None:
        if self._write_exc is not None:
            raise self._write_exc
        self.data.extend(b)

    async def drain(self) -> None:
        if self._drain_exc is not None:
            raise self._drain_exc

    def close(self) -> None:
        pass

    async def wait_closed(self) -> None:
        pass


def _fed_reader(payload: bytes = b"", *, eof: bool = True) -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    if payload:
        reader.feed_data(payload)
    if eof:
        reader.feed_eof()
    return reader


async def _drive(monkeypatch, upstream_reader, *, upstream_writer=None, client_writer=None):
    store = SessionStore()
    upstream_writer = upstream_writer or _FakeWriter()
    client_writer = client_writer or _FakeWriter()

    async def fake_open(host, port, use_tls):
        return upstream_reader, upstream_writer

    monkeypatch.setattr(ws_relay, "_open_upstream", fake_open)
    result = await relay_websocket(
        asyncio.StreamReader(), client_writer, "http://app.test/ws",
        dict(_UPGRADE_HEADERS), store=store, settings=None)
    return result, client_writer, store


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["eof", "malformed", "reset_on_write"])
async def test_failed_handshake_completes_entry_as_502(monkeypatch, mode) -> None:
    upstream_writer = None
    if mode == "eof":
        reader = _fed_reader(b"")                       # immediate EOF, no head
    elif mode == "malformed":
        reader = _fed_reader(b"garbage\r\n\r\n")         # unparseable head
    else:  # reset_on_write
        reader = _fed_reader(b"", eof=False)
        upstream_writer = _FakeWriter(drain_exc=ConnectionResetError())

    result, client_writer, store = await _drive(
        monkeypatch, reader, upstream_writer=upstream_writer)

    assert result is None
    assert bytes(client_writer.data).startswith(b"HTTP/1.1 502")
    (entry,) = store.all_entries()
    assert entry.response_status == 502


@pytest.mark.asyncio
async def test_refused_handshake_returns_after_content_length_on_keepalive(monkeypatch) -> None:
    # 403 on a keep-alive connection (no EOF): the relay reads exactly the
    # declared body and returns, rather than parking until an idle timeout.
    reader = _fed_reader(
        b"HTTP/1.1 403 Forbidden\r\ncontent-length: 4\r\n\r\nnope", eof=False)
    result, client_writer, store = await asyncio.wait_for(
        _drive(monkeypatch, reader), timeout=2)
    assert result is None
    assert bytes(client_writer.data).startswith(b"HTTP/1.1 403")
    assert bytes(client_writer.data).endswith(b"nope")
    (entry,) = store.all_entries()
    assert entry.response_status == 403


@pytest.mark.asyncio
async def test_refused_handshake_without_length_bounded_by_idle_timeout(monkeypatch) -> None:
    monkeypatch.setattr(ws_relay, "_BODY_IDLE_TIMEOUT_S", 0.05)
    reader = _fed_reader(
        b"HTTP/1.1 403 Forbidden\r\nconnection: close\r\n\r\n", eof=False)
    result, _client_writer, store = await asyncio.wait_for(
        _drive(monkeypatch, reader), timeout=2)
    assert result is None
    (entry,) = store.all_entries()
    assert entry.response_status == 403


def test_declared_length() -> None:
    assert _declared_length(200, {"transfer-encoding": "chunked", "content-length": "5"}) is None
    assert _declared_length(200, {"content-length": "0"}) == 0
    assert _declared_length(200, {"content-length": "abc"}) is None
    assert _declared_length(200, {}) is None
    # A2: a body-less status wins over any header.
    assert _declared_length(204, {}) == 0
    assert _declared_length(304, {"content-length": "10"}) == 0
    assert _declared_length(403, {"content-length": "4"}) == 4


@pytest.mark.asyncio
async def test_handshake_write_failure_still_completes_entry(monkeypatch) -> None:
    # A2 reorder: the history entry is completed from the upstream handshake
    # BEFORE the browser write, so a browser that hangs up on that write still
    # leaves a completed entry (status 101) rather than one stuck pending.
    reader = _fed_reader(b"HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\n\r\n")
    client_writer = _FakeWriter(write_exc=ConnectionResetError())
    store = SessionStore()

    async def fake_open(host, port, use_tls):
        return reader, _FakeWriter()

    monkeypatch.setattr(ws_relay, "_open_upstream", fake_open)
    with contextlib.suppress(ConnectionResetError):
        await relay_websocket(
            asyncio.StreamReader(), client_writer, "http://app.test/ws",
            dict(_UPGRADE_HEADERS), store=store, settings=None)

    (entry,) = store.all_entries()
    assert entry.response_status == 101



class _PeerWriter(_FakeWriter):
    """Upstream writer that reports a peer address and records close()."""

    def __init__(self, peername) -> None:
        super().__init__()
        self.peername = peername
        self.closed = False

    def get_extra_info(self, name, default=None):
        return self.peername if name == "peername" else default

    def close(self) -> None:
        self.closed = True


@pytest.mark.asyncio
async def test_refuse_upstream_hook_closes_upstream_before_any_byte(monkeypatch) -> None:
    # The proxy passes this hook for non-loopback clients: when the address the
    # relay actually connected to is local, nothing is sent upstream.
    upstream_writer = _PeerWriter(("127.0.0.1", 8088))
    client_writer = _FakeWriter()
    store = SessionStore()
    seen = []

    async def fake_open(host, port, use_tls):
        return _fed_reader(b"HTTP/1.1 101 Switching Protocols\r\n\r\n"), upstream_writer

    async def refuse(writer, addr):
        seen.append(addr)
        writer.write(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n")
        return True

    monkeypatch.setattr(ws_relay, "_open_upstream", fake_open)
    result = await asyncio.wait_for(relay_websocket(
        _fed_reader(b""), client_writer, "http://app.test/ws",
        dict(_UPGRADE_HEADERS), store=store, settings=None, refuse_upstream=refuse),
        timeout=5)

    assert result is None
    assert seen == [("127.0.0.1", 8088)]
    assert upstream_writer.closed and bytes(upstream_writer.data) == b""
    assert bytes(client_writer.data).startswith(b"HTTP/1.1 403")
    (entry,) = store.all_entries()
    assert entry.response_status == 403


@pytest.mark.asyncio
async def test_refuse_upstream_hook_returning_false_relays_normally(monkeypatch) -> None:
    upstream_writer = _PeerWriter(("203.0.113.10", 80))
    client_writer = _FakeWriter()

    async def fake_open(host, port, use_tls):
        return _fed_reader(b"HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\n\r\n"), upstream_writer

    async def allow(writer, addr):
        return False

    monkeypatch.setattr(ws_relay, "_open_upstream", fake_open)
    await asyncio.wait_for(relay_websocket(
        _fed_reader(b""), client_writer, "http://app.test/ws",
        dict(_UPGRADE_HEADERS), store=SessionStore(), settings=None, refuse_upstream=allow),
        timeout=5)

    assert bytes(upstream_writer.data).startswith(b"GET /ws HTTP/1.1")
    assert bytes(client_writer.data).startswith(b"HTTP/1.1 101")
