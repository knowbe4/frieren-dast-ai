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

from dast.proxy.proxy_server import ProxyServer
from dast.proxy.session_store import SessionStore
from dast.proxy.ws_capture import WebSocketCaptureStore
from dast.proxy.ws_relay import (
    build_upstream_handshake,
    is_websocket_upgrade,
    parse_response_head,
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
