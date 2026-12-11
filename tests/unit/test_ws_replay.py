"""
WebSocket replay / tamper engine.

Replays reopen the socket with the captured handshake headers and send a
(modified) message; the scope gate and self-target guard refuse BEFORE any
connection is made.
"""

from __future__ import annotations

import asyncio

import pytest
from websockets.asyncio.server import serve
from websockets.datastructures import Headers
from websockets.exceptions import ConnectionClosed
from websockets.http11 import Response

from dast.proxy.ws_capture import WebSocketCaptureStore
from dast.proxy.ws_replay import build_replay_handshake, preamble_for, replay_messages


class _Scope:
    def __init__(self, in_scope: bool = True) -> None:
        self.in_scope = in_scope
        self.checked: list[str] = []

    def is_in_scope(self, url: str) -> bool:
        self.checked.append(url)
        return self.in_scope


class _Server:
    """Echo server that records handshake headers and supports a setup
    message: until the client sends "40" it answers "not-joined"."""

    def __init__(self, greeting: "str | None" = None) -> None:
        self.handshakes: list[dict] = []
        self.greeting = greeting

    async def handler(self, ws) -> None:
        self.handshakes.append({k.lower(): v for k, v in ws.request.headers.raw_items()})
        if self.greeting is not None:
            await ws.send(self.greeting)
        joined = False
        try:
            async for message in ws:
                if message == "40":
                    joined = True
                    await ws.send("40ok")
                elif joined:
                    await ws.send(f"echo:{message}")
                else:
                    await ws.send("not-joined")
        except ConnectionClosed:
            pass


def test_build_replay_handshake_splits_headers() -> None:
    extra, origin, subprotocols = build_replay_handshake({
        "host": "a.test", "sec-websocket-key": "k", "sec-websocket-version": "13",
        "upgrade": "websocket", "connection": "Upgrade", "x-dast-source": "agent",
        "origin": "https://a.test", "sec-websocket-protocol": "chat, v2",
        "cookie": "s=1", "authorization": "Bearer t",
    })
    assert extra == {"cookie": "s=1", "authorization": "Bearer t"}
    assert origin == "https://a.test"
    assert subprotocols == ["chat", "v2"]


@pytest.mark.asyncio
async def test_replay_sends_tampered_message_with_captured_headers(monkeypatch) -> None:
    # Each step gets exactly one server message (greeting, "40ok", the echo), so
    # collect one per step and stop on arrival: a fixed silence window let a
    # late "40ok" on a loaded runner spill into the tampered message's answers.
    # The long windows only bound a broken run.
    from dast.proxy import ws_replay

    monkeypatch.setattr(ws_replay, "PREAMBLE_IDLE_S", 5.0)
    origin_server = _Server(greeting="0{}")

    def select_subprotocol(connection, offered):
        return "chat" if "chat" in offered else None

    async with serve(origin_server.handler, "127.0.0.1", 0,
                     select_subprotocol=select_subprotocol) as server:
        port = server.sockets[0].getsockname()[1]
        capture = WebSocketCaptureStore()
        result = await replay_messages(
            f"http://127.0.0.1:{port}/chat",
            {"cookie": "session=abc", "origin": "http://127.0.0.1",
             "sec-websocket-protocol": "chat", "sec-websocket-key": "stale",
             "x-custom": "1"},
            ["40", '{"msg":"<tampered>"}'],
            settings=_Scope(), capture=capture, idle_s=5.0, timeout=10.0, max_responses=1,
        )
    assert result.ok, result.error
    assert [r["data"] for r in result.preamble_responses] == ["0{}", "40ok"]
    assert result.response_texts() == ['echo:{"msg":"<tampered>"}']
    [handshake] = origin_server.handshakes
    assert handshake["cookie"] == "session=abc"
    assert handshake["origin"] == "http://127.0.0.1"
    assert handshake["x-custom"] == "1"
    assert handshake["sec-websocket-key"] != "stale"
    # Recorded in the capture as a replay connection.
    conn = capture.get(result.connection_id)
    assert conn.source == "replay" and conn.closed_at is not None
    assert [m.data for m in conn.messages if m.direction == "client"] == ["40", '{"msg":"<tampered>"}']


@pytest.mark.asyncio
async def test_replay_out_of_scope_is_refused_before_connecting() -> None:
    origin_server = _Server()
    async with serve(origin_server.handler, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        scope = _Scope(in_scope=False)
        result = await replay_messages(f"ws://127.0.0.1:{port}/chat", {}, ["hi"],
                                       settings=scope)
    assert not result.ok and result.blocked == "out_of_scope"
    assert scope.checked == [f"http://127.0.0.1:{port}/chat"]
    assert origin_server.handshakes == []


@pytest.mark.asyncio
async def test_replay_self_target_is_refused(monkeypatch) -> None:
    from dast.scanners import active_checks

    async def _always_self(url: str) -> bool:
        return True

    monkeypatch.setattr(active_checks, "is_self_targeting_url_async", _always_self)
    result = await replay_messages("ws://127.0.0.1:8088/ws", {}, ["hi"], settings=_Scope())
    assert result.blocked == "self_target" and not result.ok


@pytest.mark.asyncio
async def test_replay_reports_rejected_handshake() -> None:
    def reject(connection, request):
        return Response(403, "Forbidden", Headers([("Content-Length", "0")]), b"")

    async with serve(lambda ws: None, "127.0.0.1", 0, process_request=reject) as server:
        port = server.sockets[0].getsockname()[1]
        result = await replay_messages(f"ws://127.0.0.1:{port}/x", {}, ["hi"],
                                       settings=_Scope())
    assert not result.ok and result.handshake_status == 403


def test_preamble_for_takes_earlier_client_text_messages() -> None:
    capture = WebSocketCaptureStore()
    conn = capture.open_connection("http://a.test/ws", {})
    capture.add_message(conn, "client", "text", b"40")
    capture.add_message(conn, "server", "text", b"40ok")
    capture.add_message(conn, "client", "text", b"sub")
    capture.add_message(conn, "client", "text", b"target")
    assert preamble_for(conn, 3) == ["40", "sub"]


@pytest.mark.asyncio
async def test_replay_timeout_budget_is_respected() -> None:
    """A silent server must not hold a replay past its budget."""
    async def silent(ws):
        await ws.wait_closed()

    async with serve(silent, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        loop = asyncio.get_running_loop()
        start = loop.time()
        result = await replay_messages(f"ws://127.0.0.1:{port}/x", {}, ["hi"],
                                       settings=_Scope(), timeout=1.0, idle_s=0.5)
        assert loop.time() - start < 3.0
    assert result.ok and result.responses == []
