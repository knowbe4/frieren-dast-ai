"""
WebSocket API routes: list captured connections/messages and
drive replays; an out-of-scope replay is refused with 403 and sends nothing.
"""

from __future__ import annotations

from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI
from websockets.asyncio.server import serve

from dast.proxy.api.websocket_routes import make_router
from dast.proxy.ws_capture import WebSocketCaptureStore
from tests.unit.test_ws_replay import _Scope, _Server


def _app(capture: WebSocketCaptureStore, settings) -> FastAPI:
    app = FastAPI()
    ctx = SimpleNamespace(store=SimpleNamespace(ws_capture=capture), settings=settings)
    app.include_router(make_router(ctx))
    return app


@pytest.mark.asyncio
async def test_routes_list_get_replay_and_clear() -> None:
    origin_server = _Server()
    async with serve(origin_server.handler, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        capture = WebSocketCaptureStore()
        conn = capture.open_connection(f"http://127.0.0.1:{port}/chat", {"cookie": "s=1"})
        capture.add_message(conn, "client", "text", b"40")
        capture.add_message(conn, "server", "text", b"40ok")
        capture.add_message(conn, "client", "text", b'{"q":"a"}')

        transport = httpx.ASGITransport(app=_app(capture, _Scope()))
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            listing = (await client.get("/api/websocket/connections")).json()
            assert listing["total"] == 1
            assert listing["connections"][0]["client_messages"] == 2

            detail = (await client.get(f"/api/websocket/connections/{conn.id}")).json()
            assert [m["data"] for m in detail["messages"]] == ["40", "40ok", '{"q":"a"}']
            assert detail["handshake_headers"] == {"cookie": "s=1"}
            only_client = (await client.get(
                f"/api/websocket/connections/{conn.id}?direction=client")).json()
            assert len(only_client["messages"]) == 2

            assert (await client.get("/api/websocket/connections/nope")).status_code == 404

            replay = (await client.post("/api/websocket/replay", json={
                "connection_id": conn.id, "message": '{"q":"tampered"}',
                "message_index": 2, "include_preamble": True, "timeout": 3,
            })).json()
            assert replay["ok"], replay
            assert replay["sent"] == ["40", '{"q":"tampered"}']
            assert [r["data"] for r in replay["responses"]] == ['echo:{"q":"tampered"}']
            assert origin_server.handshakes[-1]["cookie"] == "s=1"

            bad = await client.post("/api/websocket/replay", json={"connection_id": conn.id})
            assert bad.status_code == 400

            # The replay itself shows up as a captured connection.
            assert (await client.get("/api/websocket/connections")).json()["total"] == 2
            assert (await client.post("/api/websocket/clear")).json() == {"ok": True}
            assert (await client.get("/api/websocket/connections")).json()["total"] == 0


@pytest.mark.asyncio
async def test_replay_route_out_of_scope_returns_403() -> None:
    capture = WebSocketCaptureStore()
    conn = capture.open_connection("http://127.0.0.1:1/chat", {})
    transport = httpx.ASGITransport(app=_app(capture, _Scope(in_scope=False)))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post("/api/websocket/replay",
                                     json={"connection_id": conn.id, "message": "x"})
    assert response.status_code == 403
    assert response.json()["blocked"] == "out_of_scope"


