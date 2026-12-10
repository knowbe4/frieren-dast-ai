"""
WebSocket routes — list captured WS connections/messages and replay (tamper) them.

GET  /api/websocket/connections          — captured connections, newest first
GET  /api/websocket/connections/{id}     — one connection: handshake headers + messages
POST /api/websocket/replay               — reopen the socket and send (modified) messages
POST /api/websocket/clear                — drop every captured connection

Capture is filled by the proxy relay (dast/proxy/ws_relay.py); replay goes through
dast/proxy/ws_replay.py, which refuses out-of-scope / self-targeting URLs before
sending anything.
"""

from __future__ import annotations

from typing import Dict, List, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from dast.proxy.api.context import DashboardContext
from dast.proxy.ws_replay import MAX_PREAMBLE, preamble_for, replay_messages
from dast.utils.logger import get_logger

logger = get_logger(__name__)

_MAX_LISTED_MESSAGES = 1000


class WsReplayRequest(BaseModel):
    connection_id: str
    # Either the full sequence to send (last = message under test) ...
    messages: Optional[List[str]] = None
    # ... or one (edited) message, optionally preceded by the client messages
    # captured before ``message_index`` on the same connection.
    message: Optional[str] = None
    message_index: Optional[int] = None
    include_preamble: bool = False
    header_overrides: Optional[Dict[str, str]] = None
    timeout: float = 6.0


def _capture(ctx: DashboardContext):
    return getattr(getattr(ctx, "store", None), "ws_capture", None)


def make_router(ctx: DashboardContext) -> APIRouter:
    router = APIRouter()

    @router.get("/api/websocket/connections")
    async def list_connections() -> dict:
        capture = _capture(ctx)
        if capture is None:
            return {"connections": [], "total": 0}
        connections = [c.summary() for c in capture.list_connections()]
        return {"connections": connections, "total": len(connections)}

    @router.get("/api/websocket/connections/{connection_id}")
    async def get_connection(connection_id: str, direction: Optional[str] = None,
                             limit: int = _MAX_LISTED_MESSAGES):
        capture = _capture(ctx)
        conn = capture.get(connection_id) if capture is not None else None
        if conn is None:
            return JSONResponse({"error": "connection not found"}, status_code=404)
        messages = [m.to_dict() for m in list(conn.messages)
                    if direction in (None, "", m.direction)]
        limit = max(1, min(int(limit), _MAX_LISTED_MESSAGES))
        return {
            **conn.summary(),
            "handshake_headers": conn.handshake_headers,
            "response_headers": conn.response_headers,
            "messages": messages[-limit:],
        }

    @router.post("/api/websocket/replay")
    async def replay(req: WsReplayRequest):
        capture = _capture(ctx)
        conn = capture.get(req.connection_id) if capture is not None else None
        if conn is None:
            return JSONResponse({"error": "connection not found"}, status_code=404)

        if req.messages:
            to_send = list(req.messages)
        elif req.message is not None:
            to_send = [req.message]
            if req.include_preamble and req.message_index is not None:
                to_send = preamble_for(conn, req.message_index, MAX_PREAMBLE) + to_send
        else:
            return JSONResponse({"error": "provide 'messages' or 'message'"}, status_code=400)

        timeout = max(1.0, min(float(req.timeout or 6.0), 30.0))
        result = await replay_messages(
            conn.url, conn.handshake_headers, to_send,
            settings=getattr(ctx, "settings", None), capture=capture, source="replay",
            timeout=timeout, header_overrides=req.header_overrides,
        )
        if result.blocked:
            return JSONResponse(result.to_dict(), status_code=403)
        return result.to_dict()

    @router.post("/api/websocket/clear")
    async def clear() -> dict:
        capture = _capture(ctx)
        if capture is not None:
            capture.clear()
        logger.info("ws capture cleared via API")
        return {"ok": True}

    return router
