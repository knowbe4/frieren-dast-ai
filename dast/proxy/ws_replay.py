"""
WebSocket replay / tamper — reopen a captured socket and send (modified) messages.

``replay_messages()`` opens a FRESH WebSocket to a captured connection's URL with
the captured handshake headers (cookies, Authorization, Origin, subprotocols,
custom headers — never the handshake-owned ones like Sec-WebSocket-Key), sends a
sequence of client messages and collects what the server answers. The last
message is the one under test; earlier ones are an optional *preamble* for
protocols that need a setup exchange first (socket.io's ``40`` namespace
connect, a subscribe/auth message, ...).

Safety gates, checked BEFORE any byte is sent (same guarantees as the HTTP probe
path in ``active_checks._send``):
  - ``settings.is_in_scope(url)`` when settings are supplied — out of scope is
    refused, never sent;
  - the self-targeting guard (never Frieren's own dashboard/proxy ports);
  - the host-reachability circuit breaker.

Replays connect directly to the origin (not back through the proxy) and are
recorded in the capture store with their own ``source`` so they are visible in
the WebSockets view next to the relayed traffic.
"""

from __future__ import annotations

import asyncio
import base64
import ssl
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

from dast.proxy.ws_capture import (
    HANDSHAKE_OWNED_HEADERS,
    WebSocketCaptureStore,
    to_http_url,
)
from dast.utils.logger import get_logger

logger = get_logger(__name__)

DEFAULT_TIMEOUT_S = 6.0      # whole replay budget after the handshake
DEFAULT_IDLE_S = 1.0         # stop collecting this long after the last server message
PREAMBLE_IDLE_S = 0.3        # settle time after each preamble message
MAX_RESPONSES = 50
MAX_PREAMBLE = 10
_MAX_MESSAGE_SIZE = 1024 * 1024


@dataclass
class ReplayResult:
    ok: bool
    url: str
    sent: List[str] = field(default_factory=list)
    responses: List[Dict[str, Any]] = field(default_factory=list)          # after the last send
    preamble_responses: List[Dict[str, Any]] = field(default_factory=list)  # before it
    handshake_status: Optional[int] = None
    error: str = ""
    blocked: str = ""             # "out_of_scope" | "self_target" | "host_dead" when refused
    connection_id: Optional[str] = None
    duration_ms: float = 0.0

    def response_texts(self) -> List[str]:
        return [r["data"] for r in self.responses if r.get("opcode") == "text"]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "url": self.url,
            "sent": self.sent,
            "responses": self.responses,
            "preamble_responses": self.preamble_responses,
            "handshake_status": self.handshake_status,
            "error": self.error,
            "blocked": self.blocked,
            "connection_id": self.connection_id,
            "duration_ms": round(self.duration_ms, 1),
        }


def build_replay_handshake(
    handshake_headers: Dict[str, str],
) -> Tuple[Dict[str, str], Optional[str], List[str]]:
    """Split captured handshake headers into (extra headers, origin, subprotocols)."""
    extra: Dict[str, str] = {}
    origin: Optional[str] = None
    subprotocols: List[str] = []
    for name, value in (handshake_headers or {}).items():
        lowered = name.lower()
        if lowered in HANDSHAKE_OWNED_HEADERS:
            continue
        if lowered == "origin":
            origin = value
        elif lowered == "sec-websocket-protocol":
            subprotocols = [p.strip() for p in value.split(",") if p.strip()]
        else:
            extra[lowered] = value
    return extra, origin, subprotocols


async def check_replay_allowed(url: str, settings: Any = None) -> str:
    """Return "" when a replay to ``url`` may be sent, else the refusal reason."""
    http_url = to_http_url(url)
    if settings is not None:
        try:
            if not settings.is_in_scope(http_url):
                return "out_of_scope"
        except Exception as exc:  # noqa: BLE001 — a broken scope check must fail closed
            logger.warning("ws replay: scope check failed — refusing", url=url, error=str(exc))
            return "out_of_scope"
    from dast.scanners.active_checks import is_host_dead, is_self_targeting_url_async
    if await is_self_targeting_url_async(http_url):
        return "self_target"
    if is_host_dead(urlparse(http_url).hostname or ""):
        return "host_dead"
    return ""


def _to_ws_url(url: str) -> str:
    if url.startswith("https://"):
        return "wss://" + url[len("https://"):]
    if url.startswith("http://"):
        return "ws://" + url[len("http://"):]
    return url


def _decode(message: Any) -> Dict[str, Any]:
    if isinstance(message, bytes):
        return {"opcode": "binary", "data": base64.b64encode(message).decode("ascii"),
                "length": len(message)}
    return {"opcode": "text", "data": message, "length": len(message.encode("utf-8", "replace"))}


async def _collect(ws: Any, deadline: float, idle_s: float, limit: int) -> List[Dict[str, Any]]:
    """Gather server messages until ``limit``, the deadline, or ``idle_s`` of silence."""
    from websockets.exceptions import ConnectionClosed

    loop = asyncio.get_running_loop()
    collected: List[Dict[str, Any]] = []
    while len(collected) < limit:
        remaining = deadline - loop.time()
        if remaining <= 0:
            break
        try:
            message = await asyncio.wait_for(ws.recv(), timeout=min(idle_s, remaining))
        except asyncio.TimeoutError:
            break
        except ConnectionClosed:
            break
        collected.append(_decode(message))
    return collected


async def replay_messages(
    url: str,
    handshake_headers: Dict[str, str],
    messages: Sequence[str],
    *,
    settings: Any = None,
    capture: Optional[WebSocketCaptureStore] = None,
    source: str = "replay",
    timeout: float = DEFAULT_TIMEOUT_S,
    idle_s: float = DEFAULT_IDLE_S,
    max_responses: int = MAX_RESPONSES,
    header_overrides: Optional[Dict[str, str]] = None,
) -> ReplayResult:
    """Open a fresh socket, send ``messages`` in order (all but the last are a
    preamble) and return the server's answers. Never raises."""
    http_url = to_http_url(url)
    result = ReplayResult(ok=False, url=http_url)
    messages = [str(m) for m in messages if m is not None]
    if not messages:
        result.error = "no message to send"
        return result
    if len(messages) - 1 > MAX_PREAMBLE:
        result.error = f"preamble too long (max {MAX_PREAMBLE} messages)"
        return result

    blocked = await check_replay_allowed(http_url, settings)
    if blocked:
        result.blocked = blocked
        result.error = f"replay refused: {blocked}"
        logger.warning("ws replay refused", url=http_url, reason=blocked)
        return result

    headers = dict(handshake_headers or {})
    for name, value in (header_overrides or {}).items():
        headers[name.lower()] = value
    extra, origin, subprotocols = build_replay_handshake(headers)

    ws_url = _to_ws_url(http_url)
    ssl_ctx = None
    if ws_url.startswith("wss://"):
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

    from websockets.asyncio.client import connect
    from websockets.exceptions import InvalidStatus, WebSocketException

    connection = None
    start = time.time()
    loop = asyncio.get_running_loop()
    try:
        async with connect(
            ws_url,
            additional_headers=extra,
            origin=origin,
            subprotocols=subprotocols or None,
            ssl=ssl_ctx,
            compression=None,
            proxy=None,
            user_agent_header=None,
            open_timeout=timeout,
            close_timeout=1.0,
            ping_interval=None,
            max_size=_MAX_MESSAGE_SIZE,
        ) as ws:
            result.handshake_status = 101
            if capture is not None:
                connection = capture.open_connection(http_url, headers, source=source)
            deadline = loop.time() + timeout
            # Server-initiated greeting (e.g. engine.io "0{...}") before anything is sent.
            result.preamble_responses.extend(
                await _collect(ws, deadline, PREAMBLE_IDLE_S, max_responses))
            for position, message in enumerate(messages):
                await ws.send(message)
                result.sent.append(message)
                if connection is not None:
                    capture.add_message(connection, "client", "text", message.encode("utf-8"))
                is_last = position == len(messages) - 1
                answers = await _collect(ws, deadline, idle_s if is_last else PREAMBLE_IDLE_S,
                                         max_responses)
                (result.responses if is_last else result.preamble_responses).extend(answers)
            if connection is not None:
                for answer in result.preamble_responses + result.responses:
                    raw = (base64.b64decode(answer["data"]) if answer["opcode"] == "binary"
                           else answer["data"].encode("utf-8"))
                    capture.add_message(connection, "server", answer["opcode"], raw)
            result.ok = True
    except InvalidStatus as exc:
        result.handshake_status = exc.response.status_code
        result.error = f"handshake rejected with HTTP {exc.response.status_code}"
    except (WebSocketException, OSError, asyncio.TimeoutError) as exc:
        result.error = f"{type(exc).__name__}: {exc}"[:300]
    except Exception as exc:  # noqa: BLE001 — a replay must never crash its caller
        logger.warning("ws replay failed unexpectedly", url=http_url, error=str(exc))
        result.error = f"{type(exc).__name__}: {exc}"[:300]
    finally:
        if connection is not None and capture is not None:
            capture.close_connection(connection.id)
            result.connection_id = connection.id
        result.duration_ms = (time.time() - start) * 1000
    logger.info("ws replay", url=http_url, ok=result.ok, sent=len(result.sent),
                responses=len(result.responses), error=result.error or None)
    return result


def preamble_for(connection: Any, message_index: int, limit: int = MAX_PREAMBLE) -> List[str]:
    """Client TEXT messages captured before ``message_index`` on ``connection``
    (most recent ``limit``) — the setup exchange a replay usually needs."""
    earlier = [m.data for m in connection.messages
               if m.direction == "client" and m.opcode == "text" and m.index < message_index]
    return earlier[-limit:]
