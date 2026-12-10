"""
WebSocket capture store — bounded, per-connection record of relayed WS messages.

The proxy relay (``dast/proxy/ws_relay.py``) opens one ``WsConnection`` per
successful in-scope ``101 Switching Protocols`` handshake and appends every
reassembled data message (and close frames) to it. Replays sent from the UI or
by the WS injection agent are recorded the same way with a different ``source``.

Memory is bounded on three axes so a chatty socket can never exhaust the
process:
  - ``MAX_CONNECTIONS`` connections are kept; the oldest is evicted first.
  - ``MAX_MESSAGES_PER_CONNECTION`` messages per connection; once full the
    oldest message is dropped and ``dropped`` counts how many were lost.
  - ``MAX_MESSAGE_BYTES`` of payload are stored per message; longer payloads
    are truncated (``truncated=True``) while ``length`` keeps the real size.

Captured state is in-memory only (not persisted into saved sessions).
"""

from __future__ import annotations

import base64
import threading
import time
import uuid
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional
from urllib.parse import urlparse

from dast.utils.logger import get_logger

logger = get_logger(__name__)

MAX_CONNECTIONS = 200
MAX_MESSAGES_PER_CONNECTION = 1000
MAX_MESSAGE_BYTES = 64 * 1024

# Handshake headers that belong to one specific handshake (or to the hop) and
# must never be replayed verbatim: a fresh handshake generates its own.
HANDSHAKE_OWNED_HEADERS = frozenset({
    "host", "upgrade", "connection", "sec-websocket-key", "sec-websocket-version",
    "sec-websocket-accept", "sec-websocket-extensions", "content-length",
    "transfer-encoding", "proxy-connection", "proxy-authorization", "keep-alive",
    "x-dast-source", "x-dast-crawler", "x-dast-payload",
})

OPCODE_NAMES = {0x1: "text", 0x2: "binary", 0x8: "close", 0x9: "ping", 0xA: "pong"}


@dataclass
class WsMessage:
    """One reassembled WebSocket message (or a close frame)."""
    index: int
    direction: str          # "client" (browser -> server) | "server" (server -> browser)
    opcode: str             # "text" | "binary" | "close"
    data: str               # text payload, or base64 for binary / close payloads
    length: int             # real payload length in bytes (before truncation)
    truncated: bool = False
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "index": self.index,
            "direction": self.direction,
            "opcode": self.opcode,
            "data": self.data,
            "length": self.length,
            "truncated": self.truncated,
            "timestamp": self.timestamp,
        }


@dataclass
class WsConnection:
    """One relayed (or replayed) WebSocket connection."""
    id: str
    url: str                          # the handshake URL as http(s)://host/path?query
    handshake_headers: Dict[str, str]  # lowercased request headers of the handshake
    source: str = "proxy"             # "proxy" | "replay" | "agent" | scanner tag
    entry_id: Optional[str] = None    # HTTP history entry of the 101 handshake
    response_headers: Dict[str, str] = field(default_factory=dict)
    opened_at: float = field(default_factory=time.time)
    closed_at: Optional[float] = None
    messages: Deque[WsMessage] = field(
        default_factory=lambda: deque(maxlen=MAX_MESSAGES_PER_CONNECTION))
    dropped: int = 0
    next_index: int = 0

    @property
    def ws_url(self) -> str:
        """The ws:// / wss:// form of ``url``."""
        if self.url.startswith("https://"):
            return "wss://" + self.url[len("https://"):]
        if self.url.startswith("http://"):
            return "ws://" + self.url[len("http://"):]
        return self.url

    @property
    def host(self) -> str:
        return urlparse(self.url).netloc

    @property
    def path(self) -> str:
        return urlparse(self.url).path or "/"

    def summary(self) -> Dict[str, Any]:
        client_count = sum(1 for m in self.messages if m.direction == "client")
        return {
            "id": self.id,
            "url": self.url,
            "ws_url": self.ws_url,
            "host": self.host,
            "path": self.path,
            "source": self.source,
            "entry_id": self.entry_id,
            "opened_at": self.opened_at,
            "closed_at": self.closed_at,
            "message_count": len(self.messages),
            "client_messages": client_count,
            "server_messages": len(self.messages) - client_count,
            "dropped": self.dropped,
        }


def encode_payload(opcode: str, payload: bytes) -> str:
    """Text messages are stored decoded, close frames as "<code> <reason>",
    binary payloads as base64."""
    if opcode == "text":
        return payload.decode("utf-8", errors="replace")
    if opcode == "close":
        if len(payload) < 2:
            return ""
        code = int.from_bytes(payload[:2], "big")
        reason = payload[2:].decode("utf-8", errors="replace")
        return f"{code} {reason}".strip()
    return base64.b64encode(payload).decode("ascii")


class WebSocketCaptureStore:
    """Thread-safe, bounded store of captured WebSocket connections."""

    def __init__(
        self,
        max_connections: int = MAX_CONNECTIONS,
        max_messages: int = MAX_MESSAGES_PER_CONNECTION,
        max_message_bytes: int = MAX_MESSAGE_BYTES,
    ) -> None:
        self.max_connections = max_connections
        self.max_messages = max_messages
        self.max_message_bytes = max_message_bytes
        self._connections: "OrderedDict[str, WsConnection]" = OrderedDict()
        self._lock = threading.Lock()

    # -- connections ---------------------------------------------------------

    def open_connection(
        self,
        url: str,
        handshake_headers: Dict[str, str],
        source: str = "proxy",
        entry_id: Optional[str] = None,
        response_headers: Optional[Dict[str, str]] = None,
    ) -> WsConnection:
        conn = WsConnection(
            id=uuid.uuid4().hex[:12],
            url=url,
            handshake_headers={k.lower(): str(v) for k, v in (handshake_headers or {}).items()},
            source=source,
            entry_id=entry_id,
            response_headers={k.lower(): str(v) for k, v in (response_headers or {}).items()},
            messages=deque(maxlen=self.max_messages),
        )
        with self._lock:
            self._connections[conn.id] = conn
            while len(self._connections) > self.max_connections:
                evicted_id, _ = self._connections.popitem(last=False)
                logger.debug("ws capture: evicted oldest connection", connection_id=evicted_id)
        logger.info("ws capture: connection opened", connection_id=conn.id, url=url, source=source)
        return conn

    def close_connection(self, connection_id: str) -> None:
        with self._lock:
            conn = self._connections.get(connection_id)
            if conn is not None and conn.closed_at is None:
                conn.closed_at = time.time()

    def get(self, connection_id: str) -> Optional[WsConnection]:
        with self._lock:
            return self._connections.get(connection_id)

    def list_connections(self) -> List[WsConnection]:
        """Newest first."""
        with self._lock:
            return list(reversed(self._connections.values()))

    def find_by_url(self, url: str, source: Optional[str] = None) -> List[WsConnection]:
        """Connections whose handshake host+path match ``url`` (query ignored),
        newest first. ``url`` may use http(s):// or ws(s):// schemes."""
        target = urlparse(_to_http_url(url))
        matches = []
        for conn in self.list_connections():
            parsed = urlparse(conn.url)
            if parsed.netloc.lower() != target.netloc.lower():
                continue
            if (parsed.path or "/") != (target.path or "/"):
                continue
            if source is not None and conn.source != source:
                continue
            matches.append(conn)
        return matches

    def clear(self) -> None:
        with self._lock:
            self._connections.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._connections)

    # -- messages ------------------------------------------------------------

    def add_message(
        self,
        connection: WsConnection,
        direction: str,
        opcode: str,
        payload: bytes,
        length: Optional[int] = None,
    ) -> WsMessage:
        """Append one message. ``payload`` may already be a truncated prefix;
        ``length`` is then the real size."""
        real_length = len(payload) if length is None else length
        kept = payload[: self.max_message_bytes]
        message = WsMessage(
            index=0,
            direction=direction,
            opcode=opcode,
            data=encode_payload(opcode, kept),
            length=real_length,
            truncated=real_length > len(kept),
        )
        with self._lock:
            message.index = connection.next_index
            connection.next_index += 1
            if len(connection.messages) == connection.messages.maxlen:
                connection.dropped += 1
            connection.messages.append(message)
        return message


def _to_http_url(url: str) -> str:
    if url.startswith("wss://"):
        return "https://" + url[len("wss://"):]
    if url.startswith("ws://"):
        return "http://" + url[len("ws://"):]
    return url


def to_http_url(url: str) -> str:
    """Public alias: map ws:// / wss:// to http:// / https:// (others unchanged)."""
    return _to_http_url(url)


# -- active store (read by agents, which have no SessionStore handle) ----------

_ACTIVE_CAPTURE: Optional[WebSocketCaptureStore] = None
_ACTIVE_SETTINGS: Any = None


def register_active(capture: Optional[WebSocketCaptureStore], settings: Any = None) -> None:
    """Called by the proxy at construction so the WS injection agent can read
    captured messages and re-check scope against the live ProxySettings."""
    global _ACTIVE_CAPTURE, _ACTIVE_SETTINGS
    _ACTIVE_CAPTURE = capture
    _ACTIVE_SETTINGS = settings


def get_active_capture() -> Optional[WebSocketCaptureStore]:
    return _ACTIVE_CAPTURE


def get_active_settings() -> Any:
    return _ACTIVE_SETTINGS
