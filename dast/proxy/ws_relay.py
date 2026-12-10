"""
WebSocket relay for the MITM proxy.

Before this module the proxy forwarded every request through httpx and stripped
``Upgrade`` as a hop-by-hop header, so a browser's WebSocket handshake never
upgraded and no frame ever crossed the proxy. Now ``ProxyServer`` hands any
``GET`` carrying ``Upgrade: websocket`` to ``relay_websocket()``, which:

  1. re-sends the handshake to the origin over a raw socket (TLS for https/wss),
     dropping ``Sec-WebSocket-Extensions`` so frames stay uncompressed and
     readable (the server then simply does not negotiate permessage-deflate);
  2. records the handshake as a normal HTTP history entry (status 101), so the
     passive ``websocket-observer`` plugin and the CSWSH agent see it;
  3. writes the origin's response head back to the browser and, on 101, pumps
     frames in both directions. Frame bytes are forwarded UNCHANGED (masking
     included) — the relay only parses headers to know frame boundaries and
     reassembles data messages for the bounded ``WebSocketCaptureStore``.

Frames are captured only for in-scope, non-hidden handshakes; out-of-scope
sockets are still relayed (never break the operator's browsing) but recorded as
``out-of-scope`` entries without frame capture, mirroring plain HTTP.
"""

from __future__ import annotations

import asyncio
import ssl
import time
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from dast.proxy.ws_capture import (
    OPCODE_NAMES,
    WebSocketCaptureStore,
    WsConnection,
)
from dast.utils.logger import get_logger

logger = get_logger(__name__)

_CONNECT_TIMEOUT_S = 10.0
_HANDSHAKE_TIMEOUT_S = 15.0
_BODY_IDLE_TIMEOUT_S = 15.0
_MAX_HEAD_BYTES = 64 * 1024
_CHUNK = 64 * 1024

# Never forwarded upstream on the handshake: proxy hop headers, our internal
# tags, and the compression extension (keeps captured frames readable).
_DROP_UPSTREAM = frozenset({
    "proxy-connection", "proxy-authorization", "keep-alive",
    "sec-websocket-extensions", "x-dast-source", "x-dast-crawler", "x-dast-payload",
})

_SOURCE_HEADER = "x-dast-source"
_CRAWLER_HEADER = "x-dast-crawler"


def is_websocket_upgrade(method: str, headers: Dict[str, str]) -> bool:
    """True for an RFC 6455 opening handshake (headers are lowercased)."""
    if (method or "").upper() != "GET":
        return False
    if (headers.get("upgrade") or "").strip().lower() != "websocket":
        return False
    connection_tokens = {t.strip().lower() for t in (headers.get("connection") or "").split(",")}
    return "upgrade" in connection_tokens


def build_upstream_handshake(url: str, headers: Dict[str, str]) -> bytes:
    """Serialise the browser's handshake for the origin (origin-form target)."""
    parsed = urlparse(url)
    target = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
    lines = [f"GET {target} HTTP/1.1", f"Host: {parsed.netloc}"]
    for name, value in headers.items():
        lowered = name.lower()
        if lowered == "host" or lowered in _DROP_UPSTREAM:
            continue
        lines.append(f"{name}: {value}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", errors="replace")


def parse_response_head(head: bytes) -> Optional[Tuple[int, str, List[Tuple[str, str]]]]:
    """Parse ``HTTP/1.1 101 Switching Protocols\\r\\n...`` -> (status, reason, pairs)."""
    try:
        text = head.decode("latin-1")
    except UnicodeDecodeError:
        return None
    lines = text.split("\r\n")
    status_parts = lines[0].split(" ", 2) if lines else []
    if len(status_parts) < 2 or not status_parts[0].startswith("HTTP/1."):
        return None
    try:
        status = int(status_parts[1])
    except ValueError:
        return None
    reason = status_parts[2] if len(status_parts) > 2 else ""
    pairs: List[Tuple[str, str]] = []
    for line in lines[1:]:
        if ":" in line:
            name, _, value = line.partition(":")
            pairs.append((name.strip(), value.strip()))
    return status, reason, pairs


def _unmask(data: bytes, mask: bytes, offset: int) -> bytes:
    if not mask:
        return data
    return bytes(b ^ mask[(offset + i) & 3] for i, b in enumerate(data))


async def _open_upstream(
    host: str, port: int, use_tls: bool,
) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    ssl_ctx = None
    if use_tls:
        # Same trust posture as the httpx forwarder (verify=False): the proxy is
        # a testing MITM and must reach self-signed lab targets.
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE
        ssl_ctx.set_alpn_protocols(["http/1.1"])
    return await asyncio.wait_for(
        asyncio.open_connection(host, port, ssl=ssl_ctx,
                                server_hostname=host if use_tls else None),
        timeout=_CONNECT_TIMEOUT_S,
    )


class _MessageAssembler:
    """Reassembles fragmented data frames into messages for one direction."""

    def __init__(self, capture: WebSocketCaptureStore, connection: WsConnection,
                 direction: str) -> None:
        self._capture = capture
        self._connection = connection
        self._direction = direction
        self._opcode: Optional[str] = None
        self._buffer = bytearray()
        self._length = 0

    def frame(self, fin: bool, opcode: int, payload: bytes, length: int) -> None:
        if opcode >= 0x8:
            # Control frames may interleave with a fragmented message. Close is
            # recorded (its code/reason is useful evidence); ping/pong are noise.
            if opcode == 0x8:
                self._capture.add_message(self._connection, self._direction, "close",
                                          payload, length)
            return
        if opcode in (0x1, 0x2):
            self._opcode = OPCODE_NAMES[opcode]
            self._buffer = bytearray()
            self._length = 0
        elif self._opcode is None:
            return  # continuation without a start frame — ignore
        room = self._capture.max_message_bytes - len(self._buffer)
        if room > 0:
            self._buffer.extend(payload[:room])
        self._length += length
        if fin:
            self._capture.add_message(self._connection, self._direction, self._opcode,
                                      bytes(self._buffer), self._length)
            self._opcode = None
            self._buffer = bytearray()
            self._length = 0


async def pump_frames(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    assembler: Optional[_MessageAssembler],
    capture_limit: int,
) -> None:
    """Forward frames reader -> writer byte-for-byte, feeding the assembler
    with the (unmasked, capped) payload of each frame. Returns on EOF/error."""
    try:
        while True:
            head = await reader.readexactly(2)
            fin = bool(head[0] & 0x80)
            opcode = head[0] & 0x0F
            masked = bool(head[1] & 0x80)
            length = head[1] & 0x7F
            extended = b""
            if length == 126:
                extended = await reader.readexactly(2)
                length = int.from_bytes(extended, "big")
            elif length == 127:
                extended = await reader.readexactly(8)
                length = int.from_bytes(extended, "big")
            mask = await reader.readexactly(4) if masked else b""
            writer.write(head + extended + mask)

            kept = bytearray()
            offset = 0
            while offset < length:
                chunk = await reader.read(min(_CHUNK, length - offset))
                if not chunk:
                    raise asyncio.IncompleteReadError(bytes(kept), length - offset)
                writer.write(chunk)
                await writer.drain()
                if assembler is not None and len(kept) < capture_limit:
                    portion = chunk[: capture_limit - len(kept)]
                    kept.extend(_unmask(portion, mask, offset))
                offset += len(chunk)
            await writer.drain()
            if assembler is not None:
                try:
                    assembler.frame(fin, opcode, bytes(kept), length)
                except Exception as exc:  # noqa: BLE001 — capture must never break relay
                    logger.warning("ws relay: capture failed", error=str(exc))
    except (asyncio.IncompleteReadError, ConnectionError, OSError):
        pass
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001
        logger.warning("ws relay: pump error", error=str(exc))
    finally:
        try:
            if writer.can_write_eof():
                writer.write_eof()
            else:
                writer.close()
        except Exception as exc:  # noqa: BLE001 — half-close is best-effort
            logger.debug("ws relay: half-close failed", error=str(exc))


async def _pipe_raw(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                    length: Optional[int] = None) -> None:
    """Copy a non-101 response body: exactly ``length`` bytes when the origin
    declared a Content-Length, else until EOF. A refused handshake is usually
    answered on a keep-alive connection, so waiting for EOF would park this
    task (and both sockets) until the origin's idle timeout — bounded here by
    ``_BODY_IDLE_TIMEOUT_S`` of silence."""
    remaining = length
    try:
        while remaining is None or remaining > 0:
            want = _CHUNK if remaining is None else min(_CHUNK, remaining)
            data = await asyncio.wait_for(reader.read(want), timeout=_BODY_IDLE_TIMEOUT_S)
            if not data:
                break
            if remaining is not None:
                remaining -= len(data)
            writer.write(data)
            await writer.drain()
    except asyncio.TimeoutError:
        logger.debug("ws relay: raw pipe idle — closing")
    except (ConnectionError, OSError) as exc:
        logger.debug("ws relay: raw pipe closed", error=str(exc))


def _declared_length(status: int, response_headers: Dict[str, str]) -> Optional[int]:
    """Body length to read for a non-101 response: 0 for a status that cannot
    carry a body (204, 304) regardless of headers, otherwise the Content-Length
    of a non-chunked response, or None (read until EOF)."""
    if status in (204, 304):
        return 0
    if "chunked" in (response_headers.get("transfer-encoding") or "").lower():
        return None
    try:
        return max(0, int(response_headers.get("content-length", "")))
    except ValueError:
        return None


async def relay_websocket(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    url: str,
    headers: Dict[str, str],
    *,
    store: Any,
    settings: Any = None,
    capture: Optional[WebSocketCaptureStore] = None,
    refuse_upstream: Optional[Callable[[asyncio.StreamWriter, Any], Awaitable[bool]]] = None,
) -> Optional[WsConnection]:
    """Relay one WebSocket connection. ``url`` is the absolute http(s) URL of
    the handshake; ``headers`` are the browser's lowercased request headers.
    ``refuse_upstream(client_writer, upstream_peername)``, when given, runs right
    after the upstream connect and before any byte is sent; if it returns True
    (it has answered the client) the upstream socket is closed unused.
    Returns the capture connection (None when frames were not captured)."""
    parsed = urlparse(url)
    use_tls = parsed.scheme in ("https", "wss")
    host = parsed.hostname or ""
    port = parsed.port or (443 if use_tls else 80)
    path = parsed.path or "/"

    hidden = bool(settings and settings.is_hidden(path))
    out_of_scope = bool(settings and not settings.is_in_scope(url))
    dast_source = headers.get(_SOURCE_HEADER)
    is_crawler = headers.get(_CRAWLER_HEADER) is not None

    entry_id: Optional[str] = None
    if store is not None and not hidden:
        if out_of_scope:
            entry_id = store.new_entry("GET", url, dict(headers), None,
                                       source="out-of-scope", origin=dast_source)
        else:
            source = "crawler" if is_crawler else (dast_source or "proxy")
            entry_id = store.new_entry("GET", url, dict(headers), None, source=source)

    start = time.time()

    def _complete_as_bad_gateway(status: int = 502) -> None:
        # Every failed handshake must close its history entry — otherwise it
        # stays "pending" in the history forever.
        if entry_id and store is not None:
            store.complete_entry(entry_id, status=status, response_headers={},
                                 response_body=b"", duration_ms=(time.time() - start) * 1000)

    try:
        upstream_reader, upstream_writer = await _open_upstream(host, port, use_tls)
    except Exception as exc:  # noqa: BLE001
        logger.warning("ws relay: upstream connect failed", url=url, error=str(exc))
        await _write_bad_gateway(client_writer)
        _complete_as_bad_gateway()
        return None

    if refuse_upstream is not None and await refuse_upstream(
            client_writer, upstream_writer.get_extra_info("peername")):
        upstream_writer.close()
        _complete_as_bad_gateway(403)
        return None

    connection: Optional[WsConnection] = None
    try:
        try:
            upstream_writer.write(build_upstream_handshake(url, headers))
            await upstream_writer.drain()
            head = await asyncio.wait_for(
                upstream_reader.readuntil(b"\r\n\r\n"), timeout=_HANDSHAKE_TIMEOUT_S)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError,
                asyncio.TimeoutError, ConnectionError, OSError) as exc:
            logger.warning("ws relay: no handshake response", url=url, error=str(exc))
            await _write_bad_gateway(client_writer)
            _complete_as_bad_gateway()
            return None
        parsed_head = parse_response_head(head[:-4])
        if parsed_head is None:
            logger.warning("ws relay: malformed handshake response", url=url)
            await _write_bad_gateway(client_writer)
            _complete_as_bad_gateway()
            return None
        status, _reason, pairs = parsed_head
        response_headers = {name.lower(): value for name, value in pairs}
        duration_ms = (time.time() - start) * 1000

        # Complete the history entry BEFORE touching the client socket: the head
        # and duration are already known, complete_entry sends nothing on the
        # wire, so ordering relative to the browser write is unaffected — but a
        # browser that hangs up during the write then still leaves a completed
        # entry instead of one stuck "pending".
        if entry_id and store is not None:
            store.complete_entry(entry_id, status=status, response_headers=response_headers,
                                 response_body=b"", duration_ms=duration_ms)

        # Browser first: it must see the 101 before any server frame.
        client_writer.write(head)
        await client_writer.drain()

        logger.info("ws relay: handshake", url=url, status=status,
                    captured=capture is not None and not hidden and not out_of_scope)

        if status != 101:
            await _pipe_raw(upstream_reader, client_writer, _declared_length(status, response_headers))
            return None

        capture_frames = capture is not None and not hidden and not out_of_scope
        client_assembler = server_assembler = None
        limit = 0
        if capture_frames:
            connection = capture.open_connection(
                url, headers, source=("crawler" if is_crawler else (dast_source or "proxy")),
                entry_id=entry_id, response_headers=response_headers)
            client_assembler = _MessageAssembler(capture, connection, "client")
            server_assembler = _MessageAssembler(capture, connection, "server")
            limit = capture.max_message_bytes

        await asyncio.gather(
            pump_frames(client_reader, upstream_writer, client_assembler, limit),
            pump_frames(upstream_reader, client_writer, server_assembler, limit),
            return_exceptions=True,
        )
        return connection
    finally:
        if connection is not None and capture is not None:
            capture.close_connection(connection.id)
        try:
            upstream_writer.close()
            await upstream_writer.wait_closed()
        except Exception as exc:  # noqa: BLE001 — close is best-effort
            logger.debug("ws relay: upstream close failed", error=str(exc))


async def _write_bad_gateway(writer: asyncio.StreamWriter) -> None:
    try:
        writer.write(b"HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
        await writer.drain()
    except (ConnectionError, OSError) as exc:
        logger.debug("ws relay: could not write 502", error=str(exc))
