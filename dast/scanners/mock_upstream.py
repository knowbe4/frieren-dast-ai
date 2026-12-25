"""
A backend the scanner controls: it answers the target, and the answer can be changed.

The collaborator only records that the target called. This server also decides what the
target receives, which is what a flaw in how the target treats its backend's answers needs:
point the target at it (``dast/discovery/backend_selector.py`` finds where), then choose the
URL that its "answer" carries.

The answer is written by a protocol responder. Two are built in, a JSON document and a SOAP
envelope that answers the operation that was called; both put the URL in every field an
application is likely to read. ``register_protocol`` adds one for a product with its own
format. ``Plan.steps`` changes the answer after a number of requests or seconds.

Reach: it listens on loopback, so only a target on this machine can call it. For any other
target set ``OOB_RESPONDER_HOST`` to the address the target can reach, and
``OOB_RESPONDER_BIND`` (and ``OOB_RESPONDER_PORT``) to where it should listen.

It is not a way to send a target to a third party: the URL of a plan is this server's own,
``file://``, or an internal address, and anything else is refused.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import secrets
import time
from dataclasses import dataclass, field, replace
from typing import Dict, List, Optional, Protocol, Set
from urllib.parse import parse_qsl, urlsplit
from xml.sax.saxutils import escape, quoteattr

from dast.utils.logger import get_logger

logger = get_logger(__name__)

_MAX_HEAD_BYTES = 32 * 1024
_MAX_BODY_BYTES = 256 * 1024
_MAX_RECORDED = 200
_READ_TIMEOUT_S = 5.0
_STAGE_PREFIX = "/stage/"

# Where applications read "the URL to fetch next" from.
URL_FIELDS = (
    "url", "uri", "href", "link", "location", "src", "endpoint", "downloadUrl", "download_url", "DownloadUrl",
    "DownloadURL", "downloadUri", "fileUrl", "file_url", "FileUrl", "contentUrl", "content_url", "ContentUrl",
    "packageUrl", "PackageUrl", "blobUrl", "BlobUrl", "signedUrl", "signed_url", "imageUrl", "image_url",
    "redirectUrl", "redirect_url", "Url", "URL", "Uri", "Location",
)


@dataclass
class UpstreamRequest:
    """One request (or connection) the target made to this server."""

    method: str
    path: str
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    at: float = field(default_factory=time.time)
    tls: bool = False       # a TLS handshake: the target connected, and expects HTTPS

    @property
    def summary(self) -> str:
        return "TLS handshake" if self.tls else f"{self.method} {self.path}"


@dataclass
class Reply:
    status: int = 200
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""


@dataclass(frozen=True)
class Step:
    """A URL that replaces the plan's once enough requests or seconds have passed."""

    url: str
    after_requests: int = 0
    after_seconds: float = 0.0


@dataclass(frozen=True)
class Plan:
    """What the server answers from now on."""

    url: str = ""                       # the URL placed in the answer
    redirect: bool = False              # send it as a 302 instead of in the document
    fields: Dict[str, str] = field(default_factory=dict)    # extra fields of the document
    body: Optional[str] = None          # a whole answer; "{{url}}" stands for the URL
    content_type: str = "application/json"
    status: int = 200
    steps: tuple = ()


class ProtocolResponder(Protocol):
    """Writes the answer for one backend protocol."""

    name: str

    def matches(self, request: UpstreamRequest) -> bool: ...

    def respond(self, request: UpstreamRequest, url: str, fields: Dict[str, str]) -> Reply: ...


class JsonResponder:
    """A document with the URL in every usual field, at the top level and one level down."""

    name = "json"

    def matches(self, request: UpstreamRequest) -> bool:
        return True

    def respond(self, request: UpstreamRequest, url: str, fields: Dict[str, str]) -> Reply:
        document: Dict[str, object] = {name: url for name in URL_FIELDS} if url else {}
        # What the target asked for by name comes back: an identifier it may compare.
        document.update(dict(parse_qsl(urlsplit(request.path).query)))
        document.update({"status": "ok", "success": True, **fields})
        flat = dict(document)
        document.update({"data": flat, "result": flat, "items": [flat]})
        return Reply(200, {"content-type": "application/json"}, json.dumps(document).encode())


class SoapResponder:
    """The ``<Operation>Response`` envelope of whatever operation was called."""

    name = "soap"
    _BODY_RE = re.compile(r"<(?:[\w.-]+:)?Body\b[^>]*>\s*<(?:[\w.-]+:)?(?P<operation>[\w.-]+)(?P<attributes>[^>]*)>")
    _NAMESPACE_RE = re.compile(r"xmlns(?::[\w.-]+)?=[\"']([^\"']+)[\"']")

    def matches(self, request: UpstreamRequest) -> bool:
        kind = request.headers.get("content-type", "").lower()
        return "soapaction" in request.headers or "soap+xml" in kind \
            or ("xml" in kind and "envelope" in request.body[:2000].lower())

    def respond(self, request: UpstreamRequest, url: str, fields: Dict[str, str]) -> Reply:
        called = self._BODY_RE.search(request.body)
        action = request.headers.get("soapaction", "").strip("\"' ")
        operation = called.group("operation") if called else re.split(r"[/#:]", action)[-1] or "Operation"
        if not re.fullmatch(r"[A-Za-z_][\w.-]{0,100}", operation):
            operation = "Operation"
        namespace = self._NAMESPACE_RE.search(called.group("attributes")) if called else None
        values = {name: url for name in URL_FIELDS} if url else {}
        values.update(fields)
        inner = "".join(f"<{name}>{escape(value)}</{name}>" for name, value in values.items()
                        if re.fullmatch(r"[A-Za-z_][\w.-]{0,100}", name))
        version = "http://www.w3.org/2003/05/soap-envelope" if "soap+xml" in request.headers.get("content-type", "") \
            else "http://schemas.xmlsoap.org/soap/envelope/"
        body = (f'<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="{version}"><soap:Body>'
                f"<{operation}Response xmlns={quoteattr(namespace.group(1) if namespace else 'http://tempuri.org/')}>"
                f"<{operation}Result>{inner}</{operation}Result></{operation}Response></soap:Body></soap:Envelope>")
        kind = "application/soap+xml" if version.endswith("soap-envelope") else "text/xml"
        return Reply(200, {"content-type": f"{kind}; charset=utf-8"}, body.encode())


_protocols: List[ProtocolResponder] = [SoapResponder(), JsonResponder()]


def register_protocol(responder: ProtocolResponder) -> None:
    """Add a responder for a product's own protocol. The last one registered is asked first."""
    _protocols.insert(0, responder)


def unregister_protocol(responder: ProtocolResponder) -> None:
    if responder in _protocols:
        _protocols.remove(responder)


def allowed_url(url: str, own_authority: str) -> bool:
    """Only this server, a local file or an internal address: never a third party."""
    if not url:
        return True
    lowered = url.strip().lower()
    if lowered.startswith("file:"):
        return True
    if not lowered.startswith(("http://", "https://")):
        return "//" not in lowered     # a plain value, not an address
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").rstrip(".")
    except ValueError:
        return False
    if parts.netloc == own_authority or host == "localhost" or host.endswith((".localhost", ".internal")):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return not address.is_global and not address.is_multicast


class MockUpstream:
    """The server. ``async with MockUpstream() as upstream: upstream.plan = Plan(url=...)``."""

    def __init__(self, host: Optional[str] = None, bind: Optional[str] = None, port: Optional[int] = None) -> None:
        from dast.config import settings

        self.host = host or settings.oob_responder_host or "127.0.0.1"
        self._bind = bind or settings.oob_responder_bind or "127.0.0.1"
        self._requested_port = settings.oob_responder_port if port is None else port
        self.port = 0
        self.requests: List[UpstreamRequest] = []
        self.stages: Dict[str, List[UpstreamRequest]] = {}
        self._plan = Plan()
        self._plan_since = time.monotonic()
        self._plan_requests = 0
        self._server: Optional[asyncio.AbstractServer] = None
        self._open: Set[asyncio.StreamWriter] = set()

    # ── what the scanner uses ────────────────────────────────────────────────

    @property
    def authority(self) -> str:
        return f"{self.host}:{self.port}"

    @property
    def url(self) -> str:
        return f"http://{self.authority}/"

    @property
    def plan(self) -> Plan:
        return self._plan

    @plan.setter
    def plan(self, plan: Plan) -> None:
        for url in (plan.url, *(step.url for step in plan.steps)):
            if not allowed_url(url, self.authority):
                raise ValueError(f"the responder does not send a target to a third party: {url[:120]}")
        self._plan, self._plan_since, self._plan_requests = plan, time.monotonic(), 0

    def new_stage(self) -> tuple[str, str]:
        """(token, URL on this server): a request for that URL is proof it was followed."""
        token = secrets.token_hex(8)
        self.stages[token] = []
        return token, f"http://{self.authority}{_STAGE_PREFIX}{token}"

    async def wait_for(self, condition, seconds: float) -> bool:
        """True as soon as ``condition()`` holds, False after ``seconds``."""
        deadline = time.monotonic() + seconds
        while not condition():
            if time.monotonic() >= deadline:
                return False
            await asyncio.sleep(0.05)
        return True

    # ── lifecycle ────────────────────────────────────────────────────────────

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, host=self._bind, port=self._requested_port)
        self.port = self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        server, self._server = self._server, None
        if server is not None:
            server.close()
            for writer in list(self._open):
                writer.close()
            await server.wait_closed()

    async def __aenter__(self) -> "MockUpstream":
        await self.start()
        return self

    async def __aexit__(self, *_) -> None:
        await self.stop()

    # ── answering ────────────────────────────────────────────────────────────

    def _current(self) -> Plan:
        plan = self._plan
        elapsed = time.monotonic() - self._plan_since
        for step in plan.steps:
            if self._plan_requests > step.after_requests and elapsed >= step.after_seconds:
                plan = replace(plan, url=step.url)
        return plan

    def _answer(self, request: UpstreamRequest) -> Reply:
        path = urlsplit(request.path).path
        if path.startswith(_STAGE_PREFIX):
            token = path[len(_STAGE_PREFIX):].split("/", 1)[0]
            if token in self.stages:
                self.stages[token].append(request)
            return Reply(200, {"content-type": "text/plain"}, f"dast-stage-{token}".encode())
        self._plan_requests += 1
        plan = self._current()
        if plan.redirect:
            return Reply(302, {"location": plan.url})
        if plan.body is not None:
            return Reply(plan.status, {"content-type": plan.content_type}, plan.body.replace("{{url}}", plan.url).encode())
        responder = next(protocol for protocol in _protocols if protocol.matches(request))
        reply = responder.respond(request, plan.url, plan.fields)
        return replace(reply, status=plan.status) if plan.status != 200 else reply

    async def _read(self, reader: asyncio.StreamReader) -> Optional[UpstreamRequest]:
        first = await reader.read(1)
        if not first:
            return None
        if first == b"\x16":
            return UpstreamRequest("", "", tls=True)
        head = first + await reader.readuntil(b"\r\n\r\n")
        line, _, rest = head.decode("latin-1").partition("\r\n")
        parts = line.split()
        if len(parts) < 2:
            return None
        headers = {name.strip().lower(): value.strip() for name, _, value in
                   (row.partition(":") for row in rest.split("\r\n") if ":" in row)}
        body = b""
        if "chunked" in headers.get("transfer-encoding", "").lower():
            while size := int((await reader.readline()).split(b";")[0].strip() or b"0", 16):
                if len(body) + size > _MAX_BODY_BYTES:
                    break
                body += await reader.readexactly(size)
                await reader.readline()
        else:
            length = headers.get("content-length", "0")
            if length.isdigit() and int(length):
                body = await reader.readexactly(min(int(length), _MAX_BODY_BYTES))
        target = parts[1]
        if not target.startswith("/"):
            split = urlsplit(target)
            target = (split.path or "/") + (f"?{split.query}" if split.query else "")
        return UpstreamRequest(parts[0].upper(), target, headers, body.decode("utf-8", "replace"))

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._open.add(writer)
        try:
            request = await asyncio.wait_for(self._read(reader), _READ_TIMEOUT_S)
            if request is None:
                return
            if len(self.requests) < _MAX_RECORDED:
                self.requests.append(request)
            if request.tls:
                return
            reply = self._answer(request)
            headers = {**reply.headers, "content-length": str(len(reply.body)), "connection": "close"}
            head = "".join(f"{name}: {re.sub(r'[\r\n]', '', str(value))}\r\n" for name, value in headers.items())
            writer.write(f"HTTP/1.1 {reply.status} Answer\r\n{head}\r\n".encode("latin-1", "replace")
                         + (b"" if request.method == "HEAD" else reply.body))
            await writer.drain()
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError,
                ConnectionError, ValueError) as exc:
            logger.debug("mock upstream: request not answered", error=str(exc))
        finally:
            self._open.discard(writer)
            writer.close()
