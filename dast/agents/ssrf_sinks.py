"""
What a server-side fetch can reach, once the server is known (or suspected) to fetch.

The modules here do not care HOW the URL gets to the server. They receive ``fetch``, a
coroutine that makes the server fetch one URL and returns the answer the scanner sees:
the SSRF agent passes one that injects the URL into a parameter, the upstream probe one
that returns it from a backend the scanner controls.

  - ``read_local_file``         ``file://`` reads, proven by the file's own content, or
                                suggested by a stable difference between a file that
                                exists and one that does not
  - ``compare_loopback_ports``  open and closed ports of the server's loopback, told
                                apart by its answers
  - ``metadata_structure``      shape of a cloud metadata document

Read-only: two world-readable files that hold no secret, and one GET per port.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Awaitable, Callable, List, Optional, Tuple

if TYPE_CHECKING:
    import httpx

Fetch = Callable[[str], Awaitable[Optional["httpx.Response"]]]

# Not a URL and not a file: an answer that also comes back for this proves nothing.
NOT_A_URL = "dast-not-a-url"

# ── file:// ────────────────────────────────────────────────────────────────

_PASSWD_RE = re.compile(r"root:[^:\s]{0,120}:0:0:[^:\n]{0,120}:[^:\n]{1,120}:/")
_WIN_INI_MARKERS = ("; for 16-bit app support", "[fonts]", "[extensions]", "[mci extensions]", "[files]", "[mail]")
# The file inside a JSON or SOAP envelope that carries bytes as base64.
_ENCODED_STARTS = tuple(
    (name, base64.b64encode(start)[:len(start) // 3 * 4].decode())
    for name, start in (("passwd", b"root:x:0:0:root:/root"), ("win.ini", b"; for 16-bit app support")))

_UNIX_FILE = "file:///etc/passwd"
_WINDOWS_FILE = "file:///C:/Windows/win.ini"
# Other spellings of the same file, for a filter that compares the text of the scheme.
_ALTERNATIVES = ("file:/etc/passwd", "FILE:///etc/passwd", "file://localhost/etc/passwd",
                 "file:/C:/Windows/win.ini", "FILE:///C:/Windows/win.ini")
_MISSING_FILES = {
    _UNIX_FILE: "file:///etc/dast-no-such-file",
    _WINDOWS_FILE: "file:///C:/Windows/dast-no-such-file.ini",
}


@dataclass
class LocalFileRead:
    url: str
    proven: bool            # the content came back; otherwise only "exists / does not" was seen
    file: str               # "passwd" | "win.ini"
    snippet: str
    response: "httpx.Response"
    control: Optional["httpx.Response"] = None


def local_file_in(text: str) -> Optional[Tuple[str, str]]:
    """(file name, the line that identifies it) when ``text`` holds one of the two files."""
    if not text:
        return None
    match = _PASSWD_RE.search(text)
    if match:
        return "passwd", match.group(0)
    lowered = text.lower()
    found = [marker for marker in _WIN_INI_MARKERS if marker in lowered]
    if len(found) >= 2:
        return "win.ini", " ".join(found)
    for name, start in _ENCODED_STARTS:
        if start in text:
            return name, f"{start}… (base64)"
    return None


def _shape(response: "httpx.Response", *urls: str) -> Tuple[int, str]:
    """An answer without what changes between two identical requests, or repeats the URL."""
    text = (response.text or "")[:4000]
    for url in urls:
        text = text.replace(url, "")
        for part in re.split(r"[/:]+", url):
            if len(part) > 3:
                text = text.replace(part, "")
    text = re.sub(r"\b[0-9a-fA-F-]{16,}\b|\d+", "", text)
    return response.status_code, re.sub(r"\s+", " ", text).strip()


async def read_local_file(fetch: Fetch, baseline_text: Optional[str],
                          spellings: bool = True) -> Optional[LocalFileRead]:
    """Make the server open a local file.

    ``baseline_text`` is the answer to the unmodified request; a page that already
    shows the file proves nothing. ``spellings`` also tries other ways to write the URL."""
    if local_file_in(baseline_text or ""):
        return None
    answers = {}
    for url in (_UNIX_FILE, _WINDOWS_FILE, *(_ALTERNATIVES if spellings else ())):
        response = await fetch(url)
        if response is None:
            continue
        found = local_file_in(response.text)
        if found is not None:
            control = await fetch(_MISSING_FILES[_UNIX_FILE if found[0] == "passwd" else _WINDOWS_FILE])
            if control is None or local_file_in(control.text):
                return None
            return LocalFileRead(url, True, found[0], found[1], response, control)
        answers[url] = response

    for url, missing_url in _MISSING_FILES.items():
        if url not in answers:
            continue
        missing = await fetch(missing_url)
        if missing is None or _shape(missing, missing_url) == _shape(answers[url], url):
            continue
        again, missing_again = await fetch(url), await fetch(missing_url)
        if again is None or missing_again is None:
            continue
        if _shape(again, url) == _shape(answers[url], url) \
                and _shape(missing_again, missing_url) == _shape(missing, missing_url):
            name = "passwd" if url == _UNIX_FILE else "win.ini"
            return LocalFileRead(url, False, name, "", answers[url], missing)
    return None


# ── loopback ports ─────────────────────────────────────────────────────────

_REFUSED_RE = re.compile(
    r"connection refused|actively refused|ECONNREFUSED|unable to connect to the remote server|"
    r"failed to connect to|couldn'?t connect to|failed to establish a new connection", re.IGNORECASE)
# The same in a system that writes its messages in another language.
_REFUSED_CODE_RE = re.compile(r"\b(?:Errno (?:61|111)|WinError 10061|10061)\b")
# A client that refuses a port by itself (Chrome's ERR_UNSAFE_PORT, a "disallowed port"
# error) answers with a stable page that is NOT connection-refused, so it reads as a port
# that is open when nothing listens. Treat such an answer as no answer at all.
_CLIENT_BLOCK_RE = re.compile(
    r"ERR_UNSAFE_PORT|unsafe port|disallowed port|port number .*disallowed|"
    r"port \d+ (?:is )?(?:not allowed|disallowed|blocked)|blocked for security", re.IGNORECASE)

# Every HTTP library of the browser family refuses a list of ports by itself (22, 25, 135,
# 389, ...), which looks like a difference made by the port. None of those is used here.
_CLOSED_PORTS = (4, 6)
_COMMON_PORTS = (80, 443, 8080, 5985, 445, 3389)
# An application may allow only the web ports by number, without any connection.
_WEB_PORTS = frozenset({80, 443, 8080})


@dataclass
class LoopbackPorts:
    refused: bool                       # the answer for a closed port says the connection was refused
    refusal: str                        # the words that say so
    answering: List[int] = field(default_factory=list)
    closed_response: Optional["httpx.Response"] = None
    open_response: Optional["httpx.Response"] = None

    @property
    def proven(self) -> bool:
        return self.refused

    @property
    def summary(self) -> str:
        parts = []
        if self.refused:
            parts.append(f"for a closed port of 127.0.0.1 the answer says {self.refusal!r}, which appears neither "
                         "in the original answer nor for a value that is not a URL")
        if self.answering:
            ports = ", ".join(str(port) for port in self.answering)
            parts.append(f"port(s) {ports} answer differently from closed ports, twice in a row")
        return "; ".join(parts)


def _refusal(text: Optional[str]) -> str:
    """The words of ``text`` that say a connection was refused, or ""."""
    match = _REFUSED_RE.search(text or "") or _REFUSED_CODE_RE.search(text or "")
    return match.group(0) if match else ""


def _port_url(port: int) -> str:
    return f"{'https' if port == 443 else 'http'}://127.0.0.1:{port}/"


async def compare_loopback_ports(fetch: Fetch, baseline_text: Optional[str]) -> Optional[LoopbackPorts]:
    """Tell open from closed ports of the server's own loopback by its answers."""
    closed = [await fetch(_port_url(port)) for port in _CLOSED_PORTS]
    if any(response is None for response in closed):
        return None
    closed_shapes = {_shape(response, _port_url(port)) for response, port in zip(closed, _CLOSED_PORTS)}
    if len(closed_shapes) != 1:
        return None     # answers vary by themselves: nothing can be compared
    (closed_shape,) = closed_shapes

    refusals = [_refusal(response.text) for response in closed]
    refused = all(refusals) and not _refusal(baseline_text)
    if refused:
        control = await fetch(NOT_A_URL)
        refused = control is not None and not _refusal(control.text)

    answering: List[int] = []
    open_response = None
    for port in _COMMON_PORTS:
        url = _port_url(port)
        response = await fetch(url)
        if response is None or _shape(response, url) == closed_shape:
            continue
        if _CLIENT_BLOCK_RE.search(response.text or ""):
            continue    # the client blocked the port itself; nothing is listening
        again = await fetch(url)
        if again is not None and _shape(again, url) == _shape(response, url):
            answering.append(port)
            open_response = open_response or response

    if not refused and not set(answering) - _WEB_PORTS:
        return None
    return LoopbackPorts(refused=refused, refusal=refusals[0] if refused else "",
                         answering=answering, closed_response=closed[0], open_response=open_response)


# ── cloud metadata ─────────────────────────────────────────────────────────

# Structural shapes of real cloud-metadata documents. A payload URL
# echoed back, a docs page or an error never carries these key/line SETS, so a
# match that is absent from the baseline proves the server fetched metadata.
_META_JSON_SHAPES = (
    ("aws_iam_credentials", ("AccessKeyId", "SecretAccessKey", "Token")),
    ("aws_identity_document", ("accountId", "instanceId", "region")),
    ("azure_instance_metadata", ("azEnvironment", "vmId", "subscriptionId")),
)
_META_INDEX_SHAPES = (
    ("aws_metadata_index", {"ami-id", "instance-id", "instance-type", "local-ipv4",
                            "hostname", "placement/", "security-groups", "iam/"}, 3),
    ("gcp_metadata_index", {"instance/", "project/", "oslogin/"}, 2),
    ("alibaba_metadata_index", {"instance-id", "region-id", "zone-id", "image-id",
                                "vpc-id", "private-ipv4"}, 3),
)
# The metadata service answered, and asked for the header a plain fetch does not send.
_META_REFUSALS = (
    ("azure_metadata_header_required", re.compile(r"Required metadata header not specified", re.IGNORECASE)),
    ("gcp_metadata_header_required", re.compile(r"Missing Metadata-Flavor:\s*Google header", re.IGNORECASE)),
)


def metadata_structure(text: str) -> Optional[str]:
    """Name of the cloud-metadata document shape in ``text``, or None."""
    if not text:
        return None
    for label, keys in _META_JSON_SHAPES:
        if all(re.search(rf'"{re.escape(k)}"\s*:', text) for k in keys):
            return label
    lines = {ln.strip() for ln in text.splitlines() if ln.strip()}
    for label, names, need in _META_INDEX_SHAPES:
        if len(lines & names) >= need:
            return label
    for label, pattern in _META_REFUSALS:
        if pattern.search(text):
            return label
    return None
