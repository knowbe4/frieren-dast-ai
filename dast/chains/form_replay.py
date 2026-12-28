"""
Stateful multi-step form workflow replay engine.

Automates the human workflow required to test stateful forms (CSRF-protected
pages, chunked/pre-step file uploads, double-URL-encoded ASP.NET form bodies,
multipart forms, and JSON form endpoints):

  1. Reconstruct baseline submission from a captured ``ProxyEntry`` (or explicit URL/body)
  2. Auto-detect wire body encoding: ``url-encoded``, ``double-url-encoded``,
     ``multipart``, ``json``, or ``raw``
  3. Optionally fetch the hosting form page (``GET form_url``) to harvest rotated
     cookies and fresh CSRF / anti-forgery / ViewState tokens
  4. Optionally re-execute an upstream file-upload pre-step discovered via
     ``TrafficGraph`` or response-value correlation and bind fresh ``tmpname`` /
     upload IDs into the submit parameters
  5. Apply caller parameter/query/header mutations, validate every step against
     scope and ``payload_safety``, re-encode in the exact wire encoding layer,
     and return response + differential evidence + proxy ``entry_id``s.
"""

from __future__ import annotations

import html
import json
import re
import uuid
from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple
from urllib.parse import (
    parse_qsl, quote, unquote, unquote_plus, urlencode, urljoin, urlparse, urlunparse,
)

from dast.triage import payload_safety
from dast.utils.logger import get_logger
from dast.utils.placeholders import looks_like_placeholder

logger = get_logger(__name__)

# Async sender signature:
#   sender(method, url, headers, body_bytes) -> (status, resp_headers, resp_text, entry_id)
ReplaySender = Callable[
    [str, str, Dict[str, str], Optional[bytes]],
    Awaitable[Tuple[int, Dict[str, str], str, Optional[str]]],
]

SUPPORTED_ENCODINGS = ("auto", "url-encoded", "double-url-encoded", "json", "multipart", "raw")

# Fields worth refreshing when the page has a field of the SAME name. Too broad to receive
# another field's token: it also matches ``platform_token``, ``reset_token`` or a payment nonce.
_CSRF_NAME_RE = re.compile(
    r"(?:csrf|xsrf|__requestverificationtoken|authenticity_token|"
    r"__viewstate|__viewstategenerator|__eventvalidation|"
    r"composetoken|form_token|_token|antiforgery|nonce)",
    re.IGNORECASE,
)

# Names that only ever hold the page's CSRF token, so one can be filled from another.
_CSRF_TOKEN_NAME_RE = re.compile(
    r"csrf|xsrf|requestverificationtoken|authenticity_token|antiforgery|"
    r"(?<![a-z0-9])(?:form_token|composetoken)|(?:^|[\[.])_token\]?$",
    re.IGNORECASE,
)

# ``csrf-param`` and ``_csrf_header`` name the field or header to use; they are not the token.
_CSRF_HELPER_RE = re.compile(r"[-_](?:param(?:eter)?|header)(?:[-_]?name)?$", re.IGNORECASE)

_CSRF_HEADER_NAMES = frozenset({
    "x-csrf-token",
    "x-xsrf-token",
    "x-csrftoken",
    "csrf-token",
    "xsrf-token",
    "requestverificationtoken",
})

_CSRF_COOKIE_RE = re.compile(r"(?:xsrf-token|csrftoken|_csrf|antiforgery)", re.IGNORECASE)

_DOUBLE_EQ_RE = re.compile(r"%3[dD]")
_INPUT_TAG_RE = re.compile(r"<input\b([^>]*)>", re.IGNORECASE | re.DOTALL)
_META_TAG_RE = re.compile(r"<meta\b([^>]*)>", re.IGNORECASE | re.DOTALL)
_FORM_TAG_RE = re.compile(r"<form\b([^>]*)>", re.IGNORECASE | re.DOTALL)
_ATTR_RE = re.compile(
    r"""([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))"""
)
_BOUNDARY_RE = re.compile(r'boundary=(?:"([^"]+)"|([^\s;]+))', re.IGNORECASE)
_CD_NAME_RE = re.compile(r'\bname="([^"]*)"', re.IGNORECASE)
_CD_FILENAME_RE = re.compile(r'\bfilename="([^"]*)"', re.IGNORECASE)

# Headers that say who is asking. Organisation and tenant headers are left out on purpose: they
# are often what an authorization test is about.
_IDENTITY_HEADER_RE = re.compile(
    r"auth|api[-_]?key|access[-_]?key|session|token|jwt|user[-_]?(?:id|name|email)|remote[-_]?user|"
    r"^(?:x[-_])?(?:forwarded[-_])?user$",
    re.IGNORECASE,
)
_CREDENTIAL_PARAMS = frozenset({"accesstoken", "idtoken", "authtoken", "apikey", "jwt", "sessionid"})

# What makes a captured request an upload (see ``_is_upload_request``).
_FILE_PART_RE = re.compile(rb"content-disposition:[^\r\n]*\bfilename\*?=", re.IGNORECASE)
_BINARY_TYPE_RE = re.compile(
    r"^(?:(?:image|audio|video|font)/|text/csv\b|application/(?:"
    r"octet-stream|offset\+octet-stream|pdf|csv|gzip|x-gzip|zip|x-zip|msword|"
    r"vnd\.ms-|vnd\.openxmlformats-officedocument|vnd\.oasis\.opendocument))",
    re.IGNORECASE,
)
_UPLOAD_HEADER_NAMES = frozenset({
    "content-range", "upload-offset", "upload-length", "tus-resumable", "x-file-name", "x-filename",
})
_UPLOAD_PATH_RE = re.compile(r"upload|chunk|attachment", re.IGNORECASE)
_UPLOAD_HANDLE_RE = re.compile(
    r"tmp_?name|temp_?(?:path|name|id|file)|file_?(?:id|key|name|token|path)|"
    r"upload_?(?:id|key|token)|blob|attachment|chunk",
    re.IGNORECASE,
)

# History sources that are the application's own traffic. Their bodies are not checked for
# destructive payloads: an ordinary "please reboot the server" ticket would be refused. Anything
# else (an imported report, an earlier probe) can hold a live payload and is checked.
_APP_TRAFFIC_SOURCES = frozenset({"proxy", "browse", "browser", "crawler"})
_MAX_DECODE_PASSES = 3

_MIN_REFLECTION_LEN = 4
_MAX_REFLECTIONS = 6
_REFLECTION_CTX_CHARS = 80


@dataclass
class MultipartPart:
    """One preserved part of a ``multipart/form-data`` request body."""

    name: str
    content: bytes
    filename: Optional[str] = None
    content_type: Optional[str] = None
    extra_headers: List[Tuple[str, str]] = field(default_factory=list)


@dataclass
class ParsedBody:
    """Decoded view of a form submission body coupled with lossless context."""

    encoding: str
    params: List[Tuple[str, str]] = field(default_factory=list)
    json_data: Optional[Any] = None
    multipart_parts: List[MultipartPart] = field(default_factory=list)
    multipart_boundary: str = ""
    raw_bytes: bytes = b""

    def param_dict(self) -> Dict[str, str]:
        return {k: v for k, v in self.params}


@dataclass
class UploadBinding:
    """Mapping from an upstream upload response field into a submit parameter."""

    upload_entry_id: Optional[str]
    upload_method: str
    upload_url: str
    upload_headers: Dict[str, str]
    upload_body: Optional[bytes]
    field_to_param: List[Tuple[str, str]]  # [(response_json_path, submit_param_name)]
    source: str = ""  # history source of the upload request


@dataclass
class ReplayStepRecord:
    """Telemetry and proxy grounding for one HTTP request in the replay sequence."""

    step: str
    method: str
    url: str
    status: int
    entry_id: Optional[str] = None
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "step": self.step,
            "method": self.method,
            "url": self.url,
            "status": self.status,
        }
        if self.entry_id:
            out["entry_id"] = self.entry_id
        if self.note:
            out["note"] = self.note
        return out


# ── HTML & cookie helpers ────────────────────────────────────────────────────

def _parse_attrs(attr_text: str) -> Dict[str, str]:
    attrs: Dict[str, str] = {}
    for match in _ATTR_RE.finditer(attr_text):
        key = match.group(1).lower()
        val = match.group(2) if match.group(2) is not None else (
            match.group(3) if match.group(3) is not None else (match.group(4) or "")
        )
        attrs[key] = html.unescape(val)
    return attrs


def _is_csrf_token_name(name: str) -> bool:
    return bool(_CSRF_TOKEN_NAME_RE.search(name)) and not _CSRF_HELPER_RE.search(name)


def extract_csrf_tokens(
    body_text: str,
    response_headers: Optional[Dict[str, str]] = None,
    cookies: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Extract candidate CSRF/hidden form tokens from HTML, JSON, headers, and cookies.

    Returns ``{"inputs": {name: val}, "meta": {name: val}, "headers": {h: val},
    "primary_token": Optional[str]}``.
    """
    inputs: Dict[str, str] = {}
    meta: Dict[str, str] = {}
    hdr_tokens: Dict[str, str] = {}

    if response_headers:
        for k, v in response_headers.items():
            if k.lower() in _CSRF_HEADER_NAMES and v:
                hdr_tokens[k.lower()] = str(v).strip()

    if body_text:
        for match in _INPUT_TAG_RE.finditer(body_text):
            attrs = _parse_attrs(match.group(1))
            name = attrs.get("name", "").strip()
            if not name:
                continue
            itype = attrs.get("type", "text").lower()
            if itype == "hidden" or _CSRF_NAME_RE.search(name):
                if "value" in attrs:
                    inputs[name] = attrs["value"]

        for match in _META_TAG_RE.finditer(body_text):
            attrs = _parse_attrs(match.group(1))
            name = attrs.get("name", "").strip()
            content = attrs.get("content", "")
            if name and content and _CSRF_NAME_RE.search(name):
                meta[name] = content

        stripped = body_text.lstrip()
        if stripped.startswith("{"):
            try:
                obj = json.loads(stripped)
                if isinstance(obj, dict):
                    for k, v in _flatten_json_scalars(obj).items():
                        leaf = k.rsplit(".", 1)[-1]
                        if _CSRF_NAME_RE.search(leaf) and isinstance(v, str) and v:
                            inputs.setdefault(leaf, v)
            except Exception:
                pass

    primary: Optional[str] = None
    for v in hdr_tokens.values():
        primary = v
        break
    for source in (meta, inputs):
        if not primary:
            primary = next((v for k, v in source.items() if v and _is_csrf_token_name(k)), None)
    if not primary and cookies:
        for cname, cval in cookies.items():
            if _CSRF_COOKIE_RE.search(cname) and cval:
                primary = unquote(cval)
                break

    return {
        "inputs": inputs,
        "meta": meta,
        "headers": hdr_tokens,
        "primary_token": primary,
    }


def _harvest_set_cookies(headers: Dict[str, str]) -> Dict[str, str]:
    """Parse Set-Cookie header(s) into ``{name: value}``."""
    jar: Dict[str, str] = {}
    for k, raw in (headers or {}).items():
        if k.lower() != "set-cookie" or not raw:
            continue
        parts = re.split(r",\s*(?=[A-Za-z0-9!#$%&'*+\-.^_`|~]+=)", str(raw))
        for part in parts:
            sc = SimpleCookie()
            try:
                sc.load(part)
                for cname, morsel in sc.items():
                    jar[cname] = morsel.value
            except Exception:
                first = part.split(";", 1)[0].strip()
                if "=" in first:
                    cname, _, cval = first.partition("=")
                    jar[cname.strip()] = cval.strip()
    return jar


# ── Body encoding detection, parsing & serialization ─────────────────────────

def _extract_boundary(content_type: str, raw_bytes: bytes) -> str:
    m = _BOUNDARY_RE.search(content_type or "")
    if m:
        return (m.group(1) or m.group(2) or "").strip()
    if raw_bytes.startswith(b"--"):
        first_line = raw_bytes.splitlines()[0].decode("latin-1", errors="replace").strip()
        if len(first_line) > 2:
            return first_line[2:]
    return ""


def detect_body_encoding(body: Optional[bytes], content_type: str = "") -> str:
    """Auto-detect wire encoding of a request body."""
    raw = body or b""
    ct = (content_type or "").lower()

    if "multipart/form-data" in ct or (raw.startswith(b"--") and b"Content-Disposition:" in raw):
        if _extract_boundary(content_type, raw):
            return "multipart"

    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        if "json" in ct:
            return "json"
        if "x-www-form-urlencoded" in ct:
            return "url-encoded"
        return "raw"

    looks_json = text.startswith(("{", "["))
    if looks_json:
        try:
            if isinstance(json.loads(text), (dict, list)):
                return "json"
        except Exception:
            pass

    # Double-URL-encoded form body: on the wire, '=' and '&' are encoded as '%3D'
    # and '%26' (no raw '=' separator), and one unquote pass reveals key=value pairs.
    if "=" not in text and _DOUBLE_EQ_RE.search(text):
        unquoted = unquote(text)
        pairs = parse_qsl(unquoted, keep_blank_values=True)
        if pairs and any(k.strip() for k, _ in pairs):
            return "double-url-encoded"

    # Broken JSON can hold a "=" too; reading it as a form would rewrite it into nonsense.
    if "x-www-form-urlencoded" in ct or (
        "=" in text and not looks_json and not text.startswith("<")
    ):
        pairs = parse_qsl(text, keep_blank_values=True)
        if pairs and any(k.strip() for k, _ in pairs):
            return "url-encoded"

    return "raw"


def _parse_multipart(raw: bytes, boundary: str) -> List[MultipartPart]:
    delim = f"--{boundary}".encode("latin-1")
    chunks = raw.split(delim)
    parts: List[MultipartPart] = []
    for chunk in chunks[1:]:
        stripped = chunk.lstrip(b"\r\n")
        if stripped.startswith(b"--") or not chunk.strip():
            continue
        if chunk.startswith(b"\r\n"):
            chunk = chunk[2:]
        elif chunk.startswith(b"\n"):
            chunk = chunk[1:]
        if chunk.endswith(b"\r\n"):
            chunk = chunk[:-2]
        elif chunk.endswith(b"\n"):
            chunk = chunk[:-1]

        sep = b"\r\n\r\n" if b"\r\n\r\n" in chunk else b"\n\n"
        if sep not in chunk:
            continue
        hdr_blob, content = chunk.split(sep, 1)
        hdr_text = hdr_blob.decode("utf-8", errors="replace")
        disp = ""
        part_ct: Optional[str] = None
        extras: List[Tuple[str, str]] = []
        for line in hdr_text.splitlines():
            if ":" not in line:
                continue
            hk, _, hv = line.partition(":")
            hk_clean = hk.strip()
            hv_clean = hv.strip()
            if hk_clean.lower() == "content-disposition":
                disp = hv_clean
            elif hk_clean.lower() == "content-type":
                part_ct = hv_clean
            else:
                extras.append((hk_clean, hv_clean))
        nm = _CD_NAME_RE.search(disp)
        if not nm:
            continue
        fn = _CD_FILENAME_RE.search(disp)
        parts.append(
            MultipartPart(
                name=nm.group(1),
                content=content,
                filename=fn.group(1) if fn else None,
                content_type=part_ct,
                extra_headers=extras,
            )
        )
    return parts


def _serialize_multipart(parts: List[MultipartPart], boundary: str) -> Tuple[bytes, str]:
    active_boundary = boundary or f"----FrierenReplay{uuid.uuid4().hex[:16]}"
    b_bytes = active_boundary.encode("latin-1")
    # Ensure boundary never collides with a mutated payload.
    while any(b_bytes in p.content for p in parts):
        active_boundary = f"----FrierenReplay{uuid.uuid4().hex[:16]}"
        b_bytes = active_boundary.encode("latin-1")

    buf = bytearray()
    for part in parts:
        buf.extend(b"--" + b_bytes + b"\r\n")
        if part.filename is not None:
            cd = f'Content-Disposition: form-data; name="{part.name}"; filename="{part.filename}"\r\n'
        else:
            cd = f'Content-Disposition: form-data; name="{part.name}"\r\n'
        buf.extend(cd.encode("utf-8"))
        if part.content_type:
            buf.extend(f"Content-Type: {part.content_type}\r\n".encode("utf-8"))
        for hk, hv in part.extra_headers:
            buf.extend(f"{hk}: {hv}\r\n".encode("utf-8"))
        buf.extend(b"\r\n")
        buf.extend(part.content)
        buf.extend(b"\r\n")
    buf.extend(b"--" + b_bytes + b"--\r\n")
    return bytes(buf), f"multipart/form-data; boundary={active_boundary}"


def _flatten_json_scalars(obj: Any, prefix: str = "", *, lists: bool = False) -> Dict[str, Any]:
    """Scalars of ``obj`` keyed by dotted path. Lists are walked only when ``lists`` is set."""
    out: Dict[str, Any] = {}
    if isinstance(obj, dict):
        items = [(str(k), v) for k, v in obj.items()]
    elif lists and isinstance(obj, list):
        items = [(str(i), v) for i, v in enumerate(obj)]
    else:
        return out
    for k, v in items:
        path = f"{prefix}.{k}" if prefix else k
        if isinstance(v, (dict, list)):
            out.update(_flatten_json_scalars(v, path, lists=lists))
        elif isinstance(v, (str, int, float)):
            out[path] = v
    return out


def _list_index(items: List[Any], segment: str, key: str) -> int:
    if not (segment.isascii() and segment.isdigit()) or int(segment) >= len(items):
        raise ValueError(
            f"JSON path {key!r}: {segment!r} is not an existing index of a list with "
            f"{len(items)} item(s); use a path such as '0.name'"
        )
    return int(segment)


def _set_json_field(obj: Any, key: str, value: Any) -> None:
    """Set a dotted path. A list segment must be an existing index, else ``ValueError``."""
    segments = key.split(".")
    cur: Any = obj
    for i, seg in enumerate(segments):
        last = i == len(segments) - 1
        if isinstance(cur, list):
            idx = _list_index(cur, seg, key)
            if last:
                cur[idx] = value
                return
            if not isinstance(cur[idx], (dict, list)):
                raise ValueError(f"JSON path {key!r}: item {seg!r} is a plain value, not an object")
            cur = cur[idx]
            continue
        rest = ".".join(segments[i:])
        if last or rest in cur:  # a key may itself contain dots
            cur[rest] = value
            return
        if not isinstance(cur.get(seg), (dict, list)):
            cur[seg] = {}
        cur = cur[seg]


def parse_encoded_body(
    body: Optional[bytes],
    content_type: str = "",
    encoding_hint: str = "auto",
) -> ParsedBody:
    """Parse ``body`` according to ``encoding_hint`` (or auto-detected encoding)."""
    raw = body or b""
    enc = detect_body_encoding(raw, content_type) if encoding_hint == "auto" else encoding_hint

    if enc == "multipart":
        boundary = _extract_boundary(content_type, raw)
        parts = _parse_multipart(raw, boundary) if boundary else []
        params = [
            (p.name, p.content.decode("utf-8", errors="replace"))
            for p in parts if p.filename is None
        ]
        return ParsedBody(
            encoding="multipart",
            params=params,
            multipart_parts=parts,
            multipart_boundary=boundary,
            raw_bytes=raw,
        )

    text = raw.decode("utf-8", errors="replace")
    if enc == "json":
        try:
            data = json.loads(text) if text.strip() else {}
        except Exception:
            data = {}
        if not isinstance(data, (dict, list)):
            data = {}
        # A batch body has nothing but its items, so its paths start with the index ("0.role").
        flat = _flatten_json_scalars(data, lists=isinstance(data, list))
        params = [(k, str(v)) for k, v in flat.items()]
        return ParsedBody(encoding="json", params=params, json_data=data, raw_bytes=raw)

    if enc == "double-url-encoded":
        decoded_once = unquote(text)
        params = parse_qsl(decoded_once, keep_blank_values=True)
        return ParsedBody(encoding="double-url-encoded", params=params, raw_bytes=raw)

    if enc == "url-encoded":
        params = parse_qsl(text, keep_blank_values=True)
        return ParsedBody(encoding="url-encoded", params=params, raw_bytes=raw)

    return ParsedBody(encoding="raw", params=[], raw_bytes=raw)


def _apply_pair_updates(
    pairs: List[Tuple[str, str]],
    updates: Dict[str, str],
) -> List[Tuple[str, str]]:
    """Update existing keys in-place (collapsing duplicate keys when updated) and append new keys."""
    if not updates:
        return list(pairs)
    remaining = dict(updates)
    out: List[Tuple[str, str]] = []
    replaced: set[str] = set()
    for k, v in pairs:
        if k in remaining:
            if k not in replaced:
                out.append((k, str(remaining[k])))
                replaced.add(k)
        else:
            out.append((k, v))
    for k, v in remaining.items():
        if k not in replaced:
            out.append((k, str(v)))
    return out


def _json_loses_data_as_form(value: Any) -> bool:
    """True when a list, null or empty object has no equivalent among form fields."""
    if isinstance(value, dict):
        return not value or any(_json_loses_data_as_form(v) for v in value.values())
    return value is None or isinstance(value, list)


def _refuse_lossy_conversion(parsed: ParsedBody, target: str, updates: Dict[str, str]) -> None:
    """Raise ``ValueError`` when ``parsed`` cannot be written as ``target`` without losing data."""
    has_body = bool(parsed.raw_bytes.strip())
    if target == "raw":
        if has_body and updates:
            raise ValueError(
                "the baseline body is not a form or JSON body that fields can be set in, so the "
                "mutations would replace it. Pass the whole changed payload as 'body', or use "
                "send_request."
            )
        return
    if parsed.encoding == target or not has_body:
        return
    if parsed.encoding == "raw":
        raise ValueError(
            f"the baseline body could not be parsed, so it cannot be converted to {target}. "
            "Pass the whole payload as 'body', or use send_request."
        )
    if parsed.encoding == "json" and parsed.json_data and _json_loses_data_as_form(parsed.json_data):
        raise ValueError(
            f"the JSON baseline has lists, nulls or empty objects that {target} cannot carry; "
            "use encoding='auto', or pass the converted payload as 'body'."
        )
    if any(p.filename is not None for p in parsed.multipart_parts):
        raise ValueError(
            f"the multipart baseline carries a file that {target} cannot carry; use "
            "encoding='auto', or pass the converted payload as 'body'."
        )
    if target == "json":
        names = [k for k, _ in parsed.params if k not in updates]
        repeated = sorted({n for n in names if names.count(n) > 1})
        if repeated:
            raise ValueError(
                f"the baseline repeats field(s) {repeated}, which a JSON object cannot carry; use "
                "encoding='auto', or pass the converted payload as 'body'."
            )


def serialize_encoded_body(
    parsed: ParsedBody,
    updates: Dict[str, str],
    target_encoding: Optional[str] = None,
    upload_file: Optional[Dict[str, Any]] = None,
) -> Tuple[bytes, Optional[str]]:
    """Apply ``updates`` (and optional ``upload_file``) and serialize back to wire bytes.

    Returns ``(body_bytes, updated_content_type_or_None)``. Raises ``ValueError`` when the
    result would lose part of the baseline body.
    """
    enc = target_encoding if (target_encoding and target_encoding != "auto") else parsed.encoding
    _refuse_lossy_conversion(parsed, enc, updates)
    if enc == "raw" and updates:
        enc = "url-encoded"
    base_params = parsed.params
    if parsed.encoding == "json" and enc != "json":  # a form writes true/false, not True/False
        base_params = [
            (k, json.dumps(v) if isinstance(v, bool) else str(v))
            for k, v in _flatten_json_scalars(parsed.json_data).items()
        ]

    if enc == "multipart":
        parts = [
            MultipartPart(
                name=p.name,
                content=p.content,
                filename=p.filename,
                content_type=p.content_type,
                extra_headers=list(p.extra_headers),
            )
            for p in parsed.multipart_parts
        ]
        # Convert from non-multipart baseline if caller forced multipart.
        if not parts and base_params:
            parts = [MultipartPart(name=k, content=v.encode("utf-8")) for k, v in base_params]

        applied: set[str] = set()
        for part in parts:
            if part.filename is None and part.name in updates:
                part.content = str(updates[part.name]).encode("utf-8")
                applied.add(part.name)
        for k, v in updates.items():
            if k not in applied:
                # Avoid clobbering a file part unless explicitly targeted as text when no file override exists
                file_match = next((p for p in parts if p.name == k and p.filename is not None), None)
                if file_match is not None and not upload_file:
                    file_match.content = str(v).encode("utf-8")
                else:
                    parts.append(MultipartPart(name=k, content=str(v).encode("utf-8")))

        if upload_file:
            uf_field = str(upload_file.get("field") or "file")
            uf_name = str(upload_file.get("filename") or "upload.txt")
            uf_ct = str(upload_file.get("content_type") or "application/octet-stream")
            raw_content = upload_file.get("content", "")
            uf_bytes = (
                raw_content if isinstance(raw_content, bytes)
                else str(raw_content).encode("utf-8")
            )
            existing_file = next((p for p in parts if p.name == uf_field), None)
            if existing_file is not None:
                existing_file.filename = uf_name
                existing_file.content_type = uf_ct
                existing_file.content = uf_bytes
            else:
                parts.append(
                    MultipartPart(
                        name=uf_field,
                        filename=uf_name,
                        content_type=uf_ct,
                        content=uf_bytes,
                    )
                )
        return _serialize_multipart(parts, parsed.multipart_boundary)

    if enc == "json":
        base_obj: Any = (
            json.loads(json.dumps(parsed.json_data))
            if isinstance(parsed.json_data, (dict, list))
            else dict(parsed.params)
        )
        for k, v in updates.items():
            _set_json_field(base_obj, k, v)
        return json.dumps(base_obj).encode("utf-8"), "application/json"

    new_pairs = _apply_pair_updates(base_params, updates)

    if enc == "double-url-encoded":
        inner = urlencode(new_pairs, doseq=True, quote_via=quote)
        outer = quote(inner, safe="")
        return outer.encode("utf-8"), "application/x-www-form-urlencoded"

    if enc == "url-encoded":
        encoded = urlencode(new_pairs, doseq=True)
        return encoded.encode("utf-8"), "application/x-www-form-urlencoded"

    return parsed.raw_bytes, None


# ── History & TrafficGraph workflow discovery ────────────────────────────────

def _header_get(headers: Dict[str, str], name: str) -> str:
    want = name.lower()
    for k, v in (headers or {}).items():
        if k.lower() == want:
            return str(v)
    return ""


def discover_form_url(
    store: Any,
    baseline_entry: Optional[Any],
    submit_url: str,
    submit_param_names: List[str],
    is_in_scope: Optional[Callable[[str], bool]] = None,
) -> Optional[str]:
    """Infer the ``GET`` page URL that minted the form's CSRF/hidden fields.

    A page outside ``is_in_scope`` is passed over, so a form reached from another site is still
    replayed with the page found in history.
    """
    if baseline_entry is not None:
        ref = _header_get(getattr(baseline_entry, "request_headers", {}) or {}, "referer").strip()
        if ref and urlparse(ref).scheme in ("http", "https"):
            if is_in_scope is None or is_in_scope(ref):
                return ref

    if store is None or not hasattr(store, "entries_newest_first"):
        return None

    parsed_submit = urlparse(submit_url)
    submit_host = parsed_submit.netloc
    submit_path = parsed_submit.path or "/"
    csrf_fields = {p for p in submit_param_names if _CSRF_NAME_RE.search(p)}

    fallback_html_url: Optional[str] = None
    for entry in store.entries_newest_first():
        if getattr(entry, "method", "").upper() != "GET":
            continue
        if getattr(entry, "host", "") != submit_host:
            continue
        if getattr(entry, "source", "") in ("agent", "scanner", "out-of-scope", "imported"):
            continue
        resp_body = getattr(entry, "response_body", None)
        if not resp_body:
            continue
        if is_in_scope is not None and not is_in_scope(entry.url):
            continue
        ct = (getattr(entry, "content_type", "") or "").lower()
        if "html" not in ct and b"<form" not in resp_body[:8192].lower():
            continue
        text = resp_body[:65536].decode("utf-8", errors="replace")
        if "<form" not in text.lower() and not any(f in text for f in csrf_fields):
            continue

        # Strong match 1: form action resolves to submit_path.
        for fmatch in _FORM_TAG_RE.finditer(text):
            attrs = _parse_attrs(fmatch.group(1))
            action = attrs.get("action", "").strip()
            resolved_path = urlparse(urljoin(entry.url, action)).path if action else (entry.path or "/")
            if resolved_path == submit_path:
                return entry.url

        # Strong match 2: page embeds one of the submit request's CSRF input names.
        if csrf_fields:
            extracted = extract_csrf_tokens(text)
            if csrf_fields & (set(extracted["inputs"].keys()) | set(extracted["meta"].keys())):
                return entry.url

        if fallback_html_url is None:
            fallback_html_url = entry.url

    return fallback_html_url


def _is_upload_request(entry: Any, mappings: List[Tuple[str, str]]) -> bool:
    """True when ``entry`` itself is an upload, not just a request whose answer shares a value.

    Re-running a request has side effects, so a value in common is not enough: "send invitation"
    also returns a value the next form repeats. ``mappings`` are the (response field, submit
    parameter) pairs that matched.
    """
    body = getattr(entry, "request_body", None) or b""
    if not body:
        return False
    headers = getattr(entry, "request_headers", None) or {}
    ct = _header_get(headers, "content-type").strip()
    if "multipart/" in ct.lower() and _FILE_PART_RE.search(body):
        return True
    if _BINARY_TYPE_RE.search(ct) or any(k.lower() in _UPLOAD_HEADER_NAMES for k in headers):
        return True
    # A file sent as base64 inside JSON or a form leaves no trace in the request format, so it
    # takes two weaker signs together: the path and the name of the value that was reused.
    return (
        detect_body_encoding(body, ct) in ("json", "url-encoded", "double-url-encoded")
        and bool(_UPLOAD_PATH_RE.search(urlparse(entry.url).path))
        and any(_UPLOAD_HANDLE_RE.search(name) for pair in mappings for name in pair)
    )


def discover_upload_binding(
    store: Any,
    baseline_entry: Optional[Any],
    submit_url: str,
    submit_params: Dict[str, str],
    explicit_upload_entry_id: Optional[str] = None,
) -> Optional[UploadBinding]:
    """Discover a preceding upload POST/PUT whose JSON response fed a submit parameter.

    A discovered request must look like an upload; ``explicit_upload_entry_id`` skips that check.
    """
    if store is None:
        return None

    # 1. Explicit upload_entry_id provided by caller.
    if explicit_upload_entry_id and hasattr(store, "get_entry"):
        u_entry = store.get_entry(explicit_upload_entry_id)
        if u_entry is None:
            return None
        mappings = _match_json_response_to_params(getattr(u_entry, "response_body", None), submit_params)
        if not mappings:
            # Heuristic fallback: match common upload response keys to tmpname/file submit params.
            mappings = _heuristic_upload_mappings(getattr(u_entry, "response_body", None), submit_params)
        return UploadBinding(
            upload_entry_id=u_entry.id,
            upload_method=u_entry.method,
            upload_url=u_entry.url,
            upload_headers=dict(u_entry.request_headers or {}),
            upload_body=u_entry.request_body,
            field_to_param=mappings,
            source=getattr(u_entry, "source", ""),
        )

    if not submit_params or not hasattr(store, "entries_newest_first"):
        return None

    submit_host = urlparse(submit_url).netloc
    baseline_id = getattr(baseline_entry, "id", None)

    def _candidates() -> List[Any]:
        return [
            entry for entry in store.entries_newest_first()
            if entry.id != baseline_id
            and entry.url != submit_url
            and entry.method.upper() in ("POST", "PUT")
            and getattr(entry, "source", "") not in ("agent", "scanner", "out-of-scope", "imported")
        ]

    def _binding(entry: Any, mappings: List[Tuple[str, str]]) -> Optional[UploadBinding]:
        if not _is_upload_request(entry, mappings):
            logger.info("form_replay: not re-sending a request that is not an upload",
                        entry_id=entry.id, path=urlparse(entry.url).path)
            return None
        return UploadBinding(
            upload_entry_id=entry.id,
            upload_method=entry.method,
            upload_url=entry.url,
            upload_headers=dict(entry.request_headers or {}),
            upload_body=entry.request_body,
            field_to_param=mappings,
            source=getattr(entry, "source", ""),
        )

    # 2. Check TrafficGraph edges if available.
    de = getattr(store, "discovery_engine", None)
    tg = getattr(de, "_traffic_graph", None) if de is not None else None
    if tg is not None and hasattr(tg, "edges_for_url"):
        edges = tg.edges_for_url(submit_url) or []
        by_src: Dict[str, List[Tuple[str, str]]] = {}
        for edge in edges:
            if edge.target_param in submit_params:
                by_src.setdefault(edge.source_url, []).append((edge.source_field, edge.target_param))
        for src_url, pairs in by_src.items():
            for entry in _candidates():
                binding = _binding(entry, pairs) if entry.url == src_url else None
                if binding is not None:
                    return binding

    # 3. Direct value correlation across decoded submit params (catches double-URL-encoded
    # form submissions where TrafficGraph never saw the inner key=value pairs).
    for entry in _candidates():
        if entry.host != submit_host:
            continue
        mappings = _match_json_response_to_params(entry.response_body, submit_params)
        binding = _binding(entry, mappings) if mappings else None
        if binding is not None:
            return binding
    return None


def _match_json_response_to_params(
    response_body: Optional[bytes],
    submit_params: Dict[str, str],
) -> List[Tuple[str, str]]:
    if not response_body:
        return []
    try:
        data = json.loads(response_body[:65536].decode("utf-8", errors="replace"))
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    flat = _flatten_json_scalars(data)
    mappings: List[Tuple[str, str]] = []
    for json_path, val in flat.items():
        if isinstance(val, bool):
            continue
        sval = str(val)
        if len(sval) < 3 or len(sval) > 256:
            continue
        for p_name, p_val in submit_params.items():
            if _is_csrf_token_name(p_name):
                continue
            if p_val == sval:
                mappings.append((json_path, p_name))
    return mappings


def _heuristic_upload_mappings(
    response_body: Optional[bytes],
    submit_params: Dict[str, str],
) -> List[Tuple[str, str]]:
    if not response_body:
        return []
    try:
        data = json.loads(response_body[:65536].decode("utf-8", errors="replace"))
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    flat = _flatten_json_scalars(data)
    upload_key_re = re.compile(r"(?:tmpname|tmp_name|file_?id|upload_?id|blob_?id|temp_?path|key)", re.I)
    cand_json = [jp for jp in flat if upload_key_re.search(jp.rsplit(".", 1)[-1])]
    cand_param = [pn for pn in submit_params if upload_key_re.search(pn)]
    if len(cand_json) == 1 and len(cand_param) == 1:
        return [(cand_json[0], cand_param[0])]
    return []


# ── Safety, reflection & diff helpers ────────────────────────────────────────

def _check_safety(where: str, text: str) -> Optional[Dict[str, Any]]:
    if not text:
        return None
    if looks_like_placeholder(text):
        return {
            "ok": False,
            "error": (
                f"refused: placeholder value in {where} (e.g. '<UNKNOWN>'). "
                "Use real values from captured traffic or explicit test payloads."
            ),
        }
    return _refuse_destructive(where, text)


def _refuse_destructive(where: str, text: str) -> Optional[Dict[str, Any]]:
    verdict = payload_safety.classify(text)
    if verdict.is_destructive:
        return {
            "ok": False,
            "error": f"refused: destructive payload in {where} ({verdict.reason})",
            "safe_variant": verdict.safe_variant or "",
            "hint": "Re-send with safe_variant substituted; detection-only policy.",
        }
    return None


def _check_decoded(where: str, text: str) -> Optional[Dict[str, Any]]:
    """Destructive check on ``text`` as a server would decode it.

    ``classify`` undoes percent-encoding but keeps ``+``, which a form decoder reads as a space.
    """
    for _ in range(_MAX_DECODE_PASSES + 1):
        err = _refuse_destructive(where, text)
        decoded = unquote_plus(text)
        if err or decoded == text:
            return err
        text = decoded
    return None


def _check_decoded_body(where: str, body: bytes) -> Optional[Dict[str, Any]]:
    """``_check_decoded`` on a body and, for JSON, on each string and key (an escaped space is a space)."""
    text = body.decode("utf-8", errors="replace")
    err = _check_decoded(where, text)
    if err or not text.lstrip().startswith(("{", "[", '"')):
        return err
    try:
        pending: List[Any] = [json.loads(text)]
    except (ValueError, RecursionError):
        return None
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            err = _check_decoded(where, item)
            if err:
                return err
        elif isinstance(item, dict):
            pending.extend([*item.keys(), *item.values()])
        elif isinstance(item, list):
            pending.extend(item)
    return None


def _check_upload_file(upload_file: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    for key in ("filename", "content", "field", "content_type"):
        value = upload_file.get(key)
        if value is None:
            continue
        # Sent as str(value) when it is not text, so that is what is checked.
        text = value.decode("utf-8", errors="replace") if isinstance(value, bytes) else str(value)
        # "file" or "todo" is a valid field name, so only the payload is looked up as a placeholder.
        check = _check_safety if key in ("filename", "content") else _check_decoded
        err = check(f"upload_file['{key}']", text)
        if err:
            return err
    return None


def _detect_mutation_reflections(
    candidates: Dict[str, str],
    response_text: str,
) -> List[Dict[str, Any]]:
    reflections: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for name, val in candidates.items():
        sval = str(val or "")
        if len(sval) < _MIN_REFLECTION_LEN or sval in seen:
            continue
        seen.add(sval)
        raw_hit = sval in response_text
        esc = html.escape(sval, quote=True)
        esc_hit = esc != sval and esc in response_text
        if not raw_hit and not esc_hit:
            continue
        needle = sval if raw_hit else esc
        idx = response_text.find(needle)
        ctx = ""
        if idx >= 0:
            start = max(0, idx - _REFLECTION_CTX_CHARS)
            end = min(len(response_text), idx + len(needle) + _REFLECTION_CTX_CHARS)
            ctx = response_text[start:end]
        reflections.append({
            "parameter": name,
            "reflected_raw": raw_hit,
            "html_escaped_also_present": esc_hit,
            "context": ctx,
        })
        if len(reflections) >= _MAX_REFLECTIONS:
            break
    return reflections


def _build_diff_summary(
    baseline_status: Optional[int],
    baseline_body: Optional[bytes],
    replay_status: int,
    replay_text: str,
) -> Dict[str, Any]:
    base_text = (baseline_body or b"").decode("utf-8", errors="replace")
    base_len = len(base_text)
    rep_len = len(replay_text)
    summary: Dict[str, Any] = {
        "baseline_status": baseline_status,
        "replay_status": replay_status,
        "status_changed": (baseline_status is not None and baseline_status != replay_status),
        "baseline_length": base_len,
        "replay_length": rep_len,
        "length_delta": rep_len - base_len if baseline_body is not None else None,
    }
    if baseline_body is not None:
        base_lines = {ln.strip() for ln in base_text.splitlines() if ln.strip()}
        novel = [
            ln.strip()[:160]
            for ln in replay_text.splitlines()
            if ln.strip() and ln.strip() not in base_lines
        ]
        if novel:
            summary["novel_lines_sample"] = novel[:5]
    return summary


def _apply_query_mutations(url: str, query_mutations: Dict[str, str]) -> str:
    if not query_mutations:
        return url
    parsed = urlparse(url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    updated = _apply_pair_updates(pairs, query_mutations)
    new_query = urlencode(updated, doseq=True)
    return urlunparse(parsed._replace(query=new_query))


def _clean_replay_headers(
    raw_headers: Dict[str, str],
    cookie_jar: Dict[str, str],
    content_type_override: Optional[str] = None,
) -> Dict[str, str]:
    drop = {"content-length", "host", "transfer-encoding", "connection"}
    out: Dict[str, str] = {}
    for k, v in (raw_headers or {}).items():
        kl = k.lower()
        if kl in drop:
            continue
        if kl == "cookie":
            continue
        out[k] = str(v)
    if content_type_override:
        for k in list(out.keys()):
            if k.lower() == "content-type":
                del out[k]
        out["Content-Type"] = content_type_override
    if cookie_jar:
        out["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookie_jar.items())
    return out


# ── Replay as another session ────────────────────────────────────────────────

def _is_csrf_header(name: str) -> bool:
    return name.lower() in _CSRF_HEADER_NAMES or bool(_CSRF_TOKEN_NAME_RE.search(name))


def is_credential_header(name: str) -> bool:
    """True for a header that authenticates by itself (a CSRF or Cookie header does not)."""
    return (
        name.lower() != "cookie"
        and not _is_csrf_header(name)
        and bool(_IDENTITY_HEADER_RE.search(name))
    )


def _own_headers(identity_headers: Dict[str, str]) -> Dict[str, str]:
    """The session's headers to add. A saved Cookie header is a whole jar of its own, and the
    CSRF one only goes where the baseline had one."""
    return {
        k: str(v) for k, v in identity_headers.items()
        if v and k.lower() not in ("cookie", "x-requested-with") and not _is_csrf_header(k)
    }


def _headers_as_identity(
    baseline: Dict[str, str],
    identity_headers: Dict[str, str],
    cookie_jar: Dict[str, str],
    fresh_csrf: Dict[str, Any],
    dropped: set[str],
) -> Tuple[Dict[str, str], List[str]]:
    """Swap the baseline user's headers for the session's; return them and the CSRF ones kept.

    A CSRF header takes the page's fresh value, then the session's own, and is otherwise removed:
    the baseline user's token must never go out as somebody else.
    """
    own = _own_headers(identity_headers)
    own_names = {k.lower() for k in own}
    own_csrf = next(
        (unquote(v) for k, v in cookie_jar.items()
         if v and _is_csrf_token_name(k) and "antiforgery" not in k.lower()),
        None,
    ) or next((str(v) for k, v in identity_headers.items() if v and _is_csrf_header(k)), None)

    out: Dict[str, str] = {}
    csrf_kept: List[str] = []
    for name, value in baseline.items():
        lowered = name.lower()
        if lowered == "cookie" or lowered in own_names:
            continue
        if _is_csrf_header(name):
            token = fresh_csrf["headers"].get(lowered) or fresh_csrf["primary_token"] or own_csrf
            if token:
                out[name] = token
                csrf_kept.append(name)
            else:
                dropped.add(name)
        elif _IDENTITY_HEADER_RE.search(name):
            dropped.add(name)
        else:
            out[name] = value
    out.update(own)
    return out, csrf_kept


def _credential_params(url: str, body: Optional[ParsedBody], overridden: set[str]) -> List[str]:
    """Names of URL and body parameters that hold a credential and are not in ``overridden``."""
    pairs: List[Tuple[str, Any]] = list(parse_qsl(urlparse(url).query))
    if body is not None:
        pairs += (
            list(_flatten_json_scalars(body.json_data, lists=True).items())
            if body.encoding == "json" else body.params
        )
    found: List[str] = []
    for name, value in pairs:
        leaf = next((s for s in reversed(re.split(r"[.\[\]]", name)) if s), "")
        if value and name not in overridden and re.sub(r"[-_]", "", leaf.lower()) in _CREDENTIAL_PARAMS:
            found.append(name)
    return found


def _refuse_credential_params(where: str, names: List[str], way_out: str) -> Optional[Dict[str, Any]]:
    if not names:
        return None
    return {
        "ok": False,
        "error": (
            f"refused, nothing was sent: {where} carries the baseline user's credential in "
            f"{sorted(set(names))}, so the replay would not run as the chosen session. {way_out}"
        ),
    }


# ── Main orchestrator ────────────────────────────────────────────────────────

async def execute_form_replay(
    *,
    sender: ReplaySender,
    is_in_scope: Callable[[str], bool],
    store: Any = None,
    entry_id: Optional[str] = None,
    submit_url: Optional[str] = None,
    method: Optional[str] = None,
    baseline_headers: Optional[Dict[str, str]] = None,
    baseline_body: Optional[bytes] = None,
    mutations: Optional[Dict[str, str]] = None,
    query_mutations: Optional[Dict[str, str]] = None,
    header_mutations: Optional[Dict[str, str]] = None,
    form_url: Optional[str] = None,
    refresh_csrf: bool = True,
    upload_entry_id: Optional[str] = None,
    refresh_upload: Optional[bool] = None,
    upload_file: Optional[Dict[str, Any]] = None,
    encoding: str = "auto",
    initial_cookies: Optional[Dict[str, str]] = None,
    content_type: Optional[str] = None,
    identity_headers: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Execute a stateful form submission replay with parameter mutations.

    ``identity_headers`` runs every step as another user: the auth headers of that session, empty
    when it has only cookies (``initial_cookies``). The baseline's own cookies, credentials and
    CSRF headers are then left out. ``None`` replays as the baseline user.

    ``content_type`` replaces only the baseline Content-Type header; the other headers and
    the body stay.
    """
    if encoding not in SUPPORTED_ENCODINGS:
        return {
            "ok": False,
            "error": f"unsupported encoding {encoding!r}; expected one of {SUPPORTED_ENCODINGS}",
        }

    baseline_entry = None
    if entry_id:
        if store is None or not hasattr(store, "get_entry"):
            return {"ok": False, "error": "entry_id lookup requires an active proxy SessionStore"}
        baseline_entry = store.get_entry(entry_id)
        if baseline_entry is None:
            return {"ok": False, "error": f"entry_id {entry_id!r} not found in proxy history"}

    target_url = (submit_url or getattr(baseline_entry, "url", "") or "").strip()
    if not target_url:
        return {"ok": False, "error": "provide either 'entry_id' or 'submit_url'"}

    target_method = (method or getattr(baseline_entry, "method", "POST") or "POST").upper()
    base_headers = dict(
        baseline_headers
        if baseline_headers is not None
        else (getattr(baseline_entry, "request_headers", {}) or {})
    )
    if content_type:
        base_headers = {k: v for k, v in base_headers.items() if k.lower() != "content-type"}
        base_headers["Content-Type"] = content_type
    base_body: Optional[bytes] = (
        baseline_body
        if baseline_body is not None
        else getattr(baseline_entry, "request_body", None)
    )
    base_ct = _header_get(base_headers, "content-type") or getattr(baseline_entry, "content_type", "")
    base_status: Optional[int] = getattr(baseline_entry, "response_status", None)
    base_resp_body: Optional[bytes] = getattr(baseline_entry, "response_body", None)

    body_muts = {str(k): str(v) for k, v in (mutations or {}).items()}
    q_muts = {str(k): str(v) for k, v in (query_mutations or {}).items()}
    h_muts = {str(k): str(v) for k, v in (header_mutations or {}).items()}

    # 1. Payload-safety & placeholder checks BEFORE any network request.
    final_submit_url = _apply_query_mutations(target_url, q_muts)
    from_app = getattr(baseline_entry, "source", "") in _APP_TRAFFIC_SOURCES
    url_err = _check_safety("submit_url", final_submit_url)
    if not url_err and (submit_url or not from_app):
        url_err = _check_decoded("submit_url", final_submit_url)
    if not url_err and form_url:
        url_err = _check_safety("form_url", form_url) or _check_decoded("form_url", form_url)
    if not url_err and content_type:
        url_err = _check_safety("content_type", content_type)
    if url_err:
        return url_err
    if baseline_body is not None:
        err = (
            _check_safety("body", baseline_body.decode("utf-8", errors="replace"))
            or _check_decoded_body("body", baseline_body)
        )
        if err:
            return err
    for where, names in (("mutations", body_muts), ("query_mutations", q_muts),
                         ("header_mutations", h_muts)):
        for name in names:
            err = _check_decoded(f"{where} name '{name}'", name)
            if err:
                return err
    for k, v in body_muts.items():
        err = _check_safety(f"mutations['{k}']", v)
        if err:
            return err
    for k, v in q_muts.items():
        err = _check_safety(f"query_mutations['{k}']", v)
        if err:
            return err
    for k, v in h_muts.items():
        err = _check_safety(f"header_mutations['{k}']", v)
        if err:
            return err
    if upload_file:
        err = _check_upload_file(upload_file)
        if err:
            return err

    if not is_in_scope(final_submit_url):
        return {"ok": False, "error": "submit_url is out of scope", "url": final_submit_url}

    # 2. Parse baseline submit body & auto-detect encoding.
    detected_encoding = detect_body_encoding(base_body, base_ct)
    target_enc = detected_encoding if encoding == "auto" else encoding
    # Always read the body as what it is and only write it as ``encoding``. "raw" is the
    # exception: it means "send these bytes", so no field is read from it.
    parsed_body = parse_encoded_body(
        base_body,
        base_ct,
        encoding_hint="raw" if encoding == "raw" else detected_encoding,
    )
    baseline_params = parsed_body.param_dict()
    as_other_user = identity_headers is not None
    if as_other_user:
        err = _refuse_credential_params(
            "the baseline submission",
            _credential_params(target_url, None, set(q_muts)) + _credential_params(
                "", parse_encoded_body(base_body, base_ct), set(body_muts)),
            "Set each one to this session's value (or empty) in 'query_mutations' or 'mutations'.",
        )
        if err:
            return err
    try:
        planned_body, _ = serialize_encoded_body(parsed_body, body_muts, target_encoding=target_enc)
    except ValueError as exc:
        return {"ok": False, "error": f"refused, nothing was sent: {exc}"}
    if baseline_entry is not None and baseline_body is None and not from_app:
        # Checked with the mutations applied, so replacing the payload is a way out.
        err = _check_decoded_body(f"the body of entry {entry_id}", planned_body)
        if err:
            return err

    stale_csrf: List[str] = []  # CSRF fields sent with the baseline user's value
    # Decide on the upload pre-step now, so that a refusal comes before any request.
    upload_binding = discover_upload_binding(
        store,
        baseline_entry,
        target_url,
        baseline_params,
        explicit_upload_entry_id=upload_entry_id,
    )
    should_run_upload = False
    if upload_binding is not None:
        if refresh_upload is True:
            should_run_upload = True
        elif refresh_upload is False:
            should_run_upload = False
        else:
            # Auto mode: run upload when upload_file override is targeting the upload step
            # OR when at least one upload-bound submit param is NOT overridden by mutations.
            unbound_or_needed = any(
                target_param not in body_muts
                for _, target_param in upload_binding.field_to_param
            )
            should_run_upload = unbound_or_needed or (
                upload_file is not None and parsed_body.encoding != "multipart"
            )
    if upload_binding is not None and should_run_upload:
        if not is_in_scope(upload_binding.upload_url):
            return {
                "ok": False,
                "error": "upload pre-step URL is out of scope",
                "url": upload_binding.upload_url,
            }
        if upload_binding.source not in _APP_TRAFFIC_SOURCES:
            err = (
                _check_decoded("the upload URL", upload_binding.upload_url)
                or _check_decoded_body(
                    f"the body of upload entry {upload_binding.upload_entry_id}",
                    upload_binding.upload_body or b"",
                )
            )
            if err:
                err["hint"] = "Pass refresh_upload=false to skip the upload, or another upload_entry_id."
                return err
        upload_parsed = parse_encoded_body(
            upload_binding.upload_body,
            _header_get(upload_binding.upload_headers, "content-type"),
        )
        if as_other_user:
            err = _refuse_credential_params(
                "the upload pre-step",
                _credential_params(upload_binding.upload_url, upload_parsed, set()),
                "Pass refresh_upload=false, or the upload_entry_id of an upload made by this session.",
            )
            if err:
                return err
            stale_csrf = [f"upload:{k}" for k, v in upload_parsed.params if v and _CSRF_NAME_RE.search(k)]

    # Seed cookie jar from baseline Cookie header + store/caller initial_cookies (caller wins).
    cookie_jar: Dict[str, str] = {}
    raw_cookie_hdr = "" if as_other_user else _header_get(base_headers, "cookie")
    if raw_cookie_hdr:
        for chunk in raw_cookie_hdr.split(";"):
            if "=" in chunk:
                ck, _, cv = chunk.strip().partition("=")
                if ck:
                    cookie_jar[ck.strip()] = cv.strip()
    if initial_cookies:
        cookie_jar.update(initial_cookies)

    steps: List[ReplayStepRecord] = []
    effective_updates: Dict[str, str] = {}
    csrf_refreshed: List[str] = []
    upload_refreshed: Dict[str, str] = {}
    dropped_headers: set[str] = set()
    fresh_csrf_info: Dict[str, Any] = {"inputs": {}, "meta": {}, "headers": {}, "primary_token": None}

    # 3. Pre-step A: Fetch form page to harvest fresh CSRF token + rotated cookies.
    resolved_form_url = (form_url or "").strip() or None
    if refresh_csrf and not resolved_form_url:
        has_csrf_signal = (
            any(_CSRF_NAME_RE.search(k) for k in baseline_params)
            or any(k.lower() in _CSRF_HEADER_NAMES for k in base_headers)
        )
        if has_csrf_signal or baseline_entry is not None:
            resolved_form_url = discover_form_url(
                store, baseline_entry, target_url, list(baseline_params.keys()), is_in_scope
            )
            if not resolved_form_url and has_csrf_signal:
                resolved_form_url = target_url

    if refresh_csrf and resolved_form_url:
        if not is_in_scope(resolved_form_url):
            return {"ok": False, "error": "form_url is out of scope", "url": resolved_form_url}
        if not form_url and not from_app:  # the Referer of an imported entry, for example
            err = _check_decoded("the discovered form page URL", resolved_form_url)
            if err:
                return err
        if as_other_user and not form_url:
            err = _refuse_credential_params(
                "the discovered form page URL",
                _credential_params(resolved_form_url, None, set()),
                "Pass 'form_url' without it, or refresh_csrf=false.",
            )
            if err:
                return err
        get_headers = _clean_replay_headers(
            {
                "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
                **_own_headers(identity_headers or {}),
            },
            cookie_jar,
        )
        f_status, f_resp_headers, f_body, f_eid = await sender(
            "GET", resolved_form_url, get_headers, None
        )
        cookie_jar.update(_harvest_set_cookies(f_resp_headers))
        steps.append(
            ReplayStepRecord(
                step="csrf_fetch",
                method="GET",
                url=resolved_form_url,
                status=f_status,
                entry_id=f_eid,
            )
        )
        fresh_csrf_info = extract_csrf_tokens(f_body, f_resp_headers, cookie_jar)
        fresh_inputs: Dict[str, str] = fresh_csrf_info["inputs"]
        primary_tok: Optional[str] = fresh_csrf_info["primary_token"]

        for p_name in baseline_params:
            if p_name in body_muts:
                continue
            if p_name in fresh_inputs and _CSRF_NAME_RE.search(p_name):
                effective_updates[p_name] = fresh_inputs[p_name]
                csrf_refreshed.append(p_name)
            elif primary_tok and _is_csrf_token_name(p_name):
                effective_updates[p_name] = primary_tok
                csrf_refreshed.append(p_name)

        # Refresh CSRF request headers on baseline headers (unless caller mutated them).
        h_muts_lower = {k.lower() for k in h_muts}
        for hk in [] if as_other_user else list(base_headers.keys()):
            hkl = hk.lower()
            if hkl in _CSRF_HEADER_NAMES and hkl not in h_muts_lower:
                new_hdr_tok = fresh_csrf_info["headers"].get(hkl) or primary_tok
                if new_hdr_tok:
                    base_headers[hk] = new_hdr_tok
                    csrf_refreshed.append(f"header:{hk}")

    # 4. Pre-step B: re-run the upstream file-upload step chosen above.
    if upload_binding is not None and should_run_upload:
        u_ct = _header_get(upload_binding.upload_headers, "content-type")
        u_body = upload_binding.upload_body
        u_ct_override: Optional[str] = None
        if upload_file is not None:
            u_parsed = parse_encoded_body(u_body, u_ct, encoding_hint="multipart")
            u_body, u_ct_override = serialize_encoded_body(
                u_parsed, {}, target_encoding="multipart", upload_file=upload_file
            )
        u_base_headers = upload_binding.upload_headers
        if identity_headers is not None:
            u_base_headers, _ = _headers_as_identity(
                u_base_headers, identity_headers, cookie_jar, fresh_csrf_info, dropped_headers)
        u_headers = _clean_replay_headers(
            u_base_headers,
            cookie_jar,
            content_type_override=u_ct_override,
        )
        # Propagate freshly harvested CSRF header into the upload pre-step too.
        primary_tok = fresh_csrf_info.get("primary_token")
        if primary_tok and not as_other_user:
            for hk in list(u_headers.keys()):
                if hk.lower() in _CSRF_HEADER_NAMES:
                    u_headers[hk] = primary_tok

        u_status, u_resp_headers, u_resp_text, u_eid = await sender(
            upload_binding.upload_method,
            upload_binding.upload_url,
            u_headers,
            u_body,
        )
        cookie_jar.update(_harvest_set_cookies(u_resp_headers))
        steps.append(
            ReplayStepRecord(
                step="upload",
                method=upload_binding.upload_method,
                url=upload_binding.upload_url,
                status=u_status,
                entry_id=u_eid,
            )
        )
        try:
            u_json = json.loads(u_resp_text) if u_resp_text.strip().startswith("{") else {}
        except Exception:
            u_json = {}
        if isinstance(u_json, dict):
            flat_u = _flatten_json_scalars(u_json)
            for src_field, dst_param in upload_binding.field_to_param:
                if dst_param in body_muts:
                    continue
                if src_field in flat_u:
                    new_ref = str(flat_u[src_field])
                    effective_updates[dst_param] = new_ref
                    upload_refreshed[dst_param] = new_ref

    # 5. Apply caller mutations LAST so explicit mutations always win.
    effective_updates.update(body_muts)

    direct_multipart_file = upload_file if (target_enc == "multipart" or upload_binding is None) else None
    serialized_body, new_ct = serialize_encoded_body(
        parsed_body,
        effective_updates,
        target_encoding=target_enc,
        upload_file=direct_multipart_file if target_enc == "multipart" else None,
    )
    encoding_used = (
        "url-encoded"
        if (target_enc == "raw" and effective_updates)
        else target_enc
    )
    # The caller replaced the header of a captured body that keeps its encoding: send that header.
    # A multipart one still needs the boundary that is really in the body.
    if (
        content_type and baseline_body is None and target_enc == detected_encoding
        and not (target_enc == "multipart" and "multipart/" in content_type.lower())
    ):
        new_ct = content_type

    if identity_headers is not None:
        mutated_names = {k.lower() for k in h_muts}
        base_headers, csrf_headers = _headers_as_identity(
            {k: v for k, v in base_headers.items() if k.lower() not in mutated_names},
            identity_headers, cookie_jar, fresh_csrf_info, dropped_headers)
        csrf_refreshed.extend(f"header:{k}" for k in csrf_headers)
        stale_csrf.extend(
            k for k, v in parse_encoded_body(base_body, base_ct).params
            if v and _CSRF_NAME_RE.search(k)
            and k not in effective_updates
        )

    submit_headers = _clean_replay_headers(base_headers, cookie_jar, content_type_override=new_ct)
    for hk, hv in h_muts.items():
        for existing in list(submit_headers.keys()):
            if existing.lower() == hk.lower():
                del submit_headers[existing]
        submit_headers[hk] = hv

    send_bytes = serialized_body if target_method in ("POST", "PUT", "PATCH", "DELETE") else None
    s_status, s_resp_headers, s_resp_text, s_eid = await sender(
        target_method, final_submit_url, submit_headers, send_bytes
    )
    steps.append(
        ReplayStepRecord(
            step="submit",
            method=target_method,
            url=final_submit_url,
            status=s_status,
            entry_id=s_eid,
        )
    )

    evidence_ids = [s.entry_id for s in steps if s.entry_id]
    reflection_inputs = {**q_muts, **body_muts}
    reflections = _detect_mutation_reflections(reflection_inputs, s_resp_text)
    diff_summary = _build_diff_summary(base_status, base_resp_body, s_status, s_resp_text)

    result: Dict[str, Any] = {
        "ok": True,
        "status": s_status,
        "submit_url": final_submit_url,
        "method": target_method,
        "encoding_detected": detected_encoding,
        "encoding_used": encoding_used,
        "csrf_refreshed": csrf_refreshed,
        "upload_refreshed": upload_refreshed,
        "mutated_params": sorted(set(body_muts.keys()) | set(q_muts.keys())),
        "steps": [s.to_dict() for s in steps],
        "diff_summary": diff_summary,
        "headers": s_resp_headers,
        "body": s_resp_text[:500_000],
        "length": len(s_resp_text),
    }
    if s_eid:
        result["entry_id"] = s_eid
    if evidence_ids:
        result["evidence_entry_ids"] = evidence_ids
    if reflections:
        result["reflections"] = reflections
    if as_other_user:
        result["identity"] = {
            "cookies": len(initial_cookies or {}),
            "dropped_headers": sorted(dropped_headers),
        }
        if stale_csrf:
            result["csrf_not_refreshed"] = stale_csrf
            result["csrf_note"] = (
                "csrf_not_refreshed fields still hold the baseline user's value: a 403 may be a "
                "CSRF failure and not an authorization check. Pass 'form_url' of a page this "
                "session can open to refresh them."
            )
    return result
