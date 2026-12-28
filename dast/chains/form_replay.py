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
from urllib.parse import parse_qsl, quote, unquote, urlencode, urljoin, urlparse, urlunparse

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

_CSRF_NAME_RE = re.compile(
    r"(?:csrf|xsrf|__requestverificationtoken|authenticity_token|"
    r"__viewstate|__viewstategenerator|__eventvalidation|"
    r"composetoken|form_token|_token|antiforgery|nonce)",
    re.IGNORECASE,
)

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
    if not primary and meta:
        primary = next(iter(meta.values()))
    if not primary:
        for k, v in inputs.items():
            if _CSRF_NAME_RE.search(k) and v:
                primary = v
                break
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

    if ("json" in ct or text.startswith("{")) and text.startswith("{"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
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

    if "x-www-form-urlencoded" in ct or ("=" in text and not text.lstrip().startswith("<")):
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


def _flatten_json_scalars(obj: Any, prefix: str = "") -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            path = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, dict):
                out.update(_flatten_json_scalars(v, path))
            elif isinstance(v, (str, int, float)) and not isinstance(v, bool):
                out[path] = v
            elif isinstance(v, bool):
                out[path] = v
    return out


def _set_json_field(obj: Dict[str, Any], key: str, value: Any) -> None:
    if key in obj or "." not in key:
        obj[key] = value
        return
    segments = key.split(".")
    cur: Any = obj
    for seg in segments[:-1]:
        if not isinstance(cur.get(seg), dict):
            cur[seg] = {}
        cur = cur[seg]
    cur[segments[-1]] = value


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
        if not isinstance(data, dict):
            data = {}
        flat = _flatten_json_scalars(data)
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


def serialize_encoded_body(
    parsed: ParsedBody,
    updates: Dict[str, str],
    target_encoding: Optional[str] = None,
    upload_file: Optional[Dict[str, Any]] = None,
) -> Tuple[bytes, Optional[str]]:
    """Apply ``updates`` (and optional ``upload_file``) and serialize back to wire bytes.

    Returns ``(body_bytes, updated_content_type_or_None)``.
    """
    enc = target_encoding if (target_encoding and target_encoding != "auto") else parsed.encoding
    if enc == "raw" and updates:
        enc = "url-encoded"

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
        if not parts and parsed.params:
            parts = [MultipartPart(name=k, content=v.encode("utf-8")) for k, v in parsed.params]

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
        base_obj: Dict[str, Any] = (
            json.loads(json.dumps(parsed.json_data))
            if isinstance(parsed.json_data, dict)
            else dict(parsed.params)
        )
        for k, v in updates.items():
            _set_json_field(base_obj, k, v)
        return json.dumps(base_obj).encode("utf-8"), "application/json"

    new_pairs = _apply_pair_updates(parsed.params, updates)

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
) -> Optional[str]:
    """Infer the ``GET`` page URL that minted the form's CSRF/hidden fields."""
    if baseline_entry is not None:
        ref = _header_get(getattr(baseline_entry, "request_headers", {}) or {}, "referer").strip()
        if ref and urlparse(ref).scheme in ("http", "https"):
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


def discover_upload_binding(
    store: Any,
    baseline_entry: Optional[Any],
    submit_url: str,
    submit_params: Dict[str, str],
    explicit_upload_entry_id: Optional[str] = None,
) -> Optional[UploadBinding]:
    """Discover a preceding upload POST/PUT whose JSON response fed a submit parameter."""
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
        )

    if not submit_params or not hasattr(store, "entries_newest_first"):
        return None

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
            for entry in store.entries_newest_first():
                if entry.url == src_url and entry.method.upper() in ("POST", "PUT"):
                    return UploadBinding(
                        upload_entry_id=entry.id,
                        upload_method=entry.method,
                        upload_url=entry.url,
                        upload_headers=dict(entry.request_headers or {}),
                        upload_body=entry.request_body,
                        field_to_param=pairs,
                    )

    # 3. Direct value correlation across decoded submit params (catches double-URL-encoded
    # form submissions where TrafficGraph never saw the inner key=value pairs).
    submit_host = urlparse(submit_url).netloc
    baseline_id = getattr(baseline_entry, "id", None)
    for entry in store.entries_newest_first():
        if entry.id == baseline_id:
            continue
        if entry.host != submit_host or entry.method.upper() not in ("POST", "PUT"):
            continue
        if getattr(entry, "source", "") in ("agent", "scanner", "out-of-scope", "imported"):
            continue
        if entry.url == submit_url:
            continue
        mappings = _match_json_response_to_params(entry.response_body, submit_params)
        if mappings:
            return UploadBinding(
                upload_entry_id=entry.id,
                upload_method=entry.method,
                upload_url=entry.url,
                upload_headers=dict(entry.request_headers or {}),
                upload_body=entry.request_body,
                field_to_param=mappings,
            )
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
            if _CSRF_NAME_RE.search(p_name):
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
    verdict = payload_safety.classify(text)
    if verdict.is_destructive:
        return {
            "ok": False,
            "error": f"refused: destructive payload in {where} ({verdict.reason})",
            "safe_variant": verdict.safe_variant or "",
            "hint": "Re-send with safe_variant substituted; detection-only policy.",
        }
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
) -> Dict[str, Any]:
    """Execute a stateful form submission replay with parameter mutations."""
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
    url_err = _check_safety("submit_url", final_submit_url)
    if url_err:
        return url_err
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
        for fk in ("filename", "content"):
            raw_val = upload_file.get(fk)
            if isinstance(raw_val, str):
                err = _check_safety(f"upload_file['{fk}']", raw_val)
                if err:
                    return err

    if not is_in_scope(final_submit_url):
        return {"ok": False, "error": "submit_url is out of scope", "url": final_submit_url}

    # 2. Parse baseline submit body & auto-detect encoding.
    detected_encoding = detect_body_encoding(base_body, base_ct)
    parsed_body = parse_encoded_body(
        base_body,
        base_ct,
        encoding_hint=detected_encoding if encoding == "auto" else encoding,
    )
    baseline_params = parsed_body.param_dict()

    # Seed cookie jar from baseline Cookie header + store/caller initial_cookies (caller wins).
    cookie_jar: Dict[str, str] = {}
    raw_cookie_hdr = _header_get(base_headers, "cookie")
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
                store, baseline_entry, target_url, list(baseline_params.keys())
            )
            if not resolved_form_url and has_csrf_signal:
                resolved_form_url = target_url

    if refresh_csrf and resolved_form_url:
        if not is_in_scope(resolved_form_url):
            return {"ok": False, "error": "form_url is out of scope", "url": resolved_form_url}
        get_headers = _clean_replay_headers(
            {"Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8"},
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
            elif _CSRF_NAME_RE.search(p_name) and primary_tok:
                effective_updates[p_name] = primary_tok
                csrf_refreshed.append(p_name)

        # Refresh CSRF request headers on baseline headers (unless caller mutated them).
        h_muts_lower = {k.lower() for k in h_muts}
        for hk in list(base_headers.keys()):
            hkl = hk.lower()
            if hkl in _CSRF_HEADER_NAMES and hkl not in h_muts_lower:
                new_hdr_tok = fresh_csrf_info["headers"].get(hkl) or primary_tok
                if new_hdr_tok:
                    base_headers[hk] = new_hdr_tok
                    csrf_refreshed.append(f"header:{hk}")

    # 4. Pre-step B: Discover & optionally re-run upstream file-upload step.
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
        u_ct = _header_get(upload_binding.upload_headers, "content-type")
        u_body = upload_binding.upload_body
        u_ct_override: Optional[str] = None
        if upload_file is not None:
            u_parsed = parse_encoded_body(u_body, u_ct, encoding_hint="multipart")
            u_body, u_ct_override = serialize_encoded_body(
                u_parsed, {}, target_encoding="multipart", upload_file=upload_file
            )
        u_headers = _clean_replay_headers(
            upload_binding.upload_headers,
            cookie_jar,
            content_type_override=u_ct_override,
        )
        # Propagate freshly harvested CSRF header into the upload pre-step too.
        primary_tok = fresh_csrf_info.get("primary_token")
        if primary_tok:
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

    target_enc = detected_encoding if encoding == "auto" else encoding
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
    return result
