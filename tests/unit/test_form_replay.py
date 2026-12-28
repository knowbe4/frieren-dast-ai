"""Unit tests for stateful form workflow replay (dast.chains.form_replay & form_replay tool)."""

from __future__ import annotations

import json
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, quote, unquote, urlencode

import pytest

from dast.chains.form_replay import (
    detect_body_encoding,
    execute_form_replay,
    extract_csrf_tokens,
    parse_encoded_body,
    serialize_encoded_body,
)
from dast.proxy.session_store import SessionStore
from dast.tools import get_tool, run_tool
from dast.tools.context import ToolContext
from dast.utils import read_only


# ── Encoding detection & lossless serialization ──────────────────────────────

def test_double_url_encoded_detection_and_round_trip():
    inner = urlencode(
        [
            ("__RequestVerificationToken", "tok_initial_123"),
            ("uploader-0-tmpname", "chunk-991.tmp"),
            ("notes", "hello world"),
        ],
        quote_via=quote,
    )
    wire = quote(inner, safe="").encode("utf-8")

    assert detect_body_encoding(wire, "application/x-www-form-urlencoded") == "double-url-encoded"

    parsed = parse_encoded_body(wire, "application/x-www-form-urlencoded")
    assert parsed.encoding == "double-url-encoded"
    assert parsed.param_dict() == {
        "__RequestVerificationToken": "tok_initial_123",
        "uploader-0-tmpname": "chunk-991.tmp",
        "notes": "hello world",
    }

    mutated_wire, ct = serialize_encoded_body(
        parsed,
        {
            "__RequestVerificationToken": "tok_fresh_456",
            "uploader-0-tmpname": "../../../etc/passwd",
        },
    )
    assert ct == "application/x-www-form-urlencoded"
    wire_str = mutated_wire.decode("utf-8")
    # Must remain double-URL-encoded on the wire (no raw '=' or '&').
    assert "=" not in wire_str
    assert "&" not in wire_str
    assert "%3D" in wire_str or "%3d" in wire_str

    # Server-side double decode must recover exact traversal payload.
    server_decoded = dict(parse_qsl(unquote(wire_str), keep_blank_values=True))
    assert server_decoded["__RequestVerificationToken"] == "tok_fresh_456"
    assert server_decoded["uploader-0-tmpname"] == "../../../etc/passwd"
    assert server_decoded["notes"] == "hello world"


def test_single_url_encoded_with_equals_in_value_is_not_misclassified():
    wire = b"filter=role%3Dadmin&page=1"
    assert detect_body_encoding(wire, "application/x-www-form-urlencoded") == "url-encoded"
    parsed = parse_encoded_body(wire, "application/x-www-form-urlencoded")
    assert parsed.param_dict() == {"filter": "role=admin", "page": "1"}


def test_json_round_trip_preserves_scalar_types_and_supports_dotted_paths():
    raw = json.dumps({
        "count": 2,
        "enabled": True,
        "meta": {"tier": "free"},
        "filename": "report.pdf",
    }).encode("utf-8")
    assert detect_body_encoding(raw, "application/json") == "json"

    parsed = parse_encoded_body(raw, "application/json")
    out_bytes, ct = serialize_encoded_body(
        parsed,
        {"filename": "../../app.config", "meta.tier": "enterprise"},
    )
    assert ct == "application/json"
    obj = json.loads(out_bytes.decode("utf-8"))
    assert obj["count"] == 2
    assert obj["enabled"] is True
    assert obj["filename"] == "../../app.config"
    assert obj["meta"]["tier"] == "enterprise"


def test_multipart_round_trip_preserves_binary_file_and_mutates_fields():
    boundary = "----WebKitFormBoundary7MA4YWxkTrZu0gW"
    raw = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="_csrf"\r\n\r\n'
        "old_csrf\r\n"
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="title"\r\n\r\n'
        "Quarterly Import\r\n"
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="attachment"; filename="seed.png"\r\n'
        "Content-Type: image/png\r\n\r\n"
    ).encode("utf-8") + b"\x89PNG\r\n\x1a\nBINARY" + f"\r\n--{boundary}--\r\n".encode("utf-8")

    ct = f"multipart/form-data; boundary={boundary}"
    assert detect_body_encoding(raw, ct) == "multipart"

    parsed = parse_encoded_body(raw, ct)
    assert parsed.param_dict() == {"_csrf": "old_csrf", "title": "Quarterly Import"}

    rebuilt, new_ct = serialize_encoded_body(
        parsed,
        {"_csrf": "fresh_csrf", "title": "<svg onload=alert(1)>"},
    )
    assert new_ct and new_ct.startswith("multipart/form-data; boundary=")
    reparsed = parse_encoded_body(rebuilt, new_ct)
    assert reparsed.param_dict() == {"_csrf": "fresh_csrf", "title": "<svg onload=alert(1)>"}
    file_parts = [p for p in reparsed.multipart_parts if p.filename is not None]
    assert len(file_parts) == 1
    assert file_parts[0].filename == "seed.png"
    assert file_parts[0].content == b"\x89PNG\r\n\x1a\nBINARY"


def test_extract_csrf_tokens_supports_inputs_meta_and_headers():
    html_doc = """
    <html>
      <head><meta content="meta_tok_99" name="csrf-token"></head>
      <body>
        <form action="/submit" method="post">
          <input value='hidden_antiforgery_77' type="hidden" name="__RequestVerificationToken" />
        </form>
      </body>
    </html>
    """
    extracted = extract_csrf_tokens(html_doc)
    assert extracted["inputs"]["__RequestVerificationToken"] == "hidden_antiforgery_77"
    assert extracted["meta"]["csrf-token"] == "meta_tok_99"
    assert extracted["primary_token"] == "meta_tok_99"


# ── End-to-end stateful workflow simulation (single-use CSRF + chunked upload + double encoding) ─

class _StatefulFormApp:
    """Simulates an ASP.NET-like form with single-use CSRF + anti-forgery cookie + single-use upload tmpname."""

    def __init__(self) -> None:
        self._counter = 0
        self.valid_csrf: Dict[str, str] = {}  # antiforgery_cookie -> token
        self.valid_uploads: set[str] = set()
        self.wire_log: List[Tuple[str, str, Dict[str, str], bytes]] = []

    def mint_form_html(self) -> Tuple[int, Dict[str, str], str]:
        self._counter += 1
        cookie_val = f"af_cookie_{self._counter}"
        csrf_val = f"csrf_single_use_{self._counter}"
        self.valid_csrf[cookie_val] = csrf_val
        html_body = (
            '<html><body><form action="/workflow/import-submit" method="post">'
            f'<input type="hidden" name="__RequestVerificationToken" value="{csrf_val}">'
            '<input type="text" name="uploader-0-tmpname">'
            '<input type="text" name="notes">'
            "</form></body></html>"
        )
        return (
            200,
            {"content-type": "text/html", "set-cookie": f".AspNetCore.Antiforgery={cookie_val}; Path=/; HttpOnly"},
            html_body,
        )

    def handle_upload(self) -> Tuple[int, Dict[str, str], str]:
        self._counter += 1
        tmp = f"chunk-{self._counter}.tmp"
        self.valid_uploads.add(tmp)
        return 200, {"content-type": "application/json"}, json.dumps({"tmpname": tmp, "ok": True})

    def handle_submit(self, headers: Dict[str, str], body: bytes) -> Tuple[int, Dict[str, str], str]:
        raw_text = body.decode("utf-8", errors="replace")
        # Require double-URL-encoded wire format just like the real engagement target.
        if "=" in raw_text:
            return 400, {"content-type": "text/plain"}, "Bad Request: expected double-encoded body"

        params = dict(parse_qsl(unquote(raw_text), keep_blank_values=True))
        cookie_hdr = next((v for k, v in headers.items() if k.lower() == "cookie"), "")
        af_cookie = ""
        for part in cookie_hdr.split(";"):
            if "=" in part:
                k, _, v = part.strip().partition("=")
                if k == ".AspNetCore.Antiforgery":
                    af_cookie = v

        expected_csrf = self.valid_csrf.pop(af_cookie, None)  # single-use!
        if not expected_csrf or params.get("__RequestVerificationToken") != expected_csrf:
            return 403, {"content-type": "text/plain"}, "Invalid or reused CSRF token"

        tmpname = params.get("uploader-0-tmpname", "")
        notes = params.get("notes", "")
        if "../" in tmpname:
            return 200, {"content-type": "text/plain"}, f"root:x:0:0:root:/root:/bin/bash (notes={notes})"
        if tmpname not in self.valid_uploads:
            return 400, {"content-type": "text/plain"}, f"Unknown or consumed tmpname: {tmpname}"
        self.valid_uploads.remove(tmpname)  # single-use upload chunk!
        return 200, {"content-type": "text/html"}, f"<div>Imported {tmpname}: {notes}</div>"


def _record_entry(
    store: SessionStore,
    method: str,
    url: str,
    req_headers: Dict[str, str],
    req_body: Optional[bytes],
    status: int,
    resp_headers: Dict[str, str],
    resp_body: str,
) -> str:
    eid = store.new_entry(method, url, dict(req_headers), req_body, source="proxy")
    assert eid is not None
    store.complete_entry(eid, status, dict(resp_headers), resp_body.encode("utf-8"), 5.0)
    return eid


@pytest.mark.asyncio
async def test_stateful_workflow_replay_refreshes_csrf_upload_and_double_encoding():
    app = _StatefulFormApp()
    store = SessionStore()

    form_url = "http://form.example.test/workflow/import"
    upload_url = "http://form.example.test/workflow/upload-chunk"
    submit_url = "http://form.example.test/workflow/import-submit"

    # Record initial operator browser flow in SessionStore: GET form -> POST upload -> POST submit.
    s1, h1, b1 = app.mint_form_html()
    _record_entry(store, "GET", form_url, {}, None, s1, h1, b1)
    first_csrf = extract_csrf_tokens(b1)["inputs"]["__RequestVerificationToken"]
    first_cookie = h1["set-cookie"].split(";", 1)[0]

    s2, h2, b2 = app.handle_upload()
    _record_entry(
        store,
        "POST",
        upload_url,
        {"Content-Type": "multipart/form-data; boundary=----init", "Cookie": first_cookie},
        b"------init\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.csv\"\r\n\r\nid\r\n------init--\r\n",
        s2,
        h2,
        b2,
    )
    first_tmp = json.loads(b2)["tmpname"]

    wire_submit = quote(
        urlencode(
            [
                ("__RequestVerificationToken", first_csrf),
                ("uploader-0-tmpname", first_tmp),
                ("notes", "baseline note"),
            ],
            quote_via=quote,
        ),
        safe="",
    ).encode("utf-8")
    submit_req_headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Cookie": first_cookie,
        "Referer": form_url,
    }
    s3, h3, b3 = app.handle_submit(submit_req_headers, wire_submit)
    assert s3 == 200
    submit_eid = _record_entry(store, "POST", submit_url, submit_req_headers, wire_submit, s3, h3, b3)

    # Verify naive static replay fails 403 because both CSRF and tmpname were single-use.
    naive_status, _, _ = app.handle_submit(submit_req_headers, wire_submit)
    assert naive_status == 403

    async def _mock_sender(
        method: str,
        url: str,
        headers: Dict[str, str],
        body_bytes: Optional[bytes],
    ) -> Tuple[int, Dict[str, str], str, Optional[str]]:
        app.wire_log.append((method, url, dict(headers), body_bytes or b""))
        if method == "GET" and url == form_url:
            st, rh, rb = app.mint_form_html()
        elif method == "POST" and url == upload_url:
            st, rh, rb = app.handle_upload()
        elif method == "POST" and url == submit_url:
            st, rh, rb = app.handle_submit(headers, body_bytes or b"")
        else:
            st, rh, rb = 404, {}, "not found"
        eid = _record_entry(store, method, url, headers, body_bytes, st, rh, rb)
        return st, rh, rb, eid

    # Replay 1: Mutate 'notes' with XSS probe -> must auto-refresh BOTH CSRF and upload tmpname!
    xss_payload = "<img src=x onerror=alert(1)>"
    res1 = await execute_form_replay(
        sender=_mock_sender,
        is_in_scope=lambda u: u.startswith("http://form.example.test/"),
        store=store,
        entry_id=submit_eid,
        mutations={"notes": xss_payload},
    )
    assert res1["ok"] is True
    assert res1["status"] == 200
    assert res1["encoding_detected"] == "double-url-encoded"
    assert res1["encoding_used"] == "double-url-encoded"
    assert "__RequestVerificationToken" in res1["csrf_refreshed"]
    assert "uploader-0-tmpname" in res1["upload_refreshed"]
    assert [s["step"] for s in res1["steps"]] == ["csrf_fetch", "upload", "submit"]
    assert len(res1["evidence_entry_ids"]) == 3
    assert res1["reflections"][0]["parameter"] == "notes"
    assert res1["reflections"][0]["reflected_raw"] is True

    # Replay 2: Mutate 'uploader-0-tmpname' directly for path traversal -> auto-skips redundant upload,
    # refreshes single-use CSRF, double-encodes '../../../etc/passwd', and captures novel lines diff!
    res2 = await execute_form_replay(
        sender=_mock_sender,
        is_in_scope=lambda u: u.startswith("http://form.example.test/"),
        store=store,
        entry_id=submit_eid,
        mutations={"uploader-0-tmpname": "../../../etc/passwd"},
    )
    assert res2["ok"] is True
    assert res2["status"] == 200
    assert "root:x:0:0:" in res2["body"]
    assert [s["step"] for s in res2["steps"]] == ["csrf_fetch", "submit"]
    assert res2["diff_summary"]["novel_lines_sample"]

    # Replay 3: Caller explicitly mutates CSRF token to empty string to test CSRF enforcement ->
    # must NOT overwrite caller's explicit CSRF mutation!
    res3 = await execute_form_replay(
        sender=_mock_sender,
        is_in_scope=lambda u: u.startswith("http://form.example.test/"),
        store=store,
        entry_id=submit_eid,
        mutations={"__RequestVerificationToken": ""},
        refresh_upload=False,
    )
    assert res3["ok"] is True
    assert res3["status"] == 403
    assert "__RequestVerificationToken" not in res3["csrf_refreshed"]


# ── Guardrails: registry, read_only, scope, payload_safety ───────────────────

@pytest.mark.asyncio
async def test_form_replay_guardrails_block_read_only_out_of_scope_and_destructive():
    assert get_tool("form_replay") is not None
    assert "form_replay" in read_only.BLOCKED_TOOLS

    # 1. Read-only mode blocks immediately.
    ro_ctx = ToolContext(
        store=SessionStore(),
        read_only=True,
    )
    ro_res = await run_tool(
        ro_ctx,
        "form_replay",
        {"submit_url": "http://form.example.test/submit", "mutations": {"a": "1"}},
    )
    assert ro_res["ok"] is False
    assert ro_res.get("read_only") is True

    # 2. Out-of-scope URL blocked before any sender call.
    called = False

    async def _never_sender(*_args):
        nonlocal called
        called = True
        return 200, {}, "", None

    oos_res = await execute_form_replay(
        sender=_never_sender,
        is_in_scope=lambda u: "allowed.example.test" in u,
        submit_url="http://evil.example.test/submit",
        mutations={"name": "alice"},
    )
    assert oos_res["ok"] is False
    assert "out of scope" in oos_res["error"]
    assert called is False

    # 3. Destructive SQL / shell payload blocked by payload_safety before any sender call.
    dest_res = await execute_form_replay(
        sender=_never_sender,
        is_in_scope=lambda u: True,
        submit_url="http://allowed.example.test/submit",
        mutations={"query": "1'; DROP TABLE users; --"},
    )
    assert dest_res["ok"] is False
    assert "destructive payload" in dest_res["error"]
    assert called is False

    # 4. Placeholder literal blocked before any sender call.
    ph_res = await execute_form_replay(
        sender=_never_sender,
        is_in_scope=lambda u: True,
        submit_url="http://allowed.example.test/submit",
        mutations={"token": "<UNKNOWN>"},
    )
    assert ph_res["ok"] is False
    assert "placeholder" in ph_res["error"]
    assert called is False
