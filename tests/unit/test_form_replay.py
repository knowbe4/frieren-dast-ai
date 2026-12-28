"""Unit tests for stateful form workflow replay (dast.chains.form_replay & form_replay tool)."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlparse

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
            "__RequestVerificationToken": "csrf-rotated",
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
    assert server_decoded["__RequestVerificationToken"] == "csrf-rotated"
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


# ── Shared helpers for the cases below ───────────────────────────────────────

FORM_TYPE = "application/x-www-form-urlencoded"
APP = "http://form.example.test"


class _Wire:
    """Records what is sent and answers by path. An answer is ``body`` or ``(status, headers, body)``."""

    def __init__(self, answers: Optional[Dict[str, object]] = None) -> None:
        self.answers = answers or {}
        self.sent: List[Tuple[str, str, Dict[str, str], bytes]] = []

    async def __call__(self, method, url, headers, body):
        self.sent.append((method, url, dict(headers), body or b""))
        answer = self.answers.get(urlparse(url).path, "")
        status, resp_headers, text = answer if isinstance(answer, tuple) else (200, {}, answer)
        return status, resp_headers, text, None

    def paths(self) -> List[str]:
        return [urlparse(url).path for _, url, _, _ in self.sent]

    def body_of(self, path: str) -> str:
        return next(b for _, u, _, b in reversed(self.sent) if urlparse(u).path == path).decode("utf-8")

    def headers_of(self, path: str) -> Dict[str, str]:
        found = next(h for _, u, h, _ in reversed(self.sent) if urlparse(u).path == path)
        return {k.lower(): v for k, v in found.items()}


def _capture(store, path, body, content_type=FORM_TYPE, *, headers=None, answer="", source="proxy",
             method="POST") -> str:
    """Put one request and its answer in history and return the entry id."""
    raw = body if isinstance(body, bytes) else body.encode("utf-8")
    all_headers = {"Content-Type": content_type, **(headers or {})} if content_type else dict(headers or {})
    eid = store.new_entry(method, f"{APP}{path}", all_headers, raw or None, source=source)
    store.complete_entry(eid, 200, {"content-type": "text/html"}, answer.encode("utf-8"), 1.0)
    return eid


async def _replay(wire, store=None, **kwargs):
    kwargs.setdefault("is_in_scope", lambda url: url.startswith(APP))
    return await execute_form_replay(sender=wire, store=store, **kwargs)


# ── The baseline body is never dropped ───────────────────────────────────────

@pytest.mark.asyncio
async def test_json_array_body_is_kept_with_and_without_a_mutation():
    store, wire = SessionStore(), _Wire()
    rows = [{"id": 1, "role": "user"}, {"id": 2, "role": "user"}]
    eid = _capture(store, "/batch", json.dumps(rows), "application/json")

    assert (await _replay(wire, store, entry_id=eid))["ok"] is True
    assert json.loads(wire.sent[-1][3]) == rows

    res = await _replay(wire, store, entry_id=eid, mutations={"0.role": "admin"})
    assert res["encoding_used"] == "json"
    assert json.loads(wire.sent[-1][3]) == [{"id": 1, "role": "admin"}, {"id": 2, "role": "user"}]


def test_json_path_through_a_nested_list_changes_only_that_item():
    parsed = parse_encoded_body(b'{"items":[{"id":1,"a.b":"x"},{"id":2}],"n":null}', "application/json")
    out, _ = serialize_encoded_body(parsed, {"items.0.id": "9", "items.0.a.b": "y"})
    assert json.loads(out) == {"items": [{"id": "9", "a.b": "y"}, {"id": 2}], "n": None}


@pytest.mark.parametrize("path", ["items.5.id", "items.-1.id", "items.role", "items.1.x"])
@pytest.mark.asyncio
async def test_json_path_that_does_not_exist_in_a_list_is_refused(path):
    wire = _Wire()
    res = await _replay(wire, submit_url=f"{APP}/save", baseline_body=b'{"items":[{"id":1},"plain"]}',
                        baseline_headers={"Content-Type": "application/json"}, mutations={path: "v"})
    assert res["ok"] is False and path in res["error"]
    assert wire.sent == []


@pytest.mark.parametrize("body, content_type", [
    ("<order><id>7</id></order>", "application/xml"),
    ("just some text", "text/plain"),
    ('{"link": "http://a.example.test/?q=1", ', "application/json"),
])
@pytest.mark.asyncio
async def test_unparsed_body_is_sent_as_is_and_mutations_on_it_are_refused(body, content_type):
    store, wire = SessionStore(), _Wire()
    eid = _capture(store, "/import", body, content_type)

    res = await _replay(wire, store, entry_id=eid, mutations={"id": "8"})
    assert res["ok"] is False and "send_request" in res["error"]
    assert wire.sent == []

    assert (await _replay(wire, store, entry_id=eid))["ok"] is True
    assert wire.body_of("/import") == body


@pytest.mark.asyncio
async def test_form_body_converted_to_json_keeps_its_fields():
    store, wire = SessionStore(), _Wire()
    eid = _capture(store, "/save", "name=ana&city=lisbon")
    res = await _replay(wire, store, entry_id=eid, encoding="json", mutations={"role": "admin"})
    assert res["encoding_detected"] == "url-encoded" and res["encoding_used"] == "json"
    assert json.loads(wire.body_of("/save")) == {"name": "ana", "city": "lisbon", "role": "admin"}


def test_json_booleans_become_form_values():
    parsed = parse_encoded_body(b'{"on": true, "meta": {"n": 3}}', "application/json")
    out, _ = serialize_encoded_body(parsed, {}, target_encoding="url-encoded")
    assert out == b"on=true&meta.n=3"


_FILE_BODY = (b'--b1\r\nContent-Disposition: form-data; name="f"; filename="a.txt"\r\n\r\nhi\r\n--b1--\r\n')


@pytest.mark.parametrize("body, content_type, target", [
    ('{"ids": [1, 2]}', "application/json", "url-encoded"),
    ('{"parent": null}', "application/json", "multipart"),
    ('[{"id": 1}]', "application/json", "url-encoded"),
    (_FILE_BODY, "multipart/form-data; boundary=b1", "json"),
    ("tag=a&tag=b", FORM_TYPE, "json"),
    ("<a/>", "application/xml", "json"),
])
@pytest.mark.asyncio
async def test_conversion_that_would_lose_data_is_refused(body, content_type, target):
    store, wire = SessionStore(), _Wire()
    eid = _capture(store, "/save", body, content_type)
    res = await _replay(wire, store, entry_id=eid, encoding=target, mutations={"x": "1"})
    assert res["ok"] is False and "body" in res["error"]
    assert wire.sent == []


def _tool_wire(monkeypatch, answers=None) -> _Wire:
    """Answer the tool's own HTTP client, so the headers the tool adds are seen too."""
    import httpx

    wire = _Wire(answers)

    class _Client:
        def __init__(self, **_kwargs) -> None:
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_exc):
            return False

        async def request(self, method, url, headers=None, content=None):
            status, resp_headers, text, _ = await wire(method, url, headers or {}, content)
            return httpx.Response(status, headers=resp_headers, text=text, request=httpx.Request(method, url))

    monkeypatch.setattr(httpx, "AsyncClient", _Client)
    return wire


def _ctx(store) -> ToolContext:
    in_scope = SimpleNamespace(is_in_scope=lambda url: url.startswith(APP))
    return ToolContext(store=store, settings=in_scope, source_label="copilot")


@pytest.mark.asyncio
async def test_content_type_with_entry_id_replaces_only_that_header(monkeypatch):
    wire, store = _tool_wire(monkeypatch), SessionStore()
    eid = _capture(store, "/save", "a=1&b=2", headers={"X-Tenant": "t1"})
    res = await run_tool(_ctx(store), "form_replay",
                         {"entry_id": eid, "content_type": "text/plain"})
    assert res["ok"] is True
    assert wire.body_of("/save") == "a=1&b=2"
    assert wire.headers_of("/save")["content-type"] == "text/plain"
    assert wire.headers_of("/save")["x-tenant"] == "t1"


# ── CSRF names ───────────────────────────────────────────────────────────────

def _hidden(name: str, value: str) -> str:
    return f'<input type="hidden" name="{name}" value="{value}">'


async def _submitted_after(page: str, body: str) -> Dict[str, str]:
    """Replay ``body`` when the form page answers ``page``; return the fields that were sent."""
    store, wire = SessionStore(), _Wire({"/page": page})
    eid = _capture(store, "/save", body)
    res = await _replay(wire, store, entry_id=eid, form_url=f"{APP}/page")
    assert res["ok"] is True
    return dict(parse_qsl(wire.body_of("/save"), keep_blank_values=True))


@pytest.mark.parametrize("name", [
    "platform_token", "payment_method_nonce", "__VIEWSTATE", "reset_token", "device_token",
])
@pytest.mark.asyncio
async def test_field_that_is_not_the_csrf_token_keeps_its_value(name):
    page = f'<form>{_hidden("_csrf", "page-csrf")}</form>'
    sent = await _submitted_after(page, urlencode({name: "own-value", "_csrf": "old"}))
    assert sent == {name: "own-value", "_csrf": "page-csrf"}


@pytest.mark.parametrize("name", ["reset_token", "payment_method_nonce", "__VIEWSTATE"])
@pytest.mark.asyncio
async def test_field_is_refreshed_from_the_field_of_the_same_name(name):
    page = f'<form>{_hidden(name, "from-page")}</form>'
    assert await _submitted_after(page, urlencode({name: "old"})) == {name: "from-page"}


@pytest.mark.parametrize("name", ["_token", "form[_token]"])
@pytest.mark.asyncio
async def test_laravel_token_comes_from_the_meta_tag(name):
    page = '<meta name="csrf-token" content="meta-csrf"><form></form>'
    assert await _submitted_after(page, urlencode({name: "old"})) == {name: "meta-csrf"}


@pytest.mark.parametrize("page", [
    # Rails: the name of the field comes before the token.
    '<meta name="csrf-param" content="authenticity_token"><meta name="csrf-token" content="right">',
    # Spring: the name of the header and of the parameter.
    '<meta name="_csrf_header" content="X-CSRF-TOKEN"><meta name="_csrf_parameter" content="_csrf">'
    '<meta name="_csrf" content="right">',
    # A CSP nonce is not a CSRF token.
    '<meta name="csp-nonce" content="abc"><meta name="csrf-token" content="right">',
    # ASP.NET: the ViewState comes before the token.
    _hidden("__VIEWSTATE", "state") + _hidden("__RequestVerificationToken", "right"),
])
def test_primary_token_is_the_token_itself(page):
    assert extract_csrf_tokens(page)["primary_token"] == "right"


# ── Form page scope ──────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_out_of_scope_referer_falls_back_to_the_page_in_history():
    store = SessionStore()
    page = f'<form action="/save" method="post">{_hidden("_csrf", "page-csrf")}</form>'
    _capture(store, "/page", "", "", method="GET", answer=page)
    eid = _capture(store, "/save", "_csrf=old&a=1", headers={"Referer": "https://elsewhere.example/x"})
    _capture(store, "/blocked/page", "", "", method="GET", answer=page)  # newer, but out of scope
    wire = _Wire({"/page": page})

    res = await _replay(wire, store, entry_id=eid,
                        is_in_scope=lambda url: url.startswith(APP) and "/blocked/" not in url)
    assert res["ok"] is True
    assert wire.paths() == ["/page", "/save"]
    assert "page-csrf" in wire.body_of("/save")


@pytest.mark.asyncio
async def test_explicit_out_of_scope_form_url_is_still_refused():
    store, wire = SessionStore(), _Wire()
    eid = _capture(store, "/save", "_csrf=old")
    res = await _replay(wire, store, entry_id=eid, form_url="https://elsewhere.example/x")
    assert res["ok"] is False and "out of scope" in res["error"]
    assert wire.sent == []


# ── Upload discovery ─────────────────────────────────────────────────────────

def _with_edge(store, source_path: str, source_field: str, target_path: str, param: str) -> None:
    """Make the traffic graph say that ``source_path`` fed ``param`` of ``target_path``."""
    edge = SimpleNamespace(source_url=f"{APP}{source_path}", source_field=source_field,
                           target_param=param)
    graph = SimpleNamespace(
        edges_for_url=lambda url: [edge] if url == f"{APP}{target_path}" else [])
    store.discovery_engine = SimpleNamespace(_traffic_graph=graph, observe_entry=lambda _e: None)


@pytest.mark.parametrize("through_graph", [False, True])
@pytest.mark.asyncio
async def test_request_that_is_not_an_upload_is_not_sent_again(through_graph):
    store, wire = SessionStore(), _Wire()
    _capture(store, "/api/invitations/send", '{"email":"a@example.test","role":"editor"}',
             "application/json", answer='{"role":"editor"}')
    if through_graph:
        _with_edge(store, "/api/invitations/send", "role", "/save", "role")
    eid = _capture(store, "/save", "role=editor&name=ana")

    res = await _replay(wire, store, entry_id=eid, mutations={"name": "x"})
    assert res["ok"] is True
    assert wire.paths() == ["/save"]


_BLOB_PART = (b'--b1\r\nContent-Disposition: form-data; name="data"; filename="blob"\r\n'
              b'Content-Type: application/octet-stream\r\n\r\nabc\r\n--b1--\r\n')


@pytest.mark.parametrize("path, body, content_type, headers, field, param", [
    ("/api/media", _BLOB_PART, "multipart/form-data; boundary=b1", {}, "ref", "doc"),
    ("/api/media", _BLOB_PART.replace(b'filename="blob"', b"filename*=UTF-8''a.txt"),
     "multipart/form-data; boundary=b1", {}, "ref", "doc"),
    ("/api/media", b"\x89PNG", "image/png", {}, "ref", "doc"),
    ("/api/media", b"PK", "application/zip", {}, "ref", "doc"),
    ("/api/media", b"abc", "text/plain", {"Content-Range": "bytes 0-2/3"}, "ref", "doc"),
    ("/api/upload", '{"data":"YWJj"}', "application/json", {}, "fileId", "doc"),
    ("/api/chunk", "data=YWJj", FORM_TYPE, {}, "ref", "upload_token"),
])
@pytest.mark.parametrize("through_graph", [False, True])
@pytest.mark.asyncio
async def test_upload_is_found_and_its_new_reference_is_used(
        path, body, content_type, headers, field, param, through_graph):
    store = SessionStore()
    _capture(store, path, body, content_type, headers=headers, answer=json.dumps({field: "old-ref"}))
    if through_graph:
        _with_edge(store, path, field, "/save", param)
    eid = _capture(store, "/save", urlencode({param: "old-ref", "name": "ana"}))
    wire = _Wire({path: json.dumps({field: "new-ref"})})

    res = await _replay(wire, store, entry_id=eid, mutations={"name": "x"})
    assert res["upload_refreshed"] == {param: "new-ref"}
    # "upload_token" also reads like a CSRF field, so a page fetch may come first.
    assert wire.paths()[-2:] == [path, "/save"]
    assert dict(parse_qsl(wire.body_of("/save"))) == {param: "new-ref", "name": "x"}


@pytest.mark.parametrize("path, field", [
    ("/api/upload-settings", "role"),   # the path alone
    ("/api/documents", "fileId"),       # the name alone
])
@pytest.mark.asyncio
async def test_json_request_with_only_one_upload_sign_is_not_sent_again(path, field):
    store, wire = SessionStore(), _Wire()
    _capture(store, path, '{"a":1}', "application/json", answer=json.dumps({field: "same-value"}))
    eid = _capture(store, "/save", "ref=same-value")
    await _replay(wire, store, entry_id=eid)
    assert wire.paths() == ["/save"]


@pytest.mark.asyncio
async def test_explicit_upload_entry_id_skips_the_upload_check():
    store = SessionStore()
    first = _capture(store, "/api/tickets", '{"a":1}', "application/json", answer='{"ref":"old-ref"}')
    eid = _capture(store, "/save", "ref=old-ref")
    wire = _Wire({"/api/tickets": '{"ref":"new-ref"}'})
    res = await _replay(wire, store, entry_id=eid, upload_entry_id=first)
    assert res["upload_refreshed"] == {"ref": "new-ref"}
    assert wire.paths() == ["/api/tickets", "/save"]


# ── Safety checks cover every input ──────────────────────────────────────────

_DROP = "q=1;+DROP+TABLE+users--"


@pytest.mark.parametrize("kwargs", [
    {"baseline_body": b"q=1; DROP TABLE users--"},
    {"baseline_body": _DROP.encode()},
    {"baseline_body": quote(_DROP, safe="").encode()},
    {"baseline_body": quote(quote(_DROP, safe=""), safe="").encode()},
    {"baseline_body": b'{"q": "1; DROP\\u0020TABLE\\u0020users"}'},
    {"baseline_body": b'[{"DROP\\u0020TABLE users": 1}]'},
    {"mutations": {"q; DROP TABLE users": "1"}},
    {"query_mutations": {"q; DROP TABLE users": "1"}},
    {"header_mutations": {"X; DROP TABLE users": "1"}},
    {"submit_url": f"{APP}/save?{_DROP}"},
    {"form_url": f"{APP}/page?{_DROP}"},
    {"form_url": f"{APP}/page?q=1;%20DROP%20TABLE%20users"},
    {"upload_file": {"field": "f; DROP TABLE users", "content": "a"}},
    {"upload_file": {"content_type": "text/plain; DROP TABLE users", "content": "a"}},
    {"upload_file": {"content": ["1; DROP TABLE users"]}},
])
@pytest.mark.asyncio
async def test_destructive_input_is_refused_before_anything_is_sent(kwargs):
    wire = _Wire()
    res = await _replay(wire, **{"submit_url": f"{APP}/save", **kwargs})
    assert res["ok"] is False and "destructive payload" in res["error"]
    assert wire.sent == []


@pytest.mark.asyncio
async def test_placeholder_in_the_caller_body_is_refused():
    wire = _Wire()
    res = await _replay(wire, submit_url=f"{APP}/save", baseline_body=b"token=<UNKNOWN>")
    assert res["ok"] is False and "placeholder" in res["error"]
    assert wire.sent == []


@pytest.mark.asyncio
async def test_ordinary_field_names_and_captured_text_are_not_refused():
    store, wire = SessionStore(), _Wire()
    eid = _capture(store, "/ticket", "text=please+reboot+the+server&todo=1")
    res = await _replay(wire, store, entry_id=eid, mutations={"todo": "2", "example": "yes"})
    assert res["ok"] is True
    assert "please+reboot" in wire.body_of("/ticket")


@pytest.mark.asyncio
async def test_imported_destructive_body_is_refused_unless_the_payload_is_replaced():
    store, wire = SessionStore(), _Wire()
    eid = _capture(store, "/save", _DROP, source="imported")
    res = await _replay(wire, store, entry_id=eid, mutations={"other": "1"})
    assert res["ok"] is False and "destructive payload" in res["error"]
    assert wire.sent == []

    assert (await _replay(wire, store, entry_id=eid, mutations={"q": "1"}))["ok"] is True


@pytest.mark.asyncio
async def test_imported_destructive_referer_is_not_fetched():
    store, wire = SessionStore(), _Wire()
    eid = _capture(store, "/save", "_csrf=old", source="imported",
                   headers={"Referer": f"{APP}/page?{_DROP}"})
    res = await _replay(wire, store, entry_id=eid)
    assert res["ok"] is False and "destructive payload" in res["error"]
    assert wire.sent == []


@pytest.mark.asyncio
async def test_imported_destructive_upload_is_refused_before_the_form_page_is_fetched():
    store, wire = SessionStore(), _Wire()
    upload = _capture(store, "/api/upload", '{"data": "DROP TABLE users"}', "application/json",
                      answer='{"fileId":"old-ref"}', source="imported")
    eid = _capture(store, "/save", "_csrf=old&doc=old-ref")
    res = await _replay(wire, store, entry_id=eid, form_url=f"{APP}/page", upload_entry_id=upload)
    assert res["ok"] is False and "destructive payload" in res["error"]
    assert wire.sent == []

    res = await _replay(wire, store, entry_id=eid, upload_entry_id=upload, refresh_upload=False)
    assert res["ok"] is True


# ── Replay as another session ────────────────────────────────────────────────

_HOST = "form.example.test"
_CSRF_PAGE = f'<form action="/save">{_hidden("_csrf", "fresh-csrf")}</form>'


def _login(store, name: str, *, cookies=(), headers=None, host: str = _HOST) -> None:
    store.save_named_session_from_playwright(
        name=name, role="user", auth_headers=headers or {},
        playwright_cookies=[{"name": k, "value": v, "domain": host} for k, v in cookies])


def _workflow_of_user_a(store) -> str:
    """User A opens the form, uploads a file and submits. Returns the submission entry id."""
    of_a = {"Cookie": "sid=user-a; extra=user-a", "X-Api-Key": "key-user-a", "X-User-Id": "user-a",
            "X-CSRF-Token": "csrf-user-a", "Authorization": "Bearer token-user-a", "X-Tenant": "t1",
            "User-Agent": "UA"}
    _capture(store, "/page", "", "", method="GET", headers=of_a, answer=_CSRF_PAGE)
    _capture(store, "/api/media", b"\x89PNG", "image/png", headers=of_a, answer='{"ref":"old-ref"}')
    return _capture(store, "/save", "_csrf=csrf-user-a&doc=old-ref&name=ana",
                    headers={**of_a, "Referer": f"{APP}/page"})


_ANSWERS: Dict[str, object] = {"/page": _CSRF_PAGE, "/api/media": '{"ref":"new-ref"}'}


async def _run_as(store, session: Optional[str], entry_id: str, **args):
    extra = {"session_name": session} if session else {}
    return await run_tool(_ctx(store), "form_replay", {"entry_id": entry_id, **extra, **args})


@pytest.mark.asyncio
async def test_every_step_runs_only_as_the_named_session(monkeypatch):
    wire, store = _tool_wire(monkeypatch, _ANSWERS), SessionStore()
    eid = _workflow_of_user_a(store)
    # A saved session can hold the whole Cookie header of the request it was taken from.
    _login(store, "user_b", cookies=[("sid", "user-b")],
           headers={"X-Api-Key": "key-user-b", "Cookie": "sid=stale; other=stale"})

    res = await _run_as(store, "user_b", eid)
    assert res["ok"] is True
    assert wire.paths() == ["/page", "/api/media", "/save"]
    for path in wire.paths():
        headers = wire.headers_of(path)
        assert headers["cookie"] == "sid=user-b"
        assert headers["x-api-key"] == "key-user-b"
        assert "authorization" not in headers and "x-user-id" not in headers
        assert headers.get("x-csrf-token") in (None, "fresh-csrf")
    assert "user-a" not in repr(wire.sent)
    assert wire.headers_of("/save")["x-csrf-token"] == "fresh-csrf"
    # What is under test, and who the client is, stays.
    assert wire.headers_of("/save")["x-tenant"] == "t1"
    assert wire.headers_of("/save")["user-agent"] == "UA"
    assert res["identity"] == {"session_name": "user_b", "cookies": 1,
                               "dropped_headers": ["Authorization", "X-User-Id"]}
    assert "csrf_not_refreshed" not in res


@pytest.mark.asyncio
async def test_csrf_without_a_fresh_value_never_goes_out_with_the_other_users_header(monkeypatch):
    wire, store = _tool_wire(monkeypatch), SessionStore()  # the pages answer without a token
    eid = _workflow_of_user_a(store)
    _login(store, "user_b", cookies=[("sid", "user-b")])

    res = await _run_as(store, "user_b", eid)
    assert wire.paths() == ["/page", "/api/media", "/save"]
    assert all("x-csrf-token" not in wire.headers_of(path) for path in wire.paths())
    assert "X-CSRF-Token" in res["identity"]["dropped_headers"]
    assert res["csrf_not_refreshed"] == ["_csrf"] and "403" in res["csrf_note"]

    _login(store, "user_c", cookies=[("sid", "user-c"), ("csrf_token", "csrf-user-c")])
    await _run_as(store, "user_c", eid)
    assert wire.headers_of("/save")["x-csrf-token"] == "csrf-user-c"


@pytest.mark.parametrize("session, expected", [
    ("missing", "user_other_host"),       # unknown: the error lists the ones that exist
    ("user_other_host", "no cookies for"),
    ("user_csrf_only", "no cookies for"),  # CSRF and XHR headers do not authenticate
])
@pytest.mark.asyncio
async def test_session_that_cannot_authenticate_sends_nothing(monkeypatch, session, expected):
    wire, store = _tool_wire(monkeypatch), SessionStore()
    eid = _workflow_of_user_a(store)  # its bearer is in history and must not be borrowed
    _login(store, "user_other_host", cookies=[("sid", "b")], host="elsewhere.example")
    _login(store, "user_csrf_only", headers={
        "X-CSRF-Token": "c", "X-Requested-With": "XMLHttpRequest", "Cookie": "sid=b"})
    res = await _run_as(store, session, eid)
    assert res["ok"] is False and expected in res["error"]
    assert wire.sent == []


@pytest.mark.asyncio
async def test_session_name_without_a_store_is_refused():
    ctx = _ctx(None)
    res = await run_tool(ctx, "form_replay", {"submit_url": f"{APP}/save", "session_name": "user_b"})
    assert res["ok"] is False and "session_name" in res["error"]


@pytest.mark.asyncio
async def test_bearer_only_session_works(monkeypatch):
    wire, store = _tool_wire(monkeypatch, _ANSWERS), SessionStore()
    eid = _workflow_of_user_a(store)
    _login(store, "user_b", headers={"Authorization": "Bearer token-user-b"})
    assert (await _run_as(store, "user_b", eid))["ok"] is True
    for path in wire.paths():
        assert wire.headers_of(path)["authorization"] == "Bearer token-user-b"
        assert "cookie" not in wire.headers_of(path)


@pytest.mark.asyncio
async def test_credential_parameter_must_be_replaced_to_run_as_another_session(monkeypatch):
    wire, store = _tool_wire(monkeypatch), SessionStore()
    _login(store, "user_b", cookies=[("sid", "user-b")])
    eid = _capture(store, "/save?access_token=aaa", '{"user":{"apiKey":"bbb"},"n":1}', "application/json")

    res = await _run_as(store, "user_b", eid)
    assert res["ok"] is False
    assert "access_token" in res["error"] and "user.apiKey" in res["error"]
    assert "aaa" not in res["error"] and "bbb" not in res["error"]
    assert wire.sent == []

    res = await _run_as(store, "user_b", eid, query_mutations={"access_token": ""},
                        mutations={"user.apiKey": "own"})
    assert res["ok"] is True


@pytest.mark.asyncio
async def test_without_session_name_the_captured_identity_is_replayed(monkeypatch):
    wire, store = _tool_wire(monkeypatch, _ANSWERS), SessionStore()
    eid = _workflow_of_user_a(store)
    _login(store, "user_b", cookies=[("sid", "user-b")], headers={"X-Api-Key": "key-user-b"})
    res = await _run_as(store, None, eid)
    headers = wire.headers_of("/save")
    assert headers["cookie"] == "sid=user-a; extra=user-a"
    assert headers["x-api-key"] == "key-user-a" and headers["x-user-id"] == "user-a"
    assert headers["authorization"] == "Bearer token-user-a"
    assert headers["x-csrf-token"] == "fresh-csrf"
    assert "identity" not in res and "csrf_not_refreshed" not in res


@pytest.mark.asyncio
async def test_other_users_values_in_the_upload_and_form_page_are_reported_or_refused(monkeypatch):
    wire, store = _tool_wire(monkeypatch), SessionStore()
    _login(store, "user_b", cookies=[("sid", "user-b")])
    part = b'--b1\r\nContent-Disposition: form-data; name="_csrf"\r\n\r\nold\r\n' + _BLOB_PART
    multipart = "multipart/form-data; boundary=b1"
    first = _capture(store, "/api/media", part, multipart, answer='{"ref":"ref-1"}')
    eid = _capture(store, "/save", "doc=ref-1")
    res = await _run_as(store, "user_b", eid, upload_entry_id=first)
    assert res["csrf_not_refreshed"] == ["upload:_csrf"]

    wire.sent.clear()
    keyed = _capture(store, "/api/media?api_key=aaa", part, multipart, answer='{"ref":"ref-1"}')
    res = await _run_as(store, "user_b", eid, upload_entry_id=keyed)
    assert res["ok"] is False and "refresh_upload" in res["error"]
    linked = _capture(store, "/save", "a=1", headers={"Referer": f"{APP}/page?session_id=aaa"})
    res = await _run_as(store, "user_b", linked)
    assert res["ok"] is False and "form_url" in res["error"]
    assert wire.sent == []
