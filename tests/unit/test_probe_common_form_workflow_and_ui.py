"""Unit tests for Phase 2.2:
  1. `_entry_to_check_target` + `_inject_body` + `probe_common.prepare_stateful_target`
     transparently handling `double-url-encoded` (`%3D`/`%26`) form bodies, single-use
     CSRF refresh (discovered from proxy history even without Referer), rotated Set-Cookie
     propagation, and upstream upload pre-step (`tmpname`) refresh during background
     `VulnAgent` scans (`FileReadAgent` & `XssAgent`).
  2. Dashboard REST endpoint `POST /api/form-replay/{entry_id}` (and alias
     `POST /api/entries/{entry_id}/form-replay`).
"""

from __future__ import annotations

import asyncio
import json
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qsl, urlsplit

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from dast.agents.file_read_agent import FileReadAgent
from dast.agents.xss_agent import XssAgent
from dast.proxy.api.context import DashboardContext
from dast.proxy.api.proxy_routes import make_router
from dast.proxy.check_target_adapter import _entry_to_check_target
from dast.proxy.session_store import SessionStore
from dast.scanners.active_checks import _inject_body
from tests.live import lab_app


def _resp(status: int = 200, text: str = "", headers: dict | None = None):
    m = MagicMock()
    m.status_code = status
    m.text = text
    hdrs = {"content-type": "text/html; charset=utf-8"}
    if headers:
        hdrs.update(headers)
    m.headers = hdrs
    m.content = text.encode("utf-8")
    req = MagicMock()
    req.method = "POST"
    req.url = "http://127.0.0.1:5055/workflow/open/ticket-submit"
    req.headers = {}
    req.content = b""
    m.request = req
    return m


# ── 1. Double-URL-encoded extraction & _inject_body round-trip ───────────────

def test_inject_body_preserves_double_url_encoded_wire_format():
    raw_double = (
        "__RequestVerificationToken%3Dwftok_init"
        "%26uploader-0-tmpname%3Dchunk_1122"
        "%26subject%3DBilling%2520issue"
    )
    mutated = _inject_body(
        raw_double,
        "uploader-0-tmpname",
        "../../../../etc/passwd",
        "application/x-www-form-urlencoded",
    )
    # Separators must remain double-encoded (%3D and %26), never collapsed to raw = / &
    assert "%3D" in mutated or "%3d" in mutated
    assert "%26" in mutated
    parsed_fields = lab_app._extract_double_encoded_fields({}, mutated)
    assert parsed_fields["uploader-0-tmpname"] == "../../../../etc/passwd"
    assert parsed_fields["__RequestVerificationToken"] == "wftok_init"


@pytest.mark.asyncio
async def test_file_read_agent_solves_double_encoded_single_use_csrf_ticket_submit_without_referer(monkeypatch):
    """Real browser workflow simulation in background Agentless scan:
      - User visited `GET /workflow/open/ticket-form` (receiving a single-use `wftok_...` token)
      - Browser uploaded a chunk via `POST /workflow/open/ticket-chunk` (`{"tmpname": "chunk_..."}`)
      - Browser submitted a DOUBLE-URL-ENCODED `POST /workflow/open/ticket-submit` WITHOUT Referer
        (consuming `wftok_...`!).
      - `FileReadAgent` must extract the double-encoded parameters, discover `/ticket-form` from
        history, mint a fresh single-use CSRF token on every LFI probe, re-encode as `%3D`/`%26`,
        and confirm LFI on `/open` while keeping `0 FP` on `/fixed`!
    """
    lab_app.reset_workflow_state()

    async def _no_mut(*a, **k):
        return None

    monkeypatch.setattr("dast.agents.file_read_agent.next_payload", _no_mut)

    for ver in ("open", "fixed"):
        store = SessionStore()
        # 1. GET form page -> mints a real single-use CSRF token
        _, ctype_f, html_form = lab_app.answer(f"/workflow/{ver}/ticket-form", {}, method="GET")
        fid = store.new_entry("GET", f"http://127.0.0.1:5055/workflow/{ver}/ticket-form", {}, None, source="proxy")
        store.complete_entry(fid, 200, {"content-type": ctype_f}, html_form.encode(), 3.0)

        # Extract the real single-use token from form HTML
        import re
        tok_m = re.search(r'name="__RequestVerificationToken"\s+value="([^"]+)"', html_form)
        assert tok_m is not None
        first_tok = tok_m.group(1)
        assert first_tok.startswith("wftok_")

        # 2. POST upload chunk -> mints a real chunk_xxxx handle
        _, ctype_c, chunk_json = lab_app.answer(
            f"/workflow/{ver}/ticket-chunk", {"file": "hello"}, method="POST"
        )
        cid = store.new_entry(
            "POST",
            f"http://127.0.0.1:5055/workflow/{ver}/ticket-chunk",
            {"content-type": "application/x-www-form-urlencoded"},
            b"file=hello",
            source="proxy",
        )
        store.complete_entry(cid, 200, {"content-type": ctype_c}, chunk_json.encode(), 3.0)
        chunk_id = json.loads(chunk_json)["tmpname"]

        # 3. Browser submits double-URL-encoded POST WITHOUT Referer, CONSUMING first_tok!
        double_body = (
            f"__RequestVerificationToken%3D{first_tok}"
            f"%26uploader-0-tmpname%3D{chunk_id}"
            f"%26subject%3DBilling"
        )
        st_sub, ct_sub, txt_sub = lab_app.answer(
            f"/workflow/{ver}/ticket-submit", {"_raw_body": double_body}, method="POST"
        )
        assert st_sub == 200  # first_tok is now consumed and dead!
        sid = store.new_entry(
            "POST",
            f"http://127.0.0.1:5055/workflow/{ver}/ticket-submit",
            {"content-type": "application/x-www-form-urlencoded"},
            double_body.encode(),
            source="proxy",
        )
        store.complete_entry(sid, st_sub, {"content-type": ct_sub}, txt_sub.encode(), 4.0)

        target = _entry_to_check_target(store.get_entry(sid), store=store)
        assert target is not None
        param_names = [p["name"] for p in target.params if p["location"] == "body"]
        assert "uploader-0-tmpname" in param_names
        assert target.csrf_form is not None
        assert target.csrf_form["source_url"] == f"http://127.0.0.1:5055/workflow/{ver}/ticket-form"
        assert target.upload_form is not None
        assert target.upload_form["url"] == f"http://127.0.0.1:5055/workflow/{ver}/ticket-chunk"

        async def _serve_lab(client, method, url, headers, body):
            parsed = urlsplit(url)
            fields = dict(parse_qsl(parsed.query, keep_blank_values=True))
            if body:
                fields.update(dict(parse_qsl(str(body), keep_blank_values=True)))
                fields["_raw_body"] = str(body)
            st, ct, tx = lab_app.answer(parsed.path, fields, method=method)
            return _resp(status=st, text=tx, headers={"content-type": ct})

        with patch("dast.agents.file_read_agent._send", side_effect=_serve_lab):
            findings = await FileReadAgent().run_safe(target, MagicMock())

        if ver == "open":
            assert len(findings) == 1
            assert findings[0].attack_type == "lfi"
            assert findings[0].parameter == "uploader-0-tmpname"
        else:
            assert findings == []


@pytest.mark.asyncio
async def test_prepare_stateful_target_refreshes_upload_handle_when_fuzzing_sibling_field(monkeypatch):
    """When fuzzing a sibling field (`subject`) rather than `uploader-0-tmpname`,
    `prepare_stateful_target` re-runs the upload pre-step and binds the fresh `tmpname`."""
    async def _no_mut(*a, **k):
        return None

    async def _no_browser(url, port, cookie=""):
        return False, "csp_or_sink"

    monkeypatch.setattr("dast.agents.xss_agent.next_payload", _no_mut)
    monkeypatch.setattr("dast.agents.xss_agent._browser_confirm", _no_browser)
    monkeypatch.setattr("dast.agents.xss_agent.get_filtered_payloads", lambda *a, **k: ["<img src=x onerror=alert(1)>"])

    store = SessionStore()
    cid = store.new_entry(
        "POST",
        "http://app.test/api/upload-chunk",
        {"content-type": "application/x-www-form-urlencoded"},
        b"file=bytes",
        source="proxy",
    )
    store.complete_entry(cid, 200, {"content-type": "application/json"}, b'{"tmpname": "chunk_old"}', 2.0)

    sid = store.new_entry(
        "POST",
        "http://app.test/api/submit",
        {"content-type": "application/x-www-form-urlencoded"},
        b"uploader-0-tmpname=chunk_old&subject=hello",
        source="proxy",
    )
    store.complete_entry(sid, 200, {"content-type": "text/html"}, b"<p>ok</p>", 2.0)

    target = _entry_to_check_target(store.get_entry(sid), store=store)
    assert target is not None and target.upload_form is not None

    seen_tmpnames: list[str] = []
    mint_counter = {"n": 0}

    async def _fake_send(client, method, url, headers, body):
        if url.endswith("/upload-chunk"):
            mint_counter["n"] += 1
            return _resp(
                200,
                json.dumps({"tmpname": f"chunk_fresh_{mint_counter['n']}"}),
                headers={"content-type": "application/json"},
            )
        fields = dict(parse_qsl(str(body or ""), keep_blank_values=True))
        seen_tmpnames.append(fields.get("uploader-0-tmpname", ""))
        return _resp(200, "<p>clean</p>")

    # Restrict params to `subject` so we observe sibling upload refresh
    target.params = [p for p in target.params if p["name"] == "subject"]
    with patch("dast.agents.xss_agent._send", side_effect=_fake_send):
        await XssAgent().run_safe(target, MagicMock())

    assert any(t.startswith("chunk_fresh_") for t in seen_tmpnames)


# ── 2. Dashboard REST API `/api/form-replay/{entry_id}` ──────────────────────

def test_dashboard_form_replay_api_endpoint_refreshes_csrf_and_mutates(monkeypatch):
    lab_app.reset_workflow_state()
    store = SessionStore()

    _, ct_f, html_form = lab_app.answer("/workflow/open/ticket-form", {}, method="GET")
    fid = store.new_entry("GET", "http://127.0.0.1:5055/workflow/open/ticket-form", {}, None, source="proxy")
    store.complete_entry(fid, 200, {"content-type": ct_f}, html_form.encode(), 2.0)

    sid = store.new_entry(
        "POST",
        "http://127.0.0.1:5055/workflow/open/ticket-submit",
        {"content-type": "application/x-www-form-urlencoded"},
        b"__RequestVerificationToken%3Dexpired_tok%26uploader-0-tmpname%3Dchunk_seed%26subject%3DBilling",
        source="proxy",
    )
    store.complete_entry(sid, 200, {"content-type": "text/html"}, b"<p>Ticket submitted</p>", 2.0)

    class _FakeAsyncClient:
        def __init__(self, **kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            pass

        async def request(self, method: str, url: str, headers=None, content=None):
            parsed = urlsplit(url)
            raw_body = (content or b"").decode("utf-8", errors="replace")
            fields = dict(parse_qsl(parsed.query, keep_blank_values=True))
            if raw_body:
                fields.update(dict(parse_qsl(raw_body, keep_blank_values=True)))
                fields["_raw_body"] = raw_body
            st, ct, tx = lab_app.answer(parsed.path, fields, method=method)
            return httpx.Response(
                status_code=st,
                headers={"content-type": ct},
                content=tx.encode("utf-8"),
                request=httpx.Request(method, url),
            )

    monkeypatch.setattr(httpx, "AsyncClient", _FakeAsyncClient)

    app = FastAPI()
    ctx = DashboardContext(store=store, scan_queue=asyncio.Queue())
    app.include_router(make_router(ctx))
    client = TestClient(app)

    res = client.post(
        f"/api/entries/{sid}/form-replay",
        json={"mutations": {"uploader-0-tmpname": "../../../../etc/passwd"}},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["ok"] is True
    assert data["status"] == 200
    assert data["encoding_used"] == "double-url-encoded"
    assert "__RequestVerificationToken" in data["csrf_refreshed"]
    assert "root:x:0:0:" in data["body"]

    # Missing entry returns 404
    assert client.post("/api/form-replay/does-not-exist", json={}).status_code == 404
