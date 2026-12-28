"""Unit and browser tests for AgentBrowser snapshot 2.0, file-upload handling,
and constraint-aware form canaries (Etapa 1)."""

from __future__ import annotations

import time
from types import SimpleNamespace

import pytest

from dast.ai import canaries
from dast.browser.agent_browser import AgentBrowser, _SNAPSHOT_JS
from dast.tools import ToolContext, run_tool


class _AllowScope:
    def is_in_scope(self, url: str) -> bool:
        return True


def test_form_file_payload_matches_accept_and_field_hints() -> None:
    png = canaries.form_file_payload("image/png", "avatar")
    assert png["name"].endswith(".png")
    assert png["mimeType"] == "image/png"
    assert png["buffer"].startswith(b"\x89PNG")

    pdf = canaries.form_file_payload(".pdf", "invoice")
    assert pdf["name"].endswith(".pdf")
    assert pdf["mimeType"] == "application/pdf"
    assert pdf["buffer"].startswith(b"%PDF-1.4")

    csv = canaries.form_file_payload("text/csv", "rows")
    assert csv["mimeType"] == "text/csv"
    assert canaries.FORM_CANARY_MARKER.encode() in csv["buffer"]

    txt = canaries.form_file_payload("", "document")
    assert txt["name"].endswith(".txt")
    assert txt["mimeType"] == "text/plain"


def test_form_field_value_respects_constraints_and_password_confirmation() -> None:
    assert canaries.form_field_value("number", "quantity", min_val="10", max_val="50") == "10"
    assert canaries.form_field_value("number", "quantity", min_val="-5", max_val="0") == "0"
    assert len(canaries.form_field_value("text", "code", maxlength=5)) == 5
    # Password and confirm_password receive identical values so wizard validation passes.
    pw = canaries.form_field_value("password", "new_password")
    pw_confirm = canaries.form_field_value("password", "confirm_password")
    assert pw == pw_confirm


class _FakeStore:
    def __init__(self, entries):
        self._entries = entries

    def in_scope_entries(self):
        return list(self._entries)


def test_recent_proxy_requests_filters_static_and_agent_entries() -> None:
    now = time.time()
    entries = [
        SimpleNamespace(id="e-old", ts=now - 50, source="copilot", method="GET",
                        path="/api/old", url="https://app.test/api/old", response_status=200),
        SimpleNamespace(id="e-js", ts=now + 1, source="copilot", method="GET",
                        path="/static/app.js", url="https://app.test/static/app.js", response_status=200),
        SimpleNamespace(id="e-scan", ts=now + 1, source="agent", method="POST",
                        path="/api/import", url="https://app.test/api/import", response_status=400),
        SimpleNamespace(id="e-api", ts=now + 2, source="copilot", method="POST",
                        path="/api/import", url="https://app.test/api/import", response_status=201),
    ]
    browser = object.__new__(AgentBrowser)
    browser._store = _FakeStore(entries)
    recent = browser._recent_proxy_requests(since_ts=now)
    assert recent == [{
        "entry_id": "e-api",
        "method": "POST",
        "url": "https://app.test/api/import",
        "status": 201,
    }]


class _FileInputPage:
    def __init__(self) -> None:
        self.url = "https://app.test/upload"
        self.uploaded = None
        self.clicked = None

    async def fill(self, selector: str, value: str, timeout: int = 10000) -> None:
        raise RuntimeError('Error: Input of type "file" cannot be filled')

    async def set_input_files(self, selector: str, payload: dict, timeout: int = 10000) -> None:
        self.uploaded = (selector, payload)

    async def click(self, selector: str, timeout: int = 10000) -> None:
        self.clicked = selector

    async def wait_for_function(self, *args, **kwargs):
        return True

    async def title(self) -> str:
        return "Upload Console"

    async def evaluate(self, js: str):
        return {
            "forms": [],
            "fields": [],
            "buttons": [],
            "links": [],
            "active_modal": {"id": "dlg", "title": "Import Package", "text": "Select PDF", "fields": [], "buttons": []},
            "alerts": ["Invalid CSRF token"],
            "page_digest": {"headings": ["Upload Console"], "tables": [], "text_excerpt": "Upload Console"},
        }


@pytest.mark.asyncio
async def test_fill_auto_recovers_on_file_input_and_click_reports_triggered_requests() -> None:
    page = _FileInputPage()
    browser = object.__new__(AgentBrowser)
    browser._last_dialog = None
    browser._dialog_count = 0

    async def _ensure():
        return page

    browser._ensure_page = _ensure
    now = time.time()
    browser._store = _FakeStore([
        SimpleNamespace(id="e-99", ts=now + 60, source="copilot", method="POST",
                        path="/api/upload", url="https://app.test/api/upload", response_status=200),
    ])

    fill_res = await browser.fill("input[name='attachment']", "report.pdf")
    assert fill_res["ok"] is True
    assert fill_res["filename"] == "report.pdf"
    assert "input type='file'" in fill_res["note"]
    assert page.uploaded is not None
    assert page.uploaded[1]["buffer"].startswith(b"%PDF-1.4")

    click_res = await browser.click("#submit-btn")
    assert click_res["ok"] is True
    assert click_res["triggered_requests"] == [{
        "entry_id": "e-99",
        "method": "POST",
        "url": "https://app.test/api/upload",
        "status": 200,
    }]

    snap = await browser.snapshot()
    assert snap["active_modal"]["title"] == "Import Package"
    assert snap["alerts"] == ["Invalid CSRF token"]
    assert snap["recent_requests"][0]["entry_id"] == "e-99"


def _browser_on(page) -> AgentBrowser:
    browser = object.__new__(AgentBrowser)
    browser._last_dialog = None
    browser._dialog_count = 0

    async def _ensure():
        return page

    browser._ensure_page = _ensure
    return browser


@pytest.mark.asyncio
@pytest.mark.parametrize("message", [
    'Page.fill: Error: Input of type "checkbox" cannot be filled',
    'Page.fill: Error: Input of type "radio" cannot be filled',
    "Page.fill: Error: Element is not an <input>, <textarea>, <select> or [contenteditable]",
])
async def test_fill_reports_errors_that_are_not_about_file_inputs(message) -> None:
    class _Page(_FileInputPage):
        async def fill(self, selector: str, value: str, timeout: int = 10000) -> None:
            raise RuntimeError(message)

    page = _Page()
    with pytest.raises(RuntimeError, match="Page.fill"):
        await _browser_on(page).fill("#field", "report.pdf")
    assert page.uploaded is None


@pytest.mark.asyncio
async def test_fill_tells_file_inputs_from_checkboxes_in_real_chromium() -> None:
    """The match depends on Playwright's wording, so check it against the installed one."""
    pw_mod = pytest.importorskip("playwright.async_api")
    async with pw_mod.async_playwright() as pw:
        try:
            chromium = await pw.chromium.launch(headless=True)
        except Exception as exc:
            pytest.skip(f"Chromium binary unavailable: {exc}")
        try:
            page = await chromium.new_page()
            await page.set_content('<input id="doc" type="file"><input id="agree" type="checkbox">')
            browser = _browser_on(page)
            uploaded = await browser.fill("#doc", "report.pdf")
            attached = await page.evaluate("document.getElementById('doc').files[0].name")
            with pytest.raises(pw_mod.Error, match='"checkbox" cannot be filled'):
                await browser.fill("#agree", "yes", timeout_ms=2000)
        finally:
            await chromium.close()
    assert uploaded["ok"] is True
    assert attached == "report.pdf"


@pytest.mark.asyncio
async def test_browser_upload_file_tool_enforces_payload_safety() -> None:
    page = _FileInputPage()
    browser = object.__new__(AgentBrowser)
    browser._last_dialog = None
    browser._dialog_count = 0

    async def _ensure():
        return page

    browser._ensure_page = _ensure
    ctx = ToolContext(settings=_AllowScope(), browser=browser)

    blocked = await run_tool(ctx, "browser_upload_file", {
        "selector": "input[name='attachment']",
        "filename": "notes.txt",
        "content": "1; DROP TABLE users--",
    })
    assert blocked["ok"] is False
    assert "destructive content refused" in blocked["error"]
    assert "safe_variant" in blocked

    allowed = await run_tool(ctx, "browser_upload_file", {
        "selector": "input[name='attachment']",
        "filename": "benign.txt",
        "content": "hello world",
        "mime_type": "text/plain",
    })
    assert allowed["ok"] is True
    assert allowed["filename"] == "benign.txt"
    assert allowed["bytes"] == 11


@pytest.mark.asyncio
async def test_snapshot_js_extracts_modal_alerts_and_tables_in_real_chromium() -> None:
    pw_mod = pytest.importorskip("playwright.async_api")
    html = """<!doctype html><html><head><title>Portal</title></head><body>
      <h1>Admin Portal</h1>
      <table>
        <thead><tr><th>User</th><th>Role</th></tr></thead>
        <tbody><tr><td>alice@acme.test</td><td>owner</td></tr></tbody>
      </table>
      <div role="alert" class="toast-error">Validation failed: CSRF token expired</div>
      <div role="dialog" aria-modal="true" id="upload-dlg" style="display:block;width:400px;height:260px">
        <h2>Upload Evidence</h2>
        <form action="/api/evidence" method="post">
          <input type="text" name="label" aria-invalid="true" value="bad" />
          <input type="file" name="doc" accept=".pdf" style="opacity:0;width:0;height:0" />
          <button type="submit">Send File</button>
        </form>
      </div>
    </body></html>"""
    async with pw_mod.async_playwright() as pw:
        try:
            browser = await pw.chromium.launch(headless=True)
        except Exception as exc:
            pytest.skip(f"Chromium binary unavailable: {exc}")
        try:
            page = await browser.new_page()
            await page.set_content(html)
            snap = await page.evaluate(_SNAPSHOT_JS)
        finally:
            await browser.close()

    assert snap["active_modal"] is not None
    assert snap["active_modal"]["id"] == "upload-dlg"
    assert snap["active_modal"]["title"] == "Upload Evidence"
    modal_field_names = {f["name"]: f for f in snap["active_modal"]["fields"]}
    assert modal_field_names["doc"]["type"] == "file"
    assert modal_field_names["doc"]["accept"] == ".pdf"
    assert modal_field_names["doc"]["hidden"] is False
    assert modal_field_names["label"]["invalid"] is True
    assert "Validation failed: CSRF token expired" in snap["alerts"]
    assert snap["page_digest"]["headings"] == ["Admin Portal", "Upload Evidence"]
    assert snap["page_digest"]["tables"] == [{
        "headers": ["User", "Role"],
        "rows": 1,
        "sample": ["alice@acme.test", "owner"],
    }]
