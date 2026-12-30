"""Unit tests for Phase 2.1:
  1. Non-GET (POST/PUT/PATCH/multipart) reflected XSS browser confirmation via
     ContextVar-bound server response fulfillment (preserving Content-Type and CSP).
  2. Bounded Post-Seed Read Sweep in `seed_taint_markers` + `_collect_host_read_urls`
     prefix ranking, automatically connecting `POST /profile-note` -> `GET /team-directory`
     in `TaintStore` without body links or redirects.
  3. Cross-endpoint `sink_url` routing in `ScanWorker` onto the vulnerable sink `ProxyEntry`.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch
from urllib.parse import parse_qsl, urlsplit

import pytest

from dast.agents import xss_agent
from dast.agents.xss_agent import XssAgent, _CONFIRM_HTTP_RESPONSE, _extract_fulfill_headers
from dast.proxy.check_target_adapter import _entry_to_check_target
from dast.proxy.session_store import SessionStore
from dast.scanners.active_checks import CheckTarget, seed_taint_markers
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
    req.url = "http://127.0.0.1:5055/workflow/open/modal-import"
    req.headers = {}
    req.content = b""
    m.request = req
    return m


# ── 1. Non-GET POST/Multipart XSS browser confirmation ───────────────────────

def test_extract_fulfill_headers_preserves_security_headers_only():
    resp = _resp(
        200,
        "<h1>ok</h1>",
        headers={
            "Content-Type": "text/html; charset=utf-8",
            "Content-Security-Policy": "default-src 'none'",
            "Content-Length": "9999",
            "Transfer-Encoding": "chunked",
            "X-Content-Type-Options": "nosniff",
        },
    )
    out = _extract_fulfill_headers(resp)
    assert out["content-type"] == "text/html; charset=utf-8"
    assert out["content-security-policy"] == "default-src 'none'"
    assert out["x-content-type-options"] == "nosniff"
    assert "content-length" not in out
    assert "transfer-encoding" not in out


@pytest.mark.asyncio
async def test_post_xss_binds_confirm_response_into_browser_confirm_without_changing_signature(monkeypatch):
    """`XssAgent` must keep `_browser_confirm`'s 3-arg signature while binding the POST
    confirmation response into `_CONFIRM_HTTP_RESPONSE` for Playwright fulfillment."""
    captured_seeded = {}

    async def _fake_browser_confirm(url, proxy_port, cookie_header=""):
        seeded = _CONFIRM_HTTP_RESPONSE.get(None)
        captured_seeded["resp"] = seeded
        return (seeded is not None and "DAST_XSS_CONFIRM" in seeded.text), "confirmed"

    async def _no_mut(*a, **k):
        return None

    monkeypatch.setattr("dast.agents.xss_agent._browser_confirm", _fake_browser_confirm)
    monkeypatch.setattr("dast.agents.xss_agent.next_payload", _no_mut)
    monkeypatch.setattr(
        "dast.agents.xss_agent.get_filtered_payloads",
        lambda *a, **k: ["<img src=x onerror=alert(1)>"],
    )

    async def _serve_lab(client, method, url, headers, body):
        parsed = urlsplit(url)
        fields = dict(parse_qsl(body or "", keep_blank_values=True))
        status, ctype, text = lab_app.answer(parsed.path, fields, method=method)
        return _resp(status=status, text=text, headers={"content-type": ctype})

    open_target = CheckTarget(
        method="POST",
        url="http://127.0.0.1:5055/workflow/open/modal-import",
        headers={"content-type": "application/x-www-form-urlencoded"},
        body="title=Q4+Summary&attachment=seed.txt",
        params=[
            {"name": "title", "location": "body", "value": "Q4 Summary"},
            {"name": "attachment", "location": "body", "value": "seed.txt"},
        ],
    )
    fixed_target = CheckTarget(
        method="POST",
        url="http://127.0.0.1:5055/workflow/fixed/modal-import",
        headers={"content-type": "application/x-www-form-urlencoded"},
        body="title=Q4+Summary&attachment=seed.txt",
        params=[
            {"name": "title", "location": "body", "value": "Q4 Summary"},
            {"name": "attachment", "location": "body", "value": "seed.txt"},
        ],
    )

    with patch("dast.agents.xss_agent._send", side_effect=_serve_lab):
        open_findings = await XssAgent().run_safe(open_target, MagicMock())
        fixed_findings = await XssAgent().run_safe(fixed_target, MagicMock())

    # ContextVar must always be cleaned up after run
    assert _CONFIRM_HTTP_RESPONSE.get(None) is None
    assert captured_seeded["resp"] is not None
    assert len(open_findings) == 1
    assert open_findings[0].browser_confirmed is True
    assert open_findings[0].bypass_validation is True
    assert fixed_findings == []


@pytest.mark.asyncio
async def test_browser_confirm_once_respects_csp_on_fulfilled_post_response(monkeypatch):
    """When the fulfilled POST response carries a Content-Security-Policy header and
    no JS dialog fires, the DOM text fallback must NOT override CSP to True."""
    routed_fulfills = []

    class _FakeRoute:
        def __init__(self, resource_type: str):
            self.request = MagicMock(resource_type=resource_type)

        async def fulfill(self, status, headers, body):
            routed_fulfills.append((status, headers, body))

        async def continue_(self):
            pass

    class _FakePage:
        def __init__(self):
            self._handler = None

        async def route(self, pattern, handler):
            self._handler = handler

        def on(self, event, cb):
            pass

        async def goto(self, url, **kw):
            if self._handler:
                await self._handler(_FakeRoute("document"))
                await self._handler(_FakeRoute("image"))
            return None

        async def wait_for_timeout(self, ms):
            pass

        async def content(self):
            return '<html><body><img src=x onerror=alert("DAST_XSS_CONFIRM")></body></html>'

    class _FakeCtx:
        async def add_cookies(self, cookies):
            pass

        async def new_page(self):
            return _FakePage()

    class _FakeBrowser:
        async def new_context(self, **kw):
            return _FakeCtx()

        async def close(self):
            pass

    class _FakePw:
        chromium = MagicMock()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            pass

    monkeypatch.setattr("playwright.async_api.async_playwright", lambda: _FakePw())
    monkeypatch.setattr(xss_agent, "launch_chromium", AsyncMock(return_value=_FakeBrowser()))

    strict_csp_resp = _resp(
        200,
        '<html><body><img src=x onerror=alert("DAST_XSS_CONFIRM")></body></html>',
        headers={"content-security-policy": "default-src 'none'"},
    )
    tok = _CONFIRM_HTTP_RESPONSE.set(strict_csp_resp)
    try:
        confirmed, reason = await xss_agent._browser_confirm_once(
            "http://app.test/post-sink", 8080
        )
    finally:
        _CONFIRM_HTTP_RESPONSE.reset(tok)

    assert len(routed_fulfills) == 1
    assert routed_fulfills[0][1]["content-security-policy"] == "default-src 'none'"
    assert confirmed is False
    assert reason == "csp_or_sink"


# ── 2. Post-Seed Read Sweep & Cross-Endpoint Stored XSS Discovery ────────────

@pytest.mark.asyncio
async def test_post_seed_read_sweep_discovers_unlinked_stored_xss_and_zeros_fixed_twin(monkeypatch):
    """End-to-end deterministic flow:
      1. Proxy history holds `POST /workflow/open/profile-note` + `GET /workflow/open/team-directory?view=all`
         (visited BEFORE taint seeding, with zero link/redirect in the POST JSON response).
      2. `_entry_to_check_target` populates `host_read_urls` prioritizing `/workflow/open/team-directory`.
      3. `seed_taint_markers` sweeps `host_read_urls`, lighting up `TaintStore`.
      4. `XssAgent` confirms Stored XSS with `sink_url` pointing to `/workflow/open/team-directory?view=all`,
         while `/workflow/fixed/profile-note` -> `/workflow/fixed/team-directory` produces `0 FP`.
    """
    lab_app.reset_workflow_state()

    async def _no_mut(*a, **k):
        return None

    monkeypatch.setattr("dast.agents.xss_agent.next_payload", _no_mut)
    monkeypatch.setattr(
        "dast.agents.xss_agent.get_filtered_payloads",
        lambda *a, **k: ["<img src=x onerror=alert(1)>"],
    )

    store = SessionStore()
    # Capture both open and fixed pairs in proxy history (GET visited before scan!)
    open_post_id = store.new_entry(
        "POST",
        "http://127.0.0.1:5055/workflow/open/profile-note",
        {"content-type": "application/json"},
        b'{"bio": "Security Engineer"}',
        source="proxy",
    )
    store.complete_entry(open_post_id, 200, {"content-type": "application/json"}, b'{"ok": true}', 3.0)

    fixed_get_id = store.new_entry(
        "GET",
        "http://127.0.0.1:5055/workflow/fixed/team-directory?view=all",
        {},
        None,
        source="proxy",
    )
    store.complete_entry(fixed_get_id, 200, {"content-type": "text/html"}, b"<h1>Team Directory</h1>", 3.0)

    open_get_id = store.new_entry(
        "GET",
        "http://127.0.0.1:5055/workflow/open/team-directory?view=all",
        {},
        None,
        source="proxy",
    )
    store.complete_entry(open_get_id, 200, {"content-type": "text/html"}, b"<h1>Team Directory</h1>", 3.0)

    fixed_post_id = store.new_entry(
        "POST",
        "http://127.0.0.1:5055/workflow/fixed/profile-note",
        {"content-type": "application/json"},
        b'{"bio": "Security Engineer"}',
        source="proxy",
    )
    store.complete_entry(fixed_post_id, 200, {"content-type": "application/json"}, b'{"ok": true}', 3.0)

    open_target = _entry_to_check_target(store.get_entry(open_post_id), store=store)
    fixed_target = _entry_to_check_target(store.get_entry(fixed_post_id), store=store)
    assert open_target is not None and fixed_target is not None
    # Prefix ranking puts /workflow/open/team-directory FIRST for /workflow/open/profile-note
    assert open_target.host_read_urls[0] == "http://127.0.0.1:5055/workflow/open/team-directory?view=all"
    assert fixed_target.host_read_urls[0] == "http://127.0.0.1:5055/workflow/fixed/team-directory?view=all"

    import json as _json

    async def _serve_lab(client, method, url, headers, body, **kw):
        parsed = urlsplit(url)
        fields = dict(parse_qsl(parsed.query, keep_blank_values=True))
        ctype_in = ""
        for k, v in (headers or {}).items():
            if k.lower() == "content-type":
                ctype_in = str(v).lower()
        if body:
            if "json" in ctype_in or str(body).lstrip().startswith("{"):
                fields.update(_json.loads(body))
            else:
                fields.update(dict(parse_qsl(str(body), keep_blank_values=True)))
        status, ctype, text = lab_app.answer(parsed.path, fields, method=method)
        return _resp(status=status, text=text, headers={"content-type": ctype})

    with patch("dast.scanners.active_checks._send", side_effect=_serve_lab), \
         patch("dast.agents.xss_agent._send", side_effect=_serve_lab):
        await seed_taint_markers(open_target, MagicMock(), store.taint_store)
        await seed_taint_markers(fixed_target, MagicMock(), store.taint_store)

        assert store.taint_store.cross_endpoint_sinks_for(open_target.url, "bio") == [
            "http://127.0.0.1:5055/workflow/open/team-directory?view=all"
        ]

        open_findings = await XssAgent().run_safe(open_target, MagicMock())
        fixed_findings = await XssAgent().run_safe(fixed_target, MagicMock())

    assert len(open_findings) == 1
    f = open_findings[0]
    assert f.title == "Stored Cross-Site Scripting (XSS)"
    assert f.sink_url == "http://127.0.0.1:5055/workflow/open/team-directory?view=all"
    assert f.proof_level == 3
    assert fixed_findings == []

    # Verify sink_url routing in SessionStore resolves to open_get_id
    matched_sink = store._best_entry_for_url(f.sink_url, "GET")
    assert matched_sink == open_get_id
