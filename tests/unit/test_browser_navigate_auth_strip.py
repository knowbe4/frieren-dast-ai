"""browser_navigate must drop caller-supplied auth headers (dast/tools/browser_tools.py).

browser_navigate rides the agent-browser CONTEXT's own cookie jar. A copilot that pastes a
raw Cookie / X-CSRF-Token / Authorization into the navigate args would corrupt that session
(landing on /app/login) or leak a stale/foreign credential. It must strip them exactly like
browser_fetch / send_request, via the shared strip_caller_auth_headers helper — and tell the
model it did. Mirrors the strip contract the other context-authenticated tools emit.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from dast.proxy.auth_headers import strip_caller_auth_headers
from dast.tools.browser_tools import _navigate


class _FakeBrowser:
    def __init__(self):
        self.navigated_url = None

    async def navigate(self, url, **kwargs):
        self.navigated_url = url
        return {"ok": True, "url": url, "status": 200, "title": "App"}


def _ctx(browser):
    return SimpleNamespace(browser=browser, is_in_scope=lambda u: True)


# ── the shared helper ────────────────────────────────────────────────────────

def test_strip_caller_auth_headers_removes_all_auth_header_names():
    headers = {
        "Cookie": "_knowbe4_session_new=abc; CSRF-TOKEN=xyz",
        "X-CSRF-Token": "xyz",
        "X-XSRF-Token": "xyz",
        "Authorization": "Bearer t",
        "Content-Type": "application/json",
    }
    stripped = strip_caller_auth_headers(headers)
    assert set(s.lower() for s in stripped) == {
        "cookie", "x-csrf-token", "x-xsrf-token", "authorization"}
    # A non-auth header is left intact.
    assert headers == {"Content-Type": "application/json"}


def test_strip_caller_auth_headers_is_case_insensitive_and_null_safe():
    headers = {"cookie": "a=b", "x-Csrf-Token": "t"}
    assert set(s.lower() for s in strip_caller_auth_headers(headers)) == {
        "cookie", "x-csrf-token"}
    assert headers == {}
    # None / non-mapping is a no-op.
    assert strip_caller_auth_headers(None) == []
    assert strip_caller_auth_headers("cookie=a") == []


# ── the tool ─────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_navigate_strips_pasted_cookie_and_csrf_and_notes_it():
    browser = _FakeBrowser()
    args = {
        "url": "https://app.x/app/dashboard",
        "headers": {"Cookie": "_knowbe4_session_new=abc", "X-CSRF-Token": "xyz"},
    }
    result = await _navigate(_ctx(browser), args)

    assert result["ok"] is True
    # The pasted auth headers were removed from the args (nothing downstream can honor them).
    assert args["headers"] == {}
    # The model is told what was dropped.
    note = result.get("note", "").lower()
    assert "dropped caller-supplied auth header" in note
    assert "cookie" in note and "x-csrf-token" in note
    assert browser.navigated_url == "https://app.x/app/dashboard"


@pytest.mark.asyncio
async def test_navigate_without_auth_headers_adds_no_note():
    browser = _FakeBrowser()
    result = await _navigate(_ctx(browser), {"url": "https://app.x/app/dashboard"})
    assert result["ok"] is True
    assert "note" not in result


@pytest.mark.asyncio
async def test_navigate_out_of_scope_short_circuits_before_navigating():
    browser = _FakeBrowser()
    ctx = SimpleNamespace(browser=browser, is_in_scope=lambda u: False)
    result = await _navigate(ctx, {"url": "https://evil.example/x",
                                   "headers": {"Cookie": "a=b"}})
    assert result["ok"] is False
    assert "out of scope" in result["error"]
    assert browser.navigated_url is None
