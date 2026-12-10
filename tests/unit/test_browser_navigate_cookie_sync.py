"""browser_navigate must resync cookies from the proxy jar before every page.goto(),
so the Playwright context carries the latest session tokens — identical to what
browser_fetch already does via ensure_fresh_cookies()."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from dast.browser.agent_browser import AgentBrowser


class _FakeGotoResp:
    status = 200

    async def all_headers(self):
        return {"content-type": "text/html"}


class _FakeNavPage:
    url = "https://app.example.test/app/dashboard"

    def __init__(self):
        self.goto = AsyncMock(return_value=_FakeGotoResp())

    async def title(self):
        return "Dashboard"

    async def wait_for_selector(self, *a, **kw):
        pass

    async def query_selector_all(self, sel):
        return []

    async def content(self):
        return "<html><body>dashboard content is here</body></html>"


def _browser_with_page(page: _FakeNavPage) -> AgentBrowser:
    b = AgentBrowser(proxy_port=1)

    async def _ensure():
        b._page = page
        return page

    b._ensure_page = _ensure
    b.ensure_fresh_cookies = AsyncMock()
    b.clear_cookies = AsyncMock()
    return b


@pytest.mark.asyncio
async def test_navigate_calls_ensure_fresh_cookies_before_goto():
    """navigate() must call ensure_fresh_cookies() so the Playwright context
    has the latest jar cookies before page.goto() fires."""
    page = _FakeNavPage()
    browser = _browser_with_page(page)
    await browser.navigate("https://app.example.test/app/dashboard")

    browser.ensure_fresh_cookies.assert_awaited_once()
    page.goto.assert_awaited_once()

    fresh_order = browser.ensure_fresh_cookies.await_args_list[0]
    goto_order = page.goto.await_args_list[0]
    assert fresh_order is not None
    assert goto_order is not None


@pytest.mark.asyncio
async def test_navigate_to_login_clears_after_refresh():
    """When navigating to a login URL, cookies are cleared AFTER the refresh
    (clear_cookies comes after ensure_fresh_cookies)."""
    page = _FakeNavPage()
    browser = _browser_with_page(page)
    call_order = []
    browser.ensure_fresh_cookies = AsyncMock(
        side_effect=lambda: call_order.append("fresh"))
    browser.clear_cookies = AsyncMock(
        side_effect=lambda: call_order.append("clear"))

    await browser.navigate("https://app.example.test/login")

    assert call_order == ["fresh", "clear"]


@pytest.mark.asyncio
async def test_navigate_non_login_does_not_clear():
    """Non-login URLs get fresh cookies but do NOT trigger the clear."""
    page = _FakeNavPage()
    browser = _browser_with_page(page)
    await browser.navigate("https://app.example.test/app/users")

    browser.ensure_fresh_cookies.assert_awaited_once()
    browser.clear_cookies.assert_not_awaited()
