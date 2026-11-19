"""The agent-browser is the copilot's own in-process browser, so the traffic it makes must
read as source "copilot" in proxy history — not "proxy" (which denotes external/manual
browsing). The proxy tags an entry from the x-dast-source request header (and strips it
before forwarding), so the agent-browser sets that header on its requests.

These stub the Playwright page so no real browser launches: they assert the SPA login POST
(api_post) and the session probe (api_get) both carry x-dast-source: copilot.
"""

from __future__ import annotations

import pytest

from dast.browser.agent_browser import _SOURCE_HEADER, _SOURCE_LABEL, AgentBrowser


class _FakeResp:
    status = 200
    headers: dict = {}

    async def text(self):
        return "{}"

    async def headers_array(self):
        return []


class _FakeRequest:
    def __init__(self):
        self.calls = []

    async def fetch(self, url, method="GET", headers=None, data=None):
        self.calls.append({"url": url, "method": method, "headers": headers, "data": data})
        return _FakeResp()


class _FakePage:
    def __init__(self):
        self.request = _FakeRequest()


def _browser_with_page(page) -> AgentBrowser:
    b = AgentBrowser(proxy_port=1)

    async def _ensure():
        b._page = page
        return page

    b._ensure_page = _ensure  # instance attr shadows the method (no self passed)
    return b


def test_source_label_is_copilot_not_proxy():
    assert _SOURCE_HEADER == "x-dast-source"
    assert _SOURCE_LABEL == "copilot"


@pytest.mark.asyncio
async def test_api_post_tags_traffic_as_copilot():
    page = _FakePage()
    browser = _browser_with_page(page)
    await browser.api_post("https://app.x/spa/auth/login",
                           {"Content-Type": "application/json"}, '{"email":"u"}')
    sent = page.request.calls[0]["headers"]
    assert sent[_SOURCE_HEADER] == _SOURCE_LABEL
    # the caller's own headers are preserved alongside the source tag
    assert sent["Content-Type"] == "application/json"


@pytest.mark.asyncio
async def test_api_get_tags_traffic_as_copilot():
    page = _FakePage()
    browser = _browser_with_page(page)
    await browser.api_get("https://app.x/spa/session")
    assert page.request.calls[0]["headers"][_SOURCE_HEADER] == _SOURCE_LABEL


@pytest.mark.asyncio
async def test_explicit_source_header_is_not_overridden():
    # setdefault — a caller that already set the source tag keeps it.
    page = _FakePage()
    browser = _browser_with_page(page)
    await browser.api_get("https://app.x/spa/session", {_SOURCE_HEADER: "scanner"})
    assert page.request.calls[0]["headers"][_SOURCE_HEADER] == "scanner"
