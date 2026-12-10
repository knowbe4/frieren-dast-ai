"""``_send(use_cookie_jar=False)`` must not attach the shared client's jar.

httpx adds every cookie the target set earlier in the scan to a request that
carries no Cookie header. Unauthenticated / no-cookie controls opt out so they
really go out without credentials.
"""

from __future__ import annotations

import httpx
import pytest

from dast.scanners.active_checks import _send, reset_host_reachability


@pytest.fixture(autouse=True)
def _clean_state():
    reset_host_reachability()
    yield
    reset_host_reachability()


def _client(seen):
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("cookie"))
        return httpx.Response(200, text="ok")

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    client.cookies.set("sid", "session-from-jar", domain="jar.example.com")
    return client


@pytest.mark.asyncio
async def test_default_send_attaches_jar_cookies_to_headerless_request():
    seen = []
    async with _client(seen) as client:
        await _send(client, "GET", "https://jar.example.com/x", {}, None, pace=False)
    assert seen == ["sid=session-from-jar"]


@pytest.mark.asyncio
async def test_jarless_send_carries_no_cookie():
    seen = []
    async with _client(seen) as client:
        resp = await _send(
            client, "GET", "https://jar.example.com/x", {}, None,
            pace=False, use_cookie_jar=False,
        )
    assert resp is not None and resp.status_code == 200
    assert seen == [None]


@pytest.mark.asyncio
async def test_jarless_send_keeps_explicit_cookie_header():
    seen = []
    async with _client(seen) as client:
        await _send(
            client, "GET", "https://jar.example.com/x", {"Cookie": "a=1"}, None,
            pace=False, use_cookie_jar=False,
        )
    assert seen == ["a=1"]
