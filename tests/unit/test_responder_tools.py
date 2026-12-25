"""Playing the target's backend by hand: the tools and the dashboard routes behind them."""

from __future__ import annotations

import httpx
import pytest
from fastapi import FastAPI

from dast.proxy.api import responder_routes
from dast.tools import ToolContext, run_tool

GUID = "6f9619ff-8b86-d011-b42d-00cf4fc964ff"


class _Scope:
    def is_in_scope(self, url: str) -> bool:
        return "acme-corp.com" in url


@pytest.fixture
async def ctx(monkeypatch):
    """A tool context whose dashboard is the real routes, without a socket."""
    app = FastAPI()
    app.include_router(responder_routes.make_router(None))
    real = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real(transport=httpx.ASGITransport(app=app)))
    yield ToolContext(settings=_Scope())
    await responder_routes.stop_responder()


async def _get(url: str) -> dict:
    """The target's own request, over a real socket."""
    import asyncio
    import json
    from urllib.request import urlopen
    return json.loads(await asyncio.to_thread(lambda: urlopen(url, timeout=5).read() or b"{}"))


async def test_the_target_contacts_the_responder_and_follows_its_url(ctx):
    started = await run_tool(ctx, "responder_set", {"fields": {"key": "k1"}})
    assert started["ok"] and started["stage"] and "OOB_RESPONDER_HOST" in started["note"]
    quiet = await run_tool(ctx, "responder_poll", {})
    assert quiet["ok"] and not quiet["contacted"] and not quiet["url_followed"]

    answer = await _get(f"{started['url']}packages/7")
    assert answer["key"] == "k1" and answer["downloadUrl"] == started["answer_url"]
    contacted = await run_tool(ctx, "responder_poll", {"wait_seconds": 1})
    assert contacted["contacted"] and not contacted["url_followed"]
    assert contacted["requests"][0]["path"] == "/packages/7"


async def test_changing_the_answer_keeps_the_same_server(ctx):
    first = await run_tool(ctx, "responder_set", {})
    second = await run_tool(ctx, "responder_set", {
        "url": "http://127.0.0.1/ok", "steps": [{"url": "file:///etc/passwd", "after_requests": 1}]})
    assert first["authority"] == second["authority"] and second["stage"] is None
    assert [(await _get(second["url"]))["url"] for _ in range(2)] == ["http://127.0.0.1/ok", "file:///etc/passwd"]


async def test_a_third_party_url_is_refused_and_leaves_nothing_running(ctx):
    refused = await run_tool(ctx, "responder_set", {"url": "http://evil.example.com/"})
    assert not refused["ok"] and "third party" in refused["error"]
    assert not (await run_tool(ctx, "responder_poll", {}))["ok"]


async def test_stopping_closes_the_port(ctx):
    started = await run_tool(ctx, "responder_set", {})
    assert (await run_tool(ctx, "responder_stop", {}))["running"] is False
    with pytest.raises(OSError):
        await _get(started["url"])


async def test_read_only_mode_does_not_start_a_responder(ctx):
    ctx.read_only = True
    assert not (await run_tool(ctx, "responder_set", {}))["ok"]


async def test_selectors_come_from_in_scope_traffic_once_each():
    class Entry:
        def __init__(self, url):
            self._url = url

        def to_dict(self):
            return {"id": "e1", "method": "GET", "url": self._url, "host": "x", "path": "/"}

    class Store:
        def all_entries(self):
            return [Entry(f"https://portal.acme-corp.com/r/{GUID}@keys.acme-corp.com"),
                    Entry(f"https://portal.acme-corp.com/r/{GUID.replace('6', '7')}@keys.acme-corp.com"),
                    Entry("https://portal.acme-corp.com/orders/42"),
                    Entry(f"https://elsewhere.example/r/{GUID}@keys.example.com")]

    result = await run_tool(ToolContext(settings=_Scope(), store=Store()), "find_backend_selectors", {})
    assert result["count"] == 1
    assert result["selectors"][0]["template"].endswith("@{authority}")


async def test_selectors_of_one_url():
    result = await run_tool(ToolContext(settings=_Scope()), "find_backend_selectors",
                            {"url": "https://portal.acme-corp.com/open?keyServer=keys.acme-corp.com"})
    assert [s["param"] for s in result["selectors"]] == ["keyServer"]
