"""A site under test answers a replayed request with a redirect into this machine.

A 307 keeps the method, the headers and the body, and the page that made the original
request chose all three. Following it would let any website post to services that only
listen on loopback, which the browser alone does not allow."""

from __future__ import annotations

import asyncio
import contextlib
from unittest.mock import MagicMock
from urllib.parse import urlsplit

import httpx
import pytest

from dast.proxy.session_store import SessionStore
from dast.scanners import redirect_guard


@contextlib.asynccontextmanager
async def _server(answer):
    """HTTP server on loopback; ``answer(request_line, n)`` gives the raw response."""
    seen: list = []

    async def handle(reader, writer):
        head = (await reader.readuntil(b"\r\n\r\n")).decode()
        length = next((int(ln.split(":")[1]) for ln in head.lower().split("\r\n")
                       if ln.startswith("content-length:")), 0)
        body = (await reader.readexactly(length)).decode() if length else ""
        seen.append((head, body))
        writer.write(answer(head.split("\r\n")[0], len(seen)).encode())
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    try:
        yield server.sockets[0].getsockname()[1], seen
    finally:
        server.close()


def _ok(_line, _n):
    return "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok"


def _redirect_to(port):
    def answer(_line, _n):
        return (f"HTTP/1.1 307 Temporary Redirect\r\nlocation: http://127.0.0.1:{port}/internal\r\n"
                "content-length: 0\r\nconnection: close\r\n\r\n")
    return answer


def _entry(store, port, method="POST"):
    entry_id = store.new_entry(method, f"http://127.0.0.1:{port}/data",
                               {"content-type": "application/json", "origin": "http://site.test"},
                               b'{"chosen":"by the page"}' if method == "POST" else None)
    return store.get_entry(entry_id)


@pytest.mark.parametrize("method", ["GET", "POST"])
async def test_the_cors_confirmation_does_not_follow_a_redirect(method):
    from dast.plugins.passive_scanner import _active_cors_probe

    async with _server(_ok) as (inner, inner_seen), _server(_redirect_to(inner)) as (site, _):
        await _active_cors_probe(_entry(SessionStore(), site, method), "cors-null-origin")
    assert inner_seen == []


async def test_the_cors_confirmation_never_repeats_a_request_that_changes_state():
    from dast.plugins.passive_scanner import _active_cors_probe

    async with _server(_ok) as (site, seen):
        await _active_cors_probe(_entry(SessionStore(), site, "POST"), "cors-null-origin")
    assert seen == []


async def test_an_active_plugin_does_not_follow_a_redirect():
    from dast.proxy.plugin_base import ProxyPlugin
    from dast.proxy.plugin_manager import PluginManager

    class Replay(ProxyPlugin):
        name = "replay"
        active = True

        async def on_active_probe(self, entry, store, client):
            await client.request(entry.method, entry.url, content=entry.request_body)

    manager = PluginManager()
    manager._plugins = [Replay()]
    store = SessionStore()
    async with _server(_ok) as (inner, inner_seen), _server(_redirect_to(inner)) as (site, _):
        await manager.dispatch_active(_entry(store, site), store)
    assert inner_seen == []


@pytest.fixture
def names(monkeypatch):
    """The scanner's view of DNS: ``site.test`` is public, ``rebound.test`` is not."""
    async def internal(host):
        return host in ("127.0.0.1", "rebound.test", "intranet.test")
    monkeypatch.setattr(redirect_guard, "is_internal_host", internal)


def _hops(*urls):
    """A client whose target answers each request with a redirect to the next URL."""
    reached: list = []

    def answer(request):
        reached.append(str(request.url))
        if len(reached) < len(urls):
            return httpx.Response(307, headers={"location": urls[len(reached)]})
        return httpx.Response(200)

    return httpx.AsyncClient(transport=httpx.MockTransport(answer), follow_redirects=True,
                             event_hooks=redirect_guard.redirect_guard()), reached


@pytest.mark.parametrize("inner", ["http://127.0.0.1:2375/containers/create", "http://rebound.test/"])
async def test_a_public_site_cannot_redirect_a_request_inside(names, inner):
    client, reached = _hops("http://site.test/", inner)
    async with client:
        with pytest.raises(httpx.RequestError):
            await client.post("http://site.test/", content="x")
    assert reached == ["http://site.test/"]


@pytest.mark.parametrize("urls", [
    ("http://site.test/", "http://other.test/", "http://site.test/done"),
    ("http://intranet.test/", "http://127.0.0.1:3000/"),
])
async def test_ordinary_redirects_are_still_followed(names, urls):
    client, reached = _hops(*urls)
    async with client:
        assert (await client.get(urls[0])).status_code == 200
    assert reached == list(urls)


async def test_internal_hosts_are_told_from_public_ones():
    for host in ("localhost", "127.0.0.1", "10.1.2.3", "169.254.169.254", "[::1]", "2130706433", "a.localhost"):
        assert await redirect_guard.is_internal_host(host), host
    for host in ("8.8.8.8", "[2606:4700::1111]"):
        assert not await redirect_guard.is_internal_host(host), host


@pytest.mark.parametrize("url, headers, outside", [
    ("http://127.0.0.1:8080/", {"origin": "http://site.test"}, True),
    ("http://intranet.test/", {"referer": "http://site.test/x", "sec-fetch-site": "cross-site"}, True),
    ("http://intranet.test/", {"referer": "http://intranet.test/x", "sec-fetch-site": "same-origin"}, False),
    ("http://127.0.0.1:3000/", {}, False),
    ("http://other.test/", {"origin": "http://site.test"}, False),
    ("http://127.0.0.1:3000/", {"origin": "http://intranet.test"}, False),
])
async def test_a_request_that_a_public_page_sent_inside_is_recognised(names, url, headers, outside):
    assert await redirect_guard.is_reached_from_outside(url, headers) is outside


@pytest.mark.parametrize("method, headers, trusted, reaches", [
    ("GET", {}, True, False),
    ("POST", {}, False, False),
    ("POST", {"origin": "http://site.test"}, False, True),   # the dashboard judges it
    ("GET", {}, False, True),
])
async def test_the_proxy_does_not_carry_frierens_requests_to_its_dashboard(
        monkeypatch, method, headers, trusted, reaches):
    from dast.proxy import internal_auth
    from dast.proxy.proxy_server import ProxyServer
    from dast.scanners import active_checks

    async with _server(_ok) as (dashboard, seen):
        monkeypatch.setattr(active_checks, "_RESERVED_LOCAL_PORTS", {dashboard})
        proxy = ProxyServer(SessionStore(), None, host="127.0.0.1", port=0)
        await proxy.start()
        try:
            address = f"http://127.0.0.1:{proxy._listen_port()}"
            if trusted:
                address = internal_auth.with_proxy_auth(address)
            async with httpx.AsyncClient(proxy=address, trust_env=False) as client:
                answer = await client.request(method, f"http://127.0.0.1:{dashboard}/api/mode", headers=headers)
        finally:
            await proxy.stop()
    assert (answer.status_code, len(seen)) == ((200, 1) if reaches else (403, 0))


@pytest.mark.parametrize("scoped, queued", [(False, []), (True, ["/apply.cgi"])])
async def test_a_public_page_cannot_make_auto_scan_attack_the_local_network(names, monkeypatch, tmp_path, scoped, queued):
    from dast.proxy import proxy_settings
    from dast.proxy.workers.scan_worker import run_scan_worker

    monkeypatch.setattr(proxy_settings, "_SETTINGS_PATH", tmp_path / "proxy-settings.json")
    settings = proxy_settings.ProxySettings()
    if scoped:
        settings.add_scope_rule({"kind": "include", "host": "intranet.test", "enabled": True})
    store = SessionStore()
    store.ai_mode = True
    store._loop = asyncio.get_running_loop()
    runner = MagicMock(_store=store, _settings=settings, _scan_queue=asyncio.Queue(), _workers=1, _proxy_port=1,
                       _engine_config={})
    runner._scan_queue_state.wait_if_paused = asyncio.Event().wait      # nothing is scanned here
    worker = asyncio.create_task(run_scan_worker(runner, MagicMock(), MagicMock()))
    await asyncio.sleep(0.05)
    try:
        for url in ("http://intranet.test/apply.cgi?ip=1", "http://site.test/own?id=1"):
            entry_id = store.new_entry("GET", url, {"referer": "http://site.test/", "sec-fetch-site": "cross-site"}, None)
            store.complete_entry(entry_id, 200, {"content-type": "text/html"}, b"ok", 1.0)
        await asyncio.sleep(0.1)
    finally:
        worker.cancel()
    paths = [urlsplit(call.args[2]).path for call in runner._scan_queue_state.enqueue.call_args_list]
    assert paths == queued + ([] if scoped else ["/own"])
