"""DOM clobbering agent: script reading, and proof in a real browser."""

import asyncio
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import httpx
import pytest

from dast.agents import dom_clobbering_agent as dc
from dast.scanners.active_checks import CheckTarget

LOADER = ("var cfg = window.appConfig || {cdn: '/static'}; var s = document.createElement('script');"
          "s.src = cfg.cdn + 'app.js'; document.head.appendChild(s);")
SAFE = ("var cfg = window.appConfig || {}; var cdn = typeof cfg.cdn === 'string' ? cfg.cdn : '/static/';"
        "var s = document.createElement('script'); s.src = cdn + 'app.js'; document.head.appendChild(s);")
PAGES = {
    "/loader": (f"<html><body><h1>Shop</h1><script>{LOADER}</script></body></html>", {}),
    "/external": ("<html><body><script src='/main.js'></script></body></html>", {}),
    "/avatar": ("<html><body><script>var u = window.avatarUrl || '/a.png';"
                "var i = new Image(); i.src = u;</script></body></html>", {}),
    "/safe": (f"<html><body><script>{SAFE}</script></body></html>", {}),
    "/csp": (f"<html><body><script>{LOADER}</script></body></html>",
             {"content-security-policy": "script-src 'self' 'unsafe-inline'"}),
    "/set-first": (f"<html><head><script>window.appConfig = {{cdn: '/static/'}};</script></head>"
                   f"<body><script>{LOADER}</script></body></html>", {}),
}


def test_globals_with_a_fallback_are_found() -> None:
    find = dc.clobberable_globals
    assert find(LOADER) == {"appConfig": {"cdn"}}
    assert find("var App = App || {}; load(App.url)") == {"App": {"url"}}
    assert find("a(window.trackUrl || '/t')") == {"trackUrl": set()}
    assert find("const x = window.cfg ?? {}; go(x.next)") == {"cfg": {"next"}}
    assert find("window.cfg = {a: 1}; if (a || b) c()") == {}


def test_added_html_has_no_script_and_is_escaped() -> None:
    markup = dc.clobbering_html({"a$b": {"c"}, "whole": set()})
    assert "<script" not in markup and 'id="a$b" name="c"' in markup
    assert dc.add_to_body("<html><body class=x><p>", "<i>") == "<html><body class=x><i><p>"


@pytest.fixture(scope="module")
def site():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/main.js":
                body, headers = LOADER, {"content-type": "text/javascript"}
            else:
                page = PAGES.get(self.path.split("?")[0])
                body, headers = page if page else ("", {})
                headers = {"content-type": "text/html", **headers}
            self.send_response(200 if body else 404)
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body.encode())

        def log_message(self, *args):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


@pytest.fixture(autouse=True)
def fresh():
    dc.reset()
    yield
    dc.reset()


def scan(site, path, *, only=None, accept="text/html,*/*"):
    async def send(client, method, url, headers, body, **_kwargs):
        return await client.request(method, url, headers=headers)

    async def go():
        async with httpx.AsyncClient() as client:
            target = CheckTarget(method="GET", url=site + path, headers={"accept": accept}, body=None,
                                 params=[], only_attack_types=only)
            return await dc.DomClobberingAgent(proxy_port=None).run(target, client)
    with patch.object(dc, "_send", new=send):
        return asyncio.run(go())


def _needs_browser() -> None:
    playwright = pytest.importorskip("playwright.sync_api")
    import os
    with playwright.sync_playwright() as p:
        if not os.path.exists(p.chromium.executable_path):
            pytest.skip("Chromium is not installed")


@pytest.mark.parametrize("path,used,severity", [
    ("/loader", "window.appConfig.cdn", "medium"),
    ("/external", "window.appConfig.cdn", "medium"),
    ("/avatar", "window.avatarUrl", "low"),
])
def test_gadget_is_proven_in_the_browser(site, path, used, severity) -> None:
    _needs_browser()
    found = scan(site, path)
    assert len(found) == 1
    assert (found[0].parameter, found[0].severity, found[0].browser_confirmed) == (used, severity, True)
    assert dc.CANARY_HOST in found[0].evidence and "needs a place" in found[0].evidence


@pytest.mark.parametrize("path", ["/safe", "/csp", "/set-first"])
def test_page_that_resists_is_clean(site, path) -> None:
    _needs_browser()
    assert scan(site, path) == []


def test_browser_is_opened_once_per_script_and_again_for_a_retest(site) -> None:
    opened = []

    async def browser(url, names, headers, proxy):
        opened.append(url)
        return []
    with patch.object(dc, "requests_from_clobbered_page", new=browser):
        scan(site, "/loader")
        scan(site, "/external")                 # same script on another page
        assert len(opened) == 1
        scan(site, "/loader", only=["dom_clobbering"])
        assert len(opened) == 2
        scan(site, "/avatar", accept="application/json")
        assert len(opened) == 2


def test_browser_goes_through_the_proxy_marked_as_the_scanner(site) -> None:
    _needs_browser()
    launched = {}

    async def launch(chromium, **kwargs):
        launched.update(kwargs)
        browser = await chromium.launch(headless=True)
        real = browser.new_context

        async def new_context(**options):
            launched["headers"] = options["extra_http_headers"]
            return await real(**options)
        browser.new_context = new_context
        return browser
    with patch.object(dc, "launch_chromium", new=launch):
        asyncio.run(dc.requests_from_clobbered_page(
            site + "/loader", {"appConfig": {"cdn"}}, {}, {"server": "http://127.0.0.1:9"}))
    assert launched["proxy"] == {"server": "http://127.0.0.1:9"}
    assert launched["headers"] == {"x-dast-source": "agent"}
