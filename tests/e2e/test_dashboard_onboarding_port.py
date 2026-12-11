"""
The first-run "Getting started" dialog tells the operator where to point their
browser. It used to read a DOM element that does not exist and always printed
127.0.0.1:8080, even when the proxy listened on another port (--proxy-port, a
free port picked at launch) or a specific interface.
"""

from __future__ import annotations

import asyncio
import socket
import threading
import time

import pytest


def _chromium_available() -> bool:
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            browser.close()
        return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _chromium_available(), reason="chromium not installed")


def _serve_dashboard(tmp_path, monkeypatch, proxy_host: str, proxy_port: int):
    import uvicorn

    from dast.ai import bedrock_client
    from dast.proxy import proxy_settings as ps_module
    from dast.proxy.api import status_routes as status_mod
    from dast.proxy.dashboard_server import build_app
    from dast.proxy.intercept_store import InterceptStore
    from dast.proxy.plugin_manager import PluginManager
    from dast.proxy.session_store import SessionStore

    monkeypatch.setattr(ps_module, "_SETTINGS_PATH", tmp_path / "proxy-settings.json")

    async def _noop_prefetch(ctx):
        return None
    monkeypatch.setattr(status_mod, "prefetch_ai_status", _noop_prefetch)
    # Keep /api/status off any cloud credential probe.
    monkeypatch.setattr(bedrock_client, "get_active_provider", lambda: "anthropic")

    app = build_app(
        store=SessionStore(), scan_queue=asyncio.Queue(), settings=ps_module.ProxySettings(),
        plugin_manager=PluginManager(), intercept_store=InterceptStore(), scan_config={},
        proxy_port=proxy_port, proxy_host=proxy_host,
    )
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not getattr(server, "started", False) and time.monotonic() < deadline:
        time.sleep(0.05)
    return server, thread, f"http://127.0.0.1:{port}"


@pytest.mark.parametrize("proxy_host,expected", [
    ("127.0.0.1", "127.0.0.1:18555"),
    ("0.0.0.0", "127.0.0.1:18555"),      # every interface: a local browser uses loopback
    ("192.0.2.10", "192.0.2.10:18555"),  # a specific interface is shown as is
])
def test_onboarding_shows_the_real_proxy_address(tmp_path, monkeypatch, proxy_host, expected):
    from playwright.sync_api import sync_playwright

    server, thread, base_url = _serve_dashboard(tmp_path, monkeypatch, proxy_host, 18555)
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            try:
                # A fresh context: localStorage has no "dast-onboarded", so the
                # dialog opens on its own.
                page = browser.new_context().new_page()
                page.set_default_timeout(10000)
                page.goto(base_url, wait_until="load")
                addr = page.locator('[aria-label="Getting started"] code').first
                addr.wait_for(state="visible")
                try:
                    page.wait_for_function(
                        "(want) => (document.querySelector("
                        "'[aria-label=\"Getting started\"] code') || {}).textContent === want",
                        arg=expected, timeout=5000,
                    )
                except Exception:
                    pass  # the assertion below reports what was shown instead
                assert addr.text_content() == expected
            finally:
                browser.close()
    finally:
        server.should_exit = True
        thread.join(timeout=5)
