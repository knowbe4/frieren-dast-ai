"""Shared pieces of the dashboard UI tests: a dashboard with sample traffic and a page on it."""

from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
from types import SimpleNamespace

import pytest

SHOP = "https://shop.example.test"
API = "https://api.example.test"


def raw_request(method: str, path: str, host: str, body: str = "") -> str:
    return f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nAccept: */*\r\nCookie: session=8f1c2e\r\n\r\n{body}"


def raw_response(status: int, body: str) -> str:
    return f"HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\n\r\n{body}"


def _seed(store) -> SimpleNamespace:
    def entry(method: str, url: str, response: bytes, body: bytes | None = None, source: str = "proxy") -> str:
        entry_id = store.new_entry(method, url, {"Host": url.split("/")[2], "Accept": "*/*"}, body, source=source)
        store.complete_entry(entry_id, 200, {"content-type": "application/json"}, response, 40.0)
        return entry_id

    ids = SimpleNamespace(
        sqli=entry("GET", f"{SHOP}/api/items?id=1&sort=name", b'{"items":[1]}'),
        ssrf=entry("POST", f"{API}/v1/import", b'{"status":"queued"}', b'{"url":"https://cdn.example.test/a.png"}'),
        order=entry("GET", f"{API}/v1/orders/1001", b'{"owner":"alice"}'),
        other_order=entry("GET", f"{API}/v1/orders/1002", b'{"owner":"bob"}', source="copilot"),
        home=entry("GET", f"{SHOP}/", b"{}"),
    )
    proven = {"confirmed": True, "needs_review": False}
    # Original and changed request both recorded.
    store.add_finding(ids.sqli, {
        **proven, "title": "SQL injection in id", "severity": "critical", "attack_type": "sqli", "cwe": "CWE-89",
        "parameter": "id", "payload": "1' OR '1'='1", "evidence": "39 items instead of 1", "validated_by": ["response_diff"],
        "raw_request": raw_request("GET", "/api/items?id=1&sort=name", "shop.example.test"),
        "raw_response": raw_response(200, '{"items":[1]}'),
        "probe_request": raw_request("GET", "/api/items?id=1%27%20OR%20%271%27%3D%271&sort=name", "shop.example.test"),
        "probe_response": raw_response(200, json.dumps({"items": list(range(39))})),
    }, "vulnerable")
    # Only the changed request recorded: the original is the captured entry.
    store.add_finding(ids.ssrf, {
        **proven, "title": "SSRF in url", "severity": "high", "attack_type": "ssrf", "parameter": "url",
        "payload": "file:///etc/passwd", "evidence": "root:x:0:0", "validated_by": ["file_match"],
        "raw_request": raw_request("POST", "/v1/import", "api.example.test", '{"url":"file:///etc/passwd"}'),
        "raw_response": raw_response(200, "root:x:0:0:root"),
    }, "vulnerable")
    # Proven by another captured request.
    store.add_finding(ids.order, {
        **proven, "title": "Another user's order is readable", "severity": "high", "attack_type": "idor",
        "evidence": "Alice read Bob's order", "validated_by": ["copilot"], "evidence_entry_ids": [ids.other_order],
        "steps": [{"method": "GET", "url": f"{API}/v1/orders/1001", "status": 200, "label": "own", "entry_id": ids.order},
                  {"method": "GET", "url": f"{API}/v1/orders/1002", "status": 200, "label": "other", "entry_id": ids.other_order}],
    }, "vulnerable")
    store.add_finding(ids.order, {
        "confirmed": False, "needs_review": True, "title": "Possible race condition", "severity": "medium",
        "attack_type": "race", "evidence": "Two answers differed", "validated_by": ["unvalidated"],
    }, "vulnerable")
    # Seen in one request only: there is nothing to compare.
    store.add_finding(ids.home, {
        **proven, "title": "Missing security header", "severity": "low", "attack_type": "headers",
        "evidence": "No CSP", "validated_by": ["passive"],
    }, "vulnerable")
    return ids


@pytest.fixture
def sample_dashboard(tmp_path, monkeypatch):
    """A running dashboard with five captured requests and five findings."""
    import uvicorn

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

    store = SessionStore()
    ids = _seed(store)
    app = build_app(store=store, scan_queue=asyncio.Queue(), settings=ps_module.ProxySettings(),
                    plugin_manager=PluginManager(), intercept_store=InterceptStore(), scan_config={})
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.05)
    store.set_event_loop(server.servers[0].get_loop())  # live updates, as in a real run
    yield SimpleNamespace(url=f"http://127.0.0.1:{port}", store=store, ids=ids)
    server.should_exit = True
    thread.join(timeout=5)


@pytest.fixture(scope="module")
def chromium():
    """One browser per test module; every test gets a fresh context."""
    playwright = pytest.importorskip("playwright.sync_api")
    with playwright.sync_playwright() as pw:
        try:
            browser = pw.chromium.launch(headless=True)
        except playwright.Error:
            pytest.skip("chromium not installed")
        yield browser
        browser.close()


@pytest.fixture
def ui(sample_dashboard, chromium):
    """A page on the sample dashboard. The test fails if the page reports an error."""
    context = chromium.new_context(viewport={"width": 1440, "height": 900},
                                   permissions=["clipboard-read", "clipboard-write"])
    page = context.new_page()
    page.set_default_timeout(5000)
    errors: list[str] = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
    page.add_init_script("try{localStorage.setItem('dast-onboarded','1')}catch(e){}")
    page.goto(sample_dashboard.url, wait_until="load")
    page.wait_for_function("Object.keys(entries).length === 5")
    yield page
    context.close()
    assert errors == []
