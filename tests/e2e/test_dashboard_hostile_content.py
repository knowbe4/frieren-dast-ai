"""
The dashboard renders content controlled by the scanned target (paths, headers,
bodies) and by our own agents (probe requests carrying XSS payloads, LLM-written
suggestions). None of it may ever execute in the operator's browser.

Seeds a marker into every rendered field — both an HTML breakout and a JS-string
breakout for inline handlers — then walks the main views, checks every inline
handler still parses, clicks each handler that carries a marker, and asserts
no marker ran.

Regression for inline handlers built as onclick="f('${esc(v)}')" (the browser
decodes &#39; back to ' before the JS runs) and onclick="f(${JSON.stringify(v)})"
(the JSON double quote closed the attribute, injecting new attributes).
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


def _marker(tag: str) -> str:
    js = f"window.__pwned=(window.__pwned||[]).concat('{tag}')"
    js_backtick = f"window.__pwned=(window.__pwned||[]).concat(`{tag}`)"
    return (
        f'"\'><img src=x onerror="{js}"><svg onload="{js}">'
        f"');{js_backtick};//"
        f'");{js_backtick};//'
    )


@pytest.fixture
def hostile_dashboard(tmp_path, monkeypatch):
    import uvicorn

    from dast.proxy import proxy_settings as ps_module
    from dast.proxy.api import status_routes as status_mod
    from dast.proxy.dashboard_server import build_app
    from dast.proxy.intercept_store import InterceptStore
    from dast.proxy.plugin_manager import PluginManager, log_event
    from dast.proxy.session_store import SessionStore

    monkeypatch.setattr(ps_module, "_SETTINGS_PATH", tmp_path / "proxy-settings.json")

    async def _noop_prefetch(ctx):
        return None
    monkeypatch.setattr(status_mod, "prefetch_ai_status", _noop_prefetch)

    store = SessionStore()
    entry_id = store.new_entry(
        "POST",
        "https://evil.test/p" + _marker("path").replace(" ", "%20").replace('"', "%22")
        + "?q=" + _marker("query").replace(" ", "%20").replace('"', "%22"),
        {"X-Hdr": _marker("request_header"), "Content-Type": "application/json",
         "Cookie": "sid=" + _marker("request_cookie")},
        ('{"k": "' + _marker("request_body").replace('"', '\\"') + '"}').encode(),
    )
    store.complete_entry(
        entry_id, 200, {"content-type": "text/html", "x-r": _marker("response_header"),
                        "set-cookie": "s=" + _marker("set_cookie") + "; Path=/"},
        ("<html>" + _marker("response_body") + "</html>").encode(), 12.0,
    )
    for field in ("title", "evidence", "payload", "parameter", "reasoning", "snippet",
                  "raw_request", "probe_request", "validated_by", "validated_at"):
        # A distinct parameter per field: add_finding de-duplicates on
        # title + attack_type + parameter, which kept all but the first two out.
        finding = {"title": "T", "evidence": "e", "payload": "p", "parameter": "x-" + field, "reasoning": "r",
                   "snippet": "s", "cwe": "CWE-79", "attack_type": "xss", "severity": "high",
                   "confirmed": True, "validated_by": ["ai"]}
        finding[field] = _marker("finding_" + field)
        store.add_finding(entry_id, finding, "vulnerable")
    store.active_suggestions.append({
        "host": _marker("suggestion_host"), "endpoint": "GET /x", "method": "GET",
        "path": _marker("suggestion_path"), "attack_type": _marker("suggestion_type"),
        "parameter": _marker("suggestion_param"), "hypothesis": _marker("suggestion_hypothesis"),
        "severity": "info", "source": "test", "rationale": _marker("suggestion_rationale"),
        "priority": "info", "status": "pending", "body_preview": _marker("suggestion_body"),
        "ts": time.time(),
    })
    # The endpoint is the target's own path; the rest is model text written from its traffic.
    from dast.discovery.app_context import AppProfile, VulnHypothesis
    profile = AppProfile(host=_marker("profile_host"), app_type=_marker("app_type"), vuln_hypotheses=[
        VulnHypothesis(attack_type=_marker("hyp_type"), endpoint="GET /" + _marker("hyp_endpoint"),
                       parameter=_marker("hyp_param"), rationale=_marker("hyp_rationale"),
                       priority=_marker("hyp_priority"))])
    monkeypatch.setattr(store.discovery_engine, "all_app_profiles", lambda: {profile.host: profile})
    log_event("test", "warn", _marker("log_message"), url=_marker("log_url"), source="agent")

    app = build_app(
        store=store, scan_queue=asyncio.Queue(), settings=ps_module.ProxySettings(),
        plugin_manager=PluginManager(), intercept_store=InterceptStore(), scan_config={},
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

    yield f"http://127.0.0.1:{port}", entry_id

    server.should_exit = True
    thread.join(timeout=5)


_VIEWS = [
    "switchMain('proxy'); switchProxySub('history')",
    "switchMain('proxy'); switchProxySub('sitemap')",
    "switchMain('findings')",
    "switchMain('ai')",
    "loadAiPanel()",
    "cpLoadHypotheses()",
    "switchMain('overview')",
    "switchMain('logs')",
]

_BROKEN_HANDLERS_JS = """() => {
    const broken = [];
    for (const el of document.querySelectorAll('*')) {
        for (const attr of el.attributes) {
            if (!attr.name.startsWith('on')) continue;
            if (attr.value.includes('__pwned') && !/^on(click|change|input|dblclick|contextmenu)$/.test(attr.name)) {
                broken.push('injected attribute ' + attr.name);
                continue;
            }
            try { new Function(attr.value); } catch (e) { broken.push(attr.name + ': ' + attr.value.slice(0, 80)); }
        }
    }
    return broken;
}"""

_CLICK_MARKED_HANDLERS_JS = """() => {
    let clicked = 0;
    for (const el of document.querySelectorAll('[onclick]')) {
        if (el.getAttribute('onclick').includes('__pwned')) {
            try { el.click(); clicked++; } catch (_) {}
        }
    }
    return clicked;
}"""


def test_hostile_target_content_never_executes(hostile_dashboard):
    from playwright.sync_api import sync_playwright

    base_url, entry_id = hostile_dashboard
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page()
        page_errors: list = []
        page.on("pageerror", lambda exc: page_errors.append(str(exc)))
        page.goto(base_url, wait_until="load")
        page.wait_for_timeout(1000)

        page.evaluate("switchMain('proxy'); switchProxySub('history')")
        page.wait_for_timeout(300)
        page.evaluate(f"(() => {{ try {{ selectRow('{entry_id}') }} catch (_) {{}} }})()")
        page.wait_for_timeout(400)

        broken: list = []
        # The request detail pane renders headers, cookies, query params and
        # bodies in Pretty and Raw on both sides, then the findings badge opens
        # the Findings view scoped to this entry (chip carries the hostile path).
        for step in ("_setPaneView('req','pretty'); _setPaneView('resp','pretty')",
                     "_setPaneView('req','raw'); _setPaneView('resp','raw')",
                     "_setPaneView('req','pretty'); _setPaneView('resp','pretty')",
                     f"showEntryFindings('{entry_id}')"):
            page.evaluate(f"(() => {{ try {{ {step} }} catch (_) {{}} }})()")
            page.wait_for_timeout(400)
            broken.extend(page.evaluate(_BROKEN_HANDLERS_JS))
            page.evaluate(_CLICK_MARKED_HANDLERS_JS)
            page.wait_for_timeout(300)
        for view in _VIEWS:
            # Tolerate views a given UI revision does not have.
            page.evaluate(f"(() => {{ try {{ {view} }} catch (_) {{}} }})()")
            page.wait_for_timeout(500)
            broken.extend(page.evaluate(_BROKEN_HANDLERS_JS))
            page.evaluate(_CLICK_MARKED_HANDLERS_JS)
            page.wait_for_timeout(300)

        executed = page.evaluate("window.__pwned || []")
        browser.close()

    assert broken == [], f"inline handlers broken or injected by hostile content: {broken[:5]}"
    assert executed == [], f"hostile content executed in the dashboard: {sorted(set(executed))}"
    assert page_errors == [], f"JS errors while rendering hostile content: {page_errors[:5]}"


# ── imported / untrusted-shape data ──────────────────────────────────────────
# A session file (or a saved session on disk) controls every field and its JSON
# type; a target page controls host names. The tests below seed such data
# through the server where it can get there, and through a mocked /api/entries
# where the server now refuses it, so the browser-side escaping is proven on its
# own too.

_ATTR_BREAKOUT = '" onmouseover="window.__pwn=1" x="'


def _js_breakout(tag: str) -> str:
    """A JS-string breakout with no "/" (it also ends up in /api/entry/<id> paths)."""
    return f"x');window.__pwned=['{tag}'];('"


@pytest.fixture
def make_dashboard(tmp_path, monkeypatch):
    """Factory: start a real dashboard for a given SessionStore; yields base URL."""
    import uvicorn

    from dast.proxy import proxy_settings as ps_module
    from dast.proxy.api import status_routes as status_mod
    from dast.proxy.dashboard_server import build_app
    from dast.proxy.intercept_store import InterceptStore
    from dast.proxy.plugin_manager import PluginManager

    monkeypatch.setattr(ps_module, "_SETTINGS_PATH", tmp_path / "proxy-settings.json")

    async def _noop_prefetch(ctx):
        return None
    monkeypatch.setattr(status_mod, "prefetch_ai_status", _noop_prefetch)

    servers: list = []

    def _make(store) -> str:
        app = build_app(
            store=store, scan_queue=asyncio.Queue(), settings=ps_module.ProxySettings(),
            plugin_manager=PluginManager(), intercept_store=InterceptStore(), scan_config={},
        )
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        servers.append((server, thread))
        deadline = time.monotonic() + 10
        while not getattr(server, "started", False) and time.monotonic() < deadline:
            time.sleep(0.05)
        return f"http://127.0.0.1:{port}"

    yield _make

    for server, thread in servers:
        server.should_exit = True
        thread.join(timeout=5)


def _open(p):
    browser = p.chromium.launch(headless=True)
    page = browser.new_page()
    # Skip the first-run welcome dialog: it covers the page and blocks hover.
    page.add_init_script("try { localStorage.setItem('dast-onboarded', '1') } catch (_) {}")
    errors: list = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    return browser, page, errors


def _history_rows(page) -> list:
    return page.evaluate("[...document.querySelectorAll('#tbody tr')].map(tr => tr.id)")


def test_imported_session_wrong_types_are_coerced_and_render(make_dashboard):
    """Saved/imported session with an HTML status and string numbers: the server
    coerces them (ProxyEntry.from_dict), the rows still render, nothing runs."""
    from playwright.sync_api import sync_playwright

    from dast.proxy.session_store import SessionStore

    store = SessionStore()
    store.load_from_session_data([
        {"id": "imp-1", "method": "GET", "url": "https://a.test/one", "host": "a.test",
         "path": "/one", "status": '<img src=x onerror="window.__pwned=[\'status\']">',
         "duration_ms": "12", "ts": "<b>ts</b>", "source": "proxy"},
        {"id": "imp-2", "method": "GET", "url": "https://a.test/two", "host": "a.test",
         "path": "/two", "status": 200, "duration_ms": 3.0, "source": "proxy"},
    ], {})
    base_url = make_dashboard(store)

    with sync_playwright() as p:
        browser, page, errors = _open(p)
        page.goto(base_url, wait_until="load")
        page.wait_for_timeout(1000)
        page.evaluate("switchMain('proxy'); switchProxySub('history')")
        page.wait_for_timeout(300)
        rows = _history_rows(page)
        status_cell = page.evaluate("document.querySelector('#row-imp-1 td.cs')?.textContent")
        executed = page.evaluate("window.__pwned || []")
        browser.close()

    assert sorted(rows) == ["row-imp-1", "row-imp-2"]
    assert status_cell == ""
    assert executed == []
    assert errors == []


def test_history_row_escapes_entry_fields_the_server_did_not_coerce(make_dashboard):
    """Browser-side guard on its own: /api/entries is mocked to return the raw
    hostile shapes, so this holds even if a future import path skips coercion."""
    import json

    from playwright.sync_api import sync_playwright

    from dast.proxy.session_store import SessionStore

    hostile_status = _marker("status")
    entries = [
        {"id": "raw-1", "method": "GET", "url": "https://a.test/x", "host": "a.test", "path": "/x",
         "status": hostile_status, "duration_ms": "12", "ts": "x", "source": "proxy",
         "probe_payload": 1234, "findings": []},
        {"id": "raw-2", "method": "GET", "url": "https://a.test/y", "host": "a.test", "path": "/y",
         "status": 200, "duration_ms": 4.0, "ts": 1.0, "source": "proxy", "findings": []},
    ]
    base_url = make_dashboard(SessionStore())

    with sync_playwright() as p:
        browser, page, errors = _open(p)
        page.route("**/api/entries", lambda route: route.fulfill(
            status=200, content_type="application/json", body=json.dumps(entries)))
        detail = dict(entries[0], request_headers={}, request_body="", response_headers={},
                      response_body="ok")
        page.route("**/api/entry/raw-1", lambda route: route.fulfill(
            status=200, content_type="application/json", body=json.dumps(detail)))
        page.goto(base_url, wait_until="load")
        page.wait_for_timeout(1000)
        page.evaluate("switchMain('proxy'); switchProxySub('history')")
        page.wait_for_timeout(300)
        rows = _history_rows(page)
        status_cell = page.evaluate("document.querySelector('#row-raw-1 td.cs')?.textContent")
        status_class = page.evaluate("document.querySelector('#row-raw-1 td.cs')?.className")
        # Detail pane, raw and pretty views of the response status line.
        page.evaluate("selectRow('raw-1')")
        page.wait_for_timeout(400)
        for step in ("_setPaneView('resp','raw')", "_setPaneView('resp','pretty')"):
            page.evaluate(f"(() => {{ try {{ {step} }} catch (_) {{}} }})()")
            page.wait_for_timeout(200)
        # Site map renders the same fields for the selected host.
        page.evaluate("(() => { try { switchProxySub('sitemap'); renderSmHostList(); selectSmHost('a.test') } catch (_) {} })()")
        page.wait_for_timeout(300)
        sm_rows = page.evaluate("document.querySelectorAll('#sm-tbody tr').length")
        executed = page.evaluate("window.__pwned || []")
        browser.close()

    assert sorted(rows) == ["row-raw-1", "row-raw-2"]
    assert status_cell == hostile_status
    assert status_class == "cs "
    assert sm_rows == 2
    assert executed == []
    assert errors == []


def test_history_row_escapes_method_source_and_origin(make_dashboard):
    """Session import checks method/source/origin by shape, not against a list,
    and the proxy and HAR import record any method; the history row, site map and
    detail pane must escape them. /api/entries is mocked with raw hostile values.
    Labels without a filter checkbox (discovery, unknown) must stay visible."""
    import json

    from playwright.sync_api import sync_playwright

    from dast.proxy.session_store import SessionStore

    def _e(eid, **fields):
        d = {"id": eid, "method": "GET", "url": f"https://a.test/{eid}", "host": "a.test",
             "path": f"/{eid}", "status": 200, "duration_ms": 1.0, "ts": 1.0, "source": "proxy",
             "findings": []}
        d.update(fields)
        return d

    entries = [
        _e("m-1", method=_marker("method")),
        _e("s-1", source=_marker("source")),
        _e("o-1", source="out-of-scope", origin=_marker("origin")),
        _e("d-1", source="discovery", method="TRACE"),
        _e("u-1", source="some-new-tool"),
    ]
    base_url = make_dashboard(SessionStore())

    with sync_playwright() as p:
        browser, page, errors = _open(p)
        page.route("**/api/entries", lambda route: route.fulfill(
            status=200, content_type="application/json", body=json.dumps(entries)))
        detail = dict(entries[0], request_headers={}, request_body="", response_headers={},
                      response_body="ok")
        page.route("**/api/entry/m-1", lambda route: route.fulfill(
            status=200, content_type="application/json", body=json.dumps(detail)))
        page.goto(base_url, wait_until="load")
        page.wait_for_timeout(1000)
        page.evaluate("switchMain('proxy'); switchProxySub('history')")
        page.evaluate("(() => { const c = document.getElementById('chk-src-oos'); c.checked = true; applyFilter() })()")
        page.wait_for_timeout(300)
        visible = page.evaluate(
            "[...document.querySelectorAll('#tbody tr')].filter(tr => tr.style.display !== 'none').map(tr => tr.id)")
        method_cell = page.evaluate("document.querySelector('#row-m-1 td.cm')?.textContent")
        disc_tag = page.evaluate("document.querySelector('#row-d-1 td.csrc')?.textContent")
        page.evaluate("selectRow('m-1')")
        page.wait_for_timeout(400)
        page.evaluate("(() => { try { switchProxySub('sitemap'); renderSmHostList(); selectSmHost('a.test') } catch (_) {} })()")
        page.wait_for_timeout(300)
        executed = page.evaluate("window.__pwned || []")
        browser.close()

    assert sorted(visible) == ["row-d-1", "row-m-1", "row-o-1", "row-s-1", "row-u-1"]
    assert method_cell == _marker("method")
    assert disc_tag.strip() == "disc"
    assert executed == []
    assert errors == []


def test_proto_and_constructor_hosts_do_not_break_history(make_dashboard):
    """A target page can make the browser request http://__proto__/ (recorded
    before DNS fails); an imported file can also use "__proto__" as an entry id."""
    from playwright.sync_api import sync_playwright

    from dast.proxy.session_store import SessionStore

    def _e(eid, host):
        return {"id": eid, "method": "GET", "url": f"http://{host}/p", "host": host,
                "path": "/p", "status": 200, "duration_ms": 1.0, "source": "proxy"}

    first = _e("e-1", "a.test")
    # Finding severities are free text too (imported reports, session files).
    first["findings"] = [
        {"title": "A", "severity": "__proto__", "attack_type": "xss", "evidence": "e"},
        {"title": "B", "severity": "constructor", "attack_type": "xss", "evidence": "e"},
        {"title": "C", "severity": "high", "attack_type": "xss", "evidence": "e"},
    ]
    odd_source = _e("e-6", "b.test")
    odd_source["source"] = "constructor"
    store = SessionStore()
    store.load_from_session_data([
        first, _e("e-2", "__proto__"), _e("e-3", "constructor"),
        _e("__proto__", "c.test"), _e("e-5", "b.test"), odd_source,
    ], {})
    base_url = make_dashboard(store)

    with sync_playwright() as p:
        browser, page, errors = _open(p)
        page.goto(base_url, wait_until="load")
        page.wait_for_timeout(1000)
        page.evaluate("switchMain('proxy'); switchProxySub('history')")
        page.wait_for_timeout(300)
        rows = _history_rows(page)
        hosts = page.evaluate(
            "[...document.querySelectorAll('#hosts-list .host-item .host-name')].map(e => e.textContent)")
        odd_source_tag = page.evaluate("document.querySelector('#row-e-6 td.csrc')?.textContent")
        # The live (WebSocket) path does the same steps for one arriving entry.
        page.evaluate("""() => {
            for (const [id, host] of [['live-1', '__proto__'], ['live-2', 'constructor'], ['live-3', 'd.test']]) {
                const entry = {id, method: 'GET', url: 'http://' + host + '/live', host, path: '/live',
                               status: 200, duration_ms: 1, source: 'proxy', findings: []};
                const isNew = !entries[entry.id];
                entries[entry.id] = entry;
                if (isNew) { seq++; entry._seq = seq; order.unshift(entry.id); }
                updateHostIndex(entry, isNew);
                renderRow(entry, isNew);
                renderHostItem(entry.host);
            }
        }""")
        page.wait_for_timeout(200)
        rows_after_live = _history_rows(page)
        polluted = page.evaluate("Object.prototype.ids !== undefined || Object.ids !== undefined")
        page.evaluate("(() => { try { switchProxySub('sitemap'); renderSmHostList() } catch (_) {} })()")
        page.wait_for_timeout(300)
        sm_hosts = page.evaluate(
            "[...document.querySelectorAll('#sm-hosts-list .host-name')].map(e => e.textContent)")
        page.evaluate("switchMain('findings')")
        page.wait_for_timeout(300)
        findings_text = page.evaluate("document.getElementById('issues-wrap')?.textContent || ''")
        browser.close()

    assert sorted(rows) == sorted(["row-e-1", "row-e-2", "row-e-3", "row-__proto__", "row-e-5", "row-e-6"])
    assert sorted(hosts) == ["__proto__", "a.test", "b.test", "c.test", "constructor"]
    assert odd_source_tag == "proxy"
    assert "C" in findings_text
    assert len(rows_after_live) == 9
    assert {"row-live-1", "row-live-2", "row-live-3"} <= set(rows_after_live)
    assert not polluted
    assert {"__proto__", "constructor", "d.test"} <= set(sm_hosts)
    assert errors == []


@pytest.mark.parametrize("panel", ["intruder", "graphql-fuzz"])
def test_result_table_payload_cannot_leave_title_attribute(make_dashboard, panel):
    """Attack payloads are rendered in a title="" attribute; a double quote in
    the payload must not open a new attribute (hover would run it)."""
    from playwright.sync_api import sync_playwright

    from dast.proxy.session_store import SessionStore

    base_url = make_dashboard(SessionStore())
    result = {"n": 1, "payload": _ATTR_BREAKOUT, "status_code": 200, "duration_ms": 5,
              "length_bytes": 10, "hit": True, "variable": "id", "errors_present": False,
              "finding": True, "finding_title": '<img src=x onerror="window.__pwn=2">'}
    if panel == "intruder":
        show, render, cell = ("switchMain('intruder')", "_itrRenderResults",
                              "#itr-results-tbody td[title]")
    else:
        show, render, cell = ("switchMain('graphql'); switchGraphqlSub('fuzzer')",
                              "_gqlFuzzRenderResults", "#gql-fuzz-results-tbody td[title]")

    with sync_playwright() as p:
        browser, page, errors = _open(p)
        page.goto(base_url, wait_until="load")
        page.wait_for_timeout(800)
        page.evaluate(show)
        page.wait_for_timeout(300)
        page.evaluate(f"rs => {render}(rs)", [result])
        page.wait_for_timeout(100)
        page.hover(cell)
        page.wait_for_timeout(100)
        title = page.get_attribute(cell, "title")
        injected = page.evaluate(
            f"[...document.querySelectorAll('{cell.split(' ')[0]} [onmouseover]')].length")
        pwn = page.evaluate("window.__pwn")
        browser.close()

    assert pwn is None
    assert injected == 0
    assert title == _ATTR_BREAKOUT
    assert errors == []


def test_reproduce_page_with_javascript_url_has_no_link(make_dashboard):
    """The reproduce page is served on the dashboard origin: a javascript: URL
    from an imported session must not become a link or a form action."""
    from playwright.sync_api import sync_playwright

    from dast.proxy.session_store import SessionStore

    store = SessionStore()
    store.load_from_session_data([
        {"id": "js-get", "method": "GET", "url": "javascript:window.__pwned=['reproduce_get']",
         "status": 200, "source": "proxy"},
        {"id": "js-post", "method": "POST", "url": " JavaScript:window.__pwned=['reproduce_post']",
         "request_body": "a=1", "status": 200, "source": "proxy"},
    ], {})
    base_url = make_dashboard(store)

    results = {}
    with sync_playwright() as p:
        browser, page, errors = _open(p)
        for eid in ("js-get", "js-post"):
            page.goto(f"{base_url}/api/reproduce/{eid}", wait_until="load")
            links = page.locator("a[href]").count()
            forms = page.locator("form").count()
            for el in page.locator(".go").all():
                el.click()
            page.wait_for_timeout(200)
            results[eid] = (links, forms, page.evaluate("window.__pwned || []"), page.url)
        browser.close()

    for eid, (links, forms, executed, url) in results.items():
        assert links == 0, eid
        assert forms == 0, eid
        assert executed == [], eid
        assert url.endswith(f"/api/reproduce/{eid}"), eid
    assert errors == []


def test_imported_ids_and_cookie_hosts_stay_inside_handler_strings(make_dashboard):
    """Entry ids (imported file) and cookie-jar hosts (imported file, or a
    target's Set-Cookie) go into inline handlers as JS strings: they must reach
    the handler as data, not close the string."""
    from playwright.sync_api import sync_playwright

    from dast.proxy.session_store import SessionStore

    hostile_id = _js_breakout("entry_id")
    hostile_host = _js_breakout("cookie_host")
    store = SessionStore()
    store.load_from_session_data(
        [{"id": hostile_id, "method": "GET", "url": "https://a.test/x", "host": "a.test",
          "path": "/x", "status": 200, "duration_ms": 1.0, "source": "proxy"}],
        {hostile_host: {"sid": {"name": "sid", "value": "1", "domain": "a.test", "path": "/"}}},
    )
    base_url = make_dashboard(store)

    with sync_playwright() as p:
        browser, page, errors = _open(p)
        page.goto(base_url, wait_until="load")
        page.wait_for_timeout(1000)
        # Record what the handlers receive instead of replaying a request.
        page.evaluate("window._replayEntry = id => { window.__replayed = id; }")
        page.evaluate("switchMain('proxy'); switchProxySub('history')")
        page.evaluate("id => selectRow(id)", hostile_id)
        page.wait_for_timeout(500)
        page.evaluate("_loginLoadDetectedHosts()")
        page.wait_for_timeout(400)
        clicked = page.evaluate(_CLICK_MARKED_HANDLERS_JS)
        page.wait_for_timeout(200)
        replayed = page.evaluate("window.__replayed")
        qc_host = page.evaluate("document.getElementById('qc-host')?.value")
        executed = page.evaluate("window.__pwned || []")
        browser.close()

    assert clicked >= 2
    assert executed == []
    assert replayed == hostile_id
    assert qc_host == hostile_host
    assert errors == []


def test_header_parsers_keep_a_header_named_proto(make_dashboard):
    """Raw request/response text from a captured exchange is split into header
    objects; a header named "__proto__" must stay a header, not be swallowed by
    the prototype setter."""
    from playwright.sync_api import sync_playwright

    from dast.proxy.session_store import SessionStore

    base_url = make_dashboard(SessionStore())
    with sync_playwright() as p:
        browser, page, errors = _open(p)
        page.goto(base_url, wait_until="load")
        page.wait_for_timeout(800)
        keys = page.evaluate("""() => ({
            req: Object.keys(_interceptParseRaw('GET / HTTP/1.1\\n__proto__: a\\nconstructor: b\\n\\n').headers),
            resp: Object.keys(_interceptParseRawResponse('HTTP/1.1 200 OK\\n__proto__: a\\n\\n').headers),
            gql: Object.keys(_gqlHeadersFromText('__proto__: a\\nX-A: b')),
            json: JSON.stringify(_gqlHeadersFromText('__proto__: a')),
        })""")
        browser.close()

    assert keys["req"] == ["__proto__", "constructor"]
    assert keys["resp"] == ["__proto__"]
    assert keys["gql"] == ["__proto__", "X-A"]
    assert keys["json"] == '{"__proto__":"a"}'
    assert errors == []


def test_coverage_plan_waive_and_undo_with_hostile_rows(make_dashboard):
    """The list of untested classes escapes captured text, and a waiver is saved
    with the operator's reason and can be undone from the same button."""
    from playwright.sync_api import sync_playwright

    from dast.coverage import ledger
    from dast.proxy.session_store import SessionStore

    store = SessionStore()
    eid = store.new_entry("GET", "https://app.test/search?q=shoes", {}, None)
    store.complete_entry(eid, 200, {"content-type": "text/html"}, b"<html>ok</html>", 1.0)
    bad = store.new_entry("GET", "https://app.test/p" + _js_breakout("path") + "?q=shoes", {}, None)
    store.complete_entry(bad, 200, {"content-type": "text/html"}, b"<html>ok</html>", 1.0)
    ledger.reset()
    ledger.record("GET", "app.test", "/search", "search", _ATTR_BREAKOUT[:60], "needs_follow_up",
                  reason=_marker("coverage_reason"))
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page()
            errors: list = []
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            page.on("dialog", lambda d: d.accept("agreed with the client"))
            page.goto(make_dashboard(store), wait_until="load")
            page.evaluate("loadCoveragePlan()")
            page.wait_for_function("document.querySelectorAll('#ai-coverage-plan button').length > 3")
            assert page.evaluate(_BROKEN_HANDLERS_JS) == []
            page.evaluate("""() => { const i = _covPlan.findIndex(s => s.path === '/search');
                return waiveCoverage(i, _covPlan[i].classes.findIndex(c => c.risk_area === 'xss')); }""")
            (row,) = [r for r in ledger.current_rows() if r.outcome == ledger.WAIVED]
            assert (row.risk_area, row.reason) == ("xss", "agreed with the client")
            page.evaluate("""() => { const i = _covPlan.findIndex(s => s.path === '/search');
                return waiveCoverage(i, _covPlan[i].classes.findIndex(c => c.risk_area === 'xss')); }""")
            assert not [r for r in ledger.current_rows() if r.outcome == ledger.WAIVED]
            assert page.evaluate("[window.__pwned || null, window.__pwn || null]") == [None, None]
            browser.close()
            assert errors == []
    finally:
        ledger.reset()
