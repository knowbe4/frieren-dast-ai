"""
Browser-level test for SpaExplorer against a local static multi-route SPA.

Exercises the behaviours that the old crawler missed: following hash routes and
routerLink attributes, descending open shadow DOM, hover-revealed menu links, and
(opt-in) filling + submitting a form. The explorer normally routes through the
MITM proxy; here we monkeypatch its launcher to a plain local browser so the test
needs no proxy — it validates traversal/frontier logic, not proxy capture.

Skipped automatically when Playwright/Chromium is unavailable.
"""

from __future__ import annotations

import asyncio
import threading
from contextlib import asynccontextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from dast.proxy import spa_explorer
from dast.proxy.session_store import SessionStore
from dast.proxy.ui_route_graph import normalise_route_key

playwright = pytest.importorskip("playwright.async_api")


@pytest.fixture(autouse=True)
def _fast_render_timings(monkeypatch):
    """Shrink the explorer's per-route render/settle waits for the tests.

    These knobs exist so a real, slow-painting SPA finishes rendering before we
    enumerate it; against the instant in-process fixture server below they are
    pure dead time. The production defaults (see dast/proxy/spa_explorer.py) are
    generous on purpose — we only shrink them here, where the fixture renders its
    nav synchronously in an inline <script>. The biggest win is the settle
    deadline: on a login-bounce route the interactive-element census never
    reaches its threshold, so each such route previously burned the full 10s.
    """
    monkeypatch.setattr(spa_explorer, "_RENDER_NETWORKIDLE_MS", 800)
    monkeypatch.setattr(spa_explorer, "_RENDER_SETTLE_DEADLINE_S", 1.0)
    monkeypatch.setattr(spa_explorer, "_RENDER_POLL_S", 0.1)
    monkeypatch.setattr(spa_explorer, "_CLICK_SETTLE_NETWORKIDLE_MS", 500)
    monkeypatch.setattr(spa_explorer, "_CLICK_SETTLE_PAUSE_S", 0.05)
    monkeypatch.setattr(spa_explorer, "_CLICK_SETTLE_FALLBACK_S", 0.1)
    monkeypatch.setattr(spa_explorer, "_SCROLL_SETTLE_S", 0.05)
    monkeypatch.setattr(spa_explorer, "_SCROLL_RESET_S", 0.05)
    monkeypatch.setattr(spa_explorer, "_MENU_HOVER_SETTLE_S", 0.05)

# One page serves the same SPA shell for every GET path, so every discovered
# route "exists" and returns 200. A button reveals an extra link only on hover
# (to prove hover-reveal), and there is a form that POSTs to /submit.
_SPA_HTML = """<!doctype html><html><head><meta charset="utf-8"><title>fixture</title></head>
<body>
  <nav>
    <a href="/#/dashboard">Dashboard</a>
    <a href="/#/settings">Settings</a>
    <span routerLink="/reports">Reports</span>
  </nav>
  <button id="menu" aria-haspopup="true">Menu</button>
  <div id="flyout"></div>
  <form action="/submit" method="post">
    <input name="org_name" type="text">
    <input name="contact_email" type="email">
    <button type="submit">Save</button>
  </form>
  <my-widget></my-widget>
  <script>
    // Shadow DOM hosting a link the plain collector would miss.
    const w = document.querySelector('my-widget');
    const root = w.attachShadow({mode: 'open'});
    root.innerHTML = '<a href="/shadow-page">Shadow Link</a>';
    // Hover-only link: inserted into #flyout when the menu is hovered.
    document.getElementById('menu').addEventListener('mouseenter', () => {
      document.getElementById('flyout').innerHTML = '<a href="/hovered">Hovered</a>';
    });
  </script>
</body></html>"""


class _Handler(BaseHTTPRequestHandler):
    # HTTP/1.1 + Content-Length so responses terminate cleanly and Playwright's
    # `networkidle` resolves promptly (a real server always sends Content-Length).
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # silence
        pass

    def do_GET(self):
        body = _SPA_HTML.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        self.server.posted.append(self.path)  # type: ignore[attr-defined]
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def spa_server():
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    server.posted = []  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, f"http://127.0.0.1:{server.server_port}/"
    finally:
        server.shutdown()


def _patched_launcher(monkeypatch):
    """Replace the proxied launcher with a plain local Chromium (no proxy)."""
    @asynccontextmanager
    async def _ctx(store, proxy_port, session_id, *, read_only=False, headless=True,
                   log_cb=None, auth_bypass=None, session_name=None, target_host=None):
        async with playwright.async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            try:
                context = await browser.new_context()
                if auth_bypass is not None:
                    from dast.browser.auth_gates import init_script, make_route_guard

                    async def _forward(route):
                        await route.continue_()

                    await context.add_init_script(init_script(auth_bypass))
                    await context.route("**/*", make_route_guard(auth_bypass, forward=_forward))
                page = await context.new_page()
                yield context, page, [0]
            finally:
                await browser.close()
    monkeypatch.setattr(spa_explorer, "proxied_browser_context", _ctx)


async def _run_explorer(server_url, *, submit_forms, bypass_auth=False):
    store = SessionStore()
    stop = asyncio.Event()
    explorer = spa_explorer.SpaExplorer(store, lambda m: None, stop, proxy_port=0)
    await explorer.run(server_url, read_only=False, submit_forms=submit_forms,
                       headless=True, bypass_auth=bypass_auth)
    return store


@pytest.mark.asyncio
async def test_explorer_drains_frontier_across_route_types(spa_server, monkeypatch):
    _server, url = spa_server
    _patched_launcher(monkeypatch)
    store = await _run_explorer(url, submit_forms=False)
    graph = store.ui_route_graph

    stats = graph.stats()
    assert stats["frontier"] == 0, "frontier must be fully drained"
    assert stats["visited"] >= 5

    visited_keys = {r.route_key for r in graph.visited()}
    host = normalise_route_key(url).split("/")[0]
    # routerLink, shadow-DOM link, and hover-revealed link were all discovered+visited.
    assert f"{host}/reports" in visited_keys
    assert f"{host}/shadow-page" in visited_keys
    assert f"{host}/hovered" in visited_keys


@pytest.mark.asyncio
async def test_explorer_submits_forms_only_when_opted_in(spa_server, monkeypatch):
    server, url = spa_server
    _patched_launcher(monkeypatch)

    store = await _run_explorer(url, submit_forms=False)
    assert server.posted == [], "no form POST without submit_forms"
    assert store.ui_route_graph.stats()["forms_submitted"] == 0

    server.posted.clear()
    store = await _run_explorer(url, submit_forms=True)
    assert "/submit" in server.posted
    assert store.ui_route_graph.stats()["forms_submitted"] >= 1


# ── vision fallback: canvas nav that DOM/AX can't see ────────────────────────

_CANVAS_HTML = """<!doctype html><html><head><meta charset="utf-8"><title>canvas app</title></head>
<body style="margin:0">
  <canvas id="c" width="1280" height="900"
          style="cursor:default;position:fixed;top:0;left:0;width:100vw;height:100vh"></canvas>
  <script>
    // Nav drawn on a canvas with a JS click listener — no DOM element, no ARIA
    // role, no href: invisible to querySelector and the accessibility tree. The
    // listener is on document so any coordinate click lands it (the canvas fills
    // the viewport), modelling a pixel-only UI the DOM/AX crawlers can't drive.
    document.addEventListener('click', () => {
      window.location.href = '/section-a';
    });
  </script>
</body></html>"""


class _CanvasHandler(BaseHTTPRequestHandler):
    # HTTP/1.1 + Content-Length so the response terminates cleanly and Playwright's
    # `networkidle` resolves immediately. A default HTTP/1.0 handler leaves the load
    # state "busy" until networkidle times out, which in turn makes a subsequent raw
    # mouse.click fail to register its navigation — a test-server artifact, not a
    # product issue (real servers always send Content-Length).
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.startswith("/section-a"):
            body = b"<!doctype html><html><body><h1>Section A</h1></body></html>"
        else:
            body = _CANVAS_HTML.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def canvas_server():
    server = HTTPServer(("127.0.0.1", 0), _CanvasHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/"
    finally:
        server.shutdown()


@pytest.mark.asyncio
async def test_vision_fallback_navigates_canvas_nav(canvas_server, monkeypatch):
    url = canvas_server
    _patched_launcher(monkeypatch)

    # DOM/AX find nothing on the canvas page; stub the vision model to point at the
    # canvas center. The explorer must click it and discover /section-a.
    async def _fake_vision(page, invoke_json_fn, viewport):
        return [{"label": "Section A", "x": 200, "y": 150, "kind": "nav"}]
    monkeypatch.setattr(spa_explorer, "_VIEWPORT", {"width": 1280, "height": 900})
    import dast.proxy.vision_nav as vn
    monkeypatch.setattr(vn, "vision_clickables", _fake_vision)

    store = SessionStore()
    explorer = spa_explorer.SpaExplorer(store, lambda m: None, asyncio.Event(), proxy_port=0)
    await explorer.run(url, read_only=False, headless=True, vision=True)

    assert explorer._vision_calls >= 1, "vision must fire when DOM/AX find nothing"
    graph = store.ui_route_graph
    routes = {r.route_key: r for r in graph.visited() + graph.frontier()}
    host = normalise_route_key(url).split("/")[0]
    section = routes.get(f"{host}/section-a")
    assert section is not None, "vision click should discover the canvas-nav route"
    assert section.discovered_via == "vision", "the route must be attributed to vision nav"


@pytest.mark.asyncio
async def test_vision_not_used_when_flag_off(canvas_server, monkeypatch):
    url = canvas_server
    _patched_launcher(monkeypatch)
    called = {"n": 0}

    async def _fake_vision(page, invoke_json_fn, viewport):
        called["n"] += 1
        return []
    import dast.proxy.vision_nav as vn
    monkeypatch.setattr(vn, "vision_clickables", _fake_vision)

    store = SessionStore()
    explorer = spa_explorer.SpaExplorer(store, lambda m: None, asyncio.Event(), proxy_port=0)
    await explorer.run(url, read_only=False, headless=True, vision=False)  # vision OFF
    assert called["n"] == 0, "vision must not run unless explicitly enabled"


# ── agentless auth-bypass (round 2-D, ARTEX three-gates) ─────────────────────

_GUARDED_ADMIN_HTML = """<!doctype html><html><head><meta charset="utf-8"><title>guarded</title></head>
<body>
  <div id="app">checking auth...</div>
  <script>
    // Client-side login guard — the ARTEX target shape: no token in storage and
    // the router bounces to the login view; a seeded token renders the shell.
    if (!localStorage.getItem("token")) {
      location.replace("/login");
    } else {
      document.getElementById("app").innerHTML =
        '<nav><a href="/admin-panel">Admin Panel</a><a href="/audit-log">Audit Log</a></nav>';
    }
  </script>
</body></html>"""


class _GuardedHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/login":
            body = b"<!doctype html><html><body><form><input name=u><input name=p></form></body></html>"
        else:
            # EVERY route serves the guarded shell: the auth decision is purely
            # client-side (the server has no session concept at all).
            body = _GUARDED_ADMIN_HTML.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def guarded_server():
    server = HTTPServer(("127.0.0.1", 0), _GuardedHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, f"http://127.0.0.1:{server.server_port}/"
    finally:
        server.shutdown()


@pytest.mark.asyncio
async def test_agentless_bypass_explores_client_guarded_spa(guarded_server, monkeypatch):
    """WITHOUT the bypass: the guard bounces every route to /login and they fail.
    WITH bypass_auth: the storage hook seeds the token before the guard script
    runs, the post-login shell renders, and its links are explored."""
    _server, url = guarded_server
    _patched_launcher(monkeypatch)

    store = await _run_explorer(url, submit_forms=False, bypass_auth=False)
    graph = store.ui_route_graph
    failed_keys = {r.route_key for r in graph.failed()}
    assert failed_keys, "without the bypass, routes must fail on the login wall"
    assert not any("admin-panel" in k for k in
                   {r.route_key for r in graph.visited()})

    store = await _run_explorer(url, submit_forms=False, bypass_auth=True)
    graph = store.ui_route_graph
    visited_keys = {r.route_key for r in graph.visited()}
    host = normalise_route_key(url).split("/")[0]
    # The bypass round reopened the wall-blocked routes; the seeded token made the
    # guard pass and the post-login shell's links were explored.
    assert f"{host}/admin-panel" in visited_keys
    assert f"{host}/audit-log" in visited_keys


# ── in-page modal without URL change + file upload + multi-button handle refresh ──

_MODAL_SPA_HTML = """<!doctype html><html><head><meta charset="utf-8"><title>modal app</title></head>
<body>
  <h1>Operations Console</h1>
  <button type="button" id="btn-audit" onclick="window.location.href='/onclick-audit'">Open Audit</button>
  <button type="button" id="btn-modal" onclick="openImportModal()">New Import</button>
  <button type="button" id="btn-billing" onclick="window.location.href='/onclick-billing'">Open Billing</button>
  <div id="modal-host"></div>
  <script>
    function closeImportModal() {
      document.getElementById('modal-host').innerHTML = '';
    }
    function openImportModal() {
      document.getElementById('modal-host').innerHTML =
        '<div role="dialog" aria-modal="true" id="import-dialog" ' +
        'style="position:fixed;inset:0;background:rgba(0,0,0,0.6);padding:40px">' +
          '<h2>Import Package</h2>' +
          '<a href="/modal-docs">Modal Guide</a>' +
          '<form action="/modal-import" method="post" enctype="multipart/form-data">' +
            '<input type="text" name="title" required />' +
            '<input type="file" name="attachment" accept=".pdf" required />' +
            '<button type="submit">Upload</button>' +
          '</form>' +
          '<button type="button" aria-label="Close dialog" onclick="closeImportModal()">Cancel</button>' +
        '</div>';
    }
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') closeImportModal();
    });
  </script>
</body></html>"""


class _ModalSpaHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path in ("/onclick-audit", "/onclick-billing", "/modal-docs"):
            body = f"<!doctype html><html><body><h1>{self.path}</h1></body></html>".encode()
        else:
            body = _MODAL_SPA_HTML.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        self.server.uploads.append((self.path, raw))  # type: ignore[attr-defined]
        has_pdf = b"%PDF-1.4" in raw
        status = 200 if has_pdf else 422
        body = b"imported" if has_pdf else b"missing pdf file"
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def modal_spa_server():
    server = HTTPServer(("127.0.0.1", 0), _ModalSpaHandler)
    server.uploads = []  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, f"http://127.0.0.1:{server.server_port}/"
    finally:
        server.shutdown()


@pytest.mark.asyncio
async def test_explorer_handles_inpage_modal_file_upload_and_multiple_onclick_buttons(
    modal_spa_server, monkeypatch
):
    server, url = modal_spa_server
    _patched_launcher(monkeypatch)
    host = normalise_route_key(url).split("/")[0]

    # 1. submit_forms=False: opens the modal, discovers /modal-docs inside it,
    #    dismisses the modal without submitting, and reaches BOTH sibling onClick routes.
    store_passive = await _run_explorer(url, submit_forms=False)
    visited_passive = {r.route_key: r for r in store_passive.ui_route_graph.visited()}
    assert server.uploads == [], "modal form must not be submitted when submit_forms=False"
    assert f"{host}/modal-docs" in visited_passive
    assert visited_passive[f"{host}/modal-docs"].discovered_via == "modal"
    assert f"{host}/onclick-audit" in visited_passive
    assert f"{host}/onclick-billing" in visited_passive

    # 2. submit_forms=True: attaches an in-memory PDF payload to <input type="file">,
    #    submits /modal-import, dismisses the modal, and still explores sibling buttons.
    server.uploads.clear()
    store_active = await _run_explorer(url, submit_forms=True)
    visited_active = {r.route_key for r in store_active.ui_route_graph.visited()}
    assert any(path == "/modal-import" and b"%PDF-1.4" in raw for path, raw in server.uploads)
    assert store_active.ui_route_graph.stats()["forms_submitted"] >= 1
    assert f"{host}/onclick-audit" in visited_active
    assert f"{host}/onclick-billing" in visited_active


# ── acting inside the right dialog ───────────────────────────────────────────
# Every page below reports what was sent or clicked through window.record, so the
# record survives a page load.

_REPORT_JS = """<script>
  document.addEventListener('submit', (e) => {
    if (e.target.getAttribute('method') === 'dialog') return;
    e.preventDefault(); record('sent:' + e.target.id);
  });
  document.addEventListener('click', (e) => {
    const b = e.target.closest('button,[role=button]');
    if (b && b.id) record('click:' + b.id);
  });
</script>"""
_BACKGROUND_FORM = """<form id="background">
  <input name="title" type="text"><button type="submit">Save</button></form>"""


@asynccontextmanager
async def _chromium_page():
    async with playwright.async_playwright() as pw:
        try:
            browser = await pw.chromium.launch(headless=True)
        except Exception as exc:  # noqa: BLE001 - binary not installed
            pytest.skip(f"Chromium binary unavailable: {exc}")
        try:
            page = await browser.new_page()
            page.recorded = []
            await page.expose_function("record", lambda event: page.recorded.append(event))
            yield page
        finally:
            await browser.close()


def _explorer():
    return spa_explorer.SpaExplorer(SessionStore(), lambda m: None, asyncio.Event(), proxy_port=0)


async def _submit_dialog_forms(page) -> int:
    explorer = _explorer()
    return await explorer._submit_forms_on_page(
        page, None, explorer._store.ui_route_graph, lambda host: True, only_in_dialog=True)


async def _dialog_forms(page) -> list:
    forms = await page.evaluate(spa_explorer.dom_probe.COLLECT_FORMS_JS)
    return [f for f in forms if f["in_dialog"]]


def test_dialog_selector_is_the_same_everywhere():
    from dast.browser.agent_browser import _SNAPSHOT_JS

    literal = f"const DIALOG_SEL = '{spa_explorer.dom_probe.DIALOG_SEL}';"
    for snippet in (spa_explorer.dom_probe.COLLECT_FORMS_JS,
                    spa_explorer.dom_probe.DOM_STATE_JS, _SNAPSHOT_JS):
        assert literal in snippet


@pytest.mark.asyncio
@pytest.mark.parametrize("control", [
    '<button id="b">Cancel subscription</button>',
    '<button id="b">Close account</button>',
    '<button id="b" aria-label="Close ticket">×</button>',
    '<button id="b" class="close" aria-label="Remove member"></button>',
    '<form id="f"><button id="b">Cancel</button></form>',
], ids=["cancel-subscription", "close-account", "aria-says-more", "class-close-removes", "submits-form"])
async def test_dismiss_never_clicks_a_control_that_does_more_than_close(control):
    async with _chromium_page() as page:
        await page.set_content(
            f'<div role="dialog" aria-label="Plan"><p>Plan</p>{control}</div>{_REPORT_JS}')
        await _explorer()._dismiss_open_dialog(page, set())
        assert page.recorded == []


@pytest.mark.asyncio
@pytest.mark.parametrize("dialog", [
    '<div role="dialog"><p>Plan</p><button id="ok" aria-label="Close dialog">Cancel</button></div>',
    '<div aria-modal="true"><p>Plan</p><button id="ok">×</button></div>',
    '<div class="modal show"><p>Plan</p><button id="ok" class="btn-close" '
    'style="width:20px;height:20px"></button></div>',
    '<dialog open><p>Plan</p><form method="dialog"><button id="ok">Close</button></form></dialog>',
    '<div role="dialog"><p>Plan</p><button id="other">Cancel</button><button id="ok">Close</button></div>',
    '<div role="dialog"><p>Under</p><button id="other">Close</button></div>'
    '<div role="dialog"><p>Top</p><button id="ok">Dismiss</button></div>',
], ids=["cancel-aria-close", "aria-modal", "unlabelled-btn-close", "method-dialog",
        "close-before-cancel", "topmost-first"])
async def test_dismiss_clicks_the_plain_close_control(dialog):
    async with _chromium_page() as page:
        await page.set_content(dialog + _REPORT_JS)
        await _explorer()._dismiss_open_dialog(page, set())
        assert page.recorded == ["click:ok"]


@pytest.mark.asyncio
async def test_modal_without_close_control_is_cleared_by_a_fresh_get():
    """A page that came from a POST, with a fragment in its URL, is loaded again with GET."""
    requests = []

    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _answer(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            if self.path == "/plan":
                requests.append(self.command)
            body = b"""<body><form method="post" action="/plan#/tab"><button id="go">Go</button></form>
              <div role="dialog" id="plan" style="display:none"><button>Cancel subscription</button></div>
              </body>"""
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = _answer

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        async with _chromium_page() as page:
            url = f"http://127.0.0.1:{server.server_port}/plan"
            await page.goto(url)
            await page.click("#go")
            await page.wait_for_url(url + "#/tab")
            assert requests == ["GET", "POST"]
            await page.evaluate("document.getElementById('plan').style.display = 'block'")

            await _explorer()._dismiss_open_dialog(page, set())

            assert page.url == url + "#/tab"
            assert not await page.is_visible("#plan")
            assert requests == ["GET", "POST", "GET"]
    finally:
        server.shutdown()


@pytest.mark.asyncio
async def test_dialog_without_submit_leaves_the_background_form_unsent():
    async with _chromium_page() as page:
        await page.set_content(
            _BACKGROUND_FORM
            + '<div role="dialog"><input name="note" type="text"><button>Later</button></div>'
            + _REPORT_JS)
        assert await _submit_dialog_forms(page) == 0
        assert page.recorded == []


@pytest.mark.asyncio
async def test_file_input_in_a_hidden_dialog_does_not_send_the_background_form():
    async with _chromium_page() as page:
        await page.set_content(
            _BACKGROUND_FORM
            + '<div role="dialog" style="display:none"><form id="hidden"><input name="doc" type="file">'
              '<button type="submit">Upload</button></form></div>' + _REPORT_JS)
        assert await _submit_dialog_forms(page) == 0
        assert page.recorded == []


@pytest.mark.asyncio
async def test_no_second_submit_once_the_dialog_has_closed():
    """The repair pass finds an invalid background field after the dialog has gone."""
    async with _chromium_page() as page:
        await page.set_content(
            '<form id="background"><input name="code" type="text" aria-invalid="true" value="bad">'
            '<button type="submit">Save</button></form>'
            '<div role="dialog" id="dlg"><form id="own"><input name="note" type="text">'
            '<button type="submit">Send</button></form></div>' + _REPORT_JS
            + "<script>document.getElementById('own').addEventListener('submit', () =>"
              " document.getElementById('dlg').remove());</script>")
        assert await _submit_dialog_forms(page) == 1
        assert page.recorded == ["sent:own"]


@pytest.mark.asyncio
@pytest.mark.parametrize("attrs,inner", [
    ('aria-modal="true"', ""),
    ('class="modal show"', ""),
    ('class="drawer open"', ""),
    ('role="alertdialog"', ""),
    # A dialog element with no box of its own around a fixed panel.
    ('role="dialog"', 'style="position:fixed;top:200px;left:0"'),
], ids=["aria-modal", "modal-show", "drawer-open", "alertdialog", "zero-height"])
async def test_submit_and_fill_stay_in_the_dialog(attrs, inner):
    async with _chromium_page() as page:
        await page.set_content(
            _BACKGROUND_FORM
            + f'<div {attrs}><div {inner}><form id="own"><input name="title" type="text">'
              '<button type="submit">Save</button></form></div></div>' + _REPORT_JS)
        assert await _submit_dialog_forms(page) == 1
        assert page.recorded == ["sent:own"]
        assert await page.input_value("#own [name=title]") != ""
        assert await page.input_value("#background [name=title]") == ""


@pytest.mark.asyncio
async def test_each_open_dialog_submits_its_own_form():
    async with _chromium_page() as page:
        await page.set_content(
            '<div role="dialog"><p>No fields</p><form id="first"><button type="submit">Save</button></form></div>'
            '<div role="dialog"><form id="second"><input name="csrf" type="hidden" value="1">'
            '<input id=":r1:" type="text"><button type="submit">Save</button></form></div>' + _REPORT_JS)
        assert await _submit_dialog_forms(page) == 1
        assert page.recorded == ["sent:second"]


@pytest.mark.asyncio
async def test_same_named_background_field_is_not_filled_when_the_dialog_is_gone():
    async with _chromium_page() as page:
        await page.set_content(
            _BACKGROUND_FORM
            + '<div role="dialog" id="dlg"><form><input name="title" type="text"></form></div>')
        form, = await _dialog_forms(page)
        await page.evaluate("document.getElementById('dlg').remove()")
        assert await _explorer()._fill_one_form(page, form) is False
        assert await page.input_value("#background [name=title]") == ""


@pytest.mark.asyncio
async def test_repair_stays_in_the_dialog():
    async with _chromium_page() as page:
        await page.set_content(
            '<form id="background"><input name="code" type="text" value="mine"></form>'
            '<div role="dialog"><form id="own"><input name="code" type="text" aria-invalid="true" '
            'value="bad"></form></div>')
        assert await _explorer()._repair_invalid_fields(page) is True
        assert await page.input_value("#own [name=code]") == "123456"
        assert await page.input_value("#background [name=code]") == "mine"


@pytest.mark.asyncio
async def test_nav_walk_continues_after_a_dialog_it_may_not_click(monkeypatch):
    """submit_forms=False: the dialog's write is not triggered and the next button is reached."""
    async with _chromium_page():
        pass  # skip here when Chromium is missing; the explorer opens its own browser

    class _Handler(_ModalSpaHandler):
        def do_GET(self):
            body = b"""<body><h1>Plan</h1>
              <button onclick="document.getElementById('dlg').style.display='block'">Manage plan</button>
              <button onclick="location.href='/onclick-audit'">Audit</button>
              <div role="dialog" id="dlg" style="display:none;position:fixed;inset:0;background:#fff">
                <button onclick="fetch('/cancelled',{method:'POST'})">Cancel subscription</button></div>
              </body>"""
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    server.uploads = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        _patched_launcher(monkeypatch)
        url = f"http://127.0.0.1:{server.server_port}/"
        store = await _run_explorer(url, submit_forms=False)
        host = normalise_route_key(url).split("/")[0]
        assert server.uploads == []
        assert f"{host}/onclick-audit" in {r.route_key for r in store.ui_route_graph.visited()}
    finally:
        server.shutdown()
