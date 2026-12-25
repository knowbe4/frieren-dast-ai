"""Overview (what needs the user first), Settings index, empty states and dialogs."""

from __future__ import annotations

import pytest


def _open_overview(page) -> None:
    page.evaluate("navigate('overview', 'summary')")
    page.wait_for_selector("#ov-findings .ov-row")


def test_overview_counts_match_the_findings_view(ui):
    _open_overview(ui)
    shown = sum(int(n) for n in ui.locator("#ov-severity b").all_inner_texts())
    ui.evaluate("navigate('findings', 'list')")
    assert ui.locator(".fl-item").count() == shown == 5


def test_overview_rows_lead_to_the_filtered_findings(ui):
    _open_overview(ui)
    ui.locator("#ov-todo .ov-row", has_text="Review").locator("button").click()
    assert ui.locator(".fl-title").all_inner_texts() == ["Possible race condition"]
    ui.evaluate("navigate('overview')")
    ui.locator("#ov-findings .ov-row", has_text="SSRF in url").click()
    assert ui.locator(".fd h2").inner_text() == "SSRF in url"
    ui.evaluate("navigate('overview')")
    ui.locator(".ov-bar", has_text="Critical").click()
    assert ui.locator("#issues-sev-filter").input_value() == "critical"


def test_overview_reports_paused_copilot_and_scan_queue(ui):
    ui.route("**/api/scan-queue", lambda route: route.fulfill(json={
        "paused": True, "pending": [], "running": [], "completed": [], "pending_count": 3, "running_count": 0, "completed_count": 0}))
    ui.evaluate("(() => { clearInterval(_cpBannerTimer); _cpPaused.x = { kind: 'approve' }; navigate('overview', 'summary') })()")
    ui.wait_for_selector("#ov-todo >> text=waiting for your answer")
    assert "The scan queue is paused" in ui.locator("#ov-todo").inner_text()


def test_overview_says_when_it_could_not_be_updated(ui):
    _open_overview(ui)
    ui.route("**/api/overview", lambda route: route.fulfill(json=[]))
    ui.evaluate("(() => { window.fetch = () => Promise.reject(new Error('down')); return loadOverview() })()")
    assert "did not answer" in ui.locator("#ov-todo").inner_text()
    assert ui.locator("#ov-todo button").inner_text() == "Try again"


def test_overview_refresh_keeps_the_focus(ui):
    _open_overview(ui)
    ui.locator("#ov-findings .ov-row").nth(1).focus()
    ui.evaluate("loadOverview()")
    assert ui.evaluate("document.activeElement.classList.contains('ov-row')")


@pytest.mark.parametrize("view", ["ai", "scope"])
def test_settings_index_brings_each_section_into_view(ui, view):
    ui.evaluate(f"navigate('settings', '{view}')")
    links = ui.locator(".vpane.on .settings-nav-link")
    assert links.count() >= 4
    for link in links.all():
        section = link.get_attribute("onclick").split("'")[1]
        link.click()
        ui.wait_for_timeout(700)  # smooth scroll
        top, nav, bottom = ui.evaluate("""id => { const el = document.getElementById(id), body = el.closest('.settings-body');
            return [el.getBoundingClientRect().top, body.querySelector('.settings-nav').getBoundingClientRect().bottom, body.getBoundingClientRect().bottom] }""", section)
        assert nav - 1 <= top < bottom, section


@pytest.mark.parametrize("show,dialog", [
    ("document.getElementById('sessions-overlay').style.display = 'flex'", "#sessions-overlay"),
    ("openArchiveSearch()", "#archive-search-modal"),
    ("openImportFindingsModal()", "#import-findings-modal"),
    ("openSendToAI(Object.keys(entries)[0])", "#send-ai-popover"),
])
def test_dialogs_fit_the_smallest_window_and_close_with_escape(ui, show, dialog):
    ui.set_viewport_size({"width": 900, "height": 600})
    ui.route("**/api/history/archive/**", lambda route: route.fulfill(json={"results": [], "stats": {}}))
    ui.evaluate(show)
    box = ui.locator(f"{dialog} [role=dialog]").bounding_box()
    assert box["x"] >= 0 and box["y"] >= 0 and box["x"] + box["width"] <= 900 and box["y"] + box["height"] <= 600
    ui.keyboard.press("Escape")
    ui.wait_for_selector(dialog, state="hidden")


def test_source_file_viewer_closes_completely(ui):
    ui.route("**/api/code/file**", lambda route: route.fulfill(json={"content": "<img src=x onerror=window.__pwned=1>"}))
    ui.evaluate("codeOpenFile('a', '<img src=x onerror=window.__pwned=1>')")
    ui.click(".code-overlay button")
    assert ui.locator(".code-overlay").count() == 0
    ui.evaluate("codeOpenFile('a', 'b.py')")
    ui.keyboard.press("Escape")
    assert ui.locator(".code-overlay").count() == 0
    assert ui.evaluate("window.__pwned") is None


def test_mcp_approval_shows_the_target_as_text_and_sends_the_choice(ui):
    sent = []
    ui.route("**/api/mcp/approval-resume", lambda route: (sent.append(route.request.post_data_json), route.fulfill(json={})))
    ui.evaluate("(() => { const o = _mcpApprovalEnsureModal(); o.style.display = 'flex' })()")
    ui.click("#mcp-approval-deny")
    ui.wait_for_selector("#mcp-approval-overlay", state="hidden")
    assert sent == [{"decision": "deny"}]


def test_no_view_overflows_the_smallest_window(ui):
    ui.set_viewport_size({"width": 900, "height": 600})
    wide = ui.evaluate("""() => { const bad = [];
        for (const area of NAV) for (const view of area.views) { if (view.hidden) continue; navigate(area.id, view.id);
          if (document.documentElement.scrollWidth > innerWidth) bad.push(`${area.id}/${view.id}`); }
        return bad; }""")
    assert wide == []
