"""Right-click opens Frieren's own menu everywhere, with commands that fit what was clicked."""

from __future__ import annotations

import pytest

_REQUEST = ["Send to Repeater", "Send to Intruder", "Replay through proxy", "Scan with AI…",
            "Copy URL", "Copy as cURL", "Copy Reproduce Link"]


def _menu(page) -> list[str]:
    return page.locator("#ctx-menu.visible .ctx-item").all_inner_texts()


def _right_click(page, selector: str, shift: bool = False) -> bool:
    """Right-click without a mouse press, which would clear a selection. True if the browser menu was replaced."""
    return page.evaluate("""([selector, shiftKey]) => !document.querySelector(selector).dispatchEvent(
        new MouseEvent('contextmenu', {bubbles: true, cancelable: true, clientX: 300, clientY: 200, shiftKey}))""",
                         [selector, shift])


def test_requests_offer_the_same_commands_in_every_view(ui, sample_dashboard):
    entry_id = sample_dashboard.ids.sqli
    ui.evaluate("switchMain('proxy'); switchProxySub('history')")
    ui.click(f"#row-{entry_id}", button="right")
    assert _menu(ui) == _REQUEST
    ui.keyboard.press("Escape")
    ui.locator("#dbody .dp-summary").click(button="right")
    assert _menu(ui) == _REQUEST
    ui.keyboard.press("Escape")
    ui.evaluate("switchProxySub('sitemap'); selectSmHost('shop.example.test')")
    ui.click(f"#smrow-{entry_id}", button="right")
    assert _menu(ui) == _REQUEST


def test_every_screen_replaces_the_browser_menu(ui):
    for screen in ("overview", "findings", "copilot", "proxy", "browse", "repeater", "intruder", "scan",
                   "graphql", "plugins", "logs", "settings", "extras"):
        ui.evaluate(f"switchMain('{screen}')")
        assert _right_click(ui, f"#panel-{screen}"), screen
        assert _menu(ui), screen


def test_shift_keeps_the_browser_menu(ui):
    assert not _right_click(ui, "body", shift=True)
    assert _menu(ui) == []


def test_finding_commands_act_on_the_clicked_finding(ui, sample_dashboard):
    """With a filter on, the position in the list is not the position in the request."""
    ui.evaluate("switchMain('findings')")
    ui.fill("#issues-filter", "race")
    ui.locator("#issues-wrap [data-finding-idx]").first.click(button="right")
    menu = _menu(ui)
    assert menu[:4] == ["Retest", "Validate with AI", "Mark as false positive", "Copy details"]
    assert menu[4:] == _REQUEST
    ui.click("text=Mark as false positive")
    ui.wait_for_timeout(300)
    findings = sample_dashboard.store.get_entry(sample_dashboard.ids.order).findings
    assert {f["title"]: bool(f.get("dismissed")) for f in findings} == {
        "Another user's order is readable": False, "Possible race condition": True}


def test_scan_with_ai_opens_from_any_view(ui, sample_dashboard):
    ui.evaluate("switchMain('findings')")
    ui.locator("#issues-wrap [data-finding-idx]").first.click(button="right")
    ui.click("text=Scan with AI…")
    assert ui.locator("#send-ai-note").is_visible()
    assert "/api/items" in ui.locator("#send-ai-target").inner_text()


def test_text_fields_cut_copy_and_paste(ui):
    ui.evaluate("switchMain('extras'); switchExtrasSub('decoder')")
    ui.fill("#dec-input", "secret words")
    ui.evaluate("document.getElementById('dec-input').setSelectionRange(0, 7)")
    _right_click(ui, "#dec-input")
    assert _menu(ui) == ["Cut", "Copy", "Send to Decoder", "Paste", "Select all"]
    ui.click("#ctx-menu >> text=Cut")
    ui.wait_for_function("document.getElementById('dec-input').value === 'words'")
    _right_click(ui, "#dec-input")
    ui.click("#ctx-menu >> text=Paste")
    ui.wait_for_function("document.getElementById('dec-input').value === 'secret words'")


def test_password_fields_never_offer_a_copy(ui):
    ui.evaluate("""() => { const f = document.createElement('input'); f.type = 'password'; f.id = 'pw'; f.value = 'hunter2';
        document.body.appendChild(f); f.select(); }""")
    _right_click(ui, "#pw")
    assert _menu(ui) == ["Paste", "Select all"]


def test_selected_text_can_be_searched(ui, sample_dashboard):
    ui.evaluate("switchMain('proxy'); switchProxySub('history')")
    ui.evaluate(f"selectRow('{sample_dashboard.ids.sqli}')")
    ui.evaluate("getSelection().selectAllChildren(document.querySelector('#dbody .dp-host'))")
    _right_click(ui, "#dbody .dp-host")
    assert _menu(ui)[:3] == ["Copy", "Send to Decoder", "Search in history"]
    ui.click("text=Search in history")
    assert ui.input_value("#filter") == "https://shop.example.test"


@pytest.mark.parametrize("key", ["ContextMenu", "Shift+F10"])
def test_menu_works_from_the_keyboard(ui, sample_dashboard, key):
    ui.evaluate("switchMain('proxy'); switchProxySub('history')")
    ui.focus(f"#row-{sample_dashboard.ids.order}")
    ui.keyboard.press(key)
    assert _menu(ui) == _REQUEST
    ui.keyboard.press("ArrowUp")
    assert ui.evaluate("document.activeElement.textContent") == "Copy Reproduce Link"
    ui.keyboard.press("Escape")
    assert _menu(ui) == []
    assert ui.evaluate("document.activeElement.id") == f"row-{sample_dashboard.ids.order}"


def test_menu_survives_a_live_update_and_closes_when_the_list_is_scrolled(ui, sample_dashboard):
    ui.set_viewport_size({"width": 1100, "height": 420})
    ui.evaluate("navigate('findings', 'list')")
    ui.evaluate("document.getElementById('issues-wrap').scrollTop = 40")
    ui.wait_for_timeout(100)
    ui.locator("#issues-wrap .fl-item").nth(1).click(button="right")
    ui.evaluate("(() => { _buildIssuesList(); _renderIssuesPage(); })()")
    ui.wait_for_timeout(200)
    assert ui.locator("#ctx-menu").is_visible()
    ui.keyboard.press("Escape")
    ui.locator("#issues-wrap .fl-item").nth(1).click(button="right")
    assert ui.locator("#ctx-menu").is_visible()
    ui.evaluate("document.getElementById('issues-wrap').scrollTop += 60")
    ui.wait_for_selector("#ctx-menu", state="hidden")
