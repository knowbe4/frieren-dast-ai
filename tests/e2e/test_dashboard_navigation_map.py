"""The sidebar reaches every screen, and the older names used by jumps still work."""

from __future__ import annotations

import pytest

VIEWS = {
    "overview": ["summary", "scan", "logs"],
    "findings": ["list", "reports"],
    "traffic": ["history", "sitemap", "intercept", "websockets"],
    "discover": ["browse", "crawl", "content", "logins", "code"],
    "test": ["repeater", "intruder", "graphql", "decoder", "interactions"],
    "copilot": ["chat"],
    "settings": ["ai", "scope", "plugins", "setup"],
}


def _here(page) -> tuple[str, str]:
    return tuple(page.evaluate("[_nav.area, _nav.views[_nav.area]]"))


def _visible_panes(page) -> list[str]:
    return page.evaluate("NAV.flatMap(a => a.views).map(v => v.pane).filter(id => document.getElementById(id).offsetHeight > 0)")


def test_every_view_opens_from_the_sidebar(ui):
    """`ui` also fails the test on any console error."""
    assert ui.evaluate("Object.fromEntries(NAV.map(a => [a.id, a.views.map(v => v.id)]))") == VIEWS
    for area, views in VIEWS.items():
        ui.click(f"#nav-{area}")
        assert ui.locator(".nav-item[aria-current=page]").all_inner_texts()[0].startswith(area.capitalize())
        for view in views:
            if len(views) > 1:
                ui.click(f"#view-{area}-{view}")
            assert _here(ui) == (area, view)
            assert len(_visible_panes(ui)) == 1, (area, view)


@pytest.mark.parametrize("call, view", [
    ("switchMain('overview')", ("overview", "summary")), ("switchMain('scan')", ("overview", "scan")),
    ("switchMain('logs')", ("overview", "logs")), ("switchMain('findings')", ("findings", "list")),
    ("switchMain('proxy')", ("traffic", "history")), ("switchMain('browse')", ("discover", "browse")),
    ("switchMain('graphql')", ("test", "graphql")), ("switchMain('plugins')", ("settings", "plugins")),
    ("switchMain('ai')", ("settings", "ai")), ("switchProxySub('sitemap')", ("traffic", "sitemap")),
    ("switchBrowseSub('discovery')", ("discover", "content")), ("switchSettingsSub('proxy')", ("settings", "scope")),
    ("switchExtrasSub('code')", ("discover", "code")), ("switchExtrasSub('fedramp')", ("findings", "reports")),
    ("switchExtrasSub('interactions')", ("test", "interactions")), ("switchExtrasSub('jwt')", ("test", "decoder")),
])
def test_older_names_open_the_new_view(ui, call, view):
    ui.evaluate(call)
    assert _here(ui) == view


def test_an_area_reopens_where_it_was_left(ui):
    ui.evaluate("navigate('traffic', 'sitemap'); navigate('copilot')")
    ui.click("#nav-traffic")
    assert _here(ui) == ("traffic", "sitemap")


def test_graphql_leaves_with_its_plugin(ui):
    ui.evaluate("navigate('test', 'graphql'); _gqlTabVisibility([{name: 'GraphQL Fuzzer', enabled: false}])")
    assert _here(ui) == ("test", "repeater")
    assert not ui.locator("#view-test-graphql").is_visible()
    ui.evaluate("_gqlTabVisibility([{name: 'GraphQL Fuzzer', enabled: true}])")
    assert ui.locator("#view-test-graphql").is_visible()


def test_sidebar_collapses_on_narrow_windows_and_keeps_a_choice(ui):
    assert ui.locator("#nav-traffic .nav-label").is_visible()
    ui.set_viewport_size({"width": 900, "height": 600})
    ui.wait_for_function("document.body.classList.contains('nav-collapsed')")
    ui.click("#nav-toggle")
    assert ui.locator("#nav-traffic .nav-label").is_visible()
    ui.wait_for_load_state("networkidle")
    ui.reload(wait_until="networkidle")
    assert ui.locator("#nav-traffic .nav-label").is_visible()
    # Nothing in the top bar is cut off at the smallest window.
    assert ui.evaluate("document.getElementById('topbar').scrollWidth <= innerWidth")


def test_top_bar_menus(ui):
    ui.click("[data-menu=scan-menu]")
    assert ui.locator("#btn-sel").is_disabled()
    ui.keyboard.press("Escape")
    assert not ui.locator("#scan-menu").is_visible()
    ui.click("[data-menu=theme-menu]")
    ui.click("[data-theme-choice=light]")
    assert ui.evaluate("document.documentElement.dataset.theme") == "light"
    assert not ui.locator("#theme-menu").is_visible()


def test_connection_light_names_the_problem(ui):
    # All in one step: the page also refreshes the light by itself, with the real status.
    shown = ui.evaluate("""() => [{live: true, ai: true, aiText: 'Opus', local: true}, {ai: false}, {live: false}].map(change => {
        updateConnection(change);
        return [document.getElementById('conn-lbl').innerText, document.getElementById('conn-local').checkVisibility()] })""")
    assert shown == [["Opus", True], ["AI not connected", False], ["Disconnected", False]]
