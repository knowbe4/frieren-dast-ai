"""
Unit tests for the store-level active-browser registry that lets the session-
agnostic JWT Tester plugin reach the live copilot browser (bug 1e).

A ``ProxyPlugin.on_entry`` gets only (entry, store) — no ToolContext, no browser.
The copilot publishes its live AgentBrowser on ``store.active_browser`` so the
plugin can replay a forged-token probe through the authenticated session. The
registry is cleared on teardown, but only if it still points at THIS browser, so
an older session's teardown cannot wipe a newer run's handle.
"""

from __future__ import annotations

from dast.proxy.session_store import SessionStore
from dast.proxy.api.copilot_service import CopilotService


class _FakeCtx:
    def __init__(self, store) -> None:
        self.proxy_port = 8080
        self.dashboard_port = 8088
        self.store = store
        self.settings = None


def test_active_browser_defaults_to_none():
    store = SessionStore()
    assert store.active_browser is None


def test_unpublish_clears_only_matching_browser():
    store = SessionStore()
    service = CopilotService(_FakeCtx(store))

    browser_a = object()
    browser_b = object()

    # Session A publishes its browser.
    store.active_browser = browser_a

    # A stale teardown for a DIFFERENT browser must not wipe A's handle.
    service._unpublish_active_browser(browser_b)
    assert store.active_browser is browser_a

    # Teardown for the matching browser clears it.
    service._unpublish_active_browser(browser_a)
    assert store.active_browser is None


def test_unpublish_is_safe_when_registry_empty():
    store = SessionStore()
    service = CopilotService(_FakeCtx(store))
    # No active browser set — must not raise.
    service._unpublish_active_browser(object())
    assert store.active_browser is None
