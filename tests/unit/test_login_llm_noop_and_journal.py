"""The LLM login strategy must not declare a NO-OP success, and the cascade must not
journal an unconfirmed no-op win.

Root cause of "login reports success but the session is guest": when ``auth_url`` is the
site ROOT ``/``, the SPA renders the login at ``/`` without changing the URL, so the old
``looks_authenticated('/')`` returned True and the LLM strategy concluded "already
authenticated" at step 0 with ZERO login requests — a guest session reported as logged-in,
then journaled as the host winner (reordered to the front of every later cascade, making
every subsequent login a no-op too).

Fix 1: an "already authenticated" conclusion requires POSITIVE session proof (a real
``verify_authenticated`` verdict), not the bare not-on-login-page heuristic; and a
zero-action attempt is never ``ok``/never engine ``llm``.

Fix 2: the cascade refuses to journal a no-op win that the probe did not positively confirm.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import pytest

from dast.browser.login_cascade import _should_journal_success
from dast.browser.login_strategies.base import LoginContext, LoginResult
from dast.browser.login_strategies.llm import LlmStrategy

ROOT_URL = "https://app.kmsat.test/"


class _LlmBrowser:
    """Fake browser for LlmStrategy.attempt(): stays on the bare root URL (SPA renders the
    login there without changing the URL), optional session endpoint + cookies drive the probe,
    and fill/click are recorded so a test can tell a real form-drive from a no-op."""

    def __init__(self, *, session_endpoint: Optional[Dict[str, Any]] = None,
                 cookies: Optional[Dict[str, str]] = None):
        self._session_endpoint = session_endpoint
        self._cookies = dict(cookies or {})
        self.actions: List[str] = []

    async def navigate(self, url, **kwargs):
        return {"ok": True, "url": url}

    async def snapshot(self):
        # URL never changes — the root-rendered SPA login the bug hinged on.
        return {"url": ROOT_URL, "title": "KMSAT", "forms": [], "buttons": [], "links": []}

    async def export_cookies(self):
        return dict(self._cookies)

    async def api_get(self, url):
        # Root GET: a 200 shell (NOT an auth wall) — exactly the case where the old
        # looks_authenticated('/') heuristic lied. The session endpoint (if configured)
        # is what provides POSITIVE proof.
        if self._session_endpoint is not None and url.rstrip("/").endswith("/spa/session"):
            return self._session_endpoint
        return {"ok": True, "status": 200, "text": "<html>shell</html>"}

    async def fill(self, selector, value):
        self.actions.append(f"fill:{selector}")
        return {"ok": True}

    async def click(self, selector, expect_nav=False):
        self.actions.append(f"click:{selector}")
        return {"ok": True}


def _ctx(browser) -> LoginContext:
    return LoginContext(browser=browser, url=ROOT_URL, email="u@x.com", password="pw",
                        in_scope=lambda u: True)


def _scripted(actions: List[Optional[Dict[str, Any]]]):
    """A decider that yields the given actions in order, then stops (None)."""
    seq = list(actions)

    def decide(_snapshot, _context):
        return seq.pop(0) if seq else None

    return decide


# ── Fix 1 ─────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_llm_zero_action_attempt_is_not_success_and_not_llm_engine():
    """The model stops immediately (no action). A no-op cannot be a login: ok=False and
    engine 'none' (so the cascade never journals it as an 'llm' win)."""
    browser = _LlmBrowser()
    ctx = _ctx(browser)
    ctx.decide = _scripted([])  # first call returns None -> stop

    result = await LlmStrategy().attempt(ctx)

    assert result.ok is False
    assert result.engine == "none"
    assert result.llm_steps == 0
    assert result.actions == []
    assert browser.actions == []


@pytest.mark.asyncio
async def test_llm_bare_root_does_not_falsely_succeed_at_step_0():
    """Bare root, no success_url_suffix, GUEST session (no session cookie, no provisioned
    endpoint). The old code returned ok=True at step 0 from looks_authenticated('/'); now it
    requires positive proof, so it drives the form and (the probe never confirming) fails."""
    browser = _LlmBrowser()  # no session endpoint, no cookies -> probe indeterminate
    ctx = _ctx(browser)
    ctx.decide = _scripted([
        {"action": "fill", "selector": "#email", "value": "u@x.com"},
        {"action": "fill", "selector": "#password", "value": "pw"},
    ])

    result = await LlmStrategy().attempt(ctx)

    # It actually DROVE the form instead of no-op succeeding on the bare root.
    assert browser.actions == ["fill:#email", "fill:#password"]
    # And without positive session proof it does not report success.
    assert result.ok is False


@pytest.mark.asyncio
async def test_llm_succeeds_only_with_positive_session_proof_after_an_action():
    """The legitimate same-path case: after the form is driven the server sets a real
    session cookie, so verify_authenticated confirms it (tier 4) even though the URL never
    changed. Success requires that positive proof AND at least one action."""
    browser = _LlmBrowser(cookies={"_knowbe4_session_new": "real"})
    ctx = _ctx(browser)
    ctx.decide = _scripted([
        {"action": "fill", "selector": "#password", "value": "pw"},
        {"action": "click", "selector": "#submit", "expect_navigation": True},
    ])

    result = await LlmStrategy().attempt(ctx)

    assert result.ok is True
    assert result.engine == "llm"
    assert result.llm_steps >= 1
    assert result.actions  # non-empty — a real login, not a no-op


# ── Fix 2 ─────────────────────────────────────────────────────────────────────

def _res(engine: str, *, actions=None, llm_steps=0) -> LoginResult:
    return LoginResult(ok=True, engine=engine, url=ROOT_URL,
                       actions=list(actions or []), llm_steps=llm_steps)


def test_should_journal_refuses_contradicted_win():
    assert _should_journal_success(_res("deterministic"), verified=False) is False


def test_should_journal_refuses_unconfirmed_noop_llm_win():
    # Zero actions + zero llm_steps + llm/none engine + probe could not confirm -> not learned.
    assert _should_journal_success(_res("llm"), verified=None) is False
    assert _should_journal_success(_res("none"), verified=None) is False


def test_should_journal_learns_probe_confirmed_noop():
    # A positively-confirmed session is learned even with no recorded actions.
    assert _should_journal_success(_res("llm"), verified=True) is True


def test_should_journal_learns_win_that_took_real_actions():
    assert _should_journal_success(
        _res("llm", actions=[{"action": "fill"}], llm_steps=1), verified=None) is True


def test_should_journal_learns_deterministic_reach_win_on_inconclusive_probe():
    # The form strategy does not record actions; its reach-based win on an inconclusive
    # probe stays journaled (legacy fail-open) — the no-op guard targets only llm/none.
    assert _should_journal_success(_res("deterministic"), verified=None) is True
