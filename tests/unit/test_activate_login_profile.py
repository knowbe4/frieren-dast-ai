"""Unit tests for activate_login_profile's credential-login path (dast/tools/session_tools.py).

Covers three defects found logging in a credential-only profile:
- Bug 3: after a credential login the proxy jar is authenticated but the AGENT-BROWSER
  context is not — _login_profile_with_credentials must re-seed the context from the
  freshly exported cookies (via seed_saved_session).
- Bug 2: a stale saved_session strands activation on a guest session — the self-heal
  re-logs in fresh when the reused session probes unauthenticated, and `fresh=true`
  forces a fresh login + clears the stale saved session.

All network/browser/coordinator dependencies are faked so no real browser is needed.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from types import SimpleNamespace

import pytest

from dast.profiles.models import Credential, LoginProfile
from dast.tools import session_tools


# ── fakes ────────────────────────────────────────────────────────────────────

class _FakeCoord:
    def site_key_for(self, url):
        return url

    def lock_for(self, key):
        @asynccontextmanager
        async def _cm():
            yield
        return _cm()

    def reset_refresh_breaker(self, msg):
        pass


class _FakeBrowser:
    def __init__(self, full=None):
        self._full = full if full is not None else [
            {"name": "sid", "value": "s", "domain": "app.x", "sameSite": "Lax"}]
        self.seeded = None
        self.resynced = 0
        self.cleared_hosts = []
        self.events = []  # ordered log of ("clear", host) / ("seed", cookies)
        self.navigated = []  # post-login landing navigations (Fix 3)

    async def navigate(self, url, **kwargs):
        self.navigated.append(url)
        return {"ok": True, "url": url}

    async def export_cookies_full(self):
        return list(self._full)

    async def seed_saved_session(self, cookies):
        self.seeded = cookies
        self.events.append(("seed", cookies))
        return len(cookies)

    async def clear_cookies(self, host=None):
        self.cleared_hosts.append(host)
        self.events.append(("clear", host))

    async def resync_cookies(self):
        self.resynced += 1
        return 1


class _FakeStore:
    def __init__(self):
        self.imported = None
        self.named = None

    def save_named_session_from_playwright(self, name, role, playwright_cookies, auth_headers):
        self.named = (name, playwright_cookies)

    def import_playwright_cookies(self, cookies):
        self.imported = cookies
        return len(cookies)


class _FakeEngine:
    def __init__(self):
        self._session_cookies = {}
        self._last_login = None
        self.session_name = ""
        self.dedup_reset = []

    def reset_dedup(self, key):
        self.dedup_reset.append(key)


def _profile(slug="is8804-account-b", saved_session=None):
    return LoginProfile(
        slug=slug, name=slug, auth_url="https://app.x/login",
        host_pattern="app.x",
        credentials=[Credential(label="default", username="u@x.com", secret="pw")],
        saved_session=saved_session,
    )


def _patch_login_deps(monkeypatch, *, login_ok=True, authed=True):
    """Patch the coordinator, adaptive_login, save_profile and session_is_authenticated
    so _login_profile_with_credentials runs without a real browser/store/disk."""
    import dast.session.login_coordinator as coord_mod
    import dast.browser.login_cascade as cascade_mod
    import dast.profiles.store as store_mod
    import dast.session.account_state as acct_mod

    monkeypatch.setattr(coord_mod, "get_login_coordinator", lambda: _FakeCoord())

    async def _fake_adaptive(*a, **k):
        return SimpleNamespace(ok=login_ok, error="" if login_ok else "bad creds")
    monkeypatch.setattr(cascade_mod, "adaptive_login", _fake_adaptive)

    saved = {}

    def _fake_save(profile):
        saved["profile"] = profile
        return profile
    monkeypatch.setattr(store_mod, "save_profile", _fake_save)

    async def _fake_authed(browser, url, probe):
        return authed
    monkeypatch.setattr(acct_mod, "session_is_authenticated", _fake_authed)
    return saved


# ── Bug 3: the browser context is re-seeded after a credential login ──────────

@pytest.mark.asyncio
async def test_login_profile_with_credentials_seeds_browser_context(monkeypatch):
    _patch_login_deps(monkeypatch, login_ok=True, authed=True)
    browser = _FakeBrowser()
    store = _FakeStore()
    engine = _FakeEngine()
    ctx = SimpleNamespace(browser=browser, _session=engine,
                          is_in_scope=lambda u: True, store=store)
    profile = _profile()

    result = await session_tools._login_profile_with_credentials(ctx, store, profile)

    assert result["ok"] is True and result["logged_in"] is True
    # The agent-browser context was explicitly seeded with the freshly exported cookies.
    assert browser.seeded == [{"name": "sid", "value": "s", "domain": "app.x",
                               "sameSite": "Lax"}]
    # The ISOLATED named session jar was written...
    assert store.named is not None and store.named[0] == profile.slug
    # ...but NOT the shared global jar (import_playwright_cookies): that is last-writer-wins
    # and corrupts other profiles on a profile switch. Auth flows through the named jar,
    # scoped by engine.session_name, instead.
    assert store.imported is None
    assert engine.session_name == profile.slug
    assert engine._session_cookies.get("sid") == "s"
    assert engine._last_login["url"] == "https://app.x/login"


@pytest.mark.asyncio
async def test_login_profile_with_credentials_clears_context_before_login_then_seeds(monkeypatch):
    # A warm/polluted agent-browser context (stale CSRF/session from a prior attempt) makes
    # the double-submit login capture only a partial session. The credential login must clear
    # this host's context cookies BEFORE driving the login, then re-seed the fresh full session.
    _patch_login_deps(monkeypatch, login_ok=True, authed=True)
    browser = _FakeBrowser()
    store = _FakeStore()
    ctx = SimpleNamespace(browser=browser, _session=_FakeEngine(),
                          is_in_scope=lambda u: True, store=store)

    result = await session_tools._login_profile_with_credentials(ctx, store, _profile())

    assert result["ok"] is True
    # Scoped to the auth_url host.
    assert browser.cleared_hosts == ["app.x"]
    # Clear happened BEFORE the fresh-session seed (clean slate -> full capture -> re-seed).
    kinds = [e[0] for e in browser.events]
    assert kinds == ["clear", "seed"], kinds


@pytest.mark.asyncio
async def test_login_profile_with_credentials_lands_browser_on_authenticated_page(monkeypatch):
    # Fix 3: the spa_api path authenticates via a POST and never navigates, so after a
    # successful login the agent-browser must be re-navigated to a post-login page (the app
    # root derived from auth_url) so the visible context renders authenticated, not logged-out.
    _patch_login_deps(monkeypatch, login_ok=True, authed=True)
    browser = _FakeBrowser()
    store = _FakeStore()
    ctx = SimpleNamespace(browser=browser, _session=_FakeEngine(),
                          is_in_scope=lambda u: True, store=store)

    result = await session_tools._login_profile_with_credentials(ctx, store, _profile())

    assert result["ok"] is True
    # It landed on the app ROOT (origin of auth_url https://app.x/login), not the login page.
    assert browser.navigated == ["https://app.x/"], browser.navigated


@pytest.mark.asyncio
async def test_login_profile_with_credentials_does_not_land_on_failed_login(monkeypatch):
    # A failed login never navigates (and never persists/seeds).
    _patch_login_deps(monkeypatch, login_ok=False)
    browser = _FakeBrowser()
    store = _FakeStore()
    ctx = SimpleNamespace(browser=browser, _session=_FakeEngine(),
                          is_in_scope=lambda u: True, store=store)

    result = await session_tools._login_profile_with_credentials(ctx, store, _profile())

    assert result["ok"] is False
    assert browser.navigated == []


@pytest.mark.asyncio
async def test_login_profile_with_credentials_fails_without_browser(monkeypatch):
    # No browser in context -> clear error, never raises, never seeds.
    store = _FakeStore()
    ctx = SimpleNamespace(browser=None, _session=None, is_in_scope=lambda u: True, store=store)
    result = await session_tools._login_profile_with_credentials(ctx, store, _profile())
    assert result["ok"] is False
    assert "no captured session" in result["error"]


# ── Bug 2: self-heal relogin when the reused saved session is stale/guest ─────

@pytest.mark.asyncio
async def test_activate_relogins_when_saved_session_present(monkeypatch):
    # When a profile has BOTH a saved session AND credentials, the activation always
    # re-logs in fresh (saved cookies are usually stale across sessions).
    import dast.profiles.store as store_mod

    profile = _profile(saved_session={"cookies": [{"name": "old", "value": "x",
                                                    "domain": "app.x"}]})
    monkeypatch.setattr(store_mod, "load_profile", lambda slug: profile)

    called = {"fresh": False}

    async def _fake_relogin(ctx, store, prof):
        called["fresh"] = True
        return {"ok": True, "slug": prof.slug, "logged_in": True, "relogin": True}
    monkeypatch.setattr(session_tools, "_login_profile_with_credentials", _fake_relogin)

    browser = _FakeBrowser()
    store = _FakeStore()
    ctx = SimpleNamespace(browser=browser, _session=_FakeEngine(),
                          is_in_scope=lambda u: True, store=store)

    result = await session_tools._activate_login_profile(ctx, {"slug": profile.slug})

    assert called["fresh"] is True
    assert result.get("relogin") is True


@pytest.mark.asyncio
async def test_activate_always_relogins_fresh_when_creds_and_browser_present(monkeypatch):
    # Even when the saved session is still valid, the activation path prefers a fresh
    # credential login (saved cookies go stale across sessions and the probe can be fooled
    # by SPA apps that always return 200).
    import dast.profiles.store as store_mod

    profile = _profile(saved_session={"cookies": [{"name": "sid", "value": "live",
                                                    "domain": "app.x"}]})
    monkeypatch.setattr(store_mod, "load_profile", lambda slug: profile)

    called = {"fresh": False}

    async def _fake_relogin(ctx, store, prof):
        called["fresh"] = True
        return {"ok": True, "slug": prof.slug, "logged_in": True}
    monkeypatch.setattr(session_tools, "_login_profile_with_credentials", _fake_relogin)

    store = _FakeStore()
    ctx = SimpleNamespace(browser=_FakeBrowser(), _session=_FakeEngine(),
                          is_in_scope=lambda u: True, store=store)
    result = await session_tools._activate_login_profile(ctx, {"slug": profile.slug})
    assert result["ok"] is True
    assert called["fresh"] is True


# ── Bug 2: fresh=true forces a fresh login and clears the stale saved session ─

@pytest.mark.asyncio
async def test_activate_fresh_clears_saved_session_and_relogins(monkeypatch):
    import dast.profiles.store as store_mod

    profile = _profile(saved_session={"cookies": [{"name": "old", "value": "x",
                                                    "domain": "app.x"}]})
    monkeypatch.setattr(store_mod, "load_profile", lambda slug: profile)

    saved = {}

    def _fake_save(prof):
        saved["saved_session"] = prof.saved_session
        return prof
    monkeypatch.setattr(store_mod, "save_profile", _fake_save)

    called = {"fresh": False}

    async def _fake_relogin(ctx, store, prof):
        called["fresh"] = True
        return {"ok": True, "slug": prof.slug, "logged_in": True}
    monkeypatch.setattr(session_tools, "_login_profile_with_credentials", _fake_relogin)

    store = _FakeStore()
    ctx = SimpleNamespace(browser=_FakeBrowser(), _session=_FakeEngine(),
                          is_in_scope=lambda u: True, store=store)

    result = await session_tools._activate_login_profile(
        ctx, {"slug": profile.slug, "fresh": True})

    assert result["ok"] is True
    assert called["fresh"] is True
    # The stale saved session was cleared (so a later activate cannot reuse it).
    assert saved["saved_session"] is None
    # ...and the saved-cookie activate path was skipped entirely.
    assert store.imported is None


# ── a model-chosen slug never reaches a path outside the profiles directory ───

@pytest.mark.parametrize("use_store", [True, False])
@pytest.mark.asyncio
async def test_activate_rejects_traversal_slug(monkeypatch, tmp_path, use_store):
    import importlib
    import json

    monkeypatch.setenv("HOME", str(tmp_path))
    from dast.profiles import crypto as crypto_mod
    importlib.reload(crypto_mod)
    from dast.profiles import store as store_mod
    importlib.reload(store_mod)
    crypto_mod.profiles_dir()

    # A profile-shaped JSON file one level ABOVE the profiles directory.
    outside = tmp_path / ".dast-ai" / "x.json"
    original = json.dumps({"slug": "../x", "name": "outside",
                           "saved_session": {"cookies": [{"name": "c", "value": "v"}]}})
    outside.write_text(original)

    calls = []

    async def _no_login(ctx, store, prof):
        calls.append(("login", prof.slug))
        return {"ok": True}

    async def _no_http(ctx, slug):
        calls.append(("http", slug))
        return {"ok": True}

    monkeypatch.setattr(session_tools, "_login_profile_with_credentials", _no_login)
    monkeypatch.setattr(session_tools, "_activate_via_http", _no_http)
    ctx = SimpleNamespace(browser=_FakeBrowser(), _session=_FakeEngine(),
                          is_in_scope=lambda u: True,
                          store=_FakeStore() if use_store else None,
                          dashboard_base_url="http://127.0.0.1:1")

    result = await session_tools._activate_login_profile(ctx, {"slug": "../x", "fresh": True})

    assert result["ok"] is False
    assert result["error"].startswith("no login profile with slug")
    assert calls == []
    assert outside.read_text() == original
