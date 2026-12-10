"""SAML session expiry and dead OIDC refresh tokens hand off to the re-login path (4e).

A captured SAML assertion is single-use, so it is never re-posted: expiry is detected
(SP bouncing the browser back to the IdP, or SessionNotOnOrAfter passing) and a re-login
is requested through the login journal + coordinator + refresh-worker breaker.
"""

from __future__ import annotations

import asyncio
import json
import time
from datetime import datetime, timezone
from typing import List

import httpx
import pytest

from dast.proxy import plugin_manager
from dast.session import login_coordinator as lc
from dast.session import login_journal, oidc_refresh
from dast.session.refresh_worker import SessionRefreshWorker, _ReauthRequest
from dast.session.sso_keepalive import check_saml_session, ensure_fresh_sso_bearer
from dast.session.sso_tracker import SsoTracker

from tests.unit import sso_flow_fixtures as fx

SP_HOST = "portal.example.test"


class _FakeWorker:
    def __init__(self, accept: bool = True) -> None:
        self.accept = accept
        self.reasons: List[str] = []

    def request_reauth(self, reason: str) -> bool:
        self.reasons.append(reason)
        return self.accept


@pytest.fixture(autouse=True)
def _isolated_coordinator():
    lc.reset_login_coordinator()
    oidc_refresh.reset_refresh_locks()
    yield
    lc.reset_login_coordinator()
    oidc_refresh.reset_refresh_locks()


@pytest.fixture
def worker() -> _FakeWorker:
    fake = _FakeWorker()
    lc.get_login_coordinator().register_refresh_worker(fake)  # type: ignore[arg-type]
    return fake


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _established(now: float, **kwargs) -> SsoTracker:
    tracker = SsoTracker()
    tracker.observe(fx.saml_acs_post(ts=now - 600, **kwargs))
    return tracker


class _Store:
    def __init__(self, tracker: SsoTracker) -> None:
        self.sso_tracker = tracker


# ── expiry detection → one re-login request ────────────────────────────────

def test_sp_redirect_to_idp_after_login_requests_one_relogin(worker) -> None:
    now = time.time()
    tracker = _established(now)
    tracker.observe(fx.saml_sp_redirect_to_idp(ts=now))
    session = tracker.saml_session(SP_HOST)
    assert session.expired and session.relogin_requested
    assert session.idp_url == fx.SAML_IDP_SSO
    assert len(worker.reasons) == 1 and "SAML session on portal.example.test" in worker.reasons[0]
    # Further bounces while the re-login is pending do not pile up requests.
    tracker.observe(fx.saml_sp_redirect_to_idp(ts=now + 1))
    tracker.observe(fx.saml_sp_autopost_form(ts=now + 2))
    assert len(worker.reasons) == 1
    (record,) = login_journal.recent_records(SP_HOST)
    assert record["outcome"] == "expired" and record["strategy"] == "saml_sso"
    assert record["endpoint"] == fx.ACS_URL


def test_autopost_authn_request_also_counts_as_expiry(worker) -> None:
    now = time.time()
    tracker = _established(now)
    tracker.observe(fx.saml_sp_autopost_form(ts=now))
    assert tracker.saml_session(SP_HOST).expired and len(worker.reasons) == 1


def test_first_login_authn_request_is_not_an_expiry(worker) -> None:
    now = time.time()
    tracker = SsoTracker()
    tracker.observe(fx.saml_sp_redirect_to_idp(ts=now - 700))  # before any session exists
    tracker.observe(fx.saml_acs_post(ts=now - 600))
    assert not tracker.saml_session(SP_HOST).expired and worker.reasons == []


def test_authn_request_older_than_the_session_is_ignored(worker) -> None:
    now = time.time()
    tracker = _established(now)
    tracker.observe(fx.saml_sp_redirect_to_idp(ts=now - 900))  # replayed/out-of-order capture
    assert not tracker.saml_session(SP_HOST).expired and worker.reasons == []


def test_scanner_probe_bounced_to_the_idp_is_not_an_expiry(worker) -> None:
    """An auth-bypass probe that drops the session cookie is bounced on purpose."""
    now = time.time()
    tracker = _established(now)
    tracker.observe(fx.saml_sp_redirect_to_idp(ts=now, source="agent"))
    tracker.observe(fx.saml_sp_redirect_to_idp(ts=now, probe_payload="../../etc/passwd"))
    assert not tracker.saml_session(SP_HOST).expired and worker.reasons == []


def test_session_not_on_or_after_passing_requests_relogin_before_the_probe(worker) -> None:
    now = time.time()
    tracker = _established(now, session_not_on_or_after=_iso(now - 5))
    store = _Store(tracker)
    probe_target = fx.entry("GET", f"{fx.SP}/account/settings?tab=1")
    assert check_saml_session(store, probe_target, now=now) is True
    assert check_saml_session(store, probe_target, now=now + 1) is False  # once per expiry
    assert len(worker.reasons) == 1 and "SessionNotOnOrAfter" in worker.reasons[0]


def test_session_inside_its_lifetime_is_left_alone(worker) -> None:
    now = time.time()
    tracker = _established(now, session_not_on_or_after=_iso(now + 3600))
    assert check_saml_session(_Store(tracker), fx.entry("GET", f"{fx.SP}/a?b=1"), now=now) is False
    assert not tracker.saml_session(SP_HOST).expired and worker.reasons == []


def test_new_assertion_re_establishes_the_session_and_rearms_expiry(worker) -> None:
    now = time.time()
    tracker = _established(now)
    tracker.observe(fx.saml_sp_redirect_to_idp(ts=now - 300))
    tracker.observe(fx.saml_acs_post(ts=now - 200))  # the re-login landed
    session = tracker.saml_session(SP_HOST)
    assert not session.expired and not session.relogin_requested
    tracker.observe(fx.saml_sp_redirect_to_idp(ts=now))
    assert len(worker.reasons) == 2


def test_assertion_is_never_held_so_it_cannot_be_replayed(worker) -> None:
    now = time.time()
    acs = fx.saml_acs_post(ts=now - 600)
    tracker = SsoTracker()
    tracker.observe(acs)
    tracker.observe(fx.saml_sp_redirect_to_idp(ts=now))
    saml_value = acs.request_body.decode().split("SAMLResponse=", 1)[1].split("&", 1)[0]
    held = json.dumps(tracker.snapshot()) + repr(tracker.saml_session(SP_HOST))
    assert saml_value[:40] not in held and "PHNhbWxw" not in held


# ── the re-login path itself ───────────────────────────────────────────────

def test_without_a_refresh_worker_the_operator_is_told_to_relogin() -> None:
    now = time.time()
    plugin_manager._event_log.clear()
    tracker = _established(now)
    tracker.observe(fx.saml_sp_redirect_to_idp(ts=now))
    assert tracker.saml_session(SP_HOST).relogin_requested
    messages = [e.get("message", "") for e in plugin_manager._event_log]
    assert any("re-login via the Browse tab" in m for m in messages), messages
    assert login_journal.recent_records(SP_HOST)[0]["outcome"] == "expired"


def _real_worker() -> SessionRefreshWorker:
    return SessionRefreshWorker(auth_url=f"{fx.SP}/login", username="u", password=None,
                                pool=None, session_manager=None)  # type: ignore[arg-type]


def test_refresh_worker_breaker_refuses_the_request() -> None:
    worker = _real_worker()
    worker._gave_up = True
    lc.get_login_coordinator().register_refresh_worker(worker)
    assert lc.get_login_coordinator().request_reauth("saml expired") is False
    assert worker._signal_queue.empty()


def test_refresh_worker_accepts_a_request_from_another_thread() -> None:
    """The SSO tracker runs on the store's analyser thread, not the event loop."""
    worker = _real_worker()

    async def run():
        worker._loop = asyncio.get_running_loop()
        accepted = await asyncio.to_thread(worker.request_reauth, "saml expired")
        item = await asyncio.wait_for(worker._signal_queue.get(), timeout=2)
        return accepted, item

    accepted, item = asyncio.run(run())
    assert accepted and isinstance(item, _ReauthRequest) and item.reason == "saml expired"


def test_expired_outcome_does_not_invalidate_the_learned_login() -> None:
    host = "portal.example.test"
    login_journal.record(host, "success", strategy="profile", endpoint=f"{fx.SP}/login")
    login_journal.record(host, "expired", strategy="saml_sso", endpoint=fx.ACS_URL,
                         reason="SessionNotOnOrAfter passed")
    assert login_journal.last_success(host)["strategy"] == "profile"
    assert login_journal.last_winning_strategy(host) == "profile"


def test_dead_oidc_refresh_token_requests_one_relogin(worker) -> None:
    tracker = SsoTracker()
    tracker.observe(fx.oidc_code_exchange(fx.jwt(time.time() + 5), ts=time.time() - 290))
    store = _Store(tracker)
    entry = fx.api_call(fx.jwt(time.time() + 5))
    requests: List[httpx.Request] = []

    def rejected(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(400, json={"error": "invalid_grant"})

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(rejected)) as client:
            await ensure_fresh_sso_bearer(store, entry, client=client)
            await ensure_fresh_sso_bearer(store, entry, client=client)

    asyncio.run(run())
    assert len(requests) == 1 and len(worker.reasons) == 1
    assert "OIDC session on app.example.test" in worker.reasons[0]
    record = login_journal.recent_records("app.example.test")[0]
    assert record["outcome"] == "expired" and record["endpoint"] == fx.TOKEN_ENDPOINT
    assert fx.REFRESH_TOKEN not in json.dumps(record)
