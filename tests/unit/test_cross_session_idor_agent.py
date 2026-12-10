"""Unit tests for CrossSessionIdorAgent — deterministic multi-account IDOR oracle."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Dict
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from dast.agents.cross_session_idor_agent import CrossSessionIdorAgent
from dast.ai import purpose_gate
from dast.scanners.active_checks import CheckTarget


@dataclass
class _FakeSession:
    name: str
    auth_headers: Dict[str, str] = field(default_factory=dict)
    cookies: Dict[str, dict] = field(default_factory=dict)
    role: str = "user"


def _resp(status: int, body: str):
    m = MagicMock()
    m.status_code = status
    m.text = body
    m.content = body.encode()
    m.headers = {"content-type": "application/json"}
    return m


def _sessions():
    alice = _FakeSession(name="alice", auth_headers={"authorization": "Bearer alice-tok"})
    bob = _FakeSession(name="bob", auth_headers={"authorization": "Bearer bob-tok"})
    return [alice, bob]


def _target(url="https://app.test/api/orders/42", method="GET", params=None, sessions=None):
    return CheckTarget(
        method=method,
        url=url,
        headers={"authorization": "Bearer alice-tok"},
        body=None,
        params=params or [],
        named_sessions=sessions if sessions is not None else _sessions(),
    )


@pytest.mark.asyncio
async def test_deterministic_idor_confirms_without_llm_when_owner_json_leaks(monkeypatch):
    """Session A -> 200 Alice's order 42, unauth -> 401, Session B -> 200 same
    order 42 + Alice's email => deterministic CWE-639 with zero LLM calls."""
    purpose_gate.configure_from_scan_config({"llm_validator": False})
    alice_order = json.dumps({"id": 42, "email": "alice@example.com", "total": 199})
    llm_spy = AsyncMock(side_effect=AssertionError("LLM must not be called when deterministic proof holds"))

    async def fake_send(client, method, url, headers, body=None, **kw):
        auth = {k.lower(): v for k, v in (headers or {}).items()}.get("authorization", "")
        if not auth:
            return _resp(401, '{"error": "unauthorized"}')
        return _resp(200, alice_order)

    try:
        with patch("dast.scanners.active_checks._send", side_effect=fake_send), \
             patch("dast.agents.cross_session_idor_agent._llm_evaluate", new=llm_spy):
            findings = await CrossSessionIdorAgent().run(_target(), MagicMock())
    finally:
        purpose_gate.reset()

    assert len(findings) == 1
    assert findings[0].attack_type == "cross_session_idor"
    assert findings[0].cwe == "CWE-639"
    assert findings[0].bypass_validation is True
    # Demonstrated impact with masked values -> PoE 4.
    extracted = findings[0].extracted_data
    assert "alice@example.com" not in str(extracted)
    assert any("@" not in v and "chars" in v for k, v in extracted.items() if k != "note")
    from dast.report.poc import derive_poe
    assert derive_poe({"extracted_data": extracted, "bypass_validation": True}) == 4
    assert "42" in findings[0].evidence
    llm_spy.assert_not_awaited()


@pytest.mark.asyncio
async def test_public_endpoint_rejected_by_unauth_control():
    """If unauthenticated returns 200 with the same body, it is public — not IDOR."""
    public_item = json.dumps({"id": 42, "email": "support@example.com", "name": "Widget"})
    llm_spy = AsyncMock(return_value=(True, "should not run"))

    async def fake_send(client, method, url, headers, body=None, **kw):
        return _resp(200, public_item)

    with patch("dast.scanners.active_checks._send", side_effect=fake_send), \
         patch("dast.agents.cross_session_idor_agent._llm_evaluate", new=llm_spy):
        findings = await CrossSessionIdorAgent().run(_target(), MagicMock())

    assert findings == []
    llm_spy.assert_not_awaited()


@pytest.mark.asyncio
async def test_session_b_receiving_own_data_is_not_deterministic_idor():
    """Session B gets 200 with Bob's own record (different id/email) -> NOT IDOR."""
    alice_rec = json.dumps({"id": 42, "email": "alice@example.com", "name": "Alice"})
    bob_rec = json.dumps({"id": 99, "email": "bob@example.com", "name": "Bob"})
    llm_spy = AsyncMock(return_value=(False, "Session B received its own data"))

    async def fake_send(client, method, url, headers, body=None, **kw):
        auth = {k.lower(): v for k, v in (headers or {}).items()}.get("authorization", "")
        if not auth:
            return _resp(401, '{"error": "unauthorized"}')
        if "bob-tok" in auth:
            return _resp(200, bob_rec)
        return _resp(200, alice_rec)

    with patch("dast.scanners.active_checks._send", side_effect=fake_send), \
         patch("dast.agents.cross_session_idor_agent._llm_evaluate", new=llm_spy):
        findings = await CrossSessionIdorAgent().run(_target(), MagicMock())

    assert findings == []


@pytest.mark.asyncio
async def test_self_scoped_endpoint_without_resource_id_does_not_auto_confirm():
    """Endpoint like /api/me has no explicit resource ID -> deterministic oracle
    declines to auto-confirm; falls back to LLM."""
    alice_me = json.dumps({"id": 42, "email": "alice@example.com"})
    llm_spy = AsyncMock(return_value=(False, "no resource id"))

    async def fake_send(client, method, url, headers, body=None, **kw):
        auth = {k.lower(): v for k, v in (headers or {}).items()}.get("authorization", "")
        if not auth:
            return _resp(401, '{"error": "unauthorized"}')
        return _resp(200, alice_me)

    with patch("dast.scanners.active_checks._send", side_effect=fake_send), \
         patch("dast.agents.cross_session_idor_agent._llm_evaluate", new=llm_spy):
        findings = await CrossSessionIdorAgent().run(
            _target(url="https://app.test/api/me"), MagicMock(),
        )

    assert findings == []
    llm_spy.assert_awaited_once()


@pytest.mark.asyncio
async def test_identical_credentials_across_sessions_are_skipped():
    same_a = _FakeSession(name="a", auth_headers={"authorization": "Bearer same"})
    same_b = _FakeSession(name="b", auth_headers={"authorization": "Bearer same"})
    alice_order = json.dumps({"id": 42, "email": "alice@example.com"})

    async def fake_send(client, method, url, headers, body=None, **kw):
        auth = {k.lower(): v for k, v in (headers or {}).items()}.get("authorization", "")
        if not auth:
            return _resp(401, '{"error": "unauthorized"}')
        return _resp(200, alice_order)

    target = _target(sessions=[same_a, same_b])
    target.headers = {"authorization": "Bearer same"}
    with patch("dast.scanners.active_checks._send", side_effect=fake_send):
        findings = await CrossSessionIdorAgent().run(target, MagicMock())

    assert findings == []


# ── owner identification + credential comparison (review regressions) ───────

def _cookie_session(name, **cookies):
    return _FakeSession(name=name, cookies={k: {"value": v} for k, v in cookies.items()})


def test_owner_match_is_exact_cookie_value_not_substring():
    """bob's cookie ``id=1`` is a substring of alice's ``sid=1``; only alice owns
    a request that sends ``sid=1``."""
    from dast.agents.cross_session_idor_agent import _identify_owner

    bob = _cookie_session("bob", id="1")
    alice = _cookie_session("alice", sid="1")
    assert _identify_owner({"Cookie": "sid=1; lang=en"}, [bob, alice]) is alice


def test_owner_is_not_identified_by_a_shared_tracking_cookie():
    from dast.agents.cross_session_idor_agent import _identify_owner

    bob = _cookie_session("bob", sid="BOB", _ga="G")
    alice = _cookie_session("alice", sid="ALICE", _ga="G")
    assert _identify_owner({"cookie": "_ga=G; sid=ALICE"}, [bob, alice]) is alice
    # Only the shared cookie matches -> no owner (ambiguous), never a guess.
    assert _identify_owner({"cookie": "_ga=G; sid=CAROL"}, [bob, alice]) is None


def test_credentials_differ_compares_parsed_cookie_values():
    from dast.agents.cross_session_idor_agent import _credentials_differ

    # Same session cookie, reordered string -> same identity.
    assert _credentials_differ(
        {"cookie": "_ga=G; sid=ALICE"}, {"cookie": "sid=ALICE; _ga=G"},
    ) is False
    # Only a tracking cookie refreshed -> same identity.
    assert _credentials_differ(
        {"cookie": "sid=ALICE; _ga=G1"}, {"cookie": "sid=ALICE; _ga=G2"},
    ) is False
    # Genuinely different session value -> different identity.
    assert _credentials_differ(
        {"cookie": "sid=ALICE; _ga=G"}, {"cookie": "sid=BOB; _ga=G"},
    ) is True
    assert _credentials_differ(
        {"authorization": "Bearer a"}, {"authorization": "Bearer b"},
    ) is True


@pytest.mark.asyncio
async def test_misidentified_owner_does_not_turn_own_data_into_idor():
    """The request is alice's (sid=ALICE), but a shared _ga cookie used to make bob
    the 'owner'; the probe then replayed alice's own (reordered) cookies and her
    own order came back -> a deterministic FP. Bob is denied -> no finding."""
    bob = _cookie_session("bob", sid="BOB", _ga="G")
    alice = _cookie_session("alice", sid="ALICE", _ga="G")
    alice_order = json.dumps({"id": 42, "email": "alice@example.com", "total": 199})
    llm_spy = AsyncMock(return_value=(False, "denied"))

    async def fake_send(client, method, url, headers, body=None, **kw):
        cookie = {k.lower(): v for k, v in (headers or {}).items()}.get("cookie", "")
        if "sid=ALICE" in cookie:
            return _resp(200, alice_order)
        if "sid=BOB" in cookie:
            return _resp(404, '{"error": "not found"}')
        return _resp(401, '{"error": "unauthorized"}')

    target = _target(sessions=[bob, alice])
    target.headers = {"cookie": "_ga=G; sid=ALICE"}
    with patch("dast.scanners.active_checks._send", side_effect=fake_send), \
         patch("dast.agents.cross_session_idor_agent._llm_evaluate", new=llm_spy):
        findings = await CrossSessionIdorAgent().run(target, MagicMock())

    assert findings == []


@pytest.mark.asyncio
async def test_unknown_owner_never_takes_the_deterministic_path():
    """The request's credentials match no named session: the deterministic proof
    (which asserts who the owner is) must not be used; the LLM evaluates."""
    alice_order = json.dumps({"id": 42, "email": "alice@example.com", "total": 199})
    llm_spy = AsyncMock(return_value=(False, "uncertain owner"))

    async def fake_send(client, method, url, headers, body=None, **kw):
        auth = {k.lower(): v for k, v in (headers or {}).items()}.get("authorization", "")
        if not auth:
            return _resp(401, '{"error": "unauthorized"}')
        return _resp(200, alice_order)

    target = _target()
    target.headers = {"authorization": "Bearer carol-tok"}
    with patch("dast.scanners.active_checks._send", side_effect=fake_send), \
         patch("dast.agents.cross_session_idor_agent._llm_evaluate", new=llm_spy):
        findings = await CrossSessionIdorAgent().run(target, MagicMock())

    assert all(f.bypass_validation is False for f in findings)
    llm_spy.assert_awaited()


def test_owner_matched_by_custom_credential_header_but_not_csrf_header():
    from dast.agents.cross_session_idor_agent import _identify_owner

    alice = _FakeSession(name="alice", auth_headers={"X-Session-Token": "A", "X-CSRF-Token": "same"})
    bob = _FakeSession(name="bob", auth_headers={"X-Session-Token": "B", "X-CSRF-Token": "same"})
    assert _identify_owner({"x-session-token": "A", "x-csrf-token": "same"}, [bob, alice]) is alice
    assert _identify_owner({"x-csrf-token": "same"}, [bob, alice]) is None


# ── unauthenticated control (review regressions) ─────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("unauth_body", [
    # 200-with-error API reply of similar size to the baseline.
    '{"error": "unauthenticated", "code": "AUTH_REQUIRED", "ok": 0}',
    # SPA shell served to everyone at the same URL.
    "<html><body><div id=root></div></body></html>",
])
async def test_unauth_200_without_the_owners_data_does_not_drop_the_endpoint(unauth_body):
    """A 200 unauth control of similar size that does NOT carry the baseline's
    resource ID / owner PII is not proof the endpoint is public: continue to the
    LLM evaluator (unauth_denied=False) instead of returning []."""
    alice_order = json.dumps({"id": 42, "email": "alice@example.com", "total": 199})
    unauth_body = unauth_body.ljust(len(alice_order))
    llm_spy = AsyncMock(return_value=(True, "bob reads alice's order"))

    async def fake_send(client, method, url, headers, body=None, **kw):
        auth = {k.lower(): v for k, v in (headers or {}).items()}.get("authorization", "")
        if not auth:
            return _resp(200, unauth_body)
        return _resp(200, alice_order)

    with patch("dast.scanners.active_checks._send", side_effect=fake_send), \
         patch("dast.agents.cross_session_idor_agent._llm_evaluate", new=llm_spy):
        findings = await CrossSessionIdorAgent().run(_target(), MagicMock())

    llm_spy.assert_awaited_once()
    assert len(findings) == 1
    assert findings[0].bypass_validation is False


@pytest.mark.asyncio
async def test_unauth_control_is_sent_without_the_client_cookie_jar():
    alice_order = json.dumps({"id": 42, "email": "alice@example.com", "total": 199})
    unauth_kwargs = []

    async def fake_send(client, method, url, headers, body=None, **kw):
        auth = {k.lower(): v for k, v in (headers or {}).items()}.get("authorization", "")
        if not auth:
            unauth_kwargs.append(kw)
            return _resp(401, '{"error": "unauthorized"}')
        return _resp(200, alice_order)

    with patch("dast.scanners.active_checks._send", side_effect=fake_send), \
         patch("dast.agents.cross_session_idor_agent._llm_evaluate", new=AsyncMock()):
        await CrossSessionIdorAgent().run(_target(), MagicMock())

    assert unauth_kwargs and unauth_kwargs[0].get("use_cookie_jar") is False


@pytest.mark.asyncio
async def test_alternate_session_probe_is_sent_without_the_client_cookie_jar():
    alice_order = json.dumps({"id": 42, "email": "alice@example.com", "total": 199})
    probe_kwargs = []

    async def fake_send(client, method, url, headers, body=None, **kw):
        auth = {k.lower(): v for k, v in (headers or {}).items()}.get("authorization", "")
        if not auth:
            return _resp(401, '{"error": "unauthorized"}')
        if "bob-tok" in auth:
            probe_kwargs.append(kw)
        return _resp(200, alice_order)

    with patch("dast.scanners.active_checks._send", side_effect=fake_send), \
         patch("dast.agents.cross_session_idor_agent._llm_evaluate", new=AsyncMock()):
        await CrossSessionIdorAgent().run(_target(), MagicMock())

    assert probe_kwargs and probe_kwargs[0].get("use_cookie_jar") is False
