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
