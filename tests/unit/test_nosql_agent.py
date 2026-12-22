"""
Unit tests for NosqlAgent — MongoDB operator injection and $where injection.

Deterministic agent, no mutator involvement. HTTP layer mocked via
dast.agents.nosql_agent._send.
"""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import pytest

from dast.agents.nosql_agent import NosqlAgent
from dast.scanners.active_checks import CheckTarget


def _target(url="https://example.com/api/login", method="POST", params=None, body=None):
    return CheckTarget(
        method=method,
        url=url,
        headers={"content-type": "application/json"},
        body=body if body is not None else json.dumps({"username": "admin"}),
        params=params or [{"name": "username", "location": "body", "value": "admin"}],
    )


def _resp(status=200, text=""):
    m = MagicMock()
    m.status_code = status
    m.text = text
    return m


# ── positive: error disclosure ──────────────────────────────────────────────

@pytest.mark.asyncio
async def test_nosql_error_disclosure_detected():
    target = _target()

    async def fake_send(client, method, url, headers, body, payload=None):
        if body and "$gt" in body:
            return _resp(500, "MongoError: unknown operator")
        return _resp(200, '{"data": []}')

    with patch("dast.agents.nosql_agent._send", side_effect=fake_send):
        findings = await NosqlAgent().run(target, MagicMock())

    assert len(findings) == 1
    assert findings[0].attack_type == "nosql"
    assert findings[0].cwe == "CWE-943"
    assert "Error Disclosure" in findings[0].title


# ── positive: filter bypass via response count diff ─────────────────────────

@pytest.mark.asyncio
async def test_filter_bypass_via_response_count_diff(monkeypatch):
    monkeypatch.setattr(
        "dast.agents.nosql_agent.get_payloads",
        lambda category, group: (['{"$gt": ""}'] if group == "mongodb_operator" else []),
    )
    target = _target()

    async def fake_send(client, method, url, headers, body, payload=None):
        if body and "$gt" in body:
            return _resp(200, json.dumps({"data": [{"id": 1}, {"id": 2}, {"id": 3}]}))
        return _resp(200, json.dumps({"data": [{"id": 1}]}))

    with patch("dast.agents.nosql_agent._send", side_effect=fake_send):
        findings = await NosqlAgent().run(target, MagicMock())

    assert len(findings) == 1
    assert "Filter Bypass" in findings[0].title
    assert findings[0].bypass_validation is True


# ── negative: clean response ────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_clean_response_no_finding():
    target = _target()

    async def fake_send(client, method, url, headers, body, payload=None):
        return _resp(200, json.dumps({"data": [{"id": 1}]}))

    with patch("dast.agents.nosql_agent._send", side_effect=fake_send):
        findings = await NosqlAgent().run(target, MagicMock())

    assert findings == []


# ── operator injection: affected-document oracle ────────────────────────────

@pytest.mark.asyncio
async def test_operator_object_affecting_many_docs_is_deterministic(monkeypatch):
    """Juice Shop PATCH /rest/products/reviews: scalar id modifies 1 document,
    {"$ne": null} modifies many. Count increase is proof the operator reached
    the query predicate — no LLM validation required."""
    monkeypatch.setattr(
        "dast.agents.nosql_agent.get_payloads",
        lambda category, group: (['{"$ne": null}'] if group == "mongodb_operator" else []),
    )
    target = _target(
        url="https://example.com/rest/products/reviews",
        method="PATCH",
        body=json.dumps({"id": "AYj8MJvcR2Fxdd8tA", "message": "x"}),
        params=[{"name": "id", "location": "body", "value": "AYj8MJvcR2Fxdd8tA"}],
    )

    async def fake_send(client, method, url, headers, body, payload=None):
        data = json.loads(body)
        if isinstance(data.get("id"), dict):
            return _resp(200, json.dumps({"modified": 29, "original": [{}, {}]}))
        return _resp(200, json.dumps({"modified": 1, "original": [{}]}))

    with patch("dast.agents.nosql_agent._send", side_effect=fake_send):
        findings = await NosqlAgent().run(target, MagicMock())

    assert len(findings) == 1
    assert findings[0].title == "NoSQL Injection — Operator Injection"
    assert findings[0].bypass_validation is True
    assert "29" in findings[0].evidence


@pytest.mark.asyncio
async def test_error_signature_already_in_baseline_is_not_a_finding():
    """A page that always contains 'MongoError' (help/changelog text) must not
    turn an unrelated 500 into NoSQL injection proof."""
    target = _target()

    async def fake_send(client, method, url, headers, body, payload=None):
        if body and "$gt" in body:
            return _resp(500, "MongoError: unknown operator")
        return _resp(200, '{"data": [], "note": "MongoError troubleshooting"}')

    with patch("dast.agents.nosql_agent._send", side_effect=fake_send):
        findings = await NosqlAgent().run(target, MagicMock())

    assert findings == []


@pytest.mark.asyncio
async def test_query_operator_payload_is_split_into_name_and_value(monkeypatch):
    """`[$ne]=null` must become `q[$ne]=null` in the query string, not a
    parameter literally named `q[$ne]=` with an empty value."""
    target = _target(
        url="https://example.com/api/search?q=admin",
        method="GET",
        body=None,
        params=[{"name": "q", "location": "query", "value": "admin"}],
    )
    monkeypatch.setattr(
        "dast.agents.nosql_agent.get_payloads",
        lambda category, group: (["[$ne]=null"] if group == "mongodb_operator" else []),
    )
    seen = []

    async def fake_send(client, method, url, headers, body, payload=None):
        seen.append(url)
        if "q%5B%24ne%5D=null" in url or "q[$ne]=null" in url:
            return _resp(500, "MongoError: Cast to ObjectId failed")
        return _resp(200, json.dumps({"data": []}))

    with patch("dast.agents.nosql_agent._send", side_effect=fake_send):
        findings = await NosqlAgent().run(target, MagicMock())

    assert any("q%5B%24ne%5D=null" in u for u in seen), seen
    assert len(findings) == 1


# ── query-string operator injection ([$gt]= notation) ───────────────────────

@pytest.mark.asyncio
async def test_query_operator_injection_detects_error(monkeypatch):
    target = _target(
        url="https://example.com/api/search?q=admin",
        method="GET",
        body=None,
        params=[{"name": "q", "location": "query", "value": "admin"}],
    )
    monkeypatch.setattr(
        "dast.agents.nosql_agent.get_payloads",
        lambda category, group: (['[$gt]='] if group == "mongodb_operator" else []),
    )

    async def fake_send(client, method, url, headers, body, payload=None):
        if "%5B%24gt%5D" in url or "[$gt]" in url:
            return _resp(500, "MongoError: Cast to Number failed")
        return _resp(200, json.dumps({"data": []}))

    with patch("dast.agents.nosql_agent._send", side_effect=fake_send):
        findings = await NosqlAgent().run(target, MagicMock())

    assert len(findings) == 1
    assert findings[0].parameter == "q"


@pytest.mark.asyncio
async def test_soft_parse_or_cast_errors_do_not_bypass_validation(monkeypatch):
    """Generic JSON.parse 'Unexpected token' or Mongoose schema CastError (which
    often means the schema safely REJECTED the operator object) must NOT
    auto-confirm with bypass_validation=True."""
    monkeypatch.setattr(
        "dast.agents.nosql_agent.get_payloads",
        lambda category, group: (['{"$ne": null}'] if group == "mongodb_operator" else []),
    )
    target = _target()

    for err_body in (
        "SyntaxError: Unexpected token o in JSON at position 1",
        'CastError: Cast to string failed for value "{ \'$ne\': null }" at path "username"',
    ):
        async def fake_send(client, method, url, headers, body, payload=None, _b=err_body):
            if body and "$ne" in body:
                return _resp(400, _b)
            return _resp(200, '{"ok": true}')

        with patch("dast.agents.nosql_agent._send", side_effect=fake_send):
            findings = await NosqlAgent().run(target, MagicMock())

        assert len(findings) == 1
        assert findings[0].bypass_validation is False


@pytest.mark.asyncio
async def test_generic_n_counter_does_not_confirm_operator_injection(monkeypatch):
    """A single-letter JSON key like 'n' growing between requests must not
    trigger the deterministic multi-document write oracle."""
    monkeypatch.setattr(
        "dast.agents.nosql_agent.get_payloads",
        lambda category, group: (['{"$ne": null}'] if group == "mongodb_operator" else []),
    )
    target = _target()
    calls = {"i": 0}

    async def fake_send(client, method, url, headers, body, payload=None):
        calls["i"] += 1
        return _resp(200, json.dumps({"n": calls["i"]}))

    with patch("dast.agents.nosql_agent._send", side_effect=fake_send):
        findings = await NosqlAgent().run(target, MagicMock())

    assert findings == []


# ── negative: large page answering every payload identically ────────────────

@pytest.mark.asyncio
async def test_large_identical_page_is_not_possible_query_manipulation():
    # A 20 KB page returned unchanged for every input must not look like it
    # "grew": baseline and payload lengths are measured on the same (full) body.
    target = _target()
    page = "<html><body>" + ("lorem ipsum " * 1700) + "</body></html>"
    assert len(page) > 8000 * 1.5

    async def fake_send(client, method, url, headers, body, payload=None):
        return _resp(200, page)

    with patch("dast.agents.nosql_agent._send", side_effect=fake_send):
        findings = await NosqlAgent().run(target, MagicMock())

    assert findings == []


@pytest.mark.asyncio
@pytest.mark.parametrize("error,found", [
    ('{"errors":[{"message":"cannot parse {\\"$where\\": 1} as String"}]}', False),
    ("MongoError: $where is not allowed in this context", True),
])
async def test_payload_repeated_in_an_error_is_not_a_database_error(error, found):
    async def fake_send(client, method, url, headers, body, payload=None):
        return _resp(400, error) if body and "$where" in body else _resp(200, '{"data": []}')

    with patch("dast.agents.nosql_agent._send", side_effect=fake_send):
        assert bool(await NosqlAgent().run(_target(), MagicMock())) is found
