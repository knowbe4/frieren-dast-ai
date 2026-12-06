"""Key-drift coverage for the data-driven passive rule engine.

The engine used to accept only a subset of the keys that shipped inside
``dast/passive_rules/**``. A rule could therefore look enabled (it parsed, it
matched structurally) while a key such as ``response_status_regex``,
``request_header_absent`` or ``exclude_path_regex`` was silently ignored — the
rule either never fired or fired on everything. These tests pin the supported
vocabulary and exercise the previously-dead keys end to end.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Optional

from dast.plugins.passive_scanner import (
    CONDITION_KEYS,
    MATCH_KEYS,
    PRIMARY_MATCH_KEYS,
    _conditions_match,
    _eval_rule,
    _load_all_rules,
)


@dataclass
class _Entry:
    url: str = "https://example.com/api/users"
    path: str = "/api/users"
    method: str = "GET"
    host: str = "example.com"
    response_status: Optional[int] = 200
    response_headers: Dict = field(default_factory=dict)
    response_body: Optional[bytes] = b""
    request_headers: Dict = field(default_factory=dict)
    content_type: str = "application/json"


def _entry(**kwargs) -> _Entry:
    entry = _Entry(**kwargs)
    if not entry.response_headers:
        entry.response_headers = {"content-type": entry.content_type}
    return entry


def _run(entry: _Entry, rule_id: str) -> list:
    fired: Dict[str, set] = {}
    found = False
    for rule in _load_all_rules():
        if rule.get("id") != rule_id:
            continue
        found = True
        if _conditions_match(rule, entry, fired):
            return _eval_rule(rule, entry)
    if not found:
        raise AssertionError(f"rule not found: {rule_id}")
    return []


# ── vocabulary coverage: every shipped key is understood ────────────────────

def test_every_shipped_match_key_is_supported():
    unknown = set()
    for rule in _load_all_rules():
        for key in (rule.get("match") or {}):
            if key not in MATCH_KEYS:
                unknown.add((rule.get("id", "?"), key))
    assert not unknown, f"passive rules use match keys the engine ignores: {sorted(unknown)}"


def test_every_shipped_condition_key_is_supported():
    unknown = set()
    for rule in _load_all_rules():
        for key in (rule.get("conditions") or {}):
            if key not in CONDITION_KEYS:
                unknown.add((rule.get("id", "?"), key))
    assert not unknown, f"passive rules use condition keys the engine ignores: {sorted(unknown)}"


def test_every_shipped_rule_has_at_least_one_primary_matcher():
    """Every rule must declare >=1 primary dispatcher key in ``match:`` so it
    cannot silently become a dead rule using only auxiliary keys."""
    dead = []
    for rule in _load_all_rules():
        match_keys = set((rule.get("match") or {}).keys())
        if not (match_keys & PRIMARY_MATCH_KEYS):
            dead.append((rule.get("id", "?"), sorted(match_keys)))
    assert not dead, f"passive rules with no primary matcher: {dead}"


# ── previously-dead keys: behavior ──────────────────────────────────────────

def test_unauthenticated_endpoint_fires_without_credential_headers():
    findings = _run(_entry(), "unauthenticated-endpoint-accessible")
    assert len(findings) == 1
    title, severity, cwe, evidence = findings[0][:4]
    confirmed = findings[0][8]
    assert title == "Endpoint Accessible Without Authentication"
    assert severity == "medium"
    assert cwe == "CWE-306"
    assert "GET /api/users returned HTTP 200" in evidence
    assert confirmed is False, "heuristic public-page rule must not auto-confirm without AI"


def test_unauthenticated_endpoint_not_reported_for_bearer_token():
    """Authorization/x-api-key count as authentication, not only cookies."""
    for headers in ({"authorization": "Bearer abc"},
                    {"x-api-key": "secret"},
                    {"cookie": "session=1"}):
        assert _run(_entry(request_headers=headers),
                    "unauthenticated-endpoint-accessible") == []


def test_unauthenticated_endpoint_excludes_login_and_static_paths():
    for path in ("/login", "/api/health", "/static/app.js", "/favicon.ico"):
        assert _run(_entry(path=path),
                    "unauthenticated-endpoint-accessible") == []


def test_unauthenticated_endpoint_excludes_non_text_content_types():
    entry = _entry(path="/api/image", content_type="image/png")
    entry.response_headers = {"content-type": "image/png"}
    assert _run(entry, "unauthenticated-endpoint-accessible") == []


def test_response_status_regex_does_not_fire_on_error_status():
    assert _run(_entry(response_status=401),
                "unauthenticated-endpoint-accessible") == []


def test_conditions_method_gates_rule():
    rule = {
        "id": "method-gate-test",
        "title": "t", "severity": "low", "cwe": "CWE-0",
        "match": {"header_present": "x-test"},
        "conditions": {"method": ["POST", "PATCH"]},
    }
    entry = _entry(method="GET", response_headers={"x-test": "1"})
    assert _conditions_match(rule, entry, {}) is False
    entry.method = "POST"
    assert _conditions_match(rule, entry, {}) is True


def test_conditions_exclusion_regexes_gate_rule():
    rule = {
        "id": "exclusion-test",
        "title": "t", "severity": "low", "cwe": "CWE-0",
        "match": {"header_present": "x-test"},
        "conditions": {
            "exclude_path_regex": r"/admin$",
            "exclude_content_type_regex": "image/",
        },
    }
    entry = _entry(path="/admin", response_headers={"x-test": "1"})
    assert _conditions_match(rule, entry, {}) is False

    entry = _entry(path="/ok", content_type="image/png",
                   response_headers={"x-test": "1"})
    assert _conditions_match(rule, entry, {}) is False

    entry = _entry(path="/ok", content_type="text/html",
                   response_headers={"x-test": "1"})
    assert _conditions_match(rule, entry, {}) is True
