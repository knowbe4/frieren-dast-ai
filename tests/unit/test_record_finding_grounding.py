"""Phase 1 — findings evidence grounding.

Covers: record_finding links to real history entries via evidence_entry_ids (not a
synthetic stub), warns when it cannot ground, and send_request returns the real
proxy-history entry_id of the request it issued.
"""

from __future__ import annotations

import asyncio

import httpx
import respx

from dast.proxy.session_store import SessionStore
from dast.tools import http_tools, record_finding_tools
from dast.tools.context import ToolContext


def _ctx(store: SessionStore, **kw) -> ToolContext:
    ctx = ToolContext(store=store, **kw)
    ctx.is_in_scope = lambda url: True  # type: ignore[method-assign]
    return ctx


# ── record_finding: evidence_entry_ids link to real entries ──────────────────

def test_record_finding_links_evidence_entry_ids():
    store = SessionStore()
    e1 = store.new_entry("POST", "https://example.com/g", {}, b'{"query":"mutation"}')
    e2 = store.new_entry("PUT", "https://example.com/u", {}, b"bytes")
    result = asyncio.run(record_finding_tools._record_finding(_ctx(store), {
        "title": "Consent not revalidated", "severity": "high",
        "url": "https://example.com/g", "evidence": "consent id 498 unchanged after swap",
        "evidence_entry_ids": [e1, e2],
    }))
    assert result["ok"] is True
    # Primary is the first real evidence id, not a fabricated synthetic entry.
    assert result["entry_id"] == e1
    assert not result["entry_id"].startswith("copilot-")
    assert result["evidence_entry_ids"] == [e1, e2]
    assert "warning" not in result
    finding = store.get_entry(e1).findings[0]
    assert finding["evidence_entry_ids"] == [e1, e2]
    assert not finding.get("evidence_synthetic")


def test_record_finding_warns_when_ungrounded():
    store = SessionStore()
    result = asyncio.run(record_finding_tools._record_finding(_ctx(store), {
        "title": "SSRF", "severity": "high",
        "url": "https://never-proxied.example.com/api", "evidence": "oob callback received",
    }))
    assert result["ok"] is True
    # No real traffic matched -> synthetic last resort, surfaced as a non-fatal warning
    # AND the finding is NOT confirmed (a model cannot fabricate a confirmed finding).
    assert "warning" in result
    assert result["confirmed"] is False
    assert result["recorded_as"] == "unverified"
    stored = store.get_entry(result["entry_id"]).findings[0]
    assert stored.get("evidence_synthetic") is True
    assert stored["confirmed"] is False
    assert stored["confidence"] < 1.0
    assert stored["validated_by"] == []


def test_record_finding_fallback_prefers_real_post_over_empty_get():
    store = SessionStore()
    empty = store.new_entry("GET", "https://example.com/graphql", {}, None)
    real = store.new_entry("POST", "https://example.com/graphql", {}, b'{"query":"mutation"}')
    # Default GET method, no evidence ids -> must still ground on the real POST.
    result = asyncio.run(record_finding_tools._record_finding(_ctx(store), {
        "title": "GraphQL BOLA", "severity": "high",
        "url": "https://example.com/graphql", "evidence": "foreign object returned",
    }))
    assert result["ok"] is True
    assert result["entry_id"] == real
    assert result["entry_id"] != empty
    assert "warning" not in result


# ── classification: same-tenant integrity flaw is NOT forced to idor ─────────

def test_same_tenant_integrity_finding_accepted_and_hinted():
    """A business-logic / consent / data-integrity finding on the OWN tenant's object is
    recorded as submitted (never refused, values unchanged) and, when mislabeled idor/BOLA,
    gets a non-fatal reclassification hint."""
    store = SessionStore()
    e1 = store.new_entry("PATCH", "https://example.com/g", {}, b'{"query":"mutation"}')
    result = asyncio.run(record_finding_tools._record_finding(_ctx(store), {
        "title": "IDOR: linked-field lock bypass",
        "severity": "medium",
        "url": "https://example.com/g",
        "evidence": "same-tenant object: the consent-locked field updated anyway after swap",
        "reasoning": "business-logic / data-integrity failure on my own account's object",
        "attack_type": "idor",
        "cwe": "CWE-639",
        "evidence_entry_ids": [e1],
    }))
    # Accepted, not refused, and stored exactly as submitted (hint never mutates values).
    assert result["ok"] is True
    finding = store.get_entry(e1).findings[0]
    assert finding["attack_type"] == "idor"
    assert finding["cwe"] == "CWE-639"
    assert finding["title"] == "IDOR: linked-field lock bypass"
    # Soft guard: nudge toward an honest reclassification (business-logic, not idor/BOLA).
    assert "warning" in result
    assert "business-logic" in result["warning"].lower()
    assert "cross-tenant object access" in result["warning"].lower()


def test_genuine_cross_tenant_idor_classifies_without_hint():
    """A real cross-tenant IDOR still classifies as idor with no spurious reclassification hint."""
    store = SessionStore()
    e1 = store.new_entry("GET", "https://example.com/api/orders/42", {}, b"{}")
    result = asyncio.run(record_finding_tools._record_finding(_ctx(store), {
        "title": "IDOR: cross-tenant order disclosure",
        "severity": "high",
        "url": "https://example.com/api/orders/42",
        "evidence": "200 reading ANOTHER tenant's order 42 — foreign object returned in full",
        "reasoning": "object-level access to a different account's resource",
        "attack_type": "idor",
        "cwe": "CWE-639",
        "evidence_entry_ids": [e1],
    }))
    assert result["ok"] is True
    finding = store.get_entry(e1).findings[0]
    assert finding["attack_type"] == "idor"
    assert finding["cwe"] == "CWE-639"
    assert "warning" not in result


# ── send_request returns the real history entry_id ───────────────────────────

@respx.mock
def test_send_request_returns_entry_id():
    store = SessionStore()

    def _simulate_proxy_record(request):
        # The real proxy records the entry (request+response) before our client sees
        # the response; simulate that so resolve_sent_entry_id has a new entry to find.
        store.new_entry("POST", "https://api.example.com/graphql", {}, b'{"query":"query{me}"}')
        return httpx.Response(200, json={"data": {"me": {"id": 1}}})

    respx.route(method="POST", host="api.example.com", path="/graphql").mock(
        side_effect=_simulate_proxy_record)

    result = asyncio.run(http_tools._send_request(_ctx(store, source_label="copilot"), {
        "url": "https://api.example.com/graphql", "method": "POST",
        "body": '{"query":"query{me}"}',
    }))
    assert result["ok"] is True
    assert result.get("entry_id")
    assert store.get_entry(result["entry_id"]) is not None


# ── 5-A write-back: confirmed findings mirror into session_intelligence ──────

def test_record_finding_mirrors_confirmed_vuln_into_intel():
    """A recorded finding with an attack_type lands in session_intelligence as a
    confirmed vuln — the coordinator's planner hint/router learns what the
    copilot PROVED, the same ground truth the deterministic agents feed."""
    store = SessionStore()
    assert store.session_intelligence.peek("shop.example.net") is None
    e1 = store.new_entry("GET", "https://shop.example.net/api/users/42",
                         {"host": "shop.example.net"}, None)
    store.complete_entry(e1, 200, {"content-type": "application/json"},
                         b'{"id":42,"tenant":"other"}', 5.0)
    result = asyncio.run(record_finding_tools._record_finding(_ctx(store), {
        "title": "IDOR on user object", "severity": "high",
        "url": "https://shop.example.net/api/users/42", "evidence": "foreign object returned",
        "attack_type": "idor", "parameter": "user_id",
        "evidence_entry_ids": [e1],
    }))
    assert result["ok"] is True
    assert result["confirmed"] is True
    assert result["recorded_as"] == "confirmed"
    intel = store.session_intelligence.peek("shop.example.net")
    assert intel is not None
    assert "idor" in intel.effective_attack_types
    assert intel.confirmed_vulns.get(("/api/users/42", "user_id")) == ["idor"]


def test_record_finding_ungrounded_does_not_mirror_into_intel():
    """An ungrounded (unverified) model finding must not teach the coordinator that a
    vulnerability was proven."""
    store = SessionStore()
    result = asyncio.run(record_finding_tools._record_finding(_ctx(store), {
        "title": "IDOR on user object", "severity": "high",
        "url": "https://shop.example.net/api/users/42", "evidence": "foreign object returned",
        "attack_type": "idor", "parameter": "user_id",
    }))
    assert result["ok"] is True
    assert result["confirmed"] is False
    assert store.session_intelligence.peek("shop.example.net") is None


def test_record_finding_rejects_out_of_scope_url():
    """Handler-level scope gate: even if the session gate is bypassed, a finding for an
    out-of-scope host is refused (and nothing is recorded)."""
    store = SessionStore()
    ctx = ToolContext(store=store)
    ctx.is_in_scope = lambda url: "in.scope" in url  # type: ignore[method-assign]
    result = asyncio.run(record_finding_tools._record_finding(ctx, {
        "title": "SSRF", "severity": "high",
        "url": "https://evil.example.net/collect", "evidence": "callback received",
    }))
    assert result["ok"] is False
    assert "out of scope" in result["error"]
    assert store.all_entries() == []


def test_record_finding_scrubs_known_host_secrets():
    """A model echoing a session cookie/token into the finding prose must not persist
    the secret in the stored finding."""
    store = SessionStore()
    secret = "".join(["sess", "_9f8e7d6c", "5b4a3210"])
    e1 = store.new_entry("GET", "https://example.com/account",
                         {"Host": "example.com", "Cookie": f"session={secret}"}, None)
    store.complete_entry(e1, 200, {"content-type": "text/html"},
                         b"<html>ok</html>", 5.0)
    # Seed the cookie jar too (Set-Cookie on completion is enough).
    result = asyncio.run(record_finding_tools._record_finding(_ctx(store), {
        "title": f"Leak of {secret}", "severity": "high",
        "url": "https://example.com/account",
        "evidence": f"response echoed cookie {secret}",
        "reasoning": f"the token {secret} grants admin",
        "steps": [{"label": "account", "url": "https://example.com/account",
                   "note": f"sent cookie {secret}", "entry_id": e1}],
        "evidence_entry_ids": [e1],
    }))
    assert result["ok"] is True
    finding = store.get_entry(e1).findings[0]
    for field in ("title", "evidence", "reasoning"):
        assert secret not in finding[field], field
        assert "[redacted]" in finding[field]
    assert secret not in finding["steps"][0]["note"]
    assert "[redacted]" in finding["steps"][0]["note"]
    assert secret not in result["title"]


def test_captured_placeholder_does_not_ground_a_finding():
    """An ungrounded finding creates a synthetic placeholder; a later finding citing
    that placeholder id must still be treated as ungrounded."""
    store = SessionStore()
    first = asyncio.run(record_finding_tools._record_finding(_ctx(store), {
        "title": "fabricated one", "severity": "high",
        "url": "https://never.example.com/a", "evidence": "trust me",
    }))
    assert first["confirmed"] is False
    second = asyncio.run(record_finding_tools._record_finding(_ctx(store), {
        "title": "fabricated two", "severity": "high",
        "url": "https://never.example.com/a", "evidence": "still trust me",
        "evidence_entry_ids": [first["entry_id"]],
    }))
    assert second["confirmed"] is False
    assert second["recorded_as"] == "unverified"


def test_record_finding_without_attack_type_skips_intel_mirror():
    """No attack_type → nothing to classify → no intel entry created."""
    store = SessionStore()
    result = asyncio.run(record_finding_tools._record_finding(_ctx(store), {
        "title": "Business logic flaw", "severity": "medium",
        "url": "https://shop.example.net/checkout", "evidence": "consent bypassed",
    }))
    assert result["ok"] is True
    assert store.session_intelligence.peek("shop.example.net") is None


# ── an application on this machine is a real target once it was captured ─────

def test_record_finding_keeps_the_route_of_a_captured_local_target():
    store = SessionStore()
    wanted = store.new_entry("GET", "http://127.0.0.1:5055/open/orders?id=1", {}, None)
    store.new_entry("GET", "http://127.0.0.1:5055/health", {}, None)
    result = asyncio.run(record_finding_tools._record_finding(_ctx(store), {
        "title": "SQL injection", "severity": "high",
        "url": "http://127.0.0.1:5055/open/orders?id=1", "evidence": "syntax error near '",
    }))
    assert result["entry_id"] == wanted         # used to go to /health, the last request


def test_local_address_that_was_never_captured_is_still_a_stand_in():
    store = SessionStore()
    store.new_entry("GET", "http://127.0.0.1:5055/open/orders?id=1", {}, None)
    assert not record_finding_tools._is_placeholder_url("http://127.0.0.1:5055/other", store)
    for url in ("http://localhost/x", "http://127.0.0.1:9/x", "https://example.com/x"):
        assert record_finding_tools._is_placeholder_url(url, store)


def _sign_in(store: SessionStore, status: int, url: str = "https://example.com/sign-in") -> str:
    entry_id = store.new_entry("POST", url, {}, b"{}")
    store.get_entry(entry_id).response_status = status
    return entry_id


def _record_bypass(store: SessionStore, ids: list, title: str = "Sign-in bypass by a boolean password") -> dict:
    return asyncio.run(record_finding_tools._record_finding(_ctx(store), {
        "title": title, "severity": "high", "url": "https://example.com/sign-in", "method": "POST",
        "evidence": "password true: HTTP 200 and a session, twice; wrong password: HTTP 401",
        "evidence_entry_ids": ids}))


def test_refused_control_does_not_contradict_a_bypass_with_accepted_responses():
    store = SessionStore()
    ids = [_sign_in(store, 200), _sign_in(store, 200), _sign_in(store, 401)]
    assert _record_bypass(store, ids)["ok"] is True


def test_refusal_still_blocks_a_bypass_claim_without_enough_accepted_responses():
    store = SessionStore()
    one = _sign_in(store, 200)
    other_route = _sign_in(store, 200, "https://example.com/home")
    refused = _sign_in(store, 401)
    for ids in ([refused], [one, refused], [one, one, refused], [one, other_route, refused], ["nope", one]):
        assert _record_bypass(store, ids)["ok"] is False
    ids = [_sign_in(store, 200), _sign_in(store, 200)]
    assert _record_bypass(store, ids, "JWT alg:none accepted")["ok"] is False
