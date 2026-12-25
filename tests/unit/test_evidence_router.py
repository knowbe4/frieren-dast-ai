"""
Unit tests for the pure evidence -> action router (dast/ai/evidence_router.py).

route() is pure over a RouterEvidence bundle, so these build fixtures directly —
no store, no network.
"""

from __future__ import annotations

from types import SimpleNamespace

from dast.ai.evidence_router import RouterEvidence, route


def _edge(url, param, value, confidence=0.9):
    return SimpleNamespace(target_url=url, target_param=param, sample_value=value, confidence=confidence)


def _kinds(plan):
    return {(r.kind, r.attack_type) for r in plan.recommend}


def test_numeric_id_flow_recommends_sqli_and_idor():
    ev = RouterEvidence(call_edges=[_edge("https://h/api/u", "id", "123")])
    plan = route(ev)
    assert ("run_scan", "sqli") in _kinds(plan)
    assert ("idor_probe", "idor") in _kinds(plan)
    # high-confidence (0.9) edge -> auto_safe
    assert all(r.auto_safe for r in plan.recommend)


def test_non_id_param_is_not_routed():
    ev = RouterEvidence(call_edges=[_edge("https://h/api/s", "q", "hello")])
    assert route(ev).recommend == []


def test_llm_endpoint_recommends_llm_injection_auto_safe():
    ev = RouterEvidence(llm_endpoints=[("https://h/v1/chat", "/v1/chat")])
    plan = route(ev)
    recs = [r for r in plan.recommend if r.attack_type == "llm_injection"]
    assert recs and recs[0].kind == "run_scan" and recs[0].auto_safe


def test_mysql_excludes_mssql_and_recommends_no_mssql():
    ev = RouterEvidence(tech_stack=SimpleNamespace(database_hints=["MySQL"]))
    plan = route(ev)
    assert any("MySQL" in a.reason for a in plan.avoid)
    assert any("MSSQL" in a.reason for a in plan.avoid)


def test_vuln_hypothesis_routes_to_agent():
    hyp = SimpleNamespace(attack_type="xss", endpoint="https://h/search", parameter="q",
                          rationale="reflected param", priority="high")
    ev = RouterEvidence(app_profile=SimpleNamespace(vuln_hypotheses=[hyp]))
    plan = route(ev)
    recs = [r for r in plan.recommend if r.attack_type == "xss"]
    assert recs and recs[0].auto_safe and recs[0].confidence >= 0.8


def test_graphql_endpoint_recommends_sweep_unless_tested():
    ev = RouterEvidence(graphql_endpoints={"https://h/graphql"})
    assert ("graphql_sweep", "") in _kinds(route(ev))
    # already swept -> dropped
    ev2 = RouterEvidence(graphql_endpoints={"https://h/graphql"}, tested_gql_ops={"https://h/graphql"})
    assert route(ev2).recommend == []


def test_already_tested_endpoint_is_dropped():
    ev = RouterEvidence(
        call_edges=[_edge("https://h/api/u", "id", "123")],
        tested_ledger={("/api/u", "*")},
    )
    assert route(ev).recommend == []  # endpoint already scanned


def test_injection_class_is_recommended_whatever_other_endpoints_showed():
    intel = SimpleNamespace(consistently_ineffective_types=lambda: {"sqli"})
    plan = route(RouterEvidence(call_edges=[_edge("https://h/api/u", "id", "123")], host_intel=intel))
    assert ("run_scan", "sqli") in _kinds(plan)
    assert plan.avoid == []


def test_confirmed_and_ineffective_are_excluded():
    intel = SimpleNamespace(consistently_ineffective_types=lambda: {"idor", "llm_injection", "jwt"})
    hyp = SimpleNamespace(attack_type="jwt", endpoint="https://h/api/u", parameter="", rationale="", priority="high")
    ev = RouterEvidence(
        call_edges=[_edge("https://h/api/u", "id", "123")],
        llm_endpoints=[("https://h/v1/chat", "/v1/chat")],
        app_profile=SimpleNamespace(vuln_hypotheses=[hyp]),
        host_intel=intel,
    )
    plan = route(ev)
    # jwt ruled out host-wide; idor and llm_injection are flaws of one handler, so they stay
    assert ("run_scan", "jwt") not in _kinds(plan)
    assert {("idor_probe", "idor"), ("run_scan", "sqli"), ("run_scan", "llm_injection")} <= _kinds(plan)
    assert [a.attack_type for a in plan.avoid] == ["jwt"]


def test_empty_evidence_is_empty_plan():
    plan = route(RouterEvidence())
    assert plan.recommend == [] and plan.avoid == []
    assert plan.to_prompt_block() == ""


def test_auto_actions_drops_active_in_read_only():
    ev = RouterEvidence(llm_endpoints=[("https://h/v1/chat", "/v1/chat")])
    plan = route(ev)
    assert plan.auto_actions(read_only=False)          # run_scan present when active
    assert plan.auto_actions(read_only=True) == []     # dropped in read-only


# ── within-target replan: confirmed injection -> adjacent follow-up classes ──

def test_implied_followups_from_confirmed_injection():
    from dast.ai.evidence_router import implied_followups
    # sqli confirmed -> try ssti/cmdi, minus anything already run
    assert implied_followups({"sqli"}, {"sqli"}) == ["ssti", "cmdi"]
    assert implied_followups({"sqli"}, {"sqli", "cmdi"}) == ["ssti"]


def test_implied_followups_idor_and_lfi():
    from dast.ai.evidence_router import implied_followups
    # An IDOR is an authorization failure: try the token-less variant and the
    # function-level (BFLA) sibling.
    assert implied_followups({"idor"}, {"idor"}) == ["auth_bypass", "bfla"]
    assert implied_followups({"lfi"}, {"lfi"}) == ["ssrf"]


def test_implied_followups_token_and_resource_chains():
    from dast.ai.evidence_router import implied_followups
    # A weak JWT is an auth problem first: no-token access, then object authz.
    assert implied_followups({"jwt"}, {"jwt"}) == ["auth_bypass", "idor"]
    # XXE is a server-side fetch primitive — SSRF is the natural sibling.
    assert implied_followups({"xxe"}, {"xxe"}) == ["ssrf"]
    # An auth bypass implies the object/function level is worth checking too.
    assert implied_followups({"auth_bypass"}, {"auth_bypass"}) == ["idor", "bfla"]


def test_implied_followups_none_for_noninjection():
    from dast.ai.evidence_router import implied_followups
    assert implied_followups({"secrets", "csrf"}, {"secrets", "csrf"}) == []
    assert implied_followups(set(), set()) == []


def test_implied_followups_deduped_across_multiple_confirms():
    from dast.ai.evidence_router import implied_followups
    # sqli->[ssti,cmdi], ssti->[cmdi,sqli]; already run {sqli,ssti} -> only cmdi, once
    assert implied_followups({"sqli", "ssti"}, {"sqli", "ssti"}) == ["cmdi"]
