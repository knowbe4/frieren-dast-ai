"""Unit tests for Etapa 3 (Agentless 2.0): Stage 0 probe-diff funnel, shared baseline, and host-scoped header sweep."""

from __future__ import annotations

import html
from unittest.mock import AsyncMock, MagicMock, patch
from urllib.parse import parse_qsl, unquote, urlparse

import pytest

from dast.agents.probe_diff import SYNTACTIC_FUNNEL_CLASSES, run_agentless_funnel
from dast.ai.agent_base import AgentFinding, VulnAgent
from dast.ai.coordinator import Coordinator, _classify_param, _select_attack_types_for_params
from dast.ai.session_intelligence import SessionIntelligence
from dast.scanners.active_checks import CheckTarget
from tests.unit.test_coordinator_run import _Registry


def _resp(status: int = 200, text: str = "<html><body>ok</body></html>", content_type: str = "text/html"):
    m = MagicMock()
    m.status_code = status
    m.text = text
    m.content = text.encode("utf-8")
    m.headers = {"content-type": content_type}
    return m


# ── 1. Location-aware header classification ──────────────────────────────────

def test_header_metadata_and_ip_not_misclassified_as_filesystem_path():
    # User-Agent and X-Forwarded-For carry '/' and '.' version/IP characters, not file paths.
    assert _classify_param("User-Agent", "python-httpx/0.28.1", "header") == "header_meta"
    assert _classify_param("Accept-Language", "en-US,en;q=0.9", "header") == "header_meta"
    assert _classify_param("X-Forwarded-For", "10.0.0.1", "header") == "header_ip"
    assert _classify_param("Referer", "https://app.test/dashboard", "header") == "header_url"
    # Query/body file paths still classify as "path".
    assert _classify_param("page", "include.php", "query") == "path"

    target = CheckTarget(
        method="GET",
        url="http://app.test/orders?id=1",
        headers={},
        body=None,
        params=[
            {"name": "id", "location": "query", "value": "1"},
            {"name": "User-Agent", "location": "header", "value": "python-httpx/0.28.1"},
            {"name": "X-Forwarded-For", "location": "header", "value": "127.0.0.1"},
        ],
    )
    selected = _select_attack_types_for_params(target, None)
    assert "lfi" not in selected
    assert "open_redirect" not in selected


# ── 2. Shared single baseline & no-LLM _baseline_check ───────────────────────

@pytest.mark.asyncio
async def test_shared_baseline_sent_once_and_no_llm_call_when_disabled():
    target = CheckTarget(
        method="GET",
        url="http://app.test/items?id=1",
        headers={},
        body=None,
        params=[{"name": "id", "location": "query", "value": "1"}],
    )
    send_mock = AsyncMock(return_value=_resp(400, '{"error": "bad filter"}', "application/json"))
    llm_mock = MagicMock(side_effect=AssertionError("LLM must not be called when use_llm=False"))

    with patch("dast.scanners.active_checks._send", new=send_mock), \
         patch("dast.ai.coordinator.bedrock_client.invoke_json", new=llm_mock):
        text = await Coordinator._fetch_canary_baseline(MagicMock(), target)
        abort, summary = await Coordinator._baseline_check(target, MagicMock(), use_llm=False)

    assert "bad filter" in text
    assert abort is None
    assert "HTTP 400" in summary
    # Unmodified baseline request sent ONCE and cached on target.baseline_response!
    assert send_mock.await_count == 1
    assert target.baseline_response is not None


# ── 3. Stage 0 Agentless Syntactic Funnel ────────────────────────────────────

@pytest.mark.asyncio
async def test_funnel_prunes_inert_syntactic_classes_but_never_semantic_or_protocol_classes():
    target = CheckTarget(
        method="GET",
        url="http://app.test/fixed/orders?id=1",
        headers={},
        body=None,
        params=[{"name": "id", "location": "query", "value": "1"}],
    )
    candidates = [
        "sqli", "nosql", "ldap", "xpath", "ssti", "cmdi", "xss", "lfi",
        "idor", "ssrf", "open_redirect", "dom_clobbering", "discovery", "cors",
    ]

    async def fake_send(client, method, url, headers, body=None, **kw):
        q = dict(parse_qsl(urlparse(url).query))
        if q.get("id") == "1":
            return _resp(200, "<ul><li>Teapot</li></ul>")
        # Parameterized query: every non-matching string/number returns identical empty state.
        return _resp(200, "<p>Nobody found</p>")

    with patch("dast.scanners.active_checks._send", side_effect=fake_send), \
         patch("dast.agents.probe_diff._send", side_effect=fake_send):
        res = await run_agentless_funnel(MagicMock(), target, candidates)

    # Every syntactic class was pruned; every non-syntactic class survived untouched!
    assert set(res.pruned_reasons.keys()) == SYNTACTIC_FUNNEL_CLASSES
    assert res.kept_types == ["idor", "ssrf", "open_redirect", "dom_clobbering", "discovery", "cors"]


@pytest.mark.asyncio
async def test_funnel_keeps_ldap_xpath_sqli_and_xss_on_divergent_targets():
    # 1) LDAP divergence on 'uid=alice)(' vs 'uid=alice*'
    ldap_target = CheckTarget(
        method="GET",
        url="http://app.test/open/directory?uid=alice",
        headers={},
        body=None,
        params=[{"name": "uid", "location": "query", "value": "alice"}],
    )

    async def ldap_send(client, method, url, headers, body=None, **kw):
        val = unquote(dict(parse_qsl(urlparse(url).query)).get("uid", ""))
        if ")(" in val:
            return _resp(500, "<p>Search failed</p>")
        if val in ("alice", "alice*"):
            return _resp(200, "<ul><li>Alice</li></ul>")
        return _resp(200, "<p>Nobody found</p>")

    with patch("dast.scanners.active_checks._send", side_effect=ldap_send), \
         patch("dast.agents.probe_diff._send", side_effect=ldap_send):
        ldap_res = await run_agentless_funnel(MagicMock(), ldap_target, ["ldap", "sqli", "xss"])

    assert "ldap" in ldap_res.kept_types
    assert "sqli" not in ldap_res.kept_types
    assert "xss" not in ldap_res.kept_types

    # 2) Raw <dast> reflection keeps XSS, while HTML-escaped &lt;dast&gt; prunes XSS on GET
    xss_target = CheckTarget(
        method="GET",
        url="http://app.test/search?q=hello",
        headers={},
        body=None,
        params=[{"name": "q", "location": "query", "value": "hello"}],
    )

    async def raw_xss_send(client, method, url, headers, body=None, **kw):
        val = unquote(dict(parse_qsl(urlparse(url).query)).get("q", ""))
        return _resp(200, f"<html><body>Results for {val}</body></html>")

    async def escaped_xss_send(client, method, url, headers, body=None, **kw):
        val = unquote(dict(parse_qsl(urlparse(url).query)).get("q", ""))
        return _resp(200, f"<html><body>Results for {html.escape(val)}</body></html>")

    with patch("dast.scanners.active_checks._send", side_effect=raw_xss_send), \
         patch("dast.agents.probe_diff._send", side_effect=raw_xss_send):
        raw_res = await run_agentless_funnel(MagicMock(), xss_target, ["xss", "sqli"])
    assert "xss" in raw_res.kept_types

    xss_target.baseline_response = None
    with patch("dast.scanners.active_checks._send", side_effect=escaped_xss_send), \
         patch("dast.agents.probe_diff._send", side_effect=escaped_xss_send):
        esc_res = await run_agentless_funnel(MagicMock(), xss_target, ["xss", "sqli"])
    assert "xss" not in esc_res.kept_types


@pytest.mark.asyncio
async def test_funnel_protects_write_stored_sinks_json_nosql_path_lfi_and_opaque_blind():
    # Write POST protects xss & ssti + JSON protects nosql + path-named param protects lfi
    post_target = CheckTarget(
        method="POST",
        url="http://app.test/api/items",
        headers={"content-type": "application/json"},
        body='{"template_file": "welcome", "title": "hi"}',
        params=[
            {"name": "template_file", "location": "body", "value": "welcome"},
            {"name": "title", "location": "body", "value": "hi"},
        ],
    )

    async def opaque_send(client, method, url, headers, body=None, **kw):
        return _resp(200, '{"queued": true}', "application/json")

    blind_checker = AsyncMock(side_effect=lambda p, at: at == "cmdi" and p["name"] == "title")

    with patch("dast.scanners.active_checks._send", side_effect=opaque_send), \
         patch("dast.agents.probe_diff._send", side_effect=opaque_send):
        res = await run_agentless_funnel(
            MagicMock(),
            post_target,
            ["xss", "ssti", "nosql", "lfi", "sqli", "cmdi"],
            blind_time_checker=blind_checker,
        )

    assert {"xss", "ssti", "nosql", "lfi", "cmdi"} <= set(res.kept_types)
    assert "sqli" not in res.kept_types
    assert blind_checker.await_count >= 2


# ── 4. Host-scoped secondary header sweep survives primary vuln confirmation ─

@pytest.mark.asyncio
async def test_host_scoped_header_fuzz_sweeps_user_agent_once_even_after_sqli_confirmed():
    seen_params_per_call: list[list[str]] = []

    class _FakeSqliAgent(VulnAgent):
        name = "FakeSQLi"
        attack_type = "sqli"
        description = ""

        async def run(self, target, client, collaborator=None):
            self.probe_count = 1
            seen_params_per_call.append([p["name"] for p in target.params])
            if "open" in target.url:
                return [AgentFinding(
                    title="SQL Injection",
                    severity="critical",
                    cwe="CWE-89",
                    attack_type="sqli",
                    evidence="err",
                    payload="'",
                    parameter="id",
                    url=target.url,
                    request_method="GET",
                    confirmed=True,
                    bypass_validation=True,
                )]
            return []

    si = SessionIntelligence()
    t1 = CheckTarget(
        method="GET",
        url="http://app.test/open/orders?id=1",
        headers={},
        body=None,
        params=[
            {"name": "id", "location": "query", "value": "1"},
            {"name": "User-Agent", "location": "header", "value": "python-httpx/0.28"},
        ],
    )
    t2 = CheckTarget(
        method="GET",
        url="http://app.test/fixed/orders?id=1",
        headers={},
        body=None,
        params=[
            {"name": "id", "location": "query", "value": "1"},
            {"name": "User-Agent", "location": "header", "value": "python-httpx/0.28"},
        ],
    )

    with _Registry():
        Coordinator.register(_FakeSqliAgent)
        with patch("dast.scanners.active_checks._send", new=AsyncMock(return_value=_resp())):
            f1 = await Coordinator.run(
                t1, MagicMock(), use_llm_planner=False, session_intelligence=si,
                host_scoped_header_fuzz=True, agentless_funnel=False,
            )
            f2 = await Coordinator.run(
                t2, MagicMock(), use_llm_planner=False, session_intelligence=si,
                host_scoped_header_fuzz=True, agentless_funnel=False,
            )

    assert len(f1) == 1
    assert f2 == []
    # Endpoint 1 swept both 'id' and 'User-Agent'; Endpoint 2 ONLY tested 'id' even though
    # 'sqli' entered effective_attack_types on Endpoint 1!
    assert seen_params_per_call[0] == ["id", "User-Agent"]
    assert seen_params_per_call[1] == ["id"]
