"""
Unit tests for Etapa 4 — Security Coordinator 2.0:
  1. Affirmative planner pruning (`skip_agents`) respected by `_CANARY_CANNOT_RULE_OUT`
     unless overridden by positive canary/baseline signals or `focus_attack_types`.
  2. Per-agent `TargetDirective` (`focus_params`, `encoding_hint`, `hypothesis`),
     deterministic derivation, `VulnAgent.run_safe` param prioritization, and
     `build_mutator_context` propagation.
  3. Endpoint-local HTTP 400/422 validation filter detection (`detect_validation_filter`)
     and deterministic + mutator evasion (`synthesize_validation_evasions`) across
     `FileReadAgent`, `SqliAgent`, and `CmdiAgent` without poisoning host-wide WAF memory.
"""

from __future__ import annotations

import io
import json
from typing import Any, Dict, List
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

import dast.agents  # noqa: F401 — ensure Coordinator._registry is populated
from dast.agents.block_detector import (
    detect_block,
    detect_validation_filter,
    synthesize_validation_evasions,
)
from dast.agents.cmdi_agent import CmdiAgent
from dast.agents.file_read_agent import FileReadAgent
from dast.agents.sqli_agent import SqliAgent
from dast.ai import bedrock_client
from dast.ai.agent_base import (
    TargetDirective,
    VulnAgent,
    get_target_directive,
    prioritize_target_params,
)
from dast.ai.coordinator import Coordinator
from dast.ai.mutator import MutationResult, build_mutator_context
from dast.scanners.active_checks import CheckTarget
from tests.live import lab_app
from tests.unit.test_coordinator_run import _Registry


class _FakeBody:
    def __init__(self, payload: Dict[str, Any]) -> None:
        self._buf = io.BytesIO(json.dumps(payload).encode())

    def read(self) -> bytes:
        return self._buf.read()


class _FakeBedrock:
    def __init__(self, payload: Dict[str, Any]) -> None:
        self._payload = payload

    def invoke_model(self, modelId: str, body: str) -> Dict[str, Any]:
        return {
            "body": _FakeBody({
                "content": [{"type": "tool_use", "name": "emit_result", "input": self._payload}]
            })
        }


def _resp(status: int = 200, text: str = "{}", content_type: str = "application/json"):
    m = MagicMock()
    m.status_code = status
    m.text = text
    m.headers = {"content-type": content_type}
    m.content = text.encode("utf-8")
    req = MagicMock()
    req.method = "GET"
    req.url = "https://app.test/item"
    req.headers = {}
    req.content = b""
    m.request = req
    return m


# ── 1. Planner skip_agents & directives parsing + Coordinator pruning ─────────

@pytest.mark.asyncio
async def test_plan_attaches_skip_agents_and_directives_keeping_3_tuple(monkeypatch):
    fake = _FakeBedrock({
        "agents": ["lfi"],
        "reason": "Template loader accepts a filename parameter.",
        "mine_params": False,
        "skip_agents": ["ldap", "xpath", "nosql"],
        "directives": [
            {
                "agent": "lfi",
                "focus_params": ["file"],
                "encoding_hint": "backslash-path",
                "hypothesis": "App filters forward slash but normalizes backslashes.",
            }
        ],
    })
    monkeypatch.setattr(bedrock_client, "get_client", lambda: fake)
    monkeypatch.setattr(bedrock_client, "get_active_model", lambda: "test-model")

    target = CheckTarget(
        method="GET",
        url="https://app.test/template-load?file=welcome.txt",
        headers={},
        body=None,
        params=[{"name": "file", "location": "query", "value": "welcome.txt"}],
    )
    agents, reason, mine_params = await Coordinator._plan(target)

    assert agents == ["lfi"]
    assert "Template loader" in reason
    assert mine_params is False
    assert target.planner_skip_agents == ["ldap", "xpath", "nosql"]
    directive = get_target_directive(target, "lfi")
    assert isinstance(directive, TargetDirective)
    assert directive.focus_params == ["file"]
    assert directive.encoding_hint == "backslash-path"
    assert "backslashes" in directive.hypothesis


@pytest.mark.asyncio
async def test_coordinator_respects_affirmative_skip_agents_but_keeps_signalled_types():
    """Explicit `planner_skip_agents` must NOT be force-re-added by `_CANARY_CANNOT_RULE_OUT`
    when there was no signal, UNLESS a real canary/baseline signal fired for that class."""
    ran: List[str] = []

    def _mk_agent(kind: str):
        class _A(VulnAgent):
            name = kind
            attack_type = kind
            description = ""

            async def run(self, target, client, collaborator=None):
                self.probe_count = 1
                ran.append(kind)
                return []

        return _A

    async def _fake_plan(target, **kwargs):
        # Planner selects xss and affirmatively rules out nosql, ldap, AND sqli —
        # except sqli has a real baseline SQL error signal, so sqli MUST still run!
        target.planner_skip_agents = ["nosql", "ldap", "sqli"]
        return ["xss"], "static greeting endpoint", False

    target = CheckTarget(
        method="POST",
        url="https://app.test/search",
        headers={"content-type": "application/json"},
        body='{"q": "hello"}',
        params=[{"name": "q", "location": "body", "value": "hello"}],
    )

    with _Registry():
        for kind in ("xss", "nosql", "ldap", "sqli"):
            Coordinator.register(_mk_agent(kind))
        with patch.object(Coordinator, "_plan", new=_fake_plan), \
             patch.object(
                 Coordinator,
                 "_fetch_canary_baseline",
                 new=AsyncMock(return_value="Warning: mysql_fetch_array(): SQL syntax error"),
             ), \
             patch.object(Coordinator, "_baseline_check", new=AsyncMock(return_value=(None, ""))), \
             patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)), \
             patch("dast.ai.coordinator._run_boolean_sqli_canary", new=AsyncMock(return_value=False)), \
             patch("dast.ai.coordinator._run_blind_canary_probe", new=AsyncMock(return_value=False)):
            outcome = await Coordinator.run(
                target, MagicMock(), use_llm_planner=True, budget_seconds=10.0, return_outcome=True
            )

    assert "xss" in outcome.agents_ran
    assert "sqli" in outcome.agents_ran, "Positive signal must override planner skip_agents"
    assert "nosql" not in outcome.agents_ran
    assert "ldap" not in outcome.agents_ran
    assert outcome.not_tested.get("nosql") == "ruled out by planner structural analysis"
    assert outcome.not_tested.get("ldap") == "ruled out by planner structural analysis"


# ── 2. TargetDirective parameter prioritization & mutator context ─────────────

@pytest.mark.asyncio
async def test_vuln_agent_run_safe_prioritizes_focus_params_ahead_of_headers():
    seen_order: List[str] = []

    class _OrderInspectAgent(VulnAgent):
        name = "Inspect"
        attack_type = "lfi"
        description = ""

        async def run(self, target, client, collaborator=None):
            seen_order.extend(p["name"] for p in target.params)
            return []

    target = CheckTarget(
        method="POST",
        url="https://app.test/submit",
        headers={"content-type": "application/x-www-form-urlencoded"},
        body="title%3Dhi%26file%3Dreport.txt",
        params=[
            {"name": "User-Agent", "location": "header", "value": "Mozilla/5.0"},
            {"name": "session", "location": "cookie", "value": "s1"},
            {"name": "title", "location": "body", "value": "hi"},
            {"name": "file", "location": "body", "value": "report.txt"},
        ],
    )
    Coordinator._populate_target_directives(target, signal_map={"lfi": ["file"]})

    directive = get_target_directive(target, "lfi")
    assert directive is not None
    assert directive.focus_params[0] == "file"
    assert directive.encoding_hint == "double-url-encoded"

    mut_ctx = build_mutator_context(target, "lfi")
    assert mut_ctx is not None
    assert "focus_params=file" in mut_ctx
    assert "encoding_hint=double-url-encoded" in mut_ctx

    await _OrderInspectAgent().run_safe(target, MagicMock())
    assert seen_order == ["file", "title", "User-Agent", "session"]


def test_prioritize_target_params_preserves_identity_when_no_directive():
    target = CheckTarget(
        method="GET",
        url="https://app.test/items?id=1&sort=asc",
        headers={},
        body=None,
        params=[
            {"name": "id", "location": "query", "value": "1"},
            {"name": "sort", "location": "query", "value": "asc"},
        ],
    )
    assert prioritize_target_params(target, "sqli") is target


# ── 3. HTTP 400 / 422 validation filter detection & evasion ──────────────────

def test_detect_validation_filter_distinguishes_char_filters_from_generic_400_and_waf():
    body_slash = '{"error": "Validation failed: character \'/\' is not allowed in file parameter"}'
    vf = detect_validation_filter(400, body_slash, baseline_status=200)
    assert vf.is_filter is True
    assert "/" in vf.blocked_tokens
    # Host-wide WAF block detector must NOT misclassify a 400 validation error as an edge WAF.
    assert detect_block(400, body_slash).is_block is False

    # Allowlist / missing-field 400s are NOT character filters.
    assert detect_validation_filter(400, '{"error": "Unknown template name"}').is_filter is False
    assert detect_validation_filter(400, '{"error": "Missing required field email"}').is_filter is False

    # Broken baseline (already 400) must not trigger payload filter adaptation.
    assert detect_validation_filter(400, body_slash, baseline_status=400).is_filter is False

    evasions = synthesize_validation_evasions("lfi", "../../../../etc/passwd", vf)
    assert "..\\..\\..\\..\\etc\\passwd" in evasions


@pytest.mark.asyncio
async def test_file_read_agent_solves_lab_template_load_open_and_zero_fp_on_fixed(monkeypatch):
    """Live logic test against `lab_app.template_load` (/open vs /fixed) with LLM mutator OFF."""
    from urllib.parse import parse_qsl, urlsplit

    async def _no_llm(*a, **k):
        return None

    monkeypatch.setattr("dast.agents.file_read_agent.next_payload", _no_llm)

    async def _serve_lab(client, method, url, headers, body):
        parsed = urlsplit(url)
        fields = dict(parse_qsl(parsed.query, keep_blank_values=True))
        status, ctype, text = lab_app.answer(parsed.path, fields, method=method)
        return _resp(status=status, text=text, content_type=ctype)

    open_target = CheckTarget(
        method="GET",
        url="http://127.0.0.1:5055/workflow/open/template-load?file=welcome.txt",
        headers={},
        body=None,
        params=[{"name": "file", "location": "query", "value": "welcome.txt"}],
    )
    fixed_target = CheckTarget(
        method="GET",
        url="http://127.0.0.1:5055/workflow/fixed/template-load?file=welcome.txt",
        headers={},
        body=None,
        params=[{"name": "file", "location": "query", "value": "welcome.txt"}],
    )

    with patch("dast.agents.file_read_agent._send", side_effect=_serve_lab):
        open_agent = FileReadAgent()
        open_findings = await open_agent.run_safe(open_target, MagicMock())

        fixed_agent = FileReadAgent()
        fixed_findings = await fixed_agent.run_safe(fixed_target, MagicMock())

    assert len(open_findings) == 1
    assert open_findings[0].attack_type == "lfi"
    assert open_findings[0].proof_level == 3
    assert "\\" in open_findings[0].payload
    assert any(o.kind == "validation_filter" for o in open_agent.observations)
    assert any(o.kind == "validation_filter_bypass" for o in open_agent.observations)
    # Never poisoned host-wide WAF observations with an app-level 400.
    assert not any(o.kind == "waf_block" for o in open_agent.observations)

    assert fixed_findings == []


@pytest.mark.asyncio
async def test_sqli_agent_adapts_on_400_space_filter_and_passes_defense_to_mutator(monkeypatch):
    mutator_seen: List[tuple[int, str]] = []

    async def _fake_mutator(attack_type, original_payload, parameter, response_status, response_snippet, **kw):
        mutator_seen.append((response_status, response_snippet))
        return MutationResult(action="mutate", payload="1'/**/OR/**/1=1--", rationale="spaces blocked")

    monkeypatch.setattr("dast.agents.sqli_agent.next_payload", _fake_mutator)
    monkeypatch.setattr("dast.agents.sqli_agent.get_filtered_payloads", lambda *a, **k: ["1' OR 1=1--"])

    async def _fake_send(self, target, client, param, value):
        if value == "1":
            return _resp(200, '{"item": 1}')
        if " " in value:
            return _resp(400, '{"error": "Validation failed: spaces are not allowed"}')
        if "/**/" in value:
            return _resp(500, "You have an error in your SQL syntax near '1=1--'")
        return _resp(200, '{"item": 1}')

    target = CheckTarget(
        method="GET",
        url="https://app.test/items?id=1",
        headers={},
        body=None,
        params=[{"name": "id", "location": "query", "value": "1"}],
    )
    agent = SqliAgent()
    with patch.object(SqliAgent, "_send_probe", _fake_send), \
         patch.object(SqliAgent, "_prove_impact", new=AsyncMock(side_effect=lambda t, c, p, f, pl: f)):
        findings = await agent.run_safe(target, MagicMock())

    assert len(findings) == 1
    assert "/**/" in findings[0].payload
    assert any(o.kind == "validation_filter" for o in agent.observations)


@pytest.mark.asyncio
async def test_cmdi_agent_adapts_when_semicolon_rejected_with_422():
    async def _fake_send(self, target, client, param, value):
        if ";" in value:
            return _resp(422, '{"detail": "Illegal character \';\' is not allowed"}')
        if value == "|id":
            return _resp(200, "uid=1000(app) gid=1000(app) groups=1000(app)")
        return _resp(200, "ping ok")

    target = CheckTarget(
        method="POST",
        url="https://app.test/ping",
        headers={"content-type": "application/x-www-form-urlencoded"},
        body="host=127.0.0.1",
        params=[{"name": "host", "location": "body", "value": "127.0.0.1"}],
    )
    agent = CmdiAgent()
    with patch("dast.agents.cmdi_agent._send", new=AsyncMock(return_value=_resp(200, "ping ok"))), \
         patch.object(CmdiAgent, "_send_probe", _fake_send):
        findings = await agent.run_safe(target, MagicMock())

    assert len(findings) == 1
    assert findings[0].payload == "|id"
    assert any(o.kind == "validation_filter" for o in agent.observations)
