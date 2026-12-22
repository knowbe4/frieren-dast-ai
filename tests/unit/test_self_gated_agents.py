"""Self-gated agents must not poison host-wide effectiveness learning.

A "no finding" result is only evidence that an attack class is absent when the
agent actually sent probes. Agents that self-gate — the open-redirect agent on
an endpoint without a redirect-carrying param, the XXE agent on a JSON request,
… — return ``[]`` without a single request. Recording those results as misses
let two irrelevant endpoints mark the class *consistently ineffective* and
suppress it on the one endpoint where it is the real vulnerability (observed:
Juice Shop ``/redirect`` was skipped as safe after two JSON API scans).
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

import dast.agents  # noqa: F401 — production registry
from dast.ai.agent_base import VulnAgent
from dast.ai.coordinator import Coordinator, _should_record_miss
from dast.ai.session_intelligence import SessionIntelligence
from dast.scanners.active_checks import CheckTarget, _send


class _SelfGatedAgent(VulnAgent):
    name = "Self-gated"
    attack_type = "self_gated_test"
    description = ""

    async def run(self, target, client, collaborator=None):
        return []  # no redirect-carrying param → nothing to probe


class _ProbingAgent(VulnAgent):
    name = "Probing"
    attack_type = "probing_test"
    description = ""

    async def run(self, target, client, collaborator=None):
        await _send(client, "GET", target.url, {}, None)
        return []


def _target(**kw):
    return CheckTarget(
        method="GET", url="https://example.com/redirect?to=https://a.test",
        headers={}, body=None,
        params=[{"name": "to", "location": "query", "value": "https://a.test"}],
        **kw,
    )


def _resp():
    m = MagicMock()
    m.status_code = 200
    m.text = "ok"
    m.headers = {"content-type": "text/html"}
    return m


class _Registry:
    def __enter__(self):
        self._original = dict(Coordinator._registry)
        Coordinator._registry.clear()
        return self

    def __exit__(self, *exc):
        Coordinator._registry.clear()
        Coordinator._registry.update(self._original)


# ── probe accounting ──────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_run_safe_counts_real_probe_requests(monkeypatch):
    """active_checks._send attributes each request to the running agent."""
    monkeypatch.setattr("dast.scanners.active_checks._get_probe_delay",
                        AsyncMock(return_value=0))
    transport = httpx.MockTransport(lambda req: httpx.Response(200, text="ok"))
    agent = _ProbingAgent()
    async with httpx.AsyncClient(transport=transport) as client:
        await agent.run_safe(_target(), client)
    assert agent.probe_count == 1


@pytest.mark.asyncio
async def test_run_safe_leaves_self_gated_agent_at_zero_probes():
    agent = _SelfGatedAgent()
    await agent.run_safe(_target(), MagicMock())
    assert agent.probe_count == 0


def test_should_record_miss_requires_probes_or_observations():
    probing = _ProbingAgent()
    probing.probe_count = 3
    assert _should_record_miss(probing) is True

    observed = _SelfGatedAgent()
    observed.observe("waf_block", payload="'", signal="403")
    assert _should_record_miss(observed) is True

    assert _should_record_miss(_SelfGatedAgent()) is False


# ── coordinator write-back ────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_self_gated_agent_is_not_recorded_as_ineffective():
    intel = SessionIntelligence()
    with _Registry():
        Coordinator.register(_SelfGatedAgent)
        with patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)), \
             patch("dast.ai.coordinator._run_blind_canary_probe", new=AsyncMock(return_value=False)), \
             patch("dast.scanners.active_checks._send", new=AsyncMock(return_value=_resp())):
            await Coordinator.run(
                _target(only_attack_types=["self_gated_test"]), MagicMock(),
                use_llm_planner=False, budget_seconds=5.0,
                session_intelligence=intel,
            )

    host_intel = intel.get("example.com")
    assert "self_gated_test" not in host_intel.ineffective_paths
    assert "self_gated_test" not in host_intel.consistently_ineffective_types()


@pytest.mark.asyncio
async def test_probing_agent_miss_is_recorded_as_ineffective():
    intel = SessionIntelligence()
    transport = httpx.MockTransport(lambda req: httpx.Response(200, text="ok"))
    with _Registry():
        Coordinator.register(_ProbingAgent)
        async with httpx.AsyncClient(transport=transport) as client:
            await Coordinator.run(
                _target(only_attack_types=["probing_test"]), client,
                use_llm_planner=False, budget_seconds=5.0,
                session_intelligence=intel,
            )

    host_intel = intel.get("example.com")
    assert "probing_test" in host_intel.ineffective_paths
    assert host_intel.ineffective_paths["probing_test"] == {"/redirect"}


# ── requests the target never answered ────────────────────────────────────

@pytest.mark.asyncio
async def test_agent_without_a_single_answer_did_not_test_its_class(monkeypatch):
    """Its requests all timed out: neither a miss nor a completed, clean run."""
    monkeypatch.setattr("dast.scanners.active_checks._get_probe_delay",
                        AsyncMock(return_value=0))

    def slow(request):
        raise httpx.ReadTimeout("slow", request=request)

    intel = SessionIntelligence()
    target = _target(only_attack_types=["probing_test"])
    with _Registry():
        Coordinator.register(_ProbingAgent)
        async with httpx.AsyncClient(transport=httpx.MockTransport(slow)) as client:
            outcome = await Coordinator.run(
                target, client, use_llm_planner=False, budget_seconds=5.0,
                session_intelligence=intel, return_outcome=True,
            )
    run = next(r for r in outcome.agent_runs if r.attack_type == "probing_test")
    assert "answered none" in run.error
    assert "probing_test" not in (target.attempted_attack_types or [])
    host_intel = intel.get("example.com")
    assert host_intel is None or "probing_test" not in host_intel.ineffective_paths


def test_one_answer_is_enough_to_count_as_tested():
    agent = _ProbingAgent()
    agent.probe_count, agent.unanswered_count = 3, 2
    assert agent.unanswered is False
    assert _should_record_miss(agent) is True
