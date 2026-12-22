"""
Unit tests for Coordinator.run() / _run_inner() — the full per-endpoint
orchestration: budget/timeout, early aborts, baseline check, agent execution,
and red-team validation wiring.

_plan and _run_canary_probe are mocked throughout so no Bedrock/HTTP calls are
made for planning; _send (used by _baseline_check and canary probes) and
red_team.validate are mocked per-test as needed.
"""

from __future__ import annotations

import asyncio

import pytest
from unittest.mock import AsyncMock, MagicMock, patch

# Register the real agents NOW: the coordinator lazily imports dast.agents
# (e.g. jwt_agent during candidate selection), and if that first import happens
# inside a test it re-registers the real XssAgent etc. over the _Registry fakes —
# the file then failed when run on its own, passing in the full suite only
# because another module had already imported the package.
import dast.agents  # noqa: F401
from dast.ai.agent_base import AgentFinding, VulnAgent
from dast.ai.coordinator import Coordinator, _activity_log
from dast.scanners.active_checks import CheckTarget


def _target(url="https://example.com/api", method="GET", params=None, body=None):
    # An on/off parameter: no built-in injection check starts beside the test's own agents.
    return CheckTarget(
        method=method,
        url=url,
        headers={"content-type": "application/json"},
        body=body,
        params=params or [{"name": "active", "location": "query", "value": "1"}],
    )


def _finding(**kw):
    defaults = dict(
        title="Reflected XSS",
        severity="high",
        cwe="CWE-79",
        attack_type="xss",
        evidence="payload reflected",
        payload="<script>",
        parameter="id",
        url="https://example.com/api",
        request_method="GET",
        bypass_validation=False,
        reasoning="",
    )
    defaults.update(kw)
    return AgentFinding(**defaults)


class _Registry:
    """Context manager: swap Coordinator._registry for the duration of a test."""

    def __enter__(self):
        self._original = dict(Coordinator._registry)
        Coordinator._registry.clear()
        return self

    def __exit__(self, *exc):
        Coordinator._registry.clear()
        Coordinator._registry.update(self._original)


def _resp(status=200, text="{}", content_type="application/json"):
    m = MagicMock()
    m.status_code = status
    m.text = text
    m.headers = {"content-type": content_type}
    return m


# ── budget / timeout ─────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_run_returns_empty_and_logs_nothing_when_budget_exceeded():
    class _SlowAgent(VulnAgent):
        name = "Slow"
        attack_type = "_slow_budget_test"
        description = ""
        async def run(self, target, client, collaborator=None):
            await asyncio.sleep(10)
            return []

    _activity_log.clear()
    with _Registry():
        Coordinator.register(_SlowAgent)
        with patch.object(Coordinator, "_plan", new=AsyncMock(return_value=(["_slow_budget_test"], "reason", False))), \
             patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)):
            client = MagicMock()
            result = await Coordinator.run(_target(), client, budget_seconds=0.05)

    assert result == []
    assert len(_activity_log) == 0


@pytest.mark.asyncio
async def test_run_completes_within_explicit_budget():
    class _FastAgent(VulnAgent):
        name = "Fast"
        attack_type = "_fast_budget_test"
        description = ""
        async def run(self, target, client, collaborator=None):
            return []

    _activity_log.clear()
    with _Registry():
        Coordinator.register(_FastAgent)
        with patch.object(Coordinator, "_plan", new=AsyncMock(return_value=(["_fast_budget_test"], "reason", False))), \
             patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)):
            client = MagicMock()
            result = await Coordinator.run(_target(), client, budget_seconds=5.0)

    assert result == []
    assert len(_activity_log) == 1


@pytest.mark.asyncio
async def test_run_preserves_findings_confirmed_before_timeout():
    # Findings validated before the deadline must survive a timeout instead of
    # being discarded (which had marked genuinely-vulnerable endpoints "safe").
    kept = _finding(title="SQL Injection", attack_type="_preserve_test")

    class _NoopAgent(VulnAgent):
        name = "Noop"
        attack_type = "_preserve_test"
        description = ""
        async def run(self, target, client, collaborator=None):
            return []

    async def _fake_inner(target, client, collaborator, use_llm_planner,
                          model_id, confidence_threshold, session_intelligence,
                          probe_diff, collected, replan=False, outcome_sink=None,
                          use_llm_validator=True):
        # Simulate: validation finalised one confirmed finding into the shared
        # collector, then the run stalls (e.g. slow write-back) and times out.
        collected.append(kept)
        await asyncio.sleep(10)
        return collected

    with _Registry():
        Coordinator.register(_NoopAgent)
        with patch.object(Coordinator, "_run_inner", new=_fake_inner):
            result = await Coordinator.run(_target(), MagicMock(), budget_seconds=0.05)

    assert len(result) == 1
    assert result[0].title == "SQL Injection"


@pytest.mark.asyncio
async def test_run_streams_fast_agent_finding_while_slow_agent_blocks():
    # Each agent's confirmed findings are published as soon as that agent
    # finishes, so a slow agent (e.g. time-based SQLi) blocking past the budget
    # must not discard a fast agent's already-confirmed finding. Under the old
    # batch gather() this returned [] because nothing was published until every
    # agent completed.
    fast_finding = _finding(title="Reflected XSS", attack_type="_stream_fast_test")

    class _FastHitAgent(VulnAgent):
        name = "FastHit"
        attack_type = "_stream_fast_test"
        description = ""
        async def run(self, target, client, collaborator=None):
            return [fast_finding]

    class _SlowAgent(VulnAgent):
        name = "SlowBlocker"
        attack_type = "_stream_slow_test"
        description = ""
        async def run(self, target, client, collaborator=None):
            await asyncio.sleep(10)
            return []

    _activity_log.clear()
    validate_mock = AsyncMock(return_value=(True, 0.9, "confirmed by LLM"))
    with _Registry():
        Coordinator.register(_FastHitAgent)
        Coordinator.register(_SlowAgent)
        with patch.object(Coordinator, "_plan", new=AsyncMock(
                return_value=(["_stream_fast_test", "_stream_slow_test"], "reason", False))), \
             patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)), \
             patch("dast.ai.red_team.validate", new=validate_mock):
            client = MagicMock()
            result = await Coordinator.run(_target(), client, budget_seconds=0.5)

    assert len(result) == 1
    assert result[0].title == "Reflected XSS"


def _fake_agent(kind, events, work):
    class _Agent(VulnAgent):
        name = kind
        attack_type = kind
        description = ""
        async def run(self, target, client, collaborator=None):
            self.probe_count = 1
            events.append(f"{kind} start")
            await asyncio.sleep(work)
            events.append(f"{kind} end")
            return []
    return _Agent


async def _run_agents(target, budget_seconds, **work):
    events = []
    with _Registry():
        for kind, seconds in work.items():
            Coordinator.register(_fake_agent(kind, events, seconds))
        with patch.object(Coordinator, "_plan", new=AsyncMock(return_value=(list(work), "reason", False))), \
             patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)):
            await Coordinator.run(target, MagicMock(), budget_seconds=budget_seconds)
    return events


@pytest.mark.asyncio
async def test_agents_with_many_requests_wait_for_the_short_ones_only():
    events = await _run_agents(_target(), 5, xpath=0, ldap=0, sqli=0.3, cors=0.05)
    assert events.index("cors end") < min(events.index("xpath start"), events.index("ldap start"))
    assert events.index("ldap end") < events.index("sqli end")
    assert await _run_agents(_target(), 5, xpath=0) == ["xpath start", "xpath end"]


@pytest.mark.asyncio
async def test_agent_cut_off_before_its_first_request_is_not_reported_as_tested():
    target = _target()
    assert await _run_agents(target, 0.5, xpath=0, cors=10) == ["cors start"]
    assert target.attempted_attack_types == ["cors"]


# ── early aborts ─────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_run_aborts_early_on_auth_endpoint_without_calling_planner():
    class _AnyAgent(VulnAgent):
        name = "Any"
        attack_type = "_auth_abort_test"
        description = ""
        async def run(self, target, client, collaborator=None):
            return []

    _activity_log.clear()
    plan_mock = AsyncMock(return_value=(["_auth_abort_test"], "should not be called", False))
    with _Registry():
        Coordinator.register(_AnyAgent)
        with patch.object(Coordinator, "_plan", new=plan_mock):
            client = MagicMock()
            result = await Coordinator.run(
                _target(url="https://example.com/oauth/callback"), client, budget_seconds=5.0,
            )

    assert result == []
    plan_mock.assert_not_called()
    assert len(_activity_log) == 1
    assert "auth" in _activity_log[0]["plan_reason"].lower()


@pytest.mark.asyncio
async def test_run_aborts_early_when_all_params_are_auth_tokens():
    class _AnyAgent(VulnAgent):
        name = "Any"
        attack_type = "_token_abort_test"
        description = ""
        async def run(self, target, client, collaborator=None):
            return []

    _activity_log.clear()
    plan_mock = AsyncMock(return_value=(["_token_abort_test"], "should not be called", False))
    target = _target(params=[{"name": "nonce", "location": "query", "value": "abc"}])
    with _Registry():
        Coordinator.register(_AnyAgent)
        with patch.object(Coordinator, "_plan", new=plan_mock):
            client = MagicMock()
            result = await Coordinator.run(target, client, budget_seconds=5.0)

    assert result == []
    plan_mock.assert_not_called()
    assert len(_activity_log) == 1
    assert "auth" in _activity_log[0]["plan_reason"].lower()


# ── baseline check abort ─────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_run_aborts_when_baseline_returns_404():
    class _AnyAgent(VulnAgent):
        name = "Any"
        attack_type = "_baseline_404_test"
        description = ""
        async def run(self, target, client, collaborator=None):
            return []

    async def fake_send(client, method, url, headers, body):
        return _resp(status=404, text="not found", content_type="text/plain")

    _activity_log.clear()
    plan_mock = AsyncMock(return_value=(["_baseline_404_test"], "should not be called", False))
    with _Registry():
        Coordinator.register(_AnyAgent)
        with patch.object(Coordinator, "_plan", new=plan_mock), \
             patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)), \
             patch("dast.scanners.active_checks._send", new=AsyncMock(side_effect=fake_send)):
            client = MagicMock()
            result = await Coordinator.run(_target(), client, budget_seconds=5.0)

    assert result == []
    plan_mock.assert_not_called()
    assert len(_activity_log) == 1
    assert "404" in _activity_log[0]["plan_reason"]


@pytest.mark.asyncio
async def test_run_runs_baseline_probe_even_without_params_or_body():
    # The baseline runs for any scannable method, not only injectable ones: it is
    # the only place an auth wall (401/403) or structural dead-end (404) on a
    # no-param GET is detected. A clean 200 does not abort and does not call the LLM.
    class _AnyAgent(VulnAgent):
        name = "Any"
        attack_type = "_no_params_test"
        description = ""
        async def run(self, target, client, collaborator=None):
            return []

    _activity_log.clear()
    send_mock = AsyncMock(return_value=_resp())
    target = CheckTarget(
        method="GET", url="https://example.com/health",
        headers={}, body=None, params=[],
    )
    with _Registry():
        Coordinator.register(_AnyAgent)
        with patch.object(Coordinator, "_plan", new=AsyncMock(return_value=([], "nothing to do", False))), \
             patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)), \
             patch("dast.scanners.active_checks._send", new=send_mock):
            client = MagicMock()
            await Coordinator.run(target, client, budget_seconds=5.0)

    send_mock.assert_called()  # baseline ran despite no params/body


@pytest.mark.asyncio
async def test_run_no_param_get_detects_auth_wall_via_baseline():
    # Regression guard for the fixed edge: a protected no-param GET (401) must be
    # recognized as an auth wall -> run auth_bypass only + signal needs=auth-refresh,
    # instead of silently skipping the baseline and flooding the endpoint.
    class _AuthBypassAgent(VulnAgent):
        name = "AuthBypass"
        attack_type = "auth_bypass"
        description = ""
        async def run(self, target, client, collaborator=None):
            return []

    send_mock = AsyncMock(return_value=_resp(
        status=401, text='{"message":"Missing authorization token"}'))
    target = CheckTarget(
        method="GET", url="https://example.com/protected",
        headers={}, body=None, params=[],
    )
    with _Registry():
        Coordinator.register(_AuthBypassAgent)
        with patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)), \
             patch("dast.scanners.active_checks._send", new=send_mock):
            out = await Coordinator.run(target, MagicMock(), use_llm_planner=False,
                                        budget_seconds=5.0, return_outcome=True)

    send_mock.assert_called()  # baseline ran despite no params
    assert "auth-refresh" in out.needs
    assert out.agents_ran == ["auth_bypass"]


# ── structural-error short-circuit via session intelligence ──────────────

@pytest.mark.asyncio
async def test_run_skips_when_session_intelligence_has_known_structural_error():
    class _AnyAgent(VulnAgent):
        name = "Any"
        attack_type = "_structural_skip_test"
        description = ""
        async def run(self, target, client, collaborator=None):
            return []

    host_intel = MagicMock()
    host_intel.to_planner_hint.return_value = ""
    host_intel.has_structural_error_for.return_value = "404 previously seen"
    session_intelligence = MagicMock()
    session_intelligence.get.return_value = host_intel

    _activity_log.clear()
    plan_mock = AsyncMock(return_value=(["_structural_skip_test"], "should not be called", False))
    send_mock = AsyncMock(return_value=_resp())
    with _Registry():
        Coordinator.register(_AnyAgent)
        with patch.object(Coordinator, "_plan", new=plan_mock), \
             patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)), \
             patch("dast.scanners.active_checks._send", new=send_mock):
            client = MagicMock()
            result = await Coordinator.run(
                _target(), client, session_intelligence=session_intelligence, budget_seconds=5.0,
            )

    assert result == []
    plan_mock.assert_not_called()
    send_mock.assert_not_called()


# ── full happy path: agents run, red-team validates ───────────────────────

@pytest.mark.asyncio
async def test_run_confirms_finding_via_red_team_validate():
    finding = _finding(bypass_validation=False, attack_type="_e2e_confirm_test")

    class _HitAgent(VulnAgent):
        name = "Hit"
        attack_type = "_e2e_confirm_test"
        description = ""
        async def run(self, target, client, collaborator=None):
            return [finding]

    _activity_log.clear()
    validate_mock = AsyncMock(return_value=(True, 0.9, "confirmed by LLM"))
    with _Registry():
        Coordinator.register(_HitAgent)
        with patch.object(Coordinator, "_plan", new=AsyncMock(return_value=(["_e2e_confirm_test"], "reason", False))), \
             patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)), \
             patch("dast.ai.red_team.validate", new=validate_mock):
            client = MagicMock()
            result = await Coordinator.run(_target(), client, budget_seconds=5.0)

    assert len(result) == 1
    assert result[0].title == "Reflected XSS"
    validate_mock.assert_awaited_once()


@pytest.mark.asyncio
async def test_run_discards_finding_when_red_team_rejects():
    finding = _finding(bypass_validation=False, attack_type="_e2e_reject_test")

    class _HitAgent(VulnAgent):
        name = "Hit"
        attack_type = "_e2e_reject_test"
        description = ""
        async def run(self, target, client, collaborator=None):
            return [finding]

    _activity_log.clear()
    validate_mock = AsyncMock(return_value=(False, 0.1, "rejected"))
    with _Registry():
        Coordinator.register(_HitAgent)
        with patch.object(Coordinator, "_plan", new=AsyncMock(return_value=(["_e2e_reject_test"], "reason", False))), \
             patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)), \
             patch("dast.ai.red_team.validate", new=validate_mock):
            client = MagicMock()
            result = await Coordinator.run(_target(), client, budget_seconds=5.0)

    assert result == []


@pytest.mark.asyncio
async def test_run_keeps_bypass_validation_finding_without_calling_red_team():
    finding = _finding(bypass_validation=True, attack_type="_e2e_bypass_test")

    class _HitAgent(VulnAgent):
        name = "Hit"
        attack_type = "_e2e_bypass_test"
        description = ""
        async def run(self, target, client, collaborator=None):
            return [finding]

    _activity_log.clear()
    validate_mock = AsyncMock(return_value=(True, 0.9, "should not be called"))
    with _Registry():
        Coordinator.register(_HitAgent)
        with patch.object(Coordinator, "_plan", new=AsyncMock(return_value=(["_e2e_bypass_test"], "reason", False))), \
             patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)), \
             patch("dast.ai.red_team.validate", new=validate_mock):
            client = MagicMock()
            result = await Coordinator.run(_target(), client, budget_seconds=5.0)

    assert len(result) == 1
    validate_mock.assert_not_awaited()


@pytest.mark.asyncio
async def test_run_validation_exception_does_not_confirm_finding():
    finding = _finding(bypass_validation=False, attack_type="_e2e_error_test")

    class _HitAgent(VulnAgent):
        name = "Hit"
        attack_type = "_e2e_error_test"
        description = ""
        async def run(self, target, client, collaborator=None):
            return [finding]

    _activity_log.clear()
    validate_mock = AsyncMock(side_effect=RuntimeError("bedrock down"))
    with _Registry():
        Coordinator.register(_HitAgent)
        with patch.object(Coordinator, "_plan", new=AsyncMock(return_value=(["_e2e_error_test"], "reason", False))), \
             patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)), \
             patch("dast.ai.red_team.validate", new=validate_mock):
            client = MagicMock()
            result = await Coordinator.run(_target(), client, budget_seconds=5.0)

    assert result == []


@pytest.mark.asyncio
async def test_run_returns_held_finding_flagged_needs_review():
    # When the validator holds a finding for review (AI offline/errored but
    # pattern-plausible), it is NOT confirmed but IS returned, flagged so the
    # runner can serialize it as unconfirmed and separate from confirmed vulns.
    finding = _finding(bypass_validation=False, attack_type="_e2e_hold_test")

    class _HitAgent(VulnAgent):
        name = "Hit"
        attack_type = "_e2e_hold_test"
        description = ""
        async def run(self, target, client, collaborator=None):
            return [finding]

    async def _hold(f, *a, **k):
        f.needs_review = True
        return (False, 0.8, "AI unavailable — held for review (not AI-confirmed)")

    _activity_log.clear()
    with _Registry():
        Coordinator.register(_HitAgent)
        with patch.object(Coordinator, "_plan", new=AsyncMock(return_value=(["_e2e_hold_test"], "reason", False))), \
             patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)), \
             patch("dast.ai.red_team.validate", new=_hold):
            client = MagicMock()
            result = await Coordinator.run(_target(), client, budget_seconds=5.0)

    assert len(result) == 1
    assert result[0].needs_review is True
    assert result[0].confirmed is True  # agent-level default; runner reads needs_review

    # The held finding must NOT be logged as a confirmed outcome.
    entry = _activity_log[0]
    outcome = next(o for o in entry["outcomes"] if o["finding_title"] == "Reflected XSS")
    assert outcome["confirmed"] is False


# ── deterministic CSRF selection on state-changing endpoints ───────────────

@pytest.mark.asyncio
async def test_run_forces_csrf_agent_when_planner_drops_it_on_post():
    # The fast planner model sometimes omits csrf from a state-changing endpoint
    # (the DVWA /exec/ false negative). CSRF is a deterministic protocol property
    # and the CsrfAgent self-gates hard, so the coordinator must run it anyway on
    # any POST/PUT/PATCH/DELETE candidate — never leaving it to the planner.
    ran: dict = {"csrf": False}

    class _CsrfAgent(VulnAgent):
        name = "CSRF"
        attack_type = "csrf"
        description = ""
        async def run(self, target, client, collaborator=None):
            ran["csrf"] = True
            return []

    _activity_log.clear()
    with _Registry():
        Coordinator.register(_CsrfAgent)
        # Planner drops everything (returns no selected types).
        with patch.object(Coordinator, "_plan", new=AsyncMock(return_value=([], "planner dropped all", False))), \
             patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)), \
             patch("dast.scanners.active_checks._send", new=AsyncMock(return_value=_resp())):
            client = MagicMock()
            target = _target(method="POST", body="{\"cmd\": \"x\"}",
                             params=[{"name": "cmd", "location": "body", "value": "x"}])
            await Coordinator.run(target, client, budget_seconds=5.0)

    assert ran["csrf"] is True
    assert len(_activity_log) == 1
    assert "csrf" in _activity_log[0]["agents_selected"]


@pytest.mark.asyncio
@pytest.mark.parametrize("only,value,expected", [
    (None, "abc", {"xss", "nosql", "sqli"}), (["xss"], "abc", {"xss"}),
    (None, "https://shop.test/a", {"xss", "nosql", "open_redirect"})])
async def test_planner_does_not_drop_what_a_canary_cannot_rule_out(only, value, expected):
    name = "id" if value == "abc" else "redirect"
    target = _target(method="PATCH", body=f'{{"{name}": "{value}"}}',
                     params=[{"name": name, "location": "body", "value": value}])
    target.only_attack_types = only
    events = []
    with _Registry():
        for kind in ("xss", "nosql", "sqli", "ssti", "open_redirect"):
            Coordinator.register(_fake_agent(kind, events, 0))
        with patch.object(Coordinator, "_plan", new=AsyncMock(return_value=(["xss"], "reason", False))), \
             patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)):
            await Coordinator.run(target, MagicMock(), budget_seconds=5)
    assert {e.split()[0] for e in events} == expected


@pytest.mark.asyncio
async def test_run_does_not_force_csrf_on_get_endpoint():
    # csrf is only a candidate for state-changing methods; a GET must not run it.
    ran: dict = {"csrf": False}

    class _CsrfAgent(VulnAgent):
        name = "CSRF"
        attack_type = "csrf"
        description = ""
        async def run(self, target, client, collaborator=None):
            ran["csrf"] = True
            return []

    class _XssAgent(VulnAgent):
        name = "XSS"
        attack_type = "xss"
        description = ""
        async def run(self, target, client, collaborator=None):
            return []

    _activity_log.clear()
    with _Registry():
        Coordinator.register(_CsrfAgent)
        Coordinator.register(_XssAgent)
        with patch.object(Coordinator, "_plan", new=AsyncMock(return_value=(["xss"], "reflected", False))), \
             patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)), \
             patch("dast.scanners.active_checks._send", new=AsyncMock(return_value=_resp())):
            client = MagicMock()
            await Coordinator.run(_target(method="GET"), client, budget_seconds=5.0)

    assert ran["csrf"] is False


# ── adaptive budget ────────────────────────────────────────────────────────

class TestAdaptiveBudget:
    def test_rich_target_with_effective_types_gets_180s(self):
        host_intel = MagicMock()
        host_intel.effective_attack_types = {"sqli"}
        host_intel.ineffective_attack_types = set()
        host_intel.confirmed_vulns = {}
        assert Coordinator._adaptive_budget(_target(), host_intel) == 180.0

    def test_all_types_ineffective_deprioritized_but_not_starved(self):
        # Host-level "ineffective" is a mild deprioritization (below the 150s
        # normal ceiling), NOT a starve: the one endpoint actually vulnerable to a
        # blind/time-based type inherits the host penalty, so 45s used to time out
        # a real command injection before its SLEEP probes could confirm.
        host_intel = MagicMock()
        host_intel.effective_attack_types = set()
        host_intel.ineffective_attack_types = {"sqli"}
        host_intel.confirmed_vulns = {}
        assert Coordinator._adaptive_budget(_target(), host_intel) == 120.0

    def test_many_params_scales_and_caps_at_180s(self):
        params = [{"name": f"p{i}", "location": "query", "value": "1"} for i in range(30)]
        assert Coordinator._adaptive_budget(_target(params=params), None) == 180.0

    def test_simple_get_no_intel_gets_full_budget(self):
        # The per-endpoint budget is a CEILING, not a floor: a clean endpoint
        # returns as soon as its agents finish, so a generous ceiling only helps
        # endpoints that are slow to CONFIRM (the injectable ones). 45s then 75s
        # were both too tight for time-based blind probes under load, so a real
        # injection could be forfeited to timeout.
        target = _target(method="GET", params=[{"name": "q", "location": "query", "value": "x"}])
        assert Coordinator._adaptive_budget(target, None) == 150.0

    def test_normal_endpoint_gets_full_budget(self):
        params = [{"name": f"p{i}", "location": "query", "value": "1"} for i in range(5)]
        target = _target(method="POST", params=params)
        assert Coordinator._adaptive_budget(target, None) == 150.0


class TestEffectiveBudget:
    def test_cloud_provider_keeps_adaptive_budget(self, monkeypatch):
        from dast.ai import bedrock_client
        monkeypatch.setattr(bedrock_client, "is_local_provider", lambda: False)
        assert Coordinator._effective_budget(_target(), None) == 150.0

    def test_local_provider_stretches_budget_up_to_operator_ceiling(self, monkeypatch):
        # A local model needs far longer per call; 150s * 4 = 600s, within 900s.
        from dast.ai import bedrock_client
        monkeypatch.setattr(bedrock_client, "is_local_provider", lambda: True)
        assert Coordinator._effective_budget(_target(), None, budget_ceiling=900.0) == 600.0

    def test_local_provider_still_capped_by_default_ceiling(self, monkeypatch):
        from dast.ai import bedrock_client
        monkeypatch.setattr(bedrock_client, "is_local_provider", lambda: True)
        assert Coordinator._effective_budget(_target(), None) == Coordinator.SCAN_BUDGET_SECONDS

    def test_operator_ceiling_caps_the_adaptive_budget(self, monkeypatch):
        # The "Scan Budget per Endpoint" setting is a hard ceiling for every scan.
        from dast.ai import bedrock_client
        monkeypatch.setattr(bedrock_client, "is_local_provider", lambda: False)
        assert Coordinator._effective_budget(_target(), None, budget_ceiling=60.0) == 60.0


# ── budget timeout keeps confirmed findings ───────────────────────────────

@pytest.mark.asyncio
async def test_budget_timeout_keeps_deterministic_findings_from_finished_agents():
    fast_finding = _finding(bypass_validation=True, attack_type="_timeout_fast")

    class _FastAgent(VulnAgent):
        name = "Fast"
        attack_type = "_timeout_fast"
        description = ""
        async def run(self, target, client, collaborator=None):
            return [fast_finding]

    class _SlowAgent(VulnAgent):
        name = "Slow"
        attack_type = "_timeout_slow"
        description = ""
        async def run(self, target, client, collaborator=None):
            await asyncio.sleep(10)
            return []

    _activity_log.clear()
    with _Registry():
        Coordinator.register(_FastAgent)
        Coordinator.register(_SlowAgent)
        with patch.object(Coordinator, "_plan", new=AsyncMock(
                return_value=(["_timeout_fast", "_timeout_slow"], "reason", False))), \
             patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)):
            result = await Coordinator.run(_target(), MagicMock(), budget_seconds=0.5)

    assert result == [fast_finding]


# ── within-target replan (Phase B feedback loop) ─────────────────────────────

@pytest.mark.asyncio
async def test_replan_runs_followup_agent_after_confirmed_injection():
    """A confirmed sqli triggers a follow-up pass that runs the implied adjacent
    class (ssti) on the same target, even though the planner only selected sqli."""
    sqli_finding = _finding(title="SQLi", attack_type="sqli", bypass_validation=True)
    ssti_finding = _finding(title="SSTI", attack_type="ssti", bypass_validation=True)
    ran = []

    class _SqliAgent(VulnAgent):
        name = "SQLi"; attack_type = "sqli"; description = ""
        async def run(self, target, client, collaborator=None):
            ran.append("sqli"); return [sqli_finding]

    class _SstiAgent(VulnAgent):
        name = "SSTI"; attack_type = "ssti"; description = ""
        async def run(self, target, client, collaborator=None):
            ran.append("ssti"); return [ssti_finding]

    _activity_log.clear()
    with _Registry():
        Coordinator.register(_SqliAgent)
        Coordinator.register(_SstiAgent)
        with patch.object(Coordinator, "_plan", new=AsyncMock(return_value=(["sqli"], "reason", False))), \
             patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)):
            client = MagicMock()
            result = await Coordinator.run(_target(), client, budget_seconds=5.0, replan=True)

    assert "ssti" in ran, "follow-up agent should run on confirmed injection"
    assert {f.title for f in result} == {"SQLi", "SSTI"}


@pytest.mark.asyncio
async def test_replan_off_by_default_skips_followup():
    sqli_finding = _finding(title="SQLi", attack_type="sqli", bypass_validation=True)
    ran = []

    class _SqliAgent(VulnAgent):
        name = "SQLi"; attack_type = "sqli"; description = ""
        async def run(self, target, client, collaborator=None):
            ran.append("sqli"); return [sqli_finding]

    class _SstiAgent(VulnAgent):
        name = "SSTI"; attack_type = "ssti"; description = ""
        async def run(self, target, client, collaborator=None):
            ran.append("ssti"); return []

    _activity_log.clear()
    with _Registry():
        Coordinator.register(_SqliAgent)
        Coordinator.register(_SstiAgent)
        with patch.object(Coordinator, "_plan", new=AsyncMock(return_value=(["sqli"], "reason", False))), \
             patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)):
            result = await Coordinator.run(_target(), MagicMock(), budget_seconds=5.0)  # replan defaults False

    assert ran == ["sqli"], "no follow-up pass when replan is off"
    assert {f.title for f in result} == {"SQLi"}


# ── Phase 3: structured ScanOutcome (return_outcome=True) ──────────────────

from dast.ai.coordinator import ScanOutcome, _AUTH_WALL_REASON_PREFIX  # noqa: E402


@pytest.mark.asyncio
async def test_run_outcome_empty_registry_returns_scanoutcome():
    with _Registry():  # cleared registry
        out = await Coordinator.run(_target(), MagicMock(), return_outcome=True)
    assert isinstance(out, ScanOutcome)
    assert out.blockers == ["no_registry"] and out.findings == []


@pytest.mark.asyncio
async def test_run_outcome_blocker_auth_endpoint():
    class _AnyAgent(VulnAgent):
        name = "Any"; attack_type = "_o_auth_ep"; description = ""
        async def run(self, target, client, collaborator=None):
            return []
    with _Registry():
        Coordinator.register(_AnyAgent)
        out = await Coordinator.run(
            _target(url="https://example.com/oauth/callback"), MagicMock(),
            budget_seconds=5.0, return_outcome=True)
    assert isinstance(out, ScanOutcome)
    assert "auth_endpoint" in out.blockers and out.findings == []


@pytest.mark.asyncio
async def test_run_outcome_blocker_all_auth_tokens():
    class _AnyAgent(VulnAgent):
        name = "Any"; attack_type = "_o_tok"; description = ""
        async def run(self, target, client, collaborator=None):
            return []
    target = _target(params=[{"name": "nonce", "location": "query", "value": "abc"}])
    with _Registry():
        Coordinator.register(_AnyAgent)
        out = await Coordinator.run(target, MagicMock(), budget_seconds=5.0, return_outcome=True)
    assert "all_auth_tokens" in out.blockers


@pytest.mark.asyncio
async def test_run_outcome_populated_on_success():
    class _HitAgent(VulnAgent):
        name = "Hit"; attack_type = "xss"; description = ""
        async def run(self, target, client, collaborator=None):
            self.observe("waf_bypass", payload="<x>", signal="200 reflected")
            return [_finding(attack_type="xss", bypass_validation=True)]

    plan_mock = AsyncMock(return_value=(["xss"], "selected xss", False))
    with _Registry():
        Coordinator.register(_HitAgent)
        with patch.object(Coordinator, "_plan", new=plan_mock), \
             patch.object(Coordinator, "_baseline_check", new=AsyncMock(return_value=(None, ""))), \
             patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)):
            out = await Coordinator.run(_target(), MagicMock(), budget_seconds=5.0,
                                        return_outcome=True)
    assert isinstance(out, ScanOutcome)
    assert len(out.findings) == 1 and out.findings[0].attack_type == "xss"
    assert out.agents_ran == ["xss"]
    assert any(o.kind == "waf_bypass" for o in out.observations)


@pytest.mark.asyncio
async def test_run_outcome_auth_wall_sets_needs_auth_refresh():
    class _AuthBypassAgent(VulnAgent):
        name = "AuthBypass"; attack_type = "auth_bypass"; description = ""
        async def run(self, target, client, collaborator=None):
            return []

    with _Registry():
        Coordinator.register(_AuthBypassAgent)
        with patch.object(Coordinator, "_baseline_check",
                          new=AsyncMock(return_value=(f"{_AUTH_WALL_REASON_PREFIX} 401 login", ""))), \
             patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)):
            out = await Coordinator.run(_target(method="POST", body="{}"), MagicMock(),
                                        budget_seconds=5.0, return_outcome=True)
    assert "auth-refresh" in out.needs


@pytest.mark.asyncio
async def test_run_outcome_timeout_marks_budget_blocker():
    kept = _finding(title="SQL Injection", attack_type="sqli")

    class _NoopAgent(VulnAgent):
        name = "Noop"; attack_type = "sqli"; description = ""
        async def run(self, target, client, collaborator=None):
            return []

    async def _slow_inner(target, client, collaborator, use_llm_planner,
                          model_id, confidence_threshold, session_intelligence,
                          probe_diff, collected, replan=False, outcome_sink=None,
                          use_llm_validator=True):
        collected.append(kept)
        await asyncio.sleep(10)
        return collected

    with _Registry():
        Coordinator.register(_NoopAgent)
        with patch.object(Coordinator, "_run_inner", new=_slow_inner):
            out = await Coordinator.run(_target(), MagicMock(), budget_seconds=0.05,
                                        return_outcome=True)
    assert isinstance(out, ScanOutcome)
    assert "budget_timeout" in out.blockers and len(out.findings) == 1


# ── Phase 3: targeted dispatch (only_attack_types bypasses the planner) ────

@pytest.mark.asyncio
async def test_targeted_dispatch_bypasses_planner():
    class _XssAgent(VulnAgent):
        name = "X"; attack_type = "xss"; description = ""
        async def run(self, target, client, collaborator=None):
            return []

    class _SqliAgent(VulnAgent):
        name = "S"; attack_type = "sqli"; description = ""
        async def run(self, target, client, collaborator=None):
            return []

    plan_mock = AsyncMock(return_value=(["sqli"], "planner would pick sqli", False))
    target = _target()
    target.only_attack_types = ["xss"]
    with _Registry():
        Coordinator.register(_XssAgent)
        Coordinator.register(_SqliAgent)
        with patch.object(Coordinator, "_plan", new=plan_mock), \
             patch.object(Coordinator, "_baseline_check", new=AsyncMock(return_value=(None, ""))), \
             patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)):
            out = await Coordinator.run(target, MagicMock(), budget_seconds=5.0,
                                        return_outcome=True)
    plan_mock.assert_not_called()                 # planner bypassed
    assert out.agents_ran == ["xss"]              # exactly the restricted set (no sqli, no csrf)


@pytest.mark.asyncio
async def test_targeted_dispatch_invalid_set_falls_through_to_planner():
    class _SqliAgent(VulnAgent):
        name = "S"; attack_type = "sqli"; description = ""
        async def run(self, target, client, collaborator=None):
            return []

    plan_mock = AsyncMock(return_value=(["sqli"], "planner picked sqli", False))
    target = _target()
    target.only_attack_types = ["not_a_registered_type"]   # none registered -> fall through
    with _Registry():
        Coordinator.register(_SqliAgent)
        with patch.object(Coordinator, "_plan", new=plan_mock), \
             patch.object(Coordinator, "_baseline_check", new=AsyncMock(return_value=(None, ""))), \
             patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)):
            out = await Coordinator.run(target, MagicMock(), budget_seconds=5.0,
                                        return_outcome=True)
    plan_mock.assert_called_once()                # fell through to the planner
    assert out.agents_ran == ["sqli"]


# ── baseline interpreter error is a dispatch signal, not a finding ─────────

@pytest.mark.asyncio
async def test_baseline_error_signature_becomes_dispatch_signal():
    """The original response already showing a database error is the strongest
    injection hint. The old canary gate treated "pattern present in baseline" as
    "no signal", so the planner skipped the injection agents on the endpoint most
    likely to be injectable (A8). It must reach the planner as a signal + note."""
    captured = {}

    async def fake_plan(target, model_id=None, session_intel_hint=None,
                        canary_summary="", signal_attack_types=None, candidate_types=None,
                        baseline_response="", coverage_summary=""):
        captured["signal"] = list(signal_attack_types or [])
        captured["summary"] = canary_summary
        return [], "reason", False

    class _DummyAgent(VulnAgent):
        name = "Dummy"; attack_type = "dummy_test"; description = ""
        async def run(self, target, client, collaborator=None):
            return []

    # A non-boolean numeric id classifies as numeric_id → sqli is a candidate
    # (the value "1" would classify as boolean and only pollute prototype).
    target = _target(params=[{"name": "id", "location": "query", "value": "12345"}])
    with _Registry():
        Coordinator.register(_DummyAgent)
        with patch.object(Coordinator, "_plan", new=fake_plan), \
             patch.object(Coordinator, "_fetch_canary_baseline",
                          new=AsyncMock(return_value="Warning: mysql_fetch_array(): SQL syntax error")), \
             patch.object(Coordinator, "_baseline_check", new=AsyncMock(return_value=(None, ""))), \
             patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)):
            await Coordinator.run(target, MagicMock(), use_llm_planner=True,
                                  budget_seconds=5.0)

    assert "sqli" in captured["signal"]
    assert "sqli: no signal" not in captured["summary"]
    assert "already contains" in captured["summary"]
    assert "baseline error alone is not a finding" in captured["summary"]


@pytest.mark.asyncio
async def test_baseline_template_error_signature_becomes_ssti_dispatch_signal():
    """A template-engine error already in the baseline must generate an ssti
    dispatch signal (not rely on the arithmetic canary product 79032091)."""
    captured = {}

    async def fake_plan(target, model_id=None, session_intel_hint=None,
                        canary_summary="", signal_attack_types=None, candidate_types=None,
                        baseline_response="", coverage_summary=""):
        captured["signal"] = list(signal_attack_types or [])
        captured["summary"] = canary_summary
        return [], "reason", False

    class _DummyAgent(VulnAgent):
        name = "Dummy"; attack_type = "dummy_test"; description = ""
        async def run(self, target, client, collaborator=None):
            return []

    target = _target(params=[{"name": "name", "location": "query", "value": "alice"}])
    with _Registry():
        Coordinator.register(_DummyAgent)
        with patch.object(Coordinator, "_plan", new=fake_plan), \
             patch.object(Coordinator, "_fetch_canary_baseline",
                          new=AsyncMock(return_value="jinja2.exceptions.TemplateSyntaxError: unexpected end of template")), \
             patch.object(Coordinator, "_baseline_check", new=AsyncMock(return_value=(None, ""))), \
             patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)):
            await Coordinator.run(target, MagicMock(), use_llm_planner=True,
                                  budget_seconds=5.0)

    assert "ssti" in captured["signal"]
    assert "ssti: no signal" not in captured["summary"]
    assert "ssti" in captured["summary"]


@pytest.mark.asyncio
async def test_agent_flagged_review_finding_survives_judge_rejection(monkeypatch):
    # The host-header agent emits CDN-artifact callbacks as needs_review=True
    # (confirmed=False). When the real red-team judge rejects it, the finding
    # must still land in the coordinator's held-for-review bucket instead of
    # being silently dropped.
    from dast.ai import bedrock_client

    finding = _finding(
        title="Host Header OOB Callback (possible CDN artifact)",
        attack_type="_e2e_review_keep_test", cwe="CWE-918",
        parameter="X-Forwarded-Host", payload="marker.oob.example",
        confirmed=False, needs_review=True, confidence=0.3,
    )

    class _HitAgent(VulnAgent):
        name = "Hit"
        attack_type = "_e2e_review_keep_test"
        description = ""
        async def run(self, target, client, collaborator=None):
            return [finding]

    monkeypatch.setattr(bedrock_client, "is_ai_available", lambda: True)
    monkeypatch.setattr(bedrock_client, "invoke_json", lambda *a, **k: {
        "judge_answers": {
            "payload_reached_sink": True,
            "response_context_allows_impact": False,
            "differs_from_clean_or_safe_behavior": True,
            "no_visible_mitigation": True,
            "concrete_impact_evidenced": False,
            "ambiguous_evidence": False,
        },
        "confirmed": False,
        "confidence": 0.2,
        "exploit_scenario": "",
        "reasoning": "callback likely from the CDN edge",
    })

    _activity_log.clear()
    with _Registry():
        Coordinator.register(_HitAgent)
        with patch.object(Coordinator, "_plan", new=AsyncMock(return_value=(["_e2e_review_keep_test"], "reason", False))), \
             patch("dast.ai.coordinator._run_canary_probe", new=AsyncMock(return_value=False)):
            client = MagicMock()
            result = await Coordinator.run(_target(), client, budget_seconds=5.0)

    assert len(result) == 1
    assert result[0] is finding
    assert result[0].needs_review is True


@pytest.mark.asyncio
@pytest.mark.parametrize("blocked", [True, False])
async def test_planner_says_when_the_model_refused(blocked):
    from dast.ai.bedrock_client import AiContentBlockedError
    error = AiContentBlockedError("refused") if blocked else RuntimeError("down")
    with patch("dast.ai.bedrock_client.invoke_json", side_effect=error):
        _, reason, _ = await Coordinator._plan(_target(), model_id="m", candidate_types=["sqli"])
    assert ("refused this request" in reason) is blocked
