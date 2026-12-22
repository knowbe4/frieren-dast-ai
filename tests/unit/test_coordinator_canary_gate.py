"""The pre-dispatch canary pass runs only when a planner can act on its signals.

Without the LLM planner every candidate type is dispatched anyway (signals only
reorder them) and targeted dispatch ignores them, so echo/boolean/blind canaries
there are pure latency against the per-endpoint budget. Observed live on DVWA
/exec/: ~75s of serialised ~3s ping requests before any agent started, leaving
the CSRF agent to race the 150s ceiling. These tests pin the gate in both
directions plus the one canary-phase effect that still changes dispatch: an
interpreter error already present in the baseline promotes its class.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from dast.ai.agent_base import VulnAgent
from dast.ai.coordinator import Coordinator
from dast.scanners.active_checks import CheckTarget
from tests.unit.test_coordinator_run import _Registry


def _resp(text="<html>ok</html>"):
    m = MagicMock()
    m.status_code = 200
    m.text = text
    m.headers = {"content-type": "text/html"}
    return m


def _target(**kw):
    t = CheckTarget(
        method="POST", url="https://app.test/exec",
        headers={"content-type": "application/x-www-form-urlencoded"},
        body="ip=127.0.0.1&Submit=Submit",
        params=[{"name": "ip", "location": "body", "value": "127.0.0.1"},
                {"name": "Submit", "location": "body", "value": "Submit"}],
    )
    for k, v in kw.items():
        setattr(t, k, v)
    return t


def _agent(at):
    return type(f"_Agent_{at}", (VulnAgent,), {
        "name": at, "attack_type": at, "description": "",
        "run": lambda self, target, client, collaborator=None: _empty(),
    })


async def _empty():
    return []


class _Probes:
    """Patch every canary probe with a recording mock."""

    def __enter__(self):
        self.echo = AsyncMock(return_value=False)
        self.boolean = AsyncMock(return_value=False)
        self.blind = AsyncMock(return_value=False)
        self._patches = [
            patch("dast.ai.coordinator._run_canary_probe", new=self.echo),
            patch("dast.ai.coordinator._run_boolean_sqli_canary", new=self.boolean),
            patch("dast.ai.coordinator._run_blind_canary_probe", new=self.blind),
        ]
        for p in self._patches:
            p.start()
        return self

    def __exit__(self, *exc):
        for p in self._patches:
            p.stop()

    @property
    def total(self):
        return self.echo.await_count + self.boolean.await_count + self.blind.await_count


@pytest.mark.asyncio
async def test_no_llm_mode_skips_signal_canaries_but_dispatches_candidates():
    with _Registry():
        for at in ("sqli", "cmdi", "xss"):
            Coordinator.register(_agent(at))
        with _Probes() as probes, \
             patch("dast.scanners.active_checks._send", new=AsyncMock(return_value=_resp())):
            out = await Coordinator.run(_target(), MagicMock(), use_llm_planner=False,
                                        budget_seconds=60.0, return_outcome=True)

    assert probes.total == 0
    assert {"sqli", "cmdi", "xss"} <= set(out.agents_ran)


@pytest.mark.asyncio
async def test_llm_planner_mode_still_runs_signal_canaries():
    with _Registry():
        Coordinator.register(_agent("sqli"))
        with _Probes() as probes, \
             patch.object(Coordinator, "_plan",
                          new=AsyncMock(return_value=(["sqli"], "reason", False))) as plan, \
             patch("dast.scanners.active_checks._send", new=AsyncMock(return_value=_resp())):
            await Coordinator.run(_target(), MagicMock(), use_llm_planner=True,
                                  budget_seconds=60.0)

    assert probes.echo.await_count > 0
    assert probes.boolean.await_count == 1
    assert probes.blind.await_count > 0
    assert "sqli: no signal" in plan.await_args.kwargs["canary_summary"]


@pytest.mark.asyncio
async def test_targeted_dispatch_skips_signal_canaries():
    with _Registry():
        Coordinator.register(_agent("xss"))
        with _Probes() as probes, \
             patch.object(Coordinator, "_plan", new=AsyncMock()) as plan, \
             patch("dast.scanners.active_checks._send", new=AsyncMock(return_value=_resp())):
            out = await Coordinator.run(_target(only_attack_types=["xss"]), MagicMock(),
                                        use_llm_planner=True, budget_seconds=60.0,
                                        return_outcome=True)

    assert probes.total == 0
    plan.assert_not_awaited()
    assert out.agents_ran == ["xss"]


@pytest.mark.asyncio
async def test_no_llm_mode_baseline_error_still_promotes_class():
    """`ssti` is not a candidate for these params by name, but a template error
    in the ORIGINAL response must still put it on the dispatch list."""
    baseline = _resp("<pre>jinja2.exceptions.TemplateSyntaxError: unexpected '}'</pre>")
    with _Registry():
        Coordinator.register(_agent("ssti"))
        with _Probes() as probes, \
             patch("dast.ai.coordinator._select_attack_types_for_params",
                   return_value=["xss"]), \
             patch("dast.scanners.active_checks._send", new=AsyncMock(return_value=baseline)):
            out = await Coordinator.run(_target(), MagicMock(), use_llm_planner=False,
                                        budget_seconds=60.0, return_outcome=True)

    assert probes.total == 0
    assert "ssti" in out.agents_ran


# ── coverage side-channel: attempted_attack_types must mirror real probes ──

@pytest.mark.asyncio
async def test_targeted_dispatch_records_only_dispatched_types_as_attempted():
    """A targeted idor-only scan sends zero canaries, so the coverage matrix
    must not claim sqli/cmdi/xss were tested on this endpoint."""
    target = _target(only_attack_types=["idor"])
    with _Registry():
        Coordinator.register(_agent("idor"))
        with _Probes() as probes, \
             patch("dast.ai.coordinator._select_attack_types_for_params",
                   return_value=["sqli", "cmdi", "xss", "cors"]), \
             patch.object(Coordinator, "_plan", new=AsyncMock()), \
             patch("dast.scanners.active_checks._send", new=AsyncMock(return_value=_resp())):
            await Coordinator.run(target, MagicMock(), use_llm_planner=True,
                                  budget_seconds=60.0)

    assert probes.total == 0
    assert target.attempted_attack_types == ["idor"]


@pytest.mark.asyncio
async def test_no_llm_mode_records_only_dispatched_types_as_attempted():
    """Without the planner the canaries are skipped; only the agents that
    actually ran count as attempted (unregistered candidates do not)."""
    target = _target()
    with _Registry():
        Coordinator.register(_agent("xss"))
        with _Probes() as probes, \
             patch("dast.ai.coordinator._select_attack_types_for_params",
                   return_value=["sqli", "cmdi", "xss"]), \
             patch("dast.scanners.active_checks._send", new=AsyncMock(return_value=_resp())):
            await Coordinator.run(target, MagicMock(), use_llm_planner=False,
                                  budget_seconds=60.0)

    assert probes.total == 0
    assert target.attempted_attack_types == ["xss"]


@pytest.mark.asyncio
async def test_planner_mode_records_canary_probed_types_plus_dispatched():
    """With the planner, a canary probe is a test even with no signal, so
    probed types count; a candidate with no canary that the planner did not
    dispatch was never exercised and must not be recorded."""
    target = _target()
    with _Registry():
        Coordinator.register(_agent("sqli"))
        with _Probes() as probes, \
             patch("dast.ai.coordinator._select_attack_types_for_params",
                   return_value=["sqli", "xss", "cors"]), \
             patch.object(Coordinator, "_plan",
                          new=AsyncMock(return_value=(["sqli"], "reason", False))), \
             patch("dast.scanners.active_checks._send", new=AsyncMock(return_value=_resp())):
            await Coordinator.run(target, MagicMock(), use_llm_planner=True,
                                  budget_seconds=60.0)

    assert probes.echo.await_count > 0
    assert target.attempted_attack_types == ["sqli", "xss"]
