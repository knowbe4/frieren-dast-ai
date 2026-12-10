"""
Unit tests for the autonomous driver's escalation fan-out (5-C-2,
``CopilotService._escalate_candidates``).

The fan-out runs AttackSubagent on at most 2 unconfirmed candidates per turn
and 6 per run. These tests pin the idempotency marker's contract:

  * a candidate is marked ``_escalated`` only when a subagent is ACTUALLY
    dispatched for it — candidates beyond the per-turn budget must stay
    eligible for a later turn (they used to be marked before the budget slice
    and therefore never ran);
  * a subagent run that fails releases the marker so a later turn can retry,
    up to a small bounded number of attempts.

The subagent is replaced by a fake, so no LLM/network call happens.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any, Dict, List
from unittest.mock import AsyncMock, patch

import pytest

from dast.ai.attack_subagent import ESCALATABLE_ATTACK_TYPES
from dast.proxy.api.copilot_service import _ESCALATE_MAX_ATTEMPTS, CopilotService

_ATTACK_TYPE = sorted(ESCALATABLE_ATTACK_TYPES)[0]


class _FakeStore:
    active_browser = None

    def __init__(self, findings: List[Dict[str, Any]]) -> None:
        self._entries = [
            SimpleNamespace(url="http://h.test/api/x", method="GET", findings=[finding])
            for finding in findings
        ]

    def all_entries(self):
        return list(self._entries)


def _candidate(title: str) -> Dict[str, Any]:
    return {
        "title": title,
        "attack_type": _ATTACK_TYPE,
        "severity": "high",
        "parameter": "id",
        "confirmed": False,
    }


class _FakeSubagent:
    """Stand-in for AttackSubagent. ``attempts`` logs every dispatch;
    subclasses override :meth:`_verdict` to fail."""

    attempts: List[str] = []

    def __init__(self, ctx: Any, finding: Dict[str, Any]) -> None:
        self._finding = finding

    async def _verdict(self) -> Dict[str, str]:
        return {"verdict": "confirmed", "reasoning": "ok"}

    async def run(self) -> Dict[str, str]:
        type(self).attempts.append(self._finding["title"])
        return await self._verdict()


class _FailingSubagent(_FakeSubagent):
    async def _verdict(self) -> Dict[str, str]:
        raise RuntimeError("subagent crashed")


@pytest.fixture(autouse=True)
def _reset_attempts():
    _FakeSubagent.attempts = []
    yield


def _service(findings: List[Dict[str, Any]]) -> CopilotService:
    ctx = SimpleNamespace(
        proxy_port=8080,
        dashboard_port=8088,
        store=_FakeStore(findings),
        settings=None,
        broadcast_copilot=AsyncMock(),
    )
    return CopilotService(ctx)


def _auto() -> Dict[str, Any]:
    return {
        "read_only": False,
        "validation_only": False,
        "stop_event": asyncio.Event(),
        "escalations_run": 0,
    }


async def _run(service: CopilotService, session: Dict[str, Any], fake: type) -> None:
    with patch("dast.ai.attack_subagent.AttackSubagent", fake), \
         patch.object(service, "_broadcast_autonomous", new=AsyncMock()):
        await service._escalate_candidates("sid", session, service._ctx, {"h.test"})


def _marked(findings: List[Dict[str, Any]]) -> List[str]:
    return sorted(f["title"] for f in findings if f.get("_escalated"))


@pytest.mark.asyncio
async def test_only_dispatched_candidates_are_marked():
    """3 eligible candidates, per-turn budget 2: the third must stay eligible."""
    findings = [_candidate(f"c{i}") for i in range(3)]
    service = _service(findings)
    session = {"autonomous": _auto()}

    await _run(service, session, _FakeSubagent)

    assert _FakeSubagent.attempts == ["c0", "c1"]
    assert _marked(findings) == ["c0", "c1"]


@pytest.mark.asyncio
async def test_candidate_beyond_budget_runs_on_a_later_turn():
    findings = [_candidate(f"c{i}") for i in range(3)]
    service = _service(findings)
    session = {"autonomous": _auto()}

    await _run(service, session, _FakeSubagent)
    await _run(service, session, _FakeSubagent)

    assert _FakeSubagent.attempts == ["c0", "c1", "c2"]
    assert session["autonomous"]["escalations_run"] == 3


@pytest.mark.asyncio
async def test_run_cap_still_bounds_the_run():
    """Releasing the marker must not defeat the 6-per-run cap."""
    findings = [_candidate(f"c{i}") for i in range(8)]
    service = _service(findings)
    session = {"autonomous": _auto()}

    for _ in range(6):
        await _run(service, session, _FakeSubagent)

    assert len(_FakeSubagent.attempts) == 6
    assert _marked(findings) == [f"c{i}" for i in range(6)]


@pytest.mark.asyncio
async def test_failed_run_releases_marker_for_retry():
    findings = [_candidate("c0")]
    service = _service(findings)
    session = {"autonomous": _auto()}

    await _run(service, session, _FailingSubagent)
    # Not consumed by a run that never produced a verdict.
    assert _marked(findings) == []

    await _run(service, session, _FakeSubagent)
    assert _FakeSubagent.attempts == ["c0", "c0"]
    assert _marked(findings) == ["c0"]


@pytest.mark.asyncio
async def test_failed_run_is_retried_only_a_bounded_number_of_times():
    findings = [_candidate("c0")]
    service = _service(findings)
    session = {"autonomous": _auto()}

    for _ in range(10):
        await _run(service, session, _FailingSubagent)

    # Retried a bounded number of times, then parked — never retried forever.
    assert len(_FakeSubagent.attempts) == _ESCALATE_MAX_ATTEMPTS
    assert _marked(findings) == ["c0"]
    assert session["autonomous"]["escalations_run"] == 0
