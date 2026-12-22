"""Automatic check of model-reported findings (dast/triage/verifier.py) and its
place in the autonomous run (CopilotService._verify_reported)."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from dast.proxy.api import copilot_service as service_module
from dast.proxy.session_store import SessionStore
from dast.report.poc import derive_poe
from dast.triage import retest, verifier


def _reported(**kw):
    return {"title": "SQLi", "attack_type": "sqli", "parameter": "id", "severity": "high", "evidence": "e",
            "source": "copilot", "validated_by": "copilot", "confirmed": True, **kw}


def _store(*findings, url="http://h.test/api/x?id=1"):
    store = SessionStore()
    for finding in findings:
        eid = store.new_entry("GET", url, {}, None)
        store.complete_entry(eid, 200, {}, b"ok", 1.0)
        store._entries[eid].findings = [finding]
    return store


def _picked(store, **kw):
    return [f["title"] for _, f in verifier.unverified(store, {"h.test"}, **kw)]


@pytest.mark.parametrize("change", [
    {"validated_by": "sqli_oracle"},                 # an oracle already proved it
    {"dismissed": True},
    {"retest_state": {"verdict": "cannot_confirm"}},  # already checked once
    {"evidence_synthetic": True},                    # no captured request to replay
    {"attack_type": "made_up_class"},                # nothing can prove it
])
def test_only_unproven_findings_with_an_oracle_are_picked(change):
    assert _picked(_store(_reported())) == ["SQLi"]
    assert _picked(_store(_reported(**change))) == []


def test_worst_severity_first_and_other_hosts_or_scope_left_alone():
    store = _store(_reported(title="low", severity="low"), _reported(title="crit", severity="critical"))
    assert _picked(store) == ["crit", "low"]
    assert _picked(store, is_in_scope=lambda url: False) == []
    assert verifier.unverified(store, {"other.test"}) == []


@pytest.fixture
def oracle(monkeypatch):
    """Scripted retest verdicts, in call order."""
    calls: list = []
    script: list = []

    async def _fake(entry, finding, **kw):
        calls.append(finding["title"])
        step = script.pop(0) if script else retest.RetestResult(retest.CANNOT_CONFIRM, "quiet")
        if isinstance(step, Exception):
            raise step
        return step
    monkeypatch.setattr(retest, "retest_finding", _fake)
    return SimpleNamespace(calls=calls, script=script)


def _service(store, **auto):
    ctx = SimpleNamespace(proxy_port=8080, dashboard_port=8088, store=store, settings=None, runner=None,
                          broadcast_copilot=AsyncMock())
    session = {"autonomous": {"stop_event": asyncio.Event(), **auto}}
    return service_module.CopilotService(ctx), session


async def _turn(service, session):
    await service._verify_reported("sid", session, service._ctx, {"h.test"})


@pytest.mark.asyncio
async def test_oracle_confirmation_raises_the_proof_level_and_silence_does_not_lower_it(oracle):
    proven, quiet = _reported(title="a", severity="critical"), _reported(title="b")
    assert derive_poe(proven) == 2
    oracle.script.append(retest.RetestResult(retest.STILL_REPRODUCIBLE, "again", proof={"payload": "'"}))
    service, session = _service(_store(proven, quiet))
    await _turn(service, session)
    assert oracle.calls == ["a", "b"]
    assert (derive_poe(proven), derive_poe(quiet)) == (3, 2)
    assert quiet["severity"] == "high" and quiet["retest_state"]["reason"] == "quiet"
    events = [c.args[0]["event"] for c in service._ctx.broadcast_copilot.await_args_list]
    assert events == ["verification_result"] * 2


@pytest.mark.asyncio
async def test_bounded_per_turn_and_per_run(oracle, monkeypatch):
    monkeypatch.setattr(service_module, "_VERIFY_PER_RUN", 3)
    service, session = _service(_store(*[_reported(title=str(i)) for i in range(5)]))
    for expected in (2, 3, 3):
        await _turn(service, session)
        assert len(oracle.calls) == expected
    assert len(set(oracle.calls)) == 3


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["read_only", "validation_only"])
async def test_restricted_runs_and_stop_send_nothing(oracle, mode):
    service, session = _service(_store(_reported()), **{mode: True})
    await _turn(service, session)
    service, session = _service(_store(_reported()))
    session["autonomous"]["stop_event"].set()
    await _turn(service, session)
    assert oracle.calls == []


@pytest.mark.asyncio
async def test_a_crash_is_recorded_and_does_not_block_the_next_finding(oracle):
    broken = _reported(title="a", severity="critical")
    oracle.script.append(RuntimeError("boom"))
    service, session = _service(_store(broken, _reported(title="b")))
    await _turn(service, session)
    assert oracle.calls == ["a", "b"]
    assert broken["retest_state"]["verdict"] == "cannot_confirm" and "boom" in broken["retest_state"]["reason"]


@pytest.mark.asyncio
async def test_same_finding_is_never_retested_twice_at_once(monkeypatch):
    gate = asyncio.Event()

    async def _slow(entry, finding, **kw):
        await gate.wait()
        return retest.RetestResult(retest.CANNOT_CONFIRM, "x")
    monkeypatch.setattr(retest, "retest_finding", _slow)
    finding = _reported()
    store = _store(finding)
    (entry,) = store.all_entries()
    first = asyncio.create_task(verifier.retest_and_record(store, entry, finding))
    await asyncio.sleep(0)
    with pytest.raises(verifier.AlreadyRunning):
        await verifier.retest_and_record(store, entry, finding)
    gate.set()
    await first
    assert len(finding["retest_history"]) == 1
