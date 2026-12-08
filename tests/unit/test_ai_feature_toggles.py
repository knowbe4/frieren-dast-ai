"""
Regression tests for the AI feature switches (dashboard Scan Settings).

These flags were persisted by the UI but never consumed: turning the LLM
planner/validator or the passive scanner off still issued provider calls (or
kept probing), which on a machine without credentials only burned time in the
provider-health cooldown. The tests pin the contract:

  * a disabled purpose is rejected inside ``_invoke_raw`` before any provider
    work (so every caller degrades to its deterministic path);
  * ``llm_planner=False`` skips ``_plan`` and dispatches the full candidate
    set, not only canary-signalled types;
  * ``llm_validator=False`` never confirms non-deterministic findings and never
    calls the red-team validator (they are held for review instead);
  * ``passive_enabled=False`` evaluates no passive rule at all;
  * ``passive_ai=False`` keeps passive findings but skips the AI validation;
  * ``active_enabled=False`` is honoured by the scan worker gate;
  * ``run_active_checks`` forwards both LLM switches to ``Coordinator.run``.
"""

from __future__ import annotations

import ast
import base64
import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from dast.ai import bedrock_client, purpose_gate
from dast.ai.agent_base import AgentFinding, VulnAgent
from dast.ai.coordinator import Coordinator
from dast.scanners.active_checks import CheckTarget


@pytest.fixture(autouse=True)
def _reset_purpose_gate():
    purpose_gate.reset()
    yield
    purpose_gate.reset()


def _target(url="https://example.com/api", method="GET", params=None, body=None):
    return CheckTarget(
        method=method,
        url=url,
        headers={"content-type": "application/json"},
        body=body,
        params=params or [{"name": "id", "location": "query", "value": "1"}],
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


def _resp(status=200, text="{}", content_type="application/json"):
    m = MagicMock()
    m.status_code = status
    m.text = text
    m.headers = {"content-type": content_type}
    return m


class _Registry:
    """Swap Coordinator._registry for the duration of a test."""

    def __enter__(self):
        self._original = dict(Coordinator._registry)
        Coordinator._registry.clear()
        return self

    def __exit__(self, *exc):
        Coordinator._registry.clear()
        Coordinator._registry.update(self._original)


# ── purpose gate ───────────────────────────────────────────────────────────

def test_planner_switch_disables_planner_and_baseline_classifier():
    disabled = purpose_gate.configure_from_scan_config({"llm_planner": False})

    assert "planner" in disabled
    assert "baseline_classifier" in disabled
    assert "validator" not in disabled
    assert purpose_gate.is_enabled("validator")


def test_missing_or_true_flags_keep_purposes_enabled():
    assert purpose_gate.configure_from_scan_config({}) == set()
    assert purpose_gate.configure_from_scan_config({"llm_planner": True}) == set()
    assert purpose_gate.is_enabled("planner")


def test_validator_and_passive_ai_flags_disable_only_their_purpose():
    disabled = purpose_gate.configure_from_scan_config(
        {"llm_validator": False, "passive_ai": False}
    )
    assert {"validator", "idor", "idor_cross_session", "bola_verdict", "race_verdict", "response_analyzer"}.issubset(disabled)
    assert {"passive_validate", "graphql_validate"}.issubset(disabled)
    assert purpose_gate.is_enabled("planner")
    assert purpose_gate.is_enabled("mutator")


def test_planner_switch_also_disables_agent_internal_planning_and_mutation():
    disabled = purpose_gate.configure_from_scan_config({"llm_planner": False})
    for p in ("planner", "baseline_classifier", "probe_classifier", "mutator",
              "payload_gen", "payload_mutation", "bola_hint_probes", "race_gate"):
        assert p in disabled, f"{p} must be disabled when llm_planner=False"
    assert purpose_gate.is_enabled("validator")
    assert purpose_gate.is_enabled("copilot_step")


def test_every_llm_purpose_in_codebase_is_classified():
    """Drift test (Fase 2e): every literal ``purpose="..."`` passed to an LLM
    caller anywhere under ``dast/`` must be explicitly classified in
    ``purpose_gate`` (either gated by a scan-config flag or explicitly listed
    in ``NON_SCAN_PURPOSES``), so a new agent cannot silently leak LLM calls
    in deterministic mode."""
    assert purpose_gate.SCAN_PIPELINE_PURPOSES.isdisjoint(purpose_gate.NON_SCAN_PURPOSES)

    repo_root = Path(__file__).resolve().parents[2]
    dast_dir = repo_root / "dast"
    discovered = set()
    for py_file in dast_dir.rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            for kw in node.keywords:
                if (
                    kw.arg == "purpose"
                    and isinstance(kw.value, ast.Constant)
                    and isinstance(kw.value.value, str)
                    and kw.value.value
                ):
                    discovered.add(kw.value.value)

    unclassified = discovered - purpose_gate.ALL_CLASSIFIED_PURPOSES
    assert not unclassified, (
        f"Unclassified LLM purpose(s) in dast/: {sorted(unclassified)}. "
        "Add each to dast/ai/purpose_gate.py (_FLAG_PURPOSES or NON_SCAN_PURPOSES)."
    )


def test_invoke_raw_rejects_disabled_purpose_before_provider_work(monkeypatch):
    purpose_gate.configure_from_scan_config({"llm_planner": False})

    def _must_not_be_called():
        raise AssertionError("provider client touched for a disabled purpose")

    monkeypatch.setattr(bedrock_client, "get_client", _must_not_be_called)

    with pytest.raises(purpose_gate.AiPurposeDisabledError) as exc:
        bedrock_client._invoke_raw(
            system="s", user="u", model_id=None, max_tokens=16,
            temperature=0, cache_system=False, schema=None, purpose="planner",
        )
    assert exc.value.purpose == "planner"


def test_invoke_raw_still_allows_enabled_purpose(monkeypatch):
    # Enabled purpose proceeds into model resolution (failed here with a
    # sentinel); the point is that the purpose gate did not raise.
    purpose_gate.configure_from_scan_config({"llm_planner": False})
    monkeypatch.setattr(
        bedrock_client, "_resolve_model",
        lambda model_id: (_ for _ in ()).throw(
            RuntimeError("reached model resolution")),
    )
    with pytest.raises(RuntimeError, match="reached model resolution"):
        bedrock_client._invoke_raw(
            system="s", user="u", model_id=None, max_tokens=16,
            temperature=0, cache_system=False, schema=None, purpose="validator",
        )


def test_cached_response_does_not_bypass_disabled_purpose(monkeypatch):
    """A response-cache hit returns before _invoke_raw; the purpose gate must
    still reject a disabled purpose instead of serving a stored LLM verdict."""
    from dast.ai import response_cache

    response_cache.set_enabled(True)
    response_cache.clear()
    try:
        monkeypatch.setattr(bedrock_client, "_invoke_json_uncached",
                            lambda **kw: {"verdict": "confirmed"})
        kwargs = dict(system="s", user="u", temperature=0, purpose="validator")
        # Warm the cache while the validator is enabled.
        assert bedrock_client.invoke_json(**kwargs) == {"verdict": "confirmed"}

        purpose_gate.configure_from_scan_config({"llm_validator": False})
        with pytest.raises(purpose_gate.AiPurposeDisabledError) as exc:
            bedrock_client.invoke_json(**kwargs)
        assert exc.value.purpose == "validator"
    finally:
        response_cache.clear()
        response_cache.set_enabled(False)


# ── coordinator planner switch ─────────────────────────────────────────────

@pytest.mark.asyncio
async def test_no_planner_dispatches_candidate_types_without_canary_signal():
    class _SqliAgent(VulnAgent):
        name = "Sqli"
        attack_type = "sqli"
        description = ""
        ran = False

        async def run(self, target, client, collaborator=None):
            type(self).ran = True
            return []

    plan_mock = AsyncMock(return_value=(["sqli"], "planner should not run", False))
    target = _target(
        url="https://example.com/rest/products/search?q=apple",
        params=[{"name": "q", "location": "query", "value": "apple"}],
    )
    # The coordinator imports dast.agents lazily (jwt_agent) during dispatch,
    # which re-registers every real agent — including "sqli". Import the package
    # first so our stub registered inside _Registry is the one that runs.
    import dast.agents  # noqa: F401
    with _Registry():
        Coordinator.register(_SqliAgent)
        with patch.object(Coordinator, "_plan", new=plan_mock), \
             patch("dast.ai.coordinator._run_canary_probe",
                   new=AsyncMock(return_value=False)), \
             patch("dast.scanners.active_checks._send",
                   new=AsyncMock(return_value=_resp(text='{"data":[]}'))):
            await Coordinator.run(
                target, MagicMock(), use_llm_planner=False, budget_seconds=5.0,
            )

    assert _SqliAgent.ran, (
        "sqli was skipped because its canary did not signal — the no-LLM "
        "fallback must dispatch every candidate type"
    )
    plan_mock.assert_not_called()


# ── coordinator validator switch ───────────────────────────────────────────

@pytest.mark.asyncio
async def test_validator_disabled_holds_strong_findings_and_filters_weak_without_llm_call(monkeypatch):
    strong_finding = _finding(
        title="SQL Injection (Error-Based)",
        attack_type="sqli",
        cwe="CWE-89",
        raw_response_snippet="You have an error in your SQL syntax near '1'",
        bypass_validation=False,
    )
    weak_finding = _finding(
        title="Weak Heuristic Signal",
        attack_type="unknown_future_type",
        bypass_validation=False,
    )
    json_xss_fp = _finding(
        title="Reflected XSS",
        attack_type="xss",
        bypass_validation=False,
    )

    class _HitAgent(VulnAgent):
        name = "Hit"
        attack_type = "_validator_off_test"
        description = ""

        async def run(self, target, client, collaborator=None):
            return [strong_finding, weak_finding, json_xss_fp]

    llm_called = {"n": 0}

    def _must_not_call(*a, **k):
        llm_called["n"] += 1
        return {"confirmed": True, "confidence": 0.99}

    monkeypatch.setattr(bedrock_client, "is_ai_available", lambda: True)
    monkeypatch.setattr(bedrock_client, "invoke_json", _must_not_call)

    with _Registry():
        Coordinator.register(_HitAgent)
        with patch.object(Coordinator, "_plan", new=AsyncMock(
                return_value=(["_validator_off_test"], "reason", False))), \
             patch("dast.ai.coordinator._run_canary_probe",
                   new=AsyncMock(return_value=False)), \
             patch("dast.scanners.active_checks._send",
                   new=AsyncMock(return_value=_resp())):
            result = await Coordinator.run(
                _target(), MagicMock(), use_llm_validator=False, budget_seconds=5.0,
            )

    assert llm_called["n"] == 0, "use_llm_validator=False must never invoke the LLM"
    # Strong pattern (0.80 >= 0.5) is held for human review; weak pattern (0.40)
    # and deterministic JSON-XSS FP are rejected instead of polluting review.
    assert len(result) == 1
    assert result[0].title == "SQL Injection (Error-Based)"
    assert result[0].needs_review is True
    assert result[0].ai_validated is False
    assert result[0].confidence == pytest.approx(0.80)


# ── passive scanner switches ───────────────────────────────────────────────

def _build_jwt_body() -> bytes:
    """Build a synthetic JWT response at runtime so secret scanners don't flag a literal token."""

    def _b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    header = _b64(json.dumps({"alg": "HS256"}, separators=(",", ":")).encode())
    payload = _b64(json.dumps({"email": "test@example.com"}, separators=(",", ":")).encode())
    signature = _b64(b"testsignaturetestsignature")
    return json.dumps({"token": f"{header}.{payload}.{signature}"}).encode()


_JWT_BODY = _build_jwt_body()


def _jwt_entry(store):
    entry_id = store.new_entry("GET", "https://example.com/api/session", {}, None)
    store.complete_entry(entry_id, 200, {"content-type": "application/json"},
                         _JWT_BODY, 5.0)
    return store.get_entry(entry_id)


@pytest.mark.asyncio
async def test_passive_enabled_false_evaluates_no_rules():
    from dast.plugins import passive_scanner
    from dast.plugins.passive_scanner import PassiveScannerPlugin
    from dast.proxy.session_store import SessionStore

    store = SessionStore()
    entry = _jwt_entry(store)
    passive_scanner.set_passive_enabled(False)
    try:
        await PassiveScannerPlugin().on_entry(entry, store)
    finally:
        passive_scanner.set_passive_enabled(True)

    assert [f for f in entry.findings if f.get("title")] == []


@pytest.mark.asyncio
async def test_passive_enabled_true_still_reports_rules():
    from dast.plugins.passive_scanner import PassiveScannerPlugin
    from dast.proxy.session_store import SessionStore

    store = SessionStore()
    entry = _jwt_entry(store)
    await PassiveScannerPlugin().on_entry(entry, store)

    assert [f for f in entry.findings if f.get("title")]


@pytest.mark.asyncio
async def test_passive_ai_disabled_skips_validation_but_keeps_finding(monkeypatch):
    from dast.ai import bedrock_client as bc
    from dast.plugins.passive_scanner import PassiveScannerPlugin
    from dast.proxy.session_store import SessionStore

    purpose_gate.configure_from_scan_config({"passive_ai": False})
    monkeypatch.setattr(bc, "is_ai_available", lambda: True)
    called = {"n": 0}

    def _spy(*a, **k):
        called["n"] += 1
        return {"confirmed": True}

    monkeypatch.setattr(bc, "invoke_json", _spy)

    store = SessionStore()
    store.ai_mode = True
    entry = _jwt_entry(store)
    await PassiveScannerPlugin().on_entry(entry, store)

    assert called["n"] == 0, "passive_ai=False must not call the LLM"
    findings = [f for f in entry.findings if f.get("title")]
    assert findings, "disabling passive AI must not hide the deterministic finding"
    for f in findings:
        assert f.get("validated_by") == ["passive"]


# ── run_active_checks forwards the switches ────────────────────────────────

class _DummyCM:
    async def __aenter__(self):
        return MagicMock()

    async def __aexit__(self, *exc):
        return False


@pytest.mark.asyncio
async def test_run_active_checks_forwards_llm_switches(monkeypatch):
    from dast.scanners import active_checks as ac

    run_mock = AsyncMock(return_value=[])
    monkeypatch.setattr(ac, "_client", lambda *a, **k: _DummyCM())
    monkeypatch.setattr(ac, "is_host_dead", lambda host: False)
    monkeypatch.setattr(
        "dast.scanners.collaborator.CollaboratorService", lambda: _DummyCM(),
    )
    monkeypatch.setattr(Coordinator, "run", run_mock)

    await ac.run_active_checks(
        _target(), use_llm_planner=False, use_llm_validator=False,
    )

    kwargs = run_mock.await_args.kwargs
    assert kwargs["use_llm_planner"] is False
    assert kwargs["use_llm_validator"] is False


# ── active_enabled=False must not stamp endpoints "safe" ───────────────────

@pytest.mark.asyncio
async def test_active_disabled_skips_without_marking_endpoint_safe():
    """With the active-scanning kill switch off nothing is probed, so the
    endpoint must be reported as skipped — never persisted as scanned-safe
    (which would hide it from coverage and from a later real scan)."""
    import asyncio

    from dast.proxy.workers.scan_worker import run_scan_worker

    entry = MagicMock()
    entry.id = "e1"
    entry.method = "GET"
    entry.url = "https://app.test/api?id=1"
    entry.host = "app.test"
    entry.source = "proxy"
    entry.ai_queued = False
    entry.skip_dedup = False

    finished = asyncio.Event()
    qs = MagicMock()
    qs.wait_if_paused = AsyncMock()
    qs.is_cancelled = MagicMock(return_value=False)
    qs.finish = MagicMock(side_effect=lambda *a, **k: finished.set())

    runner = MagicMock()
    runner._scan_queue_state = qs
    runner._scan_queue = asyncio.Queue()
    runner._workers = 1
    runner._proxy_port = 8080
    runner._engine_config = {"active_enabled": False}
    runner._settings.is_in_scope = MagicMock(return_value=True)
    runner._store.get_entry = MagicMock(return_value=entry)
    runner._store.ai_mode = False

    with patch("dast.proxy.plugin_manager.log_event"):
        task = asyncio.create_task(run_scan_worker(runner, MagicMock(), MagicMock()))
        await runner._scan_queue.put("e1")
        try:
            await asyncio.wait_for(finished.wait(), timeout=5.0)
        finally:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    assert qs.finish.call_args.args[:3] == ("e1", 0, "skipped")
    runner._store.add_finding.assert_not_called()
    runner._plugin_manager.dispatch_active.assert_not_called()
