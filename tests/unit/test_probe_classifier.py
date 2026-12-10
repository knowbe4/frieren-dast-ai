"""
Unit tests for the probe-diff LLM classifier.

Covers: no-signal short-circuit (no LLM call), successful classification into a
ProbeVerdict, and graceful degradation to the inert verdict on LLM failure.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest

from dast.ai import probe_classifier as pc
from dast.agents.probe_diff import DiffSignature, PairResult, ResponseAttrs


def _sig_with_signal():
    sig = DiffSignature(
        parameter="id", location="query",
        url="https://in.scope/item?id=1", method="GET",
        baseline_attrs=ResponseAttrs(200, 100, 10, "h1", False, "", False),
    )
    sig.pairs.append(PairResult(
        label="string_quote",
        hint="single quote breaks but escaped quote does not -> SQL string context",
        break_attrs=ResponseAttrs(500, 200, 12, "h2", False, "sql syntax", False),
        repair_attrs=ResponseAttrs(200, 100, 10, "h1", False, "", False),
        diverged=True,
        divergent_attrs=["status", "error_signature"],
    ))
    return sig


def _sig_no_signal():
    sig = DiffSignature(
        parameter="id", location="query",
        url="https://in.scope/item?id=1", method="GET",
        baseline_attrs=ResponseAttrs(200, 100, 10, "h1", False, "", False),
    )
    sig.pairs.append(PairResult(
        label="string_quote", hint="...",
        break_attrs=ResponseAttrs(200, 100, 10, "h1", False, "", False),
        repair_attrs=ResponseAttrs(200, 100, 10, "h1", False, "", False),
        diverged=False, divergent_attrs=[],
    ))
    return sig


def test_no_signal_short_circuits_without_llm():
    with patch.object(pc.bedrock_client, "invoke_json") as inv:
        verdict = pc.classify(_sig_no_signal())
    inv.assert_not_called()
    assert verdict.injection_class == "none"
    assert verdict.has_hypothesis is False


def test_none_signature_returns_unknown():
    assert pc.classify(None).has_hypothesis is False


def test_successful_classification():
    fake = {
        "injection_class": "SQLI",
        "context": "single-quoted SQL string",
        "confidence": 0.8,
        "recommended_agents": ["SQLI", "nosql"],
        "reasoning": "quote breaks, escaped quote does not",
    }
    with patch.object(pc.bedrock_client, "invoke_json", return_value=fake), \
         patch.object(pc.bedrock_client, "get_fast_model", return_value="m"):
        verdict = pc.classify(_sig_with_signal())
    assert verdict.injection_class == "sqli"  # normalised lower-case
    assert verdict.recommended_agents == ["sqli", "nosql"]
    assert verdict.confidence == 0.8
    assert verdict.has_hypothesis is True


def test_llm_failure_degrades_to_unknown():
    with patch.object(pc.bedrock_client, "invoke_json", side_effect=RuntimeError("boom")):
        verdict = pc.classify(_sig_with_signal())
    assert verdict.injection_class == "none"
    assert verdict.has_hypothesis is False


def test_bad_confidence_type_degrades():
    fake = {"injection_class": "sqli", "context": "x", "confidence": "not-a-number",
            "recommended_agents": [], "reasoning": "y"}
    with patch.object(pc.bedrock_client, "invoke_json", return_value=fake):
        verdict = pc.classify(_sig_with_signal())
    assert verdict.has_hypothesis is False


# ── deterministic classification (no LLM) ──────────────────────────────────

def test_deterministic_sql_error_maps_to_sqli():
    verdict = pc.classify_deterministic(_sig_with_signal())
    assert verdict.injection_class == "sqli"
    assert verdict.recommended_agents == ["sqli"]
    assert verdict.has_hypothesis is True
    with patch.object(pc.bedrock_client, "invoke_json") as inv:
        assert pc.classify_deterministic(_sig_with_signal()).has_hypothesis
    inv.assert_not_called()


def test_deterministic_arithmetic_evaluation_maps_to_ssti():
    sig = DiffSignature(
        parameter="tpl", location="query", url="https://in.scope/render?tpl=x",
        method="GET", baseline_attrs=ResponseAttrs(200, 100, 10, "h1", False, "", False),
    )
    sig.pairs.append(PairResult(
        label="brace_expr", hint="{{7*7}} renders 49",
        break_attrs=ResponseAttrs(200, 100, 10, "h1", False, "", True),
        repair_attrs=ResponseAttrs(200, 100, 10, "h1", False, "", False),
        diverged=True, divergent_attrs=["eval_marker"],
    ))
    verdict = pc.classify_deterministic(sig)
    assert verdict.injection_class == "ssti"
    assert verdict.recommended_agents == ["ssti"]
    assert verdict.confidence >= 0.8


def test_deterministic_generic_quote_error_is_low_confidence_sqli():
    sig = DiffSignature(
        parameter="id", location="query", url="https://in.scope/item?id=1",
        method="GET", baseline_attrs=ResponseAttrs(200, 100, 10, "h1", False, "", False),
    )
    sig.pairs.append(PairResult(
        label="string_quote", hint="quote breaks",
        break_attrs=ResponseAttrs(500, 200, 12, "h2", False, "syntax error", False),
        repair_attrs=ResponseAttrs(200, 100, 10, "h1", False, "", False),
        diverged=True, divergent_attrs=["status", "error_signature"],
    ))
    verdict = pc.classify_deterministic(sig)
    assert verdict.injection_class == "sqli"
    assert 0.0 < verdict.confidence < 0.8


def test_deterministic_no_signal_is_inert():
    assert pc.classify_deterministic(_sig_no_signal()).has_hypothesis is False
    assert pc.classify_deterministic(None).has_hypothesis is False


def test_deterministic_ambiguous_divergence_has_no_hypothesis():
    sig = DiffSignature(
        parameter="id", location="query", url="https://in.scope/item?id=1",
        method="GET", baseline_attrs=ResponseAttrs(200, 100, 10, "h1", False, "", False),
    )
    sig.pairs.append(PairResult(
        label="backslash", hint="lone backslash",
        break_attrs=ResponseAttrs(200, 120, 12, "h2", True, "", False),
        repair_attrs=ResponseAttrs(200, 100, 10, "h1", True, "", False),
        diverged=True, divergent_attrs=["length", "structure"],
    ))
    assert pc.classify_deterministic(sig).has_hypothesis is False


# ── coordinator wiring: deterministic verdict never calls the LLM ──────────

@pytest.mark.asyncio
async def test_probe_diff_pass_prefers_deterministic_verdict():
    from unittest.mock import AsyncMock, MagicMock

    from dast.ai.coordinator import Coordinator
    from dast.scanners.active_checks import CheckTarget

    target = CheckTarget(
        method="GET", url="https://in.scope/item?id=1", headers={},
        body=None, params=[{"name": "id", "location": "query", "value": "1"}],
    )
    signal_map = {}
    with patch("dast.agents.probe_diff.run_probe_pairs",
               new=AsyncMock(return_value=_sig_with_signal())), \
         patch.object(pc.bedrock_client, "invoke_json") as inv:
        summary = await Coordinator._run_probe_diff_pass(
            target, MagicMock(), "model", signal_map, use_llm_planner=True)
    assert "sqli" in signal_map
    assert "sqli" in summary
    inv.assert_not_called()


@pytest.mark.asyncio
async def test_probe_diff_pass_without_llm_does_not_classify_ambiguous():
    from unittest.mock import AsyncMock, MagicMock

    from dast.ai.coordinator import Coordinator
    from dast.scanners.active_checks import CheckTarget

    target = CheckTarget(
        method="GET", url="https://in.scope/item?id=1", headers={},
        body=None, params=[{"name": "id", "location": "query", "value": "1"}],
    )
    sig = DiffSignature(
        parameter="id", location="query", url="https://in.scope/item?id=1",
        method="GET", baseline_attrs=ResponseAttrs(200, 100, 10, "h1", False, "", False),
    )
    sig.pairs.append(PairResult(
        label="backslash", hint="lone backslash",
        break_attrs=ResponseAttrs(200, 120, 12, "h2", True, "", False),
        repair_attrs=ResponseAttrs(200, 100, 10, "h1", True, "", False),
        diverged=True, divergent_attrs=["length", "structure"],
    ))
    signal_map = {}
    with patch("dast.agents.probe_diff.run_probe_pairs",
               new=AsyncMock(return_value=sig)), \
         patch.object(pc.bedrock_client, "invoke_json") as inv:
        await Coordinator._run_probe_diff_pass(
            target, MagicMock(), "model", signal_map, use_llm_planner=False)
    assert signal_map == {}
    inv.assert_not_called()
