"""Validator audit trail.

A candidate the red-team validator does not confirm used to leave only a log
line. It is now kept as a structured, bounded record for the dashboard — audit
only: the verdict, findings and needs_review are unchanged.
"""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from dast.ai.validator_audit import ValidatorAudit, audit, categorize


@pytest.fixture(autouse=True)
def _clean_audit():
    audit.clear()
    yield
    audit.clear()


class TestCategorize:
    @pytest.mark.parametrize("reason,category", [
        ("Deterministic FP filter: XSS reflection in JSON response body", "deterministic_fp_filter"),
        ("looks reflected [judge rejected (payload_reached_sink=False)]", "judge_rejected"),
        ("hmm [judge flagged ambiguous evidence — held for review]", "judge_ambiguous"),
        ("ok [judge passed 5/5 but LLM verdict confirmed=false — held for review]", "llm_said_no"),
        ("ok [judge passed 5/5 but confidence 0.40 < 0.50]", "below_threshold"),
        ("LLM validator disabled — held for review (not AI-confirmed)", "validator_disabled"),
        ("AI unavailable — held for review (not AI-confirmed)", "ai_unavailable"),
        ("Validation error: boom", "validation_error"),
        ("The response is a generic error page.", "llm_rejected"),
    ])
    def test_categories(self, reason, category) -> None:
        assert categorize(reason) == category

    def test_llm_free_text_cannot_spoof_category(self) -> None:
        # The model's own text mentions "judge rejected"; only the code-owned
        # bracketed note decides the category.
        reason = "the judge rejected nothing here [judge flagged ambiguous evidence — held for review]"
        assert categorize(reason) == "judge_ambiguous"


class TestValidatorAudit:
    def test_record_and_filter(self) -> None:
        a = ValidatorAudit()
        a.record(url="http://a.test/x?q=1", method="get", attack_type="xss", title="t1",
                 confidence=0.3, verdict="rejected", reason="nope")
        a.record(url="http://b.test/y", method="POST", attack_type="sqli", title="t2",
                 confidence=0.6, verdict="held_for_review",
                 reason="LLM validator disabled — held for review")
        rows = a.list()
        assert [r["title"] for r in rows] == ["t2", "t1"]  # newest first
        assert rows[1]["host"] == "a.test" and rows[1]["method"] == "GET"
        assert [r["title"] for r in a.list(host="a.test")] == ["t1"]
        assert [r["title"] for r in a.list(attack_type="sqli")] == ["t2"]
        assert [r["title"] for r in a.list(verdict="rejected")] == ["t1"]
        assert a.counts() == {"llm_rejected": 1, "validator_disabled": 1}

    def test_bounded_and_truncated(self) -> None:
        a = ValidatorAudit(max_records=3)
        for i in range(5):
            a.record(url="http://a.test/", method="GET", attack_type="xss", title=f"t{i}",
                     confidence=0.1, verdict="rejected", reason="r" * 1000)
        rows = a.list()
        assert [r["title"] for r in rows] == ["t4", "t3", "t2"]
        assert len(rows[0]["reason"]) == 300


def _finding(**kw):
    base = dict(title="Reflected XSS", attack_type="xss", url="http://app.test/s?q=1",
                needs_review=False)
    base.update(kw)
    return SimpleNamespace(**base)


def _target():
    return SimpleNamespace(url="http://app.test/s?q=1", method="GET", app_profile_hint="")


class TestCoordinatorHook:
    def test_rejected_verdict_recorded_and_unchanged(self) -> None:
        from dast.ai.coordinator import Coordinator
        with patch("dast.ai.red_team.validate",
                   new=AsyncMock(return_value=(False, 0.2, "nah [judge rejected (x=False)]"))):
            ok = asyncio.run(Coordinator._validate(_finding(), _target()))
        assert ok is False
        (rec,) = audit.list()
        assert rec["verdict"] == "rejected" and rec["category"] == "judge_rejected"
        assert rec["attack_type"] == "xss" and rec["host"] == "app.test"

    def test_held_for_review_verdict(self) -> None:
        from dast.ai.coordinator import Coordinator
        f = _finding(needs_review=True)
        with patch("dast.ai.red_team.validate",
                   new=AsyncMock(return_value=(False, 0.8, "AI unavailable — held for review"))):
            asyncio.run(Coordinator._validate(f, _target()))
        (rec,) = audit.list()
        assert rec["verdict"] == "held_for_review" and rec["category"] == "ai_unavailable"

    def test_confirmed_is_not_recorded(self) -> None:
        from dast.ai.coordinator import Coordinator
        with patch("dast.ai.red_team.validate",
                   new=AsyncMock(return_value=(True, 0.95, "[judge confirmed (5/5 criteria met)]"))):
            assert asyncio.run(Coordinator._validate(_finding(), _target())) is True
        assert audit.list() == []

    def test_audit_failure_never_breaks_validation(self) -> None:
        from dast.ai.coordinator import Coordinator
        with patch("dast.ai.red_team.validate",
                   new=AsyncMock(return_value=(False, 0.1, "no"))), \
             patch("dast.ai.validator_audit.audit.record", side_effect=RuntimeError("x")):
            assert asyncio.run(Coordinator._validate(_finding(), _target())) is False


def test_route_lists_and_clears(monkeypatch) -> None:
    from fastapi.testclient import TestClient
    from dast.proxy.dashboard_server import build_app
    from dast.proxy.session_store import SessionStore

    async def _noop(ctx):
        return None

    monkeypatch.setattr("dast.proxy.api.status_routes.prefetch_ai_status", _noop)
    audit.record(url="http://app.test/s", method="GET", attack_type="xss", title="t",
                 confidence=0.2, verdict="rejected", reason="nah")
    app = build_app(store=SessionStore(), scan_queue=asyncio.Queue())
    with TestClient(app, base_url="http://127.0.0.1") as client:
        body = client.get("/api/ai/validator-verdicts?attack_type=xss").json()
        assert [v["title"] for v in body["verdicts"]] == ["t"]
        assert body["counts"] == {"llm_rejected": 1}
        assert client.get("/api/ai/validator-verdicts?attack_type=sqli").json()["verdicts"] == []
        assert client.post("/api/ai/validator-verdicts/clear").json() == {"ok": True}
        assert client.get("/api/ai/validator-verdicts").json()["verdicts"] == []
