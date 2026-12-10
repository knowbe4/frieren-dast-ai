"""Per-purpose LLM refusal rate + one-shot alert."""

import pytest

from dast.ai import llm_recorder as rec


@pytest.fixture(autouse=True)
def _isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(rec, "_CALLS_DIR", tmp_path)
    rec.clear()
    yield
    rec.clear()


def _calls(purpose, ok, blocked, cache_hits=0):
    for _ in range(ok):
        rec.record_call(purpose=purpose, outcome="ok")
    for _ in range(blocked):
        rec.record_call(purpose=purpose, outcome="safety_block")
    for _ in range(cache_hits):
        rec.record_call(purpose=purpose, outcome="cache_hit", cache_hit=True)


def test_rates_per_purpose_worst_first() -> None:
    _calls("planner", ok=9, blocked=1)
    _calls("validator", ok=2, blocked=8)
    rows = rec.refusal_summary()["by_purpose"]
    assert [r["purpose"] for r in rows] == ["validator", "planner"]
    assert rows[0]["rate"] == 0.8 and rows[0]["alert"] is True
    assert rows[1]["rate"] == 0.1 and rows[1]["alert"] is False


def test_cache_hits_do_not_dilute_the_rate() -> None:
    _calls("judge", ok=0, blocked=10, cache_hits=40)
    (row,) = rec.refusal_summary()["by_purpose"]
    assert row["calls"] == 10 and row["rate"] == 1.0


def test_alert_fires_once_and_needs_min_calls(monkeypatch) -> None:
    events = []
    monkeypatch.setattr("dast.proxy.plugin_manager.log_event",
                        lambda *a, **k: events.append(a))
    _calls("exploit", ok=0, blocked=rec._REFUSAL_MIN_CALLS - 1)
    assert events == []
    _calls("exploit", ok=0, blocked=5)
    assert len(events) == 1 and "exploit" in events[0][2]


def test_usage_snapshot_and_clear() -> None:
    _calls("planner", ok=1, blocked=1)
    assert rec.usage_snapshot()["refusals"]["by_purpose"][0]["purpose"] == "planner"
    rec.clear()
    assert rec.refusal_summary()["by_purpose"] == []
