"""Per-run LLM call budget."""

import pytest

from dast.ai import purpose_gate as pg


@pytest.fixture(autouse=True)
def _clean():
    pg.reset()
    yield
    pg.reset()


def test_unlimited_by_default() -> None:
    for _ in range(50):
        pg.consume_call("planner")
    assert pg.budget_status()["limit"] == 0 and pg.budget_status()["remaining"] is None


def test_budget_refuses_after_limit_as_a_disabled_purpose() -> None:
    pg.set_call_budget(3)
    for _ in range(3):
        pg.consume_call("planner")
    with pytest.raises(pg.AiPurposeDisabledError) as exc:   # callers already degrade on this
        pg.consume_call("validator")
    assert isinstance(exc.value, pg.AiBudgetExhaustedError) and exc.value.purpose == "validator"
    st = pg.budget_status()
    assert (st["used"], st["refused"], st["remaining"]) == (3, 1, 0)


def test_reapplying_same_config_keeps_count_new_limit_resets() -> None:
    pg.configure_from_scan_config({"llm_call_budget": 5})
    pg.consume_call("x")
    pg.configure_from_scan_config({"llm_call_budget": 5, "llm_planner": True})
    assert pg.budget_status()["used"] == 1
    pg.configure_from_scan_config({"llm_call_budget": 10})
    assert pg.budget_status()["used"] == 0
    pg.consume_call("x")
    pg.reset_call_budget()
    assert pg.budget_status() == {"limit": 10, "used": 0, "refused": 0, "remaining": 10}


@pytest.mark.parametrize("bad,expected", [(-5, 0), ("abc", 0), (None, 0), ("7", 7), (10**9, 1_000_000)])
def test_limit_is_sanitised(bad, expected) -> None:
    assert pg.set_call_budget(bad) == expected


def test_chokepoint_enforces_budget_before_any_provider_work(monkeypatch) -> None:
    from dast.ai import bedrock_client
    pg.set_call_budget(1)
    pg.consume_call("planner")

    def boom(*a, **k):
        raise AssertionError("provider must not be reached when the budget is spent")
    monkeypatch.setattr(bedrock_client, "_invoke_provider", boom, raising=False)
    with pytest.raises(pg.AiBudgetExhaustedError):
        bedrock_client._invoke_raw("s", "u", None, 10, 0.0, False, None, purpose="planner")


def test_usage_snapshot_exposes_budget() -> None:
    from dast.ai import llm_recorder
    pg.set_call_budget(4)
    assert llm_recorder.usage_snapshot()["call_budget"]["limit"] == 4
