"""Dollar cap on LLM calls: prices, charging and the refusal once spent."""

import pytest

from dast.ai import llm_cost, llm_recorder
from dast.ai import purpose_gate as pg


@pytest.fixture(autouse=True)
def _clean(tmp_path, monkeypatch):
    monkeypatch.setattr(llm_recorder, "_CALLS_DIR", tmp_path / "calls")
    pg.reset()
    llm_recorder.clear()
    yield
    pg.reset()
    llm_recorder.clear()


M = 1_000_000


@pytest.mark.parametrize("model,expected", [
    ("claude-opus-5-6", (4, 20)),
    ("claude-opus-5", (5, 25)),
    ("claude-opus-4-20250514", (15, 75)),                      # a date is not a version
    ("claude-sonnet-4-5-20250929", (3, 15)),
    ("claude-sonnet-5[1m]", (2, 10)),
    ("claude-haiku-4-5@20251001", (1, 5)),
    ("global.anthropic.claude-opus-4-6-v1:0", (5, 25)),
    ("arn:aws:bedrock:us-east-1:123456789012:inference-profile/global.anthropic.claude-opus-4-6-v1",
     (5, 25)),
])
def test_list_price_from_the_ids_providers_use(model, expected) -> None:
    price = llm_cost.price_for(model)
    assert (price.input, price.output) == expected


def test_regional_endpoint_costs_ten_percent_more() -> None:
    price = llm_cost.price_for("us.anthropic.claude-sonnet-4-6")
    assert (price.input, price.output) == pytest.approx((3.3, 16.5))


@pytest.mark.parametrize("model", [
    "", "gpt-4o", "glm-4.6", "claude-opus-9-9", "claude-3-5-sonnet-20241022",
    "arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/abc123",
])
def test_unknown_model_has_no_price(model) -> None:
    assert llm_cost.price_for(model) is None


def test_cost_counts_each_kind_of_token_at_its_own_price() -> None:
    usage = {"input_tokens": M, "output_tokens": M, "cache_read_input_tokens": M,
             "cache_creation_input_tokens": 2 * M,
             "cache_creation": {"ephemeral_1h_input_tokens": M}}
    # 4 input + 20 output + 0.20 read + 5 five-minute write + 8 one-hour write
    assert llm_cost.cost_usd("claude-opus-5-6", usage) == (pytest.approx(37.2), True)


def test_openai_shape_does_not_charge_cached_input_twice() -> None:
    llm_cost.set_prices("m=2/8/1")
    usage = {"prompt_tokens": M, "completion_tokens": M,
             "prompt_tokens_details": {"cached_tokens": M // 2}}
    assert llm_cost.cost_usd("m", usage) == (pytest.approx(1 + 0.5 + 8), True)


def test_long_prompt_price_counts_cached_tokens_in_the_prompt() -> None:
    short, _ = llm_cost.cost_usd("claude-haiku-5-5", {"input_tokens": 100_000})
    long, _ = llm_cost.cost_usd("claude-haiku-5-5",
                                {"input_tokens": 100_000, "cache_read_input_tokens": 1})
    assert short == pytest.approx(0.01)
    assert long == pytest.approx(0.05, abs=1e-6)


def test_unknown_model_is_charged_the_highest_price_and_named() -> None:
    cost, known = llm_cost.cost_usd("mystery", {"input_tokens": M, "output_tokens": M})
    highest = max(p.input + p.output for p in llm_cost._LIST_PRICES.values())
    assert (cost, known) == (highest, False)
    llm_recorder.record_call(model="mystery", usage={"input_tokens": M})
    status = llm_recorder.usage_snapshot()["cost_budget"]
    assert status["unpriced_models"] == ["mystery"] and status["spent_usd"] > 0


def test_operator_price_wins_and_zero_is_a_price() -> None:
    llm_cost.set_prices("local-model=0/0, claude-opus-5-6=1/2")
    assert llm_cost.cost_usd("Local-Model", {"input_tokens": M}) == (0.0, True)
    assert llm_cost.price_for("claude-opus-5-6").output == 2
    llm_cost.set_prices({"x:7b": {"input": 1, "output": 2, "cache_read": 0.1}})
    assert llm_cost.price_for("x:7b").cache_read == 0.1
    assert llm_cost.price_for("claude-opus-5-6").output == 20    # replaced, not merged


@pytest.mark.parametrize("bad", [
    "model", "m=1", "m=a/b", "m=-1/2", "m=nan/1", "=1/2", "m=1/2/3/4", {"m": {"input": 1}}, 7, {"m": 3},
])
def test_unreadable_price_is_an_error(bad) -> None:
    with pytest.raises(ValueError):
        llm_cost.parse_prices(bad)


@pytest.mark.parametrize("usage", [None, [], "x", {"input_tokens": "x"}, {"output_tokens": -5}])
def test_odd_usage_costs_nothing_and_never_raises(usage) -> None:
    assert llm_cost.cost_usd("claude-opus-5-6", usage) == (0.0, True)


def test_cap_refuses_once_spent_as_a_disabled_purpose() -> None:
    pg.set_cost_cap(5)
    pg.consume_call("planner")
    llm_recorder.record_call(model="claude-opus-5-6", usage={"input_tokens": M})
    pg.consume_call("planner")                        # 4 of 5 spent
    llm_recorder.record_call(model="claude-opus-5-6", usage={"input_tokens": M})
    with pytest.raises(pg.AiPurposeDisabledError) as exc:   # callers already degrade on this
        pg.consume_call("validator")
    assert isinstance(exc.value, pg.AiCostCapReachedError) and "US$ 5.00" in str(exc.value)
    status = pg.cost_status()
    assert (status["spent_usd"], status["remaining_usd"], status["refused"]) == (8.0, 0.0, 1)
    assert pg.budget_status()["used"] == 2            # a refused call is not counted


def test_raising_the_cap_keeps_the_spend_and_a_new_run_clears_it() -> None:
    pg.configure_from_scan_config({"llm_cost_budget_usd": 1})
    pg.add_cost(1.5)
    pg.configure_from_scan_config({"llm_cost_budget_usd": 2})
    assert pg.cost_status()["remaining_usd"] == 0.5
    pg.reset_call_budget()
    status = pg.cost_status()
    assert (status["limit_usd"], status["spent_usd"]) == (2.0, 0.0)


@pytest.mark.parametrize("bad", [-1, "x", None, float("nan"), float("inf")])
def test_unusable_cap_means_no_cap(bad) -> None:
    assert pg.set_cost_cap(bad) == 0


def test_cache_hits_are_free() -> None:
    llm_recorder.record_call(model="mystery", usage={"input_tokens": M}, cache_hit=True,
                             outcome="cache_hit")
    status = pg.cost_status()
    assert status["spent_usd"] == 0 and status["unpriced_models"] == []


def test_chokepoint_prices_the_model_that_answered(monkeypatch) -> None:
    from dast.ai import bedrock_client as bc
    monkeypatch.setattr(bc, "_resolve_model", lambda _m: "claude-opus-5-6")
    monkeypatch.setattr(bc, "get_active_provider", lambda: "anthropic")
    monkeypatch.setattr(bc, "_failover_chain", lambda p: [p])
    monkeypatch.setattr(bc, "_provider_candidates",
                        lambda p, m: ["claude-opus-5-6", "claude-sonnet-5-6"])
    monkeypatch.setattr(bc, "_refused_models", set())

    def one(_provider, _body, model):
        if "opus" in model:
            raise RuntimeError("overloaded")
        return {"content": [{"type": "text", "text": "ok"}], "usage": {"input_tokens": M}}
    monkeypatch.setattr(bc, "_invoke_one", one)
    bc._invoke_raw("s", "u", None, 10, 0.0, False, None, purpose="planner")
    assert pg.cost_status()["spent_usd"] == 2.0       # Sonnet's price, not Opus's


def test_price_for_a_configured_alias_is_used_when_the_answering_name_has_none() -> None:
    llm_cost.set_prices("my-alias=1/1")
    llm_recorder.record_call(model="my-alias", served_model="vendor/internal-name",
                             usage={"prompt_tokens": M})
    assert pg.cost_status()["spent_usd"] == 1.0 and pg.cost_status()["unpriced_models"] == []


def test_settings_route_saves_and_validates(monkeypatch) -> None:
    import asyncio

    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from dast.ai import bedrock_client
    from dast.proxy.api.context import DashboardContext
    from dast.proxy.api.settings_routes import make_router
    monkeypatch.setattr(bedrock_client, "set_tiered_models", lambda **_k: None)
    ctx = DashboardContext(store=None, scan_queue=asyncio.Queue(), scan_config={})
    app = FastAPI()
    app.include_router(make_router(ctx))
    client = TestClient(app)
    ok = client.post("/api/scan-config", json={"llm_cost_budget_usd": 2.5, "llm_prices": "m=1/2"})
    assert ok.status_code == 200 and pg.cost_status()["limit_usd"] == 2.5
    assert client.get("/api/scan-config").json()["llm_prices"] == "m=1/2"
    for bad in ({"llm_cost_budget_usd": "x"}, {"llm_cost_budget_usd": -1}, {"llm_prices": "m"}):
        assert client.post("/api/scan-config", json=bad).status_code == 400
    assert pg.cost_status()["limit_usd"] == 2.5
