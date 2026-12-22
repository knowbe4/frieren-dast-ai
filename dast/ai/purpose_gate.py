"""Central switchboard for per-feature LLM call purposes.

The dashboard exposes feature toggles that historically were persisted but
never consulted (``llm_planner``, ``llm_validator``, ``passive_ai``,
``discovery_llm_classify``). Disabling them still issued LLM calls — and on a
machine with no provider credentials every call burned time in the provider
health cooldown instead of falling straight through to the deterministic path.

This module is the single place those flags are translated into a set of
disabled *purposes*. ``bedrock_client._invoke_raw`` checks it before doing any
provider work, so a disabled feature can never accidentally reach the network.
Defaults to everything enabled: CLI/copilot callers that never configure a
scan keep working exactly as before.
"""

from __future__ import annotations

import math
import threading
from typing import Any, Dict, FrozenSet, Optional, Set, Tuple

# scan-config flag -> LLM purposes it disables when false.
# Every scan-pipeline purpose must be classified here so disabling AI features
# in Scan Settings truly stops agent-internal LLM calls too (A10), not only the
# top-level coordinator planner/validator.
_FLAG_PURPOSES: Dict[str, Tuple[str, ...]] = {
    # The planner switch owns planning, probe classification, and LLM-assisted
    # payload generation/mutation/hinting across scan agents.
    "llm_planner": (
        "planner",
        "baseline_classifier",
        "probe_classifier",
        "mutator",
        "payload_gen",
        "payload_mutation",
        "bola_hint_probes",
        "race_gate",
        "chain_inventor",
        "chain_planner",
    ),
    # The validator switch owns exploit verdicts — both the central red-team
    # validator and agent-internal LLM verdicts (IDOR, BOLA, race, response).
    "llm_validator": (
        "validator",
        "idor",
        "idor_cross_session",
        "bola_verdict",
        "race_verdict",
        "response_analyzer",
    ),
    # Passive AI validation (generic passive rules + GraphQL passive analyzer).
    "passive_ai": (
        "passive_validate",
        "graphql_validate",
    ),
    "discovery_llm_classify": ("suggestions",),
}

# Interactive / standalone / non-scan-pipeline purposes that must NEVER be
# silenced by the automated scan switches. Listed explicitly so the drift test
# in tests/unit/test_ai_feature_toggles.py fails if a new ``purpose="..."``
# call site is added to the codebase without being classified.
NON_SCAN_PURPOSES: FrozenSet[str] = frozenset({
    "copilot_step",
    "copilot_repair",
    "attack_subagent_step",
    "login_llm",
    "explore",
    "app_context",
    "threat_model",
    "triage_agent",
    "triage_second_pass",
    "triage_verdict_http",
    "triage_analyse",
    "triage_repair_url",
    "triage_dns",
    "triage_ssrf",
    "triage_enrich",
    "code_endpoints",
    "code_hypotheses",
    "import_parse",
    "endpoint_infer",
})

SCAN_PIPELINE_PURPOSES: FrozenSet[str] = frozenset(
    purpose for purposes in _FLAG_PURPOSES.values() for purpose in purposes
)

ALL_CLASSIFIED_PURPOSES: FrozenSet[str] = SCAN_PIPELINE_PURPOSES | NON_SCAN_PURPOSES

_DISABLED: Set[str] = set()


class AiPurposeDisabledError(RuntimeError):
    """Raised when a caller requests an LLM purpose the operator disabled.

    Deliberately NOT a subclass of ``AiUnavailableError``: a disabled feature is
    a configuration choice, not a provider outage, so it must never pause the
    scan queue or trigger provider failover/cooldown logic.
    """

    def __init__(self, purpose: str):
        self.purpose = purpose
        super().__init__(
            f"LLM purpose '{purpose}' is disabled by scan configuration"
        )


class AiBudgetExhaustedError(AiPurposeDisabledError):
    """The run's LLM call budget is spent. A subclass of the
    disabled-purpose error on purpose: callers already fall back to their
    deterministic path for it, and it must never pause the scan queue."""

    def __init__(self, purpose: str, limit: int):
        self.limit = limit
        RuntimeError.__init__(
            self, f"LLM call budget exhausted ({limit} calls) — '{purpose}' runs deterministic"
        )
        self.purpose = purpose


class AiCostCapReachedError(AiBudgetExhaustedError):
    """The run's dollar cap is spent. Callers degrade exactly as they do when
    the call budget is spent."""

    def __init__(self, purpose: str, limit_usd: float):
        self.limit = limit_usd
        RuntimeError.__init__(
            self, f"LLM cost cap reached (US$ {limit_usd:.2f}) — '{purpose}' runs deterministic"
        )
        self.purpose = purpose


# Per-run cap on LLM calls that reach a provider (cache hits are free and never
# counted). 0 = unlimited. A "run" (the window the count covers) starts when an
# autonomous run begins with no other autonomous run already active — concurrent
# runs share the one window — or when the limit itself changes. Ambient scanning
# between runs counts toward the current window. Setting a NEW limit starts a
# fresh count; re-applying the same config does not.
_MAX_CALL_BUDGET = 1_000_000
_budget_lock = threading.Lock()
_budget = {"limit": 0, "used": 0, "refused": 0}

# Dollar cap over the same window as the call budget. A call is priced after it
# returns, so calls already in flight when the cap is crossed still complete:
# the final cost can pass the cap by those few calls. Unlike the call budget,
# changing the cap keeps what was spent — raising it mid-run adds room, it does
# not forget the money already gone.
_MAX_COST_CAP_USD = 100_000.0
_cost: Dict[str, Any] = {"limit_usd": 0.0, "spent_usd": 0.0, "refused": 0}
_unpriced_models: Set[str] = set()


def set_call_budget(limit: Any) -> int:
    try:
        value = max(0, min(_MAX_CALL_BUDGET, int(limit or 0)))
    except (TypeError, ValueError):
        value = 0
    with _budget_lock:
        if value != _budget["limit"]:
            _budget.update(limit=value, used=0, refused=0)
    return value


def consume_call(purpose: str) -> None:
    """Count one provider call; raise AiBudgetExhaustedError once spent."""
    with _budget_lock:
        cap = _cost["limit_usd"]
        if cap and _cost["spent_usd"] >= cap:
            _cost["refused"] += 1
            raise AiCostCapReachedError(purpose, cap)
        limit = _budget["limit"]
        if limit and _budget["used"] >= limit:
            _budget["refused"] += 1
            raise AiBudgetExhaustedError(purpose, limit)
        _budget["used"] += 1


def budget_status() -> dict:
    with _budget_lock:
        status = dict(_budget)
    status["remaining"] = max(0, status["limit"] - status["used"]) if status["limit"] else None
    return status


def set_cost_cap(limit_usd: Any) -> float:
    try:
        value = float(limit_usd or 0)
    except (TypeError, ValueError, OverflowError):
        value = 0.0
    value = min(_MAX_COST_CAP_USD, value) if math.isfinite(value) and value > 0 else 0.0
    with _budget_lock:
        _cost["limit_usd"] = value
    return value


def add_cost(usd: float, *, unpriced_model: str = "") -> bool:
    """Charge one finished call to the run. ``unpriced_model`` names a model the
    price table does not know. Returns True the first time it is seen."""
    with _budget_lock:
        _cost["spent_usd"] += max(0.0, usd)
        first = bool(unpriced_model) and unpriced_model not in _unpriced_models
        if first:
            _unpriced_models.add(unpriced_model)
        return first


def cost_status() -> dict:
    with _budget_lock:
        status = dict(_cost)
        status["unpriced_models"] = sorted(_unpriced_models)
    limit, spent = status["limit_usd"], status["spent_usd"]
    status["remaining_usd"] = round(max(0.0, limit - spent), 6) if limit else None
    status["spent_usd"] = round(spent, 6)
    return status


def reset_call_budget() -> None:
    """Start a new run's count (calls and dollars) under the same limits."""
    with _budget_lock:
        _budget.update(used=0, refused=0)
        _cost.update(spent_usd=0.0, refused=0)
        _unpriced_models.clear()


def configure_from_scan_config(config: Optional[dict]) -> Set[str]:
    """Recompute the disabled-purpose set from a scan-config dict.

    Returns the new set so callers/tests can assert on it. A missing flag means
    "enabled" (the historical default); only an explicit ``False`` disables.
    """
    disabled: Set[str] = set()
    if config:
        for flag, purposes in _FLAG_PURPOSES.items():
            if config.get(flag) is False:
                disabled.update(purposes)
    _DISABLED.clear()
    _DISABLED.update(disabled)
    if config and "llm_call_budget" in config:
        set_call_budget(config.get("llm_call_budget"))
    if config and "llm_cost_budget_usd" in config:
        set_cost_cap(config.get("llm_cost_budget_usd"))
    if config and "llm_prices" in config:
        from dast.ai import llm_cost
        llm_cost.set_prices(config.get("llm_prices"))
    return set(_DISABLED)


def is_enabled(purpose: str) -> bool:
    """True when ``purpose`` may call the LLM. Empty purpose is never gated."""
    return not purpose or purpose not in _DISABLED


def disabled_purposes() -> Set[str]:
    return set(_DISABLED)


def reset() -> None:
    """Restore the all-enabled default (tests / CLI lifecycles)."""
    _DISABLED.clear()
    with _budget_lock:
        _budget.update(limit=0, used=0, refused=0)
        _cost.update(limit_usd=0.0, spent_usd=0.0, refused=0)
        _unpriced_models.clear()
    from dast.ai import llm_cost
    llm_cost.set_prices(None)
