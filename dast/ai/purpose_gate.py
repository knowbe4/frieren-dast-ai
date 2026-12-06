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

from typing import Dict, FrozenSet, Optional, Set, Tuple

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
    return set(_DISABLED)


def is_enabled(purpose: str) -> bool:
    """True when ``purpose`` may call the LLM. Empty purpose is never gated."""
    return not purpose or purpose not in _DISABLED


def disabled_purposes() -> Set[str]:
    return set(_DISABLED)


def reset() -> None:
    """Restore the all-enabled default (tests / CLI lifecycles)."""
    _DISABLED.clear()
