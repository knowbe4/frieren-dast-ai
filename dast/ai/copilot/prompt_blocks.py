"""Reusable copilot prompt blocks — app-context leads, evidence router, coverage.

The autonomous driver (``copilot_service``) has always injected these blocks
into its turn templates; the INTERACTIVE step prompt did not, so a chat session
got none of the routing intelligence the driver took for granted. The builders
were extracted here as PURE functions of ``(store, hosts)`` so both callers
share one implementation and neither imports the other (``copilot_service``
pulls the dashboard layer; ``session.py`` must not).

All builders fail-open to "" — a missing block is a byte saving for the prompt,
never an error. Content derived from observed target traffic (endpoint paths,
risk-area names) is attacker-influenceable, so it is fenced with
``prompt_safety.wrap_untrusted`` where it is interpolated.
"""

from __future__ import annotations

from typing import Any, List, Sequence

from dast.ai.prompt_safety import wrap_untrusted
from dast.utils.logger import get_logger

logger = get_logger(__name__)

_MAX_LEAD_PROFILES = 3
_MAX_FOLLOW_UP_LINES = 6


def _host_names(hosts: Sequence[str]) -> set:
    """Focus set as bare lowercase hostnames ('host:port' tolerated)."""
    return {h.split(":")[0].lower() for h in (hosts or []) if h}


def leads_block(store: Any, hosts: Sequence[str]) -> str:
    """App-context leads for the focus hosts — concrete vuln hypotheses from the
    discovery engine's profiles, so the copilot chases them ITSELF instead of
    asking the operator. "" when nothing is profiled yet."""
    if store is None:
        return ""
    try:
        profiles = store.discovery_engine.all_app_profiles()
    except Exception as exc:  # noqa: BLE001 — leads are best-effort
        logger.debug("leads block unavailable", error=str(exc))
        return ""
    focus = _host_names(hosts)
    blocks: List[str] = []
    for host, profile in profiles.items():
        if focus and host.split(":")[0].lower() not in focus:
            continue
        try:
            hint = profile.to_coordinator_hint()
        except Exception as exc:  # noqa: BLE001
            logger.debug("lead hint unavailable", host=host, error=str(exc))
            continue
        if hint:
            # The hypotheses were written by a model that read the target's traffic,
            # so they inherit its influence and are fenced like any other target text.
            blocks.append(f"[{host}]\n" + wrap_untrusted(hint, "app_intelligence"))
    if not blocks:
        return ""
    return "App-context leads — chase and TEST these first:\n" + "\n\n".join(
        blocks[:_MAX_LEAD_PROFILES])


def router_block(store: Any, hosts: Sequence[str]) -> str:
    """Evidence-driven 'recommended next actions / AVOID' block — deterministic
    routing from observed signals (id → sqli/idor, AI endpoint → llm_injection,
    MySQL → avoid MSSQL, GraphQL → sweep) that shrinks as things get tested.
    "" when there is nothing to recommend yet."""
    if store is None:
        return ""
    try:
        from dast.ai.evidence_router import RouterEvidence, route
        parts: List[str] = []
        for host in _host_names(hosts):
            plan = route(RouterEvidence.from_store(store, host))
            block = plan.to_prompt_block()
            if block:
                parts.append(block)
        return "\n\n".join(parts)
    except Exception as exc:  # noqa: BLE001 — routing is advisory
        logger.debug("router block unavailable", error=str(exc))
        return ""


def coverage_block(store: Any, hosts: Sequence[str]) -> str:
    """Coverage-ledger block for the focus hosts — what has already been
    recorded per host (reported / cleared) and which follow-ups are still open.
    Reminds the central invariant: a risk class with NO entry is UNEXAMINED,
    never clean. "" when the ledger has no rows for any focus host."""
    try:
        from dast.coverage.ledger import snapshot
        snap = snapshot()
    except Exception as exc:  # noqa: BLE001
        logger.debug("coverage block unavailable", error=str(exc))
        return ""
    focus = _host_names(hosts)
    rows = [(h, d) for h, d in snap.get("hosts", {}).items()
            if not focus or h.split(":")[0].lower() in focus]
    if not rows:
        return ""
    lines: List[str] = [
        "Coverage ledger — outcomes already recorded on this run. A risk class "
        "with no entry here is UNEXAMINED, not clean:"]
    for host, data in rows[:_MAX_LEAD_PROFILES]:
        outcomes = data.get("outcomes") or {}
        hist = ", ".join(f"{k}: {v}" for k, v in sorted(outcomes.items()))
        line = f"- {host}: {data.get('entries', 0)} outcome(s)"
        if hist:
            line += f" ({hist})"
        lines.append(line)
        follow_ups = data.get("needs_follow_up") or []
        if follow_ups:
            lines.append(
                "  open follow-ups (finish these): "
                + wrap_untrusted(", ".join(follow_ups[:_MAX_FOLLOW_UP_LINES]),
                                 "coverage_follow_ups"))
    try:
        from dast.coverage.plan import build_plan, open_items
        plan = build_plan(store)
        plan["surfaces"] = [s for s in plan["surfaces"]
                            if not focus or s["host"].split(":")[0] in focus]
        missing = open_items(plan, _MAX_FOLLOW_UP_LINES)
    except Exception as exc:  # noqa: BLE001
        logger.debug("coverage plan unavailable", error=str(exc))
        missing = []
    if missing:
        lines.append("Endpoints with most classes still not examined:\n"
                     + wrap_untrusted("\n".join(missing), "coverage_plan"))
    return "\n".join(lines)


def graphql_sweep_block(store: Any) -> str:
    """Workflow guidance for graphql_sweep — emitted when any introspected
    endpoint still has untested operations. "" otherwise. Never raises."""
    try:
        schemas = getattr(store, "graphql_schemas", None) or {}
        tested_ops = getattr(store, "graphql_tested_ops", None) or {}
        for url, schema in schemas.items():
            if not isinstance(schema, dict) or not schema.get("introspected", True):
                continue
            queries = schema.get("queries") or {}
            mutations = schema.get("mutations") or {}
            total = len(queries) + len(mutations)
            if total == 0:
                continue
            tested = tested_ops.get(url) or set()
            if len(tested) < total:
                return (
                    "GraphQL sweep workflow:\n"
                    "- After introspecting a GraphQL endpoint, always run graphql_sweep "
                    "before hand-picking individual operations.\n"
                    "- graphql_sweep is resumable — call it again if operations_remaining > 0.\n"
                    "- Focus deeper testing (sqli_probe, idor checks) on flagged operations "
                    "(those that returned data)."
                )
        return ""
    except Exception as exc:  # noqa: BLE001
        logger.debug("graphql sweep block unavailable", error=str(exc))
        return ""


def hypothesis_block(store: Any, hosts: Sequence[str]) -> str:
    """Human-pentester business, stateful-form, and multi-session authz hypotheses
    derived deterministically from captured traffic. Returns '' when none exist so
    quiet/minimal stores pay zero prompt bytes."""
    if store is None:
        return ""
    try:
        from dast.ai.copilot.todolist import derive_business_hypotheses
        from dast.app_knowledge.store import builtin_playbook_for_patterns

        hyps = derive_business_hypotheses(store, hosts)
        untested = [h for h in hyps if h.status == "untested"]
        if not untested:
            return ""
        lines: List[str] = []
        has_double = False
        has_upload = False
        has_csrf = False
        for h in untested[:6]:
            eid_part = f" (entry_id={h.entry_id})" if h.entry_id else ""
            lines.append(
                f"- [{h.category}] {h.endpoint}{eid_part}: {h.hypothesis} "
                f"-> use `{h.recommended_tool}`"
            )
            if h.category == "form_workflow":
                low = h.hypothesis.lower()
                has_double = has_double or ("double-url-encoded" in low)
                has_upload = has_upload or ("file-upload" in low)
                has_csrf = has_csrf or ("csrf" in low)
        out = (
            "Human-pentester business & workflow hypotheses (test these directly rather "
            "than relying on generic payload fuzzing):\n"
            + wrap_untrusted("\n".join(lines), "business_hypotheses")
        )
        playbook = builtin_playbook_for_patterns(
            has_double_encoded=has_double,
            has_chunked_upload=has_upload,
            has_csrf_form=has_csrf,
        )
        if playbook:
            out += "\n" + playbook
        return out
    except Exception as exc:  # noqa: BLE001
        logger.debug("hypothesis block unavailable", error=str(exc))
        return ""


def guidance_blocks(store: Any, hosts: Sequence[str]) -> str:
    """All guidance blocks joined — the one call the interactive turn makes.
    "" when no block has anything to say (prompt stays byte-identical)."""
    parts = [b for b in (
        leads_block(store, hosts),
        hypothesis_block(store, hosts),
        router_block(store, hosts),
        coverage_block(store, hosts),
        graphql_sweep_block(store),
    ) if b]
    return "\n\n".join(parts)
