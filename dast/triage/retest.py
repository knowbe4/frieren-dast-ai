"""Retest a recorded finding by proving it again with its class's own oracle.

A black-box retest cannot read "fixed" off a status code: an expired session, a WAF
block, a moved route and a patched endpoint can all answer 403. So a retest here is a
scan of ONE class (on ONE parameter, for injections) with the same agent and oracle the
scan uses, wrapped in controls, with three outcomes:

- ``still_reproducible`` — the oracle confirmed the vulnerability again.
- ``fixed`` — the original finding was proven by this oracle, the endpoint still answers
  the unmodified request as it did when captured (before AND after the probes), and the
  oracle came back clean twice.
- ``cannot_confirm`` — anything else, with the reason.

``fixed`` is the claim that closes a ticket, so every doubt resolves to
``cannot_confirm``.
"""

from __future__ import annotations

import dataclasses
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from dast.triage.auth_wall import looks_like_auth_wall
from dast.utils import scan_window
from dast.utils.logger import get_logger

logger = get_logger(__name__)

STILL_REPRODUCIBLE = "still_reproducible"
FIXED = "fixed"
CANNOT_CONFIRM = "cannot_confirm"

# One clean pass can be a dropped probe; two independent ones are the bar for "fixed".
CLEAN_ROUNDS = 2
ROUND_BUDGET_SECONDS = 150.0
# How alike the captured and live answers to the unmodified request must be.
_SAME_PAGE_SHARE = 0.5
_COMPARED_CHARS = 20_000

# Labels that say who reported the finding, not that an oracle proved it.
_UNPROVEN_LABELS = frozenset({"copilot", "imported", "unvalidated", "passive", "ai"})
# A clean run of these does not show absence: the outcome depends on timing races,
# model sampling, or a callback that may simply not have arrived.
_INCONCLUSIVE_WHEN_CLEAN = frozenset({"race_condition", "request_smuggling", "llm_injection"})
# Classes whose ``parameter`` names the injected field. For the others it names a
# technique or the request itself ("Origin", "(request)"), so the endpoint is the unit.
_PER_PARAMETER = frozenset({"sqli", "nosql", "ldap", "xpath", "type_juggling", "xss", "cmdi", "ssti", "xxe", "lfi", "ssrf",
                            "open_redirect", "ws_injection"})
_BLOCKING_OBSERVATIONS = {"waf_block": "a WAF blocked the probes",
                          "rate_limit": "the target rate-limited the probes"}


@dataclass
class RetestResult:
    verdict: str
    reason: str
    status: Optional[int] = None
    rounds: int = 0
    probes: int = 0
    proof: Dict[str, str] = field(default_factory=dict)

    def as_state(self, replayed_entry_id: str) -> Dict[str, Any]:
        state: Dict[str, Any] = {
            "verdict": self.verdict,
            "reason": self.reason,
            "at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "replayed_entry_id": replayed_entry_id,
            "rounds": self.rounds,
            "probes": self.probes,
        }
        if self.status is not None:
            state["status"] = self.status
        if self.proof:
            state["proof"] = dict(self.proof)
        return state


def record_retest(finding: Dict[str, Any], state: Dict[str, Any]) -> None:
    """Store ``state`` as the latest verdict and append it to the history. Earlier
    verdicts and the original evidence are never rewritten."""
    history = finding.get("retest_history")
    if not isinstance(history, list):
        # A finding retested before history existed keeps its one known verdict.
        previous = finding.get("retest_state")
        history = [previous] if isinstance(previous, dict) else []
    finding["retest_history"] = [*history, state]
    finding["retest_state"] = state


def _labels(finding: Dict[str, Any]) -> set:
    raw = finding.get("validated_by")
    values = raw if isinstance(raw, list) else [raw]
    return {str(v) for v in values if v}


def _clean_run_blocker(finding: Dict[str, Any], attack_type: str) -> str:
    """Why a clean run could NOT count as fixed for this finding ("" when it can)."""
    labels = _labels(finding)
    if finding.get("source") == "copilot" or finding.get("needs_review") \
            or not finding.get("confirmed") or not labels - _UNPROVEN_LABELS:
        return ("the scan oracle never proved this finding in the first place, so its clean "
                "result does not show a fix")
    if "oob_callback" in labels:
        return "the original proof was an out-of-band callback, and a missing callback proves nothing"
    if attack_type in _INCONCLUSIVE_WHEN_CLEAN:
        return "this class is not deterministic, so a clean run does not show a fix"
    return ""


def _decode(body: Any) -> str:
    return body.decode("utf-8", errors="replace") if isinstance(body, bytes) else str(body or "")


def _header(headers: Any, name: str) -> str:
    return next((str(v) for k, v in dict(headers or {}).items() if str(k).lower() == name), "")


def _same_page(captured: str, live: str) -> bool:
    """Whether two bodies are the same page, tolerating dynamic values. Compares the
    share of distinct words: a login or error page served with 200 shares few."""
    before, now = (set(re.findall(r"\w+", body[:_COMPARED_CHARS].lower())) for body in (captured, live))
    return not before or len(before & now) >= _SAME_PAGE_SHARE * len(before | now)


def _control_problem(entry: Any, resp: Any) -> str:
    """Compare the live answer to the unmodified request with the captured one."""
    if resp is None:
        return "the target did not answer the original request"
    original_status = getattr(entry, "response_status", None)
    original_body = _decode(getattr(entry, "response_body", None))
    status, body = resp.status_code, resp.text or ""
    was_wall = original_status is not None and looks_like_auth_wall(
        original_status, _header(getattr(entry, "response_headers", None), "location"), original_body)
    now_wall = looks_like_auth_wall(status, _header(resp.headers, "location"), body)
    if now_wall and (not was_wall or status != original_status):
        return f"the session is no longer accepted (HTTP {status}); refresh the login and retest"
    if original_status is None:
        return "" if status < 400 else f"the original request now fails (HTTP {status})"
    if status != original_status:
        return (f"the original request answered HTTP {original_status} when captured and HTTP "
                f"{status} now, so the endpoint is not comparable")
    if not _same_page(original_body, body):
        return "the original request now returns a different page, so the endpoint is not comparable"
    return ""


def _restrict_to_parameter(target: Any, parameter: str) -> None:
    matching = [p for p in (target.params or []) if p.get("name") == parameter]
    if matching:
        target.params = matching


async def retest_finding(entry: Any, finding: Dict[str, Any], **options: Any) -> RetestResult:
    """Prove ``finding`` again on ``entry``'s request (options: see ``_retest``), only
    inside the authorised testing hours. Never raises for target-side failures."""
    try:
        return await scan_window.run_inside(_retest(entry, finding, **options))
    except scan_window.WindowClosedError as exc:
        return RetestResult(CANNOT_CONFIRM, str(exc))


async def _retest(
    entry: Any,
    finding: Dict[str, Any],
    *,
    store: Any = None,
    proxy_port: Optional[int] = None,
    model_id: Optional[str] = None,
    use_llm_validator: bool = True,
) -> RetestResult:
    """Prove ``finding`` again on ``entry``'s request. Never raises for target-side
    failures; those are ``cannot_confirm``."""
    import dast.agents  # noqa: F401 — registers the agents
    from dast.ai.coordinator import Coordinator
    from dast.proxy.check_target_adapter import _entry_to_check_target
    from dast.scanners import active_checks

    attack_type = str(finding.get("attack_type") or "").strip().lower()
    if attack_type not in Coordinator._registry:
        return RetestResult(CANNOT_CONFIRM, f"no automatic oracle for class '{attack_type or 'unknown'}'")
    # The adapter may borrow a body for the entry it is given; never touch history.
    base = _entry_to_check_target(dataclasses.replace(entry), store=store, proxy_port=proxy_port)
    if base is None:
        return RetestResult(CANNOT_CONFIRM, "the request cannot be replayed safely")

    parameter = (str(finding.get("parameter") or "").strip()
                 if attack_type in _PER_PARAMETER else "")
    _restrict_to_parameter(base, parameter)
    base.only_attack_types = [attack_type]
    base.focus_attack_types = None
    if attack_type == "subdomain_takeover":  # the name may be one the page refers to
        base.related_hosts = [str(finding.get("parameter") or "")]
    proxy_url = f"http://127.0.0.1:{proxy_port}" if proxy_port else None

    async def _control() -> Any:
        async with active_checks._client(proxy_url, 30.0) as client:
            return await active_checks._send(client, base.method, base.url, base.headers,
                                             base.raw_body or base.body)

    result = RetestResult(CANNOT_CONFIRM, "")
    host = getattr(entry, "host", "") or ""
    await active_checks.acquire_host_scan_slot(host)
    try:
        before = await _control()
        result.status = before.status_code if before is not None else None
        problem = _control_problem(entry, before)
        if problem:
            result.reason = problem
            return result

        for _ in range(CLEAN_ROUNDS):
            outcome = await active_checks.run_active_checks(
                dataclasses.replace(base), proxy_url=proxy_url, model_id=model_id,
                budget_seconds=ROUND_BUDGET_SECONDS, return_outcome=True,
                use_llm_planner=False, use_llm_validator=use_llm_validator,
            )
            result.rounds += 1
            if _apply_round(result, outcome, attack_type, parameter):
                return result

        blocker = _clean_run_blocker(finding, attack_type)
        if blocker:
            result.reason = blocker
            return result
        problem = _control_problem(entry, await _control())
        if problem:
            result.reason = f"after the probes, {problem}"
            return result
    except Exception as exc:  # noqa: BLE001 — a failed retest is an inconclusive one
        logger.warning("retest failed", url=getattr(entry, "url", ""), error=str(exc))
        result.reason = f"the retest could not finish: {str(exc)[:160]}"
        return result
    finally:
        await active_checks.release_host_scan_slot(host)

    result.verdict = FIXED
    result.reason = (f"the {attack_type} oracle that proved it found nothing in {result.rounds} "
                     "runs, and the endpoint still answers the original request normally")
    return result


def _apply_round(result: RetestResult, outcome: Any, attack_type: str, parameter: str) -> bool:
    """Fold one oracle run into ``result``. True when it settles the retest; False when
    the run was a valid clean one and the next step may proceed."""
    runs = [r for r in outcome.agent_runs if r.attack_type == attack_type]
    result.probes += sum(r.probes for r in runs)

    same_class: List[Any] = [f for f in outcome.findings if f.attack_type == attack_type]
    proven = [f for f in same_class if not getattr(f, "needs_review", False)]
    here = [f for f in proven if not parameter or (f.parameter or "") == parameter]
    if here:
        hit = here[0]
        result.verdict = STILL_REPRODUCIBLE
        result.reason = f"the {attack_type} oracle confirmed it again"
        result.proof = {"payload": str(hit.payload or "")[:200],
                        "evidence": str(hit.evidence or "")[:400]}
        return True
    if proven:
        result.reason = (f"the {attack_type} oracle confirmed the class on another parameter "
                         f"('{proven[0].parameter}'), not on '{parameter}'")
        return True
    if same_class or any(r.raw_findings for r in runs):
        result.reason = "the signal is still there but the oracle could not confirm it; review by hand"
        return True

    observed = {o.kind for o in outcome.observations}
    blocked = next((text for kind, text in _BLOCKING_OBSERVATIONS.items() if kind in observed), "")
    crashed = next((r.error for r in runs if r.error), "")
    if outcome.blockers:
        result.reason = f"the scan was cut short ({', '.join(outcome.blockers)})"
    elif blocked:
        result.reason = blocked
    elif crashed:
        result.reason = f"the oracle failed to run: {crashed[:120]}"
    elif not sum(r.probes for r in runs):
        result.reason = "the oracle sent no probes to this endpoint"
    else:
        return False
    return True
