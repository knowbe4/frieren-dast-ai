"""Verify findings nobody proved yet: the reporter never approves its own report.

A finding reported by a model is anchored to captured traffic at best. This module
hands it to someone else: the scan oracle of its class, through the same controlled
retest the operator can run by hand (``dast/triage/retest.py``). A confirmation raises
the finding to "validated by an oracle"; anything else leaves it as reported, with the
reason, and never deletes or lowers it (many real flaws have no automatic oracle).
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from dast.triage import retest
from dast.utils.logger import get_logger

logger = get_logger(__name__)

_running: Set[int] = set()


class AlreadyRunning(RuntimeError):
    """The same finding is being retested right now."""


def probe_entry_for(store: Any, entry: Any, finding: Dict[str, Any]) -> Any:
    """The request that carried the proof, else the entry the finding hangs on."""
    ids = finding.get("evidence_entry_ids")
    for entry_id in ids if isinstance(ids, list) else []:
        found = store.get_entry(entry_id)
        if found is not None:
            return found
    return entry


async def retest_and_record(store: Any, entry: Any, finding: Dict[str, Any], *,
                            proxy_port: Optional[int] = None, model_id: Optional[str] = None,
                            use_llm_validator: bool = True) -> Tuple[Any, retest.RetestResult]:
    """Retest ``finding`` and append the verdict to its history. Returns the entry
    that was replayed and the result."""
    key = id(finding)
    if key in _running:
        raise AlreadyRunning("a retest of this finding is already running")
    probe_entry = probe_entry_for(store, entry, finding)
    _running.add(key)
    try:
        result = await retest.retest_finding(probe_entry, finding, store=store, proxy_port=proxy_port,
                                             model_id=model_id, use_llm_validator=use_llm_validator)
    finally:
        _running.discard(key)
    retest.record_retest(finding, result.as_state(probe_entry.id))
    store._notify(entry)
    logger.info("finding retested", entry_id=entry.id, attack_type=finding.get("attack_type"),
                verdict=result.verdict, reason=result.reason, probes=result.probes)
    return probe_entry, result


def unverified(store: Any, hosts: Iterable[str], is_in_scope: Any = None) -> List[Tuple[Any, Dict[str, Any]]]:
    """Model-reported findings on ``hosts`` that an oracle could still check: a class
    with an agent, a real captured request, not dismissed, never retested."""
    import dast.agents  # noqa: F401 — registers the agents
    from dast.ai.coordinator import Coordinator
    from dast.report.poc import is_model_reported

    bare = {str(h).split(":")[0].lower() for h in hosts}
    out: List[Tuple[Any, Dict[str, Any]]] = []
    for entry in store.all_entries():
        if (entry.host or "").split(":")[0].lower() not in bare:
            continue
        for finding in entry.findings or []:
            if not is_model_reported(finding) or finding.get("dismissed") \
                    or finding.get("retest_state") or finding.get("evidence_synthetic"):
                continue
            if str(finding.get("attack_type") or "").strip().lower() not in Coordinator._registry:
                continue
            if is_in_scope is not None and not is_in_scope(probe_entry_for(store, entry, finding).url):
                continue
            out.append((entry, finding))
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    out.sort(key=lambda pair: rank.get(str(pair[1].get("severity") or "").lower(), 4))
    return out
