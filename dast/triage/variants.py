"""Look for the same flaw next door.

Once an oracle proved a flaw on one endpoint, its siblings are the best place to look
for another: the same code tends to be copied to the next route. This module only
chooses where to look, from requests already captured; each candidate then goes through
a normal scan with the class's own oracle, so a variant is reported only when it is
proven like any other finding.

Selection is deterministic, asks no model, and skips endpoints where the class was
already examined or waived.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from dast.utils.logger import get_logger

logger = get_logger(__name__)

PER_FINDING = 3
PER_HOST = 12


@dataclass
class Variant:
    entry: Any
    attack_type: str
    why: str
    score: int


def _param_names(entry: Any, store: Any) -> Set[str]:
    from dast.proxy.check_target_adapter import _entry_to_check_target
    target = _entry_to_check_target(entry, store=store)
    return {str(p.get("name", "")).lower() for p in (target.params or [])
            if p.get("location") != "path"} if target else set()


def _parent(path: str) -> str:
    """The route's collection: ``/api/users`` for ``/api/users/{id}`` and ``/api/users/list``."""
    from dast.proxy.scan_support import normalise_dedup_path
    parts = [p for p in normalise_dedup_path(path).split("/") if p]
    return "/".join(parts[:-1])


def find_variants(store: Any, entry: Any, finding: Dict[str, Any],
                  is_in_scope: Optional[Callable[[str], bool]] = None,
                  limit: int = PER_FINDING) -> List[Variant]:
    """Sibling endpoints worth testing for ``finding``'s class, best first."""
    from dast.coverage import ledger
    from dast.coverage.plan import build_plan, surface_key

    attack_type = str(finding.get("attack_type") or "").strip().lower()
    parameter = str(finding.get("parameter") or "").strip().lower()
    host = ledger.host_key(entry.url)
    if not attack_type or not host:
        return []
    here = normalised_surface(entry)
    parent = _parent(entry.path or "/")
    out: List[Variant] = []
    for surface in build_plan(store, is_in_scope, host)["surfaces"]:
        if surface_key(surface["host"], surface["method"], surface["path"], surface["op"])[:3] == here:
            continue
        state = next((c["state"] for c in surface["classes"] if c["risk_area"] == attack_type), None)
        if state in ("tested", "waived"):
            continue
        sibling = store.get_entry(surface["entry_id"])
        if sibling is None or getattr(sibling, "response_status", None) in (404, 405, 501):
            continue
        same_parameter = bool(parameter) and parameter in _param_names(sibling, store)
        same_route = bool(parent) and _parent(surface["path"]) == parent
        applies = state is not None  # the class is one the scanner would consider here
        if same_parameter:
            why = f"same parameter '{parameter}'"
        elif same_route and applies:
            why = f"same route group '/{parent}'"
        else:
            continue
        out.append(Variant(sibling, attack_type, why,
                           4 * same_parameter + 2 * same_route + applies))
    out.sort(key=lambda v: -v.score)
    return out[:limit]


def normalised_surface(entry: Any) -> Tuple[str, str, str]:
    from dast.coverage import ledger
    from dast.coverage.plan import surface_key
    return surface_key(ledger.host_key(entry.url), entry.method, entry.path or "/", "")[:3]


class VariantHunter:
    """Queues variant scans, each (class, endpoint) once and a bounded number per host."""

    def __init__(self, store: Any, scan_queue: Any, scan_queue_state: Any) -> None:
        self._store, self._queue, self._state = store, scan_queue, scan_queue_state
        self._seen: Set[Tuple[str, Tuple[str, str, str]]] = set()
        self._per_host: Dict[str, int] = {}

    async def hunt(self, entry: Any, finding: Dict[str, Any],
                   is_in_scope: Optional[Callable[[str], bool]] = None) -> List[Variant]:
        """Queue up to ``PER_FINDING`` siblings of a proven ``finding``. Never raises."""
        try:
            found = await asyncio.to_thread(find_variants, self._store, entry, finding, is_in_scope)
            return [v for v in found if self._enqueue(v)]
        except Exception as exc:  # noqa: BLE001 — an extra search never breaks the scan
            logger.warning("variant search failed", url=getattr(entry, "url", ""), error=str(exc))
            return []

    def _enqueue(self, variant: Variant) -> bool:
        entry = variant.entry
        surface = normalised_surface(entry)
        key = (variant.attack_type, surface)
        if key in self._seen or self._per_host.get(surface[0], 0) >= PER_HOST:
            return False
        if entry.scan_result:
            # Already scanned: run only the missing class.
            entry.only_attack_types = [variant.attack_type]
        else:
            # Never scanned: keep the full scan and guarantee the class is in it.
            focus = list(getattr(entry, "focus_attack_types", None) or [])
            entry.focus_attack_types = list(dict.fromkeys([*focus, variant.attack_type]))
        if entry.scan_result or not entry.queued_for_scan:
            try:
                self._queue.put_nowait(entry.id)
            except asyncio.QueueFull:
                logger.warning("variant not queued: the scan queue is full", url=entry.url)
                return False
            entry.ai_queued = True  # a deliberate scan: not dropped as a duplicate
            entry.queued_for_scan = True
            self._state.enqueue(entry.id, entry.method, entry.url, entry.host)
        self._seen.add(key)
        self._per_host[surface[0]] = self._per_host.get(surface[0], 0) + 1
        logger.info("variant queued", attack_type=variant.attack_type, url=entry.url, why=variant.why)
        return True
