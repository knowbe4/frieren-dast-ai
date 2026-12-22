"""What should be tested, next to what was: surface × risk class.

The ledger only knows about tests that ran. This module lists, for every endpoint
seen in the proxy history, the classes that apply to it, using the same rule the
scanner uses to pick agents, and marks each one from the ledger:

- ``tested``: examined (a finding, a clean run with evidence, ruled out);
- ``open``: a test started and could not finish (login wall, WAF, budget);
- ``untested``: nothing was recorded. Never the same as clean;
- ``waived``: the operator decided not to test it and said why.

It is read-only and black-box: it reads captured requests, sends nothing and asks
no model.
"""

from __future__ import annotations

from typing import Any
from collections.abc import Callable
from urllib.parse import urlsplit

from dast.coverage import ledger
from dast.utils.logger import get_logger

logger = get_logger(__name__)

STATES = ("untested", "open", "tested", "waived")

# Traffic that describes the application. Scanner and agent probes repeat the same
# endpoints with payloads in them and would inflate the list.
_APP_SOURCES = frozenset({"proxy", "browse", "crawler", "copilot", "imported", "discovery"})

# Classes that compare what different users may do; one identity cannot prove them.
_NEEDS_TWO_IDENTITIES = frozenset({"cross_session_idor", "authz_ladder"})

_MAX_SURFACES = 300


def _state(entry: ledger.CoverageEntry | None) -> str:
    if entry is None:
        return "untested"
    if entry.outcome == "needs_follow_up":
        return "open"
    if entry.outcome == ledger.WAIVED:
        return "waived"
    return "tested"


def _surface_key(host: str, method: str, path: str, op: str) -> tuple[str, str, str, str]:
    """One key per logical endpoint. For plain routes the operation is just the last
    path segment, which would make every id its own endpoint; it is dropped there and
    kept where it is real information (a GraphQL operation, a body action)."""
    from dast.proxy.scan_support import normalise_dedup_path
    tail = path.rstrip("/").rsplit("/", 1)[-1]
    return host, method, normalise_dedup_path(path), "" if op == tail else op


def build_plan(store: Any, is_in_scope: Callable[[str], bool] | None = None,
               host: str | None = None, max_surfaces: int = _MAX_SURFACES) -> dict[str, Any]:
    """The coverage plan for the endpoints in ``store``, newest first.

    ``truncated`` is true when more endpoints exist than were listed, so a short
    plan is never read as a complete one; ``skipped`` counts captures it could not read."""
    from dast.ai.coordinator import _extract_operation, _select_attack_types_for_params
    from dast.proxy.check_target_adapter import _entry_to_check_target

    identities = sorted(getattr(store, "named_sessions", None) or {})
    # Rows are matched on the normalised path: /users/1 tested covers /users/2.
    recorded: dict[tuple[str, str, str, str], dict[str, ledger.CoverageEntry]] = {}
    for row in sorted(ledger.current_rows(), key=lambda e: e.updated_at):
        row_key = _surface_key(row.host, row.method, row.path, row.op)
        recorded.setdefault(row_key, {})[row.risk_area] = row
    seen: set[tuple[str, str, str, str]] = set()
    surfaces: list[dict[str, Any]] = []
    totals = dict.fromkeys(STATES, 0)
    truncated = False
    skipped = 0
    for entry in reversed(store.all_entries()):
        if (entry.source or "proxy") not in _APP_SOURCES:
            continue
        entry_host = ledger.host_key(entry.url)
        if not entry_host or (host and entry_host != host.lower()):
            continue
        if is_in_scope is not None and not is_in_scope(entry.url):
            continue
        try:
            target = _entry_to_check_target(entry, store=store)
            if target is None:
                continue
            path = urlsplit(target.url).path or "/"
            op = _extract_operation(target)
            key = _surface_key(entry_host, target.method, path, op)
            if key in seen:
                continue
            seen.add(key)
            if len(surfaces) >= max_surfaces:
                truncated = True
                break
            wanted = _select_attack_types_for_params(target, None)
        except Exception as exc:  # one odd capture never hides the rest
            logger.debug("coverage plan: entry skipped", url=entry.url, error=str(exc))
            skipped += 1
            continue
        rows = recorded.get(key, {})
        classes = []
        for area in dict.fromkeys([*wanted, *sorted(rows)]):
            row = rows.get(area)
            state = _state(row)
            totals[state] += 1
            item = {"risk_area": area, "state": state,
                    "why": (row.reason or row.evidence) if row else ""}
            if state != "tested" and area in _NEEDS_TWO_IDENTITIES and len(identities) < 2:
                item["why"] = item["why"] or "needs two saved login sessions to compare"
            classes.append(item)
        surfaces.append({"host": entry_host, "method": target.method, "path": path, "op": op,
                         "entry_id": entry.id, "classes": classes})
    return {"surfaces": surfaces, "totals": totals, "identities": identities, "truncated": truncated,
            "skipped": skipped}


def open_items(plan: dict[str, Any], limit: int = 8) -> list[str]:
    """Short ``METHOD host/path: class, class`` lines for what is still open, the
    endpoints with most gaps first."""
    rows = []
    for s in plan["surfaces"]:
        missing = [c["risk_area"] for c in s["classes"] if c["state"] in ("untested", "open")]
        if missing:
            rows.append((len(missing), f"{s['method']} {s['host']}{s['path']}: {', '.join(missing[:6])}"
                         + (f" (+{len(missing) - 6})" if len(missing) > 6 else "")))
    rows.sort(key=lambda r: -r[0])
    return [line for _, line in rows[:limit]]
