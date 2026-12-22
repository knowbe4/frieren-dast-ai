"""
get_findings tool — read the vulnerability findings produced by the scan.

Findings are not a standalone collection: each one lives on its parent
``ProxyEntry.findings`` list, so reading them means flattening entries and joining
every finding with its entry-level context (url/host/method/...). ``flatten_findings``
is a pure helper reused by the dashboard's ``GET /api/findings`` endpoint so the
in-process and HTTP paths return the exact same row shape.

Dual data path (see ToolContext): an internal caller passes the live SessionStore
and flattens it directly; the MCP process has no store, so it fetches
``/api/findings`` from the running dashboard over HTTP. One tool, both callers.
Read-only — no scope gate, no outbound request.
"""

from __future__ import annotations

from typing import Any, Dict, List
from urllib.parse import urlparse

from dast.tools.base import Tool, register
from dast.tools.context import ToolContext
from dast.utils.logger import get_logger

logger = get_logger(__name__)

_GET_FINDINGS_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "host": {"type": "string", "description": "Optional host substring filter."},
        "severity": {
            "type": "string",
            "description": "Optional severity filter (critical/high/medium/low/info).",
        },
        "limit": {"type": "integer", "description": "Max findings to return (default 50, max 500)."},
    },
    "required": [],
}

# Finding-level fields worth surfacing to an LLM validating/deduplicating results.
_FINDING_FIELDS = (
    "title", "severity", "cwe", "attack_type", "evidence", "confidence",
    "confirmed", "validated_by", "validated_at", "parameter", "payload",
    "reasoning", "rule_id", "dismissed", "steps",
)

# Small fields added to every row (5-B-5): proof level + retest verdict. The
# POE is derived from the FULL finding dict (before projection) so the score
# sees evidence_entry_ids/browser flags even though those stay out of the row.
_ROW_EXTRA_FIELDS = ("retest_state",)

_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _finding_path(f: dict) -> str:
    """Endpoint path for finding identity.

    Prefer the explicit ``path`` carried by flattened rows; fall back to the
    path component of ``url`` for callers that only have the full URL. The
    query string is deliberately ignored: the same parameter on the same
    endpoint is one finding, but the same parameter name on a DIFFERENT
    endpoint (DVWA's ``/sqli/`` vs ``/sqli_blind/``) is not. The path is
    normalised to its endpoint template (numeric / UUID / long-hex segments
    become ``:id``) so ``/api/users/1`` and ``/api/users/2`` are one endpoint.
    """
    from dast.proxy.session_store import normalise_endpoint_path

    path = f.get("path")
    if path:
        return normalise_endpoint_path(str(path))
    url = f.get("url") or ""
    if url:
        try:
            return normalise_endpoint_path(urlparse(str(url)).path or "/")
        except Exception:
            return ""
    return ""


def semantic_finding_key(f: dict) -> tuple:
    """Identity used to collapse duplicate findings across entries/sessions.

    Different copilot sessions record the SAME concrete vulnerability with
    differently-worded titles (and sometimes different severities), so an exact
    title match leaves near-duplicates uncollapsed. When BOTH ``cwe`` and
    ``parameter`` are present they pin the finding precisely enough to ignore
    title wording: ``(host, path, attack_type, cwe, parameter)``. Otherwise fall
    back to the exact title ``(title, host, path, attack_type)`` so two genuinely
    different findings are never merged. Conservative by design — under-merge
    over over-merge.

    The endpoint path is part of the identity: two distinct endpoints on the
    same host can expose the same parameter name to the same attack class
    (``/vulnerabilities/sqli/`` and ``/vulnerabilities/sqli_blind/``) and must
    both be reported. Omitting it silently collapsed one of them. Passive
    findings (``attack_type == "passive"``: missing headers, banners) are the
    exception: a rule fires on every endpoint of a host, so they stay keyed per
    host or one issue explodes into one row per endpoint.

    ``/api/overview`` imports this so the dashboard and the tool agree on counts.
    """
    host = f.get("host", "")
    attack_type = f.get("attack_type", "")
    path = "" if attack_type == "passive" else _finding_path(f)
    cwe = (f.get("cwe") or "").strip().upper()
    param = (f.get("parameter") or "").strip().lower()
    if cwe and param:
        return (host, path, attack_type, cwe, param)
    return (f.get("title", ""), host, path, attack_type)


def _dedup_key(row: dict) -> tuple:
    return semantic_finding_key(row)


def _dedup_rows(rows: List[dict]) -> List[dict]:
    """Collapse rows sharing a ``semantic_finding_key`` into one per group.

    Keeps the best representative: confirmed beats unconfirmed, then higher
    severity wins. Matches the same identity ``/api/overview`` uses so the
    tool and dashboard agree on finding count.
    """
    best: Dict[tuple, dict] = {}
    for row in rows:
        key = _dedup_key(row)
        existing = best.get(key)
        if existing is None:
            best[key] = row
            continue
        e_confirmed = bool(existing.get("confirmed"))
        r_confirmed = bool(row.get("confirmed"))
        if r_confirmed and not e_confirmed:
            best[key] = row
        elif r_confirmed == e_confirmed:
            e_sev = _SEV_RANK.get(str(existing.get("severity", "info")).lower(), 4)
            r_sev = _SEV_RANK.get(str(row.get("severity", "info")).lower(), 4)
            if r_sev < e_sev:
                best[key] = row
    return list(best.values())


def flatten_findings(entry_dicts: List[dict], include_poc: bool = False) -> List[dict]:
    """Flatten a list of ``ProxyEntry.to_dict()`` dicts into per-finding rows.

    Each row carries the finding-level fields plus the parent entry's context
    (``entry_id``, ``url``, ``host``, ``path``, ``method``, ``status``, ``source``,
    ``scan_result``) — mirroring how ``/api/overview`` joins findings to entries.
    Dismissed findings are kept but flagged; callers filter if they wish.

    Cross-entry duplicates (same title + host + attack_type) are collapsed: the
    confirmed / highest-severity representative is kept, matching ``/api/overview``.

    ``include_poc`` (5-B-5, pentest-report path only) additionally computes the
    reproducible ``poc_curl`` from the finding's stored raw request — the big
    ``raw_request``/``probe_request`` fields never enter the lean MCP shape.
    """
    from dast.report.cvss import cvss_for
    from dast.report.poc import build_poc_curl, derive_poe

    rows: List[dict] = []
    for entry in entry_dicts:
        findings = entry.get("findings") or []
        for finding in findings:
            if not finding.get("title"):
                continue
            row = {key: finding.get(key) for key in _FINDING_FIELDS}
            row.update({
                "entry_id":    entry.get("id"),
                "url":         entry.get("url"),
                "host":        entry.get("host"),
                "path":        entry.get("path"),
                "method":      entry.get("method"),
                "status":      entry.get("status"),
                "source":      entry.get("source"),
                "scan_result": entry.get("scan_result"),
                "poe":         derive_poe(finding),
            })
            for key in _ROW_EXTRA_FIELDS:
                row[key] = finding.get(key)
            cvss = cvss_for(finding, entry.get("request_headers"))
            if cvss:
                row["cvss"] = cvss
            if include_poc:
                row["poc_curl"] = build_poc_curl({
                    **finding,
                    "url": entry.get("url", ""),
                    "request_method": finding.get("request_method") or entry.get("method", "GET"),
                })
            rows.append(row)
    return _dedup_rows(rows)


def _filter_and_limit(rows: List[dict], host: str, severity: str, limit: int) -> List[dict]:
    if host:
        host_l = host.lower()
        rows = [r for r in rows if host_l in str(r.get("host", "")).lower()]
    if severity:
        sev_l = severity.lower()
        rows = [r for r in rows if str(r.get("severity", "")).lower() == sev_l]
    return rows[:limit] if limit > 0 else rows


async def _get_findings(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    host = str(args.get("host", "")).strip()
    severity = str(args.get("severity", "")).strip()
    try:
        limit = int(args.get("limit", 50))
    except (TypeError, ValueError):
        limit = 50
    limit = max(1, min(limit, 500))

    # In-process path: flatten the live store directly. Use in_scope_entries to
    # match the /api/overview and SARIF convention (out-of-scope excluded).
    if ctx.store is not None:
        try:
            entry_dicts = [e.to_dict() for e in ctx.store.in_scope_entries()]
            rows = _filter_and_limit(flatten_findings(entry_dicts), host, severity, limit)
            return {"ok": True, "count": len(rows), "findings": rows}
        except Exception as exc:
            return {"ok": False, "error": f"store read failed: {str(exc)[:200]}"}

    # External (MCP) path: query the running dashboard's flattened endpoint.
    try:
        import httpx

        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.get(f"{ctx.dashboard_base_url}/api/findings")
            resp.raise_for_status()
            rows = resp.json()
        if not isinstance(rows, list):
            return {"ok": False, "error": "unexpected /api/findings response shape"}
        rows = _filter_and_limit(rows, host, severity, limit)
        return {"ok": True, "count": len(rows), "findings": rows}
    except Exception as exc:
        return {"ok": False, "error": f"dashboard fetch failed: {str(exc)[:200]}"}


register(Tool(
    name="get_findings",
    description=(
        "Return the vulnerability findings the scan has already produced, each with its "
        "severity, evidence, confidence and the request URL it was found on. Optionally "
        "filter by host or severity. Read-only.\n"
        "Use this when: you need to review what has been found so far, deduplicate before "
        "reporting a new issue, or check whether a specific vuln was already confirmed on a host.\n"
        "Do NOT use this to: capture raw HTTP traffic (use get_history), send or re-test a "
        "request (use send_request), or triage an external report (use triage_report)."
    ),
    input_schema=_GET_FINDINGS_SCHEMA,
    handler=_get_findings,
    tags=["read"],
))
