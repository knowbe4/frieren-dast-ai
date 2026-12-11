"""
race_condition_probe — deterministic, copilot-callable TOCTOU / limit-overrun probe.

A deterministic complement to the LLM-gated ``race_condition_agent``: the copilot calls this
directly on a specific request it has in hand, with no agent dispatch and no LLM gate, so it
is immune to the gateway's content-safety refusals (same rationale as sqli_probe vs the SQL
agent, and web_cache_deception_probe).

Fires N identical requests concurrently (asyncio.gather) and reports the outcome distribution
and timing. The classic signal: a single-use or limit-bounded operation (coupon redemption,
one-time withdrawal, invite accept, "claim once") that succeeds MORE than its intended number
of times when requests race the check-then-act window.

The tool cannot know an operation's intended success count, so it reports the full status
histogram and flags POTENTIAL_RACE only when more than ``max_success`` of the requests hit a
success status (default: >1 success for a presumed single-use op). Every request routes
through the proxy so it lands in history, in-scope. Non-safe methods are refused in read-only
mode. Run on a disposable tenant.
"""

from __future__ import annotations

import asyncio
import json as _json
import time
from typing import Any, Dict
from urllib.parse import urlparse

from dast.proxy.internal_auth import with_proxy_auth
from dast.tools.base import Tool, register
from dast.tools.context import ToolContext
from dast.utils.logger import get_logger
from dast.utils.read_only import is_safe_method

logger = get_logger(__name__)

_MAX_CONCURRENCY = 50


async def _resolve_auth(ctx: ToolContext, url: str, method: str) -> Dict[str, Any]:
    from dast.session.auth_provider import resolve_request_auth
    return await resolve_request_auth(ctx, url, method)


_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "url": {"type": "string", "description": "Target URL (must be in scope)."},
        "method": {"type": "string", "description": "HTTP method (default POST)."},
        "body": {"description": "Request body. A dict is sent as JSON; a string is sent verbatim."},
        "headers": {"type": "object", "description": "Extra request headers (merged with auth)."},
        "count": {
            "type": "integer",
            "description": f"Number of concurrent requests (default 20, max {_MAX_CONCURRENCY}).",
        },
        "success_status": {
            "type": "array", "items": {"type": "integer"},
            "description": "Status codes counted as 'success' (default [200, 201, 204]).",
        },
        "max_success": {
            "type": "integer",
            "description": "Flag POTENTIAL_RACE when more than this many requests succeed "
                           "(default 1 — a single-use operation should succeed at most once).",
        },
        "record": {"type": "boolean", "description": "Record a finding when flagged (default true)."},
        "title": {"type": "string", "description": "Optional finding title override."},
        "severity": {
            "type": "string",
            "description": "Optional finding severity override (critical|high|medium|low|info).",
        },
    },
    "required": ["url"],
}


async def _race_condition_probe(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    url = str(args.get("url", "")).strip()
    if not url:
        return {"ok": False, "error": "url is required"}

    method = str(args.get("method", "POST")).strip().upper() or "POST"
    if getattr(ctx, "read_only", False) and not is_safe_method(method):
        return {"ok": False,
                "error": f"read-only mode: {method} is refused (race testing needs writes). "
                         "Only GET/HEAD/OPTIONS are allowed here."}

    settings = ctx.get_settings()
    if settings is not None and hasattr(settings, "is_in_scope") and not settings.is_in_scope(url):
        return {"ok": False, "error": f"url is out of scope: {url}"}

    count = int(args.get("count", 20) or 20)
    count = max(2, min(count, _MAX_CONCURRENCY))
    success_status = set(args.get("success_status") or (200, 201, 204))
    max_success = int(args.get("max_success", 1) or 1)
    should_record = args.get("record", True)

    body = args.get("body")
    if isinstance(body, (dict, list)):
        content = _json.dumps(body).encode("utf-8")
        default_ct = "application/json"
    elif isinstance(body, str):
        content = body.encode("utf-8")
        default_ct = None
    else:
        content = None
        default_ct = None

    auth = await _resolve_auth(ctx, url, method)
    from dast.session.auth_provider import attach as _attach
    source_label = getattr(ctx, "source_label", None)

    def _headers() -> Dict[str, str]:
        h: Dict[str, str] = {"X-Requested-With": "XMLHttpRequest"}
        if default_ct:
            h["Content-Type"] = default_ct
        h.update({str(k): str(v) for k, v in (args.get("headers") or {}).items()})
        if source_label:
            h["x-dast-source"] = str(source_label)
        _attach(h, transport="api", cookies=auth["cookies"], bearer_rec=auth["bearer_rec"],
                csrf_token=auth["csrf_token"], drop_all_authorization=True)
        return h

    import httpx

    async def _one(client: httpx.AsyncClient, idx: int) -> Dict[str, Any]:
        t0 = time.monotonic()
        try:
            resp = await client.request(method, url, headers=_headers(), content=content)
            return {"i": idx, "status": resp.status_code,
                    "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
                    "len": len(resp.text)}
        except Exception as exc:
            return {"i": idx, "status": 0,
                    "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
                    "error": str(exc)[:160]}

    proxy_url = ctx.proxy_url
    # No noise_governor here on purpose: the point is to fire simultaneously, not pace out.
    async with httpx.AsyncClient(proxy=with_proxy_auth(proxy_url), verify=False, timeout=30.0,
                                 follow_redirects=False) as client:
        results = await asyncio.gather(*[_one(client, i) for i in range(count)])

    histogram: Dict[str, int] = {}
    for r in results:
        key = str(r["status"])
        histogram[key] = histogram.get(key, 0) + 1
    success_count = sum(1 for r in results if r["status"] in success_status)
    elapsed = [r["elapsed_ms"] for r in results]

    out: Dict[str, Any] = {
        "ok": True, "url": url, "method": method, "count": count,
        "status_histogram": histogram, "success_count": success_count,
        "timing_ms": {"min": min(elapsed), "max": max(elapsed)},
        "results": results,
    }

    if success_count <= max_success:
        out["verdict"] = "NO_RACE"
        out["message"] = (f"{success_count} of {count} concurrent requests succeeded "
                          f"(<= max_success={max_success}). No limit overrun observed.")
        return out

    out["verdict"] = "POTENTIAL_RACE"
    out["message"] = (f"{success_count} of {count} concurrent requests succeeded, exceeding "
                      f"max_success={max_success}. If this operation is single-use or "
                      f"limit-bounded, the check-then-act window is racy.")

    if should_record and getattr(ctx, "store", None) is not None:
        severity = str(args.get("severity", "")).strip().lower()
        if severity not in ("critical", "high", "medium", "low", "info"):
            severity = "high"
        finding_title = (str(args.get("title", "")).strip()
                         or f"Race condition: {method} {urlparse(url).path or '/'} overruns limit")
        evidence = (f"{count} concurrent {method} {url} → {success_count} succeeded "
                   f"(status histogram {histogram}, max_success={max_success}). Multiple "
                   f"successes on a single-use/limit-bounded operation indicate a TOCTOU race.")
        finding = {
            "title": finding_title, "severity": severity,
            "attack_type": "race-condition", "cwe": "CWE-362",
            "parameter": "", "evidence": evidence,
            "confirmed": True, "confidence": 0.75,
            "validated_by": ["race_condition_probe"], "source": "copilot",
        }
        try:
            entry_id = ctx.store.record_manual_finding(finding, url, method)
            out.setdefault("recorded_entry_ids", []).append(entry_id)
            logger.info("race_condition_probe recorded finding", entry_id=entry_id, url=url)
        except Exception as exc:
            out.setdefault("record_errors", []).append(str(exc)[:200])

    return out


register(Tool(
    name="race_condition_probe",
    description=(
        "Fire N identical requests concurrently and report the outcome distribution + timing to "
        "test for TOCTOU / limit-overrun race conditions. A deterministic, copilot-callable "
        "complement to the race_condition_agent (no agent dispatch, no LLM gate — immune to "
        "gateway refusals). Use on a single-use or limit-bounded operation (coupon/voucher "
        "redemption, one-time withdrawal, invite/claim accept, quota actions): if more than "
        "max_success (default 1) of the concurrent requests succeed, the check-then-act window is "
        "racy. Sends writes (default POST) through the proxy; refused for non-GET methods in "
        "read-only mode. Run on a disposable tenant."
    ),
    input_schema=_SCHEMA,
    handler=_race_condition_probe,
    tags=["active", "race"],
))
