"""
graphql_mutation_probe — confirm a SINGLE GraphQL mutation BFLA by firing a valid payload.

graphql_sweep probes mutations with empty variables ({}) on purpose, so they fail
required-argument validation before the resolver runs — non-destructive, but it can only
observe auth_blocked vs not, never CONFIRM that the current session may actually EXECUTE a
mutation it should not (e.g. the SAST-flagged securityRoleCreate / groupUpdate escalation).

This tool closes that gap for ONE named mutation: it builds a valid minimal payload from the
introspected schema (reusing dast.graphql.query_builder, which already resolves nested input
objects) and fires it ONCE. If it executes (200, data present, no authz error), that confirms
the current session is authorized to run it — a BFLA when the session is a user that should
not be. Run it authenticated as the low-privilege persona.

DESTRUCTIVE: firing a real mutation can create/modify/delete data or trigger side effects.
Hard gate — all required to fire:
  * confirm_destructive=true   (explicit opt-in; default is a dry run that only builds+returns
                                the payload, fires nothing)
  * disposable_tenant=true     (operator asserts this tenant is disposable)
  * NOT ctx.read_only          (production targets never fire writes)
  * NOT ctx.session_safe       (strict-session targets: a destructive write is refused)
One mutation per call — never a sweep. Routes through the proxy, in-scope.
"""

from __future__ import annotations

import json
from typing import Any, Dict
from urllib.parse import urlparse

from dast.proxy.internal_auth import with_proxy_auth
from dast.graphql.query_builder import build_operation
from dast.tools.base import Tool, register
from dast.tools.context import ToolContext
from dast.utils.logger import get_logger

logger = get_logger(__name__)

_AUTH_ERROR_MARKERS = (
    "not authorized", "not_authorized", "unauthorized", "forbidden", "access denied",
    "explicit deny", "permission", "must be an admin", "requires admin",
)


async def _resolve_auth(ctx: ToolContext, url: str, method: str) -> Dict[str, Any]:
    from dast.session.auth_provider import resolve_request_auth
    return await resolve_request_auth(ctx, url, method)


def _classify(status: int, data: Dict[str, Any]) -> str:
    """EXECUTED (authorized + ran), DENIED (authz enforced), or INCONCLUSIVE (validation/other)."""
    errors = data.get("errors") if isinstance(data, dict) else None
    err_text = json.dumps(errors).lower() if errors else ""
    if status in (401, 403) or any(m in err_text for m in _AUTH_ERROR_MARKERS):
        return "DENIED"
    payload = data.get("data") if isinstance(data, dict) else None
    if status == 200 and isinstance(payload, dict) and any(v is not None for v in payload.values()):
        return "EXECUTED"
    return "INCONCLUSIVE"


_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "url": {"type": "string", "description": "GraphQL endpoint (must be in scope + introspected)."},
        "mutation": {"type": "string", "description": "The mutation field name to confirm."},
        "variables": {
            "type": "object",
            "description": "Optional variable overrides merged over the auto-built payload "
                           "(use when the heuristic values need a real id/enum).",
        },
        "confirm_destructive": {
            "type": "boolean",
            "description": "Must be true to actually FIRE the mutation. Default false = dry run "
                           "(builds and returns the payload, sends nothing).",
        },
        "disposable_tenant": {
            "type": "boolean",
            "description": "Assert this tenant is disposable. Required (with confirm_destructive) to fire.",
        },
        "record": {"type": "boolean", "description": "Record a finding when EXECUTED (default true)."},
        "title": {"type": "string", "description": "Optional finding title override."},
        "severity": {
            "type": "string",
            "description": "Optional finding severity override (critical|high|medium|low|info).",
        },
    },
    "required": ["url", "mutation"],
}


async def _graphql_mutation_probe(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    url = str(args.get("url", "")).strip()
    mutation = str(args.get("mutation", "")).strip()
    if not url or not mutation:
        return {"ok": False, "error": "url and mutation are required"}

    settings = ctx.get_settings()
    if settings is not None and hasattr(settings, "is_in_scope") and not settings.is_in_scope(url):
        return {"ok": False, "error": f"url is out of scope: {url}"}

    store = getattr(ctx, "store", None)
    if store is None:
        return {"ok": False, "error": "no in-process store (introspected schema unavailable here)"}
    schema = store.graphql_schemas.get(url)
    if not schema or not schema.get("introspected"):
        return {"ok": False, "error": "no introspected schema for this endpoint — run graphql_introspect first"}

    try:
        op = build_operation(schema, "mutation", mutation)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    variables = dict(op["variables"])
    overrides = args.get("variables")
    if isinstance(overrides, dict):
        variables.update(overrides)
    body = {"query": op["query"], "variables": variables, "operationName": op["operation_name"]}

    confirm = bool(args.get("confirm_destructive"))
    disposable = bool(args.get("disposable_tenant"))

    # Dry run: build + return the payload, fire nothing. This is the default.
    if not confirm:
        return {"ok": True, "mutation": mutation, "fired": False, "verdict": "DRY_RUN",
                "built_payload": body,
                "message": "Dry run (confirm_destructive not set): built a valid payload but "
                           "fired nothing. Review it, then re-call with confirm_destructive=true "
                           "and disposable_tenant=true to execute."}

    # Hard gate for actually firing a destructive mutation.
    if not disposable:
        return {"ok": False, "fired": False,
                "error": "refused: disposable_tenant must be true to fire a real mutation."}
    if getattr(ctx, "read_only", False):
        return {"ok": False, "fired": False,
                "error": "refused: read-only mode (production target) — mutations never fire here."}
    if getattr(ctx, "session_safe", False):
        return {"ok": False, "fired": False,
                "error": "refused: session_safe mode — a destructive write could trip strict-session "
                         "detection and log the shared session out."}

    method = "POST"
    auth = await _resolve_auth(ctx, url, method)
    from dast.session.auth_provider import attach as _attach
    from dast.scanners import noise_governor
    source_label = getattr(ctx, "source_label", None)

    headers: Dict[str, str] = {"Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest"}
    if source_label:
        headers["x-dast-source"] = str(source_label)
    _attach(headers, transport="api", cookies=auth["cookies"], bearer_rec=auth["bearer_rec"],
            csrf_token=auth["csrf_token"], drop_all_authorization=True)

    import httpx
    pace_token = await noise_governor.acquire(urlparse(url).hostname or url)
    try:
        async with httpx.AsyncClient(proxy=with_proxy_auth(ctx.proxy_url), verify=False, timeout=30.0) as client:
            resp = await client.request(method, url, headers=headers,
                                        content=json.dumps(body).encode("utf-8"))
        text = resp.text
        try:
            parsed = json.loads(text)
        except Exception:
            parsed = {}
        status = resp.status_code
    except Exception as exc:
        return {"ok": False, "fired": True, "error": f"request failed: {str(exc)[:200]}"}
    finally:
        if pace_token is not None:
            pace_token.release()

    verdict = _classify(status, parsed)
    out: Dict[str, Any] = {
        "ok": True, "mutation": mutation, "fired": True, "status": status,
        "verdict": verdict, "response_preview": text[:2000],
    }
    if verdict == "EXECUTED":
        out["message"] = (f"Mutation '{mutation}' EXECUTED (status {status}). The current session "
                          "is authorized to run it — a BFLA if this session is a user that should "
                          "not be. Confirm the persona's privilege level.")
    elif verdict == "DENIED":
        out["message"] = f"Mutation '{mutation}' DENIED (status {status}) — authorization enforced."
    else:
        out["message"] = (f"Inconclusive (status {status}): likely a validation/resolver error, not "
                          "an authz decision. Supply real values via `variables` and retry.")

    if verdict == "EXECUTED" and args.get("record", True) and store is not None:
        severity = str(args.get("severity", "")).strip().lower()
        if severity not in ("critical", "high", "medium", "low", "info"):
            severity = "high"
        finding_title = (str(args.get("title", "")).strip()
                         or f"BFLA: mutation {mutation}() executes for the current session")
        evidence = (f"POST {url} mutation {mutation} with a built valid payload returned {status} "
                   f"with data and no authorization error — the mutation executed. If the session "
                   f"is a user without the required privilege, this is broken function-level "
                   f"authorization.")
        finding = {
            "title": finding_title, "severity": severity,
            "attack_type": "bfla", "cwe": "CWE-863",
            "parameter": mutation, "evidence": evidence,
            "confirmed": True, "confidence": 0.85,
            "validated_by": ["graphql_mutation_probe"], "source": "copilot",
        }
        try:
            entry_id = store.record_manual_finding(finding, url, method)
            out.setdefault("recorded_entry_ids", []).append(entry_id)
            logger.info("graphql_mutation_probe recorded finding", entry_id=entry_id, mutation=mutation)
        except Exception as exc:
            out.setdefault("record_errors", []).append(str(exc)[:200])

    return out


register(Tool(
    name="graphql_mutation_probe",
    description=(
        "Confirm a SINGLE GraphQL mutation BFLA by building a valid payload from the introspected "
        "schema and firing it once (graphql_sweep only sends {} and can't confirm execution). "
        "DESTRUCTIVE: default is a dry run that builds + returns the payload and fires nothing; set "
        "confirm_destructive=true AND disposable_tenant=true to actually execute. Refused in "
        "read-only and session-safe modes. Run authenticated as the low-privilege persona: if the "
        "mutation EXECUTES (200 + data, no authz error), the session is authorized to run it — a "
        "BFLA when that session should not be. One mutation per call, never a sweep."
    ),
    input_schema=_SCHEMA,
    handler=_graphql_mutation_probe,
    tags=["active", "graphql", "authz", "write"],
))
