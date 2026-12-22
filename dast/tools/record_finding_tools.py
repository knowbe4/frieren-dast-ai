"""record_finding tool — persist a vulnerability the copilot/agent confirmed.

The Exploration Copilot (and any MCP client) explores a target and reaches a
verdict, but a verdict that only lives in the chat transcript never reaches the
Findings tab, the report, or the SARIF export. This tool turns a CONFIRMED issue
into a real, tracked finding: it wraps ``SessionStore.record_manual_finding``, so
the finding is linked to the most recent proxied request for its url and carries
the real request/response evidence it was confirmed on.

Dual data path (see ``findings_tools.get_findings``): an internal caller writes the
live SessionStore directly; the MCP process has no store, so it posts to the running
dashboard's ``/api/findings/manual`` endpoint. One tool, both callers.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Optional
from urllib.parse import urlparse

from dast.tools.base import Tool, register
from dast.tools.context import ToolContext
from dast.utils.local_target import is_captured_local_target
from dast.utils.logger import get_logger

logger = get_logger(__name__)

_VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")

# Stand-in hosts the model uses when it does not know the real target. A finding URL with one of
# these (or no host) is defaulted from recent in-scope traffic rather than recorded as-is.
_PLACEHOLDER_HOSTS = frozenset({
    "unknown", "example.com", "www.example.com", "localhost", "127.0.0.1", "host",
})


def _is_placeholder_url(url: str, store: Any = None) -> bool:
    u = (url or "").strip()
    if not u:
        return True
    host = (urlparse(u).hostname or "").lower().strip("<>")
    if not host:
        return True
    if host in _PLACEHOLDER_HOSTS or host.startswith("unknown"):
        return not is_captured_local_target(store, u)
    return False


def _default_url_from_history(ctx: ToolContext) -> Optional[str]:
    """Most recent in-scope request URL from history — a safety-net default for a finding whose
    url the caller omitted or left as a placeholder host. In-process store only. Never raises."""
    store = getattr(ctx, "store", None)
    if store is None:
        return None
    try:
        entries = list(store.all_entries())
    except Exception:
        return None
    for entry in reversed(entries):
        url = getattr(entry, "url", "") or ""
        if not (urlparse(url).hostname or ""):
            continue
        try:
            if ctx.is_in_scope(url):
                return url
        except Exception:
            continue
    return None

# Deterministic FP guard (record-path twin of dast/ai/fp_filter.py, which record_finding
# bypasses). A finding whose evidence shows an auth-layer REJECTION or an infrastructure
# error must not be recorded as a positive — the copilot once recorded a CRITICAL
# "JWT alg:none Accepted" whose own evidence said "Response: 403".
_INFRA_ERROR_SIGNATURES = (
    "invalid key=value pair", "aws4-hmac", "missing equal-sign",
    "signaturedoesnotmatch", "x-amzn-errortype",
)
_SUCCESS_CLAIM_MARKERS = (
    "accepted", "bypass", "alg:none", "alg: none", "algorithm confusion",
    "unsigned token", "no signature",
)
_REJECTION_STATUS_RE = re.compile(
    r"(?:response|status|http|returned|got|code)\D{0,16}\b(?:401|403)\b", re.IGNORECASE)


_TOKEN_CLAIM_MARKERS = ("jwt", "alg:none", "alg: none", "algorithm confusion", "unsigned token", "no signature")


def _cites_accepted_responses(store: Any, args: Dict[str, Any], url: str) -> bool:
    """At least two cited, captured 2xx responses on the finding's own route: the 401/403 in
    the text is then the refused control of a bypass, not its result."""
    cited = args.get("evidence_entry_ids")
    if store is None or not isinstance(cited, list):
        return False
    target, accepted = urlparse(url), 0
    for entry_id in {str(raw or "").strip() for raw in cited}:
        entry = store.get_entry(entry_id) if entry_id else None
        if entry is None or not 200 <= (getattr(entry, "response_status", None) or 0) < 300:
            continue
        seen = urlparse(entry.url)
        accepted += (seen.netloc, seen.path) == (target.netloc, target.path)
    return accepted >= 2


def _reject_reason(title: str, evidence: str, reasoning: str, accepted: bool = False) -> Optional[str]:
    """Refuse a self-contradicting finding: evidence showing an infra error, or a
    401/403 rejection paired with an acceptance/bypass claim. Returns the reason or None.
    ``accepted``: the finding cites the responses that were accepted. It does not count for
    a claim about a token, where the usual accepted response is the one to the valid token."""
    text = f"{title}\n{evidence}\n{reasoning}".lower()
    if any(sig in text for sig in _INFRA_ERROR_SIGNATURES):
        return ("the evidence is an AWS SigV4 / API-gateway infrastructure error (a malformed "
                "Authorization parsed as a signature), not application behavior — this is not a "
                "vulnerability. Re-send with NO Authorization/headers (auth auto-injects) and "
                "re-read the response body.")
    if accepted and not any(m in text for m in _TOKEN_CLAIM_MARKERS):
        return None
    if _REJECTION_STATUS_RE.search(text) and any(m in text for m in _SUCCESS_CLAIM_MARKERS):
        return ("the evidence shows a 401/403 (an auth-layer rejection) but the finding claims "
                "acceptance/bypass — a rejection is not acceptance. Read the response BODY and "
                "re-verify before recording. If the 401/403 is the negative control, cite in "
                "evidence_entry_ids at least two captured 2xx responses of this route.")
    return None

# Soft reclassification hint (HINT ONLY — never blocks, never refuses, never mutates the stored
# finding). idor (CWE-639) is cross-tenant OBJECT access; bfla (CWE-862) is a same-tenant role
# bypass. A business-logic / data-integrity / consent / server-side-validation flaw on your OWN
# tenant's own object is NEITHER — if the title/attack_type says idor/BOLA but the evidence reads
# same-tenant/same-object with no cross-tenant access, nudge an honest reclassification.
_IDOR_CLAIM_MARKERS = ("idor", "bola", "object-level", "object level")
_SAME_TENANT_MARKERS = (
    "same tenant", "same-tenant", "own tenant", "own account", "same account",
    "same object", "same user", "consent", "business logic", "business-logic",
    "data integrity", "data-integrity", "integrity", "locked field", "locked-field",
    "linked field", "linked-field", "server-side validation", "server side validation",
)
_CROSS_TENANT_MARKERS = (
    "cross-tenant", "cross tenant", "foreign", "another tenant", "other tenant",
    "another user", "other user", "another account", "other account",
    "different account", "different tenant", "different user",
)


def _reclassification_hint(title: str, attack_type: str, evidence: str,
                           reasoning: str) -> Optional[str]:
    """Return a non-fatal nudge when a finding is labeled idor/BOLA but its own evidence reads
    same-tenant / same-object with no cross-tenant access. A HINT only — the caller records the
    finding exactly as submitted; this never blocks or edits it."""
    claim = f"{title} {attack_type}".lower()
    if not any(m in claim for m in _IDOR_CLAIM_MARKERS):
        return None
    body = f"{title}\n{evidence}\n{reasoning}".lower()
    if any(m in body for m in _CROSS_TENANT_MARKERS):
        return None  # a genuine cross-tenant object access is claimed — leave idor/BOLA as-is
    if not any(m in body for m in _SAME_TENANT_MARKERS):
        return None
    return ("this reads as a business-logic / data-integrity / consent / server-side-validation "
            "flaw on your OWN tenant's own object, not cross-tenant object access — idor/BOLA "
            "(CWE-639) may be the wrong label. If no OTHER tenant's/user's object was reached, "
            "consider an honest attack_type (e.g. 'business-logic') with the real CWE (e.g. "
            "CWE-345 insufficient data authenticity, CWE-284 improper access control, CWE-602 "
            "server-side validation) and a title stating the actual weakness. (Hint only — the "
            "finding was recorded as submitted.)")

_RECORD_FINDING_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "title": {
            "type": "string",
            "description": "Short, specific finding title, e.g. 'Missing field-level "
                           "access control on Account.ldapToken (GraphQL)'.",
        },
        "severity": {
            "type": "string",
            "description": "One of: critical, high, medium, low, info.",
        },
        "url": {
            "type": "string",
            "description": "The request URL the issue was confirmed on. The finding is "
                           "linked to the most recent proxied request for this url so it "
                           "carries the real request/response evidence.",
        },
        "evidence": {
            "type": "string",
            "description": "Concrete evidence you OBSERVED (status codes, response shape, "
                           "diffs) that proves the issue. Do NOT include raw secrets or "
                           "token values — redact them (report PRESENT/REDACTED). For a "
                           "multi-request proof keep this a SHORT mechanism summary and put "
                           "the per-request detail in 'steps'.",
        },
        "evidence_entry_ids": {
            "type": "array",
            "items": {"type": "string"},
            "description": "The REAL proxy-history entry ids of the exact requests that "
                           "prove this finding, in order — take them from the 'entry_id' "
                           "returned by send_request / browser_fetch (or get_history). The "
                           "first is the primary request the verdict rests on. ALWAYS pass "
                           "these, especially for a multi-request proof (e.g. create, "
                           "upload, before/after read): it links the finding to the real "
                           "captured request+response so 'Go to request' opens real traffic, "
                           "not an empty stub. Do not invent ids.",
        },
        "steps": {
            "type": "array",
            "description": "The ordered request chain that proves the finding, when it "
                           "takes more than one request (e.g. a BOLA differential: "
                           "foreign-write, foreign-read, control, delete). Rendered as a "
                           "clean numbered evidence table so the proof is not pinned to a "
                           "single request. Omit for a single-request finding.",
            "items": {
                "type": "object",
                "properties": {
                    "label": {"type": "string", "description": "What this step proves, e.g. 'foreign-read'."},
                    "method": {"type": "string", "description": "HTTP method."},
                    "url": {"type": "string", "description": "Full request URL."},
                    "status": {"type": "integer", "description": "Observed response status code."},
                    "note": {"type": "string", "description": "Short observed result, e.g. 'returned the value written in step 1'."},
                    "entry_id": {"type": "string", "description": "The real proxy-history entry id for "
                                 "this step's request (from send_request/browser_fetch/get_history), so "
                                 "the row opens the real request+response. If omitted, the backend "
                                 "resolves it from this step's url+method."},
                },
                "required": ["method", "url"],
            },
        },
        "attack_type": {
            "type": "string",
            "description": "Optional machine-readable class, e.g. sqli, xss, ssrf, "
                           "sensitive-param. For access control, pick precisely: 'idor' "
                           "(object-level/BOLA — reaching ANOTHER tenant's/user's object, "
                           "CWE-639) vs 'bfla' (function-level — a SAME-tenant action your "
                           "role should not allow / vertical privilege escalation, CWE-862). "
                           "But a flaw that is NEITHER cross-tenant object access NOR a "
                           "role/privilege bypass — a business-logic / data-integrity / "
                           "consent / server-side-validation failure on your OWN tenant's "
                           "own object (e.g. a locked/linked field editable anyway, asset "
                           "bytes swappable after consent) — is NOT idor/BOLA: use an honest "
                           "type such as 'business-logic' and the real CWE (e.g. CWE-345 "
                           "insufficient data authenticity, CWE-284 improper access control, "
                           "CWE-602 server-side validation).",
        },
        "cwe": {"type": "string", "description": "Optional CWE id, e.g. CWE-284."},
        "method": {"type": "string", "description": "HTTP method of the request (default GET)."},
        "parameter": {
            "type": "string",
            "description": "Optional injection point / field the issue affects.",
        },
        "reasoning": {
            "type": "string",
            "description": "Optional short rationale tying the evidence to the verdict.",
        },
    },
    "required": ["title", "severity", "url", "evidence"],
}


def _assess_grounding(store: Any, args: Dict[str, Any], url: str) -> bool:
    """Whether a model-supplied finding is anchored to real captured traffic.

    A finding is grounded when it cites an existing captured entry on the target host
    (``evidence_entry_ids`` or a step's ``entry_id``), when a step's url has a captured
    request, or when the finding's own url has captured traffic. Synthetic placeholders
    (imports, hypotheses, earlier ungrounded findings) never ground anything. With no
    store (the MCP process) grounding cannot be verified here: the caller returns False
    and the dashboard endpoint re-assesses against the live store."""
    if store is None:
        return False
    try:
        target_host = (urlparse(url).hostname or "").lower()
    except Exception:
        return False
    if not target_host:
        return False

    def _entry_grounds(entry_id: str) -> bool:
        entry_id = str(entry_id or "").strip()
        if not entry_id:
            return False
        try:
            entry = store.get_entry(entry_id)
        except Exception:
            return False
        if entry is None:
            return False
        checker = getattr(store, "is_captured_entry", None)
        try:
            captured = bool(checker(entry)) if callable(checker) else bool(
                getattr(entry, "request_headers", None)
                or getattr(entry, "request_body", None) is not None
                or getattr(entry, "response_status", None) is not None
                or getattr(entry, "response_body", None) is not None
            )
        except Exception:
            captured = False
        if not captured:
            return False
        try:
            host = (urlparse(getattr(entry, "url", "") or "").hostname or "").lower()
        except Exception:
            host = (getattr(entry, "host", "") or "").lower()
        return host == target_host

    raw_ids = args.get("evidence_entry_ids")
    if isinstance(raw_ids, list):
        for raw in raw_ids:
            if _entry_grounds(str(raw or "")):
                return True

    steps_raw = args.get("steps")
    if isinstance(steps_raw, list):
        for step in steps_raw:
            if not isinstance(step, dict):
                continue
            if _entry_grounds(str(step.get("entry_id", "") or "")):
                return True
            step_url = str(step.get("url", "") or "").strip()
            if not step_url:
                continue
            try:
                if (urlparse(step_url).hostname or "").lower() != target_host:
                    continue
                if store.has_captured_request(step_url):
                    return True
            except Exception:
                continue

    try:
        return bool(store.has_captured_request(url))
    except Exception:
        return False


def _apply_grounding(finding: Dict[str, Any], grounded: bool) -> None:
    """Stamp the verifiability of a model-supplied finding. A finding that is not
    anchored to captured traffic must not claim to be confirmed."""
    finding["confirmed"] = bool(grounded)
    finding["confidence"] = 1.0 if grounded else 0.3
    finding["validated_by"] = ["copilot"] if grounded else []


# Known credentials are scrubbed from the model-written prose before it is stored, so a
# hijacked model (or a careless one echoing a session cookie) cannot persist secrets into
# the finding, report or SARIF export. Only values that actually appear in this host's
# cookie jar or recent traffic headers are replaced, so ordinary evidence stays intact.
_MIN_SECRET_LEN = 6
_SECRET_HEADER_NAMES = frozenset({
    "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key",
})


def _header_secret_values(name: str, value: str) -> list:
    out: list = []
    if not value:
        return out
    low = name.lower()
    if low in ("cookie", "set-cookie"):
        raw = value.split(";", 1)[0] if low == "set-cookie" else value
        for part in raw.split(";"):
            _, sep, val = part.partition("=")
            val = val.strip().strip('"')
            if sep and len(val) >= _MIN_SECRET_LEN:
                out.append(val)
    elif low in ("authorization", "proxy-authorization"):
        parts = value.split(None, 1)
        token = parts[1].strip() if len(parts) == 2 else ""
        if len(token) >= _MIN_SECRET_LEN:
            out.append(token)
        if len(value) >= _MIN_SECRET_LEN:
            out.append(value)
    else:
        if len(value) >= _MIN_SECRET_LEN:
            out.append(value)
    return out


def _known_secret_values(store: Any, url: str) -> list:
    if store is None:
        return []
    try:
        parsed_url = urlparse(url)
        host = (parsed_url.hostname or "").lower()
        netloc = (parsed_url.netloc or "").lower()
    except Exception:
        return []
    if not host:
        return []
    secrets: set = set()
    # The jar is keyed by netloc (host:port when the target is non-standard), so query
    # both the bare hostname and the full netloc.
    for jar_key in {host, netloc}:
        if not jar_key:
            continue
        try:
            for cookie in store.get_cookies_for_host(jar_key) or []:
                if isinstance(cookie, dict):
                    val = str(cookie.get("value", "") or "").strip()
                    if len(val) >= _MIN_SECRET_LEN:
                        secrets.add(val)
        except Exception:
            continue
    try:
        entries = list(store.all_entries())
    except Exception:
        entries = []
    checked = 0
    for entry in reversed(entries):
        try:
            if (urlparse(getattr(entry, "url", "") or "").hostname or "").lower() != host:
                continue
        except Exception:
            continue
        checked += 1
        if checked > 20:
            break
        for headers in (getattr(entry, "request_headers", None),
                        getattr(entry, "response_headers", None)):
            if not isinstance(headers, dict):
                continue
            for name, value in headers.items():
                if str(name).lower() in _SECRET_HEADER_NAMES:
                    secrets.update(_header_secret_values(str(name), str(value)))
    return sorted(secrets, key=len, reverse=True)


def _scrub_text(text: str, secrets: list) -> str:
    if not text or not secrets:
        return text
    out = text
    for secret in secrets:
        if secret and secret in out:
            out = out.replace(secret, "[redacted]")
    return out


def _scrub_finding_secrets_with_store(store: Any, finding: Dict[str, Any], url: str) -> None:
    secrets = _known_secret_values(store, url)
    if not secrets:
        return
    for field in ("title", "evidence", "reasoning"):
        if isinstance(finding.get(field), str):
            finding[field] = _scrub_text(finding[field], secrets)
    steps = finding.get("steps")
    if isinstance(steps, list):
        for step in steps:
            if isinstance(step, dict) and isinstance(step.get("note"), str):
                step["note"] = _scrub_text(step["note"], secrets)


def _scrub_finding_secrets(ctx: ToolContext, finding: Dict[str, Any], url: str) -> None:
    _scrub_finding_secrets_with_store(getattr(ctx, "store", None), finding, url)


def _build_finding(args: Dict[str, Any], *, grounded: bool = True) -> Dict[str, Any]:
    severity = str(args.get("severity", "")).strip().lower()
    if severity not in _VALID_SEVERITIES:
        severity = "medium"
    steps_raw = args.get("steps")
    steps = []
    if isinstance(steps_raw, list):
        for step in steps_raw:
            if not isinstance(step, dict) or not str(step.get("url", "")).strip():
                continue
            built_step = {
                "label": str(step.get("label", "")).strip(),
                "method": str(step.get("method", "GET")).strip().upper() or "GET",
                "url": str(step.get("url", "")).strip(),
                "status": step.get("status"),
                "note": str(step.get("note", "")).strip(),
            }
            step_entry_id = str(step.get("entry_id", "") or "").strip()
            if step_entry_id:
                built_step["entry_id"] = step_entry_id
            steps.append(built_step)
    evidence_entry_ids = []
    raw_evidence_ids = args.get("evidence_entry_ids")
    if isinstance(raw_evidence_ids, list):
        for raw in raw_evidence_ids:
            eid = str(raw or "").strip()
            if eid and eid not in evidence_entry_ids:
                evidence_entry_ids.append(eid)
    finding = {
        "title": str(args.get("title", "")).strip(),
        "severity": severity,
        "evidence": str(args.get("evidence", "")).strip(),
        "steps": steps,
        "attack_type": str(args.get("attack_type", "")).strip(),
        "cwe": str(args.get("cwe", "")).strip(),
        "parameter": str(args.get("parameter", "")).strip(),
        "reasoning": str(args.get("reasoning", "")).strip(),
        "source": "copilot",
    }
    _apply_grounding(finding, grounded)
    if evidence_entry_ids:
        finding["evidence_entry_ids"] = evidence_entry_ids
    return finding


def _mirror_finding_intel(ctx: ToolContext, url: str, finding: Dict[str, Any]) -> None:
    """Mirror a recorded finding into session_intelligence (5-A write-back).

    The deterministic agents feed the coordinator's planner hint/router on every
    scan; a copilot-confirmed verdict lived only in the Findings tab, so the
    brief kept suggesting attack types the copilot had already PROVEN (or kept
    ignoring ones it had ruled out). Writing back through ``record_scan_complete``
    puts both on the same ground truth. Never raises — a missing store (MCP
    caller) or intel service is a no-op, not an error."""
    intel_svc = getattr(getattr(ctx, "store", None), "session_intelligence", None)
    if intel_svc is None:
        return
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    attack_type = str(finding.get("attack_type", "")).strip()
    if not host or not attack_type:
        return
    param = str(finding.get("parameter", "")).strip()
    intel_svc.record_scan_complete(
        host, parsed.path or "/", attack_type, found=True,
        confirmed_param=param or None,
    )


async def _record_finding(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    title = str(args.get("title", "")).strip()
    url = str(args.get("url", "")).strip()
    evidence = str(args.get("evidence", "")).strip()
    if not title:
        return {"ok": False, "error": "title is required"}
    # Safety net (the copilot's dispatch backfills first): default a missing / placeholder-host
    # url from the most recent in-scope request so a confirmed finding is not lost to a bad host.
    # If it is a placeholder and nothing in-scope is available, reject rather than record under a
    # stand-in host.
    if _is_placeholder_url(url, getattr(ctx, "store", None)):
        backfill = _default_url_from_history(ctx)
        if backfill:
            logger.info("record_finding: defaulted url from last in-scope request", url=backfill)
            url = backfill
        else:
            return {"ok": False, "error": "url is required (the url given has no real target host "
                    "and no in-scope request was found to default from)"}
    if not evidence:
        return {"ok": False, "error": "evidence is required"}

    # Handler-level scope gate (defense in depth behind the copilot session gate): a
    # model-supplied url outside scope is refused even if the caller bypassed the session.
    is_in_scope = getattr(ctx, "is_in_scope", None)
    if callable(is_in_scope):
        try:
            allowed = bool(is_in_scope(url))
        except Exception:
            allowed = False
        if not allowed:
            return {"ok": False, "error": "url is out of scope", "url": url}

    # Deterministic FP guard: refuse a finding that contradicts its own evidence
    # (infra error, or a 401/403 rejection claimed as an acceptance/bypass).
    _reject = _reject_reason(title, evidence, str(args.get("reasoning", "")),
                             accepted=_cites_accepted_responses(getattr(ctx, "store", None), args, url))
    if _reject:
        logger.info("record_finding refused self-contradicting finding",
                    title=title[:80], reason=_reject[:80])
        return {"ok": False, "error": _reject}

    method = str(args.get("method", "GET")).strip().upper() or "GET"
    grounded = _assess_grounding(getattr(ctx, "store", None), args, url)
    finding = _build_finding(args, grounded=grounded)
    _scrub_finding_secrets(ctx, finding, url)
    title = finding["title"]

    # In-process path: write the live store directly.
    if ctx.store is not None:
        try:
            entry_id = ctx.store.record_manual_finding(finding, url, method)
            if not entry_id:
                return {"ok": False, "error": "could not record finding (missing url)"}
            # 5-A write-back: the coordinator learns what the copilot PROVED. An
            # ungrounded finding is only a model claim and must not steer the planner.
            if finding.get("confirmed"):
                try:
                    _mirror_finding_intel(ctx, url, finding)
                except Exception as exc:
                    logger.debug("record_finding: intel write-back skipped",
                                 error=str(exc)[:120])
            linked_ids = finding.get("evidence_entry_ids") or [entry_id]
            synthetic = bool(finding.get("evidence_synthetic"))
            logger.info("record_finding: recorded", entry_id=entry_id,
                        title=title, severity=finding["severity"],
                        evidence_entry_ids=linked_ids, grounded=not synthetic)
            result: Dict[str, Any] = {
                "ok": True, "entry_id": entry_id, "title": title,
                "severity": finding["severity"],
                "evidence_entry_ids": linked_ids,
                "confirmed": bool(finding.get("confirmed")),
                "recorded_as": "confirmed" if finding.get("confirmed") else "unverified",
            }
            # C2 guard: surface (non-fatal) when the finding could not be grounded to a
            # real captured request, so an empty-stub evidence is visible, not silent.
            if synthetic or not finding.get("confirmed"):
                result["warning"] = (
                    "this finding is NOT grounded in a real captured request and was "
                    "recorded as UNVERIFIED (not confirmed) — if no captured request "
                    "matched, a placeholder entry was created so 'Go to request' opens "
                    "an empty stub. Re-run the proof through send_request/browser_fetch "
                    "and pass their 'entry_id' values as evidence_entry_ids so the "
                    "finding cites the real request/response.")
                logger.warning("record_finding: ungrounded finding (unverified)",
                               title=title, url=url)
            reclass = _reclassification_hint(title, finding.get("attack_type", ""), evidence,
                                             str(args.get("reasoning", "")))
            if reclass:
                result["warning"] = (
                    f"{result['warning']}\n{reclass}" if result.get("warning") else reclass)
                logger.info("record_finding: reclassification hint (same-tenant labeled idor)",
                            title=title, attack_type=finding.get("attack_type", ""))
            return result
        except Exception as exc:
            return {"ok": False, "error": f"record failed: {str(exc)[:200]}"}

    # External (MCP) path: post to the running dashboard.
    try:
        import httpx

        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.post(
                f"{ctx.dashboard_base_url}/api/findings/manual",
                json={"finding": finding, "url": url, "method": method},
            )
            resp.raise_for_status()
            data = resp.json()
        result = {"ok": True, **(data if isinstance(data, dict) else {})}
        if result.get("confirmed") is False:
            result.setdefault("recorded_as", "unverified")
            result.setdefault(
                "warning",
                "this finding is NOT grounded in a real captured request and was "
                "recorded as UNVERIFIED (not confirmed). Re-run the proof through "
                "send_request/browser_fetch and pass their 'entry_id' values as "
                "evidence_entry_ids so the finding cites the real request/response.",
            )
        return result
    except Exception as exc:
        return {"ok": False, "error": f"dashboard post failed: {str(exc)[:200]}"}


register(Tool(
    name="record_finding",
    description=(
        "Record a CONFIRMED vulnerability as a tracked finding in Frieren's Findings tab "
        "(and report/SARIF export). Use this the moment you have confirmed a real, "
        "exploitable issue on evidence you actually observed through the tools (status "
        "codes, response bodies, diffs) — it turns your conclusion into a tracked finding "
        "linked to the request it was found on, not just a chat message. Provide a clear "
        "title, severity (critical/high/medium/low/info), the url it was confirmed on, and "
        "concrete evidence; redact any raw secret/token values.\n"
        "GROUND THE FINDING IN REAL TRAFFIC: pass evidence_entry_ids = the real 'entry_id' "
        "values returned by send_request / browser_fetch (or get_history) for the exact "
        "requests that prove it, in order (the first is the primary). For a multi-request "
        "proof (e.g. create, upload, before/after read) list every request's entry_id, and/or "
        "give each steps[] entry its own entry_id — do NOT just narrate the chain. Grounding "
        "makes 'Go to request' open the real request+response instead of an empty stub; "
        "recording without it warns and may link to a placeholder.\n"
        "Only record CONFIRMED issues — a false positive that wastes the operator's time is "
        "a failure. Use get_findings first to avoid recording a duplicate.\n"
        "Do NOT use this to: send or re-test a request (use send_request) or read existing "
        "findings (use get_findings)."
    ),
    input_schema=_RECORD_FINDING_SCHEMA,
    handler=_record_finding,
    tags=["write"],
))
