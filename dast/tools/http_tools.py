"""
send_request tool — a scope-gated, payload-safety-gated HTTP sender.

Routes the request through the running proxy (so it is captured, rate-limited and
circuit-broken like every other Frieren request), enforces ``is_in_scope`` BEFORE
sending, and refuses destructive payloads (SQL writes/DDL, ``rm -rf``, shutdown,
...) in the URL or body — offering the detection-equivalent safe variant instead.
This is the repeater primitive exposed to agents and MCP clients.
"""

from __future__ import annotations

import html
import re
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qsl, urlparse

from dast.proxy.internal_auth import with_proxy_auth
from dast.tools.base import Tool, register
from dast.tools.context import ToolContext
from dast.utils import read_only
from dast.utils.logger import get_logger
from dast.utils.placeholders import looks_like_placeholder

logger = get_logger(__name__)

# A cookie whose name looks like a session/auth cookie — used only for observability
# logging, to flag a likely-guest (no-session) request to an auth-gated endpoint.
_SESSION_COOKIE_RE = re.compile(r"session|_session|sid", re.IGNORECASE)


def _session_cookie_present(names: "List[str]") -> bool:
    """True if any cookie name looks like a session/auth cookie."""
    return any(_SESSION_COOKIE_RE.search(n or "") for n in names)


# Reflection detection: an injected value shorter than this is too noisy to be a
# reliable reflection signal (e.g. "1", "ok"), so it is skipped.
_MIN_REFLECTION_VALUE_LEN = 4
# Caps so the reflection summary stays a compact signal, never a second body dump.
_MAX_REFLECTIONS = 6
_REFLECTION_CONTEXT_CHARS = 80


def _all_set_cookies(resp: Any) -> List[str]:
    """Every Set-Cookie value from the response and any redirect hop.

    ``dict(resp.headers)`` collapses repeated headers to a single value, hiding
    multi-cookie issuance (e.g. three CloudFront signed cookies); ``follow_redirects``
    also hides cookies set on an intermediate 3xx hop. This gathers them all.
    Tolerant of non-httpx response shapes (a plain-dict ``headers``, no ``history``)
    so the handler never raises.
    """
    cookies: List[str] = []
    hops = list(getattr(resp, "history", None) or [])
    hops.append(resp)
    for hop in hops:
        headers = getattr(hop, "headers", None)
        if headers is None:
            continue
        if hasattr(headers, "get_list"):
            cookies.extend(headers.get_list("set-cookie"))
        else:
            value = headers.get("set-cookie") if hasattr(headers, "get") else None
            if value:
                cookies.append(value)
    return cookies


def _reflection_context(text: str, needle: str) -> str:
    """A short snippet of ``text`` around the first occurrence of ``needle``."""
    idx = text.find(needle)
    if idx < 0:
        return ""
    start = max(0, idx - _REFLECTION_CONTEXT_CHARS)
    end = min(len(text), idx + len(needle) + _REFLECTION_CONTEXT_CHARS)
    return text[start:end]


def _detect_reflections(url: str, body: str, response_text: str) -> List[Dict[str, Any]]:
    """Report which request-supplied values echo back in the response body.

    The observation fed to an agent is truncated well below the full body, so a
    reflection deep in a large page is invisible to the caller. This surfaces a
    decisive, compact signal instead: for each injected value that echoes back,
    whether it reflected RAW (unencoded — the XSS-relevant case) and whether an
    HTML-escaped copy is also present, with a short context snippet.
    """
    candidates: List[tuple[str, str, str]] = []  # (location, name, value)
    for name, value in parse_qsl(urlparse(url).query, keep_blank_values=False):
        candidates.append(("query", name, value))
    for name, value in parse_qsl(body or "", keep_blank_values=False):
        candidates.append(("body", name, value))

    reflections: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for location, name, value in candidates:
        if len(value) < _MIN_REFLECTION_VALUE_LEN or value in seen:
            continue
        seen.add(value)
        raw_reflected = value in response_text
        escaped = html.escape(value, quote=True)
        escaped_reflected = escaped != value and escaped in response_text
        if not raw_reflected and not escaped_reflected:
            continue
        reflections.append({
            "parameter": name,
            "location": location,
            "reflected_raw": raw_reflected,
            "html_escaped_also_present": escaped_reflected,
            "context": _reflection_context(response_text, value if raw_reflected else escaped),
        })
        if len(reflections) >= _MAX_REFLECTIONS:
            break
    return reflections

_SEND_REQUEST_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "method": {
            "type": "string",
            "description": "HTTP method (GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS). Default GET.",
        },
        "url": {"type": "string", "description": "Absolute target URL. Must be in scope."},
        "headers": {
            "type": "object",
            "additionalProperties": {"type": "string"},
            "description": "Optional request headers.",
        },
        "body": {"type": "string", "description": "Optional request body for methods that take one."},
        "follow_redirects": {
            "type": "boolean",
            "description": (
                "Whether to follow HTTP redirects (default true). Set to false to capture "
                "the raw 302/301 response and its Location header without following it. "
                "Useful for inspecting redirect targets (e.g. OAuth authorize URLs)."
            ),
            "default": True,
        },
        "poll_until": {
            "type": "object",
            "description": (
                "Optional async-workflow polling condition (GET/HEAD/OPTIONS only). Re-issues "
                "the request every interval_ms until ALL specified conditions match or "
                "max_attempts / timeout_s elapses — use for async job/import/export status APIs "
                "instead of manual polling loops."
            ),
            "properties": {
                "status": {
                    "type": "integer",
                    "description": "Stop when HTTP status equals this code (e.g. 200).",
                },
                "status_in": {
                    "type": "array",
                    "items": {"type": "integer"},
                    "description": "Stop when HTTP status is one of these codes (e.g. [200, 201]).",
                },
                "body_contains": {
                    "type": "string",
                    "description": "Stop when response body contains this substring.",
                },
                "body_not_contains": {
                    "type": "string",
                    "description": "Stop when response body does NOT contain this substring (e.g. 'pending').",
                },
                "json_path": {
                    "type": "string",
                    "description": "Dotted JSON path to inspect (e.g. 'data.job.state' or 'status').",
                },
                "json_equals": {
                    "type": "string",
                    "description": "Stop when the value at json_path equals this stringified value.",
                },
                "interval_ms": {
                    "type": "integer",
                    "description": "Milliseconds between poll attempts (50–5000, default 1000).",
                    "default": 1000,
                },
                "max_attempts": {
                    "type": "integer",
                    "description": "Maximum poll requests (1–20, default 6).",
                    "default": 6,
                },
                "timeout_s": {
                    "type": "number",
                    "description": "Total wall-clock timeout in seconds (0.5–30, default 15).",
                    "default": 15,
                },
            },
        },
    },
    "required": ["url"],
}


_POLL_CONDITION_KEYS = (
    "status", "status_in", "body_contains", "body_not_contains", "json_path", "json_equals",
)


def _validate_poll_spec(method: str, raw_spec: Any) -> tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Validate and clamp ``poll_until`` spec; returns ``(normalised_spec, error_msg)``."""
    if raw_spec is None:
        return None, None
    if not isinstance(raw_spec, dict):
        return None, "poll_until must be an object"
    if not read_only.is_safe_method(method):
        return None, (
            f"poll_until is restricted to GET/HEAD/OPTIONS (got {method}) so state-changing "
            "requests are never repeated in a polling loop"
        )
    has_cond = any(
        raw_spec.get(k) is not None and raw_spec.get(k) != ""
        for k in _POLL_CONDITION_KEYS
    )
    if not has_cond:
        return None, (
            "poll_until requires at least one stop condition "
            "(status, status_in, body_contains, body_not_contains, or json_path + json_equals)"
        )
    if (raw_spec.get("json_equals") is not None) and not str(raw_spec.get("json_path") or "").strip():
        return None, "poll_until.json_equals requires poll_until.json_path"
    try:
        interval_ms = max(50, min(5000, int(raw_spec.get("interval_ms", 1000))))
        max_attempts = max(1, min(20, int(raw_spec.get("max_attempts", 6))))
        timeout_s = max(0.5, min(30.0, float(raw_spec.get("timeout_s", 15.0))))
    except (TypeError, ValueError) as exc:
        return None, f"invalid poll_until timing parameter: {exc}"
    spec = dict(raw_spec)
    spec["interval_ms"] = interval_ms
    spec["max_attempts"] = max_attempts
    spec["timeout_s"] = timeout_s
    return spec, None


def _matches_poll_condition(status_code: int, body_text: str, spec: Dict[str, Any]) -> bool:
    """Return True iff ``(status_code, body_text)`` satisfies every condition in ``spec``."""
    import json
    from dast.chains.engine import _json_path

    if spec.get("status") is not None:
        try:
            if status_code != int(spec["status"]):
                return False
        except (TypeError, ValueError):
            return False
    if spec.get("status_in"):
        try:
            wanted = {int(v) for v in spec["status_in"]}
            if status_code not in wanted:
                return False
        except (TypeError, ValueError):
            return False
    if spec.get("body_contains") is not None and str(spec["body_contains"]) != "":
        if str(spec["body_contains"]) not in body_text:
            return False
    if spec.get("body_not_contains") is not None and str(spec["body_not_contains"]) != "":
        if str(spec["body_not_contains"]) in body_text:
            return False
    jpath = str(spec.get("json_path") or "").strip()
    if jpath:
        try:
            doc = json.loads(body_text)
        except Exception:
            return False
        matches = _json_path(doc, jpath)
        if not matches:
            return False
        if spec.get("json_equals") is not None:
            got = matches[0]
            got_str = got if isinstance(got, str) else json.dumps(got)
            # Accept plain str(bool/int) comparison as well (e.g. True -> "true" or "True").
            want_str = str(spec["json_equals"])
            if got_str != want_str and str(got) != want_str:
                return False
    return True


def _destructive_reason(text: str) -> Dict[str, str] | None:
    """Return {reason, safe_variant} if the text is destructive, else None."""
    if not text:
        return None
    from dast.triage import payload_safety
    verdict = payload_safety.classify(text)
    if verdict.is_destructive:
        return {"reason": verdict.reason, "safe_variant": verdict.safe_variant or ""}
    return None


def _first_placeholder_field(url: str, headers: Dict[str, str], body: str) -> str | None:
    """Name of the first field carrying a model placeholder (e.g. ``<UNKNOWN>``), else None."""
    if looks_like_placeholder(url):
        return "url"
    for name, value in headers.items():
        if looks_like_placeholder(value):
            return f"header '{name}'"
    if looks_like_placeholder(body):
        return "body"
    return None


async def _send_request(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    url = str(args.get("url", "")).strip()
    if not url:
        return {"ok": False, "error": "url is required"}
    method = str(args.get("method", "GET")).upper()
    if method not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
        return {"ok": False, "error": f"unsupported method: {method}"}
    poll_spec, poll_err = _validate_poll_spec(method, args.get("poll_until"))
    if poll_err:
        return {"ok": False, "error": poll_err}
    if getattr(ctx, "read_only", False) and not read_only.is_safe_method(method):
        # Carve-out: GraphQL (incl. introspection) must POST, but a read-only
        # query/introspection changes nothing — allow it; still block mutations.
        if not (method == "POST" and read_only.is_read_only_graphql(url, args.get("body") or "")):
            return {"ok": False, "read_only": True,
                    "error": f"read-only mode: {method} is blocked; only GET/HEAD/OPTIONS "
                             "(and read-only GraphQL POST) are sent"}

    # Scope gate BEFORE anything is sent. Out-of-scope is denied by default, but an
    # MCP caller (no in-process store) can ask the dashboard operator for an
    # interactive per-target approval (Burp-style) — useful for validating an
    # externally-reported vuln whose target is not in the configured scan scope.
    if not ctx.is_in_scope(url):
        approved = False
        if ctx.store is None:
            from dast.tools import approval
            approved = await approval.request_approval(ctx, url, method)
        if not approved:
            return {"ok": False, "error": "url is out of scope", "url": url}

    headers = {str(k): str(v) for k, v in (args.get("headers") or {}).items()}

    # Placeholder gate: refuse model stand-in values (e.g. "<UNKNOWN>", "<jwt>") in the url,
    # a header, or the body — they are noise and can lock accounts. Run this BEFORE the auth
    # strip below so a placeholder Authorization is refused with explicit guidance, not
    # silently dropped by the always-strip step. The real value must come from
    # history/an earlier response.
    placeholder_field = _first_placeholder_field(url, headers, args.get("body") or "")
    if placeholder_field:
        logger.warning("send_request refused placeholder value", field=placeholder_field)
        return {"ok": False, "error": (
            f"refused: placeholder value in {placeholder_field} (e.g. '<UNKNOWN>'). You do not "
            "have the real value — read it from get_history or an earlier response (use "
            "extract_response to pull exact fields from a large captured body), or ask the "
            "operator; do not invent one. For a request that needs many values, pass them as "
            "request variables (e.g. GraphQL `variables`) rather than inlining them.")}

    # Schema contract: Authorization is ALWAYS stripped from caller-supplied headers —
    # auth is auto-injected below via the shared attach(). A non-secret garbage Authorization
    # (e.g. a model's forged alg-confusion token or a raw hash) would otherwise survive the
    # raw-secret strip, block the auto-inject, and hit the upstream as a bogus header — e.g.
    # an AWS SigV4 parse error that reads like a finding. Dropping it is attach's
    # drop_all_authorization contract (see auth_provider.attach).
    #
    # Cookies: the copilot engine marks its injected cookies trusted via
    # x-dast-cookies-injected; honor that and leave them. Otherwise strip LLM-supplied
    # cookies (often stale) and re-seed from the proxy jar. (In a separate `dast-ai mcp`
    # process ctx.store is None -> no cookie/Bearer source; use browser_fetch there.)
    trusted_cookies = headers.pop("x-dast-cookies-injected", None)
    jar_cookie_map: Dict[str, str] = {}
    caller_stripped: List[str] = []
    if not trusted_cookies:
        # Drop ALL caller-pasted auth (Cookie/Authorization/X-CSRF-Token/X-XSRF-Token): the
        # managed session is the source of truth, and a hand-pasted (usually stale) value
        # overrides it and breaks the request. attach() below re-seeds the live session's
        # Cookie/CSRF and a cached Bearer. (A copilot-engine inject carrying the trusted marker
        # is OURS — skipped here and kept.)
        from dast.proxy.auth_headers import strip_caller_auth_headers
        caller_stripped = strip_caller_auth_headers(headers)
        if ctx.store is not None:
            _host = urlparse(url).hostname or ""
            try:
                jar_cookies = ctx.store.get_cookies_for_host(_host) or []
                jar_cookie_map = {c.get("name"): c.get("value", "")
                                  for c in jar_cookies if c.get("name")}
            except Exception as exc:
                logger.debug("send_request: cookie jar lookup failed",
                             host=_host, error=str(exc))

            # Observability: surface whether a session cookie was actually pulled, so a
            # guest (no-session) request to an auth-gated endpoint is visible in the logs.
            _names = list(jar_cookie_map.keys())
            _has_session = _session_cookie_present(_names)
            logger.info("send_request cookie jar", host=_host,
                        cookies=len(_names), session_cookie=_has_session)
            if not _has_session:
                logger.warning(
                    "send_request: no session cookie in jar for %s — if the app "
                    "authenticated in the browser, use browser_fetch" % _host,
                    host=_host, method=method, cookies=len(_names))

    # Resolve a sub-app Bearer when one is known for this (host, path), so a direct / MCP
    # caller can reach a Bearer-authed sub-app instead of a 403. Prefer the
    # session's _ensure_fresh_bearer (waits for the live SPA to mint one); the attach() below
    # sets the header and never returns the token to the caller.
    rec: Optional[Dict[str, Any]] = None
    from dast.session.auth_provider import attach as _attach
    from dast.session.auth_provider import scan_history_bearer, scan_history_csrf
    parsed = urlparse(url)
    bearer_host = parsed.hostname or ""
    bearer_path = parsed.path or "/"
    session = getattr(ctx, "_session", None)
    try:
        if (session is not None and ctx.store is not None
                and hasattr(session, "_ensure_fresh_bearer")):
            rec = await session._ensure_fresh_bearer(
                ctx.store, bearer_host, bearer_path,
                browser=getattr(ctx, "browser", None))
        elif session is not None and hasattr(session, "_select_bearer"):
            if ctx.store is not None and hasattr(session, "_capture_bearer_tokens"):
                session._capture_bearer_tokens(ctx.store, bearer_host)
            rec = session._select_bearer(bearer_host, bearer_path)
        elif ctx.store is not None:
            rec = scan_history_bearer(ctx.store, bearer_host, bearer_path)
    except Exception as exc:
        logger.debug("send_request: bearer resolution failed",
                     host=bearer_host, error=str(exc))
        rec = None

    # CSRF fallback token: when the SPA's CSRF token is not in a cookie (e.g. Rails meta-tag
    # CSRF), the cookie-based inject_csrf finds nothing and a POST 302/403s. Recover the token
    # the SPA itself used from proxy history (exclude our own copilot replays) so attach can
    # inject it — this is what makes an authenticated state-changing request actually go through.
    csrf_token = None
    if ctx.store is not None and method in ("POST", "PUT", "PATCH", "DELETE"):
        try:
            csrf_token = scan_history_csrf(ctx.store, bearer_host, exclude_source="copilot")
        except Exception as exc:
            logger.debug("send_request: csrf resolution failed", host=bearer_host, error=str(exc))

    # One shared attach: drop any caller Authorization, set the jar Cookie (when not trusted)
    # + CSRF/XHR, and attach the resolved Bearer. Then drop the internal trusted marker so it
    # never leaks upstream (the proxy does not strip it).
    _res = _attach(headers, transport="api", cookies=(jar_cookie_map or None),
                   bearer_rec=rec, trusted_marker=bool(trusted_cookies),
                   drop_all_authorization=True, csrf_token=csrf_token)
    all_stripped = list(dict.fromkeys(caller_stripped + _res.stripped))
    if all_stripped:
        logger.warning("send_request stripped hand-pasted/caller auth header(s)",
                       headers=",".join(all_stripped))
    headers.pop("x-dast-cookies-injected", None)

    body = args.get("body") or ""

    # Default Content-Type for a JSON body when the caller did not set one. Without it a JSON
    # API / GraphQL endpoint does not parse the body (e.g. GraphQL returns "No query string was
    # present"), so an authenticated POST reaches the handler but does nothing. Only applied to a
    # body that is clearly JSON and only when no Content-Type is already present.
    if body and not any(k.lower() == "content-type" for k in headers):
        _stripped = body.lstrip()
        if _stripped[:1] in ("{", "["):
            headers["Content-Type"] = "application/json"

    # Tag the proxy-history entry with the caller's source (e.g. "copilot") so the
    # operator can tell this traffic apart from manual browsing. The proxy reads
    # x-dast-source to label the entry and strips it before forwarding upstream.
    source_label = getattr(ctx, "source_label", None)
    if source_label and "x-dast-source" not in {k.lower() for k in headers}:
        headers["x-dast-source"] = str(source_label)

    # Payload-safety gate: refuse destructive URL/body, surfacing the safe variant.
    for where, text in (("url", url), ("body", body)):
        destructive = _destructive_reason(text)
        if destructive:
            logger.warning("send_request refused destructive payload", where=where,
                           reason=destructive["reason"])
            return {
                "ok": False,
                "error": f"refused: destructive payload in {where} ({destructive['reason']})",
                "safe_variant": destructive["safe_variant"],
                "hint": "Re-send with the safe_variant substituted; detection-only policy.",
            }

    # Snapshot known history ids BEFORE sending so we can resolve the real
    # proxy-history entry_id of the request we are about to issue (see below). This
    # is what lets the caller cite evidence_entry_ids in record_finding instead of
    # narrating an ungrounded chain. In-process store only (MCP has no store).
    known_entry_ids: Optional[set] = None
    if getattr(ctx, "store", None) is not None:
        try:
            known_entry_ids = {e.id for e in ctx.store.entries_newest_first()}
        except Exception:
            known_entry_ids = None

    try:
        import httpx

        import asyncio
        import time as _time
        from dast.scanners import noise_governor  # noqa: PLC0415 — local import
        from dast.scanners.redirect_guard import redirect_guard

        follow = bool(args.get("follow_redirects", True))
        request_body = body if method in ("POST", "PUT", "PATCH", "DELETE") else ""
        host_for_pace = urlparse(url).hostname or url

        async def _issue_once():
            before_ids: Optional[set] = None
            if getattr(ctx, "store", None) is not None:
                try:
                    before_ids = {e.id for e in ctx.store.entries_newest_first()}
                except Exception:
                    before_ids = None
            pace_token = await noise_governor.acquire(host_for_pace)
            try:
                async with httpx.AsyncClient(
                    proxy=with_proxy_auth(ctx.proxy_url),
                    verify=False,
                    follow_redirects=follow,
                    timeout=15,
                    event_hooks=redirect_guard(),
                ) as client:
                    response = await client.request(
                        method,
                        url,
                        headers=headers or None,
                        content=request_body.encode("utf-8") if request_body else None,
                    )
            finally:
                if pace_token is not None:
                    pace_token.release()
            return response, before_ids

        poll_started = _time.monotonic()
        poll_attempts = 0
        poll_matched: Optional[bool] = None
        if poll_spec is None:
            resp, step_known_ids = await _issue_once()
            if step_known_ids is not None:
                known_entry_ids = step_known_ids
        else:
            deadline = poll_started + float(poll_spec["timeout_s"])
            max_att = int(poll_spec["max_attempts"])
            interval_s = float(poll_spec["interval_ms"]) / 1000.0
            poll_matched = False
            resp = None
            while poll_attempts < max_att:
                poll_attempts += 1
                resp, step_known_ids = await _issue_once()
                if step_known_ids is not None:
                    known_entry_ids = step_known_ids
                if _matches_poll_condition(resp.status_code, resp.text, poll_spec):
                    poll_matched = True
                    break
                if poll_attempts >= max_att or _time.monotonic() >= deadline:
                    break
                remaining_s = deadline - _time.monotonic()
                await asyncio.sleep(min(interval_s, max(0.01, remaining_s)))
        poll_elapsed_ms = int(round((_time.monotonic() - poll_started) * 1000))
        full_text = resp.text
        # dict(resp.headers) collapses repeated headers to a single value, which
        # hides multi-cookie issuance (e.g. CloudFront signed cookies set as three
        # separate Set-Cookie headers). Surface EVERY Set-Cookie value explicitly,
        # including cookies set on any redirect hop (follow_redirects is on, so those
        # would otherwise be invisible on the final response), so a caller can observe
        # and reuse them.
        set_cookies = _all_set_cookies(resp)
        history = list(getattr(resp, "history", None) or [])
        result: Dict[str, Any] = {
            "ok": True,
            "status": resp.status_code,
            "headers": dict(resp.headers),
            "body": full_text[:500_000],
            "length": len(full_text),
            "final_url": str(resp.url),
        }
        if poll_spec is not None:
            result["poll_matched"] = bool(poll_matched)
            result["poll_attempts"] = poll_attempts
            result["poll_elapsed_ms"] = poll_elapsed_ms
        if known_entry_ids is not None:
            try:
                eid = ctx.store.resolve_sent_entry_id(url, method, known_entry_ids)
                if eid:
                    result["entry_id"] = eid
            except Exception as exc:
                logger.debug("send_request: entry_id resolution failed", error=str(exc)[:120])
        _flagged = all_stripped
        if _flagged:
            result["note"] = (
                f"stripped caller-supplied auth header(s) ({', '.join(_flagged)}) — do not set "
                "Authorization/Cookie; auth is injected automatically "
                "(use get_bearer_token to confirm a token is cached)."
            )
        if set_cookies:
            result["set_cookies"] = set_cookies
        if history:
            result["redirects"] = [
                {"status": hop.status_code, "url": str(hop.url)} for hop in history
            ]
        # Reflection signal computed on the FULL body (before truncation) so a
        # reflected value deep in a large page is still reported to the caller.
        reflections = _detect_reflections(url, request_body, full_text)
        if reflections:
            result["reflections"] = reflections
        return result
    except Exception as exc:
        return {"ok": False, "error": f"request failed: {str(exc)[:200]}"}


_TEST_UNAUTH_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "url": {"type": "string", "description": "Absolute target URL to test without authentication. Must be in scope."},
        "method": {
            "type": "string",
            "description": "HTTP method (default GET).",
            "default": "GET",
        },
        "headers": {
            "type": "object",
            "additionalProperties": {"type": "string"},
            "description": "Optional request headers. Cookie and Authorization headers are always stripped.",
        },
        "body": {"type": "string", "description": "Optional request body."},
    },
    "required": ["url"],
}

_AUTH_HEADER_NAMES = frozenset({
    "cookie", "authorization", "x-csrf-token", "x-api-key", "x-auth-token",
    "x-session-token", "x-requested-with",
})


async def _test_unauth(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    """Send a request deliberately stripped of all auth to test for missing authentication."""
    url = str(args.get("url", "")).strip()
    if not url:
        return {"ok": False, "error": "url is required"}
    if not ctx.is_in_scope(url):
        return {"ok": False, "error": "url is out of scope", "url": url}

    method = str(args.get("method", "GET")).upper()
    raw_headers = {str(k): str(v) for k, v in (args.get("headers") or {}).items()}
    headers = {k: v for k, v in raw_headers.items() if k.lower() not in _AUTH_HEADER_NAMES}
    body = args.get("body") or ""

    try:
        import httpx
        request_body = body if method in ("POST", "PUT", "PATCH", "DELETE") else ""
        # Route through the MITM proxy (like send_request / get_app_token) so the
        # unauthenticated test is RECORDED in history and inspectable — never out-of-band.
        # proxy=None (MCP/no-proxy context) degrades to a direct send, as before.
        # Noise governor (3-G) paces this like the rest of the scanner egress.
        from dast.scanners import noise_governor  # noqa: PLC0415 — local import
        pace_token = await noise_governor.acquire(urlparse(url).hostname or url)
        try:
            async with httpx.AsyncClient(proxy=with_proxy_auth(getattr(ctx, "proxy_url", None)),
                                         verify=False, follow_redirects=False, timeout=15) as client:
                resp = await client.request(
                    method, url, headers=headers or None,
                    content=request_body.encode("utf-8") if request_body else None,
                )
        finally:
            if pace_token is not None:
                pace_token.release()
        full_text = resp.text
        content_type = resp.headers.get("content-type", "")
        is_accessible = resp.status_code not in (301, 302, 401, 403)
        result: Dict[str, Any] = {
            "ok": True,
            "status": resp.status_code,
            "content_type": content_type,
            "body": full_text[:500000],
            "length": len(full_text),
            "is_accessible": is_accessible,
        }
        if is_accessible and resp.status_code in (200, 204):
            result["note"] = "endpoint accessible without authentication"
            logger.info("test_unauth: endpoint accessible without auth",
                        url=url, status=resp.status_code, content_type=content_type)
        return result
    except ImportError:
        try:
            import urllib.request
            import ssl
            ssl_ctx = ssl.create_default_context()
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE
            req = urllib.request.Request(url, method=method, headers=headers)
            if body and method in ("POST", "PUT", "PATCH", "DELETE"):
                req.data = body.encode("utf-8")
            with urllib.request.urlopen(req, context=ssl_ctx, timeout=15) as resp:
                resp_body = resp.read().decode("utf-8", errors="replace")
                status = resp.status
            return {
                "ok": True, "status": status,
                "content_type": resp.headers.get("content-type", ""),
                "body": resp_body[:500000], "length": len(resp_body),
                "is_accessible": status not in (301, 302, 401, 403),
            }
        except urllib.error.HTTPError as exc:
            return {
                "ok": True, "status": exc.code,
                "content_type": exc.headers.get("content-type", ""),
                "body": "", "length": 0,
                "is_accessible": exc.code not in (301, 302, 401, 403),
            }
        except Exception as exc:
            return {"ok": False, "error": f"request failed (urllib fallback): {str(exc)[:200]}"}
    except Exception as exc:
        return {"ok": False, "error": f"request failed: {str(exc)[:200]}"}


register(Tool(
    name="test_unauth",
    description=(
        "Send a request WITHOUT any cookies or auth headers to test if an endpoint "
        "requires authentication. All Cookie, Authorization, X-CSRF-Token, and similar "
        "auth headers are deliberately stripped. The request goes DIRECTLY to the target "
        "(not through the proxy) to avoid automatic cookie injection from the jar. "
        "Use this to detect unauthenticated access vulnerabilities: if status is 200 or "
        "204, the endpoint may be missing authentication. Returns is_accessible=true when "
        "the status is not 301/302/401/403."
    ),
    input_schema=_TEST_UNAUTH_SCHEMA,
    handler=_test_unauth,
    tags=["http", "active"],
))

register(Tool(
    name="send_request",
    description=(
        "Send a single HTTP request through the Frieren proxy and return the response "
        "(status, headers, body). This is the repeater primitive: it routes through the "
        "proxy so the request is captured, rate-limited and circuit-broken, enforces scope, "
        "and refuses destructive payloads (offering a safe detection-only variant). Every "
        "Set-Cookie the server issued is returned as the 'set_cookies' list (including cookies "
        "set on any redirect hop) -- read that, not 'headers', to observe issued cookies, since "
        "'headers' collapses repeated Set-Cookie to one value.\n"
        "Set follow_redirects=false to capture a raw 302/301 response and its Location header "
        "without following the redirect chain. This is useful when you need to inspect redirect "
        "targets (e.g. OAuth /authorize URLs with acr_values or prompt parameters).\n"
        "The result includes 'entry_id' — the real proxy-history id of the request you just "
        "sent. Keep it: pass these ids as record_finding's evidence_entry_ids so the finding "
        "is grounded in the exact captured request/response that proves it (especially for a "
        "multi-request proof), instead of only narrating a chain.\n"
        "Auth is injected automatically when you do not supply it: session cookies + CSRF/XHR "
        "headers from the jar, and a cached sub-app Bearer selected by request "
        "path when one is known. If a request still 401/403s after that (e.g. an SPA whose token "
        "lives only in in-memory JS state), it is automatically re-issued via the browser session, "
        "which carries that token — you do not need to switch tools by hand.\n"
        "Use this when: reproducing or probing a specific endpoint, testing whether a "
        "payload reflects/changes behavior, replaying a captured request with a tweak, or "
        "delivering an SSRF/XXE payload that embeds an OOB URL from oob_generate.\n"
        "Do NOT use this to: read requests you already captured (use get_history); "
        "enumerate unknown paths (use content_discovery) or hidden params (use param_mining); "
        "encode a value before sending (use the url_/base64_/html_ encode tools); or run a "
        "destructive write — it will be refused."
    ),
    input_schema=_SEND_REQUEST_SCHEMA,
    handler=_send_request,
    tags=["http"],
))


_GET_BEARER_TOKEN_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "host": {
            "type": "string",
            "description": "Target API host (e.g. 'api.internal.example.com'). "
                           "If omitted, returns tokens for all hosts.",
        },
    },
    "required": [],
}


async def _get_bearer_token(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    host = str(args.get("host", "")).strip().lower()
    bearer_tokens: Dict[str, Any] = getattr(ctx, "bearer_tokens", {})
    import time as _time
    now = _time.time()

    if host:
        cached = bearer_tokens.get(host)
        if cached is None and ctx.store:
            try:
                from dast.ai.copilot.session import CopilotSession
                session = getattr(ctx, "_session", None) or getattr(ctx, "session", None)
                if session and hasattr(session, "_capture_bearer_tokens"):
                    session._capture_bearer_tokens(ctx.store, host)
                    bearer_tokens = getattr(ctx, "bearer_tokens", {})
                    cached = bearer_tokens.get(host)
            except Exception:
                pass
        if cached:
            exp = cached.get("exp")
            expired = exp is not None and exp < now
            return {
                "ok": True,
                "host": host,
                "token_preview": cached["token"][:20] + "...",
                "status": "expired" if expired else "valid",
                "expires_in": int(exp - now) if exp else None,
                "age_seconds": int(now - cached.get("captured_at", now)),
                "auth_endpoint": cached.get("auth_endpoint"),
            }
        if ctx.store:
            try:
                entries = ctx.store.all_entries()
                for entry in reversed(entries):
                    entry_host = (entry.get("host") or "").lower()
                    if entry_host != host:
                        continue
                    req_h = entry.get("request_headers") or {}
                    for k, v in req_h.items():
                        if k.lower() == "authorization" and str(v).startswith("Bearer "):
                            token_val = str(v)[7:].strip()
                            from dast.ai.copilot.session import CopilotSession
                            exp = CopilotSession._decode_jwt_exp(token_val)
                            expired = exp is not None and exp < now
                            return {
                                "ok": True,
                                "host": host,
                                "source": "proxy_history",
                                "token_preview": token_val[:20] + "...",
                                "status": "expired" if expired else "valid",
                                "expires_in": int(exp - now) if exp else None,
                                "entry_id": entry.get("id", ""),
                            }
            except Exception:
                pass
        return {"ok": False, "error": f"No Bearer token found for {host}. "
                "Use browser_login first, then navigate to a page that triggers API calls."}

    if bearer_tokens:
        result = {"ok": True, "tokens": {}}
        for h, cached in bearer_tokens.items():
            exp = cached.get("exp")
            expired = exp is not None and exp < now
            result["tokens"][h] = {
                "status": "expired" if expired else "valid",
                "expires_in": int(exp - now) if exp else None,
                "auth_endpoint": cached.get("auth_endpoint"),
            }
        return result
    return {"ok": False, "error": "No Bearer tokens cached. Use browser_login first."}


register(Tool(
    name="get_bearer_token",
    description=(
        "Look up the current Bearer/JWT token for an API host. Returns the token "
        "status (valid/expired/missing), expiry, and the endpoint that issued it. "
        "Use after browser_login when you need to verify token availability or when "
        "send_request returns 401 on a Bearer-authenticated API."
    ),
    input_schema=_GET_BEARER_TOKEN_SCHEMA,
    handler=_get_bearer_token,
    tags=["auth"],
))


# ── diff_responses (5-A): the deterministic "compare the two bodies" ─────────
_DIFF_RESPONSES_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "entry_id_a": {
            "type": "string",
            "description": "Baseline proxy-history entry id (from send_request / "
                           "browser_fetch / get_history) — the control request.",
        },
        "entry_id_b": {
            "type": "string",
            "description": "Comparison entry id — typically the request with the "
                           "payload/tweak applied.",
        },
    },
    "required": ["entry_id_a", "entry_id_b"],
}

_DIFF_KEY_HEADERS = ("content-type", "location", "www-authenticate",
                     "server", "content-length", "allow")
_DIFF_MAX_LINES = 8
_DIFF_MAX_LINE_CHARS = 200


def _diff_side(entry: Any) -> Dict[str, Any]:
    body = (entry.response_body or b"").decode("utf-8", errors="replace")
    return {
        "method": entry.method,
        "url": entry.url,
        "status": entry.response_status,
        "headers": {str(k).lower(): str(v) for k, v in (entry.response_headers or {}).items()},
        "body": body,
    }


async def _fetch_entry_remote(ctx: ToolContext, entry_id: str) -> Dict[str, Any]:
    """Fetch one full entry (with bodies) from the running dashboard — the same
    route get_history uses on the MCP path (no in-process store there)."""
    import httpx

    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.get(f"{ctx.dashboard_base_url}/api/entry/{entry_id}")
    if resp.status_code == 404:
        return {}
    resp.raise_for_status()
    return resp.json()


def _side_from_remote(d: Dict[str, Any]) -> Dict[str, Any]:
    """Build a diff side from a /api/entry/{id} dict (to_dict(include_bodies=True))."""
    return {
        "method": d.get("method", ""),
        "url": d.get("url", ""),
        "status": d.get("status"),
        "headers": {str(k).lower(): str(v)
                    for k, v in (d.get("response_headers") or {}).items()},
        "body": d.get("response_body") or "",
    }


async def _diff_responses(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    """Structural diff of two captured responses (5-A-4). The system prompt asks
    the model to 'compare the two bodies'; doing that by eye over two truncated
    previews is where verdicts went wrong. This returns the deterministic delta:
    status, key headers, body length and capped line-level added/removed."""
    store = getattr(ctx, "store", None)
    id_a = str(args.get("entry_id_a", "")).strip()
    id_b = str(args.get("entry_id_b", "")).strip()
    side_a: Optional[Dict[str, Any]] = None
    side_b: Optional[Dict[str, Any]] = None
    if store is not None:
        entry_a = store.get_entry(id_a) if id_a else None
        entry_b = store.get_entry(id_b) if id_b else None
        if entry_a is not None:
            side_a = _diff_side(entry_a)
        if entry_b is not None:
            side_b = _diff_side(entry_b)
    else:
        # MCP path: fetch both entries from the running dashboard instead of
        # failing — the advertised tool must work for external clients too.
        try:
            remote_a = await _fetch_entry_remote(ctx, id_a) if id_a else {}
            remote_b = await _fetch_entry_remote(ctx, id_b) if id_b else {}
        except Exception as exc:
            return {"ok": False,
                    "error": f"dashboard fetch failed: {str(exc)[:200]}"}
        if remote_a:
            side_a = _side_from_remote(remote_a)
        if remote_b:
            side_b = _side_from_remote(remote_b)
    if side_a is None or side_b is None:
        return {"ok": False,
                "error": "entry not found — pass REAL entry_id values from "
                         "send_request/browser_fetch/get_history (got "
                         f"{id_a!r}, {id_b!r})"}
    out: Dict[str, Any] = {
        "ok": True,
        "a": {k: side_a[k] for k in ("method", "url", "status")},
        "b": {k: side_b[k] for k in ("method", "url", "status")},
        "status_changed": ([side_a["status"], side_b["status"]]
                           if side_a["status"] != side_b["status"] else None),
        "body_length": [len(side_a["body"]), len(side_b["body"])],
    }

    headers_changed: Dict[str, List[Any]] = {}
    for header in _DIFF_KEY_HEADERS:
        val_a = side_a["headers"].get(header, "")
        val_b = side_b["headers"].get(header, "")
        if val_a != val_b:
            headers_changed[header] = [val_a[:120], val_b[:120]]
    cookies_a = sum(1 for k in side_a["headers"] if k == "set-cookie")
    cookies_b = sum(1 for k in side_b["headers"] if k == "set-cookie")
    if cookies_a != cookies_b:
        headers_changed["set-cookie_count"] = [cookies_a, cookies_b]
    if headers_changed:
        out["headers_changed"] = headers_changed

    import difflib
    lines_a = side_a["body"].splitlines()
    lines_b = side_b["body"].splitlines()
    added = [ln[1:] for ln in difflib.unified_diff(lines_a, lines_b, lineterm="", n=0)
             if ln.startswith("+") and not ln.startswith("+++")]
    removed = [ln[1:] for ln in difflib.unified_diff(lines_a, lines_b, lineterm="", n=0)
               if ln.startswith("-") and not ln.startswith("---")]
    out["body_lines_added_count"] = len(added)
    out["body_lines_removed_count"] = len(removed)
    if added:
        out["body_lines_added"] = [ln[:_DIFF_MAX_LINE_CHARS] for ln in added[:_DIFF_MAX_LINES]]
    if removed:
        out["body_lines_removed"] = [ln[:_DIFF_MAX_LINE_CHARS] for ln in removed[:_DIFF_MAX_LINES]]

    if (out["status_changed"] is None and not headers_changed
            and not added and not removed):
        out["verdict"] = ("responses are structurally identical "
                          "(status, key headers, body lines)")
    return out


register(Tool(
    name="diff_responses",
    description=(
        "Compare two captured responses (proxy-history entry ids) and return the "
        "STRUCTURAL delta: status change, key header changes (content-type, location, "
        "www-authenticate, server, content-length, allow, set-cookie count), body "
        "lengths, and the body lines added/removed (capped). Use this instead of "
        "eyeballing two send_request bodies: the baseline (control) as entry_id_a and "
        "the payload/tweak request as entry_id_b — e.g. access granted vs denied, "
        "reflected vs not, before vs after a state change. A response that differs "
        "ONLY in body length may still leak data — read the added lines."
    ),
    input_schema=_DIFF_RESPONSES_SCHEMA,
    handler=_diff_responses,
    tags=["http", "read"],
))
