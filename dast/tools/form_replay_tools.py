"""
form_replay tool — stateful multi-step form workflow replay with mutations.

Replays a captured form submission (or explicit submit URL/body) end-to-end
through the running MITM proxy while automatically handling:
  - Fresh CSRF / anti-forgery / ViewState extraction from the form GET page
  - Session & rotated anti-forgery Set-Cookie propagation across steps
  - Upstream chunked/pre-step file upload re-execution (binding fresh tmpname/fileId)
  - Auto-detection and lossless round-trip of url-encoded, double-url-encoded
    (%3D/%26), multipart/form-data, and JSON bodies
  - Scope enforcement, read-only mode blocking, and payload_safety validation.
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

from dast.chains.form_replay import SUPPORTED_ENCODINGS, execute_form_replay, is_credential_header
from dast.proxy.internal_auth import with_proxy_auth
from dast.tools.base import Tool, register
from dast.tools.context import ToolContext
from dast.utils import read_only
from dast.utils.logger import get_logger

logger = get_logger(__name__)

_FORM_REPLAY_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "entry_id": {
            "type": "string",
            "description": (
                "PREFERRED. Proxy history entry_id of a baseline form submission (POST/PUT/PATCH). "
                "Automatically recovers submit URL, method, headers, body, wire encoding "
                "(including double-url-encoded %3D/%26), Referer form page, and any preceding "
                "file-upload request."
            ),
        },
        "submit_url": {
            "type": "string",
            "description": (
                "Target form submission URL when replaying without entry_id (or overriding it). "
                "Must be in scope."
            ),
        },
        "method": {
            "type": "string",
            "description": "HTTP method for the submission (defaults to baseline entry method or POST).",
        },
        "body": {
            "type": "string",
            "description": "Baseline request body when entry_id is not provided.",
        },
        "content_type": {
            "type": "string",
            "description": (
                "Content-Type header of the baseline. With entry_id it replaces only that header; "
                "the captured body and the other headers stay."
            ),
        },
        "mutations": {
            "type": "object",
            "additionalProperties": {"type": "string"},
            "description": (
                "Decoded parameter mutations to apply to the submission body "
                "(e.g. {'uploader-0-tmpname': '../../../etc/passwd', 'role': 'admin'}). "
                "Existing fields are updated in place; new fields are appended; wire encoding "
                "(url-encoded, double-url-encoded, multipart, json) is applied automatically. "
                "For JSON use dotted paths; a list segment is an existing index ('0.role', "
                "'items.2.id')."
            ),
        },
        "query_mutations": {
            "type": "object",
            "additionalProperties": {"type": "string"},
            "description": "Optional URL query-string parameter mutations.",
        },
        "header_mutations": {
            "type": "object",
            "additionalProperties": {"type": "string"},
            "description": (
                "Optional request header overrides for the final submit request "
                "(e.g. {'X-Forwarded-For': '127.0.0.1'}). Cookie and Authorization are managed "
                "automatically by the proxy session."
            ),
        },
        "form_url": {
            "type": "string",
            "description": (
                "Optional GET URL of the page hosting the form, fetched first to harvest fresh "
                "CSRF / __RequestVerificationToken / __VIEWSTATE tokens and rotated cookies. "
                "Auto-discovered from Referer or proxy history when omitted."
            ),
        },
        "refresh_csrf": {
            "type": "boolean",
            "description": (
                "Fetch form_url before submitting to inject fresh CSRF tokens and cookies "
                "(default true). Set to false or include the CSRF field in 'mutations' when "
                "deliberately testing CSRF token rejection."
            ),
            "default": True,
        },
        "upload_entry_id": {
            "type": "string",
            "description": (
                "Optional proxy history entry_id of a preceding file-upload POST/PUT whose JSON "
                "response (e.g. tmpname, fileId) feeds a parameter in the form submission. "
                "Auto-discovered from TrafficGraph / history when omitted, but only when the request "
                "looks like an upload (file part, binary body, upload headers, or an upload path). "
                "An entry_id given here is re-sent without that check, so use it for an upload the "
                "discovery missed and never for a request with other side effects."
            ),
        },
        "refresh_upload": {
            "type": "boolean",
            "description": (
                "Force (true) or skip (false) re-running the upstream upload pre-step. "
                "Omit for automatic behavior (re-runs when an upload-bound parameter is needed "
                "and not overridden by mutations, or when upload_file is provided)."
            ),
        },
        "upload_file": {
            "type": "object",
            "description": (
                "Optional custom file payload to send in the upload pre-step or directly in a "
                "multipart/form-data submission."
            ),
            "properties": {
                "field": {"type": "string", "description": "Multipart field name (default 'file')."},
                "filename": {"type": "string", "description": "Filename (e.g. 'test.csv')."},
                "content": {"type": "string", "description": "UTF-8 file content."},
                "content_type": {"type": "string", "description": "MIME type (e.g. 'text/csv')."},
            },
        },
        "encoding": {
            "type": "string",
            "enum": list(SUPPORTED_ENCODINGS),
            "description": (
                "Wire body encoding override (default 'auto', which preserves the baseline "
                "encoding including 'double-url-encoded', 'url-encoded', 'multipart', or 'json')."
            ),
            "default": "auto",
        },
        "session_name": {
            "type": "string",
            "description": (
                "Optional named login session to execute the replay as (for cross-user / "
                "authorization testing). Every step then uses only that session's cookies and auth "
                "headers; the captured user's are left out. The call is refused when the session is "
                "unknown or has no credentials for the host. Defaults to the active proxy cookie jar."
            ),
        },
        "follow_redirects": {
            "type": "boolean",
            "description": "Follow HTTP 3xx redirects on the final submit request (default false).",
            "default": False,
        },
    },
}


def _host_key(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except Exception:
        return ""


def _seed_cookies_for_url(ctx: ToolContext, url: str, session_name: Optional[str]) -> Dict[str, str]:
    if ctx.store is None:
        return {}
    host = _host_key(url)
    if not host:
        return {}
    try:
        if session_name:
            cookies = ctx.store.get_named_session_cookies_for_host(session_name, host) or []
        else:
            cookies = ctx.store.get_cookies_for_host(host) or []
        return {c["name"]: c.get("value", "") for c in cookies if c.get("name")}
    except Exception as exc:
        logger.debug("form_replay cookie lookup failed", host=host, error=str(exc))
        return {}


def _named_session_headers(
    ctx: ToolContext, session_name: str, url: str,
) -> Tuple[Dict[str, str], Optional[str]]:
    """``(auth headers of the session, error)``. An error means the replay would not run as it."""
    if ctx.store is None:
        return {}, "session_name needs the in-process session store, which this caller does not have"
    sessions = getattr(ctx.store, "named_sessions", None) or {}
    named = sessions.get(session_name)
    if named is None:
        return {}, (f"unknown session_name {session_name!r}; available: {sorted(sessions) or 'none'}. "
                    "Log in as that user and use save_login_session first")
    headers = {str(k): str(v) for k, v in (named.auth_headers or {}).items() if v}
    if url and not _seed_cookies_for_url(ctx, url, session_name) and not any(
        is_credential_header(name) for name in headers
    ):
        return {}, (f"session {session_name!r} has no cookies for {_host_key(url)} and no credential "
                    "header, so the replay would be anonymous. Save the session again after "
                    "logging in to that host")
    return headers, None


async def _resolve_bearer_header(
    ctx: ToolContext,
    url: str,
    session_name: Optional[str],
) -> Optional[str]:
    if ctx.store is None:
        return None
    if session_name:
        # Never fall back to history: that bearer belongs to another user.
        ns = (getattr(ctx.store, "named_sessions", None) or {}).get(session_name)
        for hk, hv in (getattr(ns, "auth_headers", None) or {}).items():
            if hk.lower() == "authorization" and hv:
                return str(hv)
        return None

    parsed = urlparse(url)
    host = parsed.hostname or ""
    path = parsed.path or "/"
    session = getattr(ctx, "_session", None)
    try:
        from dast.session.auth_provider import scan_history_bearer

        rec = None
        if session is not None and hasattr(session, "_ensure_fresh_bearer"):
            rec = await session._ensure_fresh_bearer(
                ctx.store, host, path, browser=getattr(ctx, "browser", None)
            )
        elif session is not None and hasattr(session, "_select_bearer"):
            if hasattr(session, "_capture_bearer_tokens"):
                session._capture_bearer_tokens(ctx.store, host)
            rec = session._select_bearer(host, path)
        else:
            rec = scan_history_bearer(ctx.store, host, path)
        if isinstance(rec, dict) and rec.get("token"):
            tok = str(rec["token"])
            return tok if tok.lower().startswith("bearer ") else f"Bearer {tok}"
    except Exception as exc:
        logger.debug("form_replay bearer lookup failed", host=host, error=str(exc))
    return None


async def _form_replay(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    if getattr(ctx, "read_only", False):
        return read_only.blocked_tool_error("form_replay")

    entry_id = str(args.get("entry_id") or "").strip() or None
    submit_url = str(args.get("submit_url") or "").strip() or None
    if not entry_id and not submit_url:
        return {"ok": False, "error": "provide either 'entry_id' or 'submit_url'"}

    # Resolve target URL early for cookie/auth seeding and interactive MCP scope approval.
    resolved_url = submit_url
    if not resolved_url and entry_id and ctx.store is not None:
        entry = ctx.store.get_entry(entry_id)
        if entry is not None:
            resolved_url = entry.url

    session_name = str(args.get("session_name") or "").strip() or None
    identity_headers: Optional[Dict[str, str]] = None
    if session_name:
        identity_headers, session_error = _named_session_headers(ctx, session_name, resolved_url or "")
        if session_error:
            return {"ok": False, "error": session_error}

    approved_hosts: set[str] = set()
    if resolved_url and not ctx.is_in_scope(resolved_url) and ctx.store is None:
        from dast.tools import approval

        method_hint = str(args.get("method") or "POST").upper()
        if await approval.request_approval(ctx, resolved_url, method_hint):
            approved_hosts.add(_host_key(resolved_url))

    def _in_scope(url: str) -> bool:
        return ctx.is_in_scope(url) or (_host_key(url) in approved_hosts and bool(_host_key(url)))

    initial_cookies = _seed_cookies_for_url(ctx, resolved_url or "", session_name)
    bearer_value = await _resolve_bearer_header(ctx, resolved_url or "", session_name)

    # Strip caller-pasted Cookie / Authorization from header_mutations (managed via jar/session).
    raw_h_muts = {str(k): str(v) for k, v in (args.get("header_mutations") or {}).items()}
    stripped_auth = [k for k in list(raw_h_muts.keys()) if k.lower() in ("cookie", "authorization")]
    for k in stripped_auth:
        del raw_h_muts[k]

    baseline_headers: Optional[Dict[str, str]] = None
    baseline_body: Optional[bytes] = None
    if args.get("body") is not None:
        baseline_body = str(args.get("body") or "").encode("utf-8")
        baseline_headers = {}

    follow_submit = bool(args.get("follow_redirects", False))
    source_label = getattr(ctx, "source_label", None)

    async def _sender(
        method: str,
        url: str,
        headers: Dict[str, str],
        body_bytes: Optional[bytes],
    ) -> Tuple[int, Dict[str, str], str, Optional[str]]:
        import httpx
        from dast.scanners import noise_governor
        from dast.scanners.redirect_guard import redirect_guard

        req_headers = dict(headers or {})
        # Drop stale baseline Authorization so live session Bearer (if any) is authoritative.
        for hk in list(req_headers.keys()):
            if hk.lower() == "authorization":
                del req_headers[hk]
        if bearer_value:
            req_headers["Authorization"] = bearer_value
        if source_label and "x-dast-source" not in {k.lower() for k in req_headers}:
            req_headers["x-dast-source"] = str(source_label)

        known_ids: Optional[set] = None
        if ctx.store is not None:
            try:
                known_ids = {e.id for e in ctx.store.entries_newest_first()}
            except Exception:
                known_ids = None

        # Follow redirects on GET form_url fetches so canonical/trailing-slash redirects
        # still land on the HTML form; honor follow_submit on POST/PUT/PATCH steps.
        follow = True if method.upper() == "GET" else follow_submit
        pace_token = await noise_governor.acquire(urlparse(url).hostname or url)
        try:
            async with httpx.AsyncClient(
                proxy=with_proxy_auth(ctx.proxy_url),
                verify=False,
                follow_redirects=follow,
                timeout=15,
                event_hooks=redirect_guard(),
            ) as client:
                resp = await client.request(
                    method,
                    url,
                    headers=req_headers or None,
                    content=body_bytes,
                )
        finally:
            if pace_token is not None:
                pace_token.release()

        resp_headers: Dict[str, str] = {}
        set_cookies = []
        for hop in [*list(getattr(resp, "history", None) or []), resp]:
            for key, value in hop.headers.multi_items():
                if key.lower() == "set-cookie":
                    set_cookies.append(value)
        for key, value in resp.headers.multi_items():
            if key.lower() != "set-cookie":
                resp_headers[key] = value
        if set_cookies:
            resp_headers["set-cookie"] = ", ".join(set_cookies)

        resolved_eid: Optional[str] = None
        if known_ids is not None and ctx.store is not None:
            try:
                resolved_eid = ctx.store.resolve_sent_entry_id(url, method, known_ids)
            except Exception:
                resolved_eid = None

        return resp.status_code, resp_headers, resp.text, resolved_eid

    try:
        result = await execute_form_replay(
            sender=_sender,
            is_in_scope=_in_scope,
            store=ctx.store,
            entry_id=entry_id,
            submit_url=submit_url,
            method=str(args["method"]).upper() if args.get("method") else None,
            baseline_headers=baseline_headers,
            baseline_body=baseline_body,
            mutations=args.get("mutations"),
            query_mutations=args.get("query_mutations"),
            header_mutations=raw_h_muts,
            form_url=str(args["form_url"]).strip() if args.get("form_url") else None,
            refresh_csrf=bool(args.get("refresh_csrf", True)),
            upload_entry_id=str(args["upload_entry_id"]).strip() if args.get("upload_entry_id") else None,
            refresh_upload=args.get("refresh_upload") if isinstance(args.get("refresh_upload"), bool) else None,
            upload_file=args.get("upload_file") if isinstance(args.get("upload_file"), dict) else None,
            encoding=str(args.get("encoding") or "auto").lower(),
            initial_cookies=initial_cookies,
            content_type=str(args["content_type"]) if args.get("content_type") else None,
            identity_headers=identity_headers,
        )
        if session_name and isinstance(result.get("identity"), dict):
            result["identity"]["session_name"] = session_name
        if stripped_auth and result.get("ok"):
            result["note"] = (
                f"stripped caller-supplied auth header(s) ({', '.join(stripped_auth)}) — "
                "session cookies and Bearer tokens are injected automatically."
            )
        return result
    except Exception as exc:
        return {"ok": False, "error": f"form_replay failed: {str(exc)[:200]}"}


register(Tool(
    name="form_replay",
    description=(
        "Replay a stateful form submission workflow with parameter mutations: automatically "
        "fetches the form page for a fresh single-use CSRF / __RequestVerificationToken / "
        "__VIEWSTATE token + rotated cookies, optionally re-runs a preceding chunked/file "
        "upload step (binding fresh tmpname/fileId), applies your decoded 'mutations', and "
        "re-serializes the body in the exact baseline encoding (including double-url-encoded "
        "%3D/%26 ASP.NET forms, multipart/form-data, url-encoded, or JSON).\n"
        "Use this instead of raw send_request or manual Match & Replace rules whenever testing "
        "path traversal, SQLi, XSS, SSRF, or mass assignment on CSRF-protected, double-encoded, "
        "or upload-linked forms. Pass entry_id from get_history plus mutations={param: payload}."
    ),
    input_schema=_FORM_REPLAY_SCHEMA,
    handler=_form_replay,
    tags=["http", "active", "chain"],
))
