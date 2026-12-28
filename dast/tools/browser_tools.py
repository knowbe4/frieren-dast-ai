"""
browser_* tools — let the copilot drive a real browser for workflows raw
send_request cannot reproduce (forms with single-use CSRF tokens: ComposeToken,
ASP.NET __VIEWSTATE, draftId). The agent navigates, snapshots the page to see
its forms/buttons, fills fields, clicks, waits, and extracts values (e.g. a fresh
hidden token). Backed by ``ctx.browser`` (an AgentBrowser), present only for the
in-process copilot; the MCP/triage callers get a clear "not available".

The browser routes through the proxy (traffic recorded in-scope) and is seeded
with the proxy cookie jar (starts authenticated).
"""

from __future__ import annotations

from typing import Any, Dict, Optional
from urllib.parse import urlparse

from dast.tools.base import Tool, register
from dast.tools.context import ToolContext
from dast.utils.logger import get_logger

logger = get_logger(__name__)


def _browser(ctx: ToolContext) -> Any:
    return getattr(ctx, "browser", None)


def _unavailable() -> Dict[str, Any]:
    return {"ok": False, "error": "browser driving is not available in this context"}


async def _navigate(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    browser = _browser(ctx)
    if browser is None:
        return _unavailable()
    url = str(args.get("url", "")).strip()
    if not url:
        return {"ok": False, "error": "url is required"}
    if not ctx.is_in_scope(url):
        return {"ok": False, "error": "url is out of scope", "url": url}
    # browser_navigate rides the agent-browser CONTEXT's own cookie jar. A caller-pasted
    # Cookie / X-CSRF-Token / Authorization would either corrupt that session (landing the
    # navigate on /app/login) or leak a stale/foreign credential, so strip them exactly like
    # browser_fetch / send_request do. Navigation never carries these headers anyway — we drop
    # them from the args so nothing downstream can honor them, and tell the model to stop
    # pasting them.
    from dast.proxy.auth_headers import strip_caller_auth_headers
    _stripped = strip_caller_auth_headers(args.get("headers"))
    if _stripped:
        logger.warning("browser_navigate stripped caller-supplied auth header(s)",
                       headers=",".join(_stripped))
    kwargs: Dict[str, Any] = {}
    wait_selector = str(args.get("wait_for", "")).strip()
    if wait_selector:
        kwargs["wait_selector"] = wait_selector
    timeout_ms = args.get("timeout_ms")
    if isinstance(timeout_ms, (int, float)) and timeout_ms > 0:
        kwargs["timeout_ms"] = int(timeout_ms)
    try:
        result = await browser.navigate(url, **kwargs)
    except Exception as exc:
        return {"ok": False, "error": f"navigate failed: {str(exc)[:200]}", "url": url}
    if _stripped and isinstance(result, dict):
        _flagged = ", ".join(dict.fromkeys(_stripped))
        result["note"] = (
            f"dropped caller-supplied auth header(s) ({_flagged}) — browser_navigate uses the "
            "browser session automatically; do not paste Cookie/Authorization/X-CSRF-Token")
    return result


async def _snapshot(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    browser = _browser(ctx)
    if browser is None:
        return _unavailable()
    try:
        return await browser.snapshot()
    except Exception as exc:
        return {"ok": False, "error": f"snapshot failed: {str(exc)[:200]}"}


async def _fill(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    browser = _browser(ctx)
    if browser is None:
        return _unavailable()
    selector = str(args.get("selector", "")).strip()
    if not selector:
        return {"ok": False, "error": "selector is required"}
    value = str(args.get("value", ""))
    try:
        return await browser.fill(selector, value)
    except Exception as exc:
        return {"ok": False, "error": f"fill failed: {str(exc)[:200]}", "selector": selector}


async def _click(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    browser = _browser(ctx)
    if browser is None:
        return _unavailable()
    selector = str(args.get("selector", "")).strip()
    if not selector:
        return {"ok": False, "error": "selector is required"}
    expect_nav = bool(args.get("expect_navigation", False))
    try:
        return await browser.click(selector, expect_nav=expect_nav)
    except Exception as exc:
        return {"ok": False, "error": f"click failed: {str(exc)[:200]}", "selector": selector}


async def _wait_for(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    browser = _browser(ctx)
    if browser is None:
        return _unavailable()
    selector = str(args.get("selector", "")).strip()
    text = str(args.get("text", "")).strip()
    if not selector and not text:
        return {"ok": False, "error": "selector or text is required"}
    timeout_ms = args.get("timeout_ms")
    tm = int(timeout_ms) if isinstance(timeout_ms, (int, float)) and timeout_ms > 0 else 10000
    try:
        if text and not selector:
            return await browser.wait_for_text(text, timeout_ms=tm)
        state = str(args.get("state", "visible")).strip() or "visible"
        return await browser.wait_for(selector, timeout_ms=tm, state=state)
    except Exception as exc:
        return {"ok": False, "error": f"wait_for failed: {str(exc)[:200]}",
                "selector": selector or text}


async def _extract(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    browser = _browser(ctx)
    if browser is None:
        return _unavailable()
    selector = str(args.get("selector", "")).strip()
    if not selector:
        return {"ok": False, "error": "selector is required"}
    attribute = str(args.get("attribute", "value")).strip() or "value"
    try:
        return await browser.extract(selector, attribute)
    except Exception as exc:
        return {"ok": False, "error": f"extract failed: {str(exc)[:200]}", "selector": selector}


async def _upload_file(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    from dast.triage import payload_safety

    browser = _browser(ctx)
    if browser is None:
        return _unavailable()
    selector = str(args.get("selector", "")).strip()
    if not selector:
        return {"ok": False, "error": "selector is required"}
    filename = str(args.get("filename", "")).strip() or None
    content = args.get("content")
    content_str = str(content) if content is not None else None
    mime_type = str(args.get("mime_type", "")).strip() or None

    for label, candidate in (("filename", filename), ("content", content_str)):
        if candidate:
            verdict = payload_safety.make_safe(candidate)
            if verdict.is_destructive:
                out: Dict[str, Any] = {
                    "ok": False,
                    "error": f"destructive {label} refused: {verdict.reason}",
                }
                if verdict.safe_variant:
                    out["safe_variant"] = verdict.safe_variant
                return out

    try:
        return await browser.upload_file(
            selector, filename=filename, content=content_str, mime_type=mime_type
        )
    except Exception as exc:
        return {"ok": False, "error": f"upload_file failed: {str(exc)[:200]}", "selector": selector}


_NAV_SCHEMA = {"type": "object", "properties": {
    "url": {"type": "string", "description": "In-scope URL to navigate the browser to."},
    "wait_for": {"type": "string", "description": "Optional CSS selector to wait for after load before returning — "
                 "use on a client-rendered SPA to wait for a known control instead of guessing when it has hydrated."},
    "timeout_ms": {"type": "integer", "description": "Optional navigation timeout in milliseconds (default 20000)."},
}, "required": ["url"]}
_SEL_SCHEMA = {"type": "object", "properties": {
    "selector": {"type": "string", "description": "CSS selector of the target element."},
    "value": {"type": "string", "description": "Value to fill (fill only)."},
    "attribute": {"type": "string", "description": "Attribute to read: 'value' (default), 'text', or any HTML attribute (extract only)."},
    "state": {"type": "string", "description": "Wait state: visible (default), attached, hidden (wait_for only)."},
    "expect_navigation": {"type": "boolean", "description": "Set true if the click triggers a page navigation (click only)."},
}, "required": ["selector"]}
_WAIT_SCHEMA = {"type": "object", "properties": {
    "selector": {"type": "string", "description": "CSS selector of the element to wait for."},
    "text": {"type": "string", "description": "Alternatively, wait until this text appears anywhere in the page body "
             "(for SPAs that render content without a stable selector). Give selector OR text."},
    "state": {"type": "string", "description": "Wait state for a selector: visible (default), attached, hidden."},
    "timeout_ms": {"type": "integer", "description": "Optional wait timeout in milliseconds (default 10000)."},
}, "required": []}
_EMPTY_SCHEMA = {"type": "object", "properties": {}}

register(Tool(name="browser_navigate", input_schema=_NAV_SCHEMA, handler=_navigate, tags=["browser", "active"],
    description="Navigate the agent browser to an in-scope URL. Returns the final url, status, and page title. "
                "Use before snapshot/fill/click to load a page (e.g. a form you must submit with a fresh CSRF token). "
                "For a client-rendered SPA, pass wait_for=<selector> so it returns only once the real UI has mounted."))
register(Tool(name="browser_snapshot", input_schema=_EMPTY_SCHEMA, handler=_snapshot, tags=["browser", "read"],
    description="Read the current page: its url, title, forms (with field name/type/hidden/invalid), visible buttons, "
                "links, active_modal (when an in-page dialog/drawer is open), alerts (toasts/validation errors), "
                "page_digest (headings, tables, text excerpt), and recent_requests captured by the proxy."))
register(Tool(name="browser_fill", input_schema=_SEL_SCHEMA, handler=_fill, tags=["browser", "active"],
    description="Fill a form field in the agent browser (selector + value). Use for inputs/textareas before submitting a form."))
register(Tool(name="browser_upload_file", input_schema={
    "type": "object",
    "properties": {
        "selector": {"type": "string", "description": "CSS selector of the <input type='file'> element."},
        "filename": {"type": "string", "description": "Filename to attach (optional; defaults to a type-appropriate canary file)."},
        "content": {"type": "string", "description": "Optional text content for the uploaded file."},
        "mime_type": {"type": "string", "description": "Optional MIME type (e.g. text/plain, image/png, application/pdf)."},
    },
    "required": ["selector"],
}, handler=_upload_file, tags=["browser", "active"],
    description="Attach an in-memory file to an <input type='file'> in the agent browser before submitting an upload form."))
register(Tool(name="browser_click", input_schema=_SEL_SCHEMA, handler=_click, tags=["browser", "active"],
    description="Click an element in the agent browser (e.g. a submit button). Set expect_navigation=true when the click loads a new page."))
register(Tool(name="browser_wait_for", input_schema=_WAIT_SCHEMA, handler=_wait_for, tags=["browser", "read"],
    description="Wait for an element to reach a state (visible/attached/hidden), or for text to appear in the page body, "
                "in the agent browser — e.g. a password field revealed after a Continue click, or an SPA tab's content "
                "finishing render before you snapshot it. Give selector (+state) OR text; optional timeout_ms."))
register(Tool(name="browser_extract", input_schema=_SEL_SCHEMA, handler=_extract, tags=["browser", "read"],
    description="Read a value from the current page: an input's value (default), an element's text, or any HTML attribute. "
                "Use to pull a fresh CSRF/hidden token out of a form before building a request."))


_LOGIN_SCHEMA = {
    "type": "object",
    "properties": {
        "url": {"type": "string", "description": "Login page URL (e.g. https://app.example.com/login)."},
        "email": {"type": "string", "description": "Email / username to log in with."},
        "password": {"type": "string", "description": "Password for the account."},
    },
    "required": ["url", "email", "password"],
}


async def _login(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    # browser_login is the simple 3-arg front door, but it must NOT be a bare
    # form-fill: many SPAs (e.g. the training app) render no reachable email field,
    # so the deterministic engine returns "no email field found" and only the SPA
    # JSON-API strategy authenticates. Delegate to the full adaptive cascade
    # (deterministic form-fill -> SPA JSON-API fall-through -> LLM) — the exact same
    # backend as browser_login_adaptive, so the default and explicit tools can never
    # drift and the obvious tool the model reaches for just works.
    from dast.tools.login_tools import _adaptive_login
    return await _adaptive_login(ctx, args)


register(Tool(name="browser_login", input_schema=_LOGIN_SCHEMA, handler=_login,
    tags=["browser", "active"],
    description="Autonomous login via the agent browser (full adaptive cascade). Handles "
                "multi-step flows (email-first, then password on a second page) like Okta and "
                "other SSO-style login pages, AND SPAs that render no reachable form field by "
                "POSTing credentials to the JSON auth endpoint (e.g. /spa/auth/login), then "
                "escalates to the LLM only if both fail. Clears stale cookies, discovers form "
                "fields automatically, fills credentials, clicks submit, waits for redirect, and "
                "syncs the resulting session cookies (including CSRF tokens). Does NOT brute "
                "CAPTCHA/MFA (those are reported). Use this as step 0 before any authenticated "
                "testing. Returns which engine succeeded, logged_in status, and final URL."))


_FETCH_SCHEMA = {
    "type": "object",
    "properties": {
        "url": {"type": "string", "description": "URL to fetch (absolute or relative to current page origin)."},
        "method": {"type": "string", "description": "HTTP method (default POST).", "default": "POST"},
        "headers": {"type": "object", "description": "Request headers (Content-Type defaults to application/json). "
                    "Never set Cookie or Authorization: the browser session supplies them."},
        "body": {"type": "string", "description": "Request body (JSON string for POST/PUT)."},
        "no_attach": {"type": "boolean", "description": "Send the caller's EXACT headers — do "
                      "not strip caller auth or inject the session's cookie/CSRF/Bearer. For "
                      "auth-testing (e.g. forged-token probes). Routed in-page for Origin/Referer."},
        "no_csrf": {"type": "boolean", "description": "Keep cookie auth but strip the auto-injected "
                    "CSRF headers (X-CSRF-Token, X-XSRF-Token, X-Requested-With). Simulates a "
                    "cross-origin request that carries cookies but cannot read/set the CSRF token. "
                    "For testing whether CSRF protection relies solely on SameSite cookies or also "
                    "requires a matching token."},
    },
    "required": ["url"],
}


async def _resolve_url(page: Any, raw: str) -> str:
    """Resolve a relative URL against the current page origin."""
    if raw.startswith("/"):
        parts = page.url.split("//", 1)
        if len(parts) == 2:
            origin = parts[0] + "//" + parts[1].split("/", 1)[0]
            return origin + raw
    return raw


def _same_origin(url: str, page_url: str) -> bool:
    """True when *url* and *page_url* share scheme+host+port (same browser origin).

    A same-origin request can ride the in-page fetch path, which the browser stamps with the
    page's Origin/Referer — what a CSRF/origin-gated endpoint needs to return 200. A bad parse
    returns False (prefer the no-CORS network transport over a wrong same-origin assumption)."""
    try:
        a, b = urlparse(url), urlparse(page_url)
        if not a.hostname or not b.hostname:
            return False
        return (a.scheme, a.hostname, a.port) == (b.scheme, b.hostname, b.port)
    except Exception:
        return False


async def _fetch(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    browser = _browser(ctx)
    if browser is None:
        return {"ok": False, "error": "browser driving is not available in this context"}
    await browser.ensure_fresh_cookies()
    page = await browser._ensure_page()
    url = str(args.get("url", "")).strip()
    if not url:
        return {"ok": False, "error": "url is required"}
    url = await _resolve_url(page, url)
    # Scope-gate BEFORE any outbound request (same rule as every other URL tool):
    # browser_fetch carries the authenticated browser session and injects the CSRF
    # token, so an out-of-scope destination would be SSRF + token leakage.
    if not ctx.is_in_scope(url):
        return {"ok": False, "error": "url is out of scope", "url": url}
    method = str(args.get("method", "POST")).upper()
    headers = dict(args.get("headers") or {"Content-Type": "application/json"})
    body = args.get("body")

    # no_attach: send the caller's EXACT headers — do not strip caller auth, do not
    # re-inject the session's cookie/CSRF/Bearer. Needed for auth-testing (e.g. the JWT
    # tester's forged-token probes), where clobbering the forged token with the live
    # session's real token would make the test meaningless. Always routed in-page below so
    # the browser still supplies Origin/Referer for origin-gated endpoints.
    no_attach = bool(args.get("no_attach"))
    no_csrf = bool(args.get("no_csrf"))

    # Drop any caller-pasted auth (Cookie/Authorization/X-CSRF-Token/X-XSRF-Token): the
    # browser session owns the jar + CSRF, and a stale hand-pasted value overrides it and
    # breaks the request (THE recurring copilot failure). Keep every other caller header
    # (Origin/Referer/Content-Type/Accept/X-Requested-With/...). attach() below re-injects
    # the live session's cookie/CSRF/Bearer.
    dropped_auth: list = []
    if not no_attach:
        from dast.proxy.auth_headers import strip_caller_auth_headers
        dropped_auth = strip_caller_auth_headers(headers)
        if dropped_auth:
            logger.debug("browser_fetch dropped caller-supplied auth header(s)",
                         headers=",".join(dropped_auth))
    if not any(k.lower() == "content-type" for k in headers):
        headers["Content-Type"] = "application/json"

    # Primary path: Playwright's network-level fetch (bypasses CORS entirely, carries the
    # browser context's cookies automatically). The shared attach() handles the browser
    # transport: it strips any caller Cookie/Authorization (the browser context owns the
    # jar — a manual Cookie conflicts and causes "Invalid token" / "Access denied"),
    # injects X-CSRF-Token + X-Requested-With, and rides the SPA's captured Bearer.
    #
    # An SPA like PhishER injects a short-lived Authorization from in-memory JS state onto
    # its OWN native XHR; page.request.fetch does not carry that, so a tool fetch 401s while
    # the app's native calls 200. The MITM proxy captured that Bearer — attach the freshest
    # non-expired one for this host, but only when the caller did not supply an Authorization.
    if no_attach:
        # Raw passthrough: the caller's headers ARE the request (forged-token testing).
        fetch_headers = dict(headers)
    else:
        caller_had_auth = any(k.lower() == "authorization" for k in headers)
        try:
            from urllib.parse import unquote
            raw_cookies = await browser.export_cookies()
            # CSRF cookies arrive percent-encoded from the browser; attach() does not unquote,
            # so decode here or the SPA 403s a state-changing call on a mismatched token.
            cookie_map = {k: unquote(str(v)) for k, v in (raw_cookies or {}).items()}
        except Exception:
            cookie_map = {}

        bearer_rec = None
        if not caller_had_auth and getattr(ctx, "store", None):
            try:
                from dast.session.auth_provider import scan_history_bearer
                _parsed = urlparse(url)
                bearer_rec = scan_history_bearer(
                    ctx.store, _parsed.hostname or "", _parsed.path or "/")
            except Exception as exc:
                logger.debug("browser_fetch: bearer resolution failed", error=str(exc)[:120])
        # When the browser already has session cookies for this host, skip the
        # captured Bearer — cookie-auth endpoints (e.g. KMSAT /graphql) reject
        # the extra Authorization header even though the cookies are valid.
        if bearer_rec and cookie_map:
            logger.debug("browser_fetch: skipping captured Bearer (session cookies present)")
            bearer_rec = None

        fetch_headers = dict(headers)
        from dast.session.auth_provider import attach as _attach
        _res = _attach(fetch_headers, transport="browser", cookies=cookie_map,
                       bearer_rec=bearer_rec)
        if _res.attached_bearer:
            logger.debug("browser_fetch: attached captured Bearer",
                         host=urlparse(url).hostname)

    if no_csrf and not no_attach:
        for k in [k for k in list(fetch_headers)
                  if k.lower() in ("x-csrf-token", "x-xsrf-token", "x-requested-with")]:
            del fetch_headers[k]

    # Two transports:
    #  - page.request.fetch (APIRequestContext): carries the context jar but does NOT run in
    #    the page, so the browser adds no Origin/Referer. A CSRF/origin-gated endpoint rejects
    #    it (403) even though the app's own calls get 200.
    #  - in-page fetch (page.evaluate, credentials:'include'): the browser runs it IN the page,
    #    so it auto-adds the page's Origin/Referer — this is what a same-origin CSRF/origin gate
    #    accepts. Subject to CORS for cross-origin.
    # So: for a SAME-ORIGIN request (url origin == page.url origin) use the in-page path as the
    # PRIMARY; for cross-origin use page.request.fetch (no CORS wall). If the primary comes back
    # 401/403 — or throws — fall back to the in-page path (adds Origin/Referer + credentials),
    # which is the combination that gets origin-gated same-origin endpoints to 200.
    errors: list = []

    async def _via_apirequest() -> Optional[Dict[str, Any]]:
        try:
            fetch_kwargs: Dict[str, Any] = {"method": method, "headers": fetch_headers}
            if body and method in ("POST", "PUT", "PATCH", "DELETE"):
                fetch_kwargs["data"] = body
            response = await page.request.fetch(url, **fetch_kwargs)
            text = await response.text()
            return {
                "ok": True,
                "status": response.status,
                "headers": {k: v for k, v in response.headers.items()},
                "body": text[:50000],
                "length": len(text),
            }
        except Exception as exc:
            errors.append(f"page.request.fetch: {str(exc)[:100]}")
            return None

    async def _via_inpage() -> Optional[Dict[str, Any]]:
        try:
            return await page.evaluate("""async (args) => {
                try {
                    const opts = {
                        method: args.method,
                        headers: args.headers,
                        credentials: 'include',
                    };
                    if (args.body && ['POST','PUT','PATCH','DELETE'].includes(args.method)) {
                        opts.body = args.body;
                    }
                    const resp = await fetch(args.url, opts);
                    const text = await resp.text();
                    const respHdrs = {};
                    resp.headers.forEach((v, k) => { respHdrs[k] = v; });
                    return { ok: true, status: resp.status, headers: respHdrs,
                             body: text.substring(0, 50000), length: text.length };
                } catch (e) {
                    return { ok: false, error: e.message };
                }
            }""", {"url": url, "method": method, "headers": fetch_headers, "body": body})
        except Exception as exc:
            errors.append(f"in-page fetch: {str(exc)[:100]}")
            return None

    same_origin = _same_origin(url, page.url)
    if no_attach:
        # Force in-page: the browser supplies Origin/Referer (what an origin gate wants)
        # and sends exactly fetch_headers (the forged token). page.request.fetch would omit
        # Origin and fail the gate. Note: in-page fetch also rides the jar cookies
        # (credentials:'include'), so the caller must use the no-Bearer oracle (below) to
        # rule out cookie-auth before trusting a forged-Bearer 2xx.
        result = await _via_inpage()
    elif same_origin:
        result = await _via_inpage()
        if result is None:  # the evaluate itself threw — try the network transport
            result = await _via_apirequest()
    else:
        result = await _via_apirequest()
        # 401/403 (origin/CSRF gate) or a transport exception -> retry in-page.
        if result is None or result.get("status") in (401, 403):
            fb = await _via_inpage()
            if fb is not None and (result is None or fb.get("ok")):
                result = fb

    if result is None:
        return {"ok": False, "error": "fetch failed: " + "; ".join(errors)}
    if dropped_auth and isinstance(result, dict):
        result["note"] = (
            "dropped caller-supplied auth headers "
            f"({', '.join(dropped_auth)}) — the session provides them"
        )
    return result


register(Tool(name="browser_fetch", input_schema=_FETCH_SCHEMA, handler=_fetch, tags=["browser", "active"],
    description="Make an HTTP request using the browser's session (cookies, auth state). Works cross-origin "
                "(no CORS restrictions) — use this for API calls to a different subdomain than the current "
                "page (e.g. api.example.com from example.com). Automatically injects X-CSRF-Token from "
                "browser cookies and X-Requested-With header. Relative URLs are resolved against the current "
                "page origin. Use after logging in via browser_login or browser_navigate/fill/click."))
