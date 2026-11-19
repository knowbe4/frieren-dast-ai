"""login_* tools — adaptive login that tries the deterministic engine first and
escalates to the LLM only on failure.

This is the agent/MCP front door for ``dast.browser.login_cascade.adaptive_login``:
a single "log me in" capability that first runs the token-free heuristic
(``AgentBrowser.login()``) and, only if that cannot authenticate, lets the model
drive the browser primitives to adapt to an unusual form (odd field names, a
custom submit control, an extra consent click). Backed by ``ctx.browser`` (present
only for the in-process copilot); other callers get a clear "not available".
"""

from __future__ import annotations

from typing import Any, Dict

from dast.tools.base import Tool, register
from dast.tools.context import ToolContext
from dast.utils.logger import get_logger
# A credential that is clearly a model stand-in (``<UNKNOWN>`` ...) must never be
# posted to a live login. Detection lives in one shared place; this is a thin alias.
from dast.utils.placeholders import looks_like_placeholder as _looks_like_placeholder

logger = get_logger(__name__)


_ADAPTIVE_LOGIN_SCHEMA = {
    "type": "object",
    "properties": {
        "url": {"type": "string", "description": "Login page URL (e.g. https://app.example.com/login)."},
        "email": {"type": "string", "description": "Email / username to log in with."},
        "password": {"type": "string", "description": "Password for the account."},
        "success_url_suffix": {
            "type": "string",
            "description": "Optional known post-login path (e.g. /dashboard). When set it is "
                           "the authoritative success signal; otherwise a heuristic (no longer "
                           "on a login/SSO page) is used.",
        },
    },
    "required": ["url", "email", "password"],
}


async def _adaptive_login(ctx: ToolContext, args: Dict[str, Any]) -> Dict[str, Any]:
    browser = getattr(ctx, "browser", None)
    if browser is None:
        return {"ok": False, "error": "browser driving is not available in this context"}
    url = str(args.get("url", "")).strip()
    email = str(args.get("email", "")).strip()
    password = str(args.get("password", ""))
    if not url:
        return {"ok": False, "error": "url is required"}
    if not email:
        return {"ok": False, "error": "email is required"}
    if not password:
        return {"ok": False, "error": "password is required"}
    if _looks_like_placeholder(email) or _looks_like_placeholder(password):
        return {"ok": False, "error": (
            "refusing to log in with a placeholder credential (e.g. '<UNKNOWN>') — you do not "
            "have the real password and must not invent one. Authentication is handled by the "
            "active login profile/session: just make your request directly (the session "
            "auto-relogins from the profile on 401/expiry). Do not call login tools with "
            "made-up credentials.")}
    # Same guard family: a model that lacks the real creds tends to paste the only handle it
    # has — the login-profile SLUG — as BOTH email and password, or a slug as the email. Neither
    # is a credential; posting it is noise that can trip account lockout. Steer to
    # activate_login_profile, which reads the encrypted creds itself (the model never sees them).
    if email == password:
        return {"ok": False, "error": (
            "refusing to log in with email == password (both are "
            f"'{email}') — that is not a real credential pair, it looks like a profile slug or "
            "placeholder pasted into both fields. If you want to authenticate a saved login "
            "profile, call activate_login_profile(slug=...) instead — it reads the encrypted "
            "username/password itself; you never pass them here.")}
    try:
        from dast.profiles.store import load_profile as _load_profile
        if _load_profile(email) is not None:
            return {"ok": False, "error": (
                f"'{email}' is a saved login-profile slug, not a credential. Call "
                f"activate_login_profile(slug='{email}') to authenticate as that profile — it "
                "reads the encrypted username/password itself (you never see them). Do not pass a "
                "profile slug to browser_login.")}
    except Exception:  # noqa: BLE001 — the profile lookup is a guard, never break login on it
        pass
    if not ctx.is_in_scope(url):
        return {"ok": False, "error": "url is out of scope", "url": url}
    success_url_suffix = str(args.get("success_url_suffix", "")).strip() or None
    session = getattr(ctx, "_session", None) or getattr(ctx, "session", None)
    try:
        from dast.browser.login_cascade import adaptive_login

        result = await adaptive_login(
            browser, url, email, password, success_url_suffix=success_url_suffix,
            in_scope=ctx.is_in_scope, store=getattr(ctx, "store", None), session=session,
        )
        # On success, sync the browser's session cookies into the copilot session
        # so subsequent authenticated calls carry them (parity with browser_login).
        if result.ok:
            try:
                cookies = await browser.export_cookies()
            except Exception:
                cookies = {}
            if session is not None and cookies and hasattr(session, "_session_cookies"):
                session._session_cookies.update(cookies)
                logger.info("adaptive_login tool: synced cookies to copilot session",
                            count=len(cookies))
            if session is not None:
                session._last_login = {"url": url, "email": email, "password": password}
                if hasattr(session, "reset_dedup"):
                    session.reset_dedup("browser_login")
        return result.to_dict()
    except Exception as exc:
        return {"ok": False, "error": f"adaptive login failed: {str(exc)[:200]}", "url": url}


register(Tool(
    name="browser_login_adaptive",
    input_schema=_ADAPTIVE_LOGIN_SCHEMA,
    handler=_adaptive_login,
    tags=["browser", "active"],
    description="Log in, trying the deterministic auto-login first and escalating to the LLM "
                "only if it fails. Use this instead of browser_login when a form may be "
                "unusual (non-standard field names, a custom submit control, a consent/Authorize "
                "step): the cheap heuristic runs first, and only on failure does the model drive "
                "navigate/snapshot/fill/click to adapt like a human. Does NOT attempt CAPTCHAs or "
                "MFA/OTP (those are reported, not brute-forced). Returns which engine succeeded "
                "(deterministic|llm), the final URL, and the LLM actions taken.",
))
