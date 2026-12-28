"""
AgentBrowser — a headless, proxy-routed Playwright page the copilot drives.

Some workflows cannot be reproduced with raw ``send_request``: forms protected by
single-use CSRF tokens (ComposeToken, ASP.NET __VIEWSTATE, draftId) need a real
browser to fetch a fresh token and submit the form. This gives the agent a
persistent browser it can navigate / fill / click / read across tool calls.

The browser routes through the local proxy (so every request is captured in
history and in-scope) and is seeded with the proxy cookie jar (so it starts
authenticated, mirroring AuthAgent's login). One page per session, created lazily
and reused so multi-step form state persists between tool calls.
"""

from __future__ import annotations

import asyncio
import re
import time as _time
from typing import Any, Dict, List, Optional

from dast.browser.launch import launch_chromium
from dast.browser.login_strategies.base import LOGIN_PATHS as _SHARED_LOGIN_PATHS
from dast.browser.sso_domains import sso_domains as _sso_domains
from dast.proxy.internal_auth import browser_proxy_server
from dast.utils.logger import get_logger

logger = get_logger(__name__)

# Playwright's error when fill() targets a file input. The same sentence names other
# input types ("checkbox", "radio"), so the type has to be part of the match.
_FILE_INPUT_FILL_ERROR = re.compile(r"""input of type ["']file["'] cannot be filled""", re.I)

# Proxy-history source tag. The agent-browser is the copilot's own in-process browser, so
# every request it makes (the login cascade's navigations, the SPA login POST, session
# probes, browser_navigate) is labeled "copilot" in proxy history — NOT "proxy", which
# denotes external/manual browsing. The proxy reads this x-dast-source request header to set
# the entry source and strips it before forwarding upstream (dast/proxy/proxy_server.py);
# this is the same mechanism send_request / browser_fetch already use to tag their traffic.
# The proxy honours the tag only because the browser connects to its browser listener.
_SOURCE_HEADER = "x-dast-source"
_SOURCE_LABEL = "copilot"

# Compact page view for the model: forms (with fields), buttons, links, active
# modal/dialog context, visible alerts/validation errors, and a structured text
# digest (headings, table headers/sample rows, excerpt).
_SNAPSHOT_JS = r"""
() => {
  const DIALOG_SEL = 'dialog[open],[role="dialog"],[role="alertdialog"],[aria-modal="true"],.modal.show,.drawer.open';
  const ALERT_SEL = '[role="alert"],[role="status"],[aria-live="assertive"],[aria-live="polite"],.alert,.toast,.toast-error,.error,.invalid-feedback,.notification';
  const vis = el => {
    try {
      const r = el.getBoundingClientRect();
      const s = getComputedStyle(el);
      return r.width > 0 && r.height > 0 && s.display !== 'none' && s.visibility !== 'hidden';
    } catch (e) { return false; }
  };
  // Traverse OPEN shadow roots too: modern SPAs (SvelteKit, web components, the target's
  // login) render the form inside shadow DOM, which document.querySelectorAll does NOT
  // pierce — so a plain snapshot reported 0 inputs/buttons on a form that is clearly
  // there. deepQA walks every shadowRoot so the copilot can see (and then fill/click,
  // since Playwright CSS selectors pierce open shadow DOM) the real fields.
  const deepQA = (root, sel, out) => {
    try { out.push(...root.querySelectorAll(sel)); } catch (e) {}
    try {
      root.querySelectorAll('*').forEach(el => { if (el.shadowRoot) deepQA(el.shadowRoot, sel, out); });
    } catch (e) {}
    return out;
  };
  const field = i => {
    const type = (i.getAttribute('type') || '').toLowerCase();
    const isFile = type === 'file';
    return {
      tag: i.tagName.toLowerCase(),
      type,
      name: i.getAttribute('name') || '',
      id: i.id || '',
      placeholder: i.getAttribute('placeholder') || '',
      label: i.getAttribute('aria-label') || '',
      autocomplete: i.getAttribute('autocomplete') || '',
      accept: isFile ? (i.getAttribute('accept') || '') : '',
      invalid: i.getAttribute('aria-invalid') === 'true'
        || (typeof i.checkValidity === 'function' && !!i.value && !i.checkValidity()),
      hidden: type === 'hidden' || (!isFile && !vis(i)),
    };
  };
  const btnInfo = b => ({
    text: (b.innerText || b.value || b.getAttribute('aria-label') || '').trim().slice(0, 40),
    id: b.id || '',
    name: b.getAttribute('name') || '',
    type: (b.getAttribute('type') || '').toLowerCase(),
  });
  const forms = deepQA(document, 'form', []).slice(0, 10).map(f => ({
    id: f.id || '', name: f.getAttribute('name') || '',
    action: f.getAttribute('action') || '', method: (f.getAttribute('method') || 'get').toUpperCase(),
    in_modal: !!(f.closest && f.closest(DIALOG_SEL)),
    fields: deepQA(f, 'input,select,textarea', []).slice(0, 40).map(field),
  }));
  // All interactive fields across the page (incl. shadow DOM), even when they are NOT
  // wrapped in a <form> element — SPA login forms frequently are not.
  const fields = deepQA(document, 'input,select,textarea', []).slice(0, 40).map(field);
  const buttons = deepQA(document,
      'button,input[type=submit],input[type=button],[role=button]', [])
    .filter(vis).slice(0, 25).map(btnInfo);
  const links = deepQA(document, 'a[href]', []).filter(vis).slice(0, 25).map(a => ({
    text: (a.innerText || '').trim().slice(0, 40), href: a.getAttribute('href') || '', id: a.id || '',
  }));

  // Active modal / drawer currently rendered on top of the page.
  const openDialogs = deepQA(document, DIALOG_SEL, []).filter(vis);
  let active_modal = null;
  if (openDialogs.length) {
    const dlg = openDialogs[openDialogs.length - 1];
    const h = dlg.querySelector('h1,h2,h3,h4,[class*="title"]');
    active_modal = {
      id: dlg.id || '',
      title: ((h && (h.innerText || h.textContent)) || dlg.getAttribute('aria-label') || '').trim().slice(0, 80),
      text: ((dlg.innerText || dlg.textContent || '').replace(/\s+/g, ' ').trim()).slice(0, 240),
      fields: deepQA(dlg, 'input,select,textarea', []).slice(0, 20).map(field),
      buttons: deepQA(dlg, 'button,input[type=submit],input[type=button],[role=button]', [])
        .filter(vis).slice(0, 12).map(btnInfo),
    };
  }

  // Visible error / validation / toast / alert messages.
  const alerts = [];
  deepQA(document, ALERT_SEL, []).filter(vis).forEach(el => {
    if (alerts.length >= 8) return;
    const t = ((el.innerText || el.textContent || el.getAttribute('aria-label') || '')
      .replace(/\s+/g, ' ').trim()).slice(0, 140);
    if (t && !alerts.includes(t)) alerts.push(t);
  });

  // Compact visible-data digest: headings, tables (headers + sample row), and body excerpt.
  const headings = deepQA(document, 'h1,h2,h3', []).filter(vis).slice(0, 8)
    .map(h => (h.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 60))
    .filter(Boolean);
  const tables = deepQA(document, 'table', []).filter(vis).slice(0, 3).map(tbl => {
    const headers = [...tbl.querySelectorAll('th')].slice(0, 8)
      .map(th => (th.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 30)).filter(Boolean);
    const bodyRows = [...tbl.querySelectorAll('tbody tr, tr')].filter(r => r.querySelector('td'));
    const sample = bodyRows.length
      ? [...bodyRows[0].querySelectorAll('td')].slice(0, 8)
          .map(td => (td.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 40))
      : [];
    return { headers, rows: bodyRows.length, sample };
  });
  const rawBodyText = (document.body && (document.body.innerText || document.body.textContent)) || '';
  const text_excerpt = rawBodyText.replace(/\s+/g, ' ').trim().slice(0, 360);
  const page_digest = { headings, tables, text_excerpt };

  return { forms, fields, buttons, links, active_modal, alerts, page_digest };
}
"""

# True once the page has mounted at least `min` interactive elements, counted across
# the document, open shadow roots, and same-origin iframes. Used to tell a hydrated SPA
# from its pre-render shell: a single "Home" link (count 1) must NOT pass, so the wait
# requires a real threshold rather than "any element".
_HYDRATION_JS = r"""
(min) => {
  const SEL = 'input,button,a,form,select,textarea,[role=button]';
  const count = (root) => {
    let n = 0;
    try { n += root.querySelectorAll(SEL).length; } catch (e) {}
    try { root.querySelectorAll('*').forEach(el => {
      if (el.shadowRoot) n += count(el.shadowRoot); }); } catch (e) {}
    try { root.querySelectorAll('iframe,frame').forEach(f => {
      try { if (f.contentDocument) n += count(f.contentDocument); } catch (e) {} }); } catch (e) {}
    return n;
  };
  return count(document) >= min;
}
"""

# Pick the best submit control for a login form and tag it with data-dast-submit.
# Scores candidates: sign-in text wins, search/nav/secondary text loses, and being
# in the same form as the password/email field is a strong boost. This stops the
# deterministic engine from clicking a header "Search" button on a noisy page.
_PICK_SUBMIT_JS = r"""
() => {
  // Traverse open shadow roots too (web components): querySelectorAll alone does
  // not pierce them, so a shadow-DOM login form's submit would be missed.
  const deepQA = (root, sel, out) => {
    out.push(...root.querySelectorAll(sel));
    root.querySelectorAll('*').forEach(el => { if (el.shadowRoot) deepQA(el.shadowRoot, sel, out); });
    return out;
  };
  const deepFirst = (sel) => deepQA(document, sel, [])[0] || null;
  deepQA(document, '[data-dast-submit]', []).forEach(e => e.removeAttribute('data-dast-submit'));
  const POS = ['continue','next','sign in','log in','login','log on','sign on','submit','yes','authorize','allow','proceed','done','entrar','acessar','conectar'];
  const NEG = ['search','buscar','go','subscribe','cancel','back','forgot','reset','create account','sign up','register','skip','no'];
  const vis = el => { const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0 && getComputedStyle(el).visibility !== 'hidden' && !el.disabled; };
  const cands = deepQA(document,
      'button,input[type=submit],input[type=button],[role=button]', []).filter(vis);
  if (!cands.length) return null;
  const pwField = deepFirst('input[type=password]');
  const emField = deepFirst(
      'input[type=email],input[name=email],input[name=username],input[name=user],'
      + 'input[name=identifier],input[name=loginfmt],input[name=login],input[name=log]');
  const pwForm = pwField && pwField.form, emForm = emField && emField.form;
  const score = el => {
    const t = (el.innerText || el.value || '').trim().toLowerCase();
    let s = 0;
    if (POS.some(p => t.includes(p))) s += 5;
    if (NEG.some(n => t === n || t.includes(n))) s -= 8;
    if (pwForm && el.form === pwForm) s += 4;
    else if (emForm && el.form === emForm) s += 3;
    if ((el.getAttribute('type') || '').toLowerCase() === 'submit') s += 1;
    return s;
  };
  let best = null, bestScore = -1e9;
  for (const el of cands) { const s = score(el); if (s > bestScore) { bestScore = s; best = el; } }
  if (!best || bestScore <= -8) return null;
  best.setAttribute('data-dast-submit', '1');
  return { score: bestScore, text: (best.innerText || best.value || '').trim().slice(0, 40) };
}
"""


class AgentBrowser:
    """Browser page driven by the browser_* tools.

    Headed (visible) by default so the operator can complete MFA prompts,
    captchas, and other interactive challenges that automation cannot handle.
    Set ``headless=True`` via the constructor or the ``BROWSER_HEADLESS=true``
    env var for CI/unattended runs — note that any login flow requiring manual
    interaction (MFA, captcha) will fail in headless mode.
    """

    def __init__(self, proxy_port: int = 8080, store: Optional[Any] = None,
                 read_only: bool = False, headless: Optional[bool] = None,
                 session_name: Optional[str] = None) -> None:
        self._proxy_port = proxy_port
        self._store = store
        self._read_only = read_only
        # When set, seed/resync cookies from this named session's isolated jar instead
        # of the shared global jar, so a per-session browser stays isolated from other
        # concurrent copilot runs. Settable after construction (the session name is
        # known only once a login profile is activated).
        self.session_name = session_name
        if headless is not None:
            self._headless = headless
        else:
            import os
            self._headless = os.environ.get("BROWSER_HEADLESS", "").lower() in ("true", "1", "yes")
        self._pw_ctx: Any = None
        self._browser: Any = None
        self._context: Any = None
        self._page: Any = None
        self._lock = asyncio.Lock()
        self._last_cookie_sync: float = 0.0
        self._last_action_ts: float = 0.0
        # Most recent JS dialog (alert/confirm/prompt) the live page raised, e.g. the
        # alert() a reflected-XSS payload fires. {"type", "message"} or None. Browser
        # tools surface this as proof the injected script executed. See _ensure_page.
        self._last_dialog: Optional[dict] = None
        self._dialog_count: int = 0
        # Response headers of the most recent navigation (lower-cased keys), stashed best-effort so
        # callers can read e.g. a Content-Security-Policy header without re-fetching. See navigate.
        self._last_response_headers: Dict[str, str] = {}

    @property
    def last_response_headers(self) -> Dict[str, str]:
        """Response headers (lower-cased keys) from the most recent ``navigate``, or ``{}``.

        A read-only snapshot used by ``xss_probe`` to detect a CSP *response header* (so an
        Angular HTML-directive gadget is tried ahead of CSP-blocked inline-handler vectors).
        Never raises."""
        return getattr(self, "_last_response_headers", {}) or {}

    @property
    def last_dialog(self) -> Optional[dict]:
        """The most recent JS dialog the page raised ({"type","message"}), or None.

        A reflected/stored-XSS payload that fires ``alert()`` is auto-accepted (so it never
        blocks the page) and recorded here as execution evidence for the copilot."""
        return getattr(self, "_last_dialog", None)

    def pop_last_dialog(self) -> Optional[dict]:
        """Return the last captured dialog and clear it, so the next navigation starts clean."""
        dlg = getattr(self, "_last_dialog", None)
        self._last_dialog = None
        return dlg

    @property
    def current_url(self) -> str:
        """The URL the live page is currently on, or "" when the browser has not launched.

        This is the STABLE CONTRACT the auth/refresh modules depend on to read the browser's
        location — the Bearer-refresh ladder's ``_browser_on_host`` gate and the snapshot
        dedup key. They read this instead of reaching into the Playwright page object, so a
        future change to how the page is stored cannot silently break those gates (the bug
        where ``_browser_on_host`` read a non-existent ``.page`` and always returned False,
        disabling the short-TTL token re-mint tiers). Never raises."""
        page = self._page
        try:
            return (page.url if page is not None else "") or ""
        except Exception:
            return ""

    async def _ensure_page(self) -> Any:
        if self._page is not None:
            return self._page
        async with self._lock:
            if self._page is not None:
                return self._page
            from playwright.async_api import async_playwright

            self._pw_ctx = async_playwright()
            pw = await self._pw_ctx.__aenter__()
            self._browser = await launch_chromium(
                pw.chromium,
                headless=self._headless,
                # The proxy's browser listener: connections there prove the
                # x-dast-source tag below is Frieren's (dast/proxy/internal_auth.py).
                proxy={"server": browser_proxy_server(self._proxy_port)},
            )
            if not self._headless:
                logger.info("AgentBrowser launched in headed mode (visible window)")

            # Tag every request this context makes (navigations, clicks → page loads) with
            # the copilot source header so the proxy labels them "copilot", not "proxy".
            self._context = await self._browser.new_context(
                ignore_https_errors=True,
                extra_http_headers={_SOURCE_HEADER: _SOURCE_LABEL},
            )
            if self._read_only:
                from dast.utils.read_only import make_route_guard
                await self._context.route("**/*", make_route_guard("agent-browser"))
            await self._seed_cookies()
            self._page = await self._context.new_page()
            self._register_dialog_handler(self._page)
            logger.info("AgentBrowser launched", proxy_port=self._proxy_port)
            return self._page

    def _register_dialog_handler(self, page: Any) -> None:
        """Capture + auto-accept JS dialogs so an XSS alert() never blocks the page and is
        recorded as execution evidence. Playwright delivers the event to a sync callback;
        dialog.accept() is async, so schedule it as a task. Must never raise."""
        def handle_dialog(dialog: Any) -> None:
            try:
                self._last_dialog = {"type": dialog.type, "message": dialog.message}
                self._dialog_count += 1
            except Exception:
                pass
            try:
                # accept() behaves like clicking OK; unblocks the page either way.
                asyncio.create_task(dialog.accept())
            except Exception:
                pass

        try:
            page.on("dialog", handle_dialog)
        except Exception as exc:
            logger.debug("AgentBrowser: dialog handler registration failed", error=str(exc)[:120])

    async def _seed_cookies(self) -> None:
        """Seed the context so it starts authenticated. For a session-scoped browser,
        seed ONLY this run's named-session cookies (isolated); otherwise the global jar."""
        if self._store is None:
            return
        try:
            if self.session_name is not None:
                jar = self._store.get_named_session_cookies(self.session_name) or []
            else:
                jar = self._store.get_all_cookies() or []
        except Exception as exc:
            logger.warning("AgentBrowser: cookie seed read failed", error=str(exc))
            return
        pw_cookies: List[dict] = []
        for c in jar:
            name, domain = c.get("name"), (c.get("domain") or "").lstrip(".")
            if not name or not domain:
                continue
            secure = bool(c.get("secure", True))
            # Carry a valid sameSite so the context RESENDS the cookie on a top-level navigate;
            # Playwright export gives Strict/Lax/None, older saved sessions may omit it (-> Lax).
            same_site = str(c.get("sameSite") or "Lax")
            if same_site not in ("Strict", "Lax", "None"):
                same_site = "Lax"
            if same_site == "None" and not secure:
                same_site = "Lax"
            pw_cookies.append({
                "name": name, "value": c.get("value", ""), "domain": domain,
                "path": c.get("path", "/"), "secure": secure,
                "httpOnly": bool(c.get("httpOnly", False)), "sameSite": same_site,
            })
        if pw_cookies:
            try:
                await self._context.add_cookies(pw_cookies)
                self._last_cookie_sync = _time.time()
                logger.info("AgentBrowser seeded cookies from jar", count=len(pw_cookies))
            except Exception as exc:
                logger.warning("AgentBrowser: add_cookies failed", error=str(exc))

    async def export_cookies(self) -> Dict[str, str]:
        """Export all browser cookies as a {name: value} dict for send_request fallback."""
        if self._context is None:
            return {}
        try:
            cookies = await self._context.cookies()
            return {c["name"]: c["value"] for c in cookies if c.get("name")}
        except Exception as exc:
            logger.debug("AgentBrowser: export_cookies failed", error=str(exc))
            return {}

    async def clear_cookies(self, host: Optional[str] = None) -> None:
        """Clear browser-context cookies so stale sessions don't interfere with login.

        ``host=None`` clears ALL context cookies (the reset path used before a login-page
        navigate). When a *host* is given, clear only cookies in that host's cookie scope
        (sibling-subdomain aware), so clearing one target's polluted session in a shared
        reuse-one-browser run does not wipe another host's live session. Falls back to a
        full clear if the per-host enumeration/clear cannot run. Best-effort: never raises."""
        if self._context is None:
            return
        if not host:
            try:
                await self._context.clear_cookies()
                logger.info("AgentBrowser cookies cleared")
            except Exception as exc:
                logger.debug("AgentBrowser: clear_cookies failed", error=str(exc))
            return
        from dast.proxy.auth_headers import host_matches_cookie_scope
        try:
            current = await self._context.cookies()
        except Exception as exc:
            logger.debug("AgentBrowser: scoped clear read failed, clearing all",
                         host=host, error=str(exc)[:120])
            try:
                await self._context.clear_cookies()
            except Exception:
                pass
            return
        cleared = 0
        for c in current:
            name = c.get("name")
            domain = (c.get("domain") or "").lstrip(".")
            if not name or not domain:
                continue
            if not host_matches_cookie_scope(domain, host):
                continue
            try:
                # Clear by name+domain (any path) using the cookie's own stored domain so the
                # Playwright filter matches exactly; omit path so all paths for the pair go.
                await self._context.clear_cookies(name=name, domain=c.get("domain"))
                cleared += 1
            except Exception as exc:
                logger.debug("AgentBrowser: per-cookie clear failed",
                             name=name, error=str(exc)[:80])
        logger.info("AgentBrowser cleared host-scoped cookies", host=host, count=cleared)

    async def resync_cookies(self) -> int:
        """Re-read cookies from the proxy jar into the browser context.

        Replaces all browser cookies with current jar contents so that tokens
        refreshed by operator browsing (or by a login flow) are picked up by
        subsequent ``browser_fetch`` / ``browser_navigate`` calls.
        """
        if self._context is None or self._store is None:
            return 0
        try:
            # Unscoped: replace all context cookies with the current global jar.
            # Scoped: do NOT clear — the context already holds THIS session's own login;
            # only (re)layer the saved named-session cookies so we never wipe the fresh
            # login of a credential-only profile whose named jar is still empty.
            if self.session_name is None:
                await self._context.clear_cookies()
            await self._seed_cookies()
            cookies = await self._context.cookies()
            logger.info("AgentBrowser cookies re-synced from jar", count=len(cookies))
            return len(cookies)
        except Exception as exc:
            logger.debug("AgentBrowser: resync_cookies failed", error=str(exc))
            return 0

    async def ensure_fresh_cookies(self) -> None:
        """Re-sync cookies if the last sync was more than 30 seconds ago."""
        if _time.time() - self._last_cookie_sync > 30:
            await self.resync_cookies()

    async def export_cookies_full(self) -> List[dict]:
        """Export the browser's cookies as Playwright dicts (name/value/domain/path/...),
        for importing into the proxy jar (which keys by domain). Unlike export_cookies,
        this preserves the domain so get_cookies_for_host can match."""
        if self._context is None:
            return []
        try:
            return list(await self._context.cookies())
        except Exception as exc:
            logger.debug("AgentBrowser: export_cookies_full failed", error=str(exc))
            return []

    async def seed_saved_session(self, cookies: List[dict]) -> int:
        """Seed the context with a profile's persisted session cookies (Playwright dicts from
        a saved ``storage_state``), so a run can REUSE a still-valid session instead of logging
        in again. Returns the count added. Normalizes the domain/path/flags exactly like
        ``_seed_cookies`` and drops any cookie without a name/domain."""
        if self._context is None:
            await self._ensure_page()
        if self._context is None or not cookies:
            return 0
        pw_cookies: List[dict] = []
        for c in cookies:
            name, domain = c.get("name"), (c.get("domain") or "").lstrip(".")
            if not name or not domain:
                continue
            secure = bool(c.get("secure", True))
            # Carry a valid sameSite so the context RESENDS the cookie on a top-level navigate;
            # Playwright export gives Strict/Lax/None, older saved sessions may omit it (-> Lax).
            same_site = str(c.get("sameSite") or "Lax")
            if same_site not in ("Strict", "Lax", "None"):
                same_site = "Lax"
            if same_site == "None" and not secure:
                same_site = "Lax"
            pw_cookies.append({
                "name": name, "value": c.get("value", ""), "domain": domain,
                "path": c.get("path", "/"), "secure": secure,
                "httpOnly": bool(c.get("httpOnly", False)), "sameSite": same_site,
            })
        if not pw_cookies:
            return 0
        try:
            await self._context.add_cookies(pw_cookies)
            self._last_cookie_sync = _time.time()
            logger.info("AgentBrowser seeded saved-session cookies", count=len(pw_cookies))
            return len(pw_cookies)
        except Exception as exc:
            logger.warning("AgentBrowser: seed_saved_session add_cookies failed",
                           error=str(exc)[:160])
            return 0

    async def api_post(self, url: str, headers: Optional[Dict[str, str]] = None,
                       body: Optional[str] = None) -> Dict[str, Any]:
        """Network-level POST through the browser context (carries its cookies, bypasses
        CORS). Used by the SPA JSON-API login strategy: it hits the app's JSON auth
        endpoint without touching the form DOM, so it works regardless of shadow DOM /
        iframes. Returns {ok, status, text, headers}."""
        page = await self._ensure_page()
        # Explicit per-request headers can override the context's extra_http_headers, so
        # re-assert the copilot source tag here (the SPA login POST must read as "copilot").
        req_headers = dict(headers or {})
        req_headers.setdefault(_SOURCE_HEADER, _SOURCE_LABEL)
        fetch_kwargs: Dict[str, Any] = {"method": "POST", "headers": req_headers}
        if body is not None:
            fetch_kwargs["data"] = body
        try:
            resp = await page.request.fetch(url, **fetch_kwargs)
            text = await resp.text()
            # A login POST via page.request.fetch does NOT drive a document navigation, so its
            # Set-Cookie responses do not reliably land in context.cookies() — leaving the SPA
            # login with 0 synced cookies. Capture them explicitly into the context so
            # export_cookies_full() (and the jar/profile sync that follows) sees the session.
            await self._capture_set_cookies(resp, url)
            return {"ok": True, "status": resp.status, "text": text[:20000],
                    "headers": {k: v for k, v in resp.headers.items()}}
        except Exception as exc:
            return {"ok": False, "error": str(exc)[:200], "status": None, "text": ""}

    async def _capture_set_cookies(self, resp: Any, request_url: str) -> int:
        """Parse a response's Set-Cookie headers and add them to the browser context so a
        page.request.fetch login persists its session into context.cookies(). Best-effort:
        never raises. Returns the count added."""
        if self._context is None:
            return 0
        try:
            header_pairs = await resp.headers_array()
        except Exception:
            header_pairs = []
        raw = [h.get("value", "") for h in header_pairs
               if (h.get("name", "") or "").lower() == "set-cookie"]
        if not raw:
            return 0
        from urllib.parse import urlparse as _urlparse
        req_host = (_urlparse(request_url).hostname or "").lower()
        pw_cookies: List[dict] = []
        for line in raw:
            parsed = self._parse_set_cookie(line, req_host)
            if parsed:
                pw_cookies.append(parsed)
        if not pw_cookies:
            return 0
        try:
            await self._context.add_cookies(pw_cookies)
            self._last_cookie_sync = _time.time()
            logger.info("AgentBrowser captured Set-Cookie into context",
                        count=len(pw_cookies))
            return len(pw_cookies)
        except Exception as exc:
            logger.warning("AgentBrowser: capture Set-Cookie add failed", error=str(exc)[:160])
            return 0

    @staticmethod
    def _parse_set_cookie(line: str, default_host: str) -> Optional[dict]:
        """Parse one Set-Cookie header value into a Playwright cookie dict. Falls back to the
        request host when the cookie sets no Domain (so the jar import, which keys by domain,
        does not drop it). Returns None for a malformed/empty line."""
        parts = [p.strip() for p in (line or "").split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            return None
        name, _, value = parts[0].partition("=")
        name = name.strip()
        if not name:
            return None
        # ``secure`` is read from the attribute (NOT defaulted on) and ``sameSite`` defaults to
        # "Lax" — Playwright's add_cookies needs a valid sameSite, and a cookie added without one
        # can be stored but not RESENT on a top-level navigate, so the browser context ends up
        # unauthenticated even though the Set-Cookie landed (the browser-context login bug).
        domain, path, secure, http_only, same_site = default_host, "/", False, False, "Lax"
        for attr in parts[1:]:
            key, _, val = attr.partition("=")
            key = key.strip().lower()
            if key == "domain" and val.strip():
                domain = val.strip().lstrip(".").lower()
            elif key == "path" and val.strip():
                path = val.strip()
            elif key == "secure":
                secure = True
            elif key == "httponly":
                http_only = True
            elif key == "samesite" and val.strip():
                same_site = {"strict": "Strict", "lax": "Lax", "none": "None"}.get(
                    val.strip().lower(), "Lax")
        if not domain:
            return None
        # Chromium rejects a SameSite=None cookie that is not Secure, and add_cookies is
        # all-or-nothing — downgrade so one such cookie can't drop the whole batch.
        if same_site == "None" and not secure:
            same_site = "Lax"
        return {"name": name, "value": value.strip(), "domain": domain,
                "path": path, "secure": secure, "httpOnly": http_only, "sameSite": same_site}

    async def api_get(self, url: str, headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        """Network-level GET through the browser context (carries its cookies/bearer,
        bypasses CORS). Used for post-login session gate-checks (e.g. fetching an
        app's session endpoint to confirm a real account). Returns {ok, status,
        text, headers}. Never raises."""
        page = await self._ensure_page()
        # Re-assert the copilot source tag (explicit headers can override context defaults),
        # so the post-login session probe reads as "copilot" in history, not "proxy".
        req_headers = dict(headers or {})
        req_headers.setdefault(_SOURCE_HEADER, _SOURCE_LABEL)
        try:
            resp = await page.request.fetch(url, method="GET", headers=req_headers)
            text = await resp.text()
            return {"ok": True, "status": resp.status, "text": text[:20000],
                    "headers": {k: v for k, v in resp.headers.items()}}
        except Exception as exc:
            return {"ok": False, "error": str(exc)[:200], "status": None, "text": ""}

    async def _wait_for_hydration(self, page: Any, timeout_ms: int = 6000,
                                  min_elements: int = 3, attempts: int = 2) -> bool:
        """Wait for the SPA to mount real interactive content (``>= min_elements`` across
        the document + open shadow roots + same-origin iframes).

        Retries up to ``attempts`` times with a bounded settle between tries: a heavy
        client-rendered app (a heavy SPA area) can still be fetching on the first
        wait, so a single short wait caught the pre-hydration shell. Returns True as soon
        as content appears, False if it never does. Best-effort: a genuinely sparse page
        returns False without raising, so callers never block on it."""
        attempts = max(1, attempts)
        per_attempt = max(1000, timeout_ms // attempts)
        for attempt in range(attempts):
            try:
                await page.wait_for_function(_HYDRATION_JS, arg=min_elements, timeout=per_attempt)
                return True
            except Exception as exc:
                logger.debug("AgentBrowser hydration wait ended", attempt=attempt + 1,
                             error=str(exc)[:120])
            if attempt < attempts - 1:
                # Let in-flight XHR / rendering catch up before retrying. Bounded and
                # best-effort so a never-idle SPA cannot stall the whole budget.
                try:
                    await page.wait_for_load_state("load", timeout=min(per_attempt, 3000))
                except Exception:
                    pass
        return False

    _STATIC_ASSET_EXTS = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg",
                          ".ico", ".woff", ".woff2", ".ttf", ".map", ".webp", ".avif")

    def _recent_proxy_requests(self, since_ts: float, limit: int = 8) -> List[Dict[str, Any]]:
        """Return recent non-static in-scope HTTP entries captured by the proxy since ``since_ts``."""
        store = getattr(self, "_store", None)
        if store is None:
            return []
        try:
            entries = store.in_scope_entries() if hasattr(store, "in_scope_entries") else store.all_entries()
        except Exception:
            return []
        matched: List[Dict[str, Any]] = []
        for entry in reversed(list(entries or [])):
            if len(matched) >= limit:
                break
            ts = float(getattr(entry, "ts", 0.0) or 0.0)
            if ts < since_ts:
                continue
            src = str(getattr(entry, "source", "") or "")
            if src in ("agent", "imported", "out-of-scope"):
                continue
            path_l = str(getattr(entry, "path", "") or "").lower()
            if any(path_l.endswith(ext) for ext in self._STATIC_ASSET_EXTS):
                continue
            matched.append({
                "entry_id": getattr(entry, "id", ""),
                "method": getattr(entry, "method", "GET"),
                "url": getattr(entry, "url", ""),
                "status": getattr(entry, "response_status", None),
            })
        matched.reverse()
        return matched

    async def navigate(self, url: str, timeout_ms: int = 20000,
                       wait_selector: Optional[str] = None) -> Dict[str, Any]:
        self._last_action_ts = _time.time()
        page = await self._ensure_page()
        await self.ensure_fresh_cookies()
        if any(kw in url.lower() for kw in ("/login", "/sign_in", "/signin", "/auth/sign")):
            await self.clear_cookies()
        # wait_until="commit" resolves as soon as the final navigation response (after all
        # 3xx hops) is received and the document starts loading. A redirect chain or a
        # continuously-streaming SPA, or a cross-domain SSO/app handoff, never cleanly
        # fires domcontentloaded through the MITM proxy,
        # so blocking on it hangs goto for the whole budget. networkidle is likewise avoided.
        resp = None
        timed_out = False
        try:
            resp = await page.goto(url, wait_until="commit", timeout=timeout_ms)
        except Exception as exc:
            # Never hard-fail the goto: a stalled hop would otherwise raise and make the
            # agent loop on the error. The navigation has usually committed, so continue
            # with the current page — the caller can inspect what loaded and what traffic
            # the proxy captured, instead of being stuck.
            timed_out = True
            logger.debug("AgentBrowser navigate: goto did not settle, continuing",
                         url=url, error=str(exc)[:160])
        # Settle on real interactive content (a one-link shell does not count), or an
        # explicit caller-supplied selector. Both are best-effort and never raise.
        if wait_selector:
            try:
                await page.wait_for_selector(wait_selector, timeout=min(timeout_ms, 10000))
            except Exception as exc:
                logger.debug("AgentBrowser navigate: wait_selector ended", error=str(exc)[:120])
        else:
            await self._wait_for_hydration(page, timeout_ms=min(timeout_ms, 10000))
        # Stash the final navigation response's headers (lower-cased keys) so callers can read e.g.
        # a CSP header. Guarded + best-effort: a parse/transport hiccup must never fail navigate.
        try:
            self._last_response_headers = (await resp.all_headers()) if resp is not None else {}
        except Exception:
            self._last_response_headers = {}
        try:
            title = await page.title()
        except Exception:
            title = ""
        result: Dict[str, Any] = {"ok": True, "url": page.url,
                                  "status": (resp.status if resp else None),
                                  "title": title, "timed_out": timed_out}
        # Surface a JS dialog raised during this navigation (e.g. an XSS alert()) as
        # execution evidence so the copilot sees "alert fired" without a separate probe.
        dialog = self.pop_last_dialog()
        if dialog is not None:
            result["dialog"] = dialog
            result["note"] = (f"JS dialog fired during navigation "
                              f"({dialog.get('type')}: {dialog.get('message')!r}) — "
                              f"script executed")
        if timed_out and "note" not in result:
            result["note"] = ("navigation did not fully settle; showing the current page — "
                              "check get_history for captured traffic, then snapshot/retry")
        return result

    async def reload(self, timeout_ms: int = 20000) -> Dict[str, Any]:
        """Reload the current page to force a client-rendered SPA to re-mint any
        short-lived in-memory token (e.g. a Bearer the app holds in JS state, not a
        cookie). Mirrors ``navigate``'s resilience: ``wait_until="commit"`` and never
        hard-fails, then settles on hydration so the SPA's re-authenticated XHR (and the
        fresh token the MITM proxy captures from it) has a chance to land.

        Internal re-mint mechanism for the Bearer refresh ladder — not an agent-chosen
        primitive, so it is not registered as an MCP tool."""
        self._last_action_ts = _time.time()
        page = await self._ensure_page()
        resp = None
        try:
            resp = await page.reload(wait_until="commit", timeout=timeout_ms)
        except Exception as exc:
            logger.debug("AgentBrowser reload: did not settle, continuing",
                         error=str(exc)[:160])
        await self._wait_for_hydration(page, timeout_ms=min(timeout_ms, 10000))
        result: Dict[str, Any] = {"ok": True, "url": page.url,
                                  "status": (resp.status if resp else None)}
        # Surface a JS dialog raised during the reload (e.g. a stored XSS alert() that fires on
        # re-render) as execution evidence. Only ADDS a key when a dialog fired.
        dialog = self.pop_last_dialog()
        if dialog is not None:
            result["dialog"] = dialog
            result["note"] = (f"JS dialog fired during reload ({dialog.get('type')}: "
                              f"{dialog.get('message')!r}) — script executed")
        return result

    async def upload_file(
        self,
        selector: str,
        filename: Optional[str] = None,
        content: Optional[str] = None,
        mime_type: Optional[str] = None,
        timeout_ms: int = 10000,
    ) -> Dict[str, Any]:
        """Attach an in-memory file payload to an ``<input type="file">`` element."""
        from dast.ai import canaries

        self._last_action_ts = _time.time()
        page = await self._ensure_page()
        default_payload = canaries.form_file_payload(filename or "", selector)
        final_name = (filename or "").strip() or default_payload["name"]
        final_mime = (mime_type or "").strip() or default_payload["mimeType"]
        final_buf = content.encode("utf-8") if content is not None else default_payload["buffer"]
        await page.set_input_files(
            selector,
            {"name": final_name, "mimeType": final_mime, "buffer": final_buf},
            timeout=timeout_ms,
        )
        result: Dict[str, Any] = {
            "ok": True,
            "selector": selector,
            "filename": final_name,
            "mime_type": final_mime,
            "bytes": len(final_buf),
        }
        dialog = self.pop_last_dialog()
        if dialog is not None:
            result["dialog"] = dialog
            result["note"] = (f"JS dialog fired ({dialog.get('type')}: "
                              f"{dialog.get('message')!r}) — script executed")
        return result

    async def fill(self, selector: str, value: str, timeout_ms: int = 10000) -> Dict[str, Any]:
        self._last_action_ts = _time.time()
        page = await self._ensure_page()
        try:
            await page.fill(selector, value, timeout=timeout_ms)
        except Exception as exc:
            if _FILE_INPUT_FILL_ERROR.search(str(exc)):
                uploaded = await self.upload_file(
                    selector, filename=value or None, timeout_ms=timeout_ms
                )
                uploaded.setdefault(
                    "note",
                    "target is <input type='file'>; attached benign in-memory file "
                    "(use browser_upload_file for custom filename/content)",
                )
                return uploaded
            raise
        result: Dict[str, Any] = {"ok": True, "selector": selector}
        # Surface a JS dialog raised by filling (e.g. an onfocus/oninput XSS alert()) as
        # execution evidence. Only ADDS a key when a dialog fired — existing keys untouched.
        dialog = self.pop_last_dialog()
        if dialog is not None:
            result["dialog"] = dialog
            result["note"] = (f"JS dialog fired ({dialog.get('type')}: "
                              f"{dialog.get('message')!r}) — script executed")
        return result

    async def click(self, selector: str, timeout_ms: int = 10000,
                    expect_nav: bool = False) -> Dict[str, Any]:
        click_ts = _time.time()
        self._last_action_ts = click_ts
        page = await self._ensure_page()
        if expect_nav:
            try:
                async with page.expect_navigation(wait_until="domcontentloaded", timeout=timeout_ms):
                    await page.click(selector, timeout=timeout_ms)
            except Exception as exc:
                logger.debug("AgentBrowser click nav wait ended", error=str(exc))
        else:
            await page.click(selector, timeout=timeout_ms)
        result: Dict[str, Any] = {"ok": True, "selector": selector, "url": page.url}
        if getattr(self, "_store", None) is not None:
            await asyncio.sleep(0.15)
            triggered = self._recent_proxy_requests(click_ts, limit=6)
            if triggered:
                result["triggered_requests"] = triggered
        # Surface a JS dialog raised by the click (e.g. an onclick XSS alert()) as execution
        # evidence. Only ADDS a key when a dialog fired — existing keys untouched.
        dialog = self.pop_last_dialog()
        if dialog is not None:
            result["dialog"] = dialog
            result["note"] = (f"JS dialog fired ({dialog.get('type')}: "
                              f"{dialog.get('message')!r}) — script executed")
        return result

    async def wait_for(self, selector: str, timeout_ms: int = 10000,
                       state: str = "visible") -> Dict[str, Any]:
        page = await self._ensure_page()
        await page.wait_for_selector(selector, timeout=timeout_ms, state=state)
        return {"ok": True, "selector": selector}

    async def wait_for_text(self, text: str, timeout_ms: int = 10000) -> Dict[str, Any]:
        """Wait until *text* appears anywhere in the page body — for client-rendered SPAs
        where content arrives without a stable selector to target."""
        page = await self._ensure_page()
        await page.wait_for_function(
            "(t) => ((document.body && document.body.innerText) || '').includes(t)",
            arg=text, timeout=timeout_ms,
        )
        return {"ok": True, "text": text}

    async def extract(self, selector: str, attribute: str = "value") -> Dict[str, Any]:
        page = await self._ensure_page()
        loc = page.locator(selector).first
        if attribute == "text":
            val = await loc.inner_text(timeout=5000)
        elif attribute == "value":
            val = await loc.input_value(timeout=5000)
        else:
            val = await loc.get_attribute(attribute, timeout=5000)
        return {"ok": True, "selector": selector, "attribute": attribute, "value": val}

    async def snapshot(self) -> Dict[str, Any]:
        page = await self._ensure_page()
        # A snapshot taken right after navigate can catch the pre-hydration shell. Settle
        # for real content first with a retry + longer budget (best-effort; a sparse page
        # still snapshots promptly once both attempts time out).
        await self._wait_for_hydration(page, timeout_ms=8000)
        view = await page.evaluate(_SNAPSHOT_JS)
        result: Dict[str, Any] = {"ok": True, "url": page.url, "title": await page.title(), **(view or {})}
        since_ts = float(getattr(self, "_last_action_ts", 0.0) or 0.0) or (_time.time() - 30.0)
        recent = self._recent_proxy_requests(since_ts, limit=8)
        if recent:
            result["recent_requests"] = recent
        # Peek (do NOT pop) any JS dialog the page has raised, so a snapshot after an XSS
        # delivery still shows the execution evidence without consuming it. Only ADDS a key.
        dialog = self.last_dialog
        if dialog is not None:
            result["dialog"] = dialog
        return result

    async def _find_submit(self, page: Any) -> Any:
        """Best submit control for the login form: scored to prefer the sign-in
        button in the password/email form over a header Search/Go button. Falls
        back to the static selector list (text-filtered) when scoring finds none."""
        try:
            picked = await page.evaluate(_PICK_SUBMIT_JS)
        except Exception as exc:
            logger.debug("_find_submit: scoring failed", error=str(exc)[:120])
            picked = None
        if picked:
            loc = page.locator('[data-dast-submit="1"]')
            try:
                if await loc.count() > 0 and await loc.first.is_visible():
                    logger.debug("_find_submit: scored submit",
                                 text=picked.get("text"), score=picked.get("score"))
                    return loc.first
            except Exception:
                pass
        for sel in self._SUBMIT_SELECTORS:
            try:
                loc = page.locator(sel)
                if await loc.count() > 0 and await loc.first.is_visible():
                    return loc.first
            except Exception:
                continue
        return None

    # Shared with the login strategies (base.py) so every component classifies a
    # "login page" identically — the two tuples used to drift as separate literals.
    _LOGIN_PATHS = _SHARED_LOGIN_PATHS

    async def _login_success_result(self, page: Any) -> Dict[str, Any]:
        """Build the login result dict from the current page: logged_in is true when
        the URL is no longer a login/SSO page. Shared by the single-page short-circuit
        and the end of login()."""
        current_url = page.url.lower()
        final_path = current_url.split("?")[0]
        on_login_page = any(final_path.endswith(p) or f"{p}/" in final_path
                            for p in self._LOGIN_PATHS)
        on_sso_domain = any(d in current_url for d in self._SSO_DOMAINS)
        logged_in = not on_login_page and not on_sso_domain
        cookies = await self.export_cookies()
        csrf_token = cookies.get("CSRF-TOKEN")
        return {
            "ok": logged_in,
            "url": page.url,
            "logged_in": logged_in,
            "cookies_count": len(cookies),
            "csrf_token": csrf_token[:20] + "..." if csrf_token and len(csrf_token) > 20 else csrf_token,
            "cookies": cookies,
        }

    _EMAIL_SELECTORS = [
        "#REGISTRATION-EMAIL", "#LOGIN-EMAIL", "#email",
        "input[type=email]", "input[name=email]",
        # Real-world username field names across common products:
        # username (generic), identifier (Okta), loginfmt (Azure AD),
        # log (WordPress), UserName (ADFS), user/userid, j_username (JEE), login.
        "input[name=username i]", "input[name=identifier i]",
        "input[name=loginfmt i]", "input[name=log i]",
        "input[name=user i]", "input[name=userid i]",
        "input[name=j_username i]", "input[name=login i]",
        "input[autocomplete=username]", "input[autocomplete=email]",
    ]
    _SUBMIT_SELECTORS = [
        "#LOGIN-SUBMIT-BTN", "button[type=submit]",
        "button[data-action-button-primary=true]",
        "button:has-text('Continue')", "button:has-text('Next')",
        "button:has-text('Log In')", "button:has-text('Sign In')",
        "input[type=submit]",
    ]
    _PASSWORD_SELECTORS = [
        "#LOGIN-PASSWORD", "input[type=password]",
        "#password", "input[name=password]",
    ]
    _SSO_DOMAINS = _sso_domains()
    _MFA_INDICATORS = ("/mfa", "/otp", "/challenge", "/two-factor",
                       "/u/mfa-otp-challenge", "/u/mfa-detect-browser")
    _OTP_SELECTORS = (
        "input[autocomplete=one-time-code]",
        "input[name=code]", "input[id=code]", "input[name=otp]",
        "input[name=totp]", "input[name='mfa-code']", "input[name=token]",
        "input[type=tel][maxlength='6']", "input[inputmode=numeric]",
    )

    async def _try_totp_autofill(self, page: Any, totp_secret: str) -> bool:
        """Generate the current TOTP code and fill+submit the OTP challenge.

        Returns True only if, after submitting, the page has left the MFA/SSO wall
        (i.e. the code was accepted). Never logs the seed or the generated code.
        Best-effort: any failure returns False so the caller falls back to the
        operator-wait / mfa_required path."""
        from dast.profiles import totp as _totp
        otp_field = None
        for _attempt in range(3):
            for sel in self._OTP_SELECTORS:
                try:
                    loc = page.locator(sel)
                    if await loc.count() > 0 and await loc.first.is_visible():
                        otp_field = loc.first
                        break
                except Exception:
                    continue
            if otp_field is not None:
                break
            await page.wait_for_timeout(2000)
        if otp_field is None:
            logger.info("browser_login: TOTP seed present but no OTP input found")
            return False
        try:
            code = _totp.current_code(totp_secret)
        except Exception as exc:
            logger.warning("browser_login: TOTP code generation failed",
                           error=str(exc)[:120])
            return False
        try:
            await otp_field.fill(code)
        except Exception as exc:
            logger.debug("browser_login: OTP fill failed", error=str(exc)[:120])
            return False
        submit = await self._find_submit(page)
        try:
            if submit is not None:
                try:
                    async with page.expect_navigation(
                        wait_until="domcontentloaded", timeout=15000):
                        await submit.click()
                except Exception:
                    await submit.click()
            else:
                await otp_field.press("Enter")
        except Exception as exc:
            logger.debug("browser_login: OTP submit failed", error=str(exc)[:120])
        await page.wait_for_timeout(3000)
        try:
            await page.wait_for_load_state("networkidle", timeout=10000)
        except Exception:
            pass
        low = page.url.lower()
        still_mfa = any(ind in low for ind in self._MFA_INDICATORS)
        on_sso = any(d in low for d in self._SSO_DOMAINS)
        accepted = not still_mfa and not on_sso
        logger.info("browser_login: TOTP auto-fill attempted",
                    accepted=accepted, url=page.url)
        return accepted

    async def login(self, url: str, email: str, password: str,
                    totp_secret: Optional[str] = None,
                    timeout_ms: int = 60000) -> Dict[str, Any]:
        """Autonomous multi-step login: email -> [Continue] -> password -> submit.

        Handles single-page, two-step, and SSO/Auth0 cross-domain flows:
        - Single-page: email + password on one page, click submit.
        - Two-step (SSO): email -> Continue -> password appears on same domain.
        - SSO (Auth0/Okta): email -> Continue -> redirect to IdP domain ->
          password on IdP -> MFA prompt -> redirect back to app.
        If MFA is required, returns mfa_required=True so the operator can
        complete the challenge manually.
        """
        page = await self._ensure_page()
        await self.clear_cookies()

        try:
            await page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
        except Exception as exc:
            return {"ok": False, "error": f"navigate failed: {str(exc)[:200]}"}
        try:
            await page.wait_for_load_state("networkidle", timeout=10000)
        except Exception:
            pass

        async def _find_visible(selectors: List[str]) -> Any:
            for sel in selectors:
                try:
                    loc = page.locator(sel)
                    if await loc.count() > 0 and await loc.first.is_visible():
                        return loc.first
                except Exception:
                    continue
            return None

        email_field = None
        for _email_attempt in range(3):
            email_field = await _find_visible(self._EMAIL_SELECTORS)
            if email_field is not None:
                break
            logger.debug("browser_login: email field not visible yet",
                         attempt=_email_attempt + 1, url=page.url)
            await page.wait_for_timeout(2000)
        if email_field is None:
            return {"ok": False, "error": "no email field found on the page",
                    "url": page.url}

        await email_field.fill(email)
        logger.info("browser_login: filled email", url=page.url)

        # Single-page forms: if the password field is already visible, fill it
        # BEFORE submitting. Otherwise a form without HTML5 `required` posts with
        # an empty password on the first submit and fails. (Two-step forms hide
        # the password until a Continue/Next click, so this is a no-op there.)
        early_password = await _find_visible(self._PASSWORD_SELECTORS)
        if early_password is not None:
            try:
                await early_password.fill(password)
                logger.info("browser_login: single-page form, filled password early",
                            url=page.url)
            except Exception as exc:
                logger.debug("browser_login: early password fill failed",
                             error=str(exc)[:120])

        submit_btn = await self._find_submit(page)
        if submit_btn is None:
            return {"ok": False, "error": "no submit button found after email",
                    "url": page.url}
        pre_submit_url = page.url
        try:
            await submit_btn.click(timeout=10000)
        except Exception as exc:
            # A disabled / non-actionable submit button never becomes clickable, so
            # Playwright's actionability wait would raise and abort the whole login.
            # Return a clean "no submit button" failure so the cascade falls through
            # to the SPA JSON-API strategy instead of dying here.
            logger.debug("browser_login: submit button not actionable",
                         error=str(exc)[:120], url=page.url)
            return {"ok": False, "error": "no submit button actionable after email",
                    "url": page.url}
        await page.wait_for_timeout(3000)
        try:
            await page.wait_for_load_state("networkidle", timeout=10000)
        except Exception:
            pass

        # Single-page forms are a one-shot: having filled both fields and clicked
        # submit, the outcome is settled. Classify it and return — do NOT fall into
        # the two-step password search, which can mis-click interstitials (consent
        # pages, MFA "Verify") and muddle the result.
        if early_password is not None:
            low = page.url.lower()
            on_mfa = any(ind in low for ind in self._MFA_INDICATORS)
            if not on_mfa:
                try:
                    otp = page.locator(
                        "input[name=code], input[name=otp], input[type=tel][maxlength='6']")
                    on_mfa = await otp.count() > 0
                except Exception:
                    on_mfa = False
            if on_mfa and totp_secret and await self._try_totp_autofill(page, totp_secret):
                on_mfa = False
            if on_mfa:
                cookies = await self.export_cookies()
                logger.info("browser_login: single-page submit hit an MFA wall",
                            url=page.url)
                return {"ok": False, "url": page.url, "logged_in": False,
                        "mfa_required": True, "cookies_count": len(cookies),
                        "cookies": cookies}
            result = await self._login_success_result(page)
            if result["logged_in"]:
                logger.info("browser_login: single-page login succeeded", url=page.url)
            else:
                logger.info("browser_login: single-page submit did not authenticate "
                            "(invalid creds, or a consent/Authorize step the "
                            "deterministic engine does not handle)", url=page.url)
                result.setdefault("error", "submitted but not authenticated")
            return result

        # Detect SSO redirect: the page may have navigated to an IdP domain.
        # Federated login often lands on a new email-first form on the IdP
        # (e.g. app → SSO → email → Continue → password).
        # If we detect an email field but no password, fill + submit again.
        sso_redirected = page.url != pre_submit_url
        if sso_redirected:
            logger.info("browser_login: SSO redirect detected",
                        from_url=pre_submit_url[:60], to_url=page.url[:60])
            await page.wait_for_timeout(3000)
            idp_email = await _find_visible(self._EMAIL_SELECTORS)
            idp_password = await _find_visible(self._PASSWORD_SELECTORS)
            if idp_email is not None and idp_password is None:
                logger.info("browser_login: IdP has email-first form, filling + submitting")
                try:
                    current_val = await idp_email.input_value()
                    if not current_val or current_val != email:
                        await idp_email.fill(email)
                except Exception:
                    await idp_email.fill(email)
                idp_submit = await self._find_submit(page)
                if idp_submit is not None:
                    await idp_submit.click()
                    await page.wait_for_timeout(3000)
                    try:
                        await page.wait_for_load_state("networkidle", timeout=10000)
                    except Exception:
                        pass

        password_field = None
        for _attempt in range(5):
            logger.debug("browser_login: password field attempt",
                         attempt=_attempt + 1, url=page.url)
            for sel in self._PASSWORD_SELECTORS:
                try:
                    loc = page.locator(sel)
                    if await loc.count() > 0:
                        await loc.first.wait_for(state="visible", timeout=5000)
                        password_field = loc.first
                        break
                except Exception:
                    continue
            if password_field is not None:
                break
            if _attempt == 2:
                retry_btn = await self._find_submit(page)
                if retry_btn is not None:
                    logger.info("browser_login: re-clicking submit (SPA may not have registered first click)")
                    await retry_btn.click()
                    await page.wait_for_timeout(3000)
                    try:
                        await page.wait_for_load_state("networkidle", timeout=10000)
                    except Exception:
                        pass
                    continue
            await page.wait_for_timeout(3000)

        if password_field is None:
            snapshot = None
            try:
                snapshot = await self.snapshot()
            except Exception:
                pass
            logger.warning("browser_login: no password field after retries",
                           url=page.url, snapshot_buttons=len(
                               (snapshot or {}).get("buttons", [])))
            return {
                "ok": False,
                "error": "no password field found after email submission",
                "url": page.url,
                "snapshot": snapshot,
                "cookies": await self.export_cookies(),
            }

        logger.info("browser_login: two-step flow, filling password")
        for sel in self._EMAIL_SELECTORS:
            try:
                loc = page.locator(sel)
                if await loc.count() > 0 and await loc.first.is_visible():
                    current_val = await loc.first.input_value()
                    if not current_val or current_val != email:
                        await loc.first.fill(email)
                    break
            except Exception:
                continue

        await password_field.fill(password)

        submit_btn2 = await self._find_submit(page)
        if submit_btn2 is not None:
            try:
                async with page.expect_navigation(
                    wait_until="domcontentloaded", timeout=15000
                ):
                    await submit_btn2.click()
            except Exception as exc:
                logger.debug("browser_login: nav wait ended", error=str(exc)[:100])
            try:
                await page.wait_for_load_state("networkidle", timeout=10000)
            except Exception:
                pass

        await page.wait_for_timeout(3000)

        # Detect MFA prompt: still on IdP with a challenge path
        final_url_lower = page.url.lower()
        mfa_required = any(ind in final_url_lower for ind in self._MFA_INDICATORS)
        if not mfa_required:
            # Also check for OTP/code input fields on the page
            try:
                otp_loc = page.locator("input[name=code], input[name=otp], input[type=tel][maxlength='6']")
                if await otp_loc.count() > 0:
                    mfa_required = True
            except Exception:
                pass

        if mfa_required:
            # Test-account TOTP: generate + fill the OTP automatically (headed and
            # headless) so the operator does not have to type it. Falls back to the
            # operator-wait / mfa_required path below if there is no seed, no OTP
            # input, or the generated code is rejected.
            if totp_secret:
                logger.info("browser_login: MFA detected, attempting TOTP auto-fill",
                            url=page.url)
                if await self._try_totp_autofill(page, totp_secret):
                    mfa_required = False

            if mfa_required and not self._headless:
                logger.info("browser_login: MFA detected, waiting for operator "
                            "to complete in visible browser", url=page.url)
                for _poll in range(24):
                    await page.wait_for_timeout(5000)
                    poll_url = page.url.lower()
                    still_mfa = any(ind in poll_url for ind in self._MFA_INDICATORS)
                    on_sso = any(d in poll_url for d in self._SSO_DOMAINS)
                    if not still_mfa and not on_sso:
                        logger.info("browser_login: MFA completed by operator",
                                    url=page.url)
                        mfa_required = False
                        break
                    if _poll % 6 == 0:
                        logger.debug("browser_login: waiting for MFA completion",
                                     attempt=_poll, url=page.url[:60])

            if mfa_required:
                cookies = await self.export_cookies()
                logger.info("browser_login: MFA not completed within timeout",
                            url=page.url)
                return {
                    "ok": False,
                    "url": page.url,
                    "logged_in": False,
                    "mfa_required": True,
                    "cookies_count": len(cookies),
                    "cookies": cookies,
                }

        # Re-read the current URL (may have changed during MFA polling)
        current_url = page.url.lower()
        final_path = current_url.split("?")[0]
        on_login_page = any(final_path.endswith(p) or f"{p}/" in final_path
                           for p in self._LOGIN_PATHS)
        on_sso_domain = any(d in current_url for d in self._SSO_DOMAINS)
        logged_in = not on_login_page and not on_sso_domain

        # SSO flows may land back on /login even when authenticated (SPA
        # hasn't checked session yet). If we have cookies but are still on
        # a login page, navigate to the app root to trigger a client-side
        # redirect to the dashboard.
        if on_login_page and not on_sso_domain:
            cookies_check = await self.export_cookies()
            if len(cookies_check) >= 3:
                from urllib.parse import urlparse
                parsed = urlparse(url)
                root_url = f"{parsed.scheme}://{parsed.netloc}/"
                logger.info("browser_login: on login page with cookies, "
                            "navigating to root to verify auth", root=root_url)
                try:
                    await page.goto(root_url, wait_until="domcontentloaded",
                                    timeout=15000)
                    try:
                        await page.wait_for_load_state("networkidle", timeout=10000)
                    except Exception:
                        pass
                    current_url = page.url.lower()
                    final_path = current_url.split("?")[0]
                    on_login_page = any(
                        final_path.endswith(p) or f"{p}/" in final_path
                        for p in self._LOGIN_PATHS)
                    logged_in = not on_login_page
                except Exception as exc:
                    logger.debug("browser_login: root navigation failed",
                                 error=str(exc)[:100])

        cookies = await self.export_cookies()
        csrf_token = cookies.get("CSRF-TOKEN")

        logger.info("browser_login: complete",
                     logged_in=logged_in, url=page.url, cookies=len(cookies))

        return {
            "ok": logged_in,
            "url": page.url,
            "logged_in": logged_in,
            "cookies_count": len(cookies),
            "csrf_token": csrf_token[:20] + "..." if csrf_token and len(csrf_token) > 20 else csrf_token,
            "cookies": cookies,
        }

    async def close(self) -> None:
        try:
            if self._browser is not None:
                await self._browser.close()
        except Exception as exc:
            logger.debug("AgentBrowser close error", error=str(exc))
        finally:
            try:
                if self._pw_ctx is not None:
                    await self._pw_ctx.__aexit__(None, None, None)
            except Exception:
                pass
            self._page = self._context = self._browser = self._pw_ctx = None
