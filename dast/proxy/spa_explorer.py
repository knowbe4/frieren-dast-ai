"""
SpaExplorer — exhaustive, analyst-like SPA traversal.

Unlike ``SpaCrawler`` (one click per page, global fingerprint dedup, stops after
~a dozen clicks on a shared-nav app), the explorer works a persisted route
frontier: it visits each discovered route, reveals hover/dropdown menus, descends
open shadow DOM, follows Angular ``routerLink`` / hash routes, clicks onClick-only
nav, and — only when the operator opts in and the run is active — fills and
submits forms with benign canaries to reach wizard steps and capture mutation
requests. It does NOT self-limit by a shallow click budget; it runs until the
frontier drains (or a safety ceiling / the stop event).

Everything is routed through the proxy via ``proxied_browser_context`` so entries
are captured and scope/read-only rules apply. Destructive controls (logout,
delete, …) are never clicked or submitted.
"""

from __future__ import annotations

import asyncio
import functools
import inspect
import re
import uuid
from typing import Callable, List, Optional
from urllib.parse import urlparse

from dast.ai import canaries
from dast.proxy import dom_probe
from dast.proxy.browser_session import proxied_browser_context
from dast.proxy.session_store import SessionStore
from dast.proxy.ui_route_graph import normalise_route_key
from dast.utils.logger import get_logger
from dast.utils.tasks import spawn_tracked

logger = get_logger(__name__)

# Elements worth interacting with. CSS selectors pierce OPEN shadow DOM in
# Playwright, so shadow-hosted nav is reached. Leaf menu/tab/tree roles plus
# routerLink hosts and generic buttons.
_EXPLORE_CLICKABLE = (
    "a[href]",
    "button:not([disabled])",
    "[role='button']:not([disabled])",
    "[role='tab']",
    "[role='menuitem']",
    "[role='treeitem']",
    "[role='option']",
    "[routerLink]",
    "[ng-reflect-router-link]",
    "[data-href]",
    "input[type='submit']:not([disabled])",
)

_SKIP_EXTENSIONS = {".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg",
                    ".ico", ".woff", ".woff2", ".ttf", ".map", ".webp", ".avif"}

# Never click or submit these — they destroy session or data. Reused from the
# crawler's intent; kept local so the two modules stay independent.
_DANGEROUS_KEYWORDS = {
    "logout", "log out", "log-out", "sign out", "sign-out", "signout",
    "delete", "remove", "deactivate", "close account", "cancel account",
    "revoke", "end session", "terminate", "unsubscribe", "reset password",
    "change password", "disable",
}

# A control that only closes a dialog. The WHOLE label has to match: "Cancel" is safe to
# click, "Cancel subscription" is not.
_DISMISS_LABEL = re.compile(
    r"(close|cancel|dismiss|×|✕|x)( (this )?(dialog|modal|window|popup|panel|drawer))?", re.I)

# Facts needed to decide whether a dialog button only dismisses the dialog.
_DISMISS_BUTTON_JS = r"""
(el) => {
  const clean = (v) => (v || '').replace(/\s+/g, ' ').trim();
  const form = el.type === 'submit' ? el.form : null;
  const method = form ? (el.getAttribute('formmethod') || form.getAttribute('method') || '') : '';
  return {
    labels: [clean(el.textContent), clean(el.getAttribute('aria-label'))].filter(Boolean),
    close_class: el.classList.contains('close') || el.classList.contains('btn-close'),
    submits: !!form && method.toLowerCase() !== 'dialog',
  };
}
"""

_DEFAULT_MAX_ROUTES = 400
_SESSION_SAFE_MAX_ROUTES = 60
_MAX_INTERACTIONS_PER_ROUTE = 40
_SESSION_SAFE_INTERACTIONS = 12
_MAX_FORMS_PER_ROUTE = 5
_MAX_WIZARD_STEPS = 6
# Cap on vision-model navigation calls per run (each is a multimodal LLM call).
_MAX_VISION_CALLS = 25
_VIEWPORT = {"width": 1280, "height": 900}

# Render/settle timing knobs. Module-level (like the caps above) purely so tests
# driving a local, instant fixture server can shrink them — the production
# defaults here are unchanged, so real-target behaviour is identical. These are
# the per-route waits that let a client-rendered SPA finish painting before we
# enumerate it; against a real app they must stay generous.
_RENDER_NETWORKIDLE_MS = 8000   # networkidle wait before the interactive-element census
_RENDER_SETTLE_DEADLINE_S = 10.0  # poll-until-interactive-elements-exist budget
_RENDER_POLL_S = 0.5            # census poll interval
_CLICK_SETTLE_NETWORKIDLE_MS = 3000  # networkidle wait after a possibly-navigating click
_CLICK_SETTLE_PAUSE_S = 0.15    # brief pause so a navigating click gets in-flight
_CLICK_SETTLE_FALLBACK_S = 0.3  # fallback settle when networkidle times out
_SCROLL_SETTLE_S = 0.6          # pause after scrolling to the bottom (lazy-load trigger)
_SCROLL_RESET_S = 0.3           # pause after scrolling back to the top
_MENU_HOVER_SETTLE_S = 0.15     # pause after hovering a menu trigger so the flyout renders
_DIALOG_CLOSE_WAIT_S = 0.6      # time a dismissed dialog gets to finish its closing animation


def _field_selector(field: dict) -> str:
    """CSS selector for a collected form field, or "" when nothing identifies it."""
    for attr in ("name", "id"):
        value = field.get(attr)
        if value:
            escaped = str(value).replace("\\", "\\\\").replace('"', '\\"')
            return f'[{attr}="{escaped}"]'
    return 'input[type="file"]' if field.get("type") == "file" else ""


def _dialog_scope(form: Optional[dict] = None) -> str:
    """Selector prefix for the open dialog, narrowed to the one holding ``form``.

    "Open" means the dialog has visible content, not that its own box is visible:
    libraries often wrap a fixed-position panel in a dialog element of zero height.
    """
    scope = f":is({dom_probe.DIALOG_SEL}):has(:visible)"
    fields = [f for f in (form or {}).get("fields", []) if _field_selector(f)]
    if fields:
        # Hidden fields (CSRF tokens) repeat across forms, so they identify a dialog badly.
        field = next((f for f in fields if not f.get("hidden")), fields[0])
        scope += f":has({_field_selector(field)})"
    return scope + " "


class SpaExplorer:
    def __init__(
        self,
        store: SessionStore,
        log_cb: Callable,
        stop_event: asyncio.Event,
        proxy_port: int = 8080,
    ) -> None:
        self._store = store
        self._log_cb = log_cb
        self._stop = stop_event
        self._proxy_port = proxy_port
        self.session_id = str(uuid.uuid4())[:8]
        self._read_only = False
        self._submit_forms = False
        self._session_safe = False
        self._vision = False
        self._vision_calls = 0
        self._modals_explored = 0
        self._bypass_plan = None          # AuthBypassPlan once the wall round built it
        self._wall_landed_url: Optional[str] = None

    def _log(self, msg: str) -> None:
        logger.debug(msg, session_id=self.session_id)
        if inspect.iscoroutinefunction(self._log_cb):
            spawn_tracked(self._log_cb(msg), name="explore-log")
        else:
            try:
                self._log_cb(msg)
            except Exception as exc:  # noqa: BLE001
                logger.debug("explorer: log_cb failed", error=str(exc))

    async def run(
        self,
        target_url: str,
        *,
        read_only: bool = False,
        submit_forms: bool = False,
        session_safe: bool = False,
        headless: bool = True,
        max_routes: Optional[int] = None,
        vision: bool = False,
        bypass_auth: bool = False,
        session_name: Optional[str] = None,
    ) -> None:
        self._read_only = read_only
        self._submit_forms = submit_forms and not read_only
        self._session_safe = session_safe
        self._vision = vision
        max_routes = max_routes or (_SESSION_SAFE_MAX_ROUTES if session_safe else _DEFAULT_MAX_ROUTES)

        graph = self._store.ui_route_graph
        graph.add_discovered(target_url, via="seed")
        # Vision runs inside _visit_route; if a prior (DOM/AX) pass already visited
        # the seed and left an empty frontier, re-open it so the vision pass has a
        # route to work on. Without this a vision re-run exits immediately.
        if self._vision and not graph.frontier():
            graph.reopen(normalise_route_key(target_url))

        parsed = urlparse(target_url)
        base_host = parsed.netloc
        settings = getattr(self._store, "_settings", None)

        def _is_allowed_host(host: str) -> bool:
            if host == base_host:
                return True
            return bool(settings and settings.is_in_scope(f"https://{host}/"))

        self._log(f"Explorer {self.session_id} starting → {target_url} "
                  f"(read_only={read_only}, submit_forms={self._submit_forms}, max_routes={max_routes})")

        # Agentless bypass (ARTEX three-auth-gates): round 0 runs WITHOUT the
        # bypass. If a route bounced to a client-side login view, the bundles are
        # scanned for auth-gate markers, a stub plan is built (storage hook +
        # auth-API fulfilment), and ONE more round runs with the plan installed —
        # the SPA then renders its post-login shell and the outbound API traffic
        # flows through the proxy into discovery as usual. Server-side redirects
        # cannot be bypassed this way; those routes stay FAILED.
        rounds = 2 if bypass_auth else 1
        visited_count = 0
        try:
            for round_index in range(rounds):
                if round_index > 0:
                    # Re-open the routes that failed the wall in round 0 — with the
                    # stub plan installed they should now render.
                    reopened = 0
                    for failed_route in graph.failed():
                        if graph.reopen(failed_route.route_key):
                            reopened += 1
                    if not graph.frontier():
                        break
                    self._log(f"Bypass round: re-exploring {reopened} wall-blocked route(s) "
                              "with the auth-gate stub plan installed")
                try:
                    async with proxied_browser_context(
                        self._store, self._proxy_port, self.session_id,
                        read_only=read_only, headless=headless, log_cb=self._log,
                        auth_bypass=self._bypass_plan,
                        session_name=session_name, target_host=parsed.hostname,
                    ) as (context, page, request_count):
                        from dast.scanners.active_checks import is_host_dead
                        if is_host_dead(parsed.hostname or base_host):
                            self._log(f"Host unreachable ({base_host}) — skipping explore")
                            return

                        while not self._stop.is_set() and visited_count < max_routes:
                            frontier = graph.frontier()
                            if not frontier:
                                self._log("Frontier drained — exploration complete")
                                break
                            # Shallowest-first so top-level sections are mapped before deep leaves.
                            route = min(frontier, key=lambda r: r.depth)
                            await self._visit_route(page, route, graph, _is_allowed_host)
                            visited_count += 1

                            # Wall hit on round 0 and the bypass was requested but not
                            # built yet: build the stub plan from the visited bundles and
                            # restart the context with it installed.
                            if (bypass_auth and round_index == 0 and self._bypass_plan is None
                                    and self._wall_landed_url and not self._stop.is_set()):
                                self._bypass_plan = await self._build_bypass_plan(page, base_host)
                                if self._bypass_plan is not None:
                                    break  # next round re-enters the context with the plan

                        if visited_count >= max_routes:
                            self._log(f"Reached max-routes safety ceiling ({max_routes}); "
                                      f"{len(graph.frontier())} route(s) still queued — restart to continue")
                except Exception as exc:  # noqa: BLE001 — never crash the worker on one run
                    logger.error("explorer run failed", session_id=self.session_id, error=str(exc))
                    self._log(f"Explorer error: {exc}")
                    break
        finally:
            self._store.active_crawler_session_id = None

        stats = graph.stats()
        self._log(f"Explore complete — visited {stats['visited']}, frontier {stats['frontier']}, "
                  f"failed {stats['failed']}, forms submitted {stats['forms_submitted']}")
        logger.info("Explore finished", session_id=self.session_id, **stats)

    async def _build_bypass_plan(self, page, base_host: str):
        """Scan the app's JS (proxy-captured bundles first, live script-src fetch as
        fallback) for client-side auth-gate markers and build the stub plan."""
        from dast.browser.auth_gates import build_bypass_plan, detect_auth_gates

        sources: List[str] = []
        try:
            for entry in self._store.in_scope_entries()[:400]:
                ctype = (entry.content_type or "").lower()
                path = (entry.path or "").lower()
                if "javascript" in ctype or path.endswith(".js"):
                    body = entry.response_body
                    if body:
                        sources.append(body.decode("utf-8", errors="replace")[:200000])
        except Exception as exc:  # noqa: BLE001 — store read is best-effort
            logger.debug("explorer: bundle harvest from store failed", error=str(exc)[:120])

        if not sources:
            try:
                srcs = await page.evaluate(
                    "Array.from(document.scripts).map(s => s.src).filter(Boolean)")
                for src in (srcs or [])[:12]:
                    if base_host not in (src or ""):
                        continue
                    resp = await page.request.get(src, timeout=15000)
                    if resp is not None and 200 <= resp.status < 300:
                        sources.append((await resp.text())[:200000])
            except Exception as exc:  # noqa: BLE001 — bundle fetch is best-effort
                logger.debug("explorer: bundle fetch failed", error=str(exc)[:120])

        report = detect_auth_gates(sources)
        plan = build_bypass_plan(report)
        self._log(f"Agentless bypass: gates={report.gate_kinds or ['defaults']} "
                  f"storage={plan.storage_keys} stubbing={len(plan.url_patterns)} "
                  f"auth-URL pattern(s) from {len(sources)} bundle(s)")
        return plan

    async def _visit_route(self, page, route, graph, is_allowed_host) -> None:
        if is_host_dead_url(route.url):
            graph.mark_failed(route.route_key)
            return
        entries_before = len(self._store.in_scope_entries())
        try:
            await page.goto(route.url, wait_until="domcontentloaded", timeout=30000)
        except Exception as exc:
            logger.debug("explorer: nav timeout", url=route.url, error=str(exc))
            try:
                await page.wait_for_load_state("domcontentloaded", timeout=5000)
            except Exception:
                graph.mark_failed(route.route_key)
                return
        # A micro-frontend SPA renders its nav well after `load`: wait for the
        # network to go idle, then for actual interactive elements to appear,
        # before snapshotting. Without this the collector runs on an empty shell.
        await self._wait_for_spa_render(page)

        landed = page.url
        # A redirect to login means the session wasn't accepted — record and move on.
        # (The URL is surfaced on the instance so the agentless-bypass round in run()
        # can build a stub plan from the bundles this visit captured.)
        self._wall_landed_url = None
        if landed != route.url and any(
            kw in landed.lower() for kw in ("login", "signin", "/sso", "/authorize")
        ):
            self._wall_landed_url = landed
            self._log(f"Route redirected to auth ({landed}) — not authenticated for {route.url}")
            graph.mark_failed(route.route_key)
            graph.add_discovered(landed, via="nav", parent=route.route_key, depth=route.depth)
            return

        await self._scroll(page)
        await self._reveal_menus(page)

        routes_before = graph.stats()["total"]
        new_routes = await self._collect_routes(page, is_allowed_host)
        for url in new_routes:
            graph.add_discovered(url, via="link", parent=route.route_key, depth=route.depth + 1)

        submitted_form_sigs: set = set()
        self._modal_forms_submitted = 0
        interactions = await self._click_nav_elements(
            page, route, graph, is_allowed_host, submitted_form_sigs=submitted_form_sigs
        )
        # Also drive nav via the accessibility tree (role+name), which reaches
        # web-component nav inside shadow DOM that CSS selectors miss.
        cap = _SESSION_SAFE_INTERACTIONS if self._session_safe else _MAX_INTERACTIONS_PER_ROUTE
        interactions += await self._click_ax_nav(
            page, route, graph, is_allowed_host, set(), cap,
            submitted_form_sigs=submitted_form_sigs,
        )

        # Vision fallback: the link collector + DOM + accessibility paths discovered
        # NO new route on a page that clearly rendered (web-component/canvas UI whose
        # nav is pixels, not structure). Gate on routes discovered, not click count —
        # a component SPA often exposes clickable controls that lead nowhere
        # enumerable, so "interactions > 0 but zero routes" is exactly when vision is
        # needed. Coordinator-enabled only, and bounded per run.
        routes_discovered = graph.stats()["total"] - routes_before
        vision_fires = (self._vision and routes_discovered == 0
                        and self._vision_calls < _MAX_VISION_CALLS and not self._stop.is_set())
        if vision_fires:
            logger.info("explorer: vision fallback engaged", url=page.url[:80],
                        dom_ax_interactions=interactions, vision_calls=self._vision_calls,
                        session_id=self.session_id)
            interactions += await self._vision_nav(page, route, graph, is_allowed_host)
        else:
            logger.debug("explorer: vision not engaged", vision=self._vision,
                         routes_discovered=routes_discovered, interactions=interactions,
                         url=page.url[:80], session_id=self.session_id)

        forms_submitted = self._modal_forms_submitted
        if self._submit_forms:
            forms_submitted += await self._submit_forms_on_page(
                page, route, graph, is_allowed_host, seen_sigs=submitted_form_sigs
            )

        api_entries = max(0, len(self._store.in_scope_entries()) - entries_before)
        graph.mark_visited(
            route.route_key,
            api_entries=api_entries,
            interactive_elements=interactions,
            forms_submitted=forms_submitted,
        )
        self._log(f"Visited {landed} — +{api_entries} API calls, {interactions} interactions, "
                  f"{forms_submitted} forms; frontier now {len(graph.frontier())}")

    async def _wait_for_spa_render(self, page) -> None:
        """Give a client-rendered SPA time to actually paint its nav before we
        enumerate: network-idle, then poll until interactive elements exist (links,
        buttons, role=button/menuitem/tab, routerLink), piercing open shadow DOM."""
        try:
            await page.wait_for_load_state("networkidle", timeout=_RENDER_NETWORKIDLE_MS)
        except Exception:
            pass
        census_js = """() => {
          const sels = ["a[href]","button","[role=button]","[role=menuitem]","[role=tab]",
                        "[routerLink]","[ng-reflect-router-link]","[onclick]"];
          let n = 0;
          const scan = (root) => {
            for (const s of sels) { try { n += root.querySelectorAll(s).length; } catch(e){} }
            try { root.querySelectorAll('*').forEach(el => { if (el.shadowRoot) scan(el.shadowRoot); }); } catch(e){}
          };
          scan(document);
          return n;
        }"""
        deadline = asyncio.get_event_loop().time() + _RENDER_SETTLE_DEADLINE_S
        count = 0
        while asyncio.get_event_loop().time() < deadline:
            try:
                count = await page.evaluate(census_js)
            except Exception:
                count = 0
            if count >= 5:
                break
            await asyncio.sleep(_RENDER_POLL_S)
        # Per-frame census: a micro-frontend SPA renders nav/content inside iframes
        # that top-document queries never see. Log counts per frame at info so we
        # can tell "empty shell" from "content is in a frame we're not crawling".
        frame_counts = []
        try:
            for fr in page.frames:
                try:
                    fc = await fr.evaluate(census_js)
                except Exception:
                    fc = -1
                frame_counts.append((fr.url[:60], fc))
        except Exception as exc:
            logger.debug("explorer: frame census failed", error=str(exc))
        iframe_total = sum(fc for _, fc in frame_counts if fc > 0)
        if count < 5 and iframe_total >= 5:
            count = iframe_total
            logger.info("explorer: main frame empty but iframes have %d elements — using iframe count",
                        iframe_total)
        # Accessibility-tree census: the AX tree surfaces roles even inside shadow
        # DOM (incl. closed) that querySelectorAll cannot reach. If the DOM census
        # is low but the AX tree is rich, the nav lives in web components and we
        # must drive it via roles, not CSS selectors.
        ax_roles: dict = {}
        ax_links: list = []
        try:
            snap = await page.accessibility.snapshot(interesting_only=False)

            def _walk(node):
                if not isinstance(node, dict):
                    return
                role = node.get("role", "")
                ax_roles[role] = ax_roles.get(role, 0) + 1
                if role in ("link", "button", "menuitem", "tab") and node.get("name"):
                    if len(ax_links) < 25:
                        ax_links.append(node.get("name")[:30])
                for child in node.get("children") or []:
                    _walk(child)
            _walk(snap)
        except Exception as exc:
            logger.debug("explorer: ax snapshot failed", error=str(exc))
        top_roles = dict(sorted(ax_roles.items(), key=lambda kv: -kv[1])[:12])
        logger.info("explorer census", url=page.url[:80], top_interactive=count,
                    frames=len(frame_counts), frame_counts=frame_counts[:8],
                    ax_total=sum(ax_roles.values()), ax_roles=top_roles, ax_nav_sample=ax_links,
                    session_id=self.session_id)
        self._log(f"SPA render settled: {count} DOM interactive, "
                  f"{sum(ax_roles.values())} AX nodes, {len(frame_counts)} frame(s)")

    async def _settle_after_click(self, page) -> None:
        """Settle the page after a click that MAY navigate. A navigating click
        dispatches its navigation on a later task, so calling
        ``wait_for_load_state('networkidle')`` immediately can resolve against the
        pre-navigation document — the URL would be read before the navigation commits
        and the new route would be missed on a fast server. A brief pause lets the
        navigation get in-flight; networkidle then waits for it to finish. A no-op
        click just settles quickly."""
        await asyncio.sleep(_CLICK_SETTLE_PAUSE_S)
        try:
            await page.wait_for_load_state("networkidle", timeout=_CLICK_SETTLE_NETWORKIDLE_MS)
        except Exception:
            await asyncio.sleep(_CLICK_SETTLE_FALLBACK_S)

    async def _scroll(self, page) -> None:
        try:
            await page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
            await asyncio.sleep(_SCROLL_SETTLE_S)
            await page.evaluate("window.scrollTo(0, 0)")
            await asyncio.sleep(_SCROLL_RESET_S)
        except Exception as exc:
            logger.debug("explorer: scroll failed", error=str(exc))

    async def _reveal_menus(self, page) -> None:
        """Hover menu triggers so display:none dropdown/flyout items render and
        become discoverable by the route collector."""
        for selector in dom_probe.MENU_TRIGGER_SELECTORS:
            if self._stop.is_set():
                return
            try:
                triggers = await page.query_selector_all(selector)
            except Exception:
                continue
            for trigger in triggers[:15]:
                try:
                    if await trigger.is_visible():
                        await trigger.hover(timeout=1000)
                        await asyncio.sleep(_MENU_HOVER_SETTLE_S)
                except Exception:
                    continue

    async def _collect_routes(self, page, is_allowed_host) -> List[str]:
        try:
            raw = await page.evaluate(dom_probe.COLLECT_ROUTES_JS)
        except Exception as exc:
            logger.debug("explorer: route collect failed", error=str(exc))
            return []
        out: List[str] = []
        for url in raw or []:
            try:
                parsed = urlparse(url)
                if not parsed.netloc or not is_allowed_host(parsed.netloc):
                    continue
                if any(parsed.path.lower().endswith(ext) for ext in _SKIP_EXTENSIONS):
                    continue
                low = url.lower()
                if any(kw in low for kw in ("logout", "signout", "sign-out", "/delete", "deactivate", "revoke")):
                    continue
                out.append(url)
            except Exception:
                continue
        return out

    async def _dom_state(self, page) -> dict:
        """Snapshot open dialogs, visible form signatures, and route count."""
        try:
            state = await page.evaluate(dom_probe.DOM_STATE_JS)
            if isinstance(state, dict):
                return state
        except Exception as exc:
            logger.debug("explorer: dom_state failed", error=str(exc))
        return {"dialog_keys": [], "form_sigs": [], "validation_errors": [], "route_count": 0}

    async def _return_to_route(self, page, target_url: str) -> bool:
        """Return to ``target_url`` preferring SPA-friendly history back before a full reload."""
        try:
            await page.go_back(wait_until="domcontentloaded", timeout=4000)
            await asyncio.sleep(_CLICK_SETTLE_PAUSE_S)
            if page.url == target_url:
                return True
        except Exception:
            pass
        try:
            await page.goto(target_url, wait_until="domcontentloaded", timeout=15000)
            await asyncio.sleep(0.4)
            return True
        except Exception:
            return False

    async def _dialog_closed(self, page, before_dialogs: set) -> bool:
        """True once no dialog beyond ``before_dialogs`` is open; waits for animations."""
        deadline = asyncio.get_event_loop().time() + _DIALOG_CLOSE_WAIT_S
        while True:
            state = await self._dom_state(page)
            if not (set(state.get("dialog_keys") or []) - before_dialogs):
                return True
            if asyncio.get_event_loop().time() >= deadline:
                return False
            await asyncio.sleep(0.1)

    async def _dismiss_open_dialog(self, page, before_dialogs: set) -> None:
        """Dismiss a newly opened modal/drawer so its backdrop does not block the page.

        Tries Escape, then a control that only closes the dialog, then a fresh load of
        the page. A control whose label says more than "close" is never clicked."""
        try:
            await page.keyboard.press("Escape")
        except Exception as exc:
            logger.debug("explorer: escape failed", error=str(exc))
        if await self._dialog_closed(page, before_dialogs):
            return
        if await self._click_dismiss_control(page) and await self._dialog_closed(page, before_dialogs):
            return
        url = page.url
        self._log("  -> modal has no plain close control; loading the page again")
        try:
            # page.reload() would repeat a POST, and goto() to the current URL does
            # nothing when it has a fragment. Leaving first always gives a fresh GET.
            await page.goto("about:blank", timeout=5000)
            await page.goto(url, wait_until="domcontentloaded", timeout=15000)
            await self._wait_for_spa_render(page)
        except Exception as exc:
            logger.debug("explorer: reload after modal failed", url=url[:80], error=str(exc))

    async def _click_dismiss_control(self, page) -> bool:
        """Click the topmost open dialog's close control, or its cancel control."""
        try:
            dialogs = await page.query_selector_all(_dialog_scope().strip())
        except Exception as exc:
            logger.debug("explorer: dialog query failed", error=str(exc))
            return False
        for dialog in reversed(dialogs):
            close, cancel = [], []
            try:
                for btn in await dialog.query_selector_all("button,[role='button']"):
                    if not await btn.is_visible() or not await btn.is_enabled():
                        continue
                    info = await btn.evaluate(_DISMISS_BUTTON_JS)
                    labels = info["labels"]
                    if info["submits"] or not (labels or info["close_class"]):
                        continue
                    if not all(_DISMISS_LABEL.fullmatch(label) for label in labels):
                        continue
                    text = " ".join(labels).lower()
                    if any(kw in text for kw in _DANGEROUS_KEYWORDS):
                        continue
                    (cancel if "cancel" in text else close).append(btn)
            except Exception as exc:
                logger.debug("explorer: dialog controls unreadable", error=str(exc))
            for btn in close + cancel:
                try:
                    await btn.click(timeout=1500)
                    return True
                except Exception as exc:
                    logger.debug("explorer: dismiss click failed", error=str(exc))
        return False

    async def _explore_inpage_mutation(
        self,
        page,
        route,
        graph,
        is_allowed_host,
        state_before: dict,
        submitted_form_sigs: set,
    ) -> bool:
        """Inspect DOM mutations when a click stayed on the same URL (modals, drawers, tabs).

        Returns True if the DOM state mutated (so the caller refreshes element handles).
        """
        state_after = await self._dom_state(page)
        before_dialogs = set(state_before.get("dialog_keys") or [])
        after_dialogs = set(state_after.get("dialog_keys") or [])
        new_dialogs = after_dialogs - before_dialogs
        new_forms = set(state_after.get("form_sigs") or []) - set(state_before.get("form_sigs") or [])
        grew_routes = int(state_after.get("route_count") or 0) > int(state_before.get("route_count") or 0)

        if not (new_dialogs or new_forms or grew_routes):
            return False

        if new_dialogs:
            self._modals_explored += 1
            self._log(f"  -> in-page modal opened: {', '.join(sorted(new_dialogs))[:60]}")

        via_kind = "modal" if new_dialogs else "click"
        for url in await self._collect_routes(page, is_allowed_host):
            if graph.add_discovered(url, via=via_kind, parent=route.route_key, depth=route.depth + 1):
                self._log(f"  -> {via_kind} route: {url}")

        if self._submit_forms and (new_dialogs or new_forms):
            extra = await self._submit_forms_on_page(
                page, route, graph, is_allowed_host,
                only_in_dialog=bool(new_dialogs),
                seen_sigs=submitted_form_sigs,
            )
            self._modal_forms_submitted = getattr(self, "_modal_forms_submitted", 0) + extra

        if page.url != route.url:
            await self._return_to_route(page, route.url)
        elif new_dialogs:
            await self._dismiss_open_dialog(page, before_dialogs)
        return True

    async def _click_nav_elements(
        self,
        page,
        route,
        graph,
        is_allowed_host,
        submitted_form_sigs: Optional[set] = None,
    ) -> int:
        """Click interactive elements that have no href (onClick-only nav and modal
        triggers) to discover routes and in-page dialogs the static collector cannot
        see. Re-queries handles whenever a click navigates or mutates DOM state so
        remaining buttons are never dropped due to detached ElementHandles."""
        cap = _SESSION_SAFE_INTERACTIONS if self._session_safe else _MAX_INTERACTIONS_PER_ROUTE
        clicked_fps: set = set()
        if submitted_form_sigs is None:
            submitted_form_sigs = set()
        interactions = 0

        async def _tag_and_query():
            try:
                tagged = await page.evaluate(dom_probe.TAG_CLICKABLES_JS)
                if interactions == 0:
                    self._log(f"Tagged {tagged} clickable element(s) on {page.url[:70]}")
            except Exception as exc:
                logger.debug("explorer: clickable tagging failed", error=str(exc))
            try:
                return await page.query_selector_all("[data-dast-clickable]")
            except Exception as exc:
                logger.debug("explorer: element query failed", error=str(exc))
                return []

        handles = await _tag_and_query()
        idx = 0
        while idx < len(handles) and not self._stop.is_set() and interactions < cap:
            el = handles[idx]
            idx += 1
            try:
                if not await el.is_visible():
                    continue
                tag = await el.evaluate("e => e.tagName.toLowerCase()")
                text = (await el.text_content() or "").strip()[:60]
                href = await el.get_attribute("href") or ""
                aria = await el.get_attribute("aria-label") or ""
                combined = f"{text} {aria} {href}".lower()
                if any(kw in combined for kw in _DANGEROUS_KEYWORDS):
                    continue
                # Form submission is exclusively the opt-in _submit_forms path's job:
                # never trigger a submit control or any control inside a <form> here,
                # so a plain nav walk (submit_forms off / read-only) performs no writes.
                el_type = (await el.get_attribute("type") or "").lower()
                if el_type == "submit":
                    continue
                try:
                    if await el.evaluate("e => !!e.closest('form')"):
                        continue
                except Exception:
                    pass
                # Links/routerLinks are already captured by the route collector.
                # Here we only trigger onClick-only elements (no usable href).
                if href and (href.startswith("http") or href.startswith("/") or href.startswith("#")):
                    continue
                fp = f"{tag}:{text}:{aria}"
                if fp in clicked_fps:
                    continue
                clicked_fps.add(fp)

                url_before = page.url
                state_before = await self._dom_state(page)
                await el.scroll_into_view_if_needed(timeout=2000)
                await el.click(timeout=2500)
                interactions += 1
                await self._settle_after_click(page)

                landed = page.url
                if landed != url_before:
                    parsed = urlparse(landed)
                    if parsed.netloc and is_allowed_host(parsed.netloc):
                        if graph.add_discovered(landed, via="click", parent=route.route_key, depth=route.depth + 1):
                            self._log(f"  → onClick route: {landed}")
                    if not await self._return_to_route(page, route.url):
                        break
                    handles = await _tag_and_query()
                    idx = 0
                else:
                    mutated = await self._explore_inpage_mutation(
                        page, route, graph, is_allowed_host, state_before, submitted_form_sigs
                    )
                    if mutated:
                        handles = await _tag_and_query()
                        idx = 0
            except Exception as exc:
                logger.debug("explorer: element interaction failed", error=str(exc))
        return interactions

    async def _click_ax_nav(
        self,
        page,
        route,
        graph,
        is_allowed_host,
        clicked_fps,
        cap,
        submitted_form_sigs: Optional[set] = None,
    ) -> int:
        """Click nav items via the ACCESSIBILITY TREE (role + name). The AX tree
        surfaces interactive elements the browser computes even inside web-component
        shadow DOM that CSS querySelectorAll cannot reach — this is how a modern
        component-based SPA (e.g. a micro-frontend console) exposes its nav.
        Playwright role locators resolve across shadow DOM."""
        interactions = 0
        if submitted_form_sigs is None:
            submitted_form_sigs = set()
        try:
            snap = await page.accessibility.snapshot(interesting_only=True)
        except Exception as exc:
            logger.debug("explorer: ax snapshot failed", error=str(exc))
            return 0

        candidates: List[tuple] = []  # (role, name)

        def _walk(node):
            if not isinstance(node, dict) or len(candidates) >= 200:
                return
            role = node.get("role", "")
            name = (node.get("name") or "").strip()
            if role in ("link", "button", "menuitem", "tab", "treeitem") and name:
                candidates.append((role, name))
            for child in node.get("children") or []:
                _walk(child)
        _walk(snap)

        for role, name in candidates:
            if self._stop.is_set() or interactions >= cap:
                break
            fp = f"ax:{role}:{name}"
            if fp in clicked_fps:
                continue
            clicked_fps.add(fp)
            if any(kw in name.lower() for kw in _DANGEROUS_KEYWORDS):
                continue
            try:
                loc = page.get_by_role(role, name=name, exact=True).first
                if not await loc.is_visible():
                    continue
                # Never submit a form via AX nav when form submission belongs to _submit_forms.
                try:
                    in_form_or_submit = await loc.evaluate(
                        "e => (e.getAttribute && (e.getAttribute('type') || '').toLowerCase() === 'submit') || !!(e.closest && e.closest('form'))"
                    )
                    if in_form_or_submit:
                        continue
                except Exception:
                    pass
                url_before = page.url
                state_before = await self._dom_state(page)
                await loc.scroll_into_view_if_needed(timeout=1500)
                await loc.click(timeout=2500)
                interactions += 1
                await self._settle_after_click(page)
                landed = page.url
                if landed != url_before:
                    parsed = urlparse(landed)
                    if parsed.netloc and is_allowed_host(parsed.netloc):
                        if graph.add_discovered(landed, via="click", parent=route.route_key, depth=route.depth + 1):
                            self._log(f"  -> AX nav route: {name!r} -> {landed}")
                    if not await self._return_to_route(page, route.url):
                        break
                    await self._wait_for_spa_render(page)
                else:
                    await self._explore_inpage_mutation(
                        page, route, graph, is_allowed_host, state_before, submitted_form_sigs
                    )
            except Exception as exc:
                logger.debug("explorer: ax nav click failed", role=role, name=name[:40], error=str(exc))
        return interactions

    async def _vision_nav(self, page, route, graph, is_allowed_host) -> int:
        """Last-resort navigation when the DOM and accessibility tree expose no
        clickable nav (web-component/canvas UI): screenshot the page, ask the cheap
        multimodal model for the on-screen nav controls, and click them by
        coordinate. Discovered routes feed the frontier like any other click."""
        from dast.ai import bedrock_client
        from dast.proxy.vision_nav import vision_clickables

        self._vision_calls += 1
        try:
            targets = await vision_clickables(
                page, functools.partial(bedrock_client.invoke_json, purpose="explore"),
                _VIEWPORT)
        except Exception as exc:  # noqa: BLE001 — vision is best-effort
            logger.warning("explorer: vision nav failed", error=str(exc))
            return 0

        interactions = 0
        for t in targets:
            if self._stop.is_set():
                break
            label = (t.get("label") or "").lower()
            if any(kw in label for kw in _DANGEROUS_KEYWORDS):
                continue
            x, y = t.get("x"), t.get("y")
            if x is None or y is None:
                continue
            try:
                url_before = page.url
                await page.mouse.click(int(x), int(y))
                interactions += 1
                await self._settle_after_click(page)
                landed = page.url
                if landed != url_before:
                    parsed = urlparse(landed)
                    if parsed.netloc and is_allowed_host(parsed.netloc):
                        if graph.add_discovered(landed, via="vision", parent=route.route_key, depth=route.depth + 1):
                            self._log(f"  -> vision nav route: {t.get('label')!r} -> {landed}")
                    try:
                        await page.goto(route.url, wait_until="domcontentloaded", timeout=15000)
                        await self._wait_for_spa_render(page)
                    except Exception:
                        break
            except Exception as exc:
                logger.debug("explorer: vision click failed", x=x, y=y, error=str(exc))
        return interactions

    async def _submit_forms_on_page(
        self,
        page,
        route,
        graph,
        is_allowed_host,
        *,
        only_in_dialog: bool = False,
        seen_sigs: Optional[set] = None,
    ) -> int:
        """Fill forms (including file uploads and modal forms) with benign canaries and
        submit to capture the update/mutation request and advance wizard steps. Active +
        opt-in only; never submits a form whose submit control reads as destructive."""
        submitted = 0
        if seen_sigs is None:
            seen_sigs = set()
        for _step in range(_MAX_WIZARD_STEPS):
            if self._stop.is_set() or submitted >= _MAX_FORMS_PER_ROUTE:
                break
            try:
                forms = await page.evaluate(dom_probe.COLLECT_FORMS_JS)
            except Exception as exc:
                logger.debug("explorer: form collect failed", error=str(exc))
                return submitted
            if not forms:
                return submitted

            progressed = False
            for form in forms:
                if submitted >= _MAX_FORMS_PER_ROUTE:
                    break
                if only_in_dialog and not form.get("in_dialog"):
                    continue
                sig = str(form.get("signature") or "")
                if sig and sig in seen_sigs:
                    continue
                if await self._fill_one_form(page, form):
                    url_before = page.url
                    submit_ok = await self._click_submit(page, form)
                    if submit_ok:
                        try:
                            await page.wait_for_load_state("networkidle", timeout=3000)
                        except Exception:
                            await asyncio.sleep(0.6)
                        # If client/server validation flagged fields invalid and stayed put,
                        # attempt one smart repair pass on invalid fields before moving on.
                        if page.url == url_before and await self._repair_invalid_fields(page):
                            await self._click_submit(page, form)
                            try:
                                await page.wait_for_load_state("networkidle", timeout=2500)
                            except Exception:
                                await asyncio.sleep(0.4)
                        if sig:
                            seen_sigs.add(sig)
                        submitted += 1
                        progressed = True
                        landed = page.url
                        if landed != url_before:
                            parsed = urlparse(landed)
                            if parsed.netloc and is_allowed_host(parsed.netloc):
                                graph.add_discovered(
                                    landed, via="wizard", parent=route.route_key, depth=route.depth + 1
                                )
                        break  # re-collect forms (wizard may have advanced)
            if not progressed:
                break
        return submitted

    async def _fill_one_form(self, page, form: dict) -> bool:
        filled_any = False
        scope = _dialog_scope(form) if form.get("in_dialog") else ""
        for field in form.get("fields", []):
            ftype = field.get("type") or ""
            if field.get("hidden") or ftype in ("submit", "button", "hidden", "reset", "image"):
                continue
            name = field.get("name") or field.get("id")
            base_sel = _field_selector(field)
            if not base_sel:
                continue
            selector = f"{scope}{base_sel}"
            try:
                # The page behind a dialog may have a field of the same name: leave it alone.
                if scope and await page.query_selector(selector) is None:
                    continue
                if ftype == "file":
                    payload = canaries.form_file_payload(field.get("accept", ""), name or "")
                    await page.set_input_files(selector, payload, timeout=2000)
                    filled_any = True
                elif field.get("tag") == "select":
                    options = await page.query_selector_all(f"{selector} option")
                    for opt in options:
                        value = await opt.get_attribute("value")
                        if value:
                            await page.select_option(selector, value=value)
                            filled_any = True
                            break
                elif field.get("role") == "combobox":
                    await page.click(selector, timeout=1500)
                    await asyncio.sleep(0.1)
                    opt = await page.query_selector('[role="option"]')
                    if opt is not None and await opt.is_visible():
                        await opt.click(timeout=1500)
                        filled_any = True
                elif ftype in ("checkbox", "radio"):
                    await page.check(selector, timeout=1500)
                    filled_any = True
                else:
                    val = canaries.form_field_value(
                        ftype,
                        name or "",
                        min_val=str(field.get("min") or ""),
                        max_val=str(field.get("max") or ""),
                        maxlength=int(field.get("maxlength") or 0),
                        placeholder=str(field.get("placeholder") or ""),
                    )
                    await page.fill(selector, val, timeout=1500)
                    filled_any = True
            except Exception as exc:
                logger.debug("explorer: fill field failed", field=name or ftype, error=str(exc))
        return filled_any

    async def _repair_invalid_fields(self, page) -> bool:
        """One-shot repair when HTML5/ARIA validation marks filled inputs invalid."""
        try:
            forms = await page.evaluate(dom_probe.COLLECT_FORMS_JS)
        except Exception:
            return False
        repaired = False
        for form in forms or []:
            scope = _dialog_scope(form) if form.get("in_dialog") else ""
            for field in form.get("fields", []):
                if not field.get("invalid") or field.get("hidden"):
                    continue
                base_sel = _field_selector(field)
                if not base_sel:
                    continue
                selector = f"{scope}{base_sel}"
                # Fallback values that satisfy common strict format masks (digits, dates, slugs).
                ftype = (field.get("type") or "").lower()
                fallback = "123456" if ftype in ("text", "tel", "number") else "2025-01-15"
                if "email" in (field.get("name") or "").lower():
                    fallback = "test.user@example.com"
                try:
                    await page.fill(selector, fallback, timeout=1500)
                    repaired = True
                except Exception:
                    continue
        return repaired

    async def _click_submit(self, page, form: dict) -> bool:
        """Click the submit control of ``form``. A dialog form is submitted only from its
        own dialog: when that has no control, the page behind it must not be submitted."""
        base_selectors = (
            'button[type="submit"]',
            'input[type="submit"]',
            'button:has-text("Upload")',
            'button:has-text("Import")',
            'button:has-text("Create")',
            'button:has-text("Save")',
            'button:has-text("Next")',
            'button:has-text("Continue")',
            'button:has-text("Submit")',
        )
        scope = _dialog_scope(form) if form.get("in_dialog") else ""
        for sel in base_selectors:
            selector = f"{scope}{sel}"
            try:
                btn = await page.query_selector(selector)
                if btn is None or not await btn.is_visible():
                    continue
                if await btn.is_disabled():
                    continue
                label = (
                    (await btn.text_content() or "")
                    + " "
                    + (await btn.get_attribute("aria-label") or "")
                ).lower()
                if any(kw in label for kw in _DANGEROUS_KEYWORDS):
                    continue
                await btn.click(timeout=2500)
                self._log(f"  submitted form via '{label.strip()[:30]}'")
                return True
            except Exception as exc:
                logger.debug("explorer: submit click failed", selector=selector, error=str(exc))
        return False


def is_host_dead_url(url: str) -> bool:
    from dast.scanners.active_checks import is_host_dead
    try:
        return is_host_dead(urlparse(url).hostname or "")
    except Exception:
        return False
