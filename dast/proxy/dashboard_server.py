"""
Dashboard web server — FastAPI + WebSocket.

The HTML UI lives in dast/proxy/ui/. index.html holds the markup and references
its assets — styles.css and the ordered js/*.js feature files — which are served
as static files mounted at /ui. The js/*.js files are classic (non-module)
scripts and MUST load in filename order (the numeric prefixes encode that order);
concatenating them reproduces the original single inline script block.
API routes are split across dast/proxy/api/ modules.
"""

import asyncio
import math
import re
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles

from dast.proxy.session_store import SessionStore
from dast.utils import scan_window
from dast.utils.logger import get_logger

logger = get_logger(__name__)

_UI_PATH = Path(__file__).parent / "ui" / "index.html"

# index.html and js/*.js change together. Without an explicit policy the browser
# heuristically caches the JS and pairs a fresh index.html with stale scripts,
# which breaks the UI after an upgrade. "no-cache" still allows ETag reuse —
# the browser only revalidates, which is free on loopback.
_UI_CACHE_CONTROL = "no-cache"


_UI_ASSET_REF = re.compile(r'(?P<attr>src|href)="/ui/(?P<path>[^"?#]+)"')


def _versioned_index_html() -> str:
    """index.html with each /ui asset URL suffixed by its mtime (?v=...).

    A changed file gets a new URL, so even a browser that cached the old copy
    before Cache-Control existed cannot pair new markup with stale JS/CSS.
    """
    html = _UI_PATH.read_text(encoding="utf-8")

    def _add_version(match: "re.Match[str]") -> str:
        asset = _UI_PATH.parent / match.group("path")
        try:
            version = asset.stat().st_mtime_ns
        except OSError as exc:
            logger.warning("UI asset missing; serving unversioned URL", asset=str(asset), error=str(exc))
            return match.group(0)
        return f'{match.group("attr")}="/ui/{match.group("path")}?v={version}"'

    return _UI_ASSET_REF.sub(_add_version, html)


class _RevalidatingStaticFiles(StaticFiles):
    """StaticFiles that forces revalidation so UI upgrades are never half-applied."""

    def file_response(self, *args: Any, **kwargs: Any) -> Response:
        response = super().file_response(*args, **kwargs)
        response.headers["Cache-Control"] = _UI_CACHE_CONTROL
        return response


def _detect_aws_sso_profile() -> str | None:
    """
    Auto-detect a usable SSO profile by finding one whose sso-session has a
    valid (non-expired) token in ~/.aws/sso/cache.
    Falls back to the first SSO profile if no valid token is found.
    """
    import configparser
    import json
    from datetime import datetime, timezone
    from pathlib import Path

    config_path = Path.home() / ".aws" / "config"
    sso_cache_dir = Path.home() / ".aws" / "sso" / "cache"
    if not config_path.exists():
        return None

    cp = configparser.ConfigParser()
    try:
        cp.read(config_path)
    except Exception:
        return None

    session_to_url: dict = {}
    for section in cp.sections():
        if section.startswith("sso-session"):
            sname = section.removeprefix("sso-session").strip()
            url = cp.get(section, "sso_start_url", fallback=None)
            if url:
                session_to_url[sname] = url

    url_valid: dict = {}
    if sso_cache_dir.exists():
        now = datetime.now(timezone.utc)
        for cache_file in sso_cache_dir.glob("*.json"):
            try:
                data = json.loads(cache_file.read_text())
                start_url = data.get("startUrl", "")
                expires_str = data.get("expiresAt", "")
                has_token = bool(data.get("accessToken"))
                if start_url and has_token and expires_str:
                    expires = datetime.fromisoformat(expires_str.replace("Z", "+00:00"))
                    if expires > now:
                        url_valid[start_url] = True
            except Exception:
                continue

    first_sso: str | None = None
    for section in cp.sections():
        if section.startswith("sso-session"):
            continue
        sso_session = cp.get(section, "sso_session", fallback=None)
        sso_account = cp.get(section, "sso_account_id", fallback=None)
        if not (sso_session or sso_account):
            continue
        name = section.removeprefix("profile ").strip()
        if first_sso is None:
            first_sso = name
        if sso_session:
            start_url = session_to_url.get(sso_session, "")
            if url_valid.get(start_url):
                logger.debug("Auto-detected SSO profile (valid token)", profile=name)
                return name

    if first_sso:
        logger.debug("Auto-detected SSO profile (fallback, no valid token found)", profile=first_sso)
    return first_sso


# Imported history entries are checked by SHAPE, not against fixed lists: Frieren
# records methods no list anticipates (TRACE/TRACK probes, any verb a proxied
# client or the copilot sends) and a source label for every tool that tags its
# requests (content discovery, probe-diff, ...). Every dashboard sink escapes these
# fields or maps them through a fixed table; the shape keeps each one a single
# short token (no whitespace, quotes or angle brackets).
_METHOD_RE = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}")   # RFC 9110 token
_LABEL_RE = re.compile(r"[a-z][a-z0-9_-]{0,31}")               # source / origin
_ENTRY_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,128}")             # used in API paths and DOM ids
# The proxy reads a request line up to asyncio's 64 KiB stream limit, so it can
# record URLs that long; a lower cap would reject entries Frieren itself exported.
_MAX_ENTRY_URL = 65_536
_MAX_ENTRY_ERRORS = 50
_ALLOWED_PROTOCOLS = {"any", "http", "https", ""}
_ALLOWED_KINDS = {"include", "exclude"}


def _is_number(value) -> bool:
    if isinstance(value, bool):
        return False
    return isinstance(value, int) or (isinstance(value, float) and math.isfinite(value))


def _validate_session_entry(e) -> str | None:
    """Return why one imported history entry is invalid, or None.

    ``id``, ``method`` and ``url`` are required: ``ProxyEntry.from_dict`` cannot
    load an entry without them, so it is counted here instead of vanishing there."""
    if not isinstance(e, dict):
        return "not an object"
    entry_id = e.get("id")
    if not isinstance(entry_id, str) or not _ENTRY_ID_RE.fullmatch(entry_id):
        return "invalid id"
    method = e.get("method")
    if not isinstance(method, str) or not _METHOD_RE.fullmatch(method):
        return "invalid method"
    source = e.get("source", "proxy")
    if not isinstance(source, str) or not _LABEL_RE.fullmatch(source):
        return "invalid source"
    origin = e.get("origin")
    if origin is not None and (not isinstance(origin, str)
                               or (origin and not _LABEL_RE.fullmatch(origin))):
        return "invalid origin"
    url = e.get("url")
    if not isinstance(url, str) or len(url) > _MAX_ENTRY_URL:
        return "invalid URL"
    for name in ("host", "path", "content_type", "probe_payload"):
        value = e.get(name)
        if value is not None and not isinstance(value, str):
            return f"invalid {name}"
    status = e.get("status")
    if status is not None and (isinstance(status, bool) or not isinstance(status, int)):
        return "invalid status"
    for name in ("duration_ms", "ts"):
        value = e.get(name)
        if value is not None and not _is_number(value):
            return f"invalid {name}"
    return None


def _partition_session_entries(entries: list) -> tuple[list, list[tuple[int, str]]]:
    """Split imported history entries into (valid entries, [(index, reason)]).

    Every entry is checked, not a sample: one bad entry anywhere would reach the
    dashboard. A bad entry is dropped; the rest still import."""
    valid: list = []
    rejected: list[tuple[int, str]] = []
    for i, e in enumerate(entries):
        reason = _validate_session_entry(e)
        if reason:
            rejected.append((i, reason))
        else:
            valid.append(e)
    return valid, rejected


def _rejected_entry_errors(rejected: list[tuple[int, str]]) -> list[str]:
    """The first rejected entries as ``entry[i]: reason`` (the HAR importer's format)."""
    return [f"entry[{i}]: {reason}" for i, reason in rejected[:_MAX_ENTRY_ERRORS]]


def _validate_session_import(data: dict) -> str | None:
    """Return an error string if the session JSON is structurally invalid.

    File-level checks only; entries are filtered by ``_partition_session_entries``."""
    if not isinstance(data, dict):
        return "Expected a JSON object"
    name = data.get("name", "")
    if not isinstance(name, str) or len(name) > 200:
        return "Invalid session name"
    entries = data.get("entries")
    if entries is not None and not isinstance(entries, list):
        return "entries must be a list"
    if entries and len(entries) > 100_000:
        return "Too many entries (max 100 000)"
    cookies = data.get("cookies")
    if cookies is not None and not isinstance(cookies, dict):
        return "cookies must be an object"
    return None


def _validate_settings_import(data: dict) -> str | None:
    """Return an error string if the settings JSON is structurally invalid."""
    if not isinstance(data, dict):
        return "Expected a JSON object"
    rules = data.get("scope_rules")
    if rules is not None:
        if not isinstance(rules, list):
            return "scope_rules must be a list"
        if len(rules) > 500:
            return "Too many scope rules (max 500)"
        for i, r in enumerate(rules):
            if not isinstance(r, dict):
                return f"Rule {i} is not an object"
            if r.get("protocol", "any") not in _ALLOWED_PROTOCOLS:
                return f"Rule {i} has invalid protocol"
            if r.get("kind", "include") not in _ALLOWED_KINDS:
                return f"Rule {i} has invalid kind"
            for field in ("host", "port", "file"):
                v = r.get(field, "")
                if not isinstance(v, str) or len(v) > 500:
                    return f"Rule {i} field '{field}' is invalid"
    bypass = data.get("bypass_domains")
    if bypass is not None:
        if not isinstance(bypass, list) or len(bypass) > 1000:
            return "bypass_domains must be a list with at most 1000 entries"
        if any(not isinstance(d, str) or len(d) > 253 for d in bypass):
            return "bypass_domains contains invalid entries"
    hidden = data.get("hidden_extensions")
    if hidden is not None:
        if not isinstance(hidden, list) or len(hidden) > 200:
            return "hidden_extensions must be a list with at most 200 entries"
        if any(not isinstance(x, str) or len(x) > 20 for x in hidden):
            return "hidden_extensions contains invalid entries"
    try:
        scan_window.normalise(data.get("scan_window"))
    except ValueError as exc:
        return f"scan_window is invalid: {exc}"
    return None


def _apply_settings_data(settings, data: dict) -> None:
    """Apply validated settings data (scope_rules, bypass, hidden_ext) to a ProxySettings object."""
    saved_rules = data.get("scope_rules")
    if saved_rules is not None:
        with settings._lock:
            settings._scope_rules = list(saved_rules)
        settings._save()
    if "scan_window" in data:
        settings.set_scan_window(data["scan_window"])
    saved_bypass = data.get("bypass_domains")
    if saved_bypass is not None:
        saved_bypass_set = set(saved_bypass)
        current_bypass = set(settings._bypass)
        for dom in current_bypass - saved_bypass_set:
            settings.remove_bypass(dom)
        for dom in saved_bypass_set - current_bypass:
            settings.add_bypass(dom)
    saved_ext = data.get("hidden_extensions")
    if saved_ext is not None:
        saved_ext_set = set(saved_ext)
        current_ext = set(settings._hidden_ext)
        for ext in current_ext - saved_ext_set:
            settings.remove_hidden_ext(ext)
        for ext in saved_ext_set - current_ext:
            settings.add_hidden_ext(ext)


def build_app(
    store: SessionStore,
    scan_queue: asyncio.Queue,
    ca=None,
    settings=None,
    crawl_queue: asyncio.Queue = None,
    plugin_manager=None,
    browse_queue: asyncio.Queue = None,
    proxy_port: int = 8080,
    scan_config: dict = None,
    scan_queue_state=None,
    runner=None,
    intercept_store=None,
    discovery_queue: asyncio.Queue = None,
    login_queue: asyncio.Queue = None,
    proxy_host: str = "127.0.0.1",
) -> FastAPI:
    from dast.proxy.api.context import DashboardContext
    from dast.proxy.api.proxy_routes import make_router as proxy_router
    from dast.proxy.api.settings_routes import make_router as settings_router
    from dast.proxy.api.ai_routes import make_router as ai_router
    from dast.proxy.api.session_routes import make_router as session_router
    from dast.proxy.api.browser_routes import make_router as browser_router
    from dast.proxy.api.findings_routes import make_router as findings_router
    from dast.proxy.api.repeater_routes import make_router as repeater_router
    from dast.proxy.api.intruder_routes import make_router as intruder_router
    from dast.proxy.api.status_routes import make_router as status_router, prefetch_ai_status
    from dast.proxy.api.code_routes import make_router as code_router
    from dast.proxy.api.intercept_routes import make_router as intercept_router
    from dast.proxy.api.graphql_routes import make_router as graphql_router
    from dast.proxy.api.interactions_routes import make_router as interactions_router
    from dast.proxy.api.responder_routes import make_router as responder_router
    from dast.proxy.api.fedramp_routes import make_router as fedramp_router
    from dast.proxy.api.jwt_routes import make_router as jwt_router
    from dast.proxy.api.websocket_routes import make_router as websocket_router
    from dast.proxy.api.token_inventory_routes import make_router as token_inventory_router
    from dast.proxy.api.profiles_routes import make_router as profiles_router
    from dast.proxy.api.login_flow_routes import make_router as login_flow_router
    from dast.proxy.api.session_state_routes import make_router as session_state_router
    from dast.proxy.api.login_adaptive_routes import make_router as login_adaptive_router
    from dast.proxy.api.mcp_approval_routes import make_router as mcp_approval_router
    from dast.proxy.api.copilot_routes import make_router as copilot_router
    from dast.proxy.api.copilot_service import CopilotService
    from dast.proxy.api.origin_guard import OriginGuardMiddleware

    ctx = DashboardContext(
        store=store,
        scan_queue=scan_queue,
        ca=ca,
        settings=settings,
        crawl_queue=crawl_queue,
        plugin_manager=plugin_manager,
        browse_queue=browse_queue,
        discovery_queue=discovery_queue,
        login_queue=login_queue,
        proxy_port=proxy_port,
        proxy_host=proxy_host,
        scan_config=scan_config,
        scan_queue_state=scan_queue_state,
        runner=runner,
        intercept_store=intercept_store,
    )

    # Copilot service owns conversational session state + the turn runner, and
    # exposes escalate_block as the coordinator's in-process escalation sink.
    # Wired onto session_intelligence so dast.ai reaches it via a plain callable,
    # never importing the dashboard layer.
    ctx.copilot = CopilotService(ctx)
    if store is not None and getattr(store, "session_intelligence", None) is not None:
        store.session_intelligence.escalation_sink = ctx.copilot.escalate_block

    # No /docs or /redoc: they run a script from a CDN on the origin that holds the history.
    app = FastAPI(title="Frieren DAST-AI Proxy Dashboard", docs_url=None, redoc_url=None, openapi_url=None)
    # Loopback-Host + same-Origin guard: the dashboard has no login, so this is what
    # stops a website in the operator's browser from driving it (CSRF, cross-site
    # WebSocket reads of captured traffic, DNS rebinding). See origin_guard.py.
    app.add_middleware(OriginGuardMiddleware)

    @app.on_event("startup")
    async def _startup() -> None:
        await prefetch_ai_status(ctx)
        # Recurring autonomous runs — only in a real proxy process
        # (runner set), never in tests/embedded apps; DAST_SCHEDULER=0 opts out.
        import os as _os
        if runner is not None and _os.environ.get("DAST_SCHEDULER", "1") != "0":
            from dast.proxy.scheduler import (
                RunScheduler, ScheduleBook, copilot_is_running, copilot_launcher,
            )
            _sched = RunScheduler(ScheduleBook(), copilot_launcher(ctx.copilot),
                                  copilot_is_running(ctx.copilot))
            ctx.scheduler_task = asyncio.create_task(_sched.loop())

    @app.get("/", response_class=HTMLResponse)
    async def ui():
        return HTMLResponse(
            _versioned_index_html(),
            headers={"Cache-Control": _UI_CACHE_CONTROL},
        )

    # Serve the UI's static assets (styles.css, js/*.js) referenced by index.html.
    # Mounted at /ui so it never collides with "/" or the /api/* routers.
    app.mount("/ui", _RevalidatingStaticFiles(directory=str(_UI_PATH.parent)), name="ui")

    store.add_listener(ctx.broadcast)

    # Wire intercept broadcast so the store can push queue updates to WebSocket clients
    # without knowing about the HTTP layer (avoids circular import).
    if intercept_store is not None:
        from dast.proxy.api.intercept_routes import _broadcast_queue as _ic_broadcast
        async def _ic_on_change():
            await _ic_broadcast(ctx)
        intercept_store.set_broadcast_callback(_ic_on_change)

    app.include_router(proxy_router(ctx))
    app.include_router(settings_router(ctx))
    app.include_router(ai_router(ctx))
    app.include_router(session_router(ctx))
    app.include_router(browser_router(ctx))
    app.include_router(findings_router(ctx))
    app.include_router(repeater_router(ctx))
    app.include_router(intruder_router(ctx))
    app.include_router(status_router(ctx))
    from dast.proxy.api.oauth_client_routes import make_router as _oauth_clients_router
    app.include_router(_oauth_clients_router(ctx))
    app.include_router(code_router(ctx))
    app.include_router(intercept_router(ctx))
    app.include_router(graphql_router(ctx))
    app.include_router(interactions_router(ctx))
    app.include_router(responder_router(ctx))
    app.include_router(fedramp_router(ctx))
    app.include_router(jwt_router(ctx))
    app.include_router(websocket_router(ctx))
    app.include_router(token_inventory_router(ctx))
    app.include_router(profiles_router(ctx))
    app.include_router(login_flow_router(ctx))
    app.include_router(session_state_router(ctx))
    app.include_router(login_adaptive_router(ctx))
    app.include_router(mcp_approval_router(ctx))
    app.include_router(copilot_router(ctx))
    from dast.proxy.api.schedule_routes import make_router as schedule_router
    app.include_router(schedule_router(ctx))

    return app
