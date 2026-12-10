"""
Browser and crawler routes: /api/browse/*, /api/crawl/*, /api/plugins/*.
"""

from __future__ import annotations

import asyncio

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from dast.proxy.api.context import DashboardContext


def make_router(ctx: DashboardContext) -> APIRouter:
    router = APIRouter()
    store = ctx.store
    crawl_queue = ctx.crawl_queue
    browse_queue = ctx.browse_queue
    discovery_queue = ctx.discovery_queue
    plugin_manager = ctx.plugin_manager
    settings = ctx.settings

    @router.post("/api/crawl")
    async def start_crawl(body: dict):
        if not crawl_queue:
            return JSONResponse({"error": "crawl not available"}, status_code=503)
        url = body.get("url", "").strip()
        if not url:
            return JSONResponse({"error": "url required"}, status_code=400)
        # Same gate as /api/discovery: the crawler clicks through the app, so it
        # must never be started against an out-of-scope host.
        if settings is not None and not settings.is_in_scope(url):
            return JSONResponse(
                {"error": "url is out of scope — add it to the Target scope first"},
                status_code=400,
            )

        async def log_cb(msg: str) -> None:
            await ctx.broadcast_crawl_log(msg)

        await crawl_queue.put({
            "url": url,
            "headless": body.get("headless", True),
            "max_clicks": body.get("max_clicks", 200),
            "extra_seeds": body.get("extra_seeds"),
            "log_cb": log_cb,
        })
        return {"ok": True}

    @router.post("/api/crawl/stop")
    async def stop_crawl():
        if crawl_queue:
            await crawl_queue.put({"action": "stop"})
        return {"ok": True}

    @router.post("/api/discovery")
    async def start_discovery(body: dict):
        """Start content discovery (forced browsing) against an in-scope URL."""
        if not discovery_queue:
            return JSONResponse({"error": "discovery not available"}, status_code=503)
        url = (body.get("url") or "").strip()
        if not url:
            return JSONResponse({"error": "url required"}, status_code=400)
        # HARD SAFETY GATE: never run discovery against an out-of-scope host.
        if settings is not None and not settings.is_in_scope(url):
            return JSONResponse(
                {"error": "url is out of scope — add it to the Target scope first"},
                status_code=400,
            )

        async def log_cb(msg: str) -> None:
            await ctx.broadcast_crawl_log(msg)

        await discovery_queue.put({
            "url": url,
            "headers": body.get("headers") or {},
            "dirs": bool(body.get("dirs", True)),
            "files": bool(body.get("files", True)),
            "graphql": bool(body.get("graphql", True)),
            "log_cb": log_cb,
        })
        return {"ok": True}

    @router.post("/api/discovery/stop")
    async def stop_discovery():
        if discovery_queue:
            await discovery_queue.put({"action": "stop"})
        return {"ok": True}

    # NOTE: hidden-parameter mining is no longer a manual UI action. It now runs
    # automatically as part of a scan: deterministically on the AI-off scan path
    # (see ProxyRunner._mine_params_for_entry) and, with AI on, when the LLM
    # planner decides an endpoint warrants it (Coordinator._run_param_mining_pass).

    @router.get("/api/crawl/cookie-status")
    async def crawl_cookie_status():
        # Mirror the crawler's own cookie source (shared jar + named sessions) so
        # the UI's "log in first" nudge matches what the crawl will actually use.
        cookies = store.get_crawl_cookies()
        return {"cookie_count": len(cookies)}

    @router.post("/api/sessions/browser")
    async def open_named_browser(body: dict):
        """Open an isolated named browser session for multi-user testing."""
        if not browse_queue:
            return JSONResponse({"error": "browse not available"}, status_code=503)
        name = (body.get("name") or "").strip()
        role = (body.get("role") or "user").strip()
        if not name:
            return JSONResponse({"error": "name required"}, status_code=400)
        result: dict = {}
        done = asyncio.Event()

        def result_cb(ok: bool, error: str, session_id: str) -> None:
            result.update({"ok": ok, "error": error, "session_id": session_id})
            done.set()

        await browse_queue.put({
            "action": "start_named",
            "name": name,
            "role": role,
            "url": body.get("url"),
            "result_cb": result_cb,
        })
        try:
            await asyncio.wait_for(done.wait(), timeout=15)
        except asyncio.TimeoutError:
            return JSONResponse({"error": "browser failed to open"}, status_code=500)
        if not result.get("ok"):
            return JSONResponse({"error": result.get("error", "unknown")}, status_code=400)
        return {"ok": True, "session_id": result["session_id"], "name": name}

    @router.post("/api/sessions/browser/{name}/save")
    async def save_named_browser_session(name: str, body: dict):
        """Capture cookies from the named browser context and persist as a named session."""
        if not browse_queue:
            return JSONResponse({"error": "browse not available"}, status_code=503)
        role = (body.get("role") or "user").strip()
        result: dict = {}
        done = asyncio.Event()

        def result_cb(ok: bool, error: str, cookie_count: int) -> None:
            result.update({"ok": ok, "error": error, "cookie_count": cookie_count})
            done.set()

        await browse_queue.put({
            "action": "save_named",
            "name": name,
            "role": role,
            "result_cb": result_cb,
        })
        try:
            await asyncio.wait_for(done.wait(), timeout=10)
        except asyncio.TimeoutError:
            return JSONResponse({"error": "timeout saving session"}, status_code=500)
        if not result.get("ok"):
            return JSONResponse({"error": result.get("error", "unknown")}, status_code=400)
        return {"ok": True, "name": name, "cookie_count": result["cookie_count"]}

    @router.post("/api/sessions/browser/{name}/stop")
    async def stop_named_browser_session(name: str):
        """Close the named browser window (does not delete the saved session)."""
        if not browse_queue:
            return JSONResponse({"error": "browse not available"}, status_code=503)
        done = asyncio.Event()
        await browse_queue.put({"action": "stop_named", "name": name,
                                "result_cb": lambda *_: done.set()})
        await asyncio.wait_for(done.wait(), timeout=10)
        return {"ok": True}

    @router.get("/api/sessions/browser")
    async def list_named_browsers():
        """List currently open named browser sessions."""
        if not browse_queue:
            return []
        result: dict = {}
        done = asyncio.Event()

        def result_cb(r: list) -> None:
            result["data"] = r
            done.set()

        await browse_queue.put({"action": "list_named", "result_cb": result_cb})
        try:
            await asyncio.wait_for(done.wait(), timeout=5)
        except asyncio.TimeoutError:
            return []
        return result.get("data", [])

    @router.post("/api/sessions/credentials")
    async def login_with_credentials(body: dict):
        """Headless login: fill credentials, capture cookies, save as named session."""
        if not browse_queue:
            return JSONResponse({"error": "browse not available"}, status_code=503)
        name = (body.get("name") or "").strip()
        role = (body.get("role") or "user").strip()
        login_url = (body.get("login_url") or "").strip()
        username = (body.get("username") or "").strip()
        password = (body.get("password") or "").strip()
        if not name:
            return JSONResponse({"error": "name required"}, status_code=400)
        if not login_url or not username or not password:
            return JSONResponse({"error": "login_url, username and password required"}, status_code=400)

        result: dict = {}
        done = asyncio.Event()

        def result_cb(ok: bool, error: str, cookie_count: int) -> None:
            result.update({"ok": ok, "error": error, "cookie_count": cookie_count})
            done.set()

        await browse_queue.put({
            "action": "credentials",
            "name": name,
            "role": role,
            "login_url": login_url,
            "username": username,
            "password": password,
            "username_selector": body.get("username_selector", ""),
            "password_selector": body.get("password_selector", ""),
            "submit_selector": body.get("submit_selector", ""),
            "result_cb": result_cb,
        })
        try:
            await asyncio.wait_for(done.wait(), timeout=45)
        except asyncio.TimeoutError:
            return JSONResponse({"error": "login timed out"}, status_code=500)
        if not result.get("ok"):
            return JSONResponse({"error": result.get("error", "login failed")}, status_code=400)
        return {"ok": True, "name": name, "cookie_count": result["cookie_count"]}

    @router.get("/api/named-sessions")
    async def list_named_sessions():
        return [
            {
                "name": s.name,
                "role": s.role,
                "cookie_count": len(s.cookies) if s.cookies else 0,
                "created_at": s.created_at,
            }
            for s in store.get_named_sessions()
        ]

    @router.post("/api/named-sessions")
    async def create_named_session(body: dict):
        """Register a named session (multi-account) from cookies/headers the
        operator already has — no browser needed.

        Body: {name, role?, domain?, cookies?: {name: value} | [playwright cookie
        dicts], auth_headers?: {header: value}, replace?: bool}. A {name: value}
        cookie map needs ``domain`` (the host the cookies belong to)."""
        if not isinstance(body, dict):
            return JSONResponse({"error": "body must be an object"}, status_code=400)
        unknown = sorted(set(body) - {"name", "role", "domain", "cookies", "auth_headers", "replace"})
        if unknown:
            return JSONResponse({"error": f"unexpected field(s): {', '.join(unknown)}"}, status_code=400)
        name = str(body.get("name") or "").strip()
        if not name:
            return JSONResponse({"error": "name required"}, status_code=400)
        role = str(body.get("role") or "user").strip()
        raw_cookies = body.get("cookies") or {}
        auth_headers = body.get("auth_headers") or {}
        if not isinstance(auth_headers, dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in auth_headers.items()):
            return JSONResponse({"error": "auth_headers must be a {header: value} object"}, status_code=400)
        domain = str(body.get("domain") or "").strip().lstrip(".").lower()
        if isinstance(raw_cookies, dict):
            if raw_cookies and not domain:
                return JSONResponse({"error": "domain required with a {name: value} cookie map"},
                                    status_code=400)
            cookies = [{"name": str(k), "value": str(v), "domain": domain, "path": "/"}
                       for k, v in raw_cookies.items()]
        elif isinstance(raw_cookies, list) and all(isinstance(c, dict) for c in raw_cookies):
            cookies = [dict(c, domain=(c.get("domain") or domain)) for c in raw_cookies]
            if any(not c.get("domain") for c in cookies):
                return JSONResponse({"error": "every cookie needs a domain"}, status_code=400)
        else:
            return JSONResponse({"error": "cookies must be an object or a list"}, status_code=400)
        if not cookies and not auth_headers:
            return JSONResponse({"error": "provide cookies and/or auth_headers"}, status_code=400)
        exists = any(s.name == name for s in store.get_named_sessions())
        if exists and not body.get("replace"):
            return JSONResponse({"error": f"session {name!r} exists (pass replace: true)"},
                                status_code=409)
        session = store.save_named_session_from_playwright(name, role, cookies, auth_headers)
        return {"ok": True, "name": session.name, "role": session.role,
                "cookie_count": len(session.cookies), "auth_headers": sorted(session.auth_headers)}

    @router.get("/api/named-sessions/diff")
    async def diff_named_sessions(a: str, b: str):
        """Structural diff of two named sessions: which cookies and
        auth headers carry the identity, which JWT claims differ — names and
        claim keys only, never values."""
        from dast.session.session_diff import diff_sessions
        by_name = {s.name: s for s in store.get_named_sessions()}
        missing = [n for n in (a, b) if n not in by_name]
        if missing:
            return JSONResponse({"error": f"unknown session(s): {', '.join(missing)}"}, status_code=404)
        return diff_sessions(by_name[a], by_name[b]).to_dict()

    @router.delete("/api/named-sessions/{name}")
    async def delete_named_session(name: str):
        ok = store.delete_named_session(name)
        if not ok:
            return JSONResponse({"error": "session not found"}, status_code=404)
        return {"ok": True}

    @router.post("/api/browse/start")
    async def browse_start(body: dict):
        if not browse_queue:
            return JSONResponse({"error": "browse not available"}, status_code=503)
        result: dict = {}
        done = asyncio.Event()

        def result_cb(session_id: str) -> None:
            result["session_id"] = session_id
            done.set()

        await browse_queue.put({"action": "start", "url": body.get("url"), "result_cb": result_cb})
        try:
            await asyncio.wait_for(done.wait(), timeout=15)
        except asyncio.TimeoutError:
            return JSONResponse({"error": "browser failed to open"}, status_code=500)
        return result

    @router.post("/api/browse/navigate")
    async def browse_navigate(body: dict):
        """Navigate the active browse session to a new URL."""
        if not browse_queue:
            return JSONResponse({"error": "browse not available"}, status_code=503)
        url = (body.get("url") or "").strip()
        if not url:
            return JSONResponse({"error": "url required"}, status_code=400)
        result: dict = {}
        done = asyncio.Event()

        def result_cb(r: dict) -> None:
            result.update(r)
            done.set()

        await browse_queue.put({
            "action": "navigate",
            "url": url,
            "name": body.get("name"),
            "result_cb": result_cb,
        })
        try:
            await asyncio.wait_for(done.wait(), timeout=35)
        except asyncio.TimeoutError:
            return JSONResponse({"error": "navigate timed out"}, status_code=500)
        if not result.get("ok"):
            return JSONResponse({"error": result.get("error", "unknown")}, status_code=400)
        return result

    @router.post("/api/browse/refresh")
    async def browse_refresh(body: dict = None):
        """Reload the current page in the active browse session."""
        if not browse_queue:
            return JSONResponse({"error": "browse not available"}, status_code=503)
        body = body or {}
        result: dict = {}
        done = asyncio.Event()

        def result_cb(r: dict) -> None:
            result.update(r)
            done.set()

        await browse_queue.put({
            "action": "refresh",
            "name": body.get("name"),
            "result_cb": result_cb,
        })
        try:
            await asyncio.wait_for(done.wait(), timeout=35)
        except asyncio.TimeoutError:
            return JSONResponse({"error": "refresh timed out"}, status_code=500)
        if not result.get("ok"):
            return JSONResponse({"error": result.get("error", "unknown")}, status_code=400)
        return result

    @router.post("/api/browse/stop")
    async def browse_stop():
        if browse_queue:
            await browse_queue.put({"action": "stop"})
        return {"ok": True}

    @router.get("/api/plugins")
    async def get_plugins():
        if plugin_manager is None:
            return []
        return plugin_manager.list_plugins()

    @router.patch("/api/plugins/{name}")
    async def patch_plugin(name: str, body: dict):
        if plugin_manager is None:
            return JSONResponse({"error": "plugin manager not available"}, status_code=503)
        ok = plugin_manager.set_enabled(name, bool(body.get("enabled", True)))
        if not ok:
            return JSONResponse({"error": "plugin not found"}, status_code=404)
        return {"ok": True}

    return router
