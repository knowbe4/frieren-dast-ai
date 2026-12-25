"""
Exploration Copilot routes — the conversational exploration surface.

Drives a *dialogue* (``dast/ai/copilot/session.py``): the operator sends a
message, the copilot runs tools and replies, and the thread continues. Mid-turn it
pauses on two human walls — an out-of-scope host (approve) and an auth wall/captcha
(browser handoff).

Session state and the turn runner live in ``CopilotService`` (``ctx.copilot``) so
the scanner can escalate a WAF-disabled attack type into a live conversation
in-process. These routes are a thin HTTP adapter over that service.

  POST /api/copilot/message              — send an operator message; returns session_id
  POST /api/copilot/explore-hypothesis   — open a conversation from an app-context hypothesis
  POST /api/copilot/autonomous           — start a fully autonomous orchestrator run
  POST /api/copilot/autonomous/{sid}/stop|pause|resume — control an autonomous run
  GET  /api/copilot/sessions             — list recent sessions
  GET  /api/copilot/session/{sid}        — full transcript + messages + pause + reply
  POST /api/copilot/resume/{sid}         — answer a pause (approve/auth/guidance)
  POST /api/copilot/open-browser/{sid}   — open a browser for the auth pause
  POST /api/copilot/cancel/{sid}         — cancel the running turn
  WS   /ws/copilot                       — stream step/observation/pause/reply events
"""

from __future__ import annotations

import asyncio
from typing import Optional, Tuple

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse

from dast.proxy.api.context import DashboardContext
from dast.utils.logger import get_logger

logger = get_logger(__name__)

_MAX_MESSAGE_CHARS = 20_000

# Known body keys for the autonomous + validate-batch endpoints. An unrecognized
# key (e.g. a mistyped "profile" instead of "profile_slug") must fail loudly, not
# be silently dropped — a dropped profile_slug launches an UNAUTHENTICATED run.
_AUTONOMOUS_KEYS = frozenset({
    "objective", "focus_hosts", "budget", "profile_slug", "profile",
    "auto_ai_mode", "session_safe", "read_only", "mode", "submit_forms",
    "validation_only",
})
_VALIDATE_BATCH_KEYS = frozenset({"items", "max_concurrency"})
_VALIDATE_ITEM_KEYS = frozenset({
    "objective", "focus_hosts", "profile_slug", "profile", "budget",
})


def _unknown_keys(body: dict, allowed: frozenset) -> list:
    """Return body keys not in *allowed*, sorted (empty when all are known)."""
    return sorted(key for key in body if key not in allowed)


def _resolve_profile_slug(body: dict) -> Optional[str]:
    """Read profile_slug, accepting 'profile' as an alias (common misspelling)."""
    value = (body.get("profile_slug") or body.get("profile") or "").strip()
    return value or None


def parse_autonomous_body(body: dict) -> Tuple[Optional[dict], Optional[str]]:
    """Validate an autonomous-run body. Returns (run_autonomous kwargs, None) or
    (None, error). Shared by POST /api/copilot/autonomous and the run scheduler
    so a scheduled run can never carry a body the API would refuse."""
    if not isinstance(body, dict):
        return None, "body must be an object"
    unknown = _unknown_keys(body, _AUTONOMOUS_KEYS)
    if unknown:
        return None, (f"unexpected field(s): {', '.join(unknown)} "
                      f"(use 'profile_slug' for the login profile)")
    objective = (body.get("objective") or "").strip()
    if not objective:
        return None, "objective required"
    if len(objective) > _MAX_MESSAGE_CHARS:
        return None, f"objective too large (max {_MAX_MESSAGE_CHARS} chars)"
    focus_hosts = body.get("focus_hosts")
    if focus_hosts is not None and not isinstance(focus_hosts, list):
        return None, "focus_hosts must be a list"
    budget = body.get("budget")
    if budget is not None and not isinstance(budget, dict):
        return None, "budget must be an object"
    mode = (body.get("mode") or "bounded").strip().lower()
    if mode not in ("bounded", "complete"):
        return None, "mode must be 'bounded' or 'complete'"
    return {
        "objective": objective,
        "focus_hosts": focus_hosts,
        "profile_slug": _resolve_profile_slug(body),
        "budget": budget,
        "auto_ai_mode": bool(body.get("auto_ai_mode", True)),
        "session_safe": bool(body.get("session_safe", False)),
        "read_only": bool(body.get("read_only", False)),
        "mode": mode,
        "submit_forms": bool(body.get("submit_forms", False)),
        "validation_only": bool(body.get("validation_only", False)),
    }, None


def _collect_jar_cookies(ctx: DashboardContext, pause: dict) -> dict:
    """Collect the proxy jar's session cookies for a paused auth wall's host.

    The operator logs in through the browser opened for the pause; every
    Set-Cookie on that traffic is ingested into the shared proxy jar. Return
    them as a ``{name: value}`` map for the handoff (sanitised by the caller)."""
    store = getattr(ctx, "store", None)
    if store is None:
        return {}
    payload = pause.get("payload") or {}
    host = str(payload.get("host") or "").strip().lower()
    if not host:
        from urllib.parse import urlparse
        host = (urlparse(str(payload.get("url") or "")).hostname or "").lower()
    if not host:
        return {}
    try:
        cookies = store.get_cookies_for_host(host)
    except Exception as exc:
        logger.warning("could not read proxy jar cookies", host=host, error=str(exc))
        return {}
    result: dict = {}
    for cookie in cookies or []:
        name = cookie.get("name")
        value = cookie.get("value")
        if name and value is not None:
            result[name] = value
    return result


def make_router(ctx: DashboardContext) -> APIRouter:
    router = APIRouter()
    service = ctx.copilot

    @router.post("/api/copilot/message")
    async def message(body: dict):
        text = (body.get("message") or "").strip()
        if not text:
            return JSONResponse({"error": "message required"}, status_code=400)
        if len(text) > _MAX_MESSAGE_CHARS:
            return JSONResponse(
                {"error": f"message too large (max {_MAX_MESSAGE_CHARS} chars)"},
                status_code=400,
            )

        sid = (body.get("session_id") or "").strip()
        if sid and not service.has(sid):
            return JSONResponse({"error": "session not found"}, status_code=404)
        if not sid:
            # Optional per-profile binding: scope the run to the profile's host(s) and arm its
            # opt-in refusal downgrade. Validate the slug up front so a typo fails loudly.
            profile_slug = (body.get("profile_slug") or "").strip() or None
            if profile_slug:
                from dast.profiles.store import load_profile
                if load_profile(profile_slug) is None:
                    return JSONResponse({"error": f"login profile '{profile_slug}' not found"},
                                        status_code=404)
            sid = service.new_session(profile_slug=profile_slug)

        session = service.get(sid)
        running = session.get("_task")
        if running and not running.done():
            return JSONResponse({"error": "a turn is already in progress"}, status_code=409)

        service.start_turn(sid, text)
        return {"session_id": sid, "status": "running"}

    @router.post("/api/copilot/explore-hypothesis")
    async def explore_hypothesis(body: dict):
        """Open (or reuse) a conversation to investigate an app-context
        vulnerability hypothesis. Body: {host, attack_type, endpoint,
        parameter?, rationale?}."""
        host = (body.get("host") or "").strip()
        attack_type = (body.get("attack_type") or "").strip()
        endpoint = (body.get("endpoint") or "").strip()
        if not host or not attack_type or not endpoint:
            return JSONResponse(
                {"error": "host, attack_type and endpoint are required"},
                status_code=400,
            )
        parameter = (body.get("parameter") or "").strip()
        rationale = (body.get("rationale") or "").strip()[:2000]
        sid = service.explore_hypothesis(host, attack_type, endpoint, parameter, rationale)
        if sid is None:
            return JSONResponse({"error": "could not start exploration"}, status_code=503)
        return {"session_id": sid, "status": "running"}

    @router.get("/api/ui-routes")
    async def ui_routes():
        """Discovered SPA routes (frontier + visited) from the SpaExplorer, so the
        operator can watch a complete run map the app."""
        store = getattr(ctx, "store", None)
        if store is None or getattr(store, "ui_route_graph", None) is None:
            return {"stats": {}, "routes": []}
        graph = store.ui_route_graph
        return {"stats": graph.stats(), "routes": graph.to_list()}

    @router.post("/api/copilot/autonomous")
    async def autonomous(body: dict):
        """Start a fully autonomous orchestrator run.

        Body: {objective (required), focus_hosts?: [str], profile_slug?: str,
        auto_ai_mode?: bool (default true), session_safe?: bool (default false),
        budget?: {max_tool_calls, max_wall_clock_seconds, max_stuck_turns,
        allow_scope_escalation}}. Missing budget fields fall back to the defaults.
        session_safe skips the ambient auto-scan and caps crawl volume for targets
        with strict/single-concurrent session management. read_only (production
        targets) sends only GET/HEAD/OPTIONS, refuses probe/attack tools and keeps
        the crawler off action buttons; it also pauses AI mode for the run.
        validation_only (default false) focuses the run on confirming ONE finding:
        it forces bounded mode and skips all breadth (no auto GraphQL sweep, no
        evidence auto-route, no exhaustive recon) so only the finding's endpoint is
        tested.
        """
        kwargs, error = parse_autonomous_body(body)
        if error:
            return JSONResponse({"error": error}, status_code=400)
        objective = kwargs.pop("objective")
        try:
            sid = service.run_autonomous(objective, **kwargs)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        except RuntimeError:
            return JSONResponse({"error": "could not start autonomous run"}, status_code=503)
        return {"session_id": sid, "status": "running"}

    @router.post("/api/copilot/validate-batch")
    async def validate_batch(body: dict):
        """Launch one focused finding-validation run per item, in parallel.

        Body: {items: [{objective (required), focus_hosts?: [str], profile_slug?: str,
        budget?: {...}}], max_concurrency?: int}. Every run is forced validation_only +
        session_safe so they test only their finding and can run concurrently with
        per-session browser/cookie isolation. Returns the launched session ids + errors.
        """
        if not isinstance(body, dict):
            return JSONResponse({"error": "body must be an object"}, status_code=400)
        unknown = _unknown_keys(body, _VALIDATE_BATCH_KEYS)
        if unknown:
            return JSONResponse(
                {"error": f"unexpected field(s): {', '.join(unknown)}"}, status_code=400)
        items = body.get("items")
        if not isinstance(items, list) or not items:
            return JSONResponse({"error": "items (non-empty list) required"}, status_code=400)
        # Validate each item's keys and normalize the 'profile' alias so a mistyped
        # key fails loudly instead of launching an unauthenticated validation run.
        normalized_items = []
        for index, item in enumerate(items):
            if not isinstance(item, dict):
                return JSONResponse(
                    {"error": f"items[{index}] must be an object"}, status_code=400)
            item_unknown = _unknown_keys(item, _VALIDATE_ITEM_KEYS)
            if item_unknown:
                return JSONResponse(
                    {"error": f"items[{index}] unexpected field(s): {', '.join(item_unknown)} "
                              f"(use 'profile_slug' for the login profile)"},
                    status_code=400,
                )
            normalized = {k: v for k, v in item.items() if k != "profile"}
            normalized["profile_slug"] = _resolve_profile_slug(item)
            normalized_items.append(normalized)
        items = normalized_items
        try:
            max_concurrency = int(body.get("max_concurrency", 3))
        except (TypeError, ValueError):
            max_concurrency = 3
        try:
            result = service.run_validation_batch(items, max_concurrency=max_concurrency)
        except RuntimeError:
            return JSONResponse({"error": "could not start validation batch"}, status_code=503)
        return result

    @router.post("/api/copilot/autonomous/{sid}/stop")
    async def autonomous_stop(sid: str):
        if not service.stop_autonomous(sid):
            return JSONResponse({"error": "no autonomous run for this session"},
                                status_code=404)
        return {"ok": True}

    @router.post("/api/copilot/autonomous/{sid}/pause")
    async def autonomous_pause(sid: str):
        if not service.pause_autonomous(sid):
            return JSONResponse({"error": "no autonomous run for this session"},
                                status_code=404)
        return {"ok": True}

    @router.post("/api/copilot/autonomous/{sid}/resume")
    async def autonomous_resume(sid: str):
        if not service.resume_autonomous(sid):
            return JSONResponse({"error": "no autonomous run for this session"},
                                status_code=404)
        return {"ok": True}

    @router.get("/api/copilot/sessions")
    async def list_sessions():
        return service.list_summaries()

    @router.get("/api/copilot/session/{sid}")
    async def get_session(sid: str):
        if not service.has(sid):
            return JSONResponse({"error": "session not found"}, status_code=404)
        return service.session_dict(sid)

    @router.post("/api/copilot/session/{sid}/continue")
    async def continue_session(sid: str):
        """Continue a session across a process restart (6-A-1).

        Autonomous sessions are re-driven with their original objective,
        config, mission todolist and counters; interactive sessions are marked
        idle so the next POST /api/copilot/message continues the conversation
        with full history. Sessions restored from ~/.dast-ai snapshots at boot
        appear in GET /api/copilot/sessions as status 'interrupted'.
        """
        if not service.has(sid):
            return JSONResponse({"error": "session not found"}, status_code=404)
        try:
            return service.resume_session(sid)
        except Exception as exc:  # noqa: BLE001
            return JSONResponse({"ok": False, "error": str(exc)[:200]}, status_code=500)

    @router.post("/api/copilot/resume/{sid}")
    async def resume(sid: str, body: dict):
        """Answer the current pause. Body: {kind, value}.

        approve  -> value.decision in allow_once|always_host|deny
        auth     -> value.cookies {name: value}
        guidance -> value.action in continue|pause|abort, value.answer (free text)
                    — answers a need_human escalation on an autonomous run and
                    resumes it.
        """
        session = service.get(sid)
        if session is None:
            return JSONResponse({"error": "session not found"}, status_code=404)
        pause = session.get("pause")
        if not pause:
            return JSONResponse({"error": "session is not paused"}, status_code=400)

        kind = str(body.get("kind", pause.get("kind", ""))).strip()
        value = body.get("value") or {}
        if not isinstance(value, dict):
            return JSONResponse({"error": "value must be an object"}, status_code=400)

        # The answer must match the pause actually in flight. Without this a
        # guidance answer could be posted against an approve/auth wall (or vice
        # versa) and get read with the wrong keys — e.g. resuming a scope gate as
        # "continue" with no decision. Reject the mismatch instead.
        actual_kind = str(pause.get("kind", "")).strip()
        if actual_kind and kind in ("approve", "auth", "guidance") and kind != actual_kind:
            return JSONResponse(
                {"error": f"session is paused on a {actual_kind} gate, not {kind or 'unknown'}"},
                status_code=409,
            )

        if kind == "approve":
            decision = str(value.get("decision", "deny")).strip().lower()
            if decision not in ("allow_once", "always_host", "deny"):
                return JSONResponse(
                    {"error": "decision must be allow_once|always_host|deny"},
                    status_code=400,
                )
            session["_pause_result"] = {"decision": decision}
        elif kind == "auth":
            from dast.triage.validator import _sanitise_cookies
            raw = value.get("cookies") or {}
            if not isinstance(raw, dict):
                return JSONResponse({"error": "cookies must be an object"}, status_code=400)
            # "Login done" handoff: the browser's Set-Cookie responses were ingested
            # into the shared proxy jar, not into the header-less UI entry list, so
            # the client cannot read them. When it asks us to source from the jar,
            # collect the session cookies server-side for the paused host.
            if value.get("from_jar") and not raw:
                raw = _collect_jar_cookies(ctx, pause)
                logger.info(
                    "Copilot auth resume collected cookies from proxy jar",
                    session_id=sid, cookie_count=len(raw),
                )
            session["_pause_result"] = {"cookies": _sanitise_cookies(raw)}
        elif kind == "guidance":
            action = str(value.get("action", "continue")).strip().lower()
            if action not in ("continue", "pause", "abort"):
                return JSONResponse(
                    {"error": "action must be continue|pause|abort"}, status_code=400)
            answer = str(value.get("answer", "")).strip()[:_MAX_MESSAGE_CHARS]
            session["_pause_result"] = {"answer": answer, "action": action}
        else:
            return JSONResponse(
                {"error": "kind must be approve|auth|guidance"}, status_code=400)

        event: asyncio.Event = session.get("_pause_event")
        if event:
            event.set()
        return {"ok": True}

    @router.post("/api/copilot/open-browser/{sid}")
    async def open_browser(sid: str):
        """Open a browser window so the operator can authenticate during an auth pause."""
        session = service.get(sid)
        if session is None:
            return JSONResponse({"error": "session not found"}, status_code=404)
        pause = session.get("pause") or {}
        if pause.get("kind") != "auth":
            return JSONResponse({"error": "session is not in an auth pause"}, status_code=400)

        target_url = (pause.get("payload") or {}).get("url", "")
        if not ctx.browse_queue:
            return JSONResponse({"error": "browse not available"}, status_code=503)
        from dast.proxy.api.browse_targets import is_openable_target_url
        if not is_openable_target_url(target_url):
            return JSONResponse({"error": "No valid http(s) URL to open"}, status_code=400)

        result: dict = {}
        done = asyncio.Event()

        def result_cb(session_id: str) -> None:
            result["session_id"] = session_id
            done.set()

        await ctx.browse_queue.put({"action": "start", "url": target_url, "result_cb": result_cb})
        try:
            await asyncio.wait_for(done.wait(), timeout=15)
        except asyncio.TimeoutError:
            return JSONResponse({"error": "browser failed to open"}, status_code=500)
        return {"ok": True, "session_id": result.get("session_id"), "target_url": target_url}

    @router.post("/api/copilot/refresh-session/{sid}")
    async def refresh_session(sid: str):
        """Re-read the proxy jar's current cookies for every host this session has
        touched and inject them into the copilot engine. Call this after the operator
        logs in via the browser to give the copilot a fresh authenticated session."""
        session = service.get(sid)
        if session is None:
            return JSONResponse({"error": "session not found"}, status_code=404)
        result = service.refresh_session(sid)
        if not result.get("ok"):
            return JSONResponse({"error": result.get("error", "refresh failed")}, status_code=500)
        return result

    @router.post("/api/copilot/cancel/{sid}")
    async def cancel(sid: str):
        session = service.get(sid)
        if session is None:
            return JSONResponse({"error": "session not found"}, status_code=404)
        task: Optional[asyncio.Task] = session.get("_task")
        if task and not task.done():
            task.cancel()
        session["status"] = "idle"
        return {"ok": True}

    @router.delete("/api/copilot/sessions")
    async def clear_sessions():
        """Remove every copilot conversation and its persisted snapshot, so the
        list does not fill back up with old runs after a restart."""
        return {"ok": True, "removed": service.remove_all_sessions()}

    @router.delete("/api/copilot/session/{sid}")
    async def delete_session(sid: str):
        """Cancel, close the browser, remove the session, and delete its snapshot
        so it does not reappear after a restart."""
        if not service.remove_session(sid):
            return JSONResponse({"error": "session not found"}, status_code=404)
        return {"ok": True, "session_id": sid}

    @router.websocket("/ws/copilot")
    async def copilot_ws(ws: WebSocket):
        await ws.accept()
        ctx.copilot_ws_clients.add(ws)
        # Re-push in-flight pauses so a late-connecting UI still sees them.
        for sid in service.list_summaries():
            session = service.get(sid["session_id"])
            pause = session.get("pause") if session else None
            if pause:
                try:
                    await ws.send_json({"type": "pause", "session_id": sid["session_id"], **pause})
                except Exception:
                    pass
        try:
            while True:
                await ws.receive_text()
        except (WebSocketDisconnect, Exception):
            pass
        finally:
            ctx.copilot_ws_clients.discard(ws)

    return router
