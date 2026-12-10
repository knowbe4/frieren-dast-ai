"""
Recurring autonomous runs: list / add / remove / enable / run-now.

GET    /api/schedules
POST   /api/schedules                  {name, every_minutes, run: <autonomous body>, enabled?}
DELETE /api/schedules/{key}            (id or name)
POST   /api/schedules/{key}/enabled    {enabled: bool}
"""

from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from dast.proxy.api.context import DashboardContext
from dast.proxy.scheduler import ScheduleBook
from dast.utils.logger import get_logger

logger = get_logger(__name__)


def make_router(ctx: DashboardContext, book: ScheduleBook | None = None) -> APIRouter:
    router = APIRouter()
    schedules = book or ScheduleBook()

    @router.get("/api/schedules")
    async def list_schedules():
        return {"schedules": schedules.listing()}

    @router.post("/api/schedules")
    async def add_schedule(body: dict):
        if not isinstance(body, dict):
            return JSONResponse({"error": "body must be an object"}, status_code=400)
        unknown = sorted(set(body) - {"name", "every_minutes", "run", "enabled"})
        if unknown:
            return JSONResponse({"error": f"unexpected field(s): {', '.join(unknown)}"}, status_code=400)
        run = body.get("run")
        if not isinstance(run, dict):
            return JSONResponse({"error": "run must be an autonomous-run object"}, status_code=400)
        name = str(body.get("name") or "")
        every = body.get("every_minutes") or 0
        # Deliberate, controlled validation messages (never a raw exception string,
        # which could echo internal detail — CodeQL py/stack-trace-exposure).
        problem = schedules.validate(name, every, run)
        if problem:
            return JSONResponse({"error": problem}, status_code=400)
        try:
            sched = schedules.add(name, int(every), run, enabled=bool(body.get("enabled", True)))
        except (TypeError, ValueError) as exc:
            logger.warning("schedule add failed", error=str(exc))
            return JSONResponse({"error": "schedule could not be added"}, status_code=400)
        return {"schedule": sched}

    @router.delete("/api/schedules/{key}")
    async def remove_schedule(key: str):
        if not schedules.remove(key):
            return JSONResponse({"error": "not found"}, status_code=404)
        return {"ok": True}

    @router.post("/api/schedules/{key}/enabled")
    async def enable_schedule(key: str, body: dict):
        if not schedules.set_enabled(key, bool((body or {}).get("enabled", True))):
            return JSONResponse({"error": "not found"}, status_code=404)
        return {"ok": True}

    return router
