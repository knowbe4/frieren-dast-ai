"""
Responder routes — the backend the operator (or the copilot) impersonates by hand.

GET    /api/responder   — where it listens, what it answers, what the target asked and followed
POST   /api/responder   — start it if needed, and choose the answer from now on
DELETE /api/responder   — stop it

One server for the whole dashboard. The scan agents start their own for each probe, so a
scan never changes the answer chosen here. See ``dast/scanners/mock_upstream.py``.
"""

from __future__ import annotations

import asyncio
from typing import Dict, List, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from dast.proxy.api.context import DashboardContext
from dast.scanners.mock_upstream import MockUpstream, Plan, Step
from dast.utils.logger import get_logger

logger = get_logger(__name__)

_MAX_BODY_CHARS = 2000
_responder: Optional[MockUpstream] = None
_lock = asyncio.Lock()


class _StepIn(BaseModel):
    url: str
    after_requests: int = Field(0, ge=0)
    after_seconds: float = Field(0.0, ge=0)


class _PlanIn(BaseModel):
    url: str = ""           # empty: a fresh stage URL of this server
    redirect: bool = False
    fields: Dict[str, str] = {}
    body: Optional[str] = None
    content_type: str = "application/json"
    status: int = Field(200, ge=200, le=599)
    steps: List[_StepIn] = []


def _state(responder: MockUpstream) -> dict:
    plan = responder.plan
    return {
        "running": True,
        "authority": responder.authority,
        "url": responder.url,
        "answer_url": plan.url,
        "redirect": plan.redirect,
        "steps": [vars(step) for step in plan.steps],
        "requests": [{"method": r.method, "path": r.path, "headers": r.headers, "body": r.body[:_MAX_BODY_CHARS],
                      "at": r.at, "tls": r.tls} for r in responder.requests],
        "followed": [token for token, requests in responder.stages.items() if requests],
    }


async def stop_responder() -> None:
    """Close the operator's responder (also called when the dashboard stops)."""
    global _responder
    async with _lock:
        responder, _responder = _responder, None
        if responder is not None:
            await responder.stop()


def make_router(_ctx: DashboardContext) -> APIRouter:
    router = APIRouter()

    @router.get("/api/responder")
    async def get_responder() -> dict:
        return _state(_responder) if _responder is not None else {"running": False}

    @router.post("/api/responder")
    async def set_responder(plan: _PlanIn):
        global _responder
        async with _lock:
            started = _responder is None
            responder = _responder or MockUpstream()
            if started:
                try:
                    await responder.start()
                except OSError as exc:
                    return JSONResponse({"error": f"the responder could not listen: {exc}"}, status_code=503)
            stage = None
            url = plan.url.strip()
            if not url and plan.body is None:
                stage, url = responder.new_stage()
            try:
                responder.plan = Plan(url=url, redirect=plan.redirect, fields=plan.fields, body=plan.body,
                                      content_type=plan.content_type, status=plan.status,
                                      steps=tuple(Step(**step.model_dump()) for step in plan.steps))
            except ValueError as exc:
                if started:
                    await responder.stop()
                return JSONResponse({"error": str(exc)}, status_code=400)
            _responder = responder
            if started:
                logger.info("responder started", authority=responder.authority)
            return {**_state(responder), "stage": stage}

    @router.delete("/api/responder")
    async def delete_responder() -> dict:
        await stop_responder()
        return {"running": False}

    return router
