"""
Status and WebSocket routes: /api/status, /ws, /ws/crawl, startup event.
"""

from __future__ import annotations

import asyncio
import json
import uuid

from fastapi import APIRouter, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse

from dast.proxy.api.context import DashboardContext
from dast.utils.logger import get_logger

logger = get_logger(__name__)

# Unique identity of THIS proxy process, regenerated on every startup. The
# dashboard stamps every persisted session id with the boot id of the process
# that owned it, then only resumes auto-saving into that session when the boot
# id still matches. Two projects (or a restart) sharing the same
# 127.0.0.1:<port> origin also share that origin's localStorage; without this
# stamp the dashboard would silently resume a stale session left by a previous
# run and overwrite its file with the new run's traffic.
_BOOT_ID = uuid.uuid4().hex


def make_router(ctx: DashboardContext) -> APIRouter:
    router = APIRouter()

    @router.get("/api/boot-id")
    async def get_boot_id():
        """Identity of the running proxy process (see _BOOT_ID)."""
        return {"boot_id": _BOOT_ID}

    @router.get("/api/status")
    async def get_status():
        import time as _time
        if ctx.status_cache and (_time.monotonic() - ctx.status_cache_ts[0]) < 300:
            return ctx.status_cache.copy()

        try:
            import os
            import boto3
            from dast.config import settings as cfg
            from dast.ai import bedrock_client
            from dast.proxy.dashboard_server import _detect_aws_sso_profile

            ai_ok = False
            # The EFFECTIVE model, not the raw setting: under a non-Bedrock provider
            # a Bedrock ARN in settings is auto-healed to a catalogue model NAME, and
            # the badge must show what will actually be used (the ARN "labelled sonnet"
            # is exactly what hid the provider/model mismatch that broke the copilot).
            ai_model = bedrock_client.get_active_model()
            ai_error = None
            aws_identity = None

            # Probe the provider that actually serves LLM calls. Only the bedrock
            # provider authenticates via AWS — for anthropic/openai an STS probe
            # would always fail and wrongly report "offline" while the AI is fully
            # working (the exact bug where an AI-validated finding coexisted with
            # an "offline" badge on a non-Bedrock provider).
            provider = bedrock_client.get_active_provider()

            if provider == "bedrock":
                try:
                    profile  = os.environ.get("AWS_PROFILE") or cfg.aws_profile
                    region   = os.environ.get("AWS_REGION") or cfg.aws_region or "us-east-1"
                    key_id   = os.environ.get("AWS_ACCESS_KEY_ID") or cfg.aws_access_key_id
                    secret   = os.environ.get("AWS_SECRET_ACCESS_KEY") or cfg.aws_secret_access_key
                    token    = os.environ.get("AWS_SESSION_TOKEN") or cfg.aws_session_token

                    if not profile and not key_id:
                        profile = _detect_aws_sso_profile()

                    logger.debug("AI status check", provider=provider, profile=profile, region=region, has_key=bool(key_id))

                    if profile:
                        session = boto3.Session(profile_name=profile, region_name=region)
                    elif key_id and secret:
                        kw = {"aws_access_key_id": key_id, "aws_secret_access_key": secret, "region_name": region}
                        if token:
                            kw["aws_session_token"] = token
                        session = boto3.Session(**kw)
                    else:
                        session = boto3.Session(region_name=region)

                    loop = asyncio.get_running_loop()
                    identity = await loop.run_in_executor(
                        None,
                        lambda: session.client("sts", region_name=region).get_caller_identity()
                    )
                    aws_identity = identity.get("Arn", "").split("/")[-1]
                    ai_ok = True
                except Exception as e:
                    ai_error = str(e).split("\n")[0]
            else:
                # anthropic / openai — reachability is "is an API key configured".
                logger.debug("AI status check", provider=provider)
                ai_ok = bedrock_client.provider_api_key_present()
                if not ai_ok:
                    ai_error = f"No API key configured for provider '{provider}'"

            # Reconcile with the validator's own sticky availability flag. A real
            # provider failure (expired AWS token, provider error) trips
            # mark_ai_unavailable(); the probe above can still pass and is cached
            # for 5 min, so without this the status could read "connected" while
            # every AI validation is actually being refused. The status indicator
            # must never contradict what the validator will do.
            if not bedrock_client.is_ai_available():
                ai_ok = False
                if not ai_error:
                    ai_error = "AI marked unavailable (credentials expired mid-scan) — click Resume"

            result = {
                "ai_enabled": ai_ok,
                "ai_model": ai_model,
                "ai_model_label": cfg.ai_model_label,
                # True when LLM calls go to a local/self-hosted server (Ollama etc.),
                # so the UI can mark the connection as local.
                "ai_local": bedrock_client.is_local_provider(),
                "aws_identity": aws_identity,
                "ai_error": ai_error,
                # Actual proxy listen host/port. The runner may bump either port
                # via _find_free_port when the default is busy, so the UI must
                # read the effective value here instead of guessing from the URL.
                "proxy_host": ctx.proxy_host,
                "proxy_port": ctx.proxy_port,
                "attack_types": [
                    "xss", "sqli", "idor", "ssrf",
                    "open_redirect", "auth_bypass", "mass_assignment", "graphql_injection",
                ],
            }
            ctx.status_cache.clear()
            ctx.status_cache.update(result)
            ctx.status_cache_ts[0] = _time.monotonic()
            return result
        except Exception as e:
            logger.error("AI status endpoint error", error=str(e))
            return JSONResponse({"ai_enabled": False, "ai_error": str(e), "ai_model": None,
                                 "aws_identity": None, "proxy_host": ctx.proxy_host,
                                 "proxy_port": ctx.proxy_port, "attack_types": []}, status_code=200)

    @router.post("/api/ai/resume")
    async def resume_ai():
        """Re-test AWS credentials; on success, clear the unavailable flag and resume the scan queue."""
        import os
        import boto3
        from dast.proxy.dashboard_server import _detect_aws_sso_profile
        from dast.config import settings as cfg

        try:
            profile = os.environ.get("AWS_PROFILE") or cfg.aws_profile
            region  = os.environ.get("AWS_REGION") or cfg.aws_region or "us-east-1"
            key_id  = os.environ.get("AWS_ACCESS_KEY_ID") or cfg.aws_access_key_id
            secret  = os.environ.get("AWS_SECRET_ACCESS_KEY") or cfg.aws_secret_access_key
            token   = os.environ.get("AWS_SESSION_TOKEN") or cfg.aws_session_token

            if not profile and not key_id:
                profile = _detect_aws_sso_profile()

            if profile:
                session = boto3.Session(profile_name=profile, region_name=region)
            elif key_id and secret:
                kw = {"aws_access_key_id": key_id, "aws_secret_access_key": secret, "region_name": region}
                if token:
                    kw["aws_session_token"] = token
                session = boto3.Session(**kw)
            else:
                session = boto3.Session(region_name=region)

            loop = asyncio.get_running_loop()
            identity = await loop.run_in_executor(
                None,
                lambda: session.client("sts", region_name=region).get_caller_identity()
            )

            from dast.ai import bedrock_client as _bc
            _bc._reset_client()
            _bc.mark_ai_available()

            if ctx.scan_queue_state is not None:
                ctx.scan_queue_state.resume()

            ctx.status_cache.clear()
            ctx.status_cache_ts[0] = 0.0

            from dast.proxy.plugin_manager import log_event
            ident = identity.get("Arn", "").split("/")[-1]
            log_event("scan-worker", "info",
                      f"AI resumed — credentials valid ({ident})", source="agent")

            return {"ok": True, "identity": ident}

        except Exception as exc:
            return JSONResponse({"ok": False, "error": str(exc).split("\n")[0]}, status_code=200)

    @router.get("/api/ai/availability")
    async def ai_availability():
        from dast.ai import bedrock_client as _bc
        from dast.ai import provider_health as _ph
        paused = ctx.scan_queue_state.paused if ctx.scan_queue_state else False
        return {
            "available": _bc.is_ai_available(),
            "scan_queue_paused": paused,
            # Which provider is serving (failover may have promoted a fallback)
            # plus per-provider health/cooldown state, so the UI can show a
            # failover in progress without a separate polling endpoint.
            "provider": _bc.get_active_provider(),
            "failover_health": _ph.snapshot(),
        }

    @router.get("/api/ai/models")
    async def ai_models():
        """
        List models for the active provider, for the Settings dropdowns. Runs the
        (blocking) provider HTTP call in a thread so the event loop is not stalled.
        Never errors out: falls back to static presets with an ``error`` message.
        """
        import asyncio
        from dast.ai import bedrock_client as _bc
        return await asyncio.get_running_loop().run_in_executor(None, _bc.list_models)

    @router.post("/api/ai/test")
    async def ai_test(request: Request):
        """
        Test connection: ONE tiny completion against the current provider/model
        (optional ``{"tier": "active" | "fast" | "validation"}``). Returns
        ``{ok, provider, model, latency_ms, error_kind, status}`` — a classified
        failure, never exception text. An operator diagnostic: it bypasses the
        purpose toggles and the per-run LLM call budget, and never fails over.
        A test already running makes this return ``busy`` (HTTP 409) at once.
        """
        import functools
        from dast.ai import bedrock_client as _bc
        tier = "active"
        try:
            body = await request.json()
        except Exception:
            body = None  # an empty body tests the active tier
        if isinstance(body, dict) and body.get("tier"):
            tier = str(body["tier"]).strip().lower()
        if tier not in _bc.CONNECTION_TEST_TIERS:
            return JSONResponse(
                {"ok": False, "provider": _bc.get_active_provider(), "model": "",
                 "latency_ms": None, "error_kind": "bad_request", "status": None,
                 "error": "tier must be one of: " + ", ".join(_bc.CONNECTION_TEST_TIERS)},
                status_code=400)
        run = functools.partial(_bc.check_connection, tier)
        try:
            # The provider call has its own short timeout; this is a backstop
            # for a hung model-catalogue lookup during model resolution.
            result = await asyncio.wait_for(
                asyncio.get_running_loop().run_in_executor(None, run),
                timeout=_bc.CONNECTION_TEST_TIMEOUT_S + 10)
        except asyncio.TimeoutError:
            logger.warning("AI connection test timed out", tier=tier)
            result = {"ok": False, "provider": _bc.get_active_provider(), "model": "",
                      "latency_ms": None, "error_kind": "timeout", "status": None}
        if result.get("error_kind") == "busy":
            return JSONResponse(result, status_code=409)
        return result

    @router.get("/api/ai/usage")
    async def ai_usage():
        """LLM-call usage snapshot (round 3-F recorder): totals by outcome,
        per-purpose/per-model counts, recent attempts and response-cache stats."""
        from dast.ai import llm_recorder
        return llm_recorder.usage_snapshot()


    @router.get("/api/ai/context")
    async def ai_context():
        """Per-purpose prompt-size telemetry (4-F context telemetry): calls,
        prompt byte totals/averages and p50/p90 per purpose — what cost and
        safeguard investigations need per call type."""
        from dast.ai import llm_recorder
        return llm_recorder.context_summary()

    @router.post("/api/ai/usage/clear")
    async def ai_usage_clear():
        """Reset the in-memory usage counters/ring (the JSONL record is kept)."""
        from dast.ai import llm_recorder
        llm_recorder.clear()
        return {"ok": True}

    @router.get("/api/noise-status")
    async def noise_status():
        """Noise-governor state (3-G): active profile + per-host pacing counters,
        merged with the legacy adaptive rate-limit multipliers (which were
        tracked since before but never surfaced anywhere)."""
        from dast.scanners import active_checks as _ac
        from dast.scanners import noise_governor as _ng
        snap = _ng.snapshot()
        return {
            "profile": _ng.profile_name(),
            "user_agent_set": bool(_ng.user_agent()),
            "hosts": snap["hosts"],
            "total_sent": snap["total_sent"],
            "rate_limit_multipliers": _ac.get_rate_limit_state(),
        }

    @router.get("/api/coverage")
    async def coverage_status():
        """Coverage ledger (3-H): per-host outcome histogram, open follow-ups and
        reported findings — what was examined / ruled out / left open, so an
        absent finding is never read as a clean target."""
        from dast.coverage import ledger as _cov
        return _cov.snapshot()

    @router.get("/api/coverage/plan")
    async def coverage_plan(host: str = ""):
        """Every endpoint seen × the classes that apply to it: tested, open,
        untested or waived. Sends nothing to the target."""
        from dast.coverage.plan import build_plan
        in_scope = ctx.settings.is_in_scope if ctx.settings is not None else None
        return await asyncio.to_thread(build_plan, ctx.store, in_scope, host or None)

    @router.post("/api/coverage/waive")
    async def coverage_waive(body: dict):
        """Operator decision not to test a class on an endpoint (``undo`` reverts it)."""
        from dast.coverage import ledger as _cov
        fields = {k: str(body.get(k) or "") for k in ("method", "host", "path", "op", "risk_area")}
        if body.get("undo"):
            return {"ok": _cov.unwaive(**fields)}
        try:
            row = _cov.waive(**fields, reason=str(body.get("reason") or ""))
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        return {"ok": True, "entry": row.as_dict()}

    # MCP server liveness. The MCP process (`dast-ai mcp`) is separate from the
    # dashboard and drives it over HTTP, so the dashboard only knows the MCP
    # server is up if it posts a heartbeat. `_MCP_STALE_SECONDS` must exceed the
    # MCP heartbeat interval so a single missed post doesn't flap the badge.
    _MCP_STALE_SECONDS = 30.0

    @router.post("/api/mcp/heartbeat")
    async def mcp_heartbeat():
        """Called periodically by the running MCP server to signal it is alive."""
        import time as _t
        ctx.mcp_last_heartbeat[0] = _t.time()
        return {"ok": True}

    @router.get("/api/mcp/status")
    async def mcp_status():
        """UI badge source: is an MCP server currently connected to this instance?"""
        import time as _t
        last = ctx.mcp_last_heartbeat[0]
        age = _t.time() - last if last else None
        connected = last > 0 and age is not None and age < _MCP_STALE_SECONDS
        return {"connected": connected, "last_seen_seconds_ago": age}

    @router.websocket("/ws")
    async def websocket_endpoint(ws: WebSocket):
        await ws.accept()
        ctx.ws_clients.add(ws)
        try:
            for e in ctx.store.all_entries():
                await ws.send_text(json.dumps(e.to_dict()))
            # Keep the connection alive: receive client messages (including "ping"
            # heartbeats from the UI) with a timeout. When idle too long, send a
            # server-side ping frame so proxies/firewalls don't kill the connection.
            while True:
                try:
                    msg = await asyncio.wait_for(ws.receive_text(), timeout=30.0)
                    # Client sent "ping" — reply with "pong" to confirm aliveness
                    if msg == "ping":
                        await ws.send_text("pong")
                except asyncio.TimeoutError:
                    # No message in 30s — send a keepalive ping from server side
                    try:
                        await ws.send_text(json.dumps({"type": "keepalive"}))
                    except Exception:
                        break  # connection is dead
        except (WebSocketDisconnect, Exception):
            pass
        finally:
            ctx.ws_clients.discard(ws)

    @router.websocket("/ws/crawl")
    async def crawl_ws_endpoint(ws: WebSocket):
        await ws.accept()
        ctx.crawl_log_clients.add(ws)
        try:
            while True:
                await ws.receive_text()
        except (WebSocketDisconnect, Exception):
            pass
        finally:
            ctx.crawl_log_clients.discard(ws)

    return router


async def prefetch_ai_status(ctx: DashboardContext) -> None:
    """Pre-warm the AI status cache on startup so the first page load is fast."""
    import os
    import time as _time
    try:
        import boto3
        from dast.config import settings as cfg
        from dast.ai import bedrock_client
        from dast.proxy.dashboard_server import _detect_aws_sso_profile

        # Effective model (auto-healed for non-Bedrock providers), not the raw setting.
        ai_model = bedrock_client.get_active_model()
        aws_identity = None
        provider = bedrock_client.get_active_provider()

        if provider == "bedrock":
            profile  = os.environ.get("AWS_PROFILE") or cfg.aws_profile
            region   = os.environ.get("AWS_REGION") or cfg.aws_region or "us-east-1"
            key_id   = os.environ.get("AWS_ACCESS_KEY_ID") or cfg.aws_access_key_id
            secret   = os.environ.get("AWS_SECRET_ACCESS_KEY") or cfg.aws_secret_access_key
            token    = os.environ.get("AWS_SESSION_TOKEN") or cfg.aws_session_token

            if not profile and not key_id:
                profile = _detect_aws_sso_profile()

            if profile:
                session = boto3.Session(profile_name=profile, region_name=region)
            elif key_id and secret:
                kw = {"aws_access_key_id": key_id, "aws_secret_access_key": secret, "region_name": region}
                if token:
                    kw["aws_session_token"] = token
                session = boto3.Session(**kw)
            else:
                session = boto3.Session(region_name=region)

            loop = asyncio.get_running_loop()
            identity = await loop.run_in_executor(
                None,
                lambda: session.client("sts", region_name=region).get_caller_identity()
            )
            aws_identity = identity.get("Arn", "").split("/")[-1]
            probe_ok = True
        else:
            # anthropic / openai — reachability is "is an API key configured".
            probe_ok = bedrock_client.provider_api_key_present()

        # Reconcile with the validator's sticky availability flag (see get_status).
        ai_ok = probe_ok and bedrock_client.is_ai_available()
        result = {
            "ai_enabled": ai_ok,
            "ai_model": ai_model,
            "ai_model_label": cfg.ai_model_label,
            # True when LLM calls go to a local/self-hosted server (Ollama etc.),
            # so the UI can mark the connection as local.
            "ai_local": bedrock_client.is_local_provider(),
            "aws_identity": aws_identity,
            "ai_error": None if ai_ok else f"AI not reachable for provider '{provider}'",
            "proxy_host": ctx.proxy_host,
            "proxy_port": ctx.proxy_port,
            "attack_types": [
                "xss", "sqli", "idor", "ssrf",
                "open_redirect", "auth_bypass", "mass_assignment", "graphql_injection",
            ],
        }
        ctx.status_cache.clear()
        ctx.status_cache.update(result)
        ctx.status_cache_ts[0] = _time.monotonic()
        logger.info("AI status pre-warmed", provider=provider, identity=aws_identity, model=ai_model, ai_enabled=ai_ok)
    except Exception as exc:
        ctx.status_cache.clear()
        ctx.status_cache.update({
            "ai_enabled": False,
            "ai_model": None,
            "aws_identity": None,
            "ai_error": str(exc).split("\n")[0],
            "proxy_host": ctx.proxy_host,
            "proxy_port": ctx.proxy_port,
            "attack_types": [],
        })
        ctx.status_cache_ts[0] = _time.monotonic()
        logger.warning("AI status pre-warm failed", error=str(exc).split("\n")[0])
