"""
Settings routes: proxy settings, scope rules, bypass, extensions, projects, scan-config.
"""

from __future__ import annotations

import ipaddress

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from dast.proxy.api.context import DashboardContext


def _normalize_bind_host(raw: str) -> tuple[str | None, str | None, bool]:
    """
    Validate and normalize a proxy bind host.

    Returns (host, error, is_loopback). ``host`` is None when invalid.
    Accepts "localhost", any literal IPv4/IPv6 address, and the wildcards
    "0.0.0.0"/"::". Hostnames other than localhost are rejected because the
    listener binds a socket, not a name — an unresolvable name would fail to
    bind and strand the proxy.
    """
    host = (raw or "").strip()
    if not host:
        return None, "host required", False
    if host.lower() == "localhost":
        return "127.0.0.1", None, True
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return None, f"'{host}' is not a valid IP address (or 'localhost')", False
    # Wildcard binds (0.0.0.0 / ::) are not loopback — they expose every interface.
    is_loopback = addr.is_loopback
    return host, None, is_loopback


def make_router(ctx: DashboardContext) -> APIRouter:
    router = APIRouter()
    settings = ctx.settings
    _scan_config = ctx._scan_cfg

    def _settings_view() -> dict:
        """settings.to_dict() as the API shows it: hmac rule keys masked, same
        as GET /api/settings/match-replace (the key is never echoed back)."""
        from dast.proxy.proxy_settings import masked_rule
        view = settings.to_dict()
        view["match_replace"] = [masked_rule(r) for r in view.get("match_replace", [])]
        return view

    @router.get("/api/settings")
    async def get_settings():
        if settings is None:
            return {"bypass_domains": [], "hidden_extensions": []}
        return _settings_view()

    @router.post("/api/settings/scope")
    async def add_scope(body: dict):
        if settings and body.get("rule"):
            settings.add_scope_rule(body["rule"])
        return {"ok": True}

    @router.delete("/api/settings/scope")
    async def remove_scope(body: dict):
        if settings and body.get("index") is not None:
            settings.remove_scope_rule(int(body["index"]))
        return {"ok": True}

    @router.patch("/api/settings/scope/{index}")
    async def toggle_scope(index: int, body: dict):
        if settings:
            settings.toggle_scope_rule(index, bool(body.get("enabled", True)))
        return {"ok": True}

    @router.get("/api/settings/scan-window")
    async def get_scan_window():
        from dast.utils import scan_window
        window = settings.to_dict().get("scan_window", {}) if settings else {}
        return {"window": window, **scan_window.status()}

    @router.post("/api/settings/scan-window")
    async def set_scan_window(body: dict):
        """Authorised testing hours; an empty ``window`` removes the limit."""
        from dast.utils import scan_window
        if settings is None:
            return JSONResponse({"error": "settings not available"}, status_code=503)
        try:
            window = settings.set_scan_window(body.get("window"))
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        return {"ok": True, "window": window, **scan_window.status()}

    @router.get("/api/projects")
    async def list_projects():
        if settings is None:
            return []
        return settings.list_projects()

    @router.post("/api/projects")
    async def save_project(body: dict):
        if settings is None:
            return JSONResponse({"error": "settings not available"}, status_code=503)
        name = body.get("name", "").strip()
        if not name:
            return JSONResponse({"error": "name required"}, status_code=400)
        path = settings.save_project(name)
        return {"ok": True, "path": path}

    @router.post("/api/projects/{project_id}/load")
    async def load_project(project_id: str):
        if settings is None:
            return JSONResponse({"error": "settings not available"}, status_code=503)
        if not settings.load_project(project_id):
            return JSONResponse({"error": "project not found"}, status_code=404)
        return _settings_view()

    @router.delete("/api/projects/{project_id}")
    async def delete_project(project_id: str):
        if settings is None:
            return JSONResponse({"error": "settings not available"}, status_code=503)
        found = settings.delete_project(project_id)
        return {"ok": found}

    @router.get("/api/settings/bind-host")
    async def get_bind_host():
        host = settings.get_bind_host() if settings else "127.0.0.1"
        _, _, is_loopback = _normalize_bind_host(host)
        return {"host": host, "port": ctx.proxy_port, "is_loopback": is_loopback}

    @router.post("/api/settings/bind-host")
    async def set_bind_host(body: dict):
        host, error, is_loopback = _normalize_bind_host(str(body.get("host", "")))
        if error:
            return JSONResponse({"error": error}, status_code=400)
        # Optional port change. Absent/None keeps the current port.
        port = body.get("port")
        if port is not None and str(port) != "":
            try:
                port = int(port)
            except (TypeError, ValueError):
                return JSONResponse({"error": f"'{body.get('port')}' is not a valid port"}, status_code=400)
            if not (1 <= port <= 65535):
                return JSONResponse({"error": "port must be between 1 and 65535"}, status_code=400)
        else:
            port = None
        # Persist first so the choice survives a restart even if no runner is
        # attached (e.g. settings edited before the proxy is up).
        if settings is not None:
            settings.set_bind_host(host)
            if port is not None:
                settings.set_bind_port(port)
        if ctx.runner is None:
            return {"ok": True, "host": host, "port": port or ctx.proxy_port,
                    "is_loopback": is_loopback, "applied": False,
                    "note": "saved — will apply when the proxy restarts"}
        result = await ctx.runner.restart_proxy_listener(host, port)
        if result.get("ok"):
            ctx.proxy_host = result["host"]
            ctx.proxy_port = result["port"]
        # Refresh the cached /api/status payload so the Setup tab reflects the new
        # listener immediately instead of the stale (5-min TTL) host/port.
        if ctx.status_cache:
            ctx.status_cache["proxy_host"] = ctx.proxy_host
            ctx.status_cache["proxy_port"] = ctx.proxy_port
        return {**result, "is_loopback": is_loopback, "applied": bool(result.get("ok"))}

    @router.post("/api/settings/bypass")
    async def add_bypass(body: dict):
        if settings and body.get("domain"):
            settings.add_bypass(body["domain"])
        return {"ok": True}

    @router.delete("/api/settings/bypass")
    async def remove_bypass(body: dict):
        if settings and body.get("domain"):
            settings.remove_bypass(body["domain"])
        return {"ok": True}

    @router.post("/api/settings/extension")
    async def add_extension(body: dict):
        if settings and body.get("ext"):
            settings.add_hidden_ext(body["ext"])
        return {"ok": True}

    @router.delete("/api/settings/extension")
    async def remove_extension(body: dict):
        if settings and body.get("ext"):
            settings.remove_hidden_ext(body["ext"])
        return {"ok": True}

    @router.get("/api/settings/match-replace")
    async def get_match_replace():
        if settings is None:
            return []
        from dast.proxy.proxy_settings import masked_rule
        return [masked_rule(r) for r in settings.get_match_replace()]

    @router.post("/api/settings/match-replace")
    async def add_match_replace(body: dict):
        if settings is None:
            return JSONResponse({"error": "settings not available"}, status_code=503)
        # Ergonomics (form-upload engagement): the rule fields go at the TOP level
        # of the body. A nested {"rule": {...}} is the common first-attempt mistake
        # and used to be created silently empty — now it's a clear 422.
        if isinstance(body.get("rule"), dict):
            return JSONResponse(
                {"error": "rule fields go at the top level of the body, not nested "
                          "under a 'rule' key. Send e.g. "
                          '{"scope":"request","type":"body","match":"...","replace":"..."}'},
                status_code=422)
        try:
            rule = settings.add_match_replace(body)
        except ValueError as exc:
            # invalid enum/regex/cap (3-I) — a 400 instead of the old silent fallback
            return JSONResponse({"error": str(exc)}, status_code=400)
        from dast.proxy.proxy_settings import masked_rule
        return {"ok": True, "rule": masked_rule(rule)}

    @router.post("/api/settings/match-replace/validate")
    async def validate_match_replace(body: dict):
        """Dry-run a rewrite rule: is it valid, and (with a ``sample``) what would
        it change? ``sample`` is {method,url,headers,body,status} OR {entry_id}
        to pull a request from proxy history. Never mutates stored rules."""
        if settings is None:
            return JSONResponse({"error": "settings not available"}, status_code=503)
        if isinstance(body.get("rule"), dict) and "type" not in body:
            rule = dict(body["rule"])
        else:
            rule = {k: v for k, v in body.items() if k not in ("sample", "entry_id")}
        sample = body.get("sample")
        if sample is None and body.get("entry_id"):
            entry = ctx.store.get_entry(str(body["entry_id"])) if ctx.store else None
            if entry is None:
                return JSONResponse({"error": "entry_id not found in history"},
                                    status_code=404)
            scope = str(rule.get("scope", "request"))
            if scope == "response":
                raw = entry.response_body
                sample = {
                    "method": entry.method, "url": entry.url,
                    "headers": dict(entry.response_headers or {}),
                    "body": raw.decode("utf-8", errors="replace") if raw else None,
                    "status": int(entry.response_status or 0),
                }
            else:
                raw = entry.request_body
                sample = {
                    "method": entry.method, "url": entry.url,
                    "headers": dict(entry.request_headers or {}),
                    "body": raw.decode("utf-8", errors="replace") if raw else None,
                }
        return settings.dry_run_match_replace(rule, sample)

    @router.delete("/api/settings/match-replace/{rule_id}")
    async def remove_match_replace_by_path(rule_id: str):
        """Delete a rule by id in the PATH (REST-conventional). The body form
        below stays for backwards compatibility."""
        if settings is None:
            return JSONResponse({"error": "settings not available"}, status_code=503)
        try:
            settings._find_mr_index(rule_id)
        except KeyError:
            return JSONResponse({"error": "rule not found"}, status_code=404)
        settings.remove_match_replace(rule_id)
        return {"ok": True}

    @router.delete("/api/settings/match-replace")
    async def remove_match_replace(body: dict):
        if settings is None:
            return JSONResponse({"error": "settings not available"}, status_code=503)
        identifier = body.get("id", body.get("index"))
        if identifier is None:
            return JSONResponse({"error": "id (or legacy index) required"}, status_code=400)
        try:
            settings._find_mr_index(identifier)
        except KeyError:
            return JSONResponse({"error": "rule not found"}, status_code=404)
        settings.remove_match_replace(identifier)
        return {"ok": True}

    @router.post("/api/settings/match-replace/toggle")
    async def toggle_match_replace(body: dict):
        if settings is None:
            return JSONResponse({"error": "settings not available"}, status_code=503)
        identifier = body.get("id", body.get("index"))
        if identifier is None:
            return JSONResponse({"error": "id (or legacy index) required"}, status_code=400)
        try:
            settings._find_mr_index(identifier)
        except KeyError:
            return JSONResponse({"error": "rule not found"}, status_code=404)
        settings.toggle_match_replace(identifier, bool(body.get("enabled", True)))
        return {"ok": True}

    @router.post("/api/settings/import")
    async def import_settings_api(body: dict):
        from dast.proxy.dashboard_server import _validate_settings_import, _apply_settings_data
        error = _validate_settings_import(body)
        if error:
            return JSONResponse({"error": error}, status_code=400)
        if settings is None:
            return JSONResponse({"error": "settings not available"}, status_code=503)
        _apply_settings_data(settings, body)
        return {"ok": True, "name": body.get("name", "")}

    def _safe_scan_config() -> dict:
        # Never echo raw API keys back to the browser — expose only whether one
        # is set so the UI can show a "configured" state without leaking secrets.
        from dast.config import settings as _settings
        safe = dict(_scan_config)
        for key in ("anthropic_api_key", "openai_api_key", "glm_api_key", "interactsh_token"):
            if key in safe:
                safe[f"{key}_set"] = bool(safe[key])
                del safe[key]
        # Named model presets for the AI tab's dropdowns — sourced from
        # dast.config.settings so the UI never hardcodes model ARNs.
        safe["model_presets"] = _settings.model_presets
        from dast.scanners import oob_backend as _oob
        safe["oob_status"] = _oob.status()
        return safe

    @router.get("/api/scan-config")
    async def get_scan_config():
        return _safe_scan_config()

    @router.post("/api/scan-config")
    async def set_scan_config(body: dict):
        import dast.scanners.active_checks as _ac
        import asyncio as _asyncio

        if "target_hosts" in body:
            hosts = [h.strip().lower() for h in body["target_hosts"] if isinstance(h, str) and h.strip()]
            existing = settings.get_scope_hosts()
            for host in hosts:
                if host not in existing:
                    settings.add_scope_rule({
                        "enabled": True, "protocol": "any", "host": host,
                        "port": "", "file": "", "kind": "include",
                    })

        def _resize_global_probe_sem() -> int:
            # probe_concurrency is per endpoint scan; the semaphore is global across
            # all concurrently-scanning endpoints. Scale by worker count so each
            # concurrent scan keeps its full probe budget instead of starving on a
            # shared handful of slots (see runner._scan_worker for the rationale).
            workers = max(1, int(_scan_config.get("workers", 4) or 4))
            per_scan = max(1, int(_scan_config.get("probe_concurrency", 3) or 3))
            slots = per_scan * workers
            _ac._PROBE_SEM = _asyncio.Semaphore(slots)
            return slots

        if "workers" in body:
            n = max(1, min(20, int(body["workers"])))
            _scan_config["workers"] = n
            if ctx.runner is not None:
                ctx.runner._workers = n
                ctx.runner._scan_sem = _asyncio.Semaphore(n)
            _resize_global_probe_sem()
        if "probe_concurrency" in body:
            n = max(1, min(20, int(body["probe_concurrency"])))
            _scan_config["probe_concurrency"] = n
            _resize_global_probe_sem()
        if "host_scan_concurrency" in body:
            # Concurrent endpoint scans allowed against a single host. Default 1
            # serializes per host so a single-worker target's slower agents keep
            # their per-endpoint budget (see active_checks._HostScanGate).
            n = max(1, min(20, int(body["host_scan_concurrency"])))
            _scan_config["host_scan_concurrency"] = n
            _ac.configure_host_scan_concurrency(n)
        for flag in ("passive_enabled", "passive_ai", "active_enabled", "llm_planner",
                     "llm_validator", "discovery_llm_classify", "probe_diff",
                     "agentless_active", "agentless_funnel_enabled", "host_scoped_header_fuzz",
                     "variant_hunt", "test_sign_in",
                     "coordinator_replan"):
            if flag in body:
                _scan_config[flag] = bool(body[flag])
        if any(k in body for k in ("oob_backend", "interactsh_server_url", "interactsh_token")):
            # Out-of-band collaborator backend (5c). interactsh is opt-in: it
            # sends every OOB probe's callback domain to that server (a third
            # party unless self-hosted). A token absent from the body keeps the
            # current one; an empty string clears it.
            from dast.scanners import oob_backend as _oob
            backend = str(body.get("oob_backend", _scan_config.get("oob_backend", "local"))
                          or "local").strip().lower()
            if backend not in _oob.BACKENDS:
                return JSONResponse({"error": f"oob_backend must be one of {list(_oob.BACKENDS)}"},
                                    status_code=400)
            server_url = str(body.get("interactsh_server_url",
                                      _scan_config.get("interactsh_server_url", "")) or "").strip()
            if server_url and not server_url.lower().startswith(("http://", "https://")):
                return JSONResponse({"error": "interactsh_server_url must be an http(s) URL"},
                                    status_code=400)
            if "interactsh_token" in body:
                _scan_config["interactsh_token"] = str(body["interactsh_token"] or "").strip()
            _scan_config["oob_backend"] = backend
            _scan_config["interactsh_server_url"] = server_url
            _oob.configure(backend, server_url=server_url,
                           auth_token=_scan_config.get("interactsh_token", ""))
        if "confidence_threshold" in body:
            _scan_config["confidence_threshold"] = max(0.0, min(1.0, float(body["confidence_threshold"])))
        if "passive_aggressive_rules" in body:
            from dast.plugins.passive_scanner import set_aggressive_rules
            enabled = bool(body["passive_aggressive_rules"])
            _scan_config["passive_aggressive_rules"] = enabled
            set_aggressive_rules(enabled)
        if "ai_response_cache" in body:
            from dast.ai import response_cache as _rc
            enabled = bool(body["ai_response_cache"])
            _scan_config["ai_response_cache"] = enabled
            _rc.set_enabled(enabled)  # toggling clears any stored decisions
        if "noise_profile" in body:
            # Noise governor (3-G): unknown names fall back to off (set_profile
            # returns False) so the echoed config always reflects reality.
            from dast.scanners import noise_governor as _ng
            name = str(body["noise_profile"]).strip().lower()
            _scan_config["noise_profile"] = name if _ng.set_profile(name) else "off"
        if "noise_user_agent" in body:
            from dast.scanners import noise_governor as _ng
            ua = str(body["noise_user_agent"]).strip()
            _scan_config["noise_user_agent"] = ua
            _ng.set_user_agent(ua)  # applies only while a profile is active
        if "model_id" in body:
            new_model = str(body["model_id"]).strip()
            _scan_config["model_id"] = new_model
            from dast.ai import bedrock_client as _bc
            _bc.set_active_model(new_model)
        if "fast_model_id" in body or "validation_model_id" in body:
            from dast.ai import bedrock_client as _bc2
            fast = str(body.get("fast_model_id", _scan_config.get("fast_model_id", ""))).strip()
            validation = str(body.get("validation_model_id", _scan_config.get("validation_model_id", ""))).strip()
            _scan_config["fast_model_id"] = fast
            _scan_config["validation_model_id"] = validation
            _bc2.set_tiered_models(fast=fast, validation=validation)
        _provider_keys = (
            "ai_provider", "anthropic_api_key", "anthropic_base_url",
            "openai_api_key", "openai_base_url", "glm_api_key", "glm_base_url",
            "gateway_base_url",
        )
        if any(k in body for k in _provider_keys):
            from dast.ai import bedrock_client as _bc3
            from dast.config import is_ollama_provider as _is_ollama
            was_ollama = _is_ollama(_scan_config.get("ai_provider", ""))
            # Empty string in the body means "clear"; a key absent from the body
            # keeps the current value. This lets the UI omit a key field it is
            # not touching (e.g. re-selecting provider without re-typing a key).
            for k in _provider_keys:
                if k in body:
                    _scan_config[k] = str(body[k] or "").strip()
            # "ollama" (the Local model choice) and "openai" share the openai_*
            # fields. Moving between them never carries the stored key/URL over:
            # a cloud OpenAI key must not reach a local server (and a local key
            # must not reach the cloud). Cleared values fall back to each one's
            # own defaults.
            if was_ollama != _is_ollama(_scan_config.get("ai_provider", "")):
                for k in ("openai_api_key", "openai_base_url"):
                    if k not in body:
                        _scan_config[k] = ""
            _bc3.set_provider(
                provider=_scan_config.get("ai_provider", ""),
                anthropic_api_key=_scan_config.get("anthropic_api_key", ""),
                anthropic_base_url=_scan_config.get("anthropic_base_url", ""),
                openai_api_key=_scan_config.get("openai_api_key", ""),
                openai_base_url=_scan_config.get("openai_base_url", ""),
                glm_api_key=_scan_config.get("glm_api_key", ""),
                glm_base_url=_scan_config.get("glm_base_url", ""),
                gateway_base_url=_scan_config.get("gateway_base_url", ""),
            )
            # set_provider auto-heals the active model when the previous one was a
            # Bedrock ARN under a non-Bedrock provider. Persist the healed NAME into
            # scan config so GET /api/scan-config and the model badge reflect the
            # model that will actually be used, instead of the stale ARN.
            effective_model = _bc3.get_active_model()
            if effective_model and effective_model != _scan_config.get("model_id"):
                _scan_config["model_id"] = effective_model
            # Invalidate the AI-status cache (5-min TTL) so the connection badge
            # re-probes the just-selected provider on the next poll instead of
            # showing the previous provider's stale "connected/not connected".
            ctx.status_cache.clear()
            ctx.status_cache_ts[0] = 0.0
        if "llm_call_budget" in body:
            # Cap on LLM calls per run (0 = unlimited). A "run" (the window the
            # count covers) starts when an autonomous run begins with no other
            # autonomous run already active (concurrent runs share it), or when
            # the limit itself changes here (purpose_gate.set_call_budget).
            # Ambient scanning between runs counts toward the current window.
            try:
                _scan_config["llm_call_budget"] = max(0, min(1_000_000, int(body["llm_call_budget"] or 0)))
            except (TypeError, ValueError):
                return JSONResponse({"error": "llm_call_budget must be an integer"}, status_code=400)
        if "llm_prices" in body:
            from dast.ai import llm_cost
            try:
                llm_cost.parse_prices(body["llm_prices"])
            except ValueError as exc:
                return JSONResponse({"error": str(exc)}, status_code=400)
            _scan_config["llm_prices"] = body["llm_prices"] or ""
        if "llm_cost_budget_usd" in body:
            # Dollar cap over the same window as the call budget (0 = no cap).
            try:
                cap = float(body["llm_cost_budget_usd"] or 0)
            except (TypeError, ValueError):
                cap = -1.0
            if not 0 <= cap <= 100_000:   # also rejects NaN
                return JSONResponse({"error": "llm_cost_budget_usd must be a number from 0 to 100000"},
                                    status_code=400)
            _scan_config["llm_cost_budget_usd"] = cap
        if "scan_budget_seconds" in body:
            from dast.ai.coordinator import Coordinator as _Coord
            budget = max(30, min(900, int(body["scan_budget_seconds"])))
            _scan_config["scan_budget_seconds"] = budget
            _Coord.SCAN_BUDGET_SECONDS = float(budget)

        # Push the feature toggles into the components that consume them. The
        # flags were historically persisted only; applying them here (and in
        # ApiContext startup) makes "off" mean "no LLM call / no probe".
        from dast.ai import purpose_gate as _pg
        _pg.configure_from_scan_config(_scan_config)
        from dast.plugins import passive_scanner as _ps
        _ps.set_passive_enabled(bool(_scan_config.get("passive_enabled", True)))
        return {"ok": True, "config": _safe_scan_config()}

    return router
