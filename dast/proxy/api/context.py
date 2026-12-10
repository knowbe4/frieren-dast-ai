"""
DashboardContext — shared mutable state passed to every API router.

All router factories receive a single ctx: DashboardContext so they can
access the store, queues, and mutable dicts without needing the full
build_app closure.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Optional, Set

from fastapi import WebSocket

if TYPE_CHECKING:
    from dast.proxy.session_store import SessionStore
    from dast.proxy.proxy_settings import ProxySettings
    from dast.proxy.cert_authority import CertAuthority
    from dast.proxy.plugin_manager import PluginManager
    from dast.proxy.scan_queue_state import ScanQueueState
    from dast.proxy.runner import ProxyRunner
    from dast.proxy.intercept_store import InterceptStore
    from dast.proxy.api.copilot_service import CopilotService


# Background-job registries (Intruder, findings import, GraphQL fuzz) keep full
# results in memory; cap them so a long session does not grow without bound.
MAX_RETAINED_JOBS = 50


def prune_jobs(jobs: dict, max_jobs: int = MAX_RETAINED_JOBS) -> None:
    """Drop the oldest jobs (dict insertion order) until at most ``max_jobs`` remain."""
    while len(jobs) > max_jobs:
        jobs.pop(next(iter(jobs)))


async def send_to_all(clients: Set[WebSocket], message: str) -> None:
    """Send ``message`` to every client; drop the ones whose connection is gone."""
    dead = set()
    for ws in list(clients):
        try:
            await ws.send_text(message)
        except Exception:
            dead.add(ws)  # closed socket — expected when a tab goes away
    clients.difference_update(dead)


@dataclass
class DashboardContext:
    store: "SessionStore"
    scan_queue: asyncio.Queue
    ca: Optional["CertAuthority"] = None
    settings: Optional["ProxySettings"] = None
    crawl_queue: Optional[asyncio.Queue] = None
    plugin_manager: Optional["PluginManager"] = None
    browse_queue: Optional[asyncio.Queue] = None
    discovery_queue: Optional[asyncio.Queue] = None
    login_queue: Optional[asyncio.Queue] = None
    proxy_port: int = 8080
    proxy_host: str = "127.0.0.1"
    scan_config: Optional[dict] = None
    scan_queue_state: Optional["ScanQueueState"] = None
    runner: Optional["ProxyRunner"] = None
    intercept_store: Optional["InterceptStore"] = None
    # Exploration Copilot service — owns conversational session state, the turn
    # runner, and the in-process block-escalation entry point. Set in
    # dashboard_server after ctx construction (needs ctx itself).
    copilot: Optional["CopilotService"] = None

    # Mutable runtime state — shared across all routers
    ws_clients: Set[WebSocket] = field(default_factory=set)
    crawl_log_clients: Set[WebSocket] = field(default_factory=set)
    login_ws_clients: Set[WebSocket] = field(default_factory=set)
    # Login-flow replay pause/resume: replayer awaits this event when a human is
    # needed (captcha/MFA); POST /api/login-flow/resume sets it.
    login_resume_event: asyncio.Event = field(default_factory=asyncio.Event)

    # MCP interactive request approval (Burp-style). The MCP process asks the
    # dashboard for a human decision before sending to an out-of-scope target:
    # POST /api/mcp/approval-request arms mcp_approval_event and broadcasts a
    # prompt to /ws/mcp-approval; POST /api/mcp/approval-resume records the
    # decision and sets the event. Single in-flight approval at a time (1-element
    # lists for mutability). Hosts the operator "always allows" persist here for
    # the process lifetime.
    mcp_approval_ws_clients: Set[WebSocket] = field(default_factory=set)
    mcp_approval_event: asyncio.Event = field(default_factory=asyncio.Event)
    mcp_approval_pending: list = field(default_factory=lambda: [None])
    mcp_approval_decision: list = field(default_factory=lambda: [None])
    mcp_approved_hosts: Set[str] = field(default_factory=set)

    # Agentic Vuln Validator (dast/ai/triage_agent.py) live trace + pause channel.
    # The in-process agent loop streams step/observation/pause/verdict events to
    # /ws/agent-triage; per-job pause events + approved hosts live in the routes
    # layer's job dicts (not process-wide, unlike mcp_approved_hosts above).
    agent_triage_ws_clients: Set[WebSocket] = field(default_factory=set)
    # Exploration Copilot (dast/ai/copilot/) conversational trace + pause channel.
    # Mirrors the agent-triage channel: per-turn step/observation/reply events and
    # approve/auth pauses stream to /ws/copilot; per-session pause events live in
    # the routes layer's session dicts.
    copilot_ws_clients: Set[WebSocket] = field(default_factory=set)
    status_cache: dict = field(default_factory=dict)
    status_cache_ts: list = field(default_factory=lambda: [0.0])
    # Wall-clock (time.time()) of the last MCP-server heartbeat; 0.0 = never seen.
    # The MCP process (dast-ai mcp) is separate and posts to /api/mcp/heartbeat;
    # the UI reads /api/mcp/status to show a connected/off badge.
    mcp_last_heartbeat: list = field(default_factory=lambda: [0.0])
    auto_scan_enabled: list = field(default_factory=lambda: [False])  # list for mutability
    intruder_jobs: dict = field(default_factory=dict)
    import_findings_jobs: dict = field(default_factory=dict)
    graphql_fuzz_jobs: dict = field(default_factory=dict)

    # Effective scan config dict (aliased from scan_config or a new dict)
    _scan_cfg: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        # Default model IDs come from dast.config.settings (the single source of
        # truth for model ARNs/names) — override at runtime via POST /api/scan-config
        # or the AI tab. An explicit AI_FAST_MODEL / AI_VALIDATION_MODEL beats the
        # HAIKU / OPUS tier defaults: the seeded runtime override would otherwise
        # shadow it (get_fast_model() reads the override first).
        from dast.config import settings as _settings
        default_fast_model = ((_settings.ai_fast_model or "").strip()
                              or _settings.anthropic_default_haiku_model)
        default_validation_model = ((_settings.ai_validation_model or "").strip()
                                    or _settings.anthropic_default_opus_model)

        if self.scan_config is not None:
            self._scan_cfg = self.scan_config
        else:
            self._scan_cfg = {
                "workers": 2,
                "probe_concurrency": 4,
                "host_scan_concurrency": 1,
                "passive_enabled": True,
                "passive_ai": True,
                "active_enabled": True,
                "llm_planner": True,
                "llm_validator": True,
                "model_id": "",
                "fast_model_id": default_fast_model,
                "validation_model_id": default_validation_model,
                "confidence_threshold": 0.5,
                "scan_budget_seconds": 300,
                "passive_aggressive_rules": False,
                "ai_response_cache": False,
                "noise_profile": _settings.noise_profile,
                "noise_user_agent": _settings.noise_user_agent,
            }

        # Apply tiered model defaults to bedrock_client immediately
        from dast.ai import bedrock_client as _bc
        _bc.set_tiered_models(
            fast=self._scan_cfg.get("fast_model_id", default_fast_model),
            validation=self._scan_cfg.get("validation_model_id", default_validation_model),
        )

        # Apply the opt-in deterministic-response cache setting (default off).
        from dast.ai import response_cache as _rc
        _rc.set_enabled(bool(self._scan_cfg.get("ai_response_cache", False)))

        # Translate the feature toggles into the LLM purpose gate and the
        # passive-scanner switch, so a disabled feature is inert from startup
        # (not only after the first /api/scan-config save).
        from dast.ai import purpose_gate as _pg
        _pg.configure_from_scan_config(self._scan_cfg)
        from dast.plugins import passive_scanner as _ps
        _ps.set_passive_enabled(bool(self._scan_cfg.get("passive_enabled", True)))

        # Noise governor (3-G): start from the env/config default profile (off
        # unless the operator set one); runtime switches go through scan-config.
        from dast.scanners import noise_governor as _ng
        _ng.set_profile(str(self._scan_cfg.get("noise_profile", "off")))
        _ng.set_user_agent(str(self._scan_cfg.get("noise_user_agent", "")))

        # OOB collaborator backend (5c): "local" unless the scan config says
        # otherwise — interactsh is never enabled implicitly.
        from dast.scanners import oob_backend as _oob
        _oob.configure(str(self._scan_cfg.get("oob_backend", "local") or "local"),
                       server_url=str(self._scan_cfg.get("interactsh_server_url", "") or ""),
                       auth_token=str(self._scan_cfg.get("interactsh_token", "") or ""))

    async def broadcast(self, entry) -> None:
        import json
        await send_to_all(self.ws_clients, json.dumps(entry.to_dict()))

    async def broadcast_message(self, message: str) -> None:
        """Send a pre-serialised message to every dashboard WebSocket client."""
        await send_to_all(self.ws_clients, message)

    async def broadcast_crawl_log(self, msg: str) -> None:
        await send_to_all(self.crawl_log_clients, msg)

    async def broadcast_login(self, payload: dict) -> None:
        """Fan out a login-flow event (recording/replay/needs-human) to /ws/login."""
        import json
        await send_to_all(self.login_ws_clients, json.dumps(payload))

    async def broadcast_approval(self, payload: dict) -> None:
        """Fan out an MCP request-approval event (needed/resolved) to /ws/mcp-approval."""
        import json
        await send_to_all(self.mcp_approval_ws_clients, json.dumps(payload))

    async def broadcast_agent(self, payload: dict) -> None:
        """Fan out an agentic Vuln Validator trace/pause event to /ws/agent-triage."""
        import json
        await send_to_all(self.agent_triage_ws_clients, json.dumps(payload, default=str))

    async def broadcast_copilot(self, payload: dict) -> None:
        """Fan out an Exploration Copilot trace/pause/reply event to /ws/copilot."""
        import json
        await send_to_all(self.copilot_ws_clients, json.dumps(payload, default=str))
