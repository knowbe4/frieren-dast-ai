"""Unit tests for the Exploration Copilot's project-context grounding.

The copilot must reason from what the scanner already learned about a target
(CLAUDE.md rule 7: understand before acting) rather than starting blind. These
tests cover the three seams that deliver that:

  * ``build_context_brief`` (dast/ai/copilot/context_brief.py) — assembles a
    compact, per-host brief from the app-context profile and session intelligence.
  * ``SessionIntelligence.peek`` — read-only host lookup that never creates an
    empty entry (so building a brief cannot pollute the store).
  * ``CopilotSession`` — normalises seeded focus hosts and injects the brief into
    the turn prompt.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from dast.ai.copilot.context_brief import build_context_brief
from dast.ai.copilot.session import CopilotSession
from dast.ai.session_intelligence import SessionIntelligence
from dast.discovery.app_context import AppProfile, VulnHypothesis


def _profile(host: str) -> AppProfile:
    profile = AppProfile(host=host, app_type="e-commerce API", auth_model="JWT Bearer")
    profile.vuln_hypotheses.append(
        VulnHypothesis(attack_type="idor", endpoint="GET /api/orders/{id}",
                       parameter="id", rationale="sequential ids", priority="high")
    )
    return profile


class _Engine:
    """Discovery engine stub returning one fixed profile keyed by host."""

    def __init__(self, profile: AppProfile) -> None:
        self._profile = profile

    def get_app_profile(self, host: str):
        return self._profile if self._profile.host == host else None


class _AnyEngine:
    """Returns a (non-empty) profile for every host — for cap/dedup tests."""

    def get_app_profile(self, host: str) -> AppProfile:
        return _profile(host)


class _BoomEngine:
    def get_app_profile(self, host: str):
        raise RuntimeError("boom")


class _Store:
    def __init__(self, engine=None, intelligence=None) -> None:
        self.discovery_engine = engine
        self.session_intelligence = intelligence


# ── build_context_brief ───────────────────────────────────────────────────────
def test_brief_empty_without_store_or_hosts():
    assert build_context_brief(None, ["h"]) == ""
    assert build_context_brief(_Store(), []) == ""


def test_brief_includes_app_and_intel_hints():
    intelligence = SessionIntelligence()
    intel = intelligence.get("api.example.com")
    intel.app_summary = "shopping cart API"
    intel.effective_attack_types.add("xss")
    store = _Store(engine=_Engine(_profile("api.example.com")), intelligence=intelligence)

    # Host is upper-cased on input — the brief must key it lowercase.
    brief = build_context_brief(store, ["API.example.com"])
    assert "Host api.example.com" in brief
    assert "idor" in brief                       # from the app-context hypothesis
    assert "shopping cart API" in brief          # from the session-intel planner hint
    assert "xss" in brief                        # effective attack type


def test_brief_dedupes_and_caps_hosts():
    store = _Store(engine=_AnyEngine())
    brief = build_context_brief(store, ["a", "A", "b", "c"], max_hosts=2)
    assert "Host a:" in brief and "Host b:" in brief
    assert "Host c:" not in brief


def test_brief_survives_a_host_lookup_failure():
    # A raising engine must be swallowed and logged, never crash the turn.
    # Patch list_profiles so no named-session block is appended on this machine.
    with patch("dast.ai.copilot.context_brief._named_sessions_block", return_value=""):
        assert build_context_brief(_Store(engine=_BoomEngine()), ["h"]) == ""


def test_brief_empty_when_store_knows_nothing():
    store = _Store(engine=None, intelligence=SessionIntelligence())
    with patch("dast.ai.copilot.context_brief._named_sessions_block", return_value=""):
        assert build_context_brief(store, ["unknown.example.com"]) == ""


def test_brief_includes_learned_transport_capability():
    from dast.ai.copilot.context_brief import _transport_capability_block
    from dast.session import transport_capability as tc
    # Cold: nothing learned -> empty block (no behavior change).
    assert _transport_capability_block("api.phisher.example") == ""
    tc.record_capability("https://api.phisher.example/queries_api/v2/x", auth="browser",
                         prefer="browser", reason="api_401_browser_ok")
    block = _transport_capability_block("api.phisher.example")
    assert "## Transport capability — api.phisher.example" in block
    assert "prefer browser" in block
    # And it is wired into the assembled brief.
    store = _Store(engine=None, intelligence=SessionIntelligence())
    with patch("dast.ai.copilot.context_brief._named_sessions_block", return_value=""):
        brief = build_context_brief(store, ["api.phisher.example"])
    assert "Transport capability" in brief


# ── named-sessions block (login profiles) ───────────────────────────────────────
def test_named_sessions_block_includes_credential_only_profiles():
    from dast.ai.copilot import context_brief

    profiles = [
        SimpleNamespace(name="Admin", slug="admin", host_pattern="app.example.com",
                        privilege_level="admin", saved_session={"cookies": []},
                        credentials=[object()]),
        SimpleNamespace(name="TenantA", slug="tenant-a", host_pattern="app.example.com",
                        privilege_level="low", saved_session=None, credentials=[object()]),
        SimpleNamespace(name="Empty", slug="empty", host_pattern="", privilege_level="",
                        saved_session=None, credentials=[]),
    ]
    with patch("dast.profiles.store.list_profiles", return_value=profiles):
        block = context_brief._named_sessions_block()
    # Session-backed profile is listed and marked captured.
    assert "Admin" in block and "session captured" in block
    # Credential-only profile is now visible (the orchestrator logs it in on use).
    assert "TenantA" in block and "credentials only" in block
    # A profile with neither a session nor credentials is still excluded.
    assert "Empty" not in block


# ── SessionIntelligence.peek ────────────────────────────────────────────────────
def test_peek_does_not_create_entry():
    intelligence = SessionIntelligence()
    assert intelligence.peek("h") is None
    # Peeking twice still must not have created the host.
    assert intelligence.peek("h") is None
    created = intelligence.get("h")
    assert intelligence.peek("h") is created


# ── CopilotSession ───────────────────────────────────────────────────────────────
def test_focus_hosts_are_normalised():
    session = CopilotSession("s1", focus_hosts=["  API.example.com ", "", "b"])
    assert session._focus_hosts == ["api.example.com", "b"]


@pytest.mark.asyncio
async def test_send_injects_project_context_into_prompt():
    intelligence = SessionIntelligence()
    intelligence.get("api.example.com").app_summary = "shopping cart API"
    store = _Store(engine=_Engine(_profile("api.example.com")), intelligence=intelligence)
    tool_ctx = SimpleNamespace(store=store, approved_hosts=set())

    captured: dict = {}

    async def fake_step(system: str, user: str, **_kwargs):
        captured["user"] = user
        return {"action": "reply", "message": "done", "thought": "t"}

    async def on_event(_payload: dict) -> None:
        return None

    async def wait_for_human(_kind: str, _payload: dict) -> dict:
        return {}

    session = CopilotSession("s1", focus_hosts=["api.example.com"])
    with patch("dast.ai.copilot.session._llm_step", new=fake_step):
        reply = await session.send("investigate the orders endpoint", tool_ctx,
                                   on_event=on_event, wait_for_human=wait_for_human)

    assert reply.message == "done"
    assert "project_context" in captured["user"]       # fenced as untrusted
    assert "api.example.com" in captured["user"]
    assert "shopping cart API" in captured["user"]


# ── 5-A: the path in play scopes the intel block ─────────────────────────────
def test_brief_scopes_intel_structural_errors_to_path_in_play():
    """With paths=, the planner hint receives the real endpoint — its per-path
    structural errors surface, and the brief names the endpoint in play."""
    intelligence = SessionIntelligence()
    intel = intelligence.get("api.example.com")
    intel.record_scan_result("sqli", found=False, path="/api/login", operation="POST",
                             structural_error="500: handler crashed")
    store = _Store(intelligence=intelligence)

    brief = build_context_brief(store, ["api.example.com"],
                                paths={"api.example.com": "/api/login"})
    assert "Endpoint in play: /api/login" in brief
    assert "Structural error seen on /api/login [POST]" in brief

    # Without the path, the same host's brief carries no per-path error section
    # (the old `to_planner_hint("")` behaviour — nothing matches path "").
    bare = build_context_brief(store, ["api.example.com"])
    assert "Structural error seen on" not in bare
    assert "Endpoint in play" not in bare


@pytest.mark.asyncio
async def test_send_derives_brief_paths_from_scratchpad():
    """The turn's brief-build receives the most-recent scratchpad path per host,
    so the intel block follows the endpoint the copilot is working."""
    from dast.ai.copilot import session as session_mod
    from unittest.mock import AsyncMock

    intelligence = SessionIntelligence()
    store = _Store(intelligence=intelligence)
    tool_ctx = SimpleNamespace(store=store, approved_hosts=set())
    tool_ctx.is_in_scope = lambda url: True
    run_tool = AsyncMock(return_value={"ok": True, "status": 200,
                                       "url": "https://api.example.com/api/orders"})
    steps = [
        # Turn 1: the request that puts the endpoint in the scratchpad.
        {"action": "call_tool", "thought": "list orders", "tool_name": "send_request",
         "tool_args": {"url": "https://api.example.com/api/orders", "method": "GET"}},
        {"action": "reply", "thought": "done", "message": "listed."},
        # Turn 2: its brief is built AFTER turn 1's scratchpad entry exists.
        {"action": "reply", "thought": "next", "message": "continuing."},
    ]
    captured: dict = {}

    def fake_brief(store_arg, hosts, *, max_hosts=3, paths=None):
        captured["paths"] = dict(paths or {})
        return ""

    async def on_event(_payload: dict) -> None:
        return None

    async def wait_for_human(_kind: str, _payload: dict) -> dict:
        return {}

    session = session_mod.CopilotSession("s-paths")
    with patch("dast.tools.all_tools", return_value=[
            SimpleNamespace(name="send_request", description="send",
                            tags=[], input_schema={})]), \
         patch("dast.tools.run_tool", new=run_tool), \
         patch("dast.ai.copilot.session._llm_step",
               new=AsyncMock(side_effect=steps)), \
         patch.object(session_mod, "build_context_brief", side_effect=fake_brief):
        await session.send("list orders", tool_ctx,
                           on_event=on_event, wait_for_human=wait_for_human)
        assert captured["paths"] == {}  # nothing seen yet on turn 1's brief
        await session.send("go deeper", tool_ctx,
                           on_event=on_event, wait_for_human=wait_for_human)

    assert captured["paths"] == {"api.example.com": "/api/orders"}


async def test_saved_sessions_are_shown_without_their_secrets():
    from dast.ai.copilot import context_brief
    from dast.proxy.session_store import SessionStore
    from dast.tools.base import run_tool
    from dast.tools.context import ToolContext

    store = SessionStore()
    assert context_brief._saved_sessions_block(store) == ""
    for name in ("alice", "bob"):
        store.save_named_session_from_playwright(
            name, "user", [{"name": "sid", "value": f"secret-{name}", "domain": "app.test"}], {})
    brief = context_brief.build_context_brief(store, ["app.test"])
    assert "alice (role=user)" in brief and "bob (role=user)" in brief and "run_multiuser_idor" in brief
    assert "secret-" not in brief
    with patch("dast.profiles.store.list_profiles", return_value=[]):
        out = await run_tool(ToolContext(store=store), "list_login_profiles", {})
    assert out["saved_sessions"] == ["alice", "bob"] and "secret-" not in str(out)
