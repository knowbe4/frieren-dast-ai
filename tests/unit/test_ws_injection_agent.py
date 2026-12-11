"""
WebSocket injection agent.

Runs against real local websockets servers: an SQL-error-on-quote server, a
raw-reflection server, an HTML-escaping (safe) server and an always-erroring
server, using messages captured in a WebSocketCaptureStore. Also checks the
scope gate (nothing reaches an out-of-scope server) and template parsing.
"""

from __future__ import annotations

import json
from typing import Callable

import pytest
from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosed

from dast.agents.ws_injection_agent import (
    WsInjectionAgent,
    injectable_paths,
    parse_json_message,
    path_label,
)
from dast.proxy.ws_capture import WebSocketCaptureStore, register_active
from dast.scanners.active_checks import CheckTarget


class _Scope:
    def __init__(self, in_scope: bool = True) -> None:
        self.in_scope = in_scope

    def is_in_scope(self, url: str) -> bool:
        return self.in_scope


@pytest.fixture(autouse=True)
def _fast_and_isolated(monkeypatch):
    # Local servers answer in milliseconds; shrink the idle windows so the
    # suite stays fast. The oracles are unaffected.
    from dast.agents import ws_injection_agent
    from dast.proxy import ws_replay

    monkeypatch.setattr(ws_injection_agent, "_REPLAY_IDLE_S", 0.15)
    monkeypatch.setattr(ws_injection_agent, "_PROBE_DELAY_S", 0.0)
    monkeypatch.setattr(ws_replay, "PREAMBLE_IDLE_S", 0.05)
    yield
    register_active(None, None)


def _server(answer: Callable[[str], str], needs_join: bool = False):
    state = {"connections": 0, "received": []}

    async def handler(ws) -> None:
        state["connections"] += 1
        joined = not needs_join
        try:
            async for raw in ws:
                state["received"].append(raw)
                if raw == "40":
                    joined = True
                    await ws.send("40ok")
                    continue
                if not joined:
                    await ws.send("not-joined")
                    continue
                await ws.send(answer(raw))
        except ConnectionClosed:
            pass

    return handler, state


def _query(raw: str) -> str:
    body = json.loads(raw[2:] if raw.startswith("42") else raw)
    if isinstance(body, list):
        return str(body[1]["q"])
    return str(body.get("q", ""))


def _sql_answer(raw: str) -> str:
    if _query(raw).count("'") % 2 == 1:
        return "Error: You have an error in your SQL syntax near '" + _query(raw) + "'"
    return json.dumps({"results": []})


def _capture_with(url: str, messages: list[str], source: str = "proxy") -> WebSocketCaptureStore:
    capture = WebSocketCaptureStore()
    conn = capture.open_connection(url, {"cookie": "session=abc", "x-session-token": "t"},
                                   source=source)
    for message in messages:
        capture.add_message(conn, "client", "text", message.encode())
        capture.add_message(conn, "server", "text", b'{"ok":true}')
    return capture


def _target(url: str, focus: bool = True) -> CheckTarget:
    return CheckTarget(
        method="GET", url=url,
        headers={"upgrade": "websocket", "connection": "Upgrade"} if focus else {},
        body=None, params=[],
        focus_attack_types=["cswsh", "ws_injection"] if focus else None,
    )


async def _run(handler, messages: list[str], settings=None, needs_capture_url=None):
    async with serve(handler, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        url = f"http://127.0.0.1:{port}/ws"
        capture = _capture_with(needs_capture_url or url, messages)
        register_active(capture, settings if settings is not None else _Scope())
        return await WsInjectionAgent().run(_target(url))


# -- parsing --------------------------------------------------------------------

def test_parse_json_message_variants() -> None:
    assert parse_json_message('{"a":1}') == ("", {"a": 1})
    assert parse_json_message('42["chat",{"q":"x"}]') == ("42", ["chat", {"q": "x"}])
    assert parse_json_message("hello") is None
    assert parse_json_message('"just a string"') is None
    assert parse_json_message("3probe") is None


def test_injectable_paths_skip_tokens_and_event_name() -> None:
    body = ["search", {"q": "x", "token": "t", "page": 2, "flag": True, "meta": {"tag": "y"}}]
    paths = injectable_paths(body, prefixed=True)
    assert [path_label(p) for p in paths] == ["[1].q", "[1].page", "[1].meta.tag"]
    assert [path_label(p) for p in injectable_paths({"csrfToken": "x", "name": "n"})] == ["name"]


# -- oracles -------------------------------------------------------------------

@pytest.mark.asyncio
async def test_sql_error_on_injected_field_is_confirmed() -> None:
    handler, state = _server(_sql_answer)
    findings = await _run(handler, ['{"action":"search","q":"shoes"}'])
    sqli = [f for f in findings if f.attack_type == "sqli"]
    assert len(sqli) == 1
    finding = sqli[0]
    assert finding.confirmed and finding.bypass_validation
    assert finding.parameter == "ws:q" and finding.request_method == "WS"
    assert "SQL syntax" in finding.evidence and finding.payload == "'"
    # The baseline and probes rode the captured cookie; the token field and the
    # action name were still sent untouched.
    assert any('"q":"shoes"' in r for r in state["received"])


@pytest.mark.asyncio
async def test_raw_reflection_is_unconfirmed_xss() -> None:
    handler, _ = _server(lambda raw: json.dumps({"echo": _query(raw)}, ensure_ascii=False)
                         .replace('\\"', '"'))
    findings = await _run(handler, ['{"q":"hello"}'])
    assert [f.attack_type for f in findings] == ["xss"]
    assert not findings[0].confirmed and not findings[0].bypass_validation
    assert findings[0].severity == "medium"


@pytest.mark.asyncio
async def test_escaping_echo_server_yields_nothing() -> None:
    import html

    handler, state = _server(lambda raw: json.dumps({"echo": html.escape(_query(raw))}))
    findings = await _run(handler, ['{"q":"hello"}'])
    assert findings == []
    assert state["connections"] >= 2  # it did probe


@pytest.mark.asyncio
async def test_baseline_that_always_errors_is_not_reported(monkeypatch) -> None:
    # The verdict compares the baseline, each probe and its quote-escaped twin.
    # With the fixture's short idle window, an answer that lands late on a
    # loaded runner reads as "no error" and fakes a differential. Every message
    # here gets exactly one answer: wait for it (bounded) instead.
    from dast.agents import ws_injection_agent
    from dast.proxy import ws_replay

    async def _until_answered(*args, **kwargs):
        kwargs.update(idle_s=5.0, timeout=10.0, max_responses=1)
        return await ws_replay.replay_messages(*args, **kwargs)

    monkeypatch.setattr(ws_injection_agent, "replay_messages", _until_answered)
    handler, _ = _server(lambda raw: "You have an error in your SQL syntax (always)")
    findings = await _run(handler, ['{"q":"hello"}'])
    assert [f for f in findings if f.attack_type == "sqli"] == []


@pytest.mark.asyncio
async def test_socketio_prefixed_message_with_join_preamble() -> None:
    handler, state = _server(_sql_answer, needs_join=True)
    findings = await _run(handler, ["40", '42["search",{"q":"shoes"}]'])
    assert any(f.attack_type == "sqli" and f.parameter == "ws:[1].q" for f in findings)
    # Every probe re-sent the "40" join first and kept the event name.
    assert state["received"].count("40") == state["connections"]
    assert all(r.startswith('42["search"') for r in state["received"] if r != "40")


# -- gates ---------------------------------------------------------------------

@pytest.mark.asyncio
async def test_out_of_scope_sends_nothing() -> None:
    handler, state = _server(_sql_answer)
    findings = await _run(handler, ['{"q":"shoes"}'], settings=_Scope(in_scope=False))
    assert findings == []
    assert state["connections"] == 0


@pytest.mark.asyncio
async def test_non_websocket_target_is_skipped() -> None:
    capture = _capture_with("http://127.0.0.1:1/ws", ['{"q":"x"}'])
    register_active(capture, _Scope())
    assert await WsInjectionAgent().run(_target("http://127.0.0.1:1/ws", focus=False)) == []


@pytest.mark.asyncio
async def test_no_captured_json_messages_means_no_probes() -> None:
    handler, state = _server(_sql_answer)
    findings = await _run(handler, ["plain text, not json"])
    assert findings == [] and state["connections"] == 0


@pytest.mark.asyncio
async def test_agent_replays_are_not_recorded_in_capture() -> None:
    handler, _ = _server(_sql_answer)
    async with serve(handler, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        url = f"http://127.0.0.1:{port}/ws"
        capture = _capture_with(url, ['{"q":"shoes"}'])
        register_active(capture, _Scope())
        await WsInjectionAgent().run(_target(url))
    assert len(capture) == 1


def test_agent_is_registered() -> None:
    from dast.ai.coordinator import Coordinator
    import dast.agents  # noqa: F401 — registers every agent

    assert "ws_injection" in Coordinator.registered_types()


@pytest.mark.asyncio
async def test_websocket_observer_dispatches_ws_injection() -> None:
    from types import SimpleNamespace

    from dast.plugins.websocket_observer import WebsocketObserverPlugin

    entry = SimpleNamespace(
        id="e1", source="proxy", method="GET", host="obs.test", path="/live",
        request_headers={"Upgrade": "websocket"}, response_status=101,
        focus_attack_types=None)
    store = SimpleNamespace(add_finding=lambda *a, **k: None)
    await WebsocketObserverPlugin().on_entry(entry, store)
    assert entry.focus_attack_types == ["cswsh", "ws_injection"]
