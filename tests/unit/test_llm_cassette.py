"""Recording LLM calls and playing them back without a provider."""

import json
import stat
import uuid
from unittest.mock import patch

import pytest

from dast.ai import bedrock_client as bc
from dast.ai import llm_cassette as tape
from dast.ai import purpose_gate
from tests.unit.test_copilot_session import _collector, _deny_human, _FakeCtx, _FakeTool

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlLXZhbHVl"


def answer(text: str) -> dict:
    return {"content": [{"type": "text", "text": text}], "usage": {"input_tokens": 1000, "output_tokens": 5}}


@pytest.fixture
def provider(monkeypatch):
    """A scripted provider: ``script`` maps the request body to an answer."""
    box = {"script": lambda _body: answer("ok"), "calls": 0}

    def one(_provider, body, _model):
        box["calls"] += 1
        result = box["script"](body)
        if isinstance(result, Exception):
            raise result
        return result
    monkeypatch.setattr(bc, "_invoke_one", one)
    monkeypatch.setattr(bc, "_resolve_model", lambda _m: "claude-opus-5-6")
    monkeypatch.setattr(bc, "get_active_provider", lambda: "anthropic")
    monkeypatch.setattr(bc, "_failover_chain", lambda p: [p])
    monkeypatch.setattr(bc, "_provider_candidates", lambda _p, m: [m])
    monkeypatch.setattr(bc, "_refused_models", set())
    return box


@pytest.fixture
def no_provider(monkeypatch):
    """What CI has: no credentials and no provider to reach."""
    def refuse(*_a, **_k):
        raise AssertionError("a provider was contacted during playback")

    def apply():
        for name in ("_invoke_one", "_invoke_provider", "_resolve_model", "_failover_chain"):
            monkeypatch.setattr(bc, name, refuse)
    return apply


def ask(user: str, system: str = "be brief") -> str:
    return bc.invoke(system, user, purpose="copilot_step")


def test_recorded_call_plays_back_without_provider_or_cost(tmp_path, provider, no_provider) -> None:
    path = tmp_path / "calls.jsonl"
    tape.record_to(path)
    assert ask("hello") == "ok"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600

    tape.replay_from(path)
    no_provider()
    purpose_gate.reset()
    purpose_gate.set_call_budget(1)
    purpose_gate.consume_call("x")                      # budget already spent
    assert ask("hello") == "ok"
    assert purpose_gate.cost_status()["spent_usd"] == 0
    assert tape.misses() == []
    purpose_gate.reset()


def test_existing_file_with_open_permissions_is_closed(tmp_path) -> None:
    path = tmp_path / "calls.jsonl"
    path.write_text("")
    path.chmod(0o644)
    tape.record_to(path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


SECRETS = {
    "bearer": ("Authorization: Bearer opaque-token-abc123", "opaque-token-abc123"),
    "jwt": (f"the token is {JWT}", JWT),
    "cookie": ("Cookie: sid=s3cr3tvalue; theme=dark", "s3cr3tvalue"),
    "json cookie": ('{"Cookie": "sid=s3cr3tvalue"}', "s3cr3tvalue"),
    "password form": ("user=bob&password=hunter2", "hunter2"),
    "password json": ('{"password": "hunter2"}', "hunter2"),
    "escaped json": ('{"body": "{\\"password\\": \\"hunter2\\"}"}', "hunter2"),
    "aws key": ("key AKIAIOSFODNN7EXAMPLE here", "AKIAIOSFODNN7EXAMPLE"),
    "api key": ("x-api-key: zzz-111-zzz", "zzz-111-zzz"),
    "repeated without label": ("password=longsecret99 and later longsecret99 again", "longsecret99"),
}


@pytest.mark.parametrize("text,secret", SECRETS.values(), ids=SECRETS.keys())
def test_no_secret_reaches_the_file(tmp_path, provider, text, secret) -> None:
    path = tmp_path / "calls.jsonl"
    tape.record_to(path)
    provider["script"] = lambda _b: answer(f"I will reuse it: {text}")
    ask(text)
    assert secret not in path.read_text()


def test_secret_only_in_the_answer_is_removed_too(tmp_path, provider) -> None:
    path = tmp_path / "calls.jsonl"
    tape.record_to(path)
    provider["script"] = lambda _b: answer('{"password": "invented-by-model"}')
    ask("log in")
    assert "invented-by-model" not in path.read_text()


def test_new_run_values_still_match_and_come_back_in_the_answer(tmp_path, provider, no_provider) -> None:
    def prompt(entry: str, token: str, when: str, port: int) -> str:
        return (f"[{when}] entry {entry} on http://127.0.0.1:{port}/a\nAuthorization: Bearer {token}\n"
                f"elapsed_ms: {port % 97}")

    path = tmp_path / "calls.jsonl"
    tape.record_to(path)
    provider["script"] = lambda _b: answer("read 1766000000001-3 at 127.0.0.1:5001 with first-token-1")
    ask(prompt("1766000000001-3", "first-token-1", "2026-12-21T10:00:00Z", 5001))
    tape.replay_from(path)
    no_provider()
    text = ask(prompt("1799999999999-8", "second-token-2", "2027-01-05T08:30:11Z", 6002))
    assert text == "read 1799999999999-8 at 127.0.0.1:6002 with second-token-2"


def test_repeated_request_gets_its_answers_in_order(tmp_path, provider) -> None:
    path = tmp_path / "calls.jsonl"
    tape.record_to(path)
    replies = iter(["one", "two"])
    provider["script"] = lambda _b: answer(next(replies))
    assert [ask("again"), ask("again")] == ["one", "two"]
    tape.replay_from(path)
    assert [ask("again") for _ in range(3)] == ["one", "two", "two"]


def test_strict_playback_refuses_and_explains_an_unknown_request(tmp_path, provider) -> None:
    path = tmp_path / "calls.jsonl"
    tape.record_to(path)
    ask("test the login form")
    tape.replay_from(path)
    with pytest.raises(tape.UnknownRequestError, match="'user' differs at character 9"):
        ask("test the search form")
    assert len(tape.misses()) == 1 and provider["calls"] == 1


def test_loose_playback_sends_an_unknown_request(tmp_path, provider) -> None:
    path = tmp_path / "calls.jsonl"
    tape.record_to(path)
    ask("known")
    tape.replay_from(path, strict=False)
    ask("known")
    assert provider["calls"] == 1
    ask("unknown")
    assert provider["calls"] == 2


def test_safety_refusal_is_played_back_as_a_refusal(tmp_path, provider) -> None:
    path = tmp_path / "calls.jsonl"
    tape.record_to(path)
    provider["script"] = lambda _b: bc.AiContentBlockedError("blocked")
    with pytest.raises(bc.AiContentBlockedError):
        ask("x")
    tape.replay_from(path)
    with pytest.raises(bc.AiContentBlockedError):
        ask("x")
    assert provider["calls"] == 1


def test_disabled_purpose_is_not_answered_from_the_file(tmp_path, provider) -> None:
    path = tmp_path / "calls.jsonl"
    tape.record_to(path)
    bc.invoke("s", "u", purpose="planner")
    tape.replay_from(path)
    purpose_gate.configure_from_scan_config({"llm_planner": False})
    try:
        with pytest.raises(purpose_gate.AiPurposeDisabledError):
            bc.invoke("s", "u", purpose="planner")
    finally:
        purpose_gate.reset()


def test_unreadable_file_and_conflicting_settings_are_errors(tmp_path, monkeypatch) -> None:
    path = tmp_path / "calls.jsonl"
    path.write_text("not json\n")
    with pytest.raises(ValueError, match="line 1"):
        tape.replay_from(path)
    from dast.config import settings
    monkeypatch.setattr(settings, "llm_record_file", "a")
    monkeypatch.setattr(settings, "llm_replay_file", "b")
    monkeypatch.setattr(tape, "_loaded", False)
    with pytest.raises(ValueError, match="not both"):
        ask("x")


def test_settings_turn_recording_on(tmp_path, provider, monkeypatch) -> None:
    from dast.config import settings
    path = tmp_path / "sub" / "calls.jsonl"
    monkeypatch.setattr(settings, "llm_record_file", str(path))
    monkeypatch.setattr(tape, "_loaded", False)
    ask("x")
    assert len(path.read_text().splitlines()) == 1


# ── a whole assistant session ──────────────────────────────────────────

async def _session(token: str, monkeypatch):
    """One assistant turn over fresh traffic: new record id, new token."""
    from dast.ai.copilot.session import CopilotSession
    from dast.proxy.session_store import SessionStore
    store = SessionStore()
    entry_id = store.new_entry("GET", "https://in.scope/api/orders?id=7",
                               {"authorization": f"Bearer {token}"}, None, source="proxy")
    store.complete_entry(entry_id, status=200, response_headers={"content-type": "application/json"},
                         response_body=b'{"id": 7}', duration_ms=1)
    ctx = _FakeCtx()
    ctx.store = store
    ran = []

    async def run_tool(_ctx, name, args):
        ran.append((name, dict(args)))
        if name == "get_history":
            return {"ok": True, "entries": [{"id": entry_id, "url": "https://in.scope/api/orders?id=7"}]}
        return {"ok": True, "status": 200, "body": '{"id": 8}', "trace": str(uuid.uuid4())}

    tools = [_FakeTool("get_history"), _FakeTool("send_request")]
    events, on_event = _collector()
    session = CopilotSession(str(uuid.uuid4()))
    with patch("dast.tools.all_tools", return_value=tools), patch("dast.tools.run_tool", new=run_tool), \
         patch("dast.tools.get_tool", side_effect=lambda n: next((t for t in tools if t.name == n), None)):
        reply = await session.send("check orders for access control", ctx, on_event=on_event,
                                   wait_for_human=_deny_human())
    return entry_id, ran, reply


@pytest.mark.asyncio
async def test_a_recorded_session_replays_with_no_provider(tmp_path, provider, no_provider, monkeypatch) -> None:
    import re

    def decide(body):
        text = json.dumps(body["messages"])
        ids = re.findall(r"1\d{12}-\d+", text)
        if not ids:
            step = {"action": "call_tool", "thought": "look first", "tool_name": "get_history",
                    "tool_args": {"host": "in.scope"}}
        elif "\\\"id\\\": 8" not in text and '"id\\\\\\": 8' not in text and "trace" not in text:
            step = {"action": "call_tool", "thought": "try the next id", "tool_name": "send_request",
                    "tool_args": {"url": "https://in.scope/api/orders?id=8", "method": "GET",
                                  "entry_id": ids[-1]}}
        else:
            step = {"action": "reply", "thought": "done", "message": f"Order 8 is readable, see {ids[-1]}"}
        return {"content": [{"type": "tool_use", "name": body["tools"][0]["name"], "input": step}],
                "usage": {"input_tokens": 10, "output_tokens": 5}}

    path = tmp_path / "session.jsonl"
    tape.record_to(path)
    provider["script"] = decide
    first_id, first_ran, first_reply = await _session("live-token-number-one", monkeypatch)
    assert [name for name, _ in first_ran] == ["get_history", "send_request"]
    assert first_id in first_reply.message
    assert "live-token-number-one" not in path.read_text()

    tape.replay_from(path)
    no_provider()
    second_id, second_ran, second_reply = await _session("another-token-entirely", monkeypatch)
    assert tape.misses() == []
    assert [name for name, _ in second_ran] == ["get_history", "send_request"]
    assert second_id != first_id and second_id in second_reply.message
