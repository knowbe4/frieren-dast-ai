"""Unit tests for Etapa 6: send_request poll_until mode and Copilot structured business hypotheses."""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch
from urllib.parse import quote, urlencode

import pytest

from dast.ai.copilot.prompt_blocks import guidance_blocks, hypothesis_block
from dast.ai.copilot.session import _summarize_result
from dast.ai.copilot.todolist import MissionTodoList, derive_business_hypotheses
from dast.app_knowledge.store import builtin_playbook_for_patterns
from dast.proxy.session_store import SessionStore
from dast.tools import ToolContext, run_tool
from dast.tools.http_tools import _matches_poll_condition, _validate_poll_spec


class _AllowAllSettings:
    def is_in_scope(self, url: str) -> bool:
        return url.startswith("http://app.test/")


def _fake_httpx_resp(status: int, body_text: str, url: str = "http://app.test/api/jobs/1"):
    resp = MagicMock()
    resp.status_code = status
    resp.text = body_text
    resp.url = url
    resp.history = []
    hdrs = MagicMock()
    hdrs.__iter__.return_value = iter([("content-type", "application/json")])
    hdrs.keys.return_value = ["content-type"]
    hdrs.items.return_value = [("content-type", "application/json")]
    hdrs.get_list.return_value = []
    hdrs.get.side_effect = lambda k, d=None: "application/json" if k.lower() == "content-type" else d
    resp.headers = {"content-type": "application/json"}
    return resp


# ── 1. send_request poll_until validation & async condition matching ─────────

def test_poll_until_validation_blocks_mutating_methods_and_empty_specs():
    spec, err = _validate_poll_spec("POST", {"status": 200})
    assert spec is None
    assert err and "GET/HEAD/OPTIONS" in err

    spec, err = _validate_poll_spec("DELETE", {"json_path": "status", "json_equals": "done"})
    assert spec is None
    assert err and "GET/HEAD/OPTIONS" in err

    spec, err = _validate_poll_spec("GET", {"interval_ms": 200})
    assert spec is None
    assert err and "at least one stop condition" in err

    spec, err = _validate_poll_spec("GET", {"json_equals": "completed"})
    assert spec is None
    assert err and "requires poll_until.json_path" in err

    spec, err = _validate_poll_spec(
        "GET",
        {"json_path": "data.job.state", "json_equals": "completed", "interval_ms": 10, "max_attempts": 99},
    )
    assert err is None
    assert spec is not None
    assert spec["interval_ms"] == 50       # clamped floor
    assert spec["max_attempts"] == 20      # clamped ceiling


def test_matches_poll_condition_supports_status_body_and_nested_json_path():
    spec = {
        "status_in": [200, 201],
        "body_not_contains": "queued",
        "json_path": "data.export.status",
        "json_equals": "ready",
    }
    assert _matches_poll_condition(202, '{"data":{"export":{"status":"ready"}}}', spec) is False
    assert _matches_poll_condition(200, '{"note":"queued","data":{"export":{"status":"ready"}}}', spec) is False
    assert _matches_poll_condition(200, '{"data":{"export":{"status":"pending"}}}', spec) is False
    assert _matches_poll_condition(200, '{"data":{"export":{"status":"ready"}}}', spec) is True


@pytest.mark.asyncio
async def test_send_request_poll_until_polls_until_json_condition_matches():
    store = SessionStore()
    ctx = ToolContext(store=store, settings=_AllowAllSettings())

    responses = [
        _fake_httpx_resp(200, '{"job_id":"j1","status":"pending"}'),
        _fake_httpx_resp(200, '{"job_id":"j1","status":"processing"}'),
        _fake_httpx_resp(200, '{"job_id":"j1","status":"completed","leak":"root:x:0:0"}'),
    ]
    call_idx = {"n": 0}

    class _FakeAsyncClient:
        def __init__(self, *a, **kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def request(self, method, url, headers=None, content=None):
            idx = min(call_idx["n"], len(responses) - 1)
            call_idx["n"] += 1
            resp = responses[idx]
            eid = store.new_entry(method, url, dict(headers or {}), content, source="proxy")
            if eid:
                store.complete_entry(eid, resp.status_code, {"content-type": "application/json"}, resp.text.encode(), 2.0)
            return resp

    with patch("httpx.AsyncClient", _FakeAsyncClient):
        res = await run_tool(
            ctx,
            "send_request",
            {
                "method": "GET",
                "url": "http://app.test/api/jobs/1",
                "poll_until": {
                    "json_path": "status",
                    "json_equals": "completed",
                    "interval_ms": 50,
                    "max_attempts": 5,
                    "timeout_s": 5,
                },
            },
        )

    assert res["ok"] is True
    assert res["poll_matched"] is True
    assert res["poll_attempts"] == 3
    assert "root:x:0:0" in res["body"]
    assert res.get("entry_id")

    # Observation summarizer keeps poll_matched & poll_attempts ahead of large bodies.
    obs = json.loads(_summarize_result({**res, "body": res["body"] + ("x" * 6000)}))
    keys = list(obs.keys())
    assert keys.index("poll_matched") < keys.index("body")
    assert keys.index("poll_attempts") < keys.index("body")


@pytest.mark.asyncio
async def test_send_request_poll_until_returns_false_when_max_attempts_exhausted():
    ctx = ToolContext(store=SessionStore(), settings=_AllowAllSettings())

    class _AlwaysPendingClient:
        def __init__(self, *a, **kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def request(self, method, url, headers=None, content=None):
            return _fake_httpx_resp(200, '{"status":"pending"}')

    with patch("httpx.AsyncClient", _AlwaysPendingClient):
        res = await run_tool(
            ctx,
            "send_request",
            {
                "url": "http://app.test/api/jobs/1",
                "poll_until": {
                    "json_path": "status",
                    "json_equals": "completed",
                    "interval_ms": 50,
                    "max_attempts": 2,
                },
            },
        )

    assert res["ok"] is True
    assert res["poll_matched"] is False
    assert res["poll_attempts"] == 2


# ── 2. Structured Business, Multi-Session & Form-Workflow Hypotheses ─────────

def test_derive_business_hypotheses_covers_multi_session_double_encoded_form_and_mass_assignment():
    store = SessionStore()
    store.save_named_session_from_playwright(
        "alice_member", "member", [{"name": "sid", "value": "s_alice", "domain": "app.test"}]
    )
    store.save_named_session_from_playwright(
        "bob_admin", "admin", [{"name": "sid", "value": "s_bob", "domain": "app.test"}]
    )

    # Entry 1: Double-URL-encoded + CSRF + upload reference form submission
    double_body = quote(
        urlencode([
            ("__RequestVerificationToken", "tok_1"),
            ("uploader-0-tmpname", "chunk_42.tmp"),
            ("subject", "Import"),
        ]),
        safe="",
    ).encode("utf-8")
    e_form = store.new_entry(
        "POST",
        "http://app.test/workflow/ticket-submit",
        {"content-type": "application/x-www-form-urlencoded"},
        double_body,
    )
    assert e_form is not None
    store.complete_entry(e_form, 200, {"content-type": "text/html"}, b"<p>Submitted</p>", 5.0)

    # Entry 2: JSON POST returning unrequested privilege fields (role, is_admin, plan)
    e_prefs = store.new_entry(
        "POST",
        "http://app.test/api/account-prefs",
        {"content-type": "application/json"},
        b'{"theme":"dark"}',
    )
    assert e_prefs is not None
    store.complete_entry(
        e_prefs,
        200,
        {"content-type": "application/json"},
        b'{"theme":"dark","role":"member","is_admin":false,"plan":"free"}',
        4.0,
    )

    hyps = derive_business_hypotheses(store, ["app.test"])
    categories = {h.category for h in hyps}
    assert {"multi_session_authz", "form_workflow", "mass_assignment"} <= categories

    tools = {h.category: h.recommended_tool for h in hyps}
    assert tools["multi_session_authz"] == "authz_differential_probe"
    assert tools["form_workflow"] == "form_replay"
    assert tools["mass_assignment"] == "send_request"

    # Prompt block fences untrusted traffic-derived hypotheses and appends the form-upload playbook.
    block = hypothesis_block(store, ["app.test"])
    assert "<business_hypotheses>" in block
    assert "Form-workflow playbook" in block
    assert "Double-URL-encoded body" in block
    assert "form_replay" in block
    assert "Human-pentester business & workflow hypotheses" in guidance_blocks(store, ["app.test"])

    # MissionTodoList keeps canonical 6 phases intact while rendering business hypotheses.
    todo = MissionTodoList.seed_default("test business logic")
    assert todo.progress()["total"] == 6
    todo.sync_hypotheses(store, ["app.test"])
    assert todo.progress()["total"] == 6
    rendered = todo.render()
    assert "Mission todolist (0/6 done):" in rendered
    assert "Business & authz hypotheses" in rendered


def test_builtin_playbook_empty_when_no_patterns_detected():
    assert builtin_playbook_for_patterns() == ""
