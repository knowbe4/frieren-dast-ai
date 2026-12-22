"""Sign-in forms: what is tested, what stays untouched, and what the account goes through."""

import asyncio
import json
from unittest.mock import patch

import httpx
import pytest

import dast.agents  # noqa: F401 - registers the agents
from dast.ai import sign_in
from dast.ai.coordinator import Coordinator
from dast.scanners import active_checks
from dast.scanners.active_checks import CheckTarget
from tests.live import lab_app

LOGIN = {"user": "alice", "password": lab_app.PASSWORD}


def request(url="http://app.test/open/sign-in", fields=LOGIN, method="POST", **extra) -> CheckTarget:
    return CheckTarget(method=method, url=url, headers={"content-type": "application/json"},
                       body=json.dumps(fields),
                       params=[{"name": k, "location": "body", "value": v} for k, v in fields.items()], **extra)


def test_the_password_is_kept_while_the_name_is_tested() -> None:
    queries, compare = sign_in.parts(request())
    assert [p["name"] for p in queries.params] == ["user"]
    assert queries.only_attack_types == list(sign_in.QUERY_CLASSES)
    assert compare.only_attack_types == ["type_juggling"]


@pytest.mark.parametrize("target", [
    request("http://app.test/oauth/token"), request("http://app.test/saml/login"),
    request("http://app.test/logout"), request("http://app.test/login", {"user": "alice"}),
    request("http://app.test/login", method="GET"),
])
def test_relays_and_other_requests_are_left_alone(target) -> None:
    assert sign_in.parts(target) == []


def test_a_retest_of_one_class_and_parameter_still_knows_the_form() -> None:
    target = request()
    target.params = target.params[:1]
    (part,) = sign_in.parts(target, ["sqli"])
    assert part.only_attack_types == ["sqli"] and [p["name"] for p in part.params] == ["user"]
    assert sign_in.parts(target, ["xss"]) == []


def scan(target):
    attempts = []

    def handle(sent: httpx.Request) -> httpx.Response:
        try:
            fields = json.loads(sent.content or b"{}")
        except ValueError:
            return httpx.Response(400)
        attempts.append(fields)
        status, content_type, text = lab_app.answer(sent.url.path, fields)
        return httpx.Response(status, text=text, headers={"content-type": content_type})

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
            return await Coordinator.run(target, client, use_llm_planner=False, use_llm_validator=False,
                                         budget_seconds=60)
    with patch("dast.ai.bedrock_client.invoke", side_effect=RuntimeError("no provider")):
        return asyncio.run(go()), attempts


def test_off_by_default_sends_nothing_and_says_so() -> None:
    with patch("dast.proxy.plugin_manager.log_event") as log:
        found, attempts = scan(request())
    assert found == [] and attempts == []
    assert any("NOT tested" in str(call) for call in log.call_args_list)


def test_flaw_is_found_and_the_account_sees_few_wrong_passwords(monkeypatch) -> None:
    # sqli waits for real delays (about 10 s a scan); the live benchmark covers it.
    monkeypatch.setattr(sign_in, "QUERY_CLASSES", ("nosql", "ldap", "xpath"))

    async def no_delay(_host):
        return 0.0
    monkeypatch.setattr(active_checks, "_get_probe_delay", no_delay)
    found, attempts = scan(request(test_sign_in=True))
    assert [f.attack_type for f in found] == ["type_juggling"]
    wrong = [a for a in attempts if a.get("user") == "alice" and a.get("password") not in (LOGIN["password"], True)]
    assert len(wrong) <= 4
    assert scan(request("http://app.test/fixed/sign-in", test_sign_in=True))[0] == []
