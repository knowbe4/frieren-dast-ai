"""Type juggling agent against sign-ins that compare as PHP 7, PHP 8 and safe code do."""

import asyncio
import json
from unittest.mock import patch
from urllib.parse import parse_qsl, urlsplit

import httpx
import pytest

from dast.agents.type_juggling_agent import TypeJugglingAgent, secret_params
from dast.ai.coordinator import _select_attack_types_for_params
from dast.scanners.active_checks import CheckTarget

SECRET = "correct horse"


def loose_equal(a, b, php=7) -> bool:
    """PHP ``==`` for the types JSON has, compared with a text secret."""
    if isinstance(a, bool):
        return a == bool(b)
    if isinstance(a, int):
        return (a == 0) if php < 8 else str(a) == b
    return a == b


def json_app(check):
    def app(_url, body, _headers):
        ok = check(json.loads(body))
        if isinstance(ok, int) and not isinstance(ok, bool):
            return httpx.Response(ok, json={"error": "password must be a string"})
        if ok:
            return httpx.Response(200, json={"message": "Welcome back", "session": "s-1"},
                                  headers={"set-cookie": "sid=1; HttpOnly"})
        return httpx.Response(200, json={"message": "Wrong user or password"})
    return app


def scan(app, body, *, ctype="application/json", method="POST", url="http://t.example/login", params=None, log=None):
    if params is None:
        fields = json.loads(body) if "json" in ctype else dict(parse_qsl(body))
        params = [{"name": k, "location": "body", "value": str(v)} for k, v in fields.items()]
    target = CheckTarget(method=method, url=url, headers={"content-type": ctype}, body=body, params=params)

    async def send(_client, method, url, headers, body, **kwargs):
        assert kwargs.get("use_cookie_jar") is False
        if log is not None:
            log.append(body or url)
        resp = app(url, body, headers)
        resp.request = httpx.Request(method, url, headers=headers, content=body)
        return resp
    with patch("dast.agents.type_juggling_agent._send", new=send):
        return asyncio.run(TypeJugglingAgent().run(target, None))


LOGIN = json.dumps({"user": "alice", "password": SECRET})


@pytest.mark.parametrize("check,shown", [
    (lambda d: loose_equal(d["password"], SECRET), "true"),
    (lambda d: loose_equal(d["password"], SECRET, php=8), "true"),
    (lambda d: d["password"] == 0 and d["password"] is not False or d["password"] == SECRET, "0"),   # MySQL
], ids=["php7", "php8", "mysql"])
def test_json_value_of_another_type_is_accepted(check, shown) -> None:
    log: list = []
    found = scan(json_app(check), LOGIN, log=log)
    assert len(found) == 1
    finding = found[0]
    assert (finding.attack_type, finding.severity, finding.proof_level) == ("type_juggling", "critical", 3)
    assert f"sent as {shown}" in finding.evidence
    assert SECRET not in finding.evidence + finding.probe_request + finding.payload
    assert len(log) <= 9


def test_nested_field() -> None:
    body = json.dumps({"login": {"user": "alice", "password": SECRET}})
    app = json_app(lambda d: loose_equal(d["login"]["password"], SECRET))
    params = [{"name": "login.password", "location": "body", "value": SECRET}]
    assert len(scan(app, body, params=params)) == 1


def _form_app(accepts):
    def app(url, body, _headers):
        fields = dict(parse_qsl(body or urlsplit(url).query, keep_blank_values=True))
        ok = accepts(fields)
        return httpx.Response(302 if ok else 200, text="" if ok else "Wrong password",
                              headers={"location": "/home"} if ok else {})
    return app


def test_list_where_strcmp_expects_text() -> None:
    php7 = _form_app(lambda f: "password[]" in f or f.get("password") == SECRET)
    found = scan(php7, f"user=alice&password={SECRET}".replace(" ", "+"),
                 ctype="application/x-www-form-urlencoded")
    assert len(found) == 1 and found[0].payload == "password[]=zqd"
    found = scan(php7, None, method="GET", url=f"http://t.example/f?password={SECRET.replace(' ', '+')}",
                 params=[{"name": "password", "location": "query", "value": SECRET}])
    assert len(found) == 1


@pytest.mark.parametrize("check", [
    lambda d: d["password"] is not True and d["password"] == SECRET,   # strict
    lambda d: 400 if not isinstance(d["password"], str) else d["password"] == SECRET,
    lambda d: True,                                                    # the secret is ignored
    lambda d: False,                                                   # the captured secret expired
    lambda d: not isinstance(d["password"], str) or d["password"] == SECRET,   # any other type skips the check
], ids=["strict", "validated", "ignored", "expired", "any-type"])
def test_other_behaviours_are_not_reported_as_juggling(check) -> None:
    assert scan(json_app(check), LOGIN) == []


def test_missing_field_that_is_accepted_is_another_flaw() -> None:
    app = _form_app(lambda f: "password" not in f or f["password"] == SECRET)
    assert scan(app, f"user=alice&password={SECRET}".replace(" ", "+"),
                ctype="application/x-www-form-urlencoded") == []


def test_clean_sign_in_sees_few_refused_attempts() -> None:
    log: list = []
    scan(json_app(lambda d: isinstance(d["password"], str) and d["password"] == SECRET), LOGIN, log=log)
    assert len(log) == 3


def test_only_requests_with_a_secret_are_candidates() -> None:
    def target(name, value="abc"):
        return CheckTarget(method="POST", url="http://t.example/x", headers={}, body=f"{name}={value}",
                           params=[{"name": name, "location": "body", "value": value}])
    for name in ("password", "otp", "reset_token", "sig", "couponCode"):
        assert secret_params(target(name)), name
        assert "type_juggling" in _select_attack_types_for_params(target(name), None)
    for name in ("csrf_token", "comment", "zip_code", "design"):
        assert not secret_params(target(name)), name
