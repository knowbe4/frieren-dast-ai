"""Control-cookie detection and skipping."""

from types import SimpleNamespace
from unittest.mock import MagicMock

import httpx
import pytest

from dast.agents.probe_common import send_probe
from dast.scanners import control_cookies as cc
from dast.scanners.active_checks import CheckTarget

URL = "http://app.test/vulnerabilities/sqli/?id=1"


def _resp(status, set_cookies=(), location=None):
    headers = httpx.Headers([("set-cookie", c) for c in set_cookies]
                            + ([("location", location)] if location else []))
    return SimpleNamespace(status_code=status, headers=headers, text="", content=b"")


def _reset(status=302):
    return _resp(status, ["PHPSESSID=abc; path=/", "security=low"], "index.php")


def test_two_distinct_reset_strikes_mark_the_cookie() -> None:
    assert not cc.observe_cookie_probe(URL, "security", "' OR 1=1", _reset())
    assert not cc.is_control_cookie(URL, "security")
    assert not cc.observe_cookie_probe(URL, "security", "' OR 1=1", _reset())  # same payload
    assert cc.observe_cookie_probe(URL, "security", "<script>", _reset())
    assert cc.is_control_cookie(URL, "security")
    # Host-scoped, name-exact.
    assert cc.is_control_cookie("http://app.test/other", "security")
    assert not cc.is_control_cookie("http://other.test/", "security")
    assert not cc.is_control_cookie(URL, "theme")


@pytest.mark.parametrize("resp", [
    _resp(200, ["security=low"]),                         # 2xx: the value was processed
    _resp(302, ["PHPSESSID=abc"], "index.php"),           # redirect, but this cookie untouched
    _resp(302, [], "/login.php"),                         # no Set-Cookie at all
    None,                                                 # no response
])
def test_non_reset_responses_never_strike(resp) -> None:
    for payload in ("a", "b", "c"):
        cc.observe_cookie_probe(URL, "security", payload, resp)
    assert not cc.is_control_cookie(URL, "security")


def test_echoing_the_payload_back_is_not_a_reset() -> None:
    for payload in ("x1", "x2"):
        cc.observe_cookie_probe(URL, "pref", payload, _resp(302, [f"pref={payload}"]))
    assert not cc.is_control_cookie(URL, "pref")


def _target():
    return CheckTarget(method="GET", url=URL,
                       headers={"cookie": "security=low; PHPSESSID=abc"}, body=None, params=[])


@pytest.mark.asyncio
async def test_send_probe_learns_and_then_skips() -> None:
    sent = []

    async def transport(client, method, url, headers, body, **kw):
        sent.append(headers.get("cookie") or headers.get("Cookie"))
        return _reset()

    param = {"name": "security", "location": "cookie", "value": "low"}
    for payload in ("p1", "p2", "p3", "p4"):
        await send_probe(_target(), MagicMock(), param, payload, send=transport)
    assert len(sent) == 2  # two strikes, then nothing

    # Other params on the same request are still probed.
    await send_probe(_target(), MagicMock(), {"name": "id", "location": "query", "value": "1"},
                     "p5", send=transport)
    assert len(sent) == 3


def test_adapter_stops_offering_a_control_cookie() -> None:
    from dast.proxy.check_target_adapter import _extract_header_cookie_params
    entry = SimpleNamespace(url=URL, request_headers={"Cookie": "security=low; theme=dark"})
    names = lambda: {p["name"] for p in _extract_header_cookie_params(entry) if p["location"] == "cookie"}
    assert names() == {"security", "theme"}
    cc.observe_cookie_probe(URL, "security", "a", _reset())
    cc.observe_cookie_probe(URL, "security", "b", _reset())
    assert names() == {"theme"}
