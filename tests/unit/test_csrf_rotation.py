"""Per-probe re-extraction of a rotating form CSRF token."""

import itertools
from types import SimpleNamespace
from unittest.mock import MagicMock
from urllib.parse import parse_qs, urlparse

import pytest

from dast.agents.probe_common import send_probe
from dast.scanners.active_checks import CheckTarget

FORM = "http://app.test/vulnerabilities/sqli/"


def _page(token):
    return SimpleNamespace(status_code=200, headers={},
                           text=f"<form><input type='hidden' name='user_token' value='{token}' /></form>")


def _target(location="query"):
    if location == "query":
        return CheckTarget(method="GET", url=f"{FORM}?id=1&user_token=OLD", headers={"cookie": "s=1"},
                           body=None, params=[{"name": "id", "location": "query", "value": "1"},
                                              {"name": "user_token", "location": "query", "value": "OLD"}],
                           csrf_form={"param": "user_token", "location": "query", "source_url": FORM})
    return CheckTarget(method="POST", url=FORM, headers={"content-type": "application/x-www-form-urlencoded"},
                       body="id=1&user_token=OLD",
                       params=[{"name": "id", "location": "body", "value": "1"}],
                       csrf_form={"param": "user_token", "location": "body", "source_url": FORM})


class _Server:
    def __init__(self, rotating=True):
        self.n = itertools.count(1)
        self.rotating = rotating
        self.gets = 0
        self.probes = []

    async def __call__(self, client, method, url, headers, body, **kw):
        if method == "GET" and url == FORM:
            self.gets += 1
            return _page(f"T{next(self.n)}" if self.rotating else "STATIC")
        self.probes.append((url, body))
        return SimpleNamespace(status_code=200, headers={}, text="ok")


def _sent_token(url, body):
    q = parse_qs(urlparse(url).query) if body is None else parse_qs(body)
    return q["user_token"][0]


@pytest.mark.asyncio
@pytest.mark.parametrize("location", ["query", "body"])
async def test_rotating_token_is_fetched_before_every_probe(location) -> None:
    srv = _Server(rotating=True)
    t = _target(location)
    for p in ("'", '"', ")"):
        await send_probe(t, MagicMock(), t.params[0], p, send=srv)
    assert [_sent_token(u, b) for u, b in srv.probes] == ["T1", "T2", "T3"]
    assert t.csrf_form["state"] == "rotating"


@pytest.mark.asyncio
async def test_static_token_stops_fetching_after_two_reads() -> None:
    srv = _Server(rotating=False)
    t = _target()
    for p in range(5):
        await send_probe(t, MagicMock(), t.params[0], str(p), send=srv)
    assert srv.gets == 2
    assert {_sent_token(u, b) for u, b in srv.probes} == {"STATIC"}


@pytest.mark.asyncio
async def test_fuzzing_the_token_param_itself_is_untouched() -> None:
    srv = _Server()
    t = _target()
    await send_probe(t, MagicMock(), t.params[1], "PAYLOAD", send=srv)
    assert srv.gets == 0 and _sent_token(*srv.probes[0]) == "PAYLOAD"


@pytest.mark.asyncio
async def test_page_without_token_gives_up_quietly() -> None:
    async def srv(client, method, url, headers, body, **kw):
        return SimpleNamespace(status_code=200, headers={}, text="<html>no form</html>")
    t = _target()
    calls = MagicMock(side_effect=srv)
    for p in ("a", "b"):
        await send_probe(t, MagicMock(), t.params[0], p, send=calls)
    assert t.csrf_form["state"] == "static"
    assert calls.call_count == 3  # one failed refresh, then only probes


def test_adapter_detects_token_param_and_same_host_referer() -> None:
    from dast.proxy.check_target_adapter import _csrf_form_spec
    entry = SimpleNamespace(url="http://app.test/do?x=1",
                            request_headers={"Referer": "http://app.test/form"})
    params = [{"name": "x", "location": "query", "value": "1"},
              {"name": "authenticity_token", "location": "body", "value": "abc"}]
    assert _csrf_form_spec(entry, params) == {
        "param": "authenticity_token", "location": "body", "source_url": "http://app.test/form"}
    entry.request_headers = {"Referer": "http://evil.test/"}
    assert _csrf_form_spec(entry, params)["source_url"] == "http://app.test/do?x=1"
    assert _csrf_form_spec(entry, params[:1]) is None
