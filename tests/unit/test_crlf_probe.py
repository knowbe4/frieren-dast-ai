"""The CRLF probe against a real server: the live lab's routes that copy a value into a header.

A mocked client would not do here. The question is what the server gets after decoding the
URL, and whether httpx accepts to send the request at all.
"""

from __future__ import annotations

import threading
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from dast.agents.discovery_agent import DiscoveryAgent
from dast.scanners.active_checks import CheckTarget, check_crlf, crlf_cookie_set
from tests.live import lab_app


@contextmanager
def _lab():
    """The lab on a free port, with the request targets it received."""
    seen: list = []

    class Handler(lab_app._Handler):
        def _serve(self) -> None:
            seen.append(self.path)
            super()._serve()

        do_GET = do_POST = _serve

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", seen
    finally:
        server.shutdown()
        server.server_close()


async def _agent(target, client):
    return await DiscoveryAgent()._check_crlf(target, client)


async def _scan(check, path: str, method: str = "GET"):
    param = urlsplit(path).query.partition("=")[0]
    with _lab() as (base, seen):
        target = CheckTarget(method=method, url=base + path, headers={}, body=None,
                             params=[{"name": param, "location": "query", "value": "x"}])
        async with httpx.AsyncClient(trust_env=False, timeout=5) as client:
            findings = await check(target, client)
    return findings, seen[1:]  # the first request is the baseline


both_checks = pytest.mark.parametrize("check", [_agent, check_crlf])


@both_checks
@pytest.mark.parametrize("method", ["GET", "POST"])
async def test_a_value_copied_into_a_header_is_found_with_one_probe(check, method):
    findings, probes = await _scan(check, "/open/language?lang=en", method)
    assert [(f.attack_type, f.parameter) for f in findings] == [("crlf", "lang")]
    assert len(probes) == 1
    # The server gets a line break after decoding once, not the text "%0d%0a".
    assert "\r\n" in parse_qs(urlsplit(probes[0]).query)["lang"][0]
    # The reported payload is what the URL held, so the request can be repeated by hand.
    assert findings[0].payload in probes[0]


@both_checks
async def test_a_filter_before_a_second_decoding_is_passed_with_the_encoded_form(check):
    findings, probes = await _scan(check, "/open/region?region=north")
    assert [(f.attack_type, f.parameter) for f in findings] == [("crlf", "region")]
    assert len(probes) == 2
    assert findings[0].payload in probes[1]


@both_checks
@pytest.mark.parametrize("path", ["/fixed/language?lang=en", "/fixed/region?region=north"])
async def test_the_fixed_twin_is_not_reported(check, path):
    findings, _ = await _scan(check, path)
    assert findings == []


@both_checks
async def test_a_value_that_reaches_no_header_costs_one_probe(check):
    findings, probes = await _scan(check, "/open/shop?page=1")
    assert findings == []
    assert len(probes) == 1


async def test_the_finding_is_proven_by_the_agent_itself():
    findings, _ = await _scan(_agent, "/open/language?lang=en")
    assert findings[0].bypass_validation is True
    assert "crlf=injected" in findings[0].raw_response


@pytest.mark.parametrize(("cookies", "expected"), [
    (["crlf=injected"], True),
    (["session=1; Path=/", "crlf=injected; Path=/"], True),
    (["lang=fooSet-Cookie:crlf=injected"], False),
    (["lang=foo%0D%0ASet-Cookie:crlf=injected"], False),
    ([], False),
])
def test_only_a_cookie_of_its_own_counts(cookies, expected):
    response = httpx.Response(200, headers=[("set-cookie", value) for value in cookies])
    assert crlf_cookie_set(response) is expected


def test_no_answer_is_not_a_cookie():
    assert crlf_cookie_set(None) is False
