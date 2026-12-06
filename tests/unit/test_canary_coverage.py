"""Canary coverage: injection locations and signal shapes the canary pass must see.

The canary pass used to be query/body/path-only, so a header, cookie or
multipart injection surface never produced a signal; and it had no open-redirect
or boolean-SQLi canary at all. These tests pin the injectors and the signal
oracles without touching the network.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from unittest.mock import patch

import pytest

from dast.ai.coordinator import (
    _build_canary_combos,
    _canary_applies_to_param,
    _run_boolean_sqli_canary,
    _run_canary_probe,
    _send_canary_payload,
)
from dast.scanners.active_checks import CheckTarget


@dataclass
class _Resp:
    status_code: int = 200
    text: str = ""
    headers: dict = field(default_factory=lambda: {"content-type": "text/html"})

    @property
    def content(self) -> bytes:
        return self.text.encode()


def _target(params, headers=None, body=None, raw_body=None):
    return CheckTarget(
        method="GET", url="https://app.test/endpoint", headers=headers or {},
        body=body, params=params, raw_body=raw_body,
    )


# ── header / cookie / multipart injectors ──────────────────────────────────

@pytest.mark.asyncio
async def test_header_canary_injects_the_header():
    seen = {}

    async def fake_send(client, method, url, headers, body, payload=None, source="agent",
                        timeout=None, pace=True):
        seen["headers"] = headers
        return _Resp()

    param = {"name": "X-Tracking", "location": "header", "value": "abc"}
    with patch("dast.scanners.active_checks._send", new=fake_send):
        resp = await _send_canary_payload(None, _target([param]), param, "'")

    assert resp is not None
    assert seen["headers"]["X-Tracking"] == "'"


@pytest.mark.asyncio
async def test_cookie_canary_preserves_the_rest_of_the_jar():
    seen = {}

    async def fake_send(client, method, url, headers, body, payload=None, source="agent",
                        timeout=None, pace=True):
        seen["headers"] = headers
        return _Resp()

    param = {"name": "tracking", "location": "cookie", "value": "old"}
    target = _target([param], headers={"cookie": "session=abc; tracking=old"})
    with patch("dast.scanners.active_checks._send", new=fake_send):
        await _send_canary_payload(None, target, param, "'")

    cookie = seen["headers"]["Cookie"]
    assert "tracking='" in cookie
    assert "session=abc" in cookie


@pytest.mark.asyncio
async def test_multipart_canary_rewrites_the_raw_part():
    seen = {}

    async def fake_send(client, method, url, headers, body, payload=None, source="agent",
                        timeout=None, pace=True):
        seen["body"] = body
        return _Resp()

    boundary = "----dast"
    raw = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"comment\"\r\n\r\n"
        f"hello\r\n--{boundary}--\r\n"
    ).encode()
    param = {"name": "comment", "location": "multipart_body", "value": "hello"}
    with patch("dast.scanners.active_checks._send", new=fake_send):
        await _send_canary_payload(
            None, _target([param], headers={"content-type": f"multipart/form-data; boundary={boundary}"},
                          raw_body=raw),
            param, "<dast>")

    assert b"<dast>" in seen["body"]
    assert b"hello" not in seen["body"]


# ── open-redirect canary ──────────────────────────────────────────────────

def _redirect_param():
    return {"name": "to", "location": "query", "value": "https://github.com/juice-shop/juice-shop"}


@pytest.mark.asyncio
async def test_open_redirect_canary_signals_on_canary_location():
    async def fake_send(*a, **k):
        return _Resp(302, headers={"location": "https://dast-redirect-canary.invalid/probe"})

    with patch("dast.scanners.active_checks._send", new=fake_send):
        hit = await _run_canary_probe(
            None, _target([_redirect_param()]), _redirect_param(), "open_redirect", "")

    assert hit is True


@pytest.mark.asyncio
async def test_open_redirect_canary_ignores_allowlisted_redirect():
    async def fake_send(*a, **k):
        return _Resp(302, headers={"location": "https://github.com/juice-shop/juice-shop"})

    with patch("dast.scanners.active_checks._send", new=fake_send):
        hit = await _run_canary_probe(
            None, _target([_redirect_param()]), _redirect_param(), "open_redirect", "")

    assert hit is False


@pytest.mark.asyncio
async def test_open_redirect_canary_accepts_meta_refresh():
    body = '<meta http-equiv="refresh" content="0;url=https://dast-redirect-canary.invalid/probe">'

    async def fake_send(*a, **k):
        return _Resp(200, text=body)

    with patch("dast.scanners.active_checks._send", new=fake_send):
        hit = await _run_canary_probe(
            None, _target([_redirect_param()]), _redirect_param(), "open_redirect", "")

    assert hit is True


@pytest.mark.asyncio
async def test_open_redirect_canary_ignores_plain_body_reflection():
    """Echoing the canary URL inside JSON/HTML prose is NOT a redirect signal."""
    body = '{"to": "https://dast-redirect-canary.invalid/probe"}'

    async def fake_send(*a, **k):
        return _Resp(200, text=body)

    with patch("dast.scanners.active_checks._send", new=fake_send):
        hit = await _run_canary_probe(
            None, _target([_redirect_param()]), _redirect_param(), "open_redirect", "")

    assert hit is False


def test_open_redirect_canary_only_targets_redirect_shaped_params():
    assert _canary_applies_to_param("open_redirect", {"name": "next", "value": "/home"}) is True
    assert _canary_applies_to_param("open_redirect", {"name": "q", "value": "https://x.test"}) is True
    assert _canary_applies_to_param("open_redirect", {"name": "q", "value": "apple"}) is False
    assert _canary_applies_to_param("sqli", {"name": "q", "value": "apple"}) is True


def test_header_and_cookie_canaries_are_capped_per_attack_type():
    """A request with a dozen headers/cookies must not multiply the canary pass
    into hundreds of requests. At most two secondary-location params per type."""
    params = [{"name": f"h{i}", "location": "header", "value": "x"} for i in range(8)]
    params += [{"name": "q", "location": "query", "value": "abc"}]
    combos = _build_canary_combos(["sqli", "xss"], params)
    for at in ("sqli", "xss"):
        chosen = [p for p, t in combos if t == at]
        assert len(chosen) == 3          # 2 headers + the query param
        assert all(p["location"] == "header" for p in chosen[:2])
        assert chosen[-1]["name"] == "q"


# ── boolean SQLi canary ───────────────────────────────────────────────────

def _bool_target():
    return _target([{"name": "q", "location": "query", "value": "apple"}],
                   headers={"content-type": "application/json"})


def _bool_send(long_body="A" * 500, short_body="B" * 20):
    from urllib.parse import unquote_plus

    async def fake_send(client, method, url, headers, body, payload=None, source="agent",
                        timeout=None, pace=True):
        haystack = unquote_plus(url) + (body or "")
        if "AND 1=2" in haystack or "AND 2=3" in haystack:
            return _Resp(200, short_body)
        return _Resp(200, long_body)

    return fake_send


@pytest.mark.asyncio
async def test_boolean_sqli_canary_requires_reproducible_differential():
    with patch("dast.scanners.active_checks._send", new=_bool_send()):
        hit = await _run_boolean_sqli_canary(None, _bool_target(), _bool_target().params[0])
    assert hit is True


@pytest.mark.asyncio
async def test_boolean_sqli_canary_rejects_constant_page():
    async def constant_send(*a, **k):
        return _Resp(200, "A" * 500)

    with patch("dast.scanners.active_checks._send", new=constant_send):
        hit = await _run_boolean_sqli_canary(None, _bool_target(), _bool_target().params[0])
    assert hit is False
