"""
Unit tests for the open-redirect agent's parameter selection.

The key guarantee: the agent only probes parameters that plausibly carry a
redirect destination — a redirect-suggestive NAME or a value that already looks
like a URL. It must NOT spray the canary into unrelated params (e.g. a flash
'message' field), which was pure noise and violated the "understand before
acting" rule.
"""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

from dast.agents import open_redirect_agent as orr


def _target(params, url="https://in.scope/page", method="GET"):
    t = MagicMock()
    t.method = method
    t.url = url
    t.headers = {"host": "in.scope"}
    t.body = None
    t.params = params
    return t


def _run(coro):
    return asyncio.run(coro)


def test_allowlist_bypass_canaries_embed_allowed_url_inside_canary():
    """The bypass keeps the allowlisted URL verbatim (so ``url.includes()``
    passes) while the browser lands on the canary host."""
    from dast.agents.open_redirect_agent import _allowlist_bypass_canaries

    allowed = "https://github.com/juice-shop/juice-shop"
    out = _allowlist_bypass_canaries(allowed)

    assert f"https://dast-redirect-canary.invalid/?{allowed}" in out
    assert all("dast-redirect-canary.invalid" in c for c in out)
    assert all(allowed in c for c in out)


def test_allowlist_bypass_only_generated_for_url_like_values():
    from dast.agents.open_redirect_agent import _allowlist_bypass_canaries

    assert _allowlist_bypass_canaries("hello") == []
    assert _allowlist_bypass_canaries("") == []


def test_allowlist_bypass_handles_relative_path_allowlists():
    from dast.agents.open_redirect_agent import _allowlist_bypass_canaries

    out = _allowlist_bypass_canaries("/home")
    assert "//dast-redirect-canary.invalid/home" in out
    assert "https://dast-redirect-canary.invalid/home" in out


def test_agent_confirms_allowlist_bypass_redirect():
    """End-to-end: param value is an allowlisted URL; the derived canary is
    accepted and the response Location points at the canary."""
    agent = orr.OpenRedirectAgent()
    allowed = "https://github.com/juice-shop/juice-shop"

    async def fake_send(client, method, url, headers, body, payload=None):
        accepted = bool(
            payload and "dast-redirect-canary.invalid" in payload and allowed in payload
        )
        r = MagicMock()
        r.status_code = 302 if accepted else 406
        r.text = ""
        r.headers = {"location": payload} if r.status_code == 302 else {}
        r.url = url
        r.request = MagicMock(method=method, url=url, headers={}, content=b"")
        return r

    target = _target(
        [{"name": "to", "value": allowed, "location": "query"}],
        url=f"https://in.scope/redirect?to={allowed}",
    )
    with patch.object(orr, "_send", new=AsyncMock(side_effect=fake_send)):
        findings = _run(agent.run(target, MagicMock()))

    assert len(findings) == 1
    assert findings[0].payload.endswith(allowed)
    assert findings[0].bypass_validation is True


def test_non_redirect_param_is_not_probed():
    """A param named 'message' with a plain string value is never a redirect
    sink — the agent must send zero probes."""
    agent = orr.OpenRedirectAgent()
    send = AsyncMock()
    target = _target([{"name": "message", "value": "hello", "location": "query"}])
    with patch.object(orr, "_send", new=send):
        findings = _run(agent.run(target, MagicMock()))
    assert findings == []
    assert send.call_count == 0, "non-redirect param must not be probed"


def test_redirect_named_param_is_probed():
    """A param named 'returnUrl' is a redirect candidate and must be probed."""
    agent = orr.OpenRedirectAgent()

    async def fake_send(client, method, url, headers, body, payload=None):
        r = MagicMock()
        r.status_code = 200
        r.text = "ok"
        r.headers = {}
        r.url = url
        r.request = MagicMock(method=method, url=url, headers={}, content=b"")
        return r

    target = _target([{"name": "returnUrl", "value": "/home", "location": "query"}])
    with patch.object(orr, "_send", new=AsyncMock(side_effect=fake_send)):
        _run(agent.run(target, MagicMock()))
        assert orr._send.call_count > 0, "redirect-named param must be probed"


def test_url_valued_param_is_probed():
    """A param whose current value already looks like a URL is a candidate even
    if its name is not redirect-suggestive."""
    agent = orr.OpenRedirectAgent()

    async def fake_send(client, method, url, headers, body, payload=None):
        r = MagicMock()
        r.status_code = 200
        r.text = "ok"
        r.headers = {}
        r.url = url
        r.request = MagicMock(method=method, url=url, headers={}, content=b"")
        return r

    target = _target([{"name": "img", "value": "https://cdn.example.com/x.png", "location": "query"}])
    with patch.object(orr, "_send", new=AsyncMock(side_effect=fake_send)):
        _run(agent.run(target, MagicMock()))
        assert orr._send.call_count > 0, "URL-valued param must be probed"


def _redirect_agent_findings(location_for, status=302, body=""):
    """Run the agent with every probe answered by ``location_for(payload)``."""
    agent = orr.OpenRedirectAgent()

    async def fake_send(client, method, url, headers, body_, payload=None):
        r = MagicMock()
        r.status_code = status
        r.text = body.format(payload=payload)
        r.headers = {"location": location_for(payload)} if status != 200 else {}
        r.url = url
        r.request = MagicMock(method=method, url=url, headers={}, content=b"")
        return r

    target = _target([{"name": "next", "value": "/home", "location": "query"}])
    with patch.object(orr, "_send", new=AsyncMock(side_effect=fake_send)):
        return _run(agent.run(target, MagicMock()))


def test_location_that_only_reflects_the_canary_is_not_a_redirect():
    """A same-site Location carrying the canary in its query string (the target
    bouncing to its own login page) never navigates off-site."""
    from urllib.parse import quote

    findings = _redirect_agent_findings(lambda p: f"/login?next={quote(p, safe='')}")
    assert findings == []
    findings = _redirect_agent_findings(lambda p: f"https://in.scope/login?next={p}")
    assert findings == []


def test_location_to_the_canary_host_is_a_redirect():
    findings = _redirect_agent_findings(lambda p: "//dast-redirect-canary.invalid/probe")
    assert findings and findings[0].attack_type == "open_redirect"


def test_meta_refresh_that_only_reflects_the_canary_is_not_a_redirect():
    page = '<meta http-equiv="refresh" content="0;url=/login?next={payload}">'
    assert _redirect_agent_findings(lambda p: "", status=200, body=page) == []
    off_site = '<meta http-equiv="refresh" content="0;url=https://dast-redirect-canary.invalid/x">'
    assert _redirect_agent_findings(lambda p: "", status=200, body=off_site)
