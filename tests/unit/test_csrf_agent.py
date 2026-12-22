"""
Unit tests for CsrfAgent — focused on the hardened tokenless-request check
(Check 4), which must fire ONLY when every affirmative CSRF precondition holds
(ambient cookie auth + no token + no SameSite=Strict/Lax + server ignores
Origin/Referer), not on the weak "forged Origin returned 200" signal alone.
HTTP layer mocked via dast.agents.csrf_agent._send.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from dast.agents.csrf_agent import (
    CsrfAgent,
    _request_carries_cookie_auth,
    _samesite_protects,
)
from dast.scanners.active_checks import CheckTarget


def _target(headers=None, body="ip=127.0.0.1&Submit=Submit", params=None):
    return CheckTarget(
        method="POST",
        url="https://example.com/exec/",
        headers=headers if headers is not None else {"cookie": "PHPSESSID=abc; security=low"},
        body=body,
        params=params or [{"name": "ip", "location": "body", "value": "127.0.0.1"}],
    )


def _resp(status=200, text="ok", set_cookie=None):
    m = MagicMock()
    m.status_code = status
    m.content = text.encode()
    m.text = text
    hdrs = MagicMock()
    hdrs.get_list.return_value = [set_cookie] if set_cookie else []
    m.headers = hdrs
    return m


# ── helper: cookie-auth detection ────────────────────────────────────────────

def test_request_carries_cookie_auth_true_with_cookie_header():
    assert _request_carries_cookie_auth(_target(headers={"cookie": "sid=1"})) is True


def test_request_carries_cookie_auth_false_without_cookie():
    assert _request_carries_cookie_auth(
        _target(headers={"authorization": "Bearer x"})
    ) is False


# ── helper: SameSite protection detection ────────────────────────────────────

@pytest.mark.parametrize("cookie,protected", [
    ("sid=1; SameSite=Strict", True),
    ("sid=1; samesite=lax", True),
    ("sid=1; SameSite=None", False),
    ("sid=1", False),
    (None, False),
])
def test_samesite_protects(cookie, protected):
    assert _samesite_protects(_resp(set_cookie=cookie)) is protected


# ── Check 4: positive — all preconditions hold (DVWA /exec/ shape) ───────────

@pytest.mark.asyncio
async def test_tokenless_cookie_auth_no_samesite_flags_csrf():
    target = _target()  # cookie auth, no token param/header

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None, **kw):
        if not any(k.lower() == "cookie" for k in (headers or {})):
            return _resp(302, "")  # cookie-authenticated: no cookie -> login redirect
        return _resp(200, "ping ok")  # server ignores Origin -> similar response

    with patch("dast.agents.csrf_agent._send", side_effect=fake_send):
        findings = await CsrfAgent().run(target, MagicMock())

    assert len(findings) == 1
    assert findings[0].attack_type == "csrf"
    assert findings[0].cwe == "CWE-352"
    assert "SameSite" in findings[0].title
    # Every precondition was proven deterministically, so this must not depend
    # on the LLM validator (which is unavailable in no-AI mode).
    assert findings[0].bypass_validation is True


# ── Check 4: negative — no cookie (header/bearer auth) is not CSRF ───────────

@pytest.mark.asyncio
async def test_no_cookie_auth_does_not_flag_csrf():
    target = _target(headers={"authorization": "Bearer token", "content-type": "text/plain"})

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        return _resp(200, "ping ok")

    with patch("dast.agents.csrf_agent._send", side_effect=fake_send):
        findings = await CsrfAgent().run(target, MagicMock())

    assert findings == []


# ── Check 4: negative — SameSite=Strict session cookie mitigates CSRF ────────

@pytest.mark.asyncio
async def test_samesite_strict_session_cookie_does_not_flag_csrf():
    target = _target()

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        # Baseline re-sets the session cookie as SameSite=Strict -> protected.
        return _resp(200, "ping ok", set_cookie="PHPSESSID=abc; SameSite=Strict")

    with patch("dast.agents.csrf_agent._send", side_effect=fake_send):
        findings = await CsrfAgent().run(target, MagicMock())

    assert findings == []


# ── Check 4: negative — server validates Origin/Referer (forged Origin blocked) ─

@pytest.mark.asyncio
async def test_origin_validation_blocks_finding():
    target = _target()
    calls = {"n": 0}

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        calls["n"] += 1
        # First call = baseline (200). Second = cross-origin probe rejected (403).
        if headers.get("Origin") == "https://evil.example.com":
            return _resp(403, "forbidden")
        return _resp(200, "ping ok")

    with patch("dast.agents.csrf_agent._send", side_effect=fake_send):
        findings = await CsrfAgent().run(target, MagicMock())

    assert findings == []
    assert calls["n"] == 2  # baseline + cross-origin probe both sent


@pytest.mark.asyncio
async def test_bearer_api_with_incidental_cookie_is_not_csrf():
    """A Bearer-authenticated endpoint that also carries an incidental cookie
    (e.g. language/analytics) must not FP: Check 4 strips Authorization on the
    forged cross-origin replay, so the server rejects with 401."""
    target = _target(headers={
        "cookie": "language=en",
        "authorization": "Bearer secret-jwt",
        "content-type": "application/x-www-form-urlencoded",
    })

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        hdrs = {k.lower(): v for k, v in (headers or {}).items()}
        if hdrs.get("authorization") == "Bearer secret-jwt":
            return _resp(200, "ok")
        return _resp(401, "unauthorized")

    with patch("dast.agents.csrf_agent._send", side_effect=fake_send):
        findings = await CsrfAgent().run(target, MagicMock())

    assert findings == []


@pytest.mark.asyncio
async def test_strict_json_post_rejecting_text_plain_is_not_csrf():
    """A cookie-authenticated JSON POST that enforces Content-Type: application/json
    (rejects text/plain with 415) cannot be forged by a cross-site <form>."""
    target = _target(
        headers={"cookie": "sid=abc", "content-type": "application/json"},
        body='{"amount": 100}',
    )

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        hdrs = {k.lower(): v for k, v in (headers or {}).items()}
        if "application/json" in hdrs.get("content-type", ""):
            return _resp(200, '{"ok": true}')
        return _resp(415, "Unsupported Media Type")

    with patch("dast.agents.csrf_agent._send", side_effect=fake_send):
        findings = await CsrfAgent().run(target, MagicMock())

    assert findings == []


@pytest.mark.asyncio
async def test_non_simple_method_patch_is_not_flagged_by_check4():
    """PUT/PATCH/DELETE always trigger a CORS preflight in browsers and are not
    directly forgeable by Check 4's cross-site <form> model."""
    target = CheckTarget(
        method="PATCH",
        url="https://example.com/api/profile",
        headers={"cookie": "sid=abc", "content-type": "text/plain"},
        body="name=x",
        params=[{"name": "name", "location": "body", "value": "x"}],
    )

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        return _resp(200, "ok")

    with patch("dast.agents.csrf_agent._send", side_effect=fake_send):
        findings = await CsrfAgent().run(target, MagicMock())

    assert findings == []


@pytest.mark.asyncio
async def test_samesite_from_cookie_jar_prevents_check4_fp():
    """Session cookie set with SameSite=Lax at /login (not re-emitted on POST)
    is carried in target.cookie_samesite and prevents a Check 4 FP."""
    target = _target()
    target.cookie_samesite = {"phpsessid": "lax"}

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        return _resp(200, "ping ok")  # no Set-Cookie on the POST response

    with patch("dast.agents.csrf_agent._send", side_effect=fake_send):
        findings = await CsrfAgent().run(target, MagicMock())

    assert findings == []


@pytest.mark.asyncio
async def test_incidental_samesite_cookie_does_not_mask_unprotected_session_cookie():
    """A non-session cookie (e.g. theme=dark; SameSite=Lax) must not suppress
    a real CSRF when the session cookie (PHPSESSID) has no SameSite."""
    target = _target(headers={"cookie": "PHPSESSID=abc; theme=dark"})
    target.cookie_samesite = {"theme": "lax"}

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None, **kw):
        if not any(k.lower() == "cookie" for k in (headers or {})):
            return _resp(302, "")
        return _resp(200, "ping ok")

    with patch("dast.agents.csrf_agent._send", side_effect=fake_send):
        findings = await CsrfAgent().run(target, MagicMock())

    assert len(findings) == 1
    assert findings[0].attack_type == "csrf"


def test_session_store_and_adapter_propagate_cookie_samesite():
    """Set-Cookie SameSite observed on /login flows through SessionStore into
    CheckTarget.cookie_samesite for subsequent POSTs on the same host."""
    from dast.proxy.check_target_adapter import _entry_to_check_target
    from dast.proxy.session_store import SessionStore

    store = SessionStore()
    login_id = store.new_entry("POST", "https://example.com/login", {}, b"u=a&p=b")
    store.complete_entry(
        login_id, 200,
        {"content-type": "text/html", "set-cookie": "PHPSESSID=abc; Path=/; HttpOnly; SameSite=Lax"},
        b"ok", 5.0,
    )
    post_id = store.new_entry(
        "POST", "https://example.com/exec/",
        {"cookie": "PHPSESSID=abc", "content-type": "application/x-www-form-urlencoded"},
        b"ip=127.0.0.1",
    )
    store.complete_entry(post_id, 200, {"content-type": "text/html"}, b"ok", 5.0)

    target = _entry_to_check_target(store.get_entry(post_id), store=store)
    assert target is not None
    assert target.cookie_samesite == {"phpsessid": "lax"}

@pytest.mark.asyncio
async def test_get_method_is_skipped():
    target = CheckTarget(
        method="GET", url="https://example.com/x", headers={"cookie": "sid=1"},
        body=None, params=[],
    )
    findings = await CsrfAgent().run(target, MagicMock())
    assert findings == []


# ── Check 2: random-token swap targets the HEADER, and body swap is guarded ───

def _hdr_target():
    # SPA double-submit: the CSRF token lives in a header; a body field also matches
    # the csrf name regex (authenticity_token) — the old code falsely swapped that.
    return CheckTarget(
        method="POST",
        url="https://app.example.com/app/backend/x",
        headers={"cookie": "_knowbe4_session_new=abc", "x-csrf-token": "REALTOKEN123"},
        body="authenticity_token=REALTOKEN123&data=1",
        params=[{"name": "authenticity_token", "location": "body", "value": "REALTOKEN123"}],
    )


@pytest.mark.asyncio
async def test_random_token_swaps_the_header_and_fires_when_any_value_accepted():
    # Vulnerable app: accepts ANY token value → the HEADER swap must flag it.
    async def _send(client, method, url, headers, body):
        return _resp(201, "created")
    with patch("dast.agents.csrf_agent._send", new=_send):
        findings = await CsrfAgent().run(_hdr_target(), MagicMock())
    rt = [f for f in findings if f.title == "CSRF — Random Token Accepted"]
    assert rt, "expected a Random Token Accepted finding from the header swap"
    f = rt[0]
    assert f.parameter.lower() == "x-csrf-token"          # swapped the HEADER, not the body
    assert "x-csrf-token" in f.payload.lower()
    assert "..." not in f.payload                          # full value, so the UI can highlight it


@pytest.mark.asyncio
async def test_body_param_swap_not_a_false_positive_when_header_token_validated():
    # Correctly-protected app: accepts ONLY when the real header token is present.
    async def _send(client, method, url, headers, body):
        hv = {k.lower(): v for k, v in (headers or {}).items()}
        return _resp(201, "created") if hv.get("x-csrf-token") == "REALTOKEN123" else _resp(403, "forbidden")
    with patch("dast.agents.csrf_agent._send", new=_send):
        findings = await CsrfAgent().run(_hdr_target(), MagicMock())
    # Header swap → 403 (rejected), body swap guarded off → NO Random/Removal false positive.
    assert not [f for f in findings if "Random Token" in f.title], findings
    assert not [f for f in findings if "Removal" in f.title], findings


# ── Check 4: deterministic-confirmation guards (review regressions) ──────────

def _lower(headers):
    return {k.lower(): v for k, v in (headers or {}).items()}


@pytest.mark.asyncio
async def test_custom_auth_header_is_not_forwarded_in_forged_replay():
    """A cookie + custom X-Auth-Token endpoint: a cross-site <form> cannot send
    X-Auth-Token, so the forged replay must drop it (allowlist), and the server's
    401 then proves the request is not forgeable -> no finding."""
    target = _target(headers={
        "cookie": "sid=abc",
        "x-auth-token": "secret",
        "content-type": "application/x-www-form-urlencoded",
    })
    seen = []

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None, **kw):
        hdrs = _lower(headers)
        seen.append(hdrs)
        if hdrs.get("x-auth-token") == "secret":
            return _resp(200, "saved ok")
        return _resp(401, "unauthorized")

    with patch("dast.agents.csrf_agent._send", side_effect=fake_send):
        findings = await CsrfAgent().run(target, MagicMock())

    assert findings == []
    forged = [h for h in seen if h.get("origin") == "https://evil.example.com"]
    assert forged and all("x-auth-token" not in h for h in forged)


def test_forged_headers_are_an_allowlist_of_form_sendable_headers():
    from dast.agents.csrf_agent import _build_forged_cross_origin_headers

    forged = _lower(_build_forged_cross_origin_headers({
        "Cookie": "sid=abc",
        "Content-Type": "application/json",
        "Accept": "*/*",
        "Accept-Language": "en",
        "User-Agent": "UA",
        "X-Auth-Token": "secret",
        "X-Session-Id": "s1",
        "Authorization": "Bearer x",
        "X-Api-Key": "k",
        "Origin": "https://app.example.com",
        "Referer": "https://app.example.com/page",
    }))
    assert forged["cookie"] == "sid=abc"
    assert forged["content-type"] == "text/plain"
    assert forged["origin"] == "https://evil.example.com"
    assert forged["referer"] == "https://evil.example.com/attack.html"
    for gone in ("x-auth-token", "x-session-id", "authorization", "x-api-key"):
        assert gone not in forged


@pytest.mark.asyncio
async def test_forged_replay_accepted_without_any_cookie_is_not_deterministic():
    """Only a tracking cookie (_ga) and the endpoint accepts the forged request
    even with NO cookie at all -> authority is not cookie-borne; the finding must
    go to the Red Team (bypass_validation=False), not be auto-confirmed."""
    target = _target(headers={
        "cookie": "_ga=GA1.2.111.222",
        "content-type": "application/x-www-form-urlencoded",
    })

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None, **kw):
        return _resp(200, "saved ok")  # accepted with or without the cookie

    with patch("dast.agents.csrf_agent._send", side_effect=fake_send):
        findings = await CsrfAgent().run(target, MagicMock())

    assert len(findings) == 1
    assert findings[0].bypass_validation is False


@pytest.mark.asyncio
async def test_no_cookie_control_is_sent_without_cookie_and_without_cookie_jar():
    target = _target()
    controls = []

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None, **kw):
        hdrs = _lower(headers)
        if hdrs.get("origin") == "https://evil.example.com" and "cookie" not in hdrs:
            controls.append(kw)
            return _resp(302, "")
        return _resp(200, "ping ok")

    with patch("dast.agents.csrf_agent._send", side_effect=fake_send):
        findings = await CsrfAgent().run(target, MagicMock())

    assert len(controls) == 1
    assert controls[0].get("use_cookie_jar") is False
    assert len(findings) == 1 and findings[0].bypass_validation is True


@pytest.mark.asyncio
async def test_forged_replay_with_error_body_is_not_deterministic():
    """200 of similar size but the body is an application error -> not proven
    accepted; must not be auto-confirmed."""
    target = _target(headers={
        "cookie": "sid=abc",
        "content-type": "application/x-www-form-urlencoded",
    })

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None, **kw):
        hdrs = _lower(headers)
        if "cookie" not in hdrs:
            return _resp(401, "unauthorized")
        if hdrs.get("origin") == "https://evil.example.com":
            return _resp(200, '{"success":false,"error":"bad origin"}')
        return _resp(200, '{"success":true,"result":"saved ok!!"}')

    with patch("dast.agents.csrf_agent._send", side_effect=fake_send):
        findings = await CsrfAgent().run(target, MagicMock())

    assert all(f.bypass_validation is False for f in findings)


@pytest.mark.asyncio
async def test_forged_replay_with_dissimilar_content_is_not_deterministic():
    """Same size, 200, but entirely different content (e.g. a login/landing
    page) -> not proven accepted; must not be auto-confirmed."""
    target = _target(headers={
        "cookie": "sid=abc",
        "content-type": "application/x-www-form-urlencoded",
    })
    baseline = "<html><body><p>Your settings were saved.</p></body></html>"
    other = "<div class='x'>" + "Z" * (len(baseline) - 21) + "</div>"

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None, **kw):
        hdrs = _lower(headers)
        if "cookie" not in hdrs:
            return _resp(401, "unauthorized")
        if hdrs.get("origin") == "https://evil.example.com":
            return _resp(200, other)
        return _resp(200, baseline)

    with patch("dast.agents.csrf_agent._send", side_effect=fake_send):
        findings = await CsrfAgent().run(target, MagicMock())

    assert all(f.bypass_validation is False for f in findings)


def test_samesite_on_anti_csrf_cookie_does_not_stand_in_for_session_cookie():
    """csrftoken / XSRF-TOKEN match the session-cookie name heuristic ("token"),
    but SameSite on the anti-CSRF cookie says nothing about the session cookie."""
    target = _target(headers={"cookie": "csrftoken=t; sessionid=abc"})
    target.cookie_samesite = {"csrftoken": "lax"}
    assert _samesite_protects(_resp(), target) is False

    target = _target(headers={"cookie": "XSRF-TOKEN=t; sessionid=abc"})
    target.cookie_samesite = {"xsrf-token": "strict"}
    assert _samesite_protects(_resp(), target) is False

    # A genuinely protected session cookie still counts.
    target = _target(headers={"cookie": "csrftoken=t; sessionid=abc"})
    target.cookie_samesite = {"sessionid": "lax"}
    assert _samesite_protects(_resp(), target) is True


# ── X-Requested-With is a marker, not a token ────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("server_requires_it", [False, True])
async def test_requested_with_header_is_judged_by_the_cross_site_replay(server_requires_it):
    target = _target(headers={"cookie": "auth=abc", "X-Requested-With": "XMLHttpRequest"})

    async def fake_send(client, method, url, headers, body, **kwargs):
        names = {k.lower() for k in headers}
        allowed = "cookie" in names and (not server_requires_it or "x-requested-with" in names)
        return _resp(200, "saved") if allowed else _resp(403, "denied")

    with patch("dast.agents.csrf_agent._send", side_effect=fake_send):
        findings = await CsrfAgent().run(target, MagicMock())

    assert [f.bypass_validation for f in findings] == ([] if server_requires_it else [True])


@pytest.mark.parametrize("content_type,accept", [
    ("application/json", "application/json"),
    ("application/x-www-form-urlencoded", "*/*"),
])
def test_forged_api_call_asks_for_json(content_type, accept):
    from dast.agents.csrf_agent import _build_forged_cross_origin_headers

    forged = _lower(_build_forged_cross_origin_headers({"accept": "*/*", "Content-Type": content_type}))
    assert forged["accept"] == accept
