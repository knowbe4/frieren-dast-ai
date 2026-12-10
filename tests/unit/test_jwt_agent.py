"""Unit tests for the JWT VulnAgent (dast/agents/jwt_agent.py).

Transport faked at `dast.agents.jwt_agent._SEND` (module-level import — probe
attempts are proxy-routed like every other agent). Pins: token discovery across
header/cookie/params, the enforcement precheck, the corrupted-signature negative
control, the acceptance heuristic, and the forgery attack set (alg:none /
weak-secret / escalation / kid).
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from dast.agents import jwt_agent
from dast.payloads.loader import get_payloads
from dast.scanners.active_checks import CheckTarget
from dast.utils.jwt import b64url_decode, build_token

_SECRET = "hwtest-secret-1"
_ORIG = build_token({"alg": "HS256", "typ": "JWT"},
                    {"sub": "1", "role": "user"}, secret=_SECRET)


def _resp(status=200, text="x" * 200):
    m = MagicMock()
    m.status_code = status
    m.text = text
    return m


def _bearer_token(headers) -> str:
    auth = headers.get("authorization", "")
    return auth[7:] if auth.lower().startswith("bearer ") else ""


def _is_control_token(token: str) -> bool:
    """Original header + claims verbatim, different signature = the control."""
    return (token != _ORIG
            and token.split(".")[:2] == _ORIG.split(".")[:2]
            and len(token.split(".")) == 3)


def _target(with_auth=True):
    headers = {"content-type": "application/json"}
    if with_auth:
        headers["authorization"] = f"Bearer {_ORIG}"
    return CheckTarget(
        method="GET", url="https://app.test/api/me", headers=headers, body=None,
        params=[{"name": "id", "location": "query", "value": "1"}],
    )


# ── discovery ────────────────────────────────────────────────────────────────

def test_find_jwts_authorization_cookie_and_param():
    from dast.utils.jwt import build_token
    cookie_token = build_token({"alg": "HS256", "typ": "JWT"},
                               {"sub": "2", "role": "admin"}, secret="other")
    param_token = build_token({"alg": "HS256", "typ": "JWT"},
                              {"sub": "3", "role": "user"}, secret="third")
    target = CheckTarget(
        method="GET", url="https://app.test/x",
        headers={"authorization": f"Bearer {_ORIG}",
                 "cookie": f"sid=abc; jwt_session={cookie_token}"},
        body=None,
        params=[{"name": "redirect", "location": "query", "value": param_token}],
    )
    found = jwt_agent._find_jwts(target)
    locations = [p["location"] for _, p in found]
    assert locations[0] == "header"
    assert "cookie" in locations
    # Budget cap: at most 2 distinct tokens per endpoint.
    assert len(found) <= jwt_agent._MAX_TOKENS
    assert jwt_agent.has_jwt_target(target) is True
    # The SAME token seen twice (header + param) dedups to one discovery.
    dup = jwt_agent._find_jwts(_target())
    assert len(dup) == 1


def test_query_param_token_detected_in_isolation():
    param_token = build_token({"alg": "HS256", "typ": "JWT"},
                              {"sub": "9", "role": "user"}, secret="k")
    target = CheckTarget(
        method="GET", url="https://app.test/x",
        headers={"content-type": "application/json"},
        body=None,
        params=[{"name": "token", "location": "query", "value": param_token}],
    )
    found = jwt_agent._find_jwts(target)
    assert len(found) == 1 and found[0][1]["location"] == "query"


def test_non_jwt_request_has_no_target():
    assert jwt_agent.has_jwt_target(_target(with_auth=False)) is False
    assert jwt_agent._find_jwts(_target(with_auth=False)) == []


# ── enforcement precheck ─────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_unenforced_endpoint_skips_forgery():
    """The unauthenticated replay looks like the baseline → no enforcement → no
    forgery testing (pure noise)."""
    target = _target()
    sends = []

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        sends.append(headers.get("authorization"))
        return _resp(200, "me-response-body-" + "x" * 180)  # same either way

    with patch.object(jwt_agent, "_SEND", new=fake_send):
        findings = await jwt_agent.JwtAgent().run(target, MagicMock())
    assert findings == []
    # TWO sends only: baseline + unauthenticated precheck — no forgery sweep.
    assert len(sends) == 2
    assert sends[1] == ""


# ── forgery acceptance ───────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_alg_none_forgery_accepted():
    """Baseline 401; the alg:none forged token returns 200 — the classic bypass."""
    target = _target()
    calls = []

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        calls.append(headers.get("authorization", ""))
        if headers.get("authorization", "").startswith("Bearer ey"):
            header = headers["authorization"][7:].split(".")[0]
            import base64, json
            padded = header + "=" * (-len(header) % 4)
            alg = json.loads(base64.urlsafe_b64decode(padded)).get("alg", "").lower()
            if alg == "none":
                return _resp(200, "admin-dashboard-body-" + "x" * 180)
            return _resp(401, "unauthorized")
        return _resp(401, "unauthorized")

    with patch.object(jwt_agent, "_SEND", new=fake_send):
        findings = await jwt_agent.JwtAgent().run(target, MagicMock())
    assert len(findings) == 1
    assert findings[0].cwe == "CWE-347"
    assert findings[0].confirmed is True
    assert findings[0].extracted_data["variant"].startswith("alg:none")
    assert len(calls) >= 3  # baseline + precheck + at least one forgery send


@pytest.mark.asyncio
async def test_weak_secret_resign_accepted():
    """A weak-secret re-sign is accepted (200 like baseline) → finding."""
    target = _target()
    # Baseline: 200 (operator is authed). A forged token with the ORIGINAL
    # claims re-signed by a weak HMAC secret is accepted; non-HS junk is not.
    # The server VERIFIES signatures (so the corrupted-signature control is
    # rejected) but its key is one of the weak secrets.
    weak_secrets = get_payloads("jwt", "weak_secrets") or []

    async def fake_send2(client, method, url, headers, body, payload=None, timeout=None):
        token = _bearer_token(headers)
        if token == _ORIG:
            return _resp(200, "me-response-body-" + "x" * 180)
        if token and jwt_agent.decode_jwt(token):
            header, claims = jwt_agent.decode_jwt(token)
            if claims.get("role") == "user" and any(
                    token == build_token(header, claims, secret=secret)
                    for secret in weak_secrets):
                return _resp(200, "me-response-body-" + "x" * 180)
        return _resp(401, "unauthorized")

    with patch.object(jwt_agent, "_SEND", new=fake_send2):
        findings = await jwt_agent.JwtAgent().run(target, MagicMock())
    assert len(findings) == 1
    assert any("weak secret" in f for f in [findings[0].extracted_data["variant"]])
    assert findings[0].title == "JWT Verification Bypass"


@pytest.mark.asyncio
async def test_refused_forgery_yields_no_finding():
    """Control rejected + every forged variant rejected -> no findings, and the
    variant sweep still ran after the control."""
    target = _target()
    sent_tokens = []

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        sent_tokens.append(_bearer_token(headers))
        auth = headers.get("authorization", "")
        if auth == f"Bearer {_ORIG}":
            return _resp(200, "me-response-body-" + "x" * 180)
        return _resp(401, "unauthorized")

    with patch.object(jwt_agent, "_SEND", new=fake_send):
        findings = await jwt_agent.JwtAgent().run(target, MagicMock())
    assert findings == []
    assert _is_control_token(sent_tokens[2])
    assert len(sent_tokens) > 3  # forged variants were tested after the control


# ── corrupted-signature negative control ─────────────────────────────────────

def test_corrupt_signature_keeps_segments_and_is_valid_base64url():
    control = jwt_agent._corrupt_signature(_ORIG)
    assert control is not None
    header_segment, payload_segment, signature = control.split(".")
    original_parts = _ORIG.split(".")
    assert [header_segment, payload_segment] == original_parts[:2]
    assert signature != original_parts[2]
    assert set(signature) <= set(jwt_agent._B64URL_ALPHABET)
    # Canonical base64url: same decoded length, only the trailing bytes differ.
    original_raw, corrupted_raw = b64url_decode(original_parts[2]), b64url_decode(signature)
    assert len(corrupted_raw) == len(original_raw)
    assert corrupted_raw[:-jwt_agent._CONTROL_CORRUPT_BYTES] == \
        original_raw[:-jwt_agent._CONTROL_CORRUPT_BYTES]


def test_corrupt_signature_empty_and_malformed_tokens():
    unsigned = build_token({"alg": "none", "typ": "JWT"}, {"sub": "1"}, secret=None)
    assert unsigned.endswith(".")
    control = jwt_agent._corrupt_signature(unsigned)
    assert control is not None
    assert control.rsplit(".", 1)[0] == unsigned.rsplit(".", 1)[0]
    assert control.rsplit(".", 1)[1] == jwt_agent._EMPTY_SIGNATURE_FILLER
    # Undecodable signature (length % 4 == 1) still yields a different value.
    head = ".".join(_ORIG.split(".")[:2])
    rotated = jwt_agent._corrupt_signature(f"{head}.abcde")
    assert rotated is not None and rotated != f"{head}.abcde"
    assert rotated.startswith(f"{head}.a")
    # Not a 3-segment JWT -> no control.
    assert jwt_agent._corrupt_signature("not-a-jwt") is None


@pytest.mark.asyncio
async def test_signature_ignored_yields_single_not_verified_finding():
    """The server enforces the token but ignores its signature: the control is
    accepted -> ONE "JWT Signature Not Verified" finding, no variant tested."""
    target = _target()
    sent_tokens = []

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        token = _bearer_token(headers)
        sent_tokens.append(token)
        if token and jwt_agent.decode_jwt(token):
            return _resp(200, "me-response-body-" + "x" * 180)  # any decodable token
        return _resp(401, "unauthorized")

    with patch.object(jwt_agent, "_SEND", new=fake_send):
        findings = await jwt_agent.JwtAgent().run(target, MagicMock())
    assert len(findings) == 1
    finding = findings[0]
    assert finding.title == "JWT Signature Not Verified"
    assert finding.cwe == "CWE-347"
    assert finding.severity == "critical"
    assert finding.confirmed is True and finding.bypass_validation is True
    assert "Negative control" in finding.evidence
    assert finding.extracted_data["variant"] == "corrupted signature (negative control)"
    # Exactly baseline + unauth precheck + control — no forged variant sent.
    assert len(sent_tokens) == 3
    assert sent_tokens[0] == _ORIG and sent_tokens[1] == ""
    assert _is_control_token(sent_tokens[2])
    assert finding.extracted_data["forged_token"] == sent_tokens[2]


@pytest.mark.asyncio
async def test_control_rejected_alg_none_accepted_credits_alg_none():
    """Signatures are verified (control rejected) but alg:none is honored ->
    the alg:none variant is credited, as before."""
    target = _target()
    sent_tokens = []

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        token = _bearer_token(headers)
        sent_tokens.append(token)
        if token == _ORIG:
            return _resp(200, "me-response-body-" + "x" * 180)
        header = jwt_agent.decode_jwt(token)[0] if jwt_agent.decode_jwt(token) else {}
        if str(header.get("alg", "")).lower() == "none":
            return _resp(200, "me-response-body-" + "x" * 180)
        return _resp(401, "unauthorized")

    with patch.object(jwt_agent, "_SEND", new=fake_send):
        findings = await jwt_agent.JwtAgent().run(target, MagicMock())
    assert len(findings) == 1
    assert findings[0].title == "JWT Verification Bypass"
    assert findings[0].extracted_data["variant"].startswith("alg:none")
    assert _is_control_token(sent_tokens[2])
    assert len(sent_tokens) >= 4  # control rejected, then at least one variant


@pytest.mark.asyncio
async def test_public_endpoint_never_yields_signature_finding():
    """A public endpoint serves the same body with or without any token: the
    unauth precheck stops the run BEFORE the control is ever sent."""
    target = _target()
    sent_tokens = []

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        sent_tokens.append(_bearer_token(headers))
        return _resp(200, "public-page-body-" + "x" * 180)

    with patch.object(jwt_agent, "_SEND", new=fake_send):
        findings = await jwt_agent.JwtAgent().run(target, MagicMock())
    assert findings == []
    assert len(sent_tokens) == 2
    assert not any(_is_control_token(token) for token in sent_tokens)


@pytest.mark.asyncio
async def test_rejected_baseline_error_page_is_not_a_signature_finding():
    """Captured token itself rejected (baseline 401 with a sizeable error body):
    a same-sized 401 for the control is NOT acceptance of the signature."""
    target = _target()
    error_body = '{"error":"invalid_token","detail":"' + "y" * 80 + '"}'

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        token = _bearer_token(headers)
        if token == _ORIG or _is_control_token(token):
            return _resp(401, error_body)
        return _resp(401, "unauthorized")

    with patch.object(jwt_agent, "_SEND", new=fake_send):
        findings = await jwt_agent.JwtAgent().run(target, MagicMock())
    assert not any(f.title == "JWT Signature Not Verified" for f in findings)


@pytest.mark.asyncio
async def test_rejected_baseline_error_page_does_not_credit_forged_variant():
    """Captured token rejected (baseline 401): a forged variant answered with the
    SAME-sized 401 error page must not be credited as a verification bypass."""
    target = _target()
    error_body = '{"error":"invalid_token","detail":"' + "y" * 80 + '"}'

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        token = _bearer_token(headers)
        if not token or _is_control_token(token):
            return _resp(401, "unauthorized")
        return _resp(401, error_body)  # original AND every forged variant

    with patch.object(jwt_agent, "_SEND", new=fake_send):
        findings = await jwt_agent.JwtAgent().run(target, MagicMock())
    assert findings == []


@pytest.mark.asyncio
async def test_rejected_baseline_forged_variant_unlocking_200_is_still_bypass():
    """The 401/403 -> 200 auth-bypass path stays intact: baseline 401, control
    rejected, a forged variant served 200 -> JWT Verification Bypass."""
    target = _target()

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        token = _bearer_token(headers)
        if not token or token == _ORIG or _is_control_token(token):
            return _resp(401, "unauthorized")
        return _resp(200, "z" * 200)

    with patch.object(jwt_agent, "_SEND", new=fake_send):
        findings = await jwt_agent.JwtAgent().run(target, MagicMock())
    assert len(findings) == 1
    assert findings[0].title == "JWT Verification Bypass"


# ── param-token dispatch contract ────────────────────────────────────────────

def test_token_param_maps_to_jwt_agent():
    from dast.ai.coordinator import _PARAM_ATTACK_MAP
    assert "jwt" in _PARAM_ATTACK_MAP["token"]
