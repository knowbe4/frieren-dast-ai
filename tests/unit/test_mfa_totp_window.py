"""TOTP validity-window check."""

import json
import time
from unittest.mock import MagicMock, patch

import pyotp
import pytest

from dast.agents.mfa_agent import _TOTP_STALE_STEPS, _TOTP_STEP_S, MFABypassAgent
from dast.scanners.active_checks import CheckTarget

SEED = pyotp.random_base32()


def _resp(status: int, body: str = "{}"):
    m = MagicMock()
    m.status_code = status
    m.text = body
    m.content = body.encode()
    m.headers = {"content-type": "application/json"}
    m.request = MagicMock(method="POST", url="https://app.test/api/mfa/verify",
                          headers={}, content=b"")
    return m


def _target():
    return CheckTarget(method="POST", url="https://app.test/api/mfa/verify",
                       headers={"content-type": "application/json"},
                       body=json.dumps({"otp": "000000"}), params=[])


def _server(window_steps: int):
    """Accepts any TOTP code within ±window_steps; rejects everything else."""
    totp = pyotp.TOTP(SEED)

    def valid(code: str) -> bool:
        now = time.time()
        return any(totp.at(int(now + d * _TOTP_STEP_S)) == code
                   for d in range(-window_steps, window_steps + 1))

    async def fake_send(client, method, url, headers, body=None, **kw):
        code = json.loads(body or "{}").get("otp", "")
        return _resp(200 if valid(code) else 401)
    return fake_send


async def _check(fake_send, seed=SEED):
    with patch("dast.agents.mfa_agent._send", side_effect=fake_send), \
         patch("dast.agents.mfa_agent._totp_seed_for_host", return_value=seed):
        return await MFABypassAgent()._check_totp_window(_target(), MagicMock(), "otp")


@pytest.mark.asyncio
async def test_wide_window_is_reported() -> None:
    (finding,) = await _check(_server(window_steps=_TOTP_STALE_STEPS + 2))
    assert finding.cwe == "CWE-1390"
    assert finding.bypass_validation is True
    assert f"{_TOTP_STALE_STEPS * _TOTP_STEP_S}s" in finding.title


@pytest.mark.asyncio
async def test_rfc_window_is_clean() -> None:
    assert await _check(_server(window_steps=1)) == []


@pytest.mark.asyncio
async def test_accept_anything_endpoint_is_not_this_finding() -> None:
    async def accept_all(client, method, url, headers, body=None, **kw):
        return _resp(200)
    assert await _check(accept_all) == []


@pytest.mark.asyncio
async def test_no_seed_no_probe() -> None:
    sent = []

    async def spy(*a, **k):
        sent.append(a)
        return _resp(200)
    assert await _check(spy, seed=None) == []
    assert sent == []


def test_code_at_matches_pyotp() -> None:
    from dast.profiles.totp import code_at
    t = 1_700_000_000
    assert code_at(SEED, t) == pyotp.TOTP(SEED).at(t)
