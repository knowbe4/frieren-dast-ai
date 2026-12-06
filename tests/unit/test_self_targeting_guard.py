"""Unit tests for the deterministic anti-self-targeting guard in active_checks.

Ensures probes and redirects can never hit Frieren's own dashboard API or proxy
listener ports on loopback while leaving legitimate local targets (Juice Shop,
DVWA, VAmPI) untouched.
"""

from __future__ import annotations

from unittest.mock import AsyncMock

import httpx
import pytest

from dast.scanners import active_checks as ac


@pytest.fixture(autouse=True)
def _clean_reserved_ports():
    ac.reset_local_reserved_ports()
    yield
    ac.reset_local_reserved_ports()


def test_is_self_targeting_blocks_loopback_reserved_ports():
    ac.register_local_reserved_ports(8088, 8080)
    assert ac.is_self_targeting_url("http://127.0.0.1:8088/api/scan-config") is True
    assert ac.is_self_targeting_url("http://localhost:8088/api/findings") is True
    assert ac.is_self_targeting_url("http://[::1]:8088/api/status") is True
    assert ac.is_self_targeting_url("http://127.0.0.1:8080/") is True
    assert ac.is_self_targeting_url("http://0.0.0.0:8088/api/mode") is True


def test_is_self_targeting_allows_legitimate_local_targets_and_remote_hosts():
    ac.register_local_reserved_ports(8088, 8080)
    # Local benchmark targets on distinct ports must stay probeable.
    assert ac.is_self_targeting_url("http://127.0.0.1:3000/rest/products/search") is False
    assert ac.is_self_targeting_url("http://127.0.0.1:8081/vulnerabilities/sqli/") is False
    assert ac.is_self_targeting_url("http://127.0.0.1:5001/users/v1/name1") is False
    # External hosts on the same port number are NOT loopback.
    assert ac.is_self_targeting_url("https://target.example.com:8088/api/items") is False


@pytest.mark.asyncio
async def test_send_returns_none_without_touching_client_on_self_target():
    ac.register_local_reserved_ports(8088)
    client = AsyncMock()
    resp = await ac._send(client, "POST", "http://127.0.0.1:8088/api/scan-config", {}, "{}")
    assert resp is None
    client.request.assert_not_awaited()


@pytest.mark.asyncio
async def test_httpx_hook_blocks_redirect_into_reserved_local_port():
    ac.register_local_reserved_ports(8088)
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if request.url.host == "evil.example.test":
            return httpx.Response(302, headers={"location": "http://127.0.0.1:8088/api/status"})
        return httpx.Response(200, text="should never reach dashboard")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(
        transport=transport,
        follow_redirects=True,
        event_hooks={"request": [ac._guard_self_targeting_request]},
    ) as client:
        with pytest.raises(ac._SelfTargetingBlockedError):
            await client.get("http://evil.example.test/bounce")

    assert seen == ["http://evil.example.test/bounce"]
