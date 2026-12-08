"""Unit tests for the deterministic anti-self-targeting guard in active_checks.

Ensures probes and redirects can never hit Frieren's own dashboard API or proxy
listener ports on loopback while leaving legitimate local targets (Juice Shop,
DVWA, VAmPI) untouched.
"""

from __future__ import annotations

import socket
from unittest.mock import AsyncMock

import httpx
import pytest

from dast.scanners import active_checks as ac


_FAKE_DNS = {
    "selfie.example.test": "127.0.0.1",
    "lan-self.example.test": "192.168.50.7",
    "target.example.com": "93.184.216.34",
}


def _fake_getaddrinfo(host, port, *args, **kwargs):
    ip = _FAKE_DNS.get(host)
    if ip is None:
        raise socket.gaierror(socket.EAI_NONAME, "unknown host")
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port or 0))]


@pytest.fixture(autouse=True)
def _clean_reserved_ports(monkeypatch):
    # Unit tests never touch real DNS or the host's real interfaces.
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)
    monkeypatch.setattr(ac, "_discover_local_interface_ips", lambda: {"192.168.50.7"})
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


@pytest.mark.parametrize("url", [
    "http://localhost.:8088/api/status",          # trailing-dot FQDN
    "http://LOCALHOST:8088/api/status",
    "http://app.localhost:8088/api/status",       # *.localhost is loopback
    "http://[::ffff:127.0.0.1]:8088/api/status",  # IPv4-mapped IPv6
    "http://[0:0:0:0:0:0:0:1]:8088/api/status",   # expanded ::1
    "http://[::]:8088/api/status",                # IPv6 unspecified
    "http://2130706433:8088/api/status",          # decimal integer IPv4
    "http://0x7f000001:8088/api/status",          # hex integer IPv4
    "http://127.1:8088/api/status",               # short-form IPv4
    "http://0:8088/api/status",                   # 0 == 0.0.0.0
    "http://selfie.example.test:8088/api/status", # name resolving to loopback
    "http://192.168.50.7:8088/api/status",        # own LAN IP (0.0.0.0 bind)
    "http://lan-self.example.test:8080/",         # name resolving to own LAN IP
])
def test_is_self_targeting_blocks_normalisation_and_resolution_bypasses(url):
    ac.register_local_reserved_ports(8088, 8080)
    assert ac.is_self_targeting_url(url) is True


def test_bypass_forms_on_non_reserved_ports_stay_allowed():
    ac.register_local_reserved_ports(8088, 8080)
    assert ac.is_self_targeting_url("http://2130706433:3000/") is False
    assert ac.is_self_targeting_url("http://[::ffff:127.0.0.1]:8081/") is False
    assert ac.is_self_targeting_url("http://selfie.example.test:5001/") is False
    assert ac.is_self_targeting_url("http://192.168.50.7:3000/") is False


def test_resolution_only_happens_for_reserved_ports_and_fails_open(monkeypatch):
    ac.register_local_reserved_ports(8088)
    calls = []

    def _counting(host, port, *a, **kw):
        calls.append(host)
        return _fake_getaddrinfo(host, port, *a, **kw)

    monkeypatch.setattr(socket, "getaddrinfo", _counting)
    assert ac.is_self_targeting_url("http://selfie.example.test:3000/") is False
    assert calls == []
    # Unresolvable name on a reserved port: fail open (cannot be a local socket we know of).
    assert ac.is_self_targeting_url("http://nx.example.test:8088/") is False
    # Positive results are cached: a second check does not resolve again.
    assert ac.is_self_targeting_url("http://selfie.example.test:8088/") is True
    assert ac.is_self_targeting_url("http://selfie.example.test:8088/x") is True
    assert calls.count("selfie.example.test") == 1


@pytest.mark.asyncio
async def test_httpx_hook_blocks_name_resolving_to_loopback():
    ac.register_local_reserved_ports(8088)
    request = httpx.Request("GET", "http://selfie.example.test:8088/api/status")
    with pytest.raises(ac._SelfTargetingBlockedError):
        await ac._guard_self_targeting_request(request)
