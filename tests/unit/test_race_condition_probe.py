"""Unit tests for the deterministic ``race_condition_probe`` tool.

A FAKE httpx layer returns scripted statuses across the concurrent requests. No real
network or proxy. Tests cover the race hit (more successes than max_success), the safe
case (at most max_success), read-only refusal of writes, out-of-scope refusal, and finding
recording.
"""

from __future__ import annotations

import itertools
from typing import Dict, List

import httpx
import pytest

from dast.tools.race_condition_probe_tools import _race_condition_probe

_URL = "https://app.example.com/api/redeem"


class _FakeStore:
    def __init__(self) -> None:
        self.recorded: List[tuple] = []
        self._cookies: Dict[str, list] = {}

    def get_cookies_for_host(self, host: str) -> list:
        return self._cookies.get(host, [])

    def record_manual_finding(self, finding, url, method="POST"):
        self.recorded.append((finding, url, method))
        return f"entry-race-{len(self.recorded)}"


class _FakeSettings:
    def is_in_scope(self, url: str) -> bool:
        return "example.com" in url


class _FakeContext:
    def __init__(self, read_only: bool = False) -> None:
        self.store = _FakeStore()
        self.settings = _FakeSettings()
        self.proxy_port = 8080
        self.source_label = "test"
        self.browser = None
        self._session = None
        self.read_only = read_only

    def get_settings(self):
        return self.settings

    @property
    def proxy_url(self) -> str:
        return f"http://127.0.0.1:{self.proxy_port}"


def _install_fake_http(monkeypatch, statuses):
    """Patch httpx.AsyncClient.request to return the next status from `statuses` (cycled)."""
    monkeypatch.setattr("httpx.AsyncClient.__init__", lambda self, **kw: None)
    seq = itertools.cycle(statuses)

    async def fake_aenter(self):
        return self

    async def fake_aexit(self, *a):
        return False

    async def fake_request(self, method, url, **kw):
        return httpx.Response(next(seq), text="x", request=httpx.Request(method, url))

    monkeypatch.setattr("httpx.AsyncClient.__aenter__", fake_aenter)
    monkeypatch.setattr("httpx.AsyncClient.__aexit__", fake_aexit)
    monkeypatch.setattr("httpx.AsyncClient.request", fake_request)


@pytest.mark.asyncio
async def test_potential_race_when_multiple_succeed(monkeypatch):
    # 3 of the concurrent requests return 200 → exceeds the default max_success=1.
    _install_fake_http(monkeypatch, [200, 200, 200, 409, 409])
    ctx = _FakeContext()
    result = await _race_condition_probe(ctx, {"url": _URL, "count": 5})

    assert result["ok"] is True
    assert result["verdict"] == "POTENTIAL_RACE"
    assert result["success_count"] == 3
    assert result["status_histogram"] == {"200": 3, "409": 2}
    assert len(ctx.store.recorded) == 1
    finding = ctx.store.recorded[0][0]
    assert finding["attack_type"] == "race-condition"
    assert finding["cwe"] == "CWE-362"


@pytest.mark.asyncio
async def test_no_race_when_one_succeeds(monkeypatch):
    # Only the first succeeds; the rest are rejected → within max_success=1.
    _install_fake_http(monkeypatch, [200, 409, 409, 409, 409])
    ctx = _FakeContext()
    result = await _race_condition_probe(ctx, {"url": _URL, "count": 5})
    assert result["verdict"] == "NO_RACE"
    assert result["success_count"] == 1
    assert ctx.store.recorded == []


@pytest.mark.asyncio
async def test_max_success_threshold_configurable(monkeypatch):
    # 2 successes with max_success=2 is within the allowed quota → NO_RACE.
    _install_fake_http(monkeypatch, [200, 200, 409])
    ctx = _FakeContext()
    result = await _race_condition_probe(ctx, {"url": _URL, "count": 3, "max_success": 2})
    assert result["verdict"] == "NO_RACE"


@pytest.mark.asyncio
async def test_read_only_refuses_writes(monkeypatch):
    _install_fake_http(monkeypatch, [200])
    ctx = _FakeContext(read_only=True)
    result = await _race_condition_probe(ctx, {"url": _URL, "method": "POST"})
    assert result["ok"] is False and "read-only" in result["error"]


@pytest.mark.asyncio
async def test_out_of_scope_refused(monkeypatch):
    _install_fake_http(monkeypatch, [200])
    ctx = _FakeContext()
    result = await _race_condition_probe(ctx, {"url": "https://evil.test/x"})
    assert result["ok"] is False and "out of scope" in result["error"]
