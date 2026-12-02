"""Unit tests for the ``graphql_mutation_probe`` single-mutation BFLA confirm tool.

A FAKE httpx layer scripts the single fire. No real network/proxy. Tests cover the default
dry run (builds payload, fires nothing), the hard gate (disposable/read_only/session_safe),
and the EXECUTED / DENIED / INCONCLUSIVE classifications + finding recording.
"""

from __future__ import annotations

from typing import Dict, List, Tuple
from unittest.mock import AsyncMock

import httpx
import pytest

from dast.tools.graphql_mutation_probe_tools import _graphql_mutation_probe

_URL = "https://app.example.com/graphql"

_MUT_SCHEMA = {
    "introspected": True,
    "mutations": {
        "securityRoleCreate": {
            "args": [{"name": "name", "type": "String", "wrapper": "NON_NULL"}],
            "return_type": "",
        },
    },
    "input_types": {}, "object_types": {}, "enum_types": {}, "union_types": {},
}


class _FakeStore:
    def __init__(self) -> None:
        self.graphql_schemas = {_URL: _MUT_SCHEMA}
        self.recorded: List[Tuple] = []
        self._cookies: Dict[str, list] = {}

    def get_cookies_for_host(self, host: str) -> list:
        return self._cookies.get(host, [])

    def record_manual_finding(self, finding, url, method="POST"):
        self.recorded.append((finding, url, method))
        return f"entry-mut-{len(self.recorded)}"


class _FakeSettings:
    def is_in_scope(self, url: str) -> bool:
        return "example.com" in url


class _FakeContext:
    def __init__(self, read_only: bool = False, session_safe: bool = False) -> None:
        self.store = _FakeStore()
        self.settings = _FakeSettings()
        self.proxy_port = 8080
        self.source_label = "test"
        self.browser = None
        self._session = None
        self.read_only = read_only
        self.session_safe = session_safe

    def get_settings(self):
        return self.settings

    @property
    def proxy_url(self) -> str:
        return f"http://127.0.0.1:{self.proxy_port}"


def _install_fake_http(monkeypatch, status, payload):
    monkeypatch.setattr("httpx.AsyncClient.__init__", lambda self, **kw: None)

    async def fake_aenter(self):
        return self

    async def fake_aexit(self, *a):
        return False

    async def fake_request(self, method, url, **kw):
        import json as _j
        return httpx.Response(status, text=_j.dumps(payload), request=httpx.Request(method, url))

    monkeypatch.setattr("httpx.AsyncClient.__aenter__", fake_aenter)
    monkeypatch.setattr("httpx.AsyncClient.__aexit__", fake_aexit)
    monkeypatch.setattr("httpx.AsyncClient.request", fake_request)
    monkeypatch.setattr("dast.scanners.noise_governor.acquire", AsyncMock(return_value=None))


# ── default dry run: builds a payload, fires nothing ─────────────────────────

@pytest.mark.asyncio
async def test_dry_run_builds_payload_without_firing():
    ctx = _FakeContext()
    result = await _graphql_mutation_probe(ctx, {"url": _URL, "mutation": "securityRoleCreate"})
    assert result["ok"] is True
    assert result["fired"] is False
    assert result["verdict"] == "DRY_RUN"
    assert "securityRoleCreate" in result["built_payload"]["query"]
    assert ctx.store.recorded == []


# ── hard gate ────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_refused_without_disposable_tenant():
    ctx = _FakeContext()
    result = await _graphql_mutation_probe(ctx, {
        "url": _URL, "mutation": "securityRoleCreate", "confirm_destructive": True})
    assert result["ok"] is False and result["fired"] is False
    assert "disposable_tenant" in result["error"]


@pytest.mark.asyncio
async def test_refused_in_read_only():
    ctx = _FakeContext(read_only=True)
    result = await _graphql_mutation_probe(ctx, {
        "url": _URL, "mutation": "securityRoleCreate",
        "confirm_destructive": True, "disposable_tenant": True})
    assert result["ok"] is False and "read-only" in result["error"]


@pytest.mark.asyncio
async def test_refused_in_session_safe():
    ctx = _FakeContext(session_safe=True)
    result = await _graphql_mutation_probe(ctx, {
        "url": _URL, "mutation": "securityRoleCreate",
        "confirm_destructive": True, "disposable_tenant": True})
    assert result["ok"] is False and "session_safe" in result["error"]


# ── classifications ──────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_executed_records_bfla_finding(monkeypatch):
    _install_fake_http(monkeypatch, 200, {"data": {"securityRoleCreate": {"id": 1}}})
    ctx = _FakeContext()
    result = await _graphql_mutation_probe(ctx, {
        "url": _URL, "mutation": "securityRoleCreate",
        "confirm_destructive": True, "disposable_tenant": True})
    assert result["fired"] is True
    assert result["verdict"] == "EXECUTED"
    assert len(ctx.store.recorded) == 1
    finding = ctx.store.recorded[0][0]
    assert finding["attack_type"] == "bfla" and finding["cwe"] == "CWE-863"
    assert finding["parameter"] == "securityRoleCreate"


@pytest.mark.asyncio
async def test_denied_records_nothing(monkeypatch):
    _install_fake_http(monkeypatch, 200, {"errors": [{"message": "User is not authorized"}], "data": None})
    ctx = _FakeContext()
    result = await _graphql_mutation_probe(ctx, {
        "url": _URL, "mutation": "securityRoleCreate",
        "confirm_destructive": True, "disposable_tenant": True})
    assert result["verdict"] == "DENIED"
    assert ctx.store.recorded == []


@pytest.mark.asyncio
async def test_inconclusive_on_validation_error(monkeypatch):
    _install_fake_http(monkeypatch, 200, {"errors": [{"message": "Variable name has invalid value"}], "data": None})
    ctx = _FakeContext()
    result = await _graphql_mutation_probe(ctx, {
        "url": _URL, "mutation": "securityRoleCreate",
        "confirm_destructive": True, "disposable_tenant": True})
    assert result["verdict"] == "INCONCLUSIVE"
    assert ctx.store.recorded == []


# ── input validation ─────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_unknown_mutation_errors():
    ctx = _FakeContext()
    result = await _graphql_mutation_probe(ctx, {"url": _URL, "mutation": "doesNotExist"})
    assert result["ok"] is False and "not found" in result["error"]


@pytest.mark.asyncio
async def test_out_of_scope_refused():
    ctx = _FakeContext()
    result = await _graphql_mutation_probe(ctx, {"url": "https://evil.test/graphql", "mutation": "x"})
    assert result["ok"] is False and "out of scope" in result["error"]
