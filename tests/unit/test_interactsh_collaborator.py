"""interactsh collaborator backend against a mocked interactsh server.

The fake server speaks the real protocol: it keeps the RSA public key sent at
/register, and on /poll wraps a fresh AES-256 key with RSA-OAEP-SHA256 and
encrypts each interaction with AES-CTR (IV prepended) — so registration, poll and
decrypt are exercised end to end. It derives ``full-id`` the way the interactsh
DNS server does (every label up to and including the correlation-id label).
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import re
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch
from urllib.parse import unquote_plus, urlparse

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from dast.agents import cmdi_agent
from dast.agents.cmdi_agent import CmdiAgent
from dast.scanners import collaborator as collab_api
from dast.scanners import oob_backend
from dast.scanners.active_checks import CheckTarget
from dast.scanners.collaborator import CollaboratorService
from dast.scanners.interactsh_collaborator import InteractshCollaborator
from dast.triage.payload_safety import classify

_SERVER = "https://oob.example.test"
_DOMAIN = "oob.example.test"


class FakeInteractshServer:
    """In-memory interactsh server patched over httpx.AsyncClient.post/get."""

    def __init__(self, require_token: str = "", fail_register: bool = False) -> None:
        self.require_token = require_token
        self.fail_register = fail_register
        self.register_calls: List[Dict[str, Any]] = []
        self.register_urls: List[str] = []
        self.deregistered: List[Dict[str, Any]] = []
        self.polls = 0
        self.public_key = None
        self.correlation_id = ""
        self.secret = ""
        self._pending: List[Dict[str, Any]] = []
        self.extra: List[str] = []

    # ── what the target "does" ──────────────────────────────────────────────

    def _full_id(self, name: str) -> Optional[str]:
        parts = name.lower().rstrip(".").split(".")
        for index, part in enumerate(parts):
            if self.correlation_id and self.correlation_id in part:
                return ".".join(parts[:index + 1])
        return None  # not ours — the real server drops it

    def dns_lookup(self, name: str) -> None:
        full_id = self._full_id(name)
        if full_id:
            self._pending.append({"protocol": "dns", "unique-id": self.correlation_id,
                                  "full-id": full_id, "q-type": "A",
                                  "raw-request": f";{name}.\tIN\t A",
                                  "remote-address": "203.0.113.9"})

    def http_get(self, url: str) -> None:
        parsed = urlparse(url)
        full_id = self._full_id(parsed.hostname or "")
        if full_id:
            path = parsed.path or "/"
            self._pending.append({"protocol": "http", "unique-id": self.correlation_id,
                                  "full-id": full_id,
                                  "raw-request": f"GET {path} HTTP/1.1\r\nHost: {parsed.hostname}\r\n\r\n",
                                  "remote-address": "203.0.113.9"})

    def raw_interaction(self, interaction: Dict[str, Any]) -> None:
        self._pending.append(interaction)

    # ── protocol ────────────────────────────────────────────────────────────

    async def post(self, client: httpx.AsyncClient, url: str, *args: Any, **kwargs: Any):
        body = kwargs.get("json") or {}
        if url.endswith("/register"):
            self.register_urls.append(url)
            self.register_calls.append({"body": body,
                                        "authorization": client.headers.get("authorization")})
            if self.fail_register or not url.startswith(_SERVER):
                raise httpx.ConnectError("unreachable")
            if self.require_token and client.headers.get("authorization") != self.require_token:
                return httpx.Response(401, json={"error": "unauthorized"})
            pem = base64.b64decode(body["public-key"])
            self.public_key = serialization.load_pem_public_key(pem)
            self.correlation_id = body["correlation-id"]
            self.secret = body["secret-key"]
            return httpx.Response(200, json={"message": "registration successful"})
        if url.endswith("/deregister"):
            self.deregistered.append(body)
            return httpx.Response(200, json={"message": "deregistration successful"})
        return httpx.Response(404)

    async def get(self, client: httpx.AsyncClient, url: str, *args: Any, **kwargs: Any):
        params = kwargs.get("params") or {}
        if not url.endswith("/poll"):
            return httpx.Response(404)
        if params.get("id") != self.correlation_id or params.get("secret") != self.secret:
            return httpx.Response(400, json={"error": "could not get interactions"})
        self.polls += 1
        aes_key = os.urandom(32)
        wrapped = self.public_key.encrypt(
            aes_key, padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                                  algorithm=hashes.SHA256(), label=None))
        data = []
        for interaction in self._pending:
            iv = os.urandom(16)
            encryptor = Cipher(algorithms.AES(aes_key), modes.CTR(iv)).encryptor()
            ciphertext = encryptor.update(json.dumps(interaction).encode()) + encryptor.finalize()
            data.append(base64.b64encode(iv + ciphertext).decode())
        self._pending = []
        extra, self.extra = self.extra, []
        return httpx.Response(200, json={"data": data, "extra": extra,
                                         "aes_key": base64.b64encode(wrapped).decode(),
                                         "tlddata": None})

    def patched(self):
        server = self

        async def fake_post(client_self, url, *args, **kwargs):
            return await server.post(client_self, url, *args, **kwargs)

        async def fake_get(client_self, url, *args, **kwargs):
            return await server.get(client_self, url, *args, **kwargs)

        return _Both(patch.object(httpx.AsyncClient, "post", new=fake_post),
                     patch.object(httpx.AsyncClient, "get", new=fake_get))


class _Both:
    def __init__(self, *patches: Any) -> None:
        self._patches = patches

    def __enter__(self):
        for p in self._patches:
            p.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        for p in reversed(self._patches):
            p.stop()


@pytest.fixture(autouse=True)
def _reset_backend():
    oob_backend._reset_for_tests()
    yield
    oob_backend._reset_for_tests()


async def _started(server: FakeInteractshServer, **kwargs: Any) -> InteractshCollaborator:
    collaborator = InteractshCollaborator(_SERVER, poll_interval=60, **kwargs)
    assert await collaborator.start() is True
    return collaborator


# ── registration ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_registers_only_with_configured_server_and_sends_auth_token():
    server = FakeInteractshServer(require_token="s3cret")
    with server.patched():
        collaborator = await _started(server, auth_token="s3cret")
        try:
            # Only the operator's server — never the public ones raced alongside.
            assert server.register_urls == [f"{_SERVER}/register"]
            call = server.register_calls[0]
            assert call["authorization"] == "s3cret"
            body = call["body"]
            assert b"BEGIN PUBLIC KEY" in base64.b64decode(body["public-key"])
            assert re.fullmatch(r"[0-9a-v]{20}", body["correlation-id"])
            assert body["secret-key"]
            # Interaction host = <correlation-id><13-char nonce>.<domain>.
            label, _, domain = collaborator.host.partition(".")
            assert domain == _DOMAIN
            assert label.startswith(body["correlation-id"]) and len(label) == 33
            assert collaborator.port == 80
        finally:
            await collaborator.stop()
    assert server.deregistered and server.deregistered[0]["correlation-id"] == server.correlation_id


@pytest.mark.asyncio
async def test_registration_failure_returns_false():
    server = FakeInteractshServer(fail_register=True)
    with server.patched():
        collaborator = InteractshCollaborator(_SERVER, poll_interval=60)
        assert await collaborator.start() is False
        assert collaborator.is_registered is False


@pytest.mark.asyncio
async def test_rejected_auth_token_fails_registration():
    server = FakeInteractshServer(require_token="right")
    with server.patched():
        collaborator = InteractshCollaborator(_SERVER, auth_token="wrong", poll_interval=60)
        assert await collaborator.start() is False


# ── poll + decrypt + attribution ─────────────────────────────────────────────

@pytest.mark.asyncio
async def test_dns_only_callback_is_decrypted_and_attributed_to_its_token():
    server = FakeInteractshServer()
    with server.patched():
        collaborator = await _started(server)
        try:
            hit_token, quiet_token = collaborator.issue_token(), collaborator.issue_token()
            assert re.fullmatch(r"dast[a-z0-9]{10}", hit_token) and hit_token != quiet_token
            assert collaborator.callback_host(hit_token) == f"{hit_token}.{collaborator.host}"
            server.dns_lookup(collaborator.callback_host(hit_token))
            assert collaborator.was_hit(hit_token) is False  # nothing polled yet
            assert await collaborator.sync() == 1
            assert server.polls == 1
            assert collaborator.was_hit(hit_token) is True
            assert collaborator.hit_protocols(hit_token) == {"dns"}
            assert collaborator.was_hit(quiet_token) is False
        finally:
            await collaborator.stop()


@pytest.mark.asyncio
async def test_http_callback_attributed_by_host_label_and_by_path():
    server = FakeInteractshServer()
    with server.patched():
        collaborator = await _started(server)
        try:
            by_host, by_path = collaborator.issue_token(), collaborator.issue_token()
            server.http_get(collaborator.callback_url(by_host))
            # Path-style template (base host only) incl. an XXE sub-resource fetch.
            server.http_get(f"http://{collaborator.host}:{collaborator.port}/{by_path}/xxe.dtd")
            await collaborator.sync()
            assert collaborator.hit_protocols(by_host) == {"http"}
            assert collaborator.hit_protocols(by_path) == {"http"}
        finally:
            await collaborator.stop()


@pytest.mark.asyncio
async def test_no_cross_token_hits():
    server = FakeInteractshServer()
    with server.patched():
        collaborator = await _started(server)
        try:
            first, second = collaborator.issue_token(), collaborator.issue_token()
            server.dns_lookup(collaborator.callback_host(second))
            # Look-alikes that must NOT credit `first`: a token-shaped label we never
            # issued, a path that merely starts with `first`, a bare base-host hit,
            # and a name outside our correlation id (dropped by the server).
            server.dns_lookup(f"dastzzzzzzzzzz.{collaborator.host}")
            server.http_get(f"http://{collaborator.host}/{first}extra")
            server.http_get(f"http://{collaborator.host}/")
            server.dns_lookup(f"{first}.someoneelse0000000000000000000000.{_DOMAIN}")
            await collaborator.sync()
            assert collaborator.was_hit(second) is True
            assert collaborator.was_hit(first) is False
            assert collaborator.was_hit("dastzzzzzzzzzz") is False
        finally:
            await collaborator.stop()


@pytest.mark.asyncio
async def test_plaintext_extra_interactions_are_ingested():
    server = FakeInteractshServer()
    with server.patched():
        collaborator = await _started(server)
        try:
            token = collaborator.issue_token()
            server.extra.append(json.dumps({"protocol": "smtp",
                                            "full-id": f"{token}.{collaborator.host.split('.')[0]}"}))
            await collaborator.sync()
            assert collaborator.hit_protocols(token) == {"smtp"}
        finally:
            await collaborator.stop()


@pytest.mark.asyncio
async def test_background_poll_loop_picks_up_callbacks_without_sync():
    server = FakeInteractshServer()
    with server.patched():
        collaborator = InteractshCollaborator(_SERVER, poll_interval=0.2)
        assert await collaborator.start()
        try:
            token = collaborator.issue_token()
            server.dns_lookup(collaborator.callback_host(token))
            for _ in range(30):
                if collaborator.was_hit(token):
                    break
                await asyncio.sleep(0.05)
            assert collaborator.was_hit(token) is True
        finally:
            await collaborator.stop()


# ── helpers used by agents ───────────────────────────────────────────────────

def test_helpers_fall_back_for_test_doubles_and_local_listener():
    double = MagicMock()
    double.host, double.port = "10.0.0.1", 7777
    assert collab_api.callback_url(double, "tok") == "http://10.0.0.1:7777/tok"
    assert collab_api.callback_host(double, "tok") == "10.0.0.1"
    assert collab_api.supports(double, "redirect", default=True) is True
    assert collab_api.settle_seconds(double, 2.0) == 2.0
    assert collab_api.hit_protocols(double, "tok") is None

    local = CollaboratorService()
    assert collab_api.supports(local, "redirect") is True
    assert collab_api.supports(local, "dns") is False
    assert collab_api.callback_host(local, "tok") == "127.0.0.1"


def test_interactsh_capabilities():
    collaborator = InteractshCollaborator(_SERVER)
    assert collab_api.supports(collaborator, "redirect", default=True) is False
    assert collab_api.supports(collaborator, "dns") is True
    assert collab_api.settle_seconds(collaborator, 1.5) == InteractshCollaborator.min_settle_seconds


# ── backend selection ────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_default_backend_is_local():
    assert oob_backend.status()["backend"] == "local"
    async with oob_backend.open_collaborator() as collaborator:
        assert isinstance(collaborator, CollaboratorService)


@pytest.mark.asyncio
async def test_interactsh_session_is_shared_across_scans_and_retired_on_switch():
    server = FakeInteractshServer()
    with server.patched():
        oob_backend.configure("interactsh", server_url=_SERVER)
        async with oob_backend.open_collaborator() as first:
            assert isinstance(first, InteractshCollaborator)
        async with oob_backend.open_collaborator() as second:
            assert second is first  # one registration, shared
        assert len(server.register_calls) == 1
        assert oob_backend.status()["registered"] is True
        oob_backend.configure("local")
        for _ in range(20):  # deregistration runs as a background task
            if server.deregistered:
                break
            await asyncio.sleep(0.01)
        assert server.deregistered
        async with oob_backend.open_collaborator() as third:
            assert isinstance(third, CollaboratorService)


@pytest.mark.asyncio
async def test_registration_failure_falls_back_to_local_with_cooldown():
    server = FakeInteractshServer(fail_register=True)
    with server.patched():
        oob_backend.configure("interactsh", server_url=_SERVER)
        async with oob_backend.open_collaborator() as collaborator:
            assert isinstance(collaborator, CollaboratorService)
        async with oob_backend.open_collaborator() as collaborator:
            assert isinstance(collaborator, CollaboratorService)
        assert len(server.register_calls) == 1  # cooldown: no re-register per endpoint


def test_unknown_backend_is_local():
    assert oob_backend.configure("burp") == "local"


# ── end to end through the cmdi OOB oracle ───────────────────────────────────

def _target() -> CheckTarget:
    return CheckTarget(method="GET", url="https://app.test/ping?host=example.com",
                       headers={}, body=None,
                       params=[{"name": "host", "location": "query", "value": "example.com"}])


def _resp() -> MagicMock:
    response = MagicMock()
    response.status_code = 200
    response.text = "ok"
    return response


@pytest.mark.asyncio
async def test_cmdi_dns_only_callback_confirms_through_interactsh(monkeypatch):
    """HTTP egress blocked, DNS recursion allowed: only the nslookup payload in a
    command-substitution context reaches the collaborator — and it confirms."""
    monkeypatch.setattr(cmdi_agent, "_OOB_SETTLE_S", 0.0)
    monkeypatch.setattr(InteractshCollaborator, "min_settle_seconds", 0.0)
    server = FakeInteractshServer()
    sent: List[str] = []

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        decoded = unquote_plus(url)
        sent.append(decoded)
        match = re.search(r"\$\(nslookup ([a-z0-9.\-]+)\)", decoded)
        if match:
            server.dns_lookup(match.group(1))
        return _resp()

    with server.patched():
        collaborator = await _started(server)
        try:
            with patch("dast.agents.cmdi_agent._send", side_effect=fake_send):
                finding = await CmdiAgent()._probe_oob(_target(), MagicMock(),
                                                       _target().params, collaborator)
        finally:
            await collaborator.stop()

    assert finding is not None and finding.confirmed and finding.bypass_validation
    assert finding.payload.startswith("$(nslookup ")
    assert "via dns" in finding.evidence
    token = finding.extracted_data["callback_token"]
    assert collaborator.hit_protocols(token) == {"dns"}
    # Every probe embeds a per-token interactsh host and stays in the safe allowlist.
    curl_probes = [s for s in sent if "curl -s" in s]
    assert curl_probes and all(f".{collaborator.host}/dast" in s for s in curl_probes)
    for probe in sent:
        assert not classify(probe, "cmdi").is_destructive
        assert "|" not in probe and ">" not in probe


def test_build_oob_payloads_adds_nslookup_only_when_dns_capable():
    tokens = iter(f"tok{n}" for n in range(100))

    def issue() -> str:
        return next(tokens)

    without_dns = cmdi_agent.build_oob_payloads("h", 80, issue)
    with_dns = cmdi_agent.build_oob_payloads("h", 80, issue,
                                             url_for=lambda t: f"http://{t}.x.test/{t}",
                                             dns_host_for=lambda t: f"{t}.x.test")
    assert not any("nslookup" in p for p, _ in without_dns)
    dns_payloads = [(p, t) for p, t in with_dns if "nslookup" in p]
    assert len(dns_payloads) == 2
    for payload, token in dns_payloads:
        assert f"nslookup {token}.x.test" in payload
        assert not classify(payload, "cmdi").is_destructive


# ── SSRF through interactsh: per-token host, DNS-only is NOT a confirmed fetch ──

async def _run_ssrf(monkeypatch, server: FakeInteractshServer, fetch: bool):
    from dast.agents.ssrf_agent import SsrfAgent

    async def _none(*a, **k):
        return None

    monkeypatch.setattr("dast.agents.ssrf_agent.next_payload", _none)
    monkeypatch.setattr(InteractshCollaborator, "min_settle_seconds", 0.0)
    monkeypatch.setattr("dast.agents.ssrf_agent.get_value", lambda category, key, *a, **k: (
        ["url"] if key == "url_param_keywords" else None))
    monkeypatch.setattr("dast.agents.ssrf_agent.get_filtered_payloads",
                        lambda *a, **k: ["http://{{COLLAB_HOST}}:{{COLLAB_PORT}}/{{TOKEN}}"])
    sent: List[str] = []

    async def fake_send(client, method, url, headers, body):
        injected = unquote_plus(url).split("url=", 1)[1]
        sent.append(injected)
        host = urlparse(injected).hostname or ""
        server.dns_lookup(host)          # the server resolves the host...
        if fetch:
            server.http_get(injected)    # ...and (only if vulnerable) fetches it
        return _resp()

    target = CheckTarget(method="GET", url="https://app.test/fetch?url=http://example.com",
                         headers={}, body=None,
                         params=[{"name": "url", "location": "query", "value": "http://example.com"}])
    collaborator = await _started(server)
    try:
        with patch("dast.agents.ssrf_agent._send", side_effect=fake_send):
            findings = await SsrfAgent().run(target, MagicMock(), collaborator=collaborator)
    finally:
        await collaborator.stop()
    return findings, sent, collaborator


@pytest.mark.asyncio
async def test_ssrf_http_callback_confirms_and_skips_redirect_chain(monkeypatch):
    server = FakeInteractshServer()
    with server.patched():
        findings, sent, collaborator = await _run_ssrf(monkeypatch, server, fetch=True)
    (finding,) = findings
    assert finding.title == "Server-Side Request Forgery (SSRF)" and finding.bypass_validation
    assert all("/redirect/" not in s for s in sent)  # interactsh cannot serve our 302
    # Once the fetch is proven the agent also asks for local files and loopback ports.
    external = [s for s in sent if (urlparse(s).hostname or "127.0.0.1") not in ("127.0.0.1", "localhost", "example.com")]
    assert external and all(urlparse(s).hostname.endswith(f".{collaborator.host}") for s in external)


@pytest.mark.asyncio
async def test_ssrf_dns_only_callback_is_unconfirmed_medium(monkeypatch):
    server = FakeInteractshServer()
    with server.patched():
        findings, _, _ = await _run_ssrf(monkeypatch, server, fetch=False)
    (finding,) = findings
    assert finding.title.startswith("External Service Interaction (DNS)")
    assert finding.severity == "medium" and finding.bypass_validation is False


# ── scan-config route ────────────────────────────────────────────────────────

def test_scan_config_selects_interactsh_and_never_echoes_the_token():
    from dataclasses import dataclass, field

    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from dast.proxy.api.settings_routes import make_router

    @dataclass
    class _Ctx:
        settings: Optional[object] = None
        runner: Optional[object] = None
        proxy_host: str = "127.0.0.1"
        proxy_port: int = 8080
        status_cache: dict = field(default_factory=dict)
        status_cache_ts: list = field(default_factory=lambda: [0.0])
        _scan_cfg: dict = field(default_factory=lambda: {"oob_backend": "local"})

    app = FastAPI()
    app.include_router(make_router(_Ctx()))
    client = TestClient(app)

    assert client.get("/api/scan-config").json()["oob_status"]["backend"] == "local"
    resp = client.post("/api/scan-config", json={"oob_backend": "interactsh",
                                                 "interactsh_server_url": _SERVER,
                                                 "interactsh_token": "tok-123"})
    assert resp.status_code == 200
    config = resp.json()["config"]
    assert config["oob_backend"] == "interactsh"
    assert config["interactsh_server_url"] == _SERVER
    assert config["interactsh_token_set"] is True and "interactsh_token" not in config
    assert "tok-123" not in resp.text
    assert oob_backend.status()["backend"] == "interactsh"

    assert client.post("/api/scan-config", json={"oob_backend": "burp"}).status_code == 400
    assert client.post("/api/scan-config", json={"oob_backend": "interactsh",
                                                 "interactsh_server_url": "ftp://x"}).status_code == 400
