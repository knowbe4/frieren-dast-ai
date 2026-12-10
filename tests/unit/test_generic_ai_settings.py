"""
Unit tests for the generic AI_BASE_URL / AI_API_KEY settings and the "ollama"
provider alias (dast/config.py, dast/ai/bedrock_client.py, the runner seeding
and POST /api/scan-config).

The matrix: (1) each provider-specific variable alone behaves as before,
(2) provider-specific + generic -> provider-specific wins, (3) the generic ones
apply to the configured provider only, (4) bedrock ignores them, (5) a generic
key never reaches another provider through the failover chain, (6) ollama:
local default URL, URL overrides, never the OpenAI key, keyless-local readiness,
(7) unknown provider names are still rejected where they always were.
No network: provider calls are faked or mocked with respx.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import pytest
import respx
from fastapi import FastAPI
from fastapi.testclient import TestClient

import dast.config as config_module
from dast.ai import bedrock_client, provider_health, providers, purpose_gate
from dast.config import OLLAMA_DEFAULT_BASE_URL, Settings, canonical_provider

_ENV_NAMES = (
    "AI_PROVIDER", "AI_BASE_URL", "AI_API_KEY", "AI_MODEL_ID", "AI_FAILOVER_CHAIN",
    "ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "OPENAI_API_KEY", "OPENAI_BASE_URL",
    "GLM_API_KEY", "GLM_BASE_URL", "GATEWAY_BASE_URL",
)
_DEFAULTS = {
    "anthropic_base_url": "https://api.anthropic.com",
    "openai_base_url": "https://api.openai.com/v1",
    "glm_base_url": "https://api.z.ai/api/paas/v4",
    "gateway_base_url": "",
}
_GENERIC_KEY = "generic-key-0123456789"
_GENERIC_URL = "https://llm.example/v1"
_CLOUD_OPENAI_KEY = "sk-cloud-openai-0123456789"
_OK = {"content": [{"type": "text", "text": "ok"}], "usage": {}}


def _settings(monkeypatch, **env: str) -> Settings:
    """A Settings built only from ``env`` (no .env file, no developer shell)."""
    for name in _ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    return Settings(_env_file=None)


def _install(monkeypatch, cfg: Settings) -> Settings:
    """Make ``cfg`` the process settings every lazy import reads."""
    monkeypatch.setattr(config_module, "settings", cfg)
    return cfg


@pytest.fixture(autouse=True)
def _isolate(monkeypatch):
    purpose_gate.reset()
    provider_health.reset()
    monkeypatch.setattr(bedrock_client, "_resolve_default_model",
                        lambda provider: f"{provider}-default")
    yield
    purpose_gate.reset()
    provider_health.reset()
    bedrock_client.set_active_model("")
    bedrock_client.set_provider("bedrock")


def _start_like_runner(cfg: Settings) -> Dict[str, Any]:
    """Seed the engine config and call set_provider exactly as ProxyRunner does."""
    from dast.proxy.runner import ProxyRunner
    runner = ProxyRunner(proxy_port=8080, dashboard_port=8088, workers=2, iterations=3,
                         confidence=0.5, attack_types=None, output_dir=None, auth_url=None,
                         username=None, password=None, ai_model_id=cfg.ai_model_id)
    engine = runner._engine_config
    bedrock_client.set_provider(
        provider=engine.get("ai_provider", ""),
        anthropic_api_key=engine.get("anthropic_api_key", ""),
        anthropic_base_url=engine.get("anthropic_base_url", ""),
        openai_api_key=engine.get("openai_api_key", ""),
        openai_base_url=engine.get("openai_base_url", ""),
        glm_api_key=engine.get("glm_api_key", ""),
        glm_base_url=engine.get("glm_base_url", ""),
        gateway_base_url=engine.get("gateway_base_url", ""),
    )
    return engine


# ── (1) provider-specific variables alone: unchanged ─────────────────────────

@pytest.mark.parametrize("provider", ["anthropic", "openai", "glm"])
def test_legacy_variables_alone_behave_as_before(monkeypatch, provider):
    prefix = provider.upper()
    cfg = _settings(monkeypatch, AI_PROVIDER=provider,
                    **{f"{prefix}_API_KEY": "own-key", f"{prefix}_BASE_URL": "https://own.example"})
    assert getattr(cfg, f"{provider}_api_key") == "own-key"
    assert getattr(cfg, f"{provider}_base_url") == "https://own.example"


@pytest.mark.parametrize("provider", ["bedrock", "anthropic", "openai", "glm", "gateway"])
def test_nothing_set_keeps_every_default(monkeypatch, provider):
    cfg = _settings(monkeypatch, AI_PROVIDER=provider)
    for name, default in _DEFAULTS.items():
        assert getattr(cfg, name) == default
    assert cfg.anthropic_api_key is None and cfg.openai_api_key is None
    assert cfg.glm_api_key is None


def test_gateway_base_url_alone_behaves_as_before(monkeypatch):
    cfg = _settings(monkeypatch, AI_PROVIDER="gateway", GATEWAY_BASE_URL="https://gw.example")
    assert cfg.gateway_base_url == "https://gw.example"


def test_default_provider_and_model_are_unchanged(monkeypatch):
    cfg = _settings(monkeypatch)
    assert cfg.ai_provider == "bedrock"
    assert cfg.ai_model_id == cfg.anthropic_default_sonnet_model


# ── (2) provider-specific + generic: provider-specific wins ──────────────────

@pytest.mark.parametrize("provider", ["anthropic", "openai", "glm"])
def test_legacy_wins_over_generic(monkeypatch, provider):
    prefix = provider.upper()
    cfg = _settings(monkeypatch, AI_PROVIDER=provider,
                    AI_API_KEY=_GENERIC_KEY, AI_BASE_URL=_GENERIC_URL,
                    **{f"{prefix}_API_KEY": "own-key", f"{prefix}_BASE_URL": "https://own.example"})
    assert getattr(cfg, f"{provider}_api_key") == "own-key"
    assert getattr(cfg, f"{provider}_base_url") == "https://own.example"


def test_gateway_legacy_url_wins_over_generic(monkeypatch):
    cfg = _settings(monkeypatch, AI_PROVIDER="gateway", AI_BASE_URL=_GENERIC_URL,
                    GATEWAY_BASE_URL="https://gw.example")
    assert cfg.gateway_base_url == "https://gw.example"


def test_legacy_key_alone_with_generic_url(monkeypatch):
    # Each variable resolves on its own: the generic URL fills the unset URL.
    cfg = _settings(monkeypatch, AI_PROVIDER="openai", OPENAI_API_KEY="own-key",
                    AI_API_KEY=_GENERIC_KEY, AI_BASE_URL=_GENERIC_URL)
    assert cfg.openai_api_key == "own-key"
    assert cfg.openai_base_url == _GENERIC_URL


# ── (3) generic alone: the configured provider only ──────────────────────────

@pytest.mark.parametrize("provider", ["anthropic", "openai", "glm"])
def test_generic_alone_applies_to_configured_provider_only(monkeypatch, provider):
    cfg = _settings(monkeypatch, AI_PROVIDER=provider,
                    AI_API_KEY=_GENERIC_KEY, AI_BASE_URL=_GENERIC_URL)
    assert getattr(cfg, f"{provider}_api_key") == _GENERIC_KEY
    assert getattr(cfg, f"{provider}_base_url") == _GENERIC_URL
    for other in ({"anthropic", "openai", "glm"} - {provider}):
        assert getattr(cfg, f"{other}_api_key") is None
        assert getattr(cfg, f"{other}_base_url") == _DEFAULTS[f"{other}_base_url"]
    assert cfg.gateway_base_url == ""


def test_empty_legacy_variable_counts_as_unset(monkeypatch):
    cfg = _settings(monkeypatch, AI_PROVIDER="anthropic", ANTHROPIC_API_KEY="",
                    AI_API_KEY=_GENERIC_KEY)
    assert cfg.anthropic_api_key == _GENERIC_KEY


def test_gateway_takes_only_the_generic_url(monkeypatch):
    cfg = _settings(monkeypatch, AI_PROVIDER="gateway",
                    AI_API_KEY=_GENERIC_KEY, AI_BASE_URL=_GENERIC_URL)
    assert cfg.gateway_base_url == _GENERIC_URL
    assert cfg.anthropic_api_key is None and cfg.openai_api_key is None
    assert cfg.glm_api_key is None


def test_generic_values_reach_the_configured_provider_call(monkeypatch):
    cfg = _install(monkeypatch, _settings(monkeypatch, AI_PROVIDER="anthropic",
                                          AI_API_KEY=_GENERIC_KEY, AI_BASE_URL=_GENERIC_URL))
    _start_like_runner(cfg)
    captured: Dict[str, Any] = {}

    def fake_anthropic(body, model_id, api_key, base_url):
        captured.update(api_key=api_key, base_url=base_url)
        return _OK

    monkeypatch.setattr(providers, "invoke_anthropic", fake_anthropic)
    bedrock_client._dispatch_external("anthropic", {"messages": []}, "claude-x")
    assert captured == {"api_key": _GENERIC_KEY, "base_url": _GENERIC_URL}


# ── (4) bedrock ignores them ─────────────────────────────────────────────────

def test_bedrock_ignores_generic_settings(monkeypatch):
    cfg = _settings(monkeypatch, AI_PROVIDER="bedrock",
                    AI_API_KEY=_GENERIC_KEY, AI_BASE_URL=_GENERIC_URL)
    for name, default in _DEFAULTS.items():
        assert getattr(cfg, name) == default
    assert cfg.anthropic_api_key is None and cfg.openai_api_key is None
    assert cfg.glm_api_key is None
    assert cfg.ollama_api_key() == "" and cfg.ollama_base_url() == OLLAMA_DEFAULT_BASE_URL


# ── (5) no leak across the failover chain ────────────────────────────────────

def test_generic_key_is_not_used_by_failover_providers(monkeypatch):
    cfg = _install(monkeypatch, _settings(
        monkeypatch, AI_PROVIDER="openai", AI_API_KEY=_GENERIC_KEY,
        ANTHROPIC_API_KEY="anthropic-own-key", AI_FAILOVER_CHAIN="openai,anthropic,glm"))
    _start_like_runner(cfg)
    bedrock_client.set_active_model("gpt-x")
    # glm has no key of its own, so it is not a chain member at all.
    assert bedrock_client._failover_chain("openai") == ["openai", "anthropic"]
    assert bedrock_client.provider_ready("glm") is False

    keys: List[tuple] = []

    def fake_openai(body, model_id, api_key, base_url):
        keys.append(("openai", api_key))
        raise providers.ProviderError("OpenAI API 401: bad key", status_code=401)

    def fake_anthropic(body, model_id, api_key, base_url):
        keys.append(("anthropic", api_key))
        return _OK

    monkeypatch.setattr(providers, "invoke_openai", fake_openai)
    monkeypatch.setattr(providers, "invoke_anthropic", fake_anthropic)
    bedrock_client._invoke_raw(system="s", user="u", model_id=None, max_tokens=10,
                               temperature=0, cache_system=False, schema=None)
    assert keys == [("openai", _GENERIC_KEY), ("anthropic", "anthropic-own-key")]


def test_generic_key_is_not_inherited_by_a_dashboard_switch(monkeypatch):
    cfg = _install(monkeypatch, _settings(monkeypatch, AI_PROVIDER="openai",
                                          AI_API_KEY=_GENERIC_KEY))
    _start_like_runner(cfg)
    bedrock_client.set_provider("anthropic")
    assert bedrock_client.provider_ready("anthropic") is False
    bedrock_client.set_provider("glm")
    assert bedrock_client.provider_ready("glm") is False


# ── (6) the ollama alias ─────────────────────────────────────────────────────

def test_ollama_defaults_to_the_local_url_and_no_key(monkeypatch):
    cfg = _settings(monkeypatch, AI_PROVIDER="ollama", OPENAI_API_KEY=_CLOUD_OPENAI_KEY,
                    AI_MODEL_ID="qwen2.5-coder:14b")
    assert cfg.ollama_base_url() == OLLAMA_DEFAULT_BASE_URL == "http://localhost:11434/v1"
    assert cfg.ollama_api_key() == ""
    assert cfg.ai_model_id == "qwen2.5-coder:14b"  # still the model name
    # The OpenAI fields stay the cloud ones for a later switch to openai.
    assert cfg.openai_api_key == _CLOUD_OPENAI_KEY
    assert cfg.openai_base_url == _DEFAULTS["openai_base_url"]


def test_ollama_url_overrides(monkeypatch):
    cfg = _settings(monkeypatch, AI_PROVIDER="ollama", AI_BASE_URL="http://gpu-box:11434/v1")
    assert cfg.ollama_base_url() == "http://gpu-box:11434/v1"
    cfg = _settings(monkeypatch, AI_PROVIDER="ollama", AI_BASE_URL="http://gpu-box:11434/v1",
                    OPENAI_BASE_URL="http://localhost:1234/v1")
    assert cfg.ollama_base_url() == "http://localhost:1234/v1"  # provider-specific wins


def test_ollama_takes_the_generic_key(monkeypatch):
    cfg = _settings(monkeypatch, AI_PROVIDER="ollama", AI_API_KEY=_GENERIC_KEY,
                    OPENAI_API_KEY=_CLOUD_OPENAI_KEY)
    assert cfg.ollama_api_key() == _GENERIC_KEY


@respx.mock
def test_ollama_startup_never_sends_the_openai_key(monkeypatch):
    cfg = _install(monkeypatch, _settings(monkeypatch, AI_PROVIDER="ollama",
                                          OPENAI_API_KEY=_CLOUD_OPENAI_KEY))
    engine = _start_like_runner(cfg)
    assert engine["ai_provider"] == "ollama"
    assert engine["openai_api_key"] == ""
    assert engine["openai_base_url"] == OLLAMA_DEFAULT_BASE_URL
    route = respx.post(f"{OLLAMA_DEFAULT_BASE_URL}/chat/completions").respond(
        200, json={"choices": [{"message": {"content": "ok"}}]})
    bedrock_client._dispatch_external("openai", {"messages": []}, "qwen")
    auth = route.calls.last.request.headers["authorization"]
    assert _CLOUD_OPENAI_KEY not in auth
    assert auth == "Bearer local"  # the placeholder a keyless local server gets


def test_ollama_is_a_keyless_local_provider_for_readiness(monkeypatch):
    cfg = _install(monkeypatch, _settings(monkeypatch, AI_PROVIDER="ollama"))
    _start_like_runner(cfg)
    assert bedrock_client.get_active_provider() == "openai"
    assert bedrock_client.is_local_provider() is True
    assert bedrock_client.provider_ready("openai") is True
    assert bedrock_client.provider_ready("ollama") is True
    assert bedrock_client.provider_api_key_present() is True


def test_ollama_status_reports_connected_and_local(monkeypatch):
    import boto3

    from dast.proxy.api.status_routes import make_router

    def _boom(*a, **k):
        raise AssertionError("STS must not be probed for a local provider")

    monkeypatch.setattr(boto3, "Session", _boom)
    _install(monkeypatch, _settings(monkeypatch, AI_PROVIDER="ollama"))
    _start_like_runner(config_module.settings)

    @dataclass
    class _Ctx:
        status_cache: dict = field(default_factory=dict)
        status_cache_ts: list = field(default_factory=lambda: [0.0])
        proxy_host: str = "127.0.0.1"
        proxy_port: int = 8080

    app = FastAPI()
    app.include_router(make_router(_Ctx()))
    body = TestClient(app).get("/api/status").json()
    assert body["ai_enabled"] is True
    assert body["ai_local"] is True


def test_runtime_switch_to_ollama_ignores_the_cloud_key(monkeypatch):
    cfg = _install(monkeypatch, _settings(monkeypatch, AI_PROVIDER="openai",
                                          OPENAI_API_KEY=_CLOUD_OPENAI_KEY))
    _start_like_runner(cfg)
    assert bedrock_client._openai_endpoint() == (_CLOUD_OPENAI_KEY, _DEFAULTS["openai_base_url"])
    bedrock_client.set_provider("ollama")
    assert bedrock_client._openai_endpoint() == ("", OLLAMA_DEFAULT_BASE_URL)
    bedrock_client.set_provider("ollama", openai_api_key="server-key",
                                openai_base_url="http://localhost:8000/v1")
    assert bedrock_client._openai_endpoint() == ("server-key", "http://localhost:8000/v1")
    # Back to openai: the cloud key is available again.
    bedrock_client.set_provider("openai")
    assert bedrock_client._openai_endpoint()[0] == _CLOUD_OPENAI_KEY


def test_ollama_without_set_provider_ignores_the_cloud_key(monkeypatch):
    # CLI path: nothing called set_provider, only AI_PROVIDER=ollama is set.
    _install(monkeypatch, _settings(monkeypatch, AI_PROVIDER="ollama",
                                    OPENAI_API_KEY=_CLOUD_OPENAI_KEY))
    monkeypatch.setattr(bedrock_client, "_active_provider", "")
    monkeypatch.setattr(bedrock_client, "_configured_provider", "")
    monkeypatch.setattr(bedrock_client, "_openai_api_key", "")
    monkeypatch.setattr(bedrock_client, "_openai_base_url", "")
    assert bedrock_client.get_active_provider() == "openai"
    assert bedrock_client._openai_endpoint() == ("", OLLAMA_DEFAULT_BASE_URL)


def test_failover_promotion_keeps_ollama_keyless(monkeypatch):
    _install(monkeypatch, _settings(monkeypatch, AI_PROVIDER="bedrock",
                                    OPENAI_API_KEY=_CLOUD_OPENAI_KEY))
    bedrock_client.set_provider("ollama")
    bedrock_client._promote_active_provider("bedrock")
    assert bedrock_client.get_configured_provider() == "openai"
    assert bedrock_client._openai_endpoint()[0] == ""


def test_ollama_in_the_failover_chain_is_accepted(monkeypatch):
    _install(monkeypatch, _settings(monkeypatch, AI_PROVIDER="bedrock",
                                    AI_FAILOVER_CHAIN="bedrock,ollama"))
    bedrock_client.set_provider("ollama")
    bedrock_client._promote_active_provider("bedrock")
    assert bedrock_client._failover_chain("bedrock") == ["bedrock", "openai"]


@dataclass
class _ScanCtx:
    settings: Optional[object] = None
    runner: Optional[object] = None
    proxy_host: str = "127.0.0.1"
    proxy_port: int = 8080
    status_cache: dict = field(default_factory=dict)
    status_cache_ts: list = field(default_factory=lambda: [0.0])
    _scan_cfg: dict = field(default_factory=dict)


def _scan_client(ctx: _ScanCtx) -> TestClient:
    from dast.proxy.api.settings_routes import make_router
    app = FastAPI()
    app.include_router(make_router(ctx))
    return TestClient(app)


def test_scan_config_switch_to_ollama_drops_the_stored_cloud_key(monkeypatch):
    _install(monkeypatch, _settings(monkeypatch, AI_PROVIDER="openai",
                                    OPENAI_API_KEY=_CLOUD_OPENAI_KEY))
    ctx = _ScanCtx()
    ctx._scan_cfg.update({"ai_provider": "openai", "openai_api_key": _CLOUD_OPENAI_KEY,
                          "openai_base_url": "https://api.openai.com/v1"})
    client = _scan_client(ctx)
    assert client.post("/api/scan-config", json={"ai_provider": "ollama"}).status_code == 200
    assert ctx._scan_cfg["openai_api_key"] == ""
    assert bedrock_client._openai_endpoint() == ("", OLLAMA_DEFAULT_BASE_URL)
    view = client.get("/api/scan-config").json()
    assert view["ai_provider"] == "ollama" and view["openai_api_key_set"] is False
    # Re-applying ollama with a typed local URL keeps working.
    client.post("/api/scan-config", json={"ai_provider": "ollama",
                                          "openai_base_url": "http://localhost:1234/v1"})
    assert bedrock_client._openai_endpoint() == ("", "http://localhost:1234/v1")
    # Back to openai without a key: the local URL is not carried to the cloud slot.
    client.post("/api/scan-config", json={"ai_provider": "openai"})
    assert bedrock_client._openai_endpoint() == (_CLOUD_OPENAI_KEY, "https://api.openai.com/v1")


def test_scan_config_ollama_keeps_a_typed_local_key(monkeypatch):
    _install(monkeypatch, _settings(monkeypatch, AI_PROVIDER="bedrock"))
    ctx = _ScanCtx()
    ctx._scan_cfg.update({"ai_provider": "bedrock", "openai_api_key": "",
                          "openai_base_url": "https://api.openai.com/v1"})
    _scan_client(ctx).post("/api/scan-config", json={
        "ai_provider": "ollama", "openai_api_key": "server-key",
        "openai_base_url": "http://localhost:11434/v1"})
    assert bedrock_client._openai_endpoint() == ("server-key", "http://localhost:11434/v1")


# ── (7) unknown provider names: rejected the same way ────────────────────────

def test_unknown_provider_name_is_rejected_as_before(monkeypatch):
    cfg = _install(monkeypatch, _settings(monkeypatch, AI_PROVIDER="nope",
                                          AI_API_KEY=_GENERIC_KEY, AI_BASE_URL=_GENERIC_URL,
                                          AI_FAILOVER_CHAIN="nope,bedrock"))
    # Generic values are not applied to anything.
    assert cfg.anthropic_api_key is None and cfg.openai_api_key is None
    assert cfg.glm_api_key is None and cfg.gateway_base_url == ""
    assert canonical_provider("nope") == "nope"
    bedrock_client.set_provider("nope")
    assert bedrock_client.get_active_provider() == "nope"
    assert bedrock_client.provider_ready("nope") is False
    with pytest.raises(providers.ProviderError, match="Unknown AI provider"):
        bedrock_client._dispatch_external("nope", {"messages": []}, "m")
    assert "Unknown provider" in bedrock_client.list_models()["error"]
    assert "nope" not in bedrock_client._failover_chain("bedrock")


def test_canonical_provider_only_aliases_ollama():
    assert canonical_provider(" Ollama ") == "openai"
    for name in ("bedrock", "anthropic", "openai", "glm", "gateway", "local", ""):
        assert canonical_provider(name) == name
