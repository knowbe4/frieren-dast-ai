"""
Unit tests for provider-aware model listing (dast.ai.bedrock_client.list_models).

The Settings dropdowns must show the ACTIVE provider's models — not a static
Claude preset list for every provider. list_models() dispatches per provider and
degrades to presets (never raises) when a live catalogue is unavailable.
"""

from __future__ import annotations

import pytest

from dast.ai import bedrock_client, providers


@pytest.fixture(autouse=True)
def _reset_provider():
    # Each test sets its own provider; restore bedrock afterwards so global
    # module state does not leak between tests.
    yield
    bedrock_client.set_provider("bedrock")


class TestListModels:
    def test_bedrock_returns_static_presets(self):
        bedrock_client.set_provider("bedrock")
        result = bedrock_client.list_models()
        assert result["provider"] == "bedrock"
        assert result["source"] == "preset"
        assert result["error"] == ""
        assert len(result["models"]) == 3
        assert all("id" in m and "label" in m for m in result["models"])

    def test_openai_without_key_falls_back_to_presets_with_error(self):
        # No API key configured → provider call raises → graceful preset fallback.
        bedrock_client.set_provider("openai")
        result = bedrock_client.list_models()
        assert result["provider"] == "openai"
        assert result["source"] == "preset"
        assert result["error"]  # a non-empty explanation is surfaced

    def test_live_catalogue_is_used_when_available(self, monkeypatch):
        fake_models = [
            {"id": "gpt-4o", "label": "gpt-4o"},
            {"id": "gpt-4o-mini", "label": "gpt-4o-mini"},
        ]
        monkeypatch.setattr(providers, "list_openai_models", lambda **_: fake_models)
        bedrock_client.set_provider("openai", openai_api_key="sk-test")
        result = bedrock_client.list_models()
        assert result["source"] == "live"
        assert result["error"] == ""
        assert result["models"] == fake_models

    def test_empty_live_result_falls_back_to_presets(self, monkeypatch):
        # A provider that returns no models is treated as "no live catalogue".
        monkeypatch.setattr(providers, "list_anthropic_models", lambda **_: [])
        bedrock_client.set_provider("anthropic", anthropic_api_key="sk-ant-test")
        result = bedrock_client.list_models()
        assert result["source"] == "preset"

    def test_glm_without_key_falls_back_to_presets_with_error(self):
        bedrock_client.set_provider("glm")
        result = bedrock_client.list_models()
        assert result["provider"] == "glm"
        assert result["source"] == "preset"
        assert result["error"]  # "no API key is configured" is surfaced

    def test_glm_live_catalogue_is_used_when_available(self, monkeypatch):
        fake_models = [
            {"id": "glm-4.6", "label": "glm-4.6"},
            {"id": "glm-4.5-air", "label": "glm-4.5-air"},
        ]
        monkeypatch.setattr(providers, "list_openai_models", lambda **_: fake_models)
        bedrock_client.set_provider("glm", glm_api_key="sk-glm")
        result = bedrock_client.list_models()
        assert result["provider"] == "glm"
        assert result["source"] == "live"
        assert result["models"] == fake_models

    def test_provider_exception_never_propagates(self, monkeypatch):
        def _boom(**_):
            raise providers.ProviderError("network down")

        monkeypatch.setattr(providers, "list_gateway_models", _boom)
        bedrock_client.set_provider("gateway")
        result = bedrock_client.list_models()  # must not raise
        assert result["source"] == "preset"
        assert "network down" in result["error"]


_BEDROCK_ARN = "arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/abc123"


class TestTierModelProviderGuard:
    """A Bedrock ARN configured for a tier must never be sent to a non-Bedrock
    provider — the gateway rejects ARNs with HTTP 400, silently degrading every
    tier-helper AI call (flaky detection). It must fall back to the active model."""

    def teardown_method(self):
        bedrock_client.set_tiered_models("", "")
        bedrock_client.set_active_model("")

    def test_bedrock_keeps_arn_tiers(self):
        bedrock_client.set_provider("bedrock")
        bedrock_client.set_tiered_models(fast=_BEDROCK_ARN, validation=_BEDROCK_ARN)
        assert bedrock_client.get_fast_model() == _BEDROCK_ARN
        assert bedrock_client.get_validation_model() == _BEDROCK_ARN

    def test_gateway_drops_arn_tier_falls_back_to_active_model(self):
        bedrock_client.set_provider("gateway")
        bedrock_client.set_active_model("claude-sonnet-5")
        bedrock_client.set_tiered_models(fast=_BEDROCK_ARN, validation=_BEDROCK_ARN)
        # Both tier helpers must resolve to the gateway model name, not the ARN.
        assert bedrock_client.get_fast_model() == "claude-sonnet-5"
        assert bedrock_client.get_validation_model() == "claude-sonnet-5"

    def test_gateway_keeps_provider_appropriate_tier_name(self):
        bedrock_client.set_provider("gateway")
        bedrock_client.set_active_model("claude-sonnet-5")
        bedrock_client.set_tiered_models(fast="claude-haiku-4-5", validation="claude-opus-5")
        # A real model NAME for the provider is honoured, not overridden.
        assert bedrock_client.get_fast_model() == "claude-haiku-4-5"
        assert bedrock_client.get_validation_model() == "claude-opus-5"


class TestTierPrecedenceAtProxyStart:
    """Precedence of the fast/validation tiers once the proxy dashboard starts.

    The proxy hands DashboardContext an engine config WITHOUT fast_model_id /
    validation_model_id, so the context seeds the runtime tier override at
    startup. Intended order (per tier): fallback chain (ai_*_models) > a
    dashboard change at runtime > explicit AI_FAST_MODEL / AI_VALIDATION_MODEL
    > the HAIKU / OPUS tier defaults > active model.
    """

    _HAIKU = "tier-default-haiku"
    _OPUS = "tier-default-opus"

    @pytest.fixture(autouse=True)
    def _isolated(self, monkeypatch):
        from dast.config import settings as app_settings
        # Pin the provider + module-global tiers (monkeypatch restores them).
        monkeypatch.setattr(bedrock_client, "_active_provider", "bedrock")
        monkeypatch.setattr(bedrock_client, "_fast_model_id", "")
        monkeypatch.setattr(bedrock_client, "_validation_model_id", "")
        for attr, value in (
            ("anthropic_default_haiku_model", self._HAIKU),
            ("anthropic_default_opus_model", self._OPUS),
            ("ai_fast_model", ""), ("ai_validation_model", ""),
            ("ai_fast_models", ""), ("ai_validation_models", ""),
        ):
            monkeypatch.setattr(app_settings, attr, value)
        self.settings = app_settings

    @staticmethod
    def _start_proxy_context():
        # Same shape as ProxyRunner._engine_config: no tier keys.
        import asyncio
        from dast.proxy.api.context import DashboardContext
        return DashboardContext(store=None, scan_queue=asyncio.Queue(), scan_config={})

    def test_tier_defaults_only_unchanged(self):
        # The common setup today: only the three ANTHROPIC_DEFAULT_* tiers set.
        ctx = self._start_proxy_context()
        assert bedrock_client.get_fast_model() == self._HAIKU
        assert bedrock_client.get_validation_model() == self._OPUS
        assert "fast_model_id" not in ctx._scan_cfg  # engine config not mutated

    def test_explicit_tier_models_beat_tier_defaults(self, monkeypatch):
        monkeypatch.setattr(self.settings, "ai_fast_model", "explicit-fast")
        monkeypatch.setattr(self.settings, "ai_validation_model", "explicit-validation")
        self._start_proxy_context()
        assert bedrock_client.get_fast_model() == "explicit-fast"
        assert bedrock_client.get_validation_model() == "explicit-validation"

    def test_dashboard_change_beats_explicit_tier_models(self, monkeypatch):
        from fastapi import FastAPI
        from fastapi.testclient import TestClient
        from dast.proxy.api.settings_routes import make_router
        monkeypatch.setattr(self.settings, "ai_fast_model", "explicit-fast")
        monkeypatch.setattr(self.settings, "ai_validation_model", "explicit-validation")
        ctx = self._start_proxy_context()
        app = FastAPI()
        app.include_router(make_router(ctx))
        resp = TestClient(app).post("/api/scan-config", json={
            "fast_model_id": "dashboard-fast", "validation_model_id": "dashboard-validation",
        })
        assert resp.status_code == 200
        assert bedrock_client.get_fast_model() == "dashboard-fast"
        assert bedrock_client.get_validation_model() == "dashboard-validation"

    def test_chains_still_win(self, monkeypatch):
        monkeypatch.setattr(self.settings, "ai_fast_model", "explicit-fast")
        monkeypatch.setattr(self.settings, "ai_validation_model", "explicit-validation")
        monkeypatch.setattr(self.settings, "ai_fast_models", "chain-fast-1,chain-fast-2")
        monkeypatch.setattr(self.settings, "ai_validation_models", "chain-val-1,chain-val-2")
        self._start_proxy_context()
        assert bedrock_client.get_fast_model() == "chain-fast-1"
        assert bedrock_client.get_validation_model() == "chain-val-1"

    def test_cli_mode_explicit_beats_active_model(self, monkeypatch):
        # CLI never builds a DashboardContext: no runtime override is seeded.
        monkeypatch.setattr(bedrock_client, "_active_model_id", "active-model")
        assert bedrock_client.get_fast_model() == "active-model"
        monkeypatch.setattr(self.settings, "ai_fast_model", "explicit-fast")
        assert bedrock_client.get_fast_model() == "explicit-fast"


_GATEWAY_CATALOGUE = {
    "provider": "gateway",
    "models": [
        {"id": "claude-haiku-4-5", "label": "Haiku 4.5"},
        {"id": "claude-sonnet-5", "label": "Sonnet 5"},
        {"id": "claude-sonnet-5[1m]", "label": "Sonnet 5 (1M)"},
        {"id": "claude-opus-4-8", "label": "Opus 4.8"},
    ],
    "source": "live",
    "error": "",
}

_EMPTY_CATALOGUE = {"provider": "gateway", "models": [], "source": "preset", "error": "offline"}


class TestResolveModelProviderGuard:
    """The invoke boundary (_resolve_model) is the single choke point every LLM
    call funnels through. It must never hand a Bedrock ARN to a non-Bedrock
    provider — regardless of whether the ARN arrived via the tier/active fallback
    or an explicit model_id (the coordinator planner passes one directly). When the
    configured model is unusable it auto-heals to a provider-appropriate default
    (preferring Sonnet) resolved from the provider's live catalogue, and only fails
    loud (pauses AI) when the catalogue yields no usable model name."""

    def teardown_method(self):
        bedrock_client.set_provider("bedrock")
        bedrock_client.set_tiered_models("", "")
        bedrock_client.set_active_model("")
        bedrock_client.mark_ai_available()

    def test_bedrock_arn_passes_through_under_bedrock(self):
        bedrock_client.set_provider("bedrock")
        bedrock_client.set_active_model(_BEDROCK_ARN)
        assert bedrock_client._resolve_model(None) == _BEDROCK_ARN
        assert bedrock_client._resolve_model(_BEDROCK_ARN) == _BEDROCK_ARN
        assert bedrock_client.is_ai_available()

    def test_gateway_explicit_arn_model_id_heals(self, monkeypatch):
        # The coordinator planner path: an ARN passed as an explicit model_id is
        # substituted by the provider's default (Sonnet) rather than failing.
        monkeypatch.setattr(bedrock_client, "list_models", lambda: _GATEWAY_CATALOGUE)
        bedrock_client.set_provider("gateway")
        bedrock_client.set_active_model("claude-sonnet-5")
        assert bedrock_client._resolve_model(_BEDROCK_ARN) == "claude-sonnet-5"
        assert bedrock_client.is_ai_available()

    def test_gateway_arn_active_model_heals(self, monkeypatch):
        # The fallback path: no explicit model, and the active model is an ARN.
        monkeypatch.setattr(bedrock_client, "list_models", lambda: _GATEWAY_CATALOGUE)
        bedrock_client.set_active_model(_BEDROCK_ARN)
        bedrock_client.set_provider("gateway")  # eager heal on switch
        assert bedrock_client._resolve_model(None) == "claude-sonnet-5"
        assert bedrock_client.is_ai_available()

    def test_gateway_no_model_configured_heals(self, monkeypatch):
        monkeypatch.setattr(bedrock_client, "list_models", lambda: _GATEWAY_CATALOGUE)
        bedrock_client.set_active_model("")
        bedrock_client.set_provider("gateway")
        assert bedrock_client._resolve_model(None) == "claude-sonnet-5"
        assert bedrock_client.is_ai_available()

    def test_gateway_fails_loud_when_catalogue_empty(self, monkeypatch):
        # Offline / empty catalogue: nothing to heal to → fail loud, pause AI.
        monkeypatch.setattr(bedrock_client, "list_models", lambda: _EMPTY_CATALOGUE)
        bedrock_client.set_active_model(_BEDROCK_ARN)
        bedrock_client.set_provider("gateway")
        with pytest.raises(bedrock_client.AiUnavailableError) as exc:
            bedrock_client._resolve_model(_BEDROCK_ARN)
        assert "gateway" in str(exc.value)
        assert not bedrock_client.is_ai_available()

    def test_gateway_provider_name_resolves(self, monkeypatch):
        monkeypatch.setattr(bedrock_client, "list_models", lambda: _GATEWAY_CATALOGUE)
        bedrock_client.set_provider("gateway")
        bedrock_client.set_active_model("claude-sonnet-5")
        assert bedrock_client._resolve_model(None) == "claude-sonnet-5"
        assert bedrock_client._resolve_model("claude-haiku-4-5") == "claude-haiku-4-5"
        assert bedrock_client.is_ai_available()
