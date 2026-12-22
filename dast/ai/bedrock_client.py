"""
AWS Bedrock Claude client for AI-driven attack analysis.

All LLM calls in the pipeline go through this module.
Handles credential refresh (SSO token expiry), throttling backoff, provider
failover with health tracking, and structured output.

Credential priority (matches orchestrator-ai):
  1. AWS_PROFILE — SSO or named profile; run 'aws sso login --profile <name>'
     before scanning. Token refresh happens automatically on ExpiredTokenException.
  2. AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY — static keys
  3. Default boto3 chain (instance profile, env vars, ~/.aws/credentials)
"""

import contextlib
import json
import re
import threading
import time
from typing import Any, Dict, List, Optional

from dast.ai import provider_health, response_cache
from dast.utils.logger import get_logger

logger = get_logger(__name__)

_client = None
_lock = threading.Lock()

# Name of the synthetic tool used to force structured (schema-constrained) output.
# When a caller passes a schema, the model is forced to call this tool, so the
# response is guaranteed to match the schema instead of relying on the model to
# emit clean JSON as free text.
_STRUCTURED_TOOL_NAME = "emit_result"

# Runtime model override — set by the proxy runner at startup and updated
# when the user changes the model in the dashboard Settings.
# Falls back to settings.ai_model_id (from .env / default) when empty.
_active_model_id: str = ""

# Tiered model IDs — set at runtime via set_tiered_models() when the user
# configures tier overrides. Empty string means "use active model".
_fast_model_id: str = ""        # Haiku: planning, baseline, low-stakes decisions
_validation_model_id: str = ""  # Opus: red-team validation, complex exploitation proof

# Active provider — which backend serves LLM calls. One of "bedrock",
# "anthropic", "openai", "glm", "gateway". Empty string means "use
# settings.ai_provider". Set at runtime via set_provider() when the user
# changes it in the dashboard.
_active_provider: str = ""
# The provider the operator selected (set_provider). Unlike _active_provider it
# is not changed by a failover promotion, so the connection test can tell a
# promoted fallback apart from the configured provider.
_configured_provider: str = ""
# True when the "openai" slot was selected through the "ollama" alias (the
# dashboard's Local model choice): the slot then never falls back to
# settings.openai_api_key / openai_base_url (see _openai_endpoint).
_ollama_selected: bool = False

# Per-provider credentials/endpoints, set at runtime via set_provider().
# Empty string means "fall back to settings.*".
_anthropic_api_key: str = ""
_anthropic_base_url: str = ""
_openai_api_key: str = ""
_openai_base_url: str = ""
# GLM (Zhipu AI) is OpenAI-compatible: calls are translated by the OpenAI
# adapter, only the credentials/base URL differ.
_glm_api_key: str = ""
_glm_base_url: str = ""
# The gateway authenticates via an OAuth JWT reused from the Claude Code CLI
# session (macOS Keychain / GATEWAY_JWT), not an API key. Only its base URL is
# configurable here; it is internal, so it lives in .env, never in config.py.
_gateway_base_url: str = ""

# Set when all retry attempts fail with ExpiredTokenException.
# Causes the scan queue to pause until credentials are refreshed.
_ai_unavailable: bool = False

# Per-provider auto-resolved default model NAME, used when a non-Bedrock provider
# is active but no provider-appropriate model is configured (the model is empty or
# a Bedrock ARN carried over from the Bedrock defaults). Resolved once from the
# provider's live catalogue (preferring a Sonnet tier) and cached here; cleared on
# any provider switch or explicit model change so it re-resolves. Keyed by provider.
_default_model_cache: Dict[str, str] = {}


class AiUnavailableError(RuntimeError):
    """Raised when AWS credentials are expired and cannot be refreshed."""


class AiContentBlockedError(RuntimeError):
    """Raised when an upstream safety classifier refused the request content.

    This is content-based, not model-based: every model in the fallback chain
    refuses identical content, so the chain must not be burned, and the caller
    should surface a distinct "blocked by safety classifier" message rather than
    a generic "repeated errors" bail.
    """


# Markers in a provider error body that indicate an upstream safety/content
# classifier refusal (as opposed to a malformed-request 400). Kept narrow so a
# genuine bad-request 400 still surfaces normally. The gateway's policy layer
# rejects security-testing content with HTTP 400 + "upstream rejected the request"
# (observed live) — that distinctive phrase is the primary signal; the rest are
# defensive for other providers/wordings.
_SAFETY_BLOCK_MARKERS = (
    "upstream rejected",
    "safety", "content filtering", "content policy", "content_policy",
    "blocked by", "usage policy", "flagged", "output blocked", "input blocked",
)


def _is_safety_classifier_block(status: Optional[int], text: str) -> bool:
    """True when a provider 4xx looks like an upstream safety-classifier refusal."""
    if status not in (400, 403):
        return False
    lowered = (text or "").lower()
    return any(marker in lowered for marker in _SAFETY_BLOCK_MARKERS)


def is_ai_available() -> bool:
    return not _ai_unavailable


def mark_ai_available() -> None:
    global _ai_unavailable
    _ai_unavailable = False


def mark_ai_unavailable() -> None:
    global _ai_unavailable
    _ai_unavailable = True


# A plain GLM chat model id: "glm-<version>" and nothing else. The strict
# shape excludes the cheaper -air/-flash tiers, the 4.5v vision variant, and
# non-chat entries (embedding-3, cogview-*), so the flagship is picked.
_GLM_PLAIN_MODEL = re.compile(r"^glm-(\d+(?:\.\d+)*)$")


def _glm_flagship_model(ids: list) -> str:
    """
    The highest-versioned plain GLM model id, or "" when the catalogue has none.

    A future "glm-5" sorts above "glm-4.6" with no code change, and the cheap
    variants (glm-4.5-air) never win over the flagship they derive from.
    """
    best_id = ""
    best_version: tuple = (0,)
    for model_id in ids:
        match = _GLM_PLAIN_MODEL.match(model_id.lower())
        if not match:
            continue
        version = tuple(int(part) for part in match.group(1).split("."))
        if version > best_version:
            best_id, best_version = model_id, version
    return best_id


def _preferred_default_model(models: list) -> str:
    """Pick a provider-appropriate default model NAME from a catalogue, preferring
    a Sonnet tier (the balanced default) over Haiku/Opus. Bedrock ARNs are skipped
    — they are only valid for the Bedrock provider. Among Sonnet options a plain
    variant is preferred over context-window variants (e.g. ``claude-sonnet-5``
    over ``claude-sonnet-5[1m]``). Returns "" when the catalogue has no usable name.
    """
    ids = [
        str(m.get("id"))
        for m in models
        if m.get("id") and not _is_bedrock_arn(str(m.get("id")))
    ]
    if not ids:
        return ""
    plain_sonnet = [i for i in ids if "sonnet" in i.lower() and "[" not in i]
    if plain_sonnet:
        return plain_sonnet[0]
    any_sonnet = [i for i in ids if "sonnet" in i.lower()]
    if any_sonnet:
        return any_sonnet[0]
    glm_flagship = _glm_flagship_model(ids)
    if glm_flagship:
        return glm_flagship
    return ids[0]


def _resolve_default_model(provider: str) -> str:
    """Resolve (and cache) the default model NAME for a non-Bedrock provider from
    its live catalogue, preferring Sonnet. Cached per provider so the catalogue is
    fetched at most once per provider between switches. Never raises — a catalogue
    failure caches "" so callers can fall back to their own error handling.
    Also caches the raw catalogue list (key ``_cat_{provider}``) so
    ``_resolve_tier_default`` can pick tier-specific models without re-fetching."""
    if provider == "bedrock":
        return ""
    if provider in _default_model_cache:
        return _default_model_cache[provider]
    chosen = ""
    try:
        catalogue = list_models()
        models = catalogue.get("models", [])
        _default_model_cache[f"_cat_{provider}"] = models
        chosen = _preferred_default_model(models)
    except Exception as exc:  # never let model listing crash an LLM call
        logger.warning("Default-model resolution failed", provider=provider, error=str(exc))
    if chosen:
        logger.info("Auto-selected default model for provider", provider=provider, model=chosen)
    _default_model_cache[provider] = chosen
    return chosen


def set_active_model(model_id: str) -> None:
    global _active_model_id
    _active_model_id = model_id or ""
    _default_model_cache.clear()


def set_tiered_models(fast: str = "", validation: str = "") -> None:
    """Configure model tiers. Empty string falls back to active model."""
    global _fast_model_id, _validation_model_id
    _fast_model_id = fast or ""
    _validation_model_id = validation or ""


def set_provider(
    provider: str = "",
    anthropic_api_key: str = "",
    anthropic_base_url: str = "",
    openai_api_key: str = "",
    openai_base_url: str = "",
    glm_api_key: str = "",
    glm_base_url: str = "",
    gateway_base_url: str = "",
) -> None:
    """
    Select the active LLM provider and its credentials/endpoint at runtime.

    provider — "bedrock" (default), "anthropic", "openai", "glm", "gateway", or
    "ollama" (alias of "openai" for a local server: the openai_* arguments are
    the local server's, and empty ones fall back to the local defaults, never to
    OPENAI_API_KEY / OPENAI_BASE_URL of another configuration).
    Empty falls back to settings.ai_provider. Only the fields relevant to the
    chosen provider are used; each empty argument falls back to the corresponding
    settings value. The gateway takes no API key (it reuses the Claude Code CLI
    OAuth session); only its base URL is configurable, and it stays in .env.
    Switching provider clears the cached Bedrock client so a later switch back to
    bedrock rebuilds cleanly, and re-enables AI (a prior provider may have been
    marked unavailable on expired AWS creds).
    """
    global _active_provider, _anthropic_api_key, _anthropic_base_url
    global _openai_api_key, _openai_base_url, _gateway_base_url, _active_model_id
    global _glm_api_key, _glm_base_url, _configured_provider, _ollama_selected
    from dast.config import canonical_provider, is_ollama_provider
    _ollama_selected = is_ollama_provider(provider)
    _active_provider = canonical_provider(provider)
    _configured_provider = _active_provider
    _anthropic_api_key = anthropic_api_key or ""
    _anthropic_base_url = anthropic_base_url or ""
    _openai_api_key = openai_api_key or ""
    _openai_base_url = openai_base_url or ""
    _glm_api_key = glm_api_key or ""
    _glm_base_url = glm_base_url or ""
    _gateway_base_url = gateway_base_url or ""
    _reset_client()
    _default_model_cache.clear()
    mark_ai_available()
    active_provider = get_active_provider()
    logger.info("AI provider configured", provider=active_provider)

    # Auto-heal the active model on switch (see _heal_active_model).
    _heal_active_model(active_provider)


def _heal_active_model(provider: str) -> None:
    """Auto-heal the active model after a provider switch/promotion: a Bedrock
    ARN (the Bedrock default, often carried over) is meaningless to a non-Bedrock
    provider and would make every LLM call fail. Eagerly resolve a
    provider-appropriate default NAME (preferring Sonnet) from the provider's
    live catalogue so the model badge, scans, and copilot all work without the
    operator re-picking a model."""
    global _active_model_id
    if provider == "bedrock":
        return
    from dast.config import settings
    current = _active_model_id or settings.ai_model_id
    if not current or _is_bedrock_arn(current):
        healed = _resolve_default_model(provider)
        if healed:
            _active_model_id = healed
            logger.info(
                "Reset active model to provider default (was empty or a Bedrock ARN)",
                provider=provider, model=healed,
            )


def get_active_provider() -> str:
    from dast.config import canonical_provider, settings
    return canonical_provider(_active_provider or settings.ai_provider or "bedrock")


def get_configured_provider() -> str:
    """The provider the operator configured (set_provider, else settings), which
    differs from get_active_provider() after a failover promotion."""
    from dast.config import canonical_provider, settings
    return canonical_provider(_configured_provider or settings.ai_provider or "bedrock")


def _ollama_active() -> bool:
    """Whether the openai slot is the ollama alias (runtime choice, else env).
    Keyed on the configured provider, so a failover promotion does not flip it."""
    if _configured_provider:
        return _ollama_selected
    from dast.config import is_ollama_provider, settings
    return is_ollama_provider(settings.ai_provider)


def _openai_endpoint() -> tuple:
    """(api_key, base_url) for the "openai" provider slot.

    Through the ollama alias the key is the local server's only (runtime value,
    else AI_API_KEY with AI_PROVIDER=ollama) — never settings.openai_api_key —
    and the base URL falls back to the ollama default instead of the OpenAI one.
    """
    from dast.config import settings
    if _ollama_active():
        return (_openai_api_key or settings.ollama_api_key(),
                _openai_base_url or settings.ollama_base_url())
    return (_openai_api_key or (settings.openai_api_key or ""),
            _openai_base_url or settings.openai_base_url)


def is_local_provider() -> bool:
    """True when LLM calls go to a local / self-hosted OpenAI-compatible server.

    That is the ``openai`` provider pointed at anything other than the public
    OpenAI API (Ollama, LM Studio, vLLM, llama.cpp). Such a server runs on one
    machine's hardware, so callers adapt: serialize calls and allow longer
    budgets.
    """
    if get_active_provider() != "openai":
        return False
    from dast.ai import providers

    return not providers.is_managed_openai_cloud(_openai_endpoint()[1])


# Concurrency gate for external provider calls (see _provider_slot).
_concurrency_lock = threading.Lock()
_concurrency_semaphore: Optional[threading.BoundedSemaphore] = None
_concurrency_limit = 0


def _effective_concurrency_limit() -> int:
    """Max concurrent external calls; 0 means unlimited.

    ``ai_max_concurrency`` > 0 wins. Otherwise a local server gets 1 — it serves
    one request at a time, so parallel agent calls only queue server-side, pile
    up past the read timeout, and get retried — and cloud providers are unlimited.
    """
    from dast.config import settings

    configured = int(getattr(settings, "ai_max_concurrency", 0) or 0)
    if configured > 0:
        return configured
    return 1 if is_local_provider() else 0


def _provider_slot():
    """Context manager that holds one external-call slot (a no-op when unlimited)."""
    global _concurrency_semaphore, _concurrency_limit
    limit = _effective_concurrency_limit()
    if limit <= 0:
        return contextlib.nullcontext()
    with _concurrency_lock:
        if _concurrency_semaphore is None or _concurrency_limit != limit:
            _concurrency_semaphore = threading.BoundedSemaphore(limit)
            _concurrency_limit = limit
        return _concurrency_semaphore


def provider_ready(provider: str) -> bool:
    """
    Whether ``provider`` has usable credentials configured (runtime override or
    settings/env fallback). Parameterized form of provider_api_key_present() so
    the failover chain (see _failover_chain) can skip members that were never
    configured. bedrock is always considered ready — its credential failures
    surface at call time (the boto3 chain) and are tracked by the health
    registry instead.
    """
    from dast.config import canonical_provider, settings
    provider = canonical_provider(provider)
    if provider == "bedrock":
        return True
    if provider == "anthropic":
        return bool(_anthropic_api_key or settings.anthropic_api_key)
    if provider == "openai":
        api_key, base_url = _openai_endpoint()
        if api_key:
            return True
        # Local / self-hosted OpenAI-compatible servers ignore the key, so a
        # non-cloud base_url is reachable without one (see providers.py).
        from dast.ai import providers
        return not providers.is_managed_openai_cloud(base_url)
    if provider == "glm":
        return bool(_glm_api_key or settings.glm_api_key)
    if provider == "gateway":
        # The gateway has no API key — reachability means a usable CLI OAuth
        # session (Keychain) or an explicit GATEWAY_JWT is available.
        from dast.ai import gateway_auth
        return gateway_auth.credentials_available()
    return False


def provider_api_key_present() -> bool:
    """
    Whether the active non-Bedrock provider has an API key configured (runtime
    override or settings/env fallback). Meaningless for the bedrock provider,
    which authenticates via AWS credentials — callers should branch on
    get_active_provider() first. Used by the status endpoint so the dashboard
    reports AI reachability for the provider that actually serves LLM calls,
    instead of always probing AWS STS.
    """
    provider = get_active_provider()
    if provider == "bedrock":
        return False
    return provider_ready(provider)


def list_models() -> Dict[str, Any]:
    """
    List the models available for the active provider, for the UI dropdowns.

    Returns ``{"provider", "models": [{"id", "label"}], "source", "error"}``.
    ``source`` is "live" when fetched from the provider's models API, or "preset"
    when we fell back to the static named tiers (Bedrock always uses presets —
    ARNs can't be enumerated without extra IAM perms and don't map to tiers; the
    gateway falls back to presets when it exposes no models endpoint). Never
    raises — a provider failure degrades to presets with an ``error`` message.
    """
    from dast.config import settings
    from dast.ai import providers

    provider = get_active_provider()
    presets = settings.model_presets

    if provider == "bedrock":
        return {"provider": provider, "models": presets, "source": "preset", "error": ""}

    try:
        if provider == "anthropic":
            models = providers.list_anthropic_models(
                api_key=_anthropic_api_key or (settings.anthropic_api_key or ""),
                base_url=_anthropic_base_url or settings.anthropic_base_url,
            )
        elif provider == "openai":
            api_key, base_url = _openai_endpoint()
            models = providers.list_openai_models(api_key=api_key, base_url=base_url)
        elif provider == "glm":
            models = providers.list_openai_models(
                api_key=_glm_api_key or (settings.glm_api_key or ""),
                base_url=_glm_base_url or settings.glm_base_url,
            )
        elif provider == "gateway":
            models = providers.list_gateway_models(
                base_url=_gateway_base_url or settings.gateway_base_url,
            )
        else:
            return {"provider": provider, "models": presets, "source": "preset",
                    "error": f"Unknown provider: {provider}"}
        if models:
            return {"provider": provider, "models": models, "source": "live", "error": ""}
        # Empty list — treat as no live catalogue; fall back to presets.
        return {"provider": provider, "models": presets, "source": "preset", "error": ""}
    except Exception as exc:
        logger.warning("Model listing failed; using presets", provider=provider, error=str(exc))
        return {"provider": provider, "models": presets, "source": "preset", "error": str(exc)[:200]}


def get_active_model() -> str:
    from dast.config import settings
    model = _active_model_id or settings.ai_model_id
    # A Bedrock ARN (or empty) under a non-Bedrock provider is not usable — this
    # happens when AI_PROVIDER is set to gateway/anthropic/openai via env at boot
    # (no provider switch runs). Lazily resolve a provider-appropriate default
    # NAME so the badge and every LLM call reflect a model the provider accepts.
    provider = get_active_provider()
    if provider != "bedrock" and (not model or _is_bedrock_arn(model)):
        return _resolve_default_model(provider) or model
    return model


def _is_bedrock_arn(model_id: str) -> bool:
    """True if ``model_id`` is an AWS Bedrock model / inference-profile ARN.

    A Bedrock ARN is only meaningful to the ``bedrock`` provider; every other
    provider (gateway/anthropic/openai and any future local backend such as
    Ollama) expects a plain model *name*.
    """
    return bool(model_id) and model_id.startswith("arn:aws:")


_TIER_KEYWORD = {"fast": "haiku", "validation": "opus"}


def _resolve_tier_default(tier_name: str, provider: str) -> str:
    """Pick a tier-appropriate model NAME from the provider's catalogue.

    Uses the same cache as ``_resolve_default_model`` so the catalogue is fetched
    at most once per provider. For the *fast* tier prefer Haiku, for *validation*
    prefer Opus; if neither is found, returns "" (caller falls back to the active
    model, same as before).
    """
    keyword = _TIER_KEYWORD.get(tier_name, "")
    if not keyword:
        return ""
    cat_key = f"_cat_{provider}"
    if cat_key not in _default_model_cache:
        _resolve_default_model(provider)
    catalogue_models: list = _default_model_cache.get(cat_key, [])
    ids = [
        str(m.get("id"))
        for m in catalogue_models
        if m.get("id") and not _is_bedrock_arn(str(m.get("id")))
    ]
    plain = [i for i in ids if keyword in i.lower() and "[" not in i]
    if plain:
        return plain[0]
    any_match = [i for i in ids if keyword in i.lower()]
    return any_match[0] if any_match else ""


def _usable_tier_model(tier_model_id: str, tier_name: str) -> str:
    """Return ``tier_model_id`` only if it is valid for the active provider.

    The tiered model IDs (fast/validation) default to Bedrock ARNs (from
    ``settings.anthropic_default_*_model``) and are applied at startup regardless
    of provider. When the active provider is NOT Bedrock (gateway/anthropic/
    openai), a Bedrock ARN is not a model that provider accepts — the gateway
    rejects it with ``HTTP 400: ... not in your role's availableModels
    allowlist``, which silently degrades every planner/canary/baseline/red-team
    call that uses a tier helper. Guard against it: resolve a tier-appropriate
    model NAME from the provider's catalogue (haiku for fast, opus for validation)
    so the tier distinction is preserved across providers.
    """
    if not tier_model_id:
        return ""
    provider = get_active_provider()
    if provider != "bedrock" and _is_bedrock_arn(tier_model_id):
        resolved = _resolve_tier_default(tier_name, provider)
        if resolved:
            logger.debug(
                "Resolved tier model for non-Bedrock provider",
                tier=tier_name, provider=provider, model=resolved,
            )
            return resolved
        logger.warning(
            "No tier-appropriate model found in catalogue; falling back to active model",
            tier=tier_name, provider=provider,
        )
        return ""
    return tier_model_id


def _resolve_model(model_id: Optional[str]) -> str:
    """Resolve the model id to send to the active provider, guarding a mismatch.

    The AI connection (bedrock/anthropic/openai/gateway, and future local
    backends like Ollama) is a pluggable layer, not part of the scanner core: a
    model id is only valid for the provider it was configured for. The default
    ``settings.ai_model_id`` is a Bedrock ARN, so a non-Bedrock provider can end
    up handed an ARN through either the tier fallback or an explicit ``model_id``
    (the coordinator planner passes one directly). The gateway rejects that with
    ``HTTP 400: ... not in your role's availableModels allowlist``, which would
    otherwise silently degrade every LLM call and produce flaky detection.

    Rather than ship a wrong model and let detection quietly fail, fail loud: when
    the active provider is non-Bedrock and no provider-appropriate model resolves
    (empty, or a Bedrock ARN), pause AI and raise an actionable error so the
    operator sets a model *name* (e.g. ``claude-haiku-4-5``) in the dashboard AI
    settings / ``/api/scan-config``.
    """
    provider = get_active_provider()
    model = model_id or get_active_model()
    if provider != "bedrock" and (not model or _is_bedrock_arn(model)):
        # An explicit Bedrock ARN (e.g. the coordinator planner passing model_id
        # directly) still reaches here even though get_active_model() self-heals.
        # Prefer a provider-appropriate default over failing the call outright.
        healed = _resolve_default_model(provider)
        if healed and not _is_bedrock_arn(healed):
            logger.warning(
                "Substituting provider default for a Bedrock ARN under non-Bedrock provider",
                provider=provider, model=healed,
            )
            return healed
        mark_ai_unavailable()
        raise AiUnavailableError(
            f"No model configured for AI provider '{provider}'. A Bedrock ARN "
            f"cannot be used with '{provider}' — set a provider-appropriate model "
            f"name (for example claude-haiku-4-5) in the dashboard AI settings, "
            f"then click Resume."
        )
    return model


def _settings_tier(attr: str) -> str:
    """Persistent tier default from .env (dast.config.settings). Lazy import to
    avoid a circular import at module load."""
    try:
        from dast.config import settings
        return (getattr(settings, attr, "") or "").strip()
    except Exception:
        return ""


def _tier_chain(tier: str) -> list:
    """Parsed, provider-usable model fallback chain for a tier ('fast'|'validation'),
    read from settings.ai_<tier>_models (comma list, best first). Empty when unset."""
    raw = _settings_tier(f"ai_{tier}_models")
    out = []
    for name in (m.strip() for m in raw.split(",")):
        if name and _usable_tier_model(name, tier):
            out.append(name)
    return out


def get_fast_model() -> str:
    """Return the model to use for fast, low-stakes decisions (planning, baseline).
    Precedence: fallback-chain first entry > runtime override (dashboard) >
    .env ai_fast_model > active model."""
    chain = _tier_chain("fast")
    if chain:
        return chain[0]
    return (_usable_tier_model(_fast_model_id or _settings_tier("ai_fast_model"), "fast")
            or get_active_model())


def get_validation_model() -> str:
    """Return the model to use for high-stakes validation (red-team, IDOR, copilot
    pentest). Precedence: fallback-chain first entry > runtime override >
    .env ai_validation_model > active model."""
    chain = _tier_chain("validation")
    if chain:
        return chain[0]
    return (_usable_tier_model(_validation_model_id or _settings_tier("ai_validation_model"),
                               "validation")
            or get_active_model())


def get_copilot_model() -> str:
    """Model for the interactive copilot. Selects the tier named by
    settings.copilot_model_tier ('fast' default, or 'validation'). Provider
    agnostic and per-install configurable — no model name is hardcoded here."""
    tier = (_settings_tier("copilot_model_tier") or "fast").lower()
    return get_validation_model() if tier == "validation" else get_fast_model()


def _fallback_models(model: str) -> list:
    """Given a resolved model, return [model, *remaining fallbacks] from the
    configured tier chains. If the model sits in a chain, returns that chain from
    the model onward (so a failure/block falls to the next); otherwise just the
    single model. Validation is checked before fast so a model shared by both
    falls through the higher-stakes chain."""
    for tier in ("validation", "fast"):
        chain = _tier_chain(tier)
        if model in chain:
            return chain[chain.index(model):]
    return [model] if model else []


def get_client():
    global _client
    if _client is not None:
        return _client
    with _lock:
        if _client is not None:
            return _client
        _client = _build_client()
        return _client


def _reset_client():
    """Discard the cached client so the next call rebuilds with fresh credentials."""
    global _client
    with _lock:
        _client = None


def _build_client():
    from botocore.config import Config
    from dast.config import settings

    session = settings.build_boto3_session()
    cfg = Config(
        read_timeout=60,
        connect_timeout=10,
        retries={"max_attempts": 3, "mode": "adaptive"},
        max_pool_connections=25,  # default 10 is too low when AI mode runs many parallel scans
    )
    return session.client("bedrock-runtime", region_name=settings.aws_region, config=cfg)


def _build_system_block(system: str, cache_system: bool) -> Any:
    """
    Shape the ``system`` field for the Bedrock request body.

    Plain string by default (unchanged behaviour). When ``cache_system`` is set,
    the system prompt is emitted as a single content block carrying an ephemeral
    ``cache_control`` breakpoint — so large static system prompts are cached and
    every subsequent call is a cache read instead of re-priced from scratch.
    """
    if not cache_system:
        return system
    return [{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}]


def _build_body(
    system: str,
    user: str,
    max_tokens: int,
    temperature: Optional[float],
    cache_system: bool,
    schema: Optional[Dict[str, Any]],
    image_b64: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Construct the Bedrock InvokeModel request body shared by invoke()/invoke_json().

    Optional params are only added to the body when set, so callers that pass
    nothing get byte-for-byte the previous request shape. When ``image_b64`` is
    given (a base64 PNG), the user turn becomes a content list carrying a text
    block + an image block (Anthropic multimodal), used by the vision navigator.
    """
    if image_b64:
        user_content: Any = [
            {"type": "text", "text": user},
            {"type": "image", "source": {
                "type": "base64", "media_type": "image/png", "data": image_b64}},
        ]
    else:
        user_content = user
    body: Dict[str, Any] = {
        "anthropic_version": "bedrock-2023-05-31",
        "max_tokens": max_tokens,
        "system": _build_system_block(system, cache_system),
        "messages": [{"role": "user", "content": user_content}],
    }
    if temperature is not None:
        body["temperature"] = temperature
    if schema is not None:
        # Force the model through a single tool call whose input_schema is the
        # caller's schema. The response arrives as a structured tool_use block,
        # so malformed JSON is impossible by construction.
        body["tools"] = [{
            "name": _STRUCTURED_TOOL_NAME,
            "description": "Return the result as a structured object matching the schema.",
            "input_schema": schema,
        }]
        body["tool_choice"] = {"type": "tool", "name": _STRUCTURED_TOOL_NAME}
    return body


def _log_cache_usage(result: Dict[str, Any]) -> None:
    """Emit cache read/creation token counts (if present) at debug level."""
    usage = result.get("usage") or {}
    read = usage.get("cache_read_input_tokens")
    created = usage.get("cache_creation_input_tokens")
    if read or created:
        logger.debug("Bedrock cache usage", cache_read=read, cache_creation=created)


def _dispatch_external(provider: str, body: Dict[str, Any], model: str,
                       timeout: Optional[float] = None) -> Dict[str, Any]:
    """Send one request to the named non-Bedrock provider (no retry).

    ``timeout`` (seconds) overrides the provider's own HTTP timeout and, for the
    gateway, also turns off its internal retries — used by the connection test
    (check_connection). None keeps the normal scanner behaviour."""
    from dast.config import settings
    from dast.ai import providers

    extra: Dict[str, Any] = {} if timeout is None else {"timeout": timeout}
    if provider == "anthropic":
        return providers.invoke_anthropic(
            body=body,
            model_id=model,
            api_key=_anthropic_api_key or (settings.anthropic_api_key or ""),
            base_url=_anthropic_base_url or settings.anthropic_base_url,
            **extra,
        )
    if provider == "openai":
        api_key, base_url = _openai_endpoint()
        return providers.invoke_openai(
            body=body,
            model_id=model,
            api_key=api_key,
            base_url=base_url,
            **extra,
        )
    if provider == "glm":
        # GLM (Zhipu AI) is OpenAI-compatible: reuse the chat-completions
        # translator, only the credentials/endpoint differ.
        return providers.invoke_openai(
            body=body,
            model_id=model,
            api_key=_glm_api_key or (settings.glm_api_key or ""),
            base_url=_glm_base_url or settings.glm_base_url,
            **extra,
        )
    if provider == "gateway":
        return providers.invoke_gateway(
            body=body,
            model_id=model,
            # No API key: the gateway reuses the CLI OAuth session.
            api_key="",
            base_url=_gateway_base_url or settings.gateway_base_url,
            **({} if timeout is None else {"timeout": timeout, "max_retries": 1}),
        )
    raise providers.ProviderError(f"Unknown AI provider: {provider}")


def _invoke_external(
    provider: str,
    body: Dict[str, Any],
    model: str,
) -> Dict[str, Any]:
    """
    Route a request to a non-Bedrock provider (Anthropic direct / OpenAI) and
    return an Anthropic-style envelope. Retries transient HTTP errors with the
    same backoff schedule as the Bedrock path. Each attempt holds a concurrency
    slot (see _provider_slot) that is released during the backoff sleep.
    """
    from dast.ai import providers

    delay = 2
    for attempt in range(3):
        try:
            with _provider_slot():
                return _dispatch_external(provider, body, model)
        except providers.ProviderError as exc:
            # Transient errors — a 429 (rate limit) or any 5xx (server-side) — are
            # worth retrying with backoff, matching the Bedrock throttling path.
            # Other 4xx and config errors are permanent — surface immediately.
            status = getattr(exc, "status_code", None)
            # A safety-classifier refusal (content-based 4xx) is neither transient
            # nor model-specific: surface a distinct error so the caller does not
            # retry it, burn the fallback chain, or report a generic failure.
            if _is_safety_classifier_block(status, str(exc)):
                logger.warning("AI request blocked by upstream safety classifier",
                               provider=provider, status=status)
                from dast.ai import llm_recorder
                llm_recorder.note_safety_block(str(exc))
                raise AiContentBlockedError(
                    "the upstream safety classifier blocked this request") from exc
            transient = status == 429 or (status is not None and 500 <= status < 600)
            if transient and attempt < 2:
                logger.warning("Provider transient error, backing off",
                               provider=provider, status=status, attempt=attempt)
                time.sleep(delay)
                delay *= 2
                continue
            logger.error("AI provider call failed", provider=provider, error=str(exc))
            raise
        except Exception as exc:  # network/timeout errors from httpx
            if attempt < 2:
                logger.warning("Provider call errored, retrying", provider=provider, error=str(exc))
                time.sleep(delay)
                delay *= 2
                continue
            logger.error("AI provider call failed", provider=provider, error=str(exc))
            raise


def _invoke_one(provider: str, body: Dict[str, Any], model: str) -> Dict[str, Any]:
    """Send one request to a SINGLE named model on the active provider. Raises on
    terminal failure (the fallback loop in _invoke_raw decides whether to retry
    with the next model)."""
    from botocore.exceptions import ClientError

    if provider != "bedrock":
        result = _invoke_external(provider, body, model)
        _log_cache_usage(result)
        return result

    delay = 2
    for attempt in range(3):
        try:
            client = get_client()
            response = client.invoke_model(modelId=model, body=json.dumps(body))
            result = json.loads(response["body"].read())
            _log_cache_usage(result)
            return result

        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code == "ExpiredTokenException":
                # SSO token expired — drop the cached client so the next attempt
                # builds a fresh boto3 session that reads the renewed token from
                # ~/.aws/sso/cache (populated by 'aws sso login --profile <name>').
                _reset_client()
                continue
            if code in ("ThrottlingException", "TooManyRequestsException") and attempt < 2:
                time.sleep(delay)
                delay *= 2
                continue
            raise

    # All retries exhausted — likely means the SSO token cannot be refreshed
    # (user needs to run 'aws sso login' again). Signal the scan queue to pause.
    mark_ai_unavailable()
    raise AiUnavailableError("AWS credentials expired — run 'aws sso login' then click Resume")


def _failover_chain(active: str) -> List[str]:
    """Ordered providers for one LLM call (inspired by ARTEX's llmpool): the
    active one first, then the configured failover chain.

    Order source: ``ai_failover_chain`` (.env, comma-separated, best first);
    empty means the auto default ``bedrock,anthropic,glm`` — the two fallbacks
    most installs can actually authenticate to. Members without credentials and
    unknown names are dropped; a member in a health cooldown (see
    ``dast.ai.provider_health``) is pushed behind healthy ones so a call doesn't
    re-pay a hard-down provider's full retry+backoff cost. Fail-open: when EVERY
    member is cooling down, the chain collapses to the active provider so the
    call still attempts the primary instead of refusing outright.
    """
    from dast.config import canonical_provider, settings
    raw = (getattr(settings, "ai_failover_chain", "") or "").strip()
    # "ollama" is the same member as "openai" (one OpenAI-compatible slot).
    configured = [canonical_provider(p) for p in raw.split(",") if p.strip()]
    if not configured:
        configured = ["bedrock", "anthropic", "glm"]

    chain: List[str] = []
    for name in [active] + [p for p in configured if p != active]:
        if name not in chain and (name == active or provider_ready(name)):
            chain.append(name)

    healthy = [p for p in chain if provider_health.is_healthy(p)]
    if healthy and active not in healthy:
        # The active provider is cooling down — lead with a healthy member.
        return healthy + [p for p in chain if p not in healthy]
    if not healthy:
        return [active]
    return chain


def _provider_candidates(provider: str, model: str) -> List[str]:
    """Model candidates for one provider in the failover walk. The ACTIVE
    provider keeps its configured tier fallback chain; a failed-over provider
    cannot share it (tier entries may be names its catalogue doesn't serve), so
    it gets the requested model — when provider-usable — plus its own catalogue
    default (resolved once and cached). Bedrock-only ARNs are dropped for
    non-Bedrock providers instead of guaranteeing a 400."""
    if provider == get_active_provider():
        return _fallback_models(model) or [model]
    candidates: List[str] = []
    for name in (model, _resolve_default_model(provider)):
        if not name or (provider != "bedrock" and _is_bedrock_arn(name)):
            continue
        if name not in candidates:
            candidates.append(name)
    return candidates or [model]


# Process-level memory of (provider, model) pairs the upstream safety classifier
# has refused (AiContentBlockedError). A refusal is content-policy-based and
# model-stable, so the SAME primary (e.g. claude-opus-5-5) would otherwise be
# re-tried — and re-refused, re-paying the blocked round-trip + latency — on
# EVERY later decision. We remember it and deprioritise it in the candidate walk
# so the first attempt goes straight to a model that has not been refused. Only
# safety refusals land here — transient errors/timeouts never do, so a model that
# merely glitched once keeps its normal position. Process lifetime; never
# persisted (a fresh process starts with an empty set).
_refused_models: set = set()


# The chain member that answered this thread's last call (its price applies).
_served = threading.local()


def _mark_model_refused(provider: str, model: str) -> None:
    """Record that ``model`` was refused by ``provider``'s safety classifier."""
    _refused_models.add((provider, model))


def _order_candidates(provider: str, candidates: List[str]) -> List[str]:
    """Push cached-refused models to the back so the first attempt is a model that
    has not been safety-refused this process. Every candidate is kept (fail-open:
    if ALL are cached-refused the walk still runs, surfacing the block as before);
    only their ORDER changes."""
    if not _refused_models:
        return candidates
    fresh = [c for c in candidates if (provider, c) not in _refused_models]
    refused = [c for c in candidates if (provider, c) in _refused_models]
    return fresh + refused


def _invoke_provider(provider: str, body: Dict[str, Any], model: str) -> Dict[str, Any]:
    """Walk one provider's model fallback chain and return the first success;
    raise the last error when every candidate fails. A credential/SSO
    exhaustion (AiUnavailableError) is not model-specific — raised immediately
    so the PROVIDER-level walk in _invoke_raw can fail over instead of burning
    the remaining candidates. Models previously refused by the safety classifier
    are tried last (see _order_candidates) so a refused primary is not re-paid."""
    candidates = _order_candidates(provider, _provider_candidates(provider, model))
    last_exc: Optional[Exception] = None
    for index, candidate in enumerate(candidates):
        try:
            result = _invoke_one(provider, body, candidate)
            _served.model = candidate
            return result
        except AiUnavailableError:
            # Credential/SSO exhaustion is not model-specific — every model fails
            # the same way, so do not burn the rest of the chain on it.
            raise
        except Exception as exc:
            # A safety-classifier refusal (AiContentBlockedError) is NOT short-
            # circuited: a different model in the chain may not be refused (an
            # operator may configure e.g. a stricter model first and a permissive
            # one as the last fallback), so try the next candidate. Only when the
            # whole chain is exhausted does the block surface (as safety_blocked).
            # Remember the refusal so later calls deprioritise this model (only
            # content blocks are cached — a transient error never is).
            if isinstance(exc, AiContentBlockedError):
                _mark_model_refused(provider, candidate)
            last_exc = exc
            if index < len(candidates) - 1:
                logger.warning(
                    "Model call failed/blocked; falling back to next model in chain",
                    provider=provider, failed_model=candidate,
                    next_model=candidates[index + 1], error=str(exc)[:200],
                )
                continue
            raise
    # Unreachable (loop either returns or raises), but keeps type-checkers happy.
    if last_exc:
        raise last_exc
    raise RuntimeError("no model candidates to invoke")


def _promote_active_provider(provider: str) -> None:
    """Sticky failover (see _failover_chain): make ``provider`` the active one
    until IT fails. Unlike set_provider() — which wipes runtime credentials not
    passed again — promotion reuses whatever runtime credentials are already
    configured, so a dashboard-configured key survives the switch. Re-enables
    AI (the failed provider may have marked it unavailable) and heals a
    Bedrock-ARN model the new provider cannot use."""
    global _active_provider
    _active_provider = provider.strip().lower()
    _reset_client()
    mark_ai_available()
    _heal_active_model(_active_provider)
    logger.warning("AI provider failed over — active provider changed",
                   provider=_active_provider)


def _invoke_raw(
    system: str,
    user: str,
    model_id: Optional[str],
    max_tokens: int,
    temperature: Optional[float],
    cache_system: bool,
    schema: Optional[Dict[str, Any]],
    image_b64: Optional[str] = None,
    purpose: str = "",
) -> Dict[str, Any]:
    """
    Send one request and return the parsed response envelope (always
    Anthropic-shaped, regardless of provider). Resilience is layered:

    1. MODEL chain — when the resolved model sits in a configured tier fallback
       chain, falls through to the next model on an API failure/block (see
       _invoke_provider).
    2. PROVIDER chain — when the whole active provider fails at the PROVIDER
       level (expired AWS SSO, throttling exhaustion, auth, network), fails over
       to the next healthy member of ``ai_failover_chain`` and, on success,
       promotes it to active until it fails in turn (see _failover_chain).

    Never fails over on a content-policy block (AiContentBlockedError —
    content-based, not provider-based) or on a caller/config ValueError.

    A purpose disabled by the operator's scan configuration is rejected before
    any provider/model resolution or network work: the caller falls back to its
    deterministic path instead of paying for a call it was told not to make.
    """
    from dast.ai import purpose_gate
    if not purpose_gate.is_enabled(purpose):
        raise purpose_gate.AiPurposeDisabledError(purpose)

    from dast.ai import llm_cassette, llm_recorder
    _request = {"system": system, "user": user, "max_tokens": max_tokens,
                "temperature": temperature, "schema": schema, "image_b64": image_b64}
    try:
        replayed = llm_cassette.replay(**_request)
    except llm_cassette.SafetyBlockReplay as exc:
        raise AiContentBlockedError(str(exc)) from exc
    if replayed is not None:   # no provider, no cost, no budget
        llm_recorder.record_call(purpose=purpose, provider="replay", model=str(model_id or ""),
                                 outcome="cache_hit", cache_hit=True,
                                 req_excerpt=f"{system}\n·\n{user}")
        return replayed

    purpose_gate.consume_call(purpose)  # Per-run LLM call budget

    # ── LLM-call recorder (round 3-F): one record per attempt ──
    _started_ms = time.monotonic()
    _req_excerpt = f"{system}\n·\n{user}"
    _req_bytes = len(_req_excerpt.encode("utf-8", errors="replace"))

    def _record(provider_name: str, result: Optional[Dict[str, Any]],
                outcome: str, error_excerpt: str = "") -> None:
        llm_recorder.record_call(
            purpose=purpose, provider=provider_name, model=model,
            # The provider's own word for who answered, else the chain member.
            served_model=str(result.get("model") or getattr(_served, "model", "")) if result else "",
            usage=(result or {}).get("usage"),
            latency_ms=(time.monotonic() - _started_ms) * 1000.0,
            outcome=outcome, error_excerpt=error_excerpt,
            req_excerpt=_req_excerpt,
            resp_excerpt=_extract_text_safe(result) if result else "",
            req_bytes=_req_bytes)

    try:
        model = _resolve_model(model_id)
    except Exception:
        llm_recorder.record_call(
            purpose=purpose, provider=get_active_provider(),
            model=str(model_id or ""),
            latency_ms=(time.monotonic() - _started_ms) * 1000.0,
            outcome="unavailable",
            error_excerpt="model resolution failed (AI unavailable)",
            req_excerpt=_req_excerpt)
        raise
    provider = get_active_provider()
    if image_b64 and provider in ("openai", "glm"):
        raise ValueError(f"image input is not supported for provider '{provider}' "
                         "(use the bedrock/anthropic/gateway provider for vision)")
    body = _build_body(system, user, max_tokens, temperature, cache_system, schema, image_b64)

    chain = _failover_chain(provider)
    last_exc: Optional[Exception] = None
    for index, candidate_provider in enumerate(chain):
        try:
            result = _invoke_provider(candidate_provider, body, model)
        except AiContentBlockedError:
            # Content policy refusal — content-based, not provider-based: another
            # provider's verdict on identical content proves nothing about health,
            # and failing over would only dodge safety classifiers. Surface it.
            _record(candidate_provider, None, "safety_block",
                    error_excerpt=llm_recorder._take_safety_block())
            llm_cassette.record(None, purpose=purpose, model=model, **_request)
            raise
        except ValueError as exc:
            # Caller/config misuse (e.g. an unsupported input shape) — failing
            # over would mask the bug instead of surfacing it.
            _record(candidate_provider, None, "caller_error", error_excerpt=str(exc))
            raise
        except Exception as exc:
            provider_health.record_failure(candidate_provider, str(exc))
            _status = getattr(exc, "status_code", None)
            _record(candidate_provider, None,
                    "throttled" if _status == 429 else "provider_error",
                    error_excerpt=str(exc))
            last_exc = exc
            if index < len(chain) - 1:
                logger.warning(
                    "Provider failed; failing over to next provider in chain",
                    failed_provider=candidate_provider,
                    next_provider=chain[index + 1], error=str(exc)[:200],
                )
                continue
            raise
        provider_health.record_success(candidate_provider)
        if candidate_provider != provider:
            _promote_active_provider(candidate_provider)
        _record(candidate_provider, result, "ok")
        llm_cassette.record(result, purpose=purpose, model=model, **_request)
        return result
    # Unreachable (loop either returns or raises), but keeps type-checkers happy.
    if last_exc:
        raise last_exc
    raise RuntimeError("no provider candidates to invoke")


def _extract_text(result: Dict[str, Any]) -> str:
    """Pull the first text block from a Bedrock response envelope."""
    for block in result.get("content", []):
        if block.get("type") == "text":
            return block.get("text", "")
    # Fall back to legacy positional access for non-typed responses.
    return result["content"][0]["text"]


def _extract_text_safe(result: Dict[str, Any]) -> str:
    """Like _extract_text but returns "" instead of raising when the envelope
    carries no text block (e.g. a tool-only or empty response from a local
    OpenAI-compatible server). Used on the structured-output fallback path where
    a missing text block must degrade to a repair retry, not a KeyError."""
    for block in result.get("content", []):
        if block.get("type") == "text":
            return block.get("text", "")
    return ""


def _tool_use_unsupported(exc: Exception) -> bool:
    """True when a provider rejected forced tool-use with an HTTP 400 because the
    model/server does not support function calling. Local OpenAI-compatible
    servers (Ollama etc.) return exactly this for tool-less models
    ("<model> does not support tools"). Scoped to 400s that mention tools/
    functions so genuine malformed-request 400s still surface."""
    if getattr(exc, "status_code", None) != 400:
        return False
    message = str(exc).lower()
    return "tool" in message or "function" in message


def _invoke_json_as_text(
    system: str,
    user: str,
    model_id: Optional[str],
    max_tokens: int,
    temperature: Optional[float],
    cache_system: bool,
    schema: Optional[Dict[str, Any]],
    purpose: str = "",
) -> Dict[str, Any]:
    """Structured output for models that can't do forced tool-use: describe the
    schema in the prompt, ask for raw JSON, then parse with the repair-retry.
    Lets any local model back a schema-forced call, tool-capable or not."""
    text_system = system
    if "json" not in text_system.lower():
        text_system += "\n\nRespond ONLY with valid JSON. No markdown, no explanation."
    text_user = user
    if schema:
        text_user = f"{user}\n\nReturn a JSON object matching this schema:\n{json.dumps(schema)}"
    raw = invoke(
        system=text_system, user=text_user, model_id=model_id, max_tokens=max_tokens,
        temperature=temperature, cache_system=cache_system, purpose=purpose,
    )
    parsed = _parse_json_or_repair(
        raw=raw, system=text_system, user=text_user, model_id=model_id,
        max_tokens=max_tokens, temperature=temperature, cache_system=cache_system,
        purpose=purpose,
    )
    return _coerce_structured(parsed, schema) if schema else parsed


def _parse_json_or_repair(
    raw: str,
    system: str,
    user: str,
    model_id: Optional[str],
    max_tokens: int,
    temperature: Optional[float],
    cache_system: bool,
    purpose: str = "",
) -> Dict[str, Any]:
    """Parse ``raw`` as JSON, repairing once via a free-text re-invocation.

    Shared by the legacy (no-schema) path and the structured-output fallback
    that fires when a model ignores the forced tool call (common with local
    OpenAI-compatible servers that don't honor ``tool_choice``). On the first
    parse failure the model is re-invoked once with an explicit JSON-only
    instruction; a second failure propagates so the caller sees a real error."""
    try:
        return json.loads(_strip_json_fence(raw))
    except (json.JSONDecodeError, ValueError) as exc:
        logger.warning("invoke_json got malformed JSON — retrying once", error=str(exc))
        repair_system = system
        if "json" not in repair_system.lower():
            repair_system += "\n\nRespond ONLY with valid JSON. No markdown, no explanation."
        repair_user = (
            f"{user}\n\nYour previous reply was not valid JSON:\n{raw[:500]}\n\n"
            "Reply with ONLY the JSON object. No markdown, no prose, no code fence."
        )
        raw2 = invoke(
            system=repair_system, user=repair_user, model_id=model_id,
            max_tokens=max_tokens, temperature=temperature, cache_system=cache_system,
            purpose=purpose,
        )
        return json.loads(_strip_json_fence(raw2))


# Keys OpenAI-style function calls use for the call's arguments.
_TOOL_CALL_ARGUMENT_KEYS = ("arguments", "parameters")


class MissingFieldsError(ValueError):
    """The structured answer lacks required fields; ``answer`` is what did arrive."""

    def __init__(self, missing: list, answer: Dict[str, Any]) -> None:
        super().__init__(f"Structured output missing required field(s): {', '.join(missing)}")
        self.missing, self.answer = missing, answer


def _require_fields(structured: Dict[str, Any], schema: Dict[str, Any]) -> Dict[str, Any]:
    """Fail when ``structured`` lacks a key the schema marks required.

    Providers do not strictly validate structured output against the schema; a
    missing required field must fail here, not be read by the caller as a default.
    """
    missing = [key for key in schema.get("required", []) if key not in structured]
    if missing:
        raise MissingFieldsError(missing, _decode_stringified_containers(structured, schema))
    return _decode_stringified_containers(structured, schema)


_JSON_CONTAINER_TYPES: Dict[str, type] = {"array": list, "object": dict}


def _container_type(schema_type: Any) -> Optional[type]:
    """Resolve the Python container type for a JSON Schema ``type``.

    ``type`` may be a plain string (``"array"``) or a union list
    (``["object", "null"]``); return the matching container type or ``None``.
    """
    candidates = schema_type if isinstance(schema_type, list) else [schema_type]
    for candidate in candidates:
        container = _JSON_CONTAINER_TYPES.get(candidate)
        if container is not None:
            return container
    return None


def _decode_stringified_containers(structured: Dict[str, Any], schema: Dict[str, Any]) -> Dict[str, Any]:
    """Decode top-level array/object properties the model sent as a JSON string.

    Models sometimes fill a tool-call argument typed ``array`` with the JSON text
    of the array instead of the array itself. Callers then iterate the string
    character by character. Only a string that parses to the declared container
    type is replaced; anything else is left for the caller to reject.
    """
    for key, property_schema in (schema.get("properties") or {}).items():
        value = structured.get(key)
        expected_type = _container_type((property_schema or {}).get("type", ""))
        if expected_type is None or not isinstance(value, str):
            continue
        try:
            decoded = json.loads(_strip_json_fence(value))
        except (json.JSONDecodeError, ValueError) as exc:
            logger.warning("Structured field is a non-JSON string", field=key, error=str(exc))
            continue
        if isinstance(decoded, expected_type):
            logger.warning("Structured field arrived as a JSON string; decoded", field=key)
            structured[key] = decoded
    return structured


def _unwrap_text_tool_call(
    parsed: Dict[str, Any], schema: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    """Return the arguments of a function call the model wrote out as text.

    Local OpenAI-compatible servers (Ollama with Qwen, llama.cpp) often ignore a
    forced ``tool_choice`` and put the call in the text content in OpenAI's
    function-call shape — ``{"name": "...", "arguments": {...}}`` — so the parsed
    JSON is the wrapper, not the decision. Only unwrap when the object does not
    already satisfy the schema (a required key is missing, or none of its keys are
    schema properties) and the schema does not itself declare the wrapper key.
    """
    declared = set((schema.get("properties") or {}).keys())
    required = schema.get("required", [])
    already_satisfies = all(key in parsed for key in required) and (
        not declared or bool(declared & set(parsed))
    )
    if already_satisfies:
        return None
    # A call to some OTHER tool (e.g. the copilot model calling `browser_snapshot`
    # directly instead of filling the step schema) carries that tool's arguments,
    # not this schema's object — unwrapping it would hand the caller the wrong data.
    called_name = parsed.get("name")
    if called_name not in (None, _STRUCTURED_TOOL_NAME):
        return None
    for wrapper_key in _TOOL_CALL_ARGUMENT_KEYS:
        if wrapper_key in declared or wrapper_key not in parsed:
            continue
        inner = parsed[wrapper_key]
        if isinstance(inner, str):
            try:
                inner = json.loads(_strip_json_fence(inner))
            except (json.JSONDecodeError, ValueError) as exc:
                logger.warning("Text tool-call arguments were not valid JSON", error=str(exc))
                continue
        if isinstance(inner, dict):
            logger.warning(
                "Provider returned tool call as text; unwrapped",
                wrapper_key=wrapper_key, tool=str(parsed.get("name", "")),
            )
            return inner
    return None


def _coerce_structured(parsed: Any, schema: Dict[str, Any]) -> Dict[str, Any]:
    """Turn JSON parsed from a text reply into the schema's object, or fail loudly.

    Used on every path where structured output arrives as text instead of a
    tool_use block: unwraps a function call written out as text, then enforces
    the schema's required keys exactly like the tool_use path does.
    """
    if not isinstance(parsed, dict):
        raise ValueError(f"Structured output is not a JSON object: {type(parsed).__name__}")
    unwrapped = _unwrap_text_tool_call(parsed, schema)
    return _require_fields(unwrapped if unwrapped is not None else parsed, schema)


def _extract_tool_input(result: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Pull the structured input from a forced tool_use block, if present."""
    for block in result.get("content", []):
        if block.get("type") == "tool_use" and block.get("name") == _STRUCTURED_TOOL_NAME:
            return block.get("input")
    return None


def invoke(
    system: str,
    user: str,
    model_id: Optional[str] = None,
    max_tokens: int = 2048,
    temperature: Optional[float] = None,
    cache_system: bool = False,
    image_b64: Optional[str] = None,
    purpose: str = "",
) -> str:
    """
    Send a system+user message to Claude and return the text response.
    Handles throttling and credential expiry automatically.

    temperature   — sampling temperature; omitted from the request when None
                    (model default). Set 0 for deterministic decisions.
    cache_system  — cache the system prompt with an ephemeral breakpoint; use for
                    large static system prompts re-sent across many calls.
    image_b64     — optional base64 PNG attached to the user turn (multimodal;
                    bedrock/anthropic/gateway only).
    """
    result = _invoke_raw(
        system=system, user=user, model_id=model_id, max_tokens=max_tokens,
        temperature=temperature, cache_system=cache_system, schema=None,
        image_b64=image_b64, purpose=purpose,
    )
    return _extract_text(result)


def _strip_json_fence(raw: str) -> str:
    """Strip a surrounding markdown code fence (```json ... ``` or ``` ... ```)."""
    raw = raw.strip()
    if raw.startswith("```"):
        # Drop the opening fence line (```json, ```JSON, ``` etc.)
        raw = raw.split("\n", 1)[1] if "\n" in raw else raw[3:]
        # Drop the closing fence (may have trailing whitespace/newline)
        raw = raw.rstrip()
        if raw.endswith("```"):
            raw = raw[:-3]
    return raw.strip()


def invoke_json(
    system: str,
    user: str,
    model_id: Optional[str] = None,
    max_tokens: int = 2048,
    temperature: Optional[float] = None,
    cache_system: bool = False,
    schema: Optional[Dict[str, Any]] = None,
    image_b64: Optional[str] = None,
    purpose: str = "",
) -> Dict[str, Any]:
    """
    Like invoke() but returns parsed JSON.

    schema — when provided, force structured output via a tool call whose
             input_schema is this schema. The result is validated at the API
             layer and returned directly (no text parsing). This is the robust
             path — malformed JSON cannot occur.

    When no schema is given, fall back to the legacy "ask for JSON + strip
    fence + json.loads" path, hardened with a one-shot repair-retry: if the
    model returns text that isn't valid JSON, it is re-invoked once with an
    explicit instruction to return only the JSON object.

    When the operator has opted into response caching, deterministic calls
    (temperature=0) are memoised: an identical (provider, model, system, user,
    schema, max_tokens) tuple returns a stored decision instead of a fresh LLM
    call. Non-deterministic calls bypass the cache entirely.
    """
    # Gate before the cache: a hit never reaches _invoke_raw, so without this a
    # disabled purpose would still be served a stored LLM verdict.
    from dast.ai import purpose_gate
    if not purpose_gate.is_enabled(purpose):
        raise purpose_gate.AiPurposeDisabledError(purpose)

    # Image calls are never cached: the screenshot varies per page and is not part
    # of the cache key, so caching would collide across different views.
    cache_key: Optional[str] = None
    if image_b64 is None and temperature == 0 and response_cache.is_enabled():
        cache_key = response_cache.make_key(
            provider=get_active_provider(),
            model=_resolve_model(model_id),
            system=system,
            user=user,
            schema=schema,
            max_tokens=max_tokens,
        )
        cached = response_cache.get(cache_key)
        if cached is not None:
            # Cache hits never reach _invoke_raw — record them so the usage panel
            # reflects the logical call volume (zero tokens; no provider contact).
            from dast.ai import llm_recorder
            llm_recorder.record_call(purpose=purpose, provider=get_active_provider(),
                                     model=_resolve_model(model_id), outcome="cache_hit",
                                     cache_hit=True, req_excerpt=f"{system}\n·\n{user}")
            return cached

    result = _invoke_json_uncached(
        system=system, user=user, model_id=model_id, max_tokens=max_tokens,
        temperature=temperature, cache_system=cache_system, schema=schema,
        image_b64=image_b64, purpose=purpose,
    )

    if cache_key is not None and isinstance(result, dict):
        response_cache.put(cache_key, result)
    return result


def _invoke_json_uncached(
    system: str,
    user: str,
    model_id: Optional[str],
    max_tokens: int,
    temperature: Optional[float],
    cache_system: bool,
    schema: Optional[Dict[str, Any]],
    image_b64: Optional[str] = None,
    purpose: str = "",
) -> Dict[str, Any]:
    """The uncached invoke_json body — one LLM round-trip (plus repair retry on
    the legacy text path). Wrapped by invoke_json, which layers optional
    deterministic-response caching on top."""
    # Structured path: the model is forced to call the tool, so we read the
    # structured object straight from the tool_use block (required keys checked below).
    if schema is not None:
        from dast.ai import providers  # local import: avoids a module-level cycle
        try:
            result = _invoke_raw(
                system=system, user=user, model_id=model_id, max_tokens=max_tokens,
                temperature=temperature, cache_system=cache_system, schema=schema,
                image_b64=image_b64, purpose=purpose,
            )
        except providers.ProviderError as exc:
            # The server refused forced tool-use outright (e.g. a tool-less local
            # model on Ollama returns HTTP 400 "does not support tools"). Retry
            # once as a plain-text JSON call with the schema described in-prompt,
            # so structured output works on any local model.
            if _tool_use_unsupported(exc):
                logger.warning(
                    "Provider rejected forced tool-use; falling back to text JSON",
                    error=str(exc), status=getattr(exc, "status_code", None),
                )
                return _invoke_json_as_text(
                    system=system, user=user, model_id=model_id, max_tokens=max_tokens,
                    temperature=temperature, cache_system=cache_system, schema=schema,
                    purpose=purpose,
                )
            raise
        tool_input = _extract_tool_input(result)
        if tool_input is not None:
            return _require_fields(tool_input, schema)
        # Model returned text despite tool_choice. This is common with local
        # OpenAI-compatible servers (Ollama, LM Studio, llama.cpp, vLLM) that
        # don't honor forced function calling. Parse the text as JSON, repairing
        # once so the caller gets a dict rather than an uncaught JSONDecodeError,
        # then coerce it like a tool_use input (unwrap a call written as text,
        # enforce required keys).
        logger.warning("Structured output requested but no tool_use block returned; parsing text")
        parsed = _parse_json_or_repair(
            raw=_extract_text_safe(result), system=system, user=user, model_id=model_id,
            max_tokens=max_tokens, temperature=temperature, cache_system=cache_system,
            purpose=purpose,
        )
        return _coerce_structured(parsed, schema)

    # Legacy path: instruct JSON, parse text, repair once on failure.
    if "json" not in system.lower():
        system += "\n\nRespond ONLY with valid JSON. No markdown, no explanation."

    raw = invoke(
        system=system, user=user, model_id=model_id, max_tokens=max_tokens,
        temperature=temperature, cache_system=cache_system, purpose=purpose,
    )
    return _parse_json_or_repair(
        raw=raw, system=system, user=user, model_id=model_id,
        max_tokens=max_tokens, temperature=temperature, cache_system=cache_system,
        purpose=purpose,
    )


# ── Connection test (operator diagnostic) ───────────────────────────────────
# POST /api/ai/test sends ONE tiny completion to the provider/model the
# scanners would use right now, through the same credential / base-URL / model
# resolution and request translation (_dispatch_external, the boto3 session),
# but deliberately NOT through _invoke_raw: no purpose gate, no per-run call
# budget, no model or provider fallback, no retries, no health/availability
# side effects. The point is to test THIS provider, so a failover can never
# report success for it. Errors are classified into a fixed set; the exception
# text (which can carry provider response bodies) is logged server-side only,
# redacted, and never returned.

CONNECTION_TEST_TIERS = ("active", "fast", "validation")
CONNECTION_TEST_TIMEOUT_S = 20.0
_CONNECTION_TEST_MAX_TOKENS = 16
_CONNECTION_TEST_SYSTEM = "Connection test. Reply with the single word OK."
_CONNECTION_TEST_USER = "ping"

# A second click while a test is running returns "busy" instead of queueing.
_connection_test_lock = threading.Lock()

_AUTH_ERROR_CODES = frozenset({
    "AccessDeniedException", "UnrecognizedClientException", "ExpiredTokenException",
    "ExpiredToken", "InvalidSignatureException", "InvalidClientTokenId",
})
_THROTTLE_ERROR_CODES = frozenset({
    "ThrottlingException", "TooManyRequestsException", "ServiceQuotaExceededException",
})


def _status_kind(status: int, text: str) -> str:
    """Error kind for an HTTP status from a provider response."""
    if _is_safety_classifier_block(status, text):
        return "refused"
    if status in (401, 403):
        return "auth"
    if status == 404:
        return "not_found"
    if status == 429:
        return "rate_limited"
    if status in (408, 504):
        return "timeout"
    if status in (400, 422):
        return "bad_request"
    if 500 <= status < 600:
        return "server_error"
    return "error"


def _classify_botocore(exc: Exception) -> Optional[tuple]:
    """(kind, status) for a botocore exception, or None if it is not one."""
    try:
        from botocore import exceptions as bex
    except ImportError:  # pragma: no cover - botocore is a hard dependency
        return None
    if isinstance(exc, bex.ClientError):
        error = exc.response.get("Error", {}) or {}
        code = str(error.get("Code", ""))
        status = (exc.response.get("ResponseMetadata", {}) or {}).get("HTTPStatusCode")
        if code in _AUTH_ERROR_CODES:
            return "auth", status
        if code in _THROTTLE_ERROR_CODES:
            return "rate_limited", status
        if code == "ResourceNotFoundException":
            return "not_found", status
        if code == "ModelTimeoutException":
            return "timeout", status
        if code == "ValidationException":
            return "bad_request", status
        if isinstance(status, int):
            return _status_kind(status, str(error.get("Message", ""))), status
        return "error", None
    if isinstance(exc, (bex.NoCredentialsError, bex.PartialCredentialsError,
                        bex.ProfileNotFound)):
        return "not_configured", None
    if isinstance(exc, (bex.SSOTokenLoadError, bex.UnauthorizedSSOTokenError,
                        bex.TokenRetrievalError)):
        return "auth", None
    if isinstance(exc, (bex.ConnectTimeoutError, bex.ReadTimeoutError)):
        return "timeout", None
    if isinstance(exc, (bex.EndpointConnectionError, bex.ConnectionClosedError,
                        bex.SSLError)):
        return "unreachable", None
    return None


def _classify_connection_error(exc: BaseException) -> tuple:
    """Map a connection-test failure to (error_kind, http_status or None).

    Walks the exception's cause chain (providers wrap httpx / urllib / gateway
    errors) and classifies the first recognisable one."""
    import socket
    import urllib.error

    import httpx

    from dast.ai import providers

    seen = 0
    current: Optional[BaseException] = exc
    while current is not None and seen < 6:
        seen += 1
        status = getattr(current, "status_code", None)
        if isinstance(status, int):
            text = str(getattr(current, "detail", "") or current)
            return _status_kind(status, text), status
        if isinstance(current, providers.ProviderError):
            message = str(current).lower()
            if "no api key is configured" in message:
                return "not_configured", None
            if "no choices" in message:
                return "bad_response", None
        if isinstance(current, (httpx.TimeoutException, socket.timeout, TimeoutError)):
            return "timeout", None
        if isinstance(current, httpx.TransportError):
            return "unreachable", None
        if isinstance(current, urllib.error.HTTPError):
            return _status_kind(current.code, ""), current.code
        if isinstance(current, urllib.error.URLError):
            if isinstance(current.reason, (socket.timeout, TimeoutError)):
                return "timeout", None
            return "unreachable", None
        if isinstance(current, Exception):
            botocore_kind = _classify_botocore(current)
            if botocore_kind is not None:
                return botocore_kind
        if isinstance(current, ConnectionError):
            return "unreachable", None
        if isinstance(current, (ValueError, KeyError, TypeError)):
            # json.JSONDecodeError is a ValueError: an unparseable reply.
            return "bad_response", None
        current = current.__cause__ or current.__context__
    return "error", None


_URL_CREDENTIALS = re.compile(r"(\w+://)[^/\s@]+@")
_BEARER_TOKEN = re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+")
_KEY_LIKE = re.compile(r"\b(sk-[A-Za-z0-9_-]{2})[A-Za-z0-9_-]{6,}")


def _redacted_detail(text: str) -> str:
    """Exception text safe for the server log: configured keys, bearer tokens,
    key-shaped strings and URL credentials removed, then truncated."""
    from dast.config import settings
    secrets = {
        _anthropic_api_key, _openai_api_key, _glm_api_key,
        settings.anthropic_api_key or "", settings.openai_api_key or "",
        settings.glm_api_key or "", settings.ai_api_key or "",
        settings.aws_secret_access_key or "", settings.aws_session_token or "",
    }
    for secret in sorted((s for s in secrets if s and len(s) >= 4), key=len, reverse=True):
        text = text.replace(secret, "***")
    text = _URL_CREDENTIALS.sub(r"\1***@", text)
    text = _BEARER_TOKEN.sub(r"\1***", text)
    text = _KEY_LIKE.sub(r"\1***", text)
    return text[:300]


def _connection_test_model(provider: str, tier: str) -> str:
    """The model a real call on ``tier`` would use, resolved like _resolve_model
    but without its side effect (it pauses AI when nothing resolves)."""
    getter = {"fast": get_fast_model, "validation": get_validation_model}.get(tier, get_active_model)
    model = getter() or ""
    if provider != "bedrock" and (not model or _is_bedrock_arn(model)):
        healed = _resolve_default_model(provider)
        return healed if healed and not _is_bedrock_arn(healed) else ""
    return model


def _connection_test_dispatch(provider: str, body: Dict[str, Any], model: str,
                              timeout: float) -> Dict[str, Any]:
    """One attempt on ``provider``: no retries, no fallback, short timeout."""
    if provider != "bedrock":
        return _dispatch_external(provider, body, model, timeout=timeout)
    from botocore.config import Config
    from dast.config import settings
    # A one-shot client from the same boto3 session the scanners use, without
    # the cached client's retries and 60 s read timeout.
    config = Config(read_timeout=timeout, connect_timeout=min(10.0, timeout),
                    retries={"max_attempts": 1, "mode": "standard"})
    client = settings.build_boto3_session().client(
        "bedrock-runtime", region_name=settings.aws_region, config=config)
    response = client.invoke_model(modelId=model, body=json.dumps(body))
    return json.loads(response["body"].read())


def check_connection(tier: str = "active",
                     timeout: float = CONNECTION_TEST_TIMEOUT_S) -> Dict[str, Any]:
    """Send one tiny completion to the current provider/model and report it.

    Returns ``{ok, provider, model, latency_ms, error_kind, status}``.
    ``provider`` is the provider that was called (the active one); when that is
    not the configured one (a failover promoted a fallback), ``ok`` is False
    with ``error_kind`` "failed_over" even if the call succeeded. Never raises
    and never includes exception text."""
    tier = (tier or "active").strip().lower()
    provider = get_active_provider()
    result: Dict[str, Any] = {"ok": False, "provider": provider, "model": "",
                              "latency_ms": None, "error_kind": None, "status": None}
    if tier not in CONNECTION_TEST_TIERS:
        result["error_kind"] = "bad_request"
        return result
    if not _connection_test_lock.acquire(blocking=False):
        result["error_kind"] = "busy"
        return result
    try:
        return _run_connection_test(provider, tier, timeout, result)
    finally:
        _connection_test_lock.release()


def _run_connection_test(provider: str, tier: str, timeout: float,
                         result: Dict[str, Any]) -> Dict[str, Any]:
    known = ("bedrock", "anthropic", "openai", "glm", "gateway")
    try:
        model = _connection_test_model(provider, tier) if provider in known else ""
    except Exception as exc:  # model resolution must not crash the endpoint
        logger.warning("AI connection test: model resolution failed", provider=provider,
                       error_type=type(exc).__name__, detail=_redacted_detail(str(exc)))
        model = ""
    result["model"] = model
    if provider not in known or not model or not provider_ready(provider):
        result["error_kind"] = "not_configured"
        logger.info("AI connection test: provider not configured", provider=provider,
                    tier=tier, has_model=bool(model))
        return result

    body = _build_body(_CONNECTION_TEST_SYSTEM, _CONNECTION_TEST_USER,
                       _CONNECTION_TEST_MAX_TOKENS, None, False, None)
    started = time.monotonic()
    try:
        envelope = _connection_test_dispatch(provider, body, model, timeout)
    except Exception as exc:
        kind, status = _classify_connection_error(exc)
        result.update(error_kind=kind, status=status,
                      latency_ms=int((time.monotonic() - started) * 1000))
        logger.warning("AI connection test failed", provider=provider, model=model,
                       tier=tier, error_kind=kind, status=status,
                       error_type=type(exc).__name__, detail=_redacted_detail(str(exc)))
        return result
    result["latency_ms"] = int((time.monotonic() - started) * 1000)
    if not isinstance(envelope, dict) or not isinstance(envelope.get("content"), list):
        result["error_kind"] = "bad_response"
        logger.warning("AI connection test: unexpected response shape", provider=provider,
                       model=model, tier=tier)
        return result
    configured = get_configured_provider()
    if provider != configured:
        result["error_kind"] = "failed_over"
        logger.warning("AI connection test: calls are served by a failover provider",
                       provider=provider, configured_provider=configured, model=model)
        return result
    result["ok"] = True
    logger.info("AI connection test ok", provider=provider, model=model, tier=tier,
                latency_ms=result["latency_ms"])
    return result
