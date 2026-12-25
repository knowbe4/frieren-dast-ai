"""
Configuration loading via pydantic-settings.
"""

import os
from pathlib import Path
from typing import Optional

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Tests set DAST_DISABLE_DOTENV=1 so settings never pick up a developer's local
# .env (e.g. AI_PROVIDER=gateway, ai_validation_models=...), which would make
# unit tests depend on that machine's config and hit the no-network guard.
_ENV_FILE = None if os.environ.get("DAST_DISABLE_DOTENV") else ".env"

# This project's variables that are read straight from os.environ (not Settings
# fields), so a value set only in .env would otherwise be ignored. Only these
# names are copied into the process environment; the rest of .env (API keys,
# AWS credentials) stays private to Settings and is never exported to child
# processes such as the browser.
_DOTENV_SHELL_VARS = frozenset({
    "BROWSER_HEADLESS",
    "DAST_CHROMIUM_NO_SANDBOX",
    "DAST_PROBE_DELAY_MS",
    "DAST_PROFILES_KEY",
    "DAST_SCHEDULER",
    "DAST_SSO_DOMAINS",
    "DAST_TEST_ACCOUNT_SUFFIXES",
    "DAST_TRAFFIC_DB",
    "GATEWAY_JWT",
    "GATEWAY_KEYCHAIN_SERVICE",
})


def export_dotenv_shell_vars(env_file: Optional[str] = ".env") -> list[str]:
    """Copy the allowlisted variables from ``env_file`` into os.environ.

    The shell always wins (setdefault semantics); empty values are skipped;
    DAST_DISABLE_DOTENV=1 or a missing file loads nothing. Returns the names
    exported (never the values)."""
    if not env_file or os.environ.get("DAST_DISABLE_DOTENV"):
        return []
    from dotenv import dotenv_values
    try:
        values = dotenv_values(env_file, encoding="utf-8")
    except OSError:
        return []
    exported = []
    for name in sorted(_DOTENV_SHELL_VARS):
        value = values.get(name)
        if value and name not in os.environ:
            os.environ[name] = value
            exported.append(name)
    return exported


# Runs before any reader: every entry point imports this module first, and
# active_checks reads DAST_PROBE_DELAY_MS at import time.
export_dotenv_shell_vars(_ENV_FILE)


# Provider-name aliases. "ollama" is the OpenAI-compatible provider pointed at a
# local server (the dashboard's "Local model" choice): it routes through the
# "openai" provider with a local default base URL and never uses OPENAI_API_KEY
# (see Settings.ollama_base_url / ollama_api_key and bedrock_client).
OLLAMA_PROVIDER = "ollama"
OLLAMA_DEFAULT_BASE_URL = "http://localhost:11434/v1"
_PROVIDER_ALIASES = {OLLAMA_PROVIDER: "openai"}


def canonical_provider(name: Optional[str]) -> str:
    """Lower-cased provider name with aliases resolved ("ollama" -> "openai").
    Unknown names are returned unchanged, so they are rejected where they
    always were."""
    cleaned = (name or "").strip().lower()
    return _PROVIDER_ALIASES.get(cleaned, cleaned)


def is_ollama_provider(name: Optional[str]) -> bool:
    return (name or "").strip().lower() == OLLAMA_PROVIDER


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=_ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore"
    )

    # AWS Bedrock
    aws_access_key_id: Optional[str] = None
    aws_secret_access_key: Optional[str] = None
    aws_region: str = "us-east-1"
    aws_profile: Optional[str] = None

    # AI provider — which backend serves all LLM calls.
    #   "bedrock"   — AWS Bedrock (default; uses the AWS credential chain above)
    #   "anthropic" — Anthropic Messages API directly (uses anthropic_api_key)
    #   "openai"    — OpenAI-compatible chat completions (uses openai_api_key;
    #                 point openai_base_url at any compatible gateway if needed)
    #   "glm"       — Zhipu AI GLM (OpenAI-compatible; uses glm_api_key)
    #   "gateway"   — internal Claude apps gateway (Anthropic Messages API over an
    #                 OAuth JWT reused from the Claude Code CLI session; no API key)
    #   "ollama"    — alias of "openai" for a local server: default base URL
    #                 http://localhost:11434/v1, never sends OPENAI_API_KEY
    # The provider is selected at runtime; model_id is interpreted by whichever
    # provider is active (an ARN for Bedrock, a model name like
    # "claude-opus-4-8" or "gpt-4o" for the direct APIs / gateway).
    ai_provider: str = "bedrock"

    # Generic endpoint/key for the provider named by ai_provider, used only when
    # that provider's own variable is unset or empty (the provider-specific
    # ANTHROPIC_* / OPENAI_* / GLM_* / GATEWAY_BASE_URL always win):
    #   anthropic, openai, glm — AI_BASE_URL -> <provider>_base_url,
    #                            AI_API_KEY  -> <provider>_api_key
    #   gateway                — AI_BASE_URL only (auth is a JWT, not a key)
    #   ollama                 — AI_BASE_URL / AI_API_KEY for the local server
    #                            (OPENAI_BASE_URL still wins for the URL)
    #   bedrock                — ignored (AWS credential chain)
    # They fill ONLY the configured provider's fields, so a failover to another
    # provider never receives them, and a dashboard switch to another provider
    # does not inherit them either.
    ai_base_url: str = ""
    ai_api_key: Optional[str] = None

    # Anthropic direct API
    anthropic_api_key: Optional[str] = None
    anthropic_base_url: str = "https://api.anthropic.com"

    # OpenAI (or OpenAI-compatible) API
    openai_api_key: Optional[str] = None
    openai_base_url: str = "https://api.openai.com/v1"
    # How structured output is requested from an OpenAI-compatible server:
    #   "auto"        — json_schema constrained decoding for local/self-hosted
    #                   servers (Ollama, LM Studio, vLLM, llama.cpp), a forced tool
    #                   call for managed clouds (the public OpenAI API and GLM's
    #                   z.ai / bigmodel.cn hosts, which support it natively)
    #   "tools"       — always a forced tool call
    #   "json_schema" — always response_format json_schema
    # Local servers often ignore a forced tool_choice (Ollama + Qwen writes the
    # call out as text), while constrained decoding guarantees schema-valid JSON.
    openai_structured_output: str = "auto"

    # GLM (Zhipu AI) — OpenAI-compatible chat completions, reusing the OpenAI
    # translator. International endpoint by default; mainland China accounts use
    # https://open.bigmodel.cn/api/paas/v4 instead.
    glm_api_key: Optional[str] = None
    glm_base_url: str = "https://api.z.ai/api/paas/v4"

    # Max concurrent LLM calls to an external provider. 0 = auto: 1 for a local
    # OpenAI-compatible server (one GPU serves one request at a time, so parallel
    # agent calls only queue server-side and hit the read timeout), unlimited
    # for cloud providers.
    ai_max_concurrency: int = 0

    # Failover chain for LLM providers, best first (comma-separated names:
    # bedrock | anthropic | openai | glm | gateway). When the active provider
    # fails at the PROVIDER level (expired AWS SSO, throttling exhaustion,
    # auth, network), the next healthy member is tried and — on success —
    # promoted to active until it fails in turn (see dast.ai.provider_health).
    # Members without credentials are skipped; a content-policy block never
    # triggers failover. Empty = auto: bedrock,anthropic,glm.
    ai_failover_chain: str = ""

    # Claude apps gateway — the base URL is an INTERNAL hostname, so it has NO
    # default here (this repo is public). Set GATEWAY_BASE_URL in .env. Auth is
    # an OAuth JWT reused from the Claude Code CLI session (macOS Keychain), or
    # GATEWAY_JWT for headless/CI hosts — never an API key, never in this file.
    gateway_base_url: str = ""

    # The single source of truth for the three named model tiers. Set these
    # via .env to your own Bedrock application-inference-profile ARNs (or
    # Anthropic/OpenAI model names when ai_provider != "bedrock"). Every other
    # module (DashboardContext tiered defaults, the AI tab's model dropdowns)
    # reads these instead of hardcoding its own copy.
    anthropic_default_sonnet_model: str = "arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/YOUR_SONNET_PROFILE_ID"
    anthropic_default_haiku_model: str = "arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/YOUR_HAIKU_PROFILE_ID"
    anthropic_default_opus_model: str = "arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/YOUR_OPUS_PROFILE_ID"

    # AI model — the active primary model. Defaults to the Sonnet tier above
    # when left unset in .env.
    ai_model_id: str = ""

    # Persistent model-tier defaults (survive restarts), read from .env. These
    # seed the runtime tiers used by get_fast_model()/get_validation_model() when
    # the dashboard has not overridden them at runtime. Set to a provider-correct
    # model name (e.g. a gateway/Anthropic name like "claude-opus-4-6" /
    # "claude-haiku-5-5", or a Bedrock ARN). Empty = fall back to the active model.
    #   ai_fast_model       — low-stakes work: planner, recon/search, triage, classifier
    #   ai_validation_model — high-stakes security work: red-team, IDOR, copilot pentest
    ai_fast_model: str = ""
    ai_validation_model: str = ""

    # Optional model FALLBACK CHAINS (comma-separated, best first). When set, a
    # tier call tries each model in order and falls to the next on an API
    # failure/block (provider error, throttle-exhaustion, refusal/4xx, timeout).
    # Note: a successful-but-wrong answer is NOT a failure, so the chain does not
    # catch quality issues — only hard failures/blocks. The first entry is what
    # get_fast_model()/get_validation_model() report; the rest are fallbacks.
    #   e.g. ai_validation_models=claude-opus-5-5,claude-sonnet-5,claude-opus-4-6
    ai_fast_models: str = ""
    ai_validation_models: str = ""

    # Which tier the interactive copilot (pentest driver) runs on. Default "fast"
    # keeps the historical behaviour (shared with the planner). Set "validation"
    # in .env to run the copilot on the higher-stakes tier/chain instead. Provider
    # agnostic — it just selects which configured tier the copilot's model comes
    # from, whatever provider you use.
    copilot_model_tier: str = "fast"

    @model_validator(mode="after")
    def _default_ai_model_id(self) -> "Settings":
        if not self.ai_model_id:
            self.ai_model_id = self.anthropic_default_sonnet_model
        return self

    def _explicitly_set(self, field_name: str) -> bool:
        """True when the field came from the environment / .env / init with a
        non-empty value (an empty VAR= line counts as unset)."""
        return field_name in self.model_fields_set and bool(getattr(self, field_name))

    @model_validator(mode="after")
    def _apply_generic_ai_settings(self) -> "Settings":
        """Fill the configured provider's own fields from AI_BASE_URL / AI_API_KEY
        when they are unset (see the ai_base_url comment). Ollama is resolved by
        ollama_base_url() / ollama_api_key() instead, so the OpenAI fields stay
        the cloud ones for a later switch to the openai provider."""
        provider = (self.ai_provider or "").strip().lower()
        if provider in ("anthropic", "openai", "glm"):
            if self.ai_api_key and not self._explicitly_set(f"{provider}_api_key"):
                setattr(self, f"{provider}_api_key", self.ai_api_key)
            if self.ai_base_url and not self._explicitly_set(f"{provider}_base_url"):
                setattr(self, f"{provider}_base_url", self.ai_base_url)
        elif provider == "gateway":
            if self.ai_base_url and not self._explicitly_set("gateway_base_url"):
                self.gateway_base_url = self.ai_base_url
        return self

    def ollama_base_url(self) -> str:
        """Base URL for the ollama alias. With AI_PROVIDER=ollama: OPENAI_BASE_URL
        when set, else AI_BASE_URL, else the local default. When ollama is only
        picked at runtime (dashboard), those variables belong to another provider,
        so the local default applies."""
        if is_ollama_provider(self.ai_provider):
            if self._explicitly_set("openai_base_url"):
                return self.openai_base_url
            if self.ai_base_url:
                return self.ai_base_url
        return OLLAMA_DEFAULT_BASE_URL

    def ollama_api_key(self) -> str:
        """Key for the ollama alias: AI_API_KEY when AI_PROVIDER=ollama, else
        none. Never OPENAI_API_KEY — a cloud key is not sent to a local server
        (the client substitutes a placeholder bearer)."""
        if is_ollama_provider(self.ai_provider):
            return self.ai_api_key or ""
        return ""

    @property
    def model_presets(self) -> list[dict]:
        """The three named model tiers as (id, label) pairs, for populating UI dropdowns."""
        return [
            {"id": self.anthropic_default_sonnet_model, "label": "Claude Sonnet"},
            {"id": self.anthropic_default_haiku_model, "label": "Claude Haiku"},
            {"id": self.anthropic_default_opus_model, "label": "Claude Opus"},
        ]

    @property
    def ai_model_label(self) -> str:
        """Return a short human-readable label for the active model."""
        active = self.ai_model_id
        # A Claude model name carries its tier in the string — trust that first.
        import re
        m = re.search(r'claude-(opus|sonnet|haiku)', active, re.IGNORECASE)
        if m:
            return m.group(1).lower()
        # Bedrock application-inference-profile ARNs are opaque (the tier is not
        # in the string), so map them to a tier via the configured slots — but
        # ONLY for ARNs. A non-Claude model reused as a tier default (e.g. a
        # local Ollama model set as anthropic_default_sonnet_model) must not be
        # mislabelled "sonnet": it would claim Claude when the scanner is really
        # calling a local/gateway/OpenAI model.
        if active.startswith("arn:aws:"):
            if self.anthropic_default_sonnet_model and active == self.anthropic_default_sonnet_model:
                return "sonnet"
            if self.anthropic_default_haiku_model and active == self.anthropic_default_haiku_model:
                return "haiku"
            if self.anthropic_default_opus_model and active == self.anthropic_default_opus_model:
                return "opus"
        # Non-Claude / non-ARN (gateway, OpenAI, local Ollama): show the real
        # model name so the badge never claims a model that is not in use.
        return active.split("/")[-1] or active

    # Scan behaviour
    max_depth: int = 5
    max_pages: int = 200
    parallel_workers: int = 4
    request_delay_ms: int = 100
    browser_headless: bool = True
    # Noise governor (3-G): proactive per-host egress pacing for scanner traffic
    # (borrowed from ARTEX 0.7.0). Startup defaults — switchable at runtime via
    # POST /api/scan-config (the dashboard "Target Noise" card).
    noise_profile: str = "off"          # off | quiet | balanced | aggressive
    noise_user_agent: str = ""          # probe UA override (empty = keep as-is)

    # Record LLM calls to a file, or answer from one without a network
    # (dast/ai/llm_cassette.py). Set at most one.
    llm_record_file: str = ""
    llm_replay_file: str = ""
    llm_replay_strict: bool = True

    # Attack engine
    max_attack_iterations: int = 3
    confidence_threshold: float = 0.7

    # Out-of-band interaction server (interactsh). Leave both unset to use the
    # ProjectDiscovery public servers. Point interactsh_server at a self-hosted
    # instance (and set interactsh_token if it requires auth) for private OOB.
    interactsh_server: Optional[str] = None
    interactsh_token: Optional[str] = None

    # The backend the scanner impersonates (dast/scanners/mock_upstream.py). It listens on
    # loopback, so only a target on this machine can call it. For any other target, set the
    # host to an address the target can reach and bind to where it should listen.
    oob_responder_host: str = ""
    oob_responder_bind: str = "127.0.0.1"
    oob_responder_port: int = 0

    # Output
    output_dir: Path = Path("./scan-results")

    aws_session_token: Optional[str] = None

    def build_boto3_session(self):
        """
        Build a boto3 Session using the best available credentials.

        Priority:
        1. AWS_PROFILE (SSO or named profile) — use 'aws sso login --profile <name>' first
        2. Static credentials (AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY)
        3. Default boto3 chain (instance profile, env vars, ~/.aws/credentials, etc.)
        """
        import boto3
        if self.aws_profile:
            return boto3.Session(profile_name=self.aws_profile, region_name=self.aws_region)
        if self.aws_access_key_id and self.aws_secret_access_key:
            kwargs = {
                "aws_access_key_id": self.aws_access_key_id,
                "aws_secret_access_key": self.aws_secret_access_key,
                "region_name": self.aws_region,
            }
            if self.aws_session_token:
                kwargs["aws_session_token"] = self.aws_session_token
            return boto3.Session(**kwargs)
        return boto3.Session(region_name=self.aws_region)


settings = Settings()
