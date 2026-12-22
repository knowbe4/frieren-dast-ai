"""
Non-Bedrock LLM providers for the AI gateway.

The gateway (`dast.ai.bedrock_client`) builds every request as an Anthropic-style
body — ``{system, messages, max_tokens, temperature?, tools?, tool_choice?}`` —
and reads the response as an Anthropic-style envelope (``{"content": [{type,
...}]}``). To keep every caller and the whole schema-forced tool-use machinery
unchanged, each provider here accepts that same body and returns that same
envelope shape, regardless of the wire format it actually speaks.

Two providers live here:
  - Anthropic Messages API — the body is already Anthropic-shaped, so this is a
    thin pass-through (drop the Bedrock-only ``anthropic_version`` key, move the
    model into the body, send over HTTPS with the API-key header).
  - OpenAI (or any OpenAI-compatible endpoint) — the body is translated to chat
    completions on the way out and the response is translated back to an
    Anthropic envelope on the way in, including forced tool calls.

All HTTP goes through httpx (already a project dependency). Network and HTTP
errors are raised to the gateway, which handles retry/backoff uniformly.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx

from dast.utils.logger import get_logger

logger = get_logger(__name__)

# Shared with the gateway: the name of the synthetic tool used to force
# structured output. Kept identical so _extract_tool_input() matches.
_STRUCTURED_TOOL_NAME = "emit_result"

_HTTP_TIMEOUT = httpx.Timeout(connect=10.0, read=60.0, write=60.0, pool=60.0)
# The answer arrives only when the model has finished thinking.
_THINKING_HTTP_TIMEOUT = httpx.Timeout(connect=10.0, read=240.0, write=60.0, pool=60.0)
# Local / self-hosted servers run on consumer hardware: a 14B model can take well
# over a minute to prefill a large scanner prompt, so 60s read timeouts fired on
# healthy calls and the retry re-queued the same expensive work.
_LOCAL_HTTP_TIMEOUT = httpx.Timeout(connect=10.0, read=180.0, write=60.0, pool=60.0)

# Local / self-hosted OpenAI-compatible servers (Ollama, vLLM, LM Studio,
# llama.cpp) do not validate the bearer token but some reject a missing
# Authorization header, so we send this harmless placeholder when no key is set.
_LOCAL_OPENAI_PLACEHOLDER_KEY = "local"


class ProviderError(RuntimeError):
    """Raised when an external provider returns a non-success HTTP response.

    ``status_code`` carries the HTTP status when the error came from a response
    (None for config/network errors) so callers can decide what is retryable.
    """

    def __init__(self, message: str, status_code: Optional[int] = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def is_public_openai(base_url: str) -> bool:
    """
    Whether ``base_url`` targets OpenAI's public API (``api.openai.com``).

    The public API mandates a real API key; any other host is treated as a
    self-hosted / local OpenAI-compatible server where the key is optional.
    """
    host = (urlparse(base_url or "").hostname or "").lower()
    return host == "api.openai.com" or host.endswith(".openai.com")


# Hosts of managed OpenAI-compatible CLOUD APIs beyond OpenAI itself: Zhipu
# AI's GLM endpoints (international api.z.ai, mainland open.bigmodel.cn).
_MANAGED_CLOUD_HOSTS = ("z.ai", "bigmodel.cn")


def _is_glm_host(base_url: str) -> bool:
    """Whether ``base_url`` targets one of Zhipu AI's GLM API hosts."""
    host = (urlparse(base_url or "").hostname or "").lower()
    return any(host == h or host.endswith("." + h) for h in _MANAGED_CLOUD_HOSTS)


def is_managed_openai_cloud(base_url: str) -> bool:
    """
    Whether ``base_url`` targets a managed OpenAI-compatible cloud API.

    True for api.openai.com and the GLM endpoints; any other host is a
    self-hosted / local server. Decides key enforcement and the
    structured-output mode. Deliberately NOT the read timeout: GLM's thinking
    models can take minutes on large scanner prompts, so every non-public-
    OpenAI host keeps the generous local timeout.
    """
    return is_public_openai(base_url) or _is_glm_host(base_url)


def _resolve_openai_key(api_key: str, base_url: str) -> str:
    """
    Return the bearer token to use for an OpenAI-compatible request.

    A real key is required for managed cloud APIs (public OpenAI, GLM). Local /
    self-hosted servers ignore the key, so an empty one is accepted and a
    harmless placeholder is substituted for the Authorization header.
    """
    if api_key:
        return api_key
    if is_managed_openai_cloud(base_url):
        provider_name = "GLM" if _is_glm_host(base_url) else "OpenAI"
        raise ProviderError(f"{provider_name} provider selected but no API key is configured")
    return _LOCAL_OPENAI_PLACEHOLDER_KEY


def _system_to_text(system: Any) -> str:
    """
    Flatten the gateway's ``system`` field to a plain string.

    The gateway emits a string normally, or a list of content blocks (each with
    a ``text`` key) when prompt caching is requested. OpenAI has no system-side
    cache-control concept, so we collapse blocks back to their text.
    """
    if isinstance(system, str):
        return system
    if isinstance(system, list):
        return "".join(block.get("text", "") for block in system if isinstance(block, dict))
    return str(system or "")


# ── Anthropic Messages API ───────────────────────────────────────────────────

_CLAUDE_RE = re.compile(r"claude-(opus|sonnet|haiku|fable|mythos)-(\d{1,2})(?:-(\d{1,2}))?(?!\d)")
# First version of each family that answers 400 to a sampling parameter, that thinks unless
# told not to, and that answers 400 to a forced tool.
_NO_SAMPLING = {"opus": (4, 7), "sonnet": (5, 0), "haiku": (5, 5), "fable": (5, 0), "mythos": (5, 0)}
_THINKS_BY_DEFAULT = {**_NO_SAMPLING, "opus": (5, 0)}
_NO_FORCED_TOOL = {"opus": (5, 5), "sonnet": (5, 5), "fable": (5, 1), "mythos": (5, 1)}
# Models whose safety classifier may decline, and that take the API's own fallback: the
# service then answers with the model it recommends for that kind of request.
_SERVER_FALLBACK = {"opus": (5, 0), "sonnet": (5, 5), "fable": (5, 0)}
_SERVER_FALLBACK_BETA = "server-side-fallback-2026-07-01"
# max_tokens limits thinking plus answer, and callers size it for the answer.
_THINKING_HEADROOM = 8000


def _version_since(model_id: str, table: Dict[str, Tuple[int, int]]) -> bool:
    match = _CLAUDE_RE.search(model_id)
    if not match or match.group(1) not in table:
        return False
    return (int(match.group(2)), int(match.group(3) or 0)) >= table[match.group(1)]


def _adapt_to_claude_model(payload: Dict[str, Any], model_id: str) -> httpx.Timeout:
    """Change what the named Claude model would reject and return the HTTP timeout it needs.
    Unknown names are left alone."""
    if _version_since(model_id, _NO_SAMPLING):
        payload.pop("temperature", None)
    thinks = _version_since(model_id, _THINKS_BY_DEFAULT) and "thinking" not in payload
    if thinks:
        payload["max_tokens"] = payload.get("max_tokens", 0) + _THINKING_HEADROOM
    forced = _forced_tool(payload)
    if forced and _version_since(model_id, _NO_FORCED_TOOL):
        payload["tool_choice"] = {"type": "auto"}
        ask = {"type": "text", "text": f"Answer only by calling the {forced['name']} tool, once."}
        system = payload.get("system") or []
        # After the cached block, so the cached prefix stays the same.
        payload["system"] = ([{"type": "text", "text": system}] if isinstance(system, str) else list(system)) + [ask]
    return _THINKING_HTTP_TIMEOUT if thinks else _HTTP_TIMEOUT


def invoke_anthropic(
    body: Dict[str, Any],
    model_id: str,
    api_key: str,
    base_url: str,
    timeout: Optional[float] = None,
) -> Dict[str, Any]:
    """
    Send an Anthropic-style body to the Anthropic Messages API and return the
    response envelope verbatim (it is already the shape the gateway expects).

    The gateway's body carries ``anthropic_version: bedrock-2023-05-31`` for the
    Bedrock wire protocol; the direct API rejects that key and instead wants the
    version in the ``anthropic-version`` header, so we swap it here.
    ``timeout`` (seconds) overrides the default HTTP timeout.
    """
    if not api_key:
        raise ProviderError("Anthropic provider selected but no API key is configured")

    payload = {key: value for key, value in body.items() if key != "anthropic_version"}
    payload["model"] = model_id
    http_timeout = _adapt_to_claude_model(payload, model_id)

    url = base_url.rstrip("/") + "/v1/messages"
    headers = {
        "x-api-key": api_key,
        "anthropic-version": "2023-06-01",
        "content-type": "application/json",
    }
    # Only the real API: a proxy in front of it may reject the field.
    if urlparse(base_url).hostname == "api.anthropic.com" and _version_since(model_id, _SERVER_FALLBACK):
        payload["fallbacks"] = "default"
        headers["anthropic-beta"] = _SERVER_FALLBACK_BETA
    with httpx.Client(timeout=httpx.Timeout(timeout) if timeout else http_timeout) as client:
        response = client.post(url, headers=headers, json=payload)
    if response.status_code >= 400:
        raise ProviderError(
            f"Anthropic API {response.status_code}: {response.text[:500]}",
            status_code=response.status_code,
        )
    # The Messages API response is already {"content": [...], "usage": {...}} —
    # exactly what _extract_text/_extract_tool_input read.
    result = response.json()
    if result.get("stop_reason") == "refusal":      # a refusal comes as HTTP 200
        category = (result.get("stop_details") or {}).get("category") or "no category"
        raise ProviderError(f"Anthropic API: blocked by the safety classifier ({category})", status_code=400)
    return result


# ── Model discovery (list available models per provider) ────────────────────
# Each returns a list of {"id": str, "label": str}. The id is what gets stored
# as the model to invoke; the label is the human-readable name for the dropdown.
# Raise ProviderError on failure so the caller can fall back to static presets.

def list_anthropic_models(api_key: str, base_url: str) -> List[Dict[str, str]]:
    """List models from the Anthropic Models API (GET /v1/models)."""
    if not api_key:
        raise ProviderError("Anthropic provider selected but no API key is configured")
    url = base_url.rstrip("/") + "/v1/models?limit=100"
    headers = {"x-api-key": api_key, "anthropic-version": "2023-06-01"}
    with httpx.Client(timeout=_HTTP_TIMEOUT) as client:
        response = client.get(url, headers=headers)
    if response.status_code >= 400:
        raise ProviderError(f"Anthropic models API {response.status_code}: {response.text[:300]}")
    data = response.json().get("data", []) or []
    return [
        {"id": entry["id"], "label": entry.get("display_name") or entry["id"]}
        for entry in data
        if entry.get("id")
    ]


def list_openai_models(api_key: str, base_url: str) -> List[Dict[str, str]]:
    """List models from the OpenAI (or OpenAI-compatible) API (GET /models)."""
    key = _resolve_openai_key(api_key, base_url)
    url = base_url.rstrip("/") + "/models"
    headers = {"Authorization": f"Bearer {key}"}
    with httpx.Client(timeout=_HTTP_TIMEOUT) as client:
        response = client.get(url, headers=headers)
    if response.status_code >= 400:
        raise ProviderError(f"OpenAI models API {response.status_code}: {response.text[:300]}")
    data = response.json().get("data", []) or []
    model_ids = sorted(entry["id"] for entry in data if entry.get("id"))
    return [{"id": model_id, "label": model_id} for model_id in model_ids]


def list_gateway_models(base_url: str) -> List[Dict[str, str]]:
    """
    List models from the Claude apps gateway (GET /v1/models over the OAuth JWT).

    The gateway mirrors the Anthropic Models API. Auth is the CLI-reused bearer
    JWT, not an API key. Raises ProviderError if the gateway has no models
    endpoint or the request fails, so the caller falls back to static presets.
    """
    from dast.ai import gateway_auth

    try:
        transport = gateway_auth.get_shared_transport(base_url=base_url)
        token = transport._valid_token()
        url = transport.base_url + "/v1/models?limit=100"
        request = urllib.request.Request(
            url,
            headers={
                "Authorization": f"Bearer {token}",
                "anthropic-version": "2023-06-01",
            },
            method="GET",
        )
        with urllib.request.urlopen(request, timeout=30) as resp:
            payload = json.loads(resp.read())
    except gateway_auth.GatewayError as exc:
        raise ProviderError(f"Gateway: {exc}") from exc
    except (urllib.error.URLError, ValueError) as exc:
        raise ProviderError(f"Gateway models request failed: {exc}") from exc
    data = payload.get("data", []) or []
    return [
        {"id": entry["id"], "label": entry.get("display_name") or entry["id"]}
        for entry in data
        if entry.get("id")
    ]


# ── Claude apps gateway (Anthropic Messages API over OAuth JWT) ──────────────

def invoke_gateway(
    body: Dict[str, Any],
    model_id: str,
    api_key: str,
    base_url: str,
    timeout: Optional[float] = None,
    max_retries: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Send an Anthropic-style body to the internal Claude apps gateway and return
    the response envelope verbatim (it is already Anthropic-shaped).

    Auth is an OAuth bearer JWT reused from the Claude Code CLI session (macOS
    Keychain) or an explicit ``GATEWAY_JWT`` — NOT the ``api_key`` argument, which
    is unused here and kept only for a uniform provider signature. The gateway
    pins temperature server-side and forces extended thinking ON unless we send
    ``thinking: {"type": "disabled"}``; we disable it so short structured calls
    still emit a usable text/tool block instead of spending the whole token budget
    on thinking. The ``anthropic_version`` Bedrock key is dropped (the version goes
    in a header, set by the transport). ``timeout`` / ``max_retries`` override
    the transport's defaults (the connection test sends one attempt).
    """
    from dast.ai import gateway_auth

    payload = {
        key: value
        for key, value in body.items()
        # temperature is pinned server-side (sending it is a 400); anthropic_version
        # is a Bedrock-only wire key the direct API rejects.
        if key not in ("anthropic_version", "temperature")
    }
    payload["model"] = model_id
    # Disable extended thinking: the gateway forces it on by default, which would
    # consume max_tokens and can leave no text/tool_use block for short calls.
    payload["thinking"] = {"type": "disabled"}

    try:
        transport = gateway_auth.get_shared_transport(base_url=base_url)
        send_options: Dict[str, Any] = {}
        if timeout is not None:
            send_options["timeout"] = timeout
        if max_retries is not None:
            send_options["max_retries"] = max_retries
        return transport.send(payload, **send_options)
    except gateway_auth.GatewayError as exc:
        # Preserve the HTTP status (as the other providers do) so a safety-classifier
        # refusal (a content-based 4xx) is distinguishable downstream from a
        # transient/transport failure.
        raise ProviderError(f"Gateway: {exc}", status_code=exc.status_code) from exc


# ── OpenAI (and OpenAI-compatible) chat completions ──────────────────────────

def _forced_tool(body: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The tool a body forces via tool_choice (the structured-output tool), if any."""
    forced = body.get("tool_choice") or {}
    if forced.get("type") != "tool":
        return None
    for tool in body.get("tools") or []:
        if tool.get("name") == forced.get("name"):
            return tool
    return None


def _structured_output_mode(base_url: str) -> str:
    """Return "tools" or "json_schema" for a structured-output request.

    ``auto`` (the default) uses json_schema constrained decoding for local /
    self-hosted servers and a forced tool call for managed OpenAI-compatible
    clouds (public OpenAI API, GLM — both support native function calling).
    """
    from dast.config import settings  # local import: providers stays config-light

    mode = str(getattr(settings, "openai_structured_output", "auto") or "auto").lower()
    if mode in ("tools", "json_schema"):
        return mode
    return "tools" if is_managed_openai_cloud(base_url) else "json_schema"


def _json_schema_unsupported(response_text: str) -> bool:
    """True when a 400 says the server does not accept response_format json_schema."""
    text = (response_text or "").lower()
    return "response_format" in text or "json_schema" in text


def _json_content_to_tool_use(envelope: Dict[str, Any]) -> Dict[str, Any]:
    """Present a json_schema reply as the forced tool_use block callers expect.

    Constrained decoding returns the object as the message text. Re-shaping it
    into a tool_use block keeps bedrock_client on its normal structured path. A
    reply that is not a JSON object is left as text so the caller's repair /
    required-field checks still apply.
    """
    content = envelope.get("content") or []
    if any(block.get("type") == "tool_use" for block in content):
        return envelope
    text = next((block.get("text", "") for block in content if block.get("type") == "text"), "")
    try:
        parsed = json.loads(text.strip())
    except (json.JSONDecodeError, ValueError) as exc:
        logger.warning("json_schema reply was not valid JSON", error=str(exc), raw=text[:200])
        return envelope
    if not isinstance(parsed, dict):
        return envelope
    reshaped = dict(envelope)
    reshaped["content"] = [{"type": "tool_use", "name": _STRUCTURED_TOOL_NAME, "input": parsed}]
    return reshaped


def _to_openai_request(
    body: Dict[str, Any], model_id: str, structured_mode: str = "tools",
) -> Dict[str, Any]:
    """Translate the gateway's Anthropic-style body into a chat-completions request.

    ``structured_mode`` controls how a forced structured-output tool is sent:
    "tools" (a forced function call) or "json_schema" (response_format
    constrained decoding — the server's grammar guarantees schema-valid JSON).
    """
    messages: List[Dict[str, Any]] = []
    system_text = _system_to_text(body.get("system", ""))
    if system_text:
        messages.append({"role": "system", "content": system_text})
    for message in body.get("messages", []):
        # The gateway only ever sends string content on the user turn.
        messages.append({"role": message["role"], "content": message["content"]})

    request: Dict[str, Any] = {
        "model": model_id,
        "messages": messages,
        "max_tokens": body.get("max_tokens", 2048),
    }
    if "temperature" in body:
        request["temperature"] = body["temperature"]

    # Schema-forced output → constrained decoding, or a single required function call.
    forced_tool = _forced_tool(body)
    if structured_mode == "json_schema" and forced_tool is not None:
        request["response_format"] = {
            "type": "json_schema",
            "json_schema": {"name": forced_tool["name"], "schema": forced_tool["input_schema"]},
        }
        return request
    tools = body.get("tools")
    if tools:
        request["tools"] = [
            {
                "type": "function",
                "function": {
                    "name": tool["name"],
                    "description": tool.get("description", ""),
                    "parameters": tool["input_schema"],
                },
            }
            for tool in tools
        ]
        forced = body.get("tool_choice", {})
        if forced.get("type") == "tool":
            request["tool_choice"] = {
                "type": "function",
                "function": {"name": forced["name"]},
            }
    return request


def _from_openai_response(data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Translate a chat-completions response back into an Anthropic-style envelope
    so the gateway's block extractors work without special-casing the provider.
    """
    choices = data.get("choices") or []
    if not choices:
        raise ProviderError("OpenAI response contained no choices")
    message = choices[0].get("message", {})

    content_blocks: List[Dict[str, Any]] = []

    # Forced/structured tool call → tool_use block with parsed arguments.
    tool_calls = message.get("tool_calls") or []
    for call in tool_calls:
        function = call.get("function", {})
        raw_arguments = function.get("arguments", "{}")
        try:
            parsed = json.loads(raw_arguments) if isinstance(raw_arguments, str) else raw_arguments
        except json.JSONDecodeError:
            # Do not fabricate an empty object: callers would read it as a valid
            # "nothing to do" answer (e.g. a planner selecting no agents). Leaving
            # the block out makes invoke_json fail loudly so the caller degrades.
            logger.warning("OpenAI tool_call arguments were not valid JSON", raw=raw_arguments[:200])
            continue
        content_blocks.append({
            "type": "tool_use",
            # Report the gateway's synthetic tool name so _extract_tool_input matches,
            # even if a compatible endpoint echoes a different name.
            "name": _STRUCTURED_TOOL_NAME,
            "input": parsed,
        })

    text = message.get("content")
    if text:
        content_blocks.append({"type": "text", "text": text})

    if not content_blocks:
        content_blocks.append({"type": "text", "text": ""})

    envelope: Dict[str, Any] = {"content": content_blocks}
    usage = data.get("usage")
    if usage:
        # Surface token counts under the keys the gateway's cache logger reads.
        envelope["usage"] = usage
    return envelope


def invoke_openai(
    body: Dict[str, Any],
    model_id: str,
    api_key: str,
    base_url: str,
    timeout: Optional[float] = None,
) -> Dict[str, Any]:
    """
    Send an Anthropic-style body to an OpenAI-compatible chat-completions
    endpoint and return an Anthropic-style response envelope. ``timeout``
    (seconds) overrides the default cloud / local HTTP timeout.
    """
    key = _resolve_openai_key(api_key, base_url)

    url = base_url.rstrip("/") + "/chat/completions"
    headers = {
        "Authorization": f"Bearer {key}",
        "content-type": "application/json",
    }
    # Keyed on the PUBLIC OpenAI API only, not on is_managed_openai_cloud():
    # GLM's thinking models can take minutes per call, so they share the
    # generous local read timeout instead of the 60s cloud one.
    if timeout:
        http_timeout = httpx.Timeout(timeout)
    else:
        http_timeout = _HTTP_TIMEOUT if is_public_openai(base_url) else _LOCAL_HTTP_TIMEOUT
    mode = _structured_output_mode(base_url) if _forced_tool(body) is not None else "tools"

    def _post(structured_mode: str) -> httpx.Response:
        request = _to_openai_request(body, model_id, structured_mode)
        with httpx.Client(timeout=http_timeout) as client:
            return client.post(url, headers=headers, json=request)

    response = _post(mode)
    if mode == "json_schema" and response.status_code == 400 and _json_schema_unsupported(response.text):
        logger.warning(
            "Server rejected json_schema response_format; falling back to a forced tool call",
            status=response.status_code,
        )
        mode = "tools"
        response = _post(mode)
    if response.status_code >= 400:
        raise ProviderError(
            f"OpenAI API {response.status_code}: {response.text[:500]}",
            status_code=response.status_code,
        )
    envelope = _from_openai_response(response.json())
    return _json_content_to_tool_use(envelope) if mode == "json_schema" else envelope
