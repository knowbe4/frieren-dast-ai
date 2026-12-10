"""
Unit tests for POST /api/ai/test (bedrock_client.check_connection).

The connection test sends ONE tiny completion through the same client path the
scanners use (credentials, base URL, model resolution, request translation) and
reports a classified result. Locked in here: success; every error class from a
simulated failure; no exception text or key material in the response (or the
log); the per-run call budget and the purpose toggles are not consumed/applied;
a failed-over provider is never reported as ok; no retries or failover walk; and
the in-flight guard. No network: httpx is mocked with respx, boto3 / the gateway
transport with fakes.
"""

from __future__ import annotations

import io
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List

import httpx
import pytest
import respx
from fastapi import FastAPI
from fastapi.testclient import TestClient

from dast.ai import bedrock_client, gateway_auth, provider_health, providers, purpose_gate
from dast.config import settings
from dast.proxy.api.status_routes import make_router

_ANT_KEY = "sk-ant-secret-0123456789abcdef"
_ANT_URL = "https://api.anthropic.com/v1/messages"
_OK_BODY = {"content": [{"type": "text", "text": "OK"}], "usage": {}}
# A provider error body that carries text we must never echo back.
_LEAKY_BODY = f"internal detail XYZZY, key {_ANT_KEY} rejected"


@dataclass
class _Ctx:
    status_cache: dict = field(default_factory=dict)
    status_cache_ts: list = field(default_factory=lambda: [0.0])
    proxy_host: str = "127.0.0.1"
    proxy_port: int = 8080


def _client() -> TestClient:
    app = FastAPI()
    app.include_router(make_router(_Ctx()))
    return TestClient(app)


class _LogSpy:
    """Stands in for the module logger and records every call."""

    def __init__(self) -> None:
        self.calls: List[Dict[str, Any]] = []

    def _record(self, event: str, **kwargs: Any) -> None:
        self.calls.append({"event": event, **kwargs})

    info = warning = error = debug = _record

    def text(self) -> str:
        return json.dumps(self.calls, default=str)


@pytest.fixture(autouse=True)
def _isolate(monkeypatch):
    purpose_gate.reset()
    provider_health.reset()
    monkeypatch.setattr(settings, "ai_failover_chain", "")
    monkeypatch.setattr(bedrock_client, "_resolve_default_model",
                        lambda provider: f"{provider}-default")
    yield
    purpose_gate.reset()
    provider_health.reset()
    bedrock_client.set_tiered_models()
    bedrock_client.set_active_model("")
    bedrock_client.set_provider("bedrock")


@pytest.fixture
def log_spy(monkeypatch) -> _LogSpy:
    spy = _LogSpy()
    monkeypatch.setattr(bedrock_client, "logger", spy)
    return spy


def _use_anthropic() -> None:
    bedrock_client.set_provider("anthropic", anthropic_api_key=_ANT_KEY)
    bedrock_client.set_active_model("claude-test")


def _post(body: Any = None):
    if body is None:
        return _client().post("/api/ai/test")
    return _client().post("/api/ai/test", json=body)


# ── success ──────────────────────────────────────────────────────────────────

@respx.mock
def test_success_reports_provider_model_and_latency():
    _use_anthropic()
    route = respx.post(_ANT_URL).respond(200, json=_OK_BODY)
    resp = _post()
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert body["provider"] == "anthropic"
    assert body["model"] == "claude-test"
    assert isinstance(body["latency_ms"], int) and body["latency_ms"] >= 0
    assert body["error_kind"] is None and body["status"] is None
    # Same auth / model as a real call, but a tiny request.
    sent = route.calls.last.request
    assert sent.headers["x-api-key"] == _ANT_KEY
    payload = json.loads(sent.content)
    assert payload["model"] == "claude-test"
    assert payload["max_tokens"] <= 16


def test_success_through_the_openai_translator(monkeypatch):
    captured: Dict[str, Any] = {}

    def fake_openai(body, model_id, api_key, base_url, timeout=None):
        captured.update(model_id=model_id, api_key=api_key, base_url=base_url, timeout=timeout)
        return _OK_BODY

    monkeypatch.setattr(providers, "invoke_openai", fake_openai)
    bedrock_client.set_provider("openai", openai_api_key="sk-openai-test",
                                openai_base_url="http://localhost:8000/v1")
    bedrock_client.set_active_model("local-model")
    body = _post().json()
    assert body["ok"] is True and body["provider"] == "openai"
    assert captured["base_url"] == "http://localhost:8000/v1"
    assert captured["model_id"] == "local-model"
    # A short timeout replaces the 180 s local read timeout.
    assert captured["timeout"] == bedrock_client.CONNECTION_TEST_TIMEOUT_S


def test_tier_selects_the_tier_model(monkeypatch):
    seen: List[str] = []

    def fake_anthropic(body, model_id, api_key, base_url, timeout=None):
        seen.append(model_id)
        return _OK_BODY

    monkeypatch.setattr(providers, "invoke_anthropic", fake_anthropic)
    _use_anthropic()
    bedrock_client.set_tiered_models(fast="claude-fast-tier", validation="claude-val-tier")
    assert _post({"tier": "fast"}).json()["model"] == "claude-fast-tier"
    assert _post({"tier": "validation"}).json()["model"] == "claude-val-tier"
    assert _post({"tier": "active"}).json()["model"] == "claude-test"
    assert seen == ["claude-fast-tier", "claude-val-tier", "claude-test"]


def test_unknown_tier_is_rejected():
    resp = _post({"tier": "turbo"})
    assert resp.status_code == 400
    assert resp.json()["error_kind"] == "bad_request"


def test_bedrock_uses_a_single_attempt_client(monkeypatch):
    clients: List[Dict[str, Any]] = []

    class _Runtime:
        def invoke_model(self, modelId, body):
            clients[-1]["model"] = modelId
            return {"body": io.BytesIO(json.dumps(_OK_BODY).encode())}

    class _Session:
        def client(self, service, region_name=None, config=None):
            clients.append({"service": service, "config": config})
            return _Runtime()

    monkeypatch.setattr(type(settings), "build_boto3_session", lambda self: _Session())
    bedrock_client.set_provider("bedrock")
    bedrock_client.set_active_model("arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/x")
    body = _post().json()
    assert body["ok"] is True and body["provider"] == "bedrock"
    assert clients[0]["service"] == "bedrock-runtime"
    assert clients[0]["config"].retries["max_attempts"] == 1
    assert clients[0]["config"].read_timeout == bedrock_client.CONNECTION_TEST_TIMEOUT_S


# ── error classes ────────────────────────────────────────────────────────────

@pytest.mark.parametrize("status,text,kind", [
    (401, _LEAKY_BODY, "auth"),
    (403, "forbidden", "auth"),
    (404, "model not found", "not_found"),
    (429, "slow down", "rate_limited"),
    (400, "invalid model name", "bad_request"),
    (400, '{"error":{"message":"upstream rejected the request"}}', "refused"),
    (500, "boom", "server_error"),
    (504, "gateway timeout", "timeout"),
])
@respx.mock
def test_http_failures_are_classified(status, text, kind):
    _use_anthropic()
    respx.post(_ANT_URL).respond(status, text=text)
    body = _post().json()
    assert body["ok"] is False
    assert body["error_kind"] == kind
    assert body["status"] == status
    assert body["provider"] == "anthropic"


@pytest.mark.parametrize("exc,kind", [
    (httpx.ConnectError("connection refused"), "unreachable"),
    (httpx.ReadTimeout("read timed out"), "timeout"),
    (httpx.ConnectTimeout("connect timed out"), "timeout"),
])
@respx.mock
def test_transport_failures_are_classified(exc, kind):
    _use_anthropic()
    respx.post(_ANT_URL).mock(side_effect=exc)
    body = _post().json()
    assert body["ok"] is False and body["error_kind"] == kind and body["status"] is None


@respx.mock
def test_unparseable_reply_is_bad_response():
    _use_anthropic()
    respx.post(_ANT_URL).respond(200, text="<html>not json</html>")
    assert _post().json()["error_kind"] == "bad_response"


@respx.mock
def test_reply_without_content_is_bad_response():
    _use_anthropic()
    respx.post(_ANT_URL).respond(200, json={"id": "x"})
    assert _post().json()["error_kind"] == "bad_response"


@respx.mock
def test_openai_reply_without_choices_is_bad_response():
    bedrock_client.set_provider("openai", openai_api_key="sk-openai-test")
    bedrock_client.set_active_model("gpt-test")
    respx.post("https://api.openai.com/v1/chat/completions").respond(200, json={"choices": []})
    assert _post().json()["error_kind"] == "bad_response"


def test_missing_key_is_not_configured_without_a_call(monkeypatch):
    monkeypatch.setattr(settings, "anthropic_api_key", None)
    monkeypatch.setattr(providers, "invoke_anthropic",
                        lambda **_: pytest.fail("no request without credentials"))
    bedrock_client.set_provider("anthropic", anthropic_api_key="")
    body = _post().json()
    assert body["ok"] is False and body["error_kind"] == "not_configured"


def test_no_model_is_not_configured(monkeypatch):
    monkeypatch.setattr(bedrock_client, "_resolve_default_model", lambda provider: "")
    bedrock_client.set_provider("anthropic", anthropic_api_key=_ANT_KEY)
    bedrock_client.set_active_model("arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/x")
    body = _post().json()
    assert body["error_kind"] == "not_configured"
    # Unlike a real call, the diagnostic does not pause AI.
    assert bedrock_client.is_ai_available() is True


def test_unknown_provider_is_not_configured():
    bedrock_client.set_provider("no-such-provider")
    assert _post().json()["error_kind"] == "not_configured"


def test_gateway_http_error_is_classified_and_single_attempt(monkeypatch):
    sends: List[Dict[str, Any]] = []

    class _Transport:
        def send(self, payload, **options):
            sends.append(options)
            raise gateway_auth.GatewayError("Gateway HTTP 401: " + _LEAKY_BODY,
                                            status_code=401, detail=_LEAKY_BODY)

    monkeypatch.setattr(gateway_auth, "credentials_available", lambda: True)
    monkeypatch.setattr(gateway_auth, "get_shared_transport", lambda base_url="": _Transport())
    bedrock_client.set_provider("gateway", gateway_base_url="https://gw.example")
    bedrock_client.set_active_model("claude-gw")
    resp = _post()
    body = resp.json()
    assert body["error_kind"] == "auth" and body["status"] == 401
    assert sends == [{"timeout": bedrock_client.CONNECTION_TEST_TIMEOUT_S, "max_retries": 1}]
    assert "XYZZY" not in resp.text


def test_gateway_connection_error_is_unreachable(monkeypatch):
    import urllib.error

    class _Transport:
        def send(self, payload, **options):
            try:
                raise urllib.error.URLError("name resolution failed")
            except urllib.error.URLError as exc:
                raise gateway_auth.GatewayError("Gateway connection error") from exc

    monkeypatch.setattr(gateway_auth, "credentials_available", lambda: True)
    monkeypatch.setattr(gateway_auth, "get_shared_transport", lambda base_url="": _Transport())
    bedrock_client.set_provider("gateway", gateway_base_url="https://gw.example")
    bedrock_client.set_active_model("claude-gw")
    assert _post().json()["error_kind"] == "unreachable"


@pytest.mark.parametrize("make_exc,kind,status", [
    (lambda b: b.ClientError({"Error": {"Code": "AccessDeniedException", "Message": "no"},
                              "ResponseMetadata": {"HTTPStatusCode": 403}}, "InvokeModel"),
     "auth", 403),
    (lambda b: b.ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow"},
                              "ResponseMetadata": {"HTTPStatusCode": 429}}, "InvokeModel"),
     "rate_limited", 429),
    (lambda b: b.ClientError({"Error": {"Code": "ValidationException", "Message": "bad id"},
                              "ResponseMetadata": {"HTTPStatusCode": 400}}, "InvokeModel"),
     "bad_request", 400),
    (lambda b: b.ClientError({"Error": {"Code": "ResourceNotFoundException", "Message": "?"},
                              "ResponseMetadata": {"HTTPStatusCode": 404}}, "InvokeModel"),
     "not_found", 404),
    (lambda b: b.EndpointConnectionError(endpoint_url="https://bedrock.example"),
     "unreachable", None),
    (lambda b: b.ReadTimeoutError(endpoint_url="https://bedrock.example"), "timeout", None),
    (lambda b: b.NoCredentialsError(), "not_configured", None),
])
def test_bedrock_failures_are_classified(monkeypatch, make_exc, kind, status):
    from botocore import exceptions as bex
    exc = make_exc(bex)

    class _Runtime:
        def invoke_model(self, modelId, body):
            raise exc

    class _Session:
        def client(self, *a, **k):
            return _Runtime()

    monkeypatch.setattr(type(settings), "build_boto3_session", lambda self: _Session())
    bedrock_client.set_provider("bedrock")
    bedrock_client.set_active_model("arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/x")
    body = _post().json()
    assert body["ok"] is False and body["error_kind"] == kind and body["status"] == status


# ── no leaks ─────────────────────────────────────────────────────────────────

@respx.mock
def test_exception_text_and_key_never_in_response_or_log(log_spy):
    _use_anthropic()
    respx.post(_ANT_URL).respond(401, text=_LEAKY_BODY)
    resp = _post()
    assert resp.json()["error_kind"] == "auth"
    assert "XYZZY" not in resp.text
    assert _ANT_KEY not in resp.text
    assert set(resp.json()) == {"ok", "provider", "model", "latency_ms", "error_kind", "status"}
    # Detail is logged server-side, with the key removed.
    assert any(c["event"] == "AI connection test failed" for c in log_spy.calls)
    assert _ANT_KEY not in log_spy.text()


def test_redacted_detail_strips_keys_tokens_and_url_credentials(monkeypatch):
    monkeypatch.setattr(settings, "openai_api_key", "configured-openai-key-123")
    text = ("POST https://user:hunter2@llm.example/v1 failed; Authorization: Bearer eyJabc.def.ghi; "
            "key configured-openai-key-123 and sk-proj-abcdefghijklmnop")
    redacted = bedrock_client._redacted_detail(text)
    for secret in ("hunter2", "eyJabc.def.ghi", "configured-openai-key-123", "abcdefghijklmnop"):
        assert secret not in redacted


# ── budget and purpose gate ──────────────────────────────────────────────────

def test_does_not_consume_the_call_budget_and_works_when_exhausted(monkeypatch):
    monkeypatch.setattr(providers, "invoke_anthropic", lambda **_: _OK_BODY)
    _use_anthropic()
    purpose_gate.set_call_budget(1)
    purpose_gate.consume_call("planner")  # the run's budget is now spent
    before = purpose_gate.budget_status()
    assert before["remaining"] == 0
    assert _post().json()["ok"] is True
    after = purpose_gate.budget_status()
    assert after["used"] == before["used"] and after["refused"] == before["refused"]
    # Real calls are still refused: the gate itself is unchanged.
    with pytest.raises(purpose_gate.AiBudgetExhaustedError):
        purpose_gate.consume_call("planner")


def test_not_blocked_by_disabled_purpose_toggles(monkeypatch):
    monkeypatch.setattr(providers, "invoke_anthropic", lambda **_: _OK_BODY)
    _use_anthropic()
    purpose_gate.configure_from_scan_config({
        "llm_planner": False, "llm_validator": False,
        "passive_ai": False, "discovery_llm_classify": False,
    })
    assert _post().json()["ok"] is True
    assert purpose_gate.disabled_purposes()  # still disabled for real calls


# ── failover ─────────────────────────────────────────────────────────────────

def test_failed_over_provider_is_not_reported_ok(monkeypatch):
    called: List[str] = []

    def fake_anthropic(body, model_id, api_key, base_url, timeout=None):
        called.append("anthropic")
        return _OK_BODY

    monkeypatch.setattr(providers, "invoke_anthropic", fake_anthropic)
    monkeypatch.setattr(settings, "anthropic_api_key", _ANT_KEY)
    monkeypatch.setattr(gateway_auth, "credentials_available", lambda: True)
    bedrock_client.set_provider("gateway", gateway_base_url="https://gw.example")
    bedrock_client.set_active_model("claude-x")
    # A real call failed on the gateway and the chain promoted anthropic.
    bedrock_client._promote_active_provider("anthropic")
    body = _post().json()
    assert called == ["anthropic"]
    assert body["ok"] is False
    assert body["error_kind"] == "failed_over"
    assert body["provider"] == "anthropic"  # the provider that actually answered


@respx.mock
def test_failure_does_not_walk_the_failover_chain(monkeypatch):
    monkeypatch.setattr(settings, "ai_failover_chain", "anthropic,glm")
    monkeypatch.setattr(settings, "glm_api_key", "glm-key-test")
    monkeypatch.setattr(providers, "invoke_openai",
                        lambda **_: pytest.fail("the test must not fail over to glm"))
    _use_anthropic()
    route = respx.post(_ANT_URL).respond(429, text="slow down")
    body = _post().json()
    assert body["error_kind"] == "rate_limited" and body["provider"] == "anthropic"
    assert route.call_count == 1  # no retry / backoff
    # No side effects on the failover machinery.
    assert bedrock_client.get_active_provider() == "anthropic"
    assert provider_health.failure_streak("anthropic") == 0
    assert bedrock_client.is_ai_available() is True


# ── in-flight guard ──────────────────────────────────────────────────────────

def test_second_click_while_running_returns_busy(monkeypatch):
    monkeypatch.setattr(providers, "invoke_anthropic",
                        lambda **_: pytest.fail("a busy test must not send a request"))
    _use_anthropic()
    assert bedrock_client._connection_test_lock.acquire(blocking=False)
    try:
        resp = _post()
    finally:
        bedrock_client._connection_test_lock.release()
    assert resp.status_code == 409
    assert resp.json()["error_kind"] == "busy" and resp.json()["ok"] is False


def test_guard_is_released_after_a_failure(monkeypatch):
    def boom(**_):
        raise RuntimeError("unexpected")

    monkeypatch.setattr(providers, "invoke_anthropic", boom)
    _use_anthropic()
    assert _post().json()["error_kind"] == "error"
    monkeypatch.setattr(providers, "invoke_anthropic", lambda **_: _OK_BODY)
    assert _post().json()["ok"] is True
