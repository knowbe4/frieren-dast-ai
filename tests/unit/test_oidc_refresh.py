"""OIDC refresh-token grant keeping an SSO-authenticated scan alive."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any, Dict, List
from urllib.parse import parse_qs

import httpx
import pytest

from dast.session import oidc_refresh
from dast.session.oidc_refresh import refresh_flow
from dast.session.sso_keepalive import ensure_fresh_sso_bearer, replacement_bearer

from tests.unit import sso_flow_fixtures as fx


@pytest.fixture(autouse=True)
def _fresh_locks():
    oidc_refresh.reset_refresh_locks()
    yield
    oidc_refresh.reset_refresh_locks()


class _TokenEndpoint:
    """A scripted token endpoint: records every request, answers from a queue."""

    def __init__(self, *responses: httpx.Response) -> None:
        self.responses: List[httpx.Response] = list(responses)
        self.requests: List[httpx.Request] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.responses.pop(0)

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handler))

    def form(self, index: int = 0) -> Dict[str, str]:
        return {k: v[0] for k, v in parse_qs(self.requests[index].content.decode()).items()}


def _ok(access: str, refresh: str = "", expires_in: int = 300) -> httpx.Response:
    doc: Dict[str, Any] = {"access_token": access, "token_type": "Bearer", "expires_in": expires_in}
    if refresh:
        doc["refresh_token"] = refresh
    return httpx.Response(200, json=doc)


def _store_with_flow(access_token: str, *, client_auth: str = "post", expires_in: int = 300):
    """A store that captured the code exchange and then an API call with *access_token*."""
    from dast.proxy.session_store import SessionStore
    store = SessionStore()
    exchange = fx.oidc_code_exchange(access_token, client_auth=client_auth,
                                     expires_in=expires_in, ts=time.time() - 290)
    store.sso_tracker.observe(exchange)
    call = fx.api_call(access_token)
    entry_id = store.new_entry(call.method, call.url, call.request_headers, None)
    store.complete_entry(entry_id, 200, call.response_headers, call.response_body, 1.0)
    return store, store.get_entry(entry_id)


def _auth(target) -> str:
    return {k.lower(): v for k, v in target.headers.items()}["authorization"]


def test_expiring_bearer_is_refreshed_and_swapped_into_the_scan_target() -> None:
    from dast.proxy.check_target_adapter import _entry_to_check_target
    expiring = fx.jwt(time.time() + 10, jti="old")
    store, entry = _store_with_flow(expiring)
    fresh = fx.jwt(time.time() + 600, jti="new")
    endpoint = _TokenEndpoint(_ok(fresh))

    async def run():
        async with endpoint.client() as client:
            return await ensure_fresh_sso_bearer(store, entry, client=client)

    outcome = asyncio.run(run())
    assert outcome is not None and outcome.ok and outcome.refreshed
    assert str(endpoint.requests[0].url) == fx.TOKEN_ENDPOINT
    assert endpoint.form() == {"grant_type": "refresh_token", "refresh_token": fx.REFRESH_TOKEN,
                               "client_id": fx.CLIENT_ID, "client_secret": fx.CLIENT_SECRET}
    target = _entry_to_check_target(entry, store=store)
    assert _auth(target) == f"Bearer {fresh}"


def test_refresh_mirrors_basic_client_authentication() -> None:
    store, entry = _store_with_flow(fx.jwt(time.time() + 5), client_auth="basic")
    endpoint = _TokenEndpoint(_ok(fx.jwt(time.time() + 600)))

    async def run():
        async with endpoint.client() as client:
            return await ensure_fresh_sso_bearer(store, entry, client=client)

    assert asyncio.run(run()).ok
    assert endpoint.requests[0].headers["authorization"].startswith("Basic ")
    form = endpoint.form()
    assert "client_secret" not in form and form["grant_type"] == "refresh_token"


def test_rotated_refresh_token_replaces_the_old_one() -> None:
    store, entry = _store_with_flow(fx.jwt(time.time() + 5))
    endpoint = _TokenEndpoint(_ok(fx.jwt(time.time() + 600), refresh="rt-0002-rotated"))

    async def run():
        async with endpoint.client() as client:
            return await ensure_fresh_sso_bearer(store, entry, client=client)

    asyncio.run(run())
    (flow,) = store.sso_tracker.oidc_flows()
    assert flow.refresh_token == "rt-0002-rotated" and flow.refresh_count == 1


def test_fresh_bearer_sends_no_grant() -> None:
    store, entry = _store_with_flow(fx.jwt(time.time() + 3600))
    endpoint = _TokenEndpoint()

    async def run():
        async with endpoint.client() as client:
            return await ensure_fresh_sso_bearer(store, entry, client=client)

    assert asyncio.run(run()) is None and endpoint.requests == []


def test_history_with_a_fresher_token_sends_no_grant() -> None:
    from dast.proxy.check_target_adapter import _entry_to_check_target
    store, entry = _store_with_flow(fx.jwt(time.time() + 5, jti="old"))
    newer = fx.jwt(time.time() + 900, jti="app-refreshed")
    later = fx.api_call(newer, path="/api/profile")
    eid = store.new_entry(later.method, later.url, later.request_headers, None)
    store.complete_entry(eid, 200, later.response_headers, later.response_body, 1.0)
    endpoint = _TokenEndpoint()

    async def run():
        async with endpoint.client() as client:
            return await ensure_fresh_sso_bearer(store, entry, client=client)

    assert asyncio.run(run()) is None and endpoint.requests == []
    assert _auth(_entry_to_check_target(entry, store=store)) == f"Bearer {newer}"


def test_bearer_from_an_unobserved_issuer_is_left_alone() -> None:
    store, _ = _store_with_flow(fx.jwt(time.time() + 3600))
    foreign = fx.api_call(fx.jwt(time.time() + 5, iss="https://other-idp.test"))
    endpoint = _TokenEndpoint()

    async def run():
        async with endpoint.client() as client:
            return await ensure_fresh_sso_bearer(store, foreign, client=client)

    assert asyncio.run(run()) is None and endpoint.requests == []


def test_invalid_grant_marks_the_flow_dead_and_is_not_retried() -> None:
    from dast.proxy.check_target_adapter import _entry_to_check_target
    expiring = fx.jwt(time.time() + 5)
    store, entry = _store_with_flow(expiring)
    endpoint = _TokenEndpoint(httpx.Response(400, json={"error": "invalid_grant",
                                                        "error_description": "Token is not active"}))

    async def run():
        async with endpoint.client() as client:
            first = await ensure_fresh_sso_bearer(store, entry, client=client)
            second = await ensure_fresh_sso_bearer(store, entry, client=client)
            return first, second

    first, second = asyncio.run(run())
    assert not first.ok and first.permanent and "invalid_grant" in first.reason
    assert not second.ok and second.permanent
    assert len(endpoint.requests) == 1
    (flow,) = store.sso_tracker.oidc_flows()
    assert flow.refresh_dead and not flow.can_refresh
    # The probe keeps the captured token (nothing fresher exists) — never a made-up one.
    assert _auth(_entry_to_check_target(entry, store=store)) == f"Bearer {expiring}"


def test_transient_failure_backs_off() -> None:
    store, entry = _store_with_flow(fx.jwt(time.time() + 5))
    endpoint = _TokenEndpoint(httpx.Response(503, text="upstream down"))

    async def run():
        async with endpoint.client() as client:
            first = await ensure_fresh_sso_bearer(store, entry, client=client)
            second = await ensure_fresh_sso_bearer(store, entry, client=client)
            return first, second

    first, second = asyncio.run(run())
    assert not first.ok and not first.permanent
    assert "backing off" in second.reason and len(endpoint.requests) == 1
    (flow,) = store.sso_tracker.oidc_flows()
    assert not flow.refresh_dead and flow.retry_after > time.time()


def test_unreachable_token_endpoint_is_transient() -> None:
    store, entry = _store_with_flow(fx.jwt(time.time() + 5))

    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(refuse)) as client:
            return await ensure_fresh_sso_bearer(store, entry, client=client)

    outcome = asyncio.run(run())
    assert not outcome.ok and not outcome.permanent and "unreachable" in outcome.reason


def test_concurrent_workers_send_one_grant() -> None:
    """Rotating refresh tokens are single-use: two grants would burn the token family."""
    store, entry = _store_with_flow(fx.jwt(time.time() + 5))
    requests: List[httpx.Request] = []

    async def slow_endpoint(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        await asyncio.sleep(0.02)  # keep the grant in flight while the others arrive
        return _ok(fx.jwt(time.time() + 600), refresh="rt-rotated")

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(slow_endpoint)) as client:
            return await asyncio.gather(*[ensure_fresh_sso_bearer(store, entry, client=client)
                                          for _ in range(4)])

    outcomes = asyncio.run(run())
    assert all(o is not None and o.ok for o in outcomes)
    assert sum(1 for o in outcomes if o.refreshed) == 1
    assert len(requests) == 1


def test_opaque_access_token_refreshes_from_expires_in() -> None:
    from dast.proxy.check_target_adapter import _entry_to_check_target
    store, entry = _store_with_flow("opaque-access-0001", expires_in=300)
    (flow,) = store.sso_tracker.oidc_flows()
    flow.access_exp = time.time() + 3  # inside the margin
    endpoint = _TokenEndpoint(_ok("opaque-access-0002", expires_in=300))

    async def run():
        async with endpoint.client() as client:
            return await ensure_fresh_sso_bearer(store, entry, client=client)

    assert asyncio.run(run()).refreshed
    assert _auth(_entry_to_check_target(entry, store=store)) == "Bearer opaque-access-0002"
    assert replacement_bearer(store, "Bearer opaque-access-0002") is None


def test_no_refresh_token_means_no_grant() -> None:
    from dast.session.sso_tracker import SsoTracker
    tracker = SsoTracker()
    tracker.observe(fx.oidc_code_exchange(fx.jwt(time.time() + 5), refresh_token=""))
    (flow,) = tracker.oidc_flows()
    outcome = asyncio.run(refresh_flow(flow))
    assert not outcome.ok and "no refresh_token" in outcome.reason


def test_refresh_logs_never_carry_token_values(monkeypatch) -> None:
    calls: List[str] = []

    class _Recorder:
        def __getattr__(self, level):
            def log(message, **kwargs):
                calls.append(message + " " + json.dumps(kwargs, default=str))
            return log

    from dast.session import sso_keepalive, sso_tracker
    for module in (oidc_refresh, sso_keepalive, sso_tracker):
        monkeypatch.setattr(module, "logger", _Recorder())
    store, entry = _store_with_flow(fx.jwt(time.time() + 5))
    fresh = fx.jwt(time.time() + 600, jti="fresh")
    endpoint = _TokenEndpoint(_ok(fresh, refresh="rt-rotated-secret-value"),
                              httpx.Response(400, json={"error": "invalid_grant"}))

    async def run():
        async with endpoint.client() as client:
            await ensure_fresh_sso_bearer(store, entry, client=client)
            (flow,) = store.sso_tracker.oidc_flows()
            flow.access_exp = time.time()  # force a second grant
            await refresh_flow(flow, client=client)

    asyncio.run(run())
    logged = "\n".join(calls)
    assert "OIDC access token refreshed" in logged and "re-login required" in logged
    for secret in (fx.REFRESH_TOKEN, "rt-rotated-secret-value", fresh, fx.CLIENT_SECRET):
        assert secret not in logged
