"""POST /api/named-sessions — register a multi-account session without a browser."""

import asyncio

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def client_store(monkeypatch):
    from dast.proxy.dashboard_server import build_app
    from dast.proxy.session_store import SessionStore

    async def _noop(ctx):
        return None

    monkeypatch.setattr("dast.proxy.api.status_routes.prefetch_ai_status", _noop)
    store = SessionStore()
    app = build_app(store=store, scan_queue=asyncio.Queue())
    with TestClient(app, base_url="http://127.0.0.1") as client:
        yield client, store


def test_cookie_map_and_headers(client_store) -> None:
    client, store = client_store
    r = client.post("/api/named-sessions", json={
        "name": "user_b", "role": "member", "domain": "app.test",
        "cookies": {"sid": "B-SESSION"}, "auth_headers": {"Authorization": "Bearer bbb"}})
    assert r.status_code == 200, r.text
    (s,) = store.get_named_sessions()
    assert s.cookies["sid"]["value"] == "B-SESSION" and s.cookies["sid"]["domain"] == "app.test"
    assert s.auth_headers == {"Authorization": "Bearer bbb"}
    assert [x["name"] for x in client.get("/api/named-sessions").json()] == ["user_b"]


def test_playwright_cookie_list(client_store) -> None:
    client, store = client_store
    r = client.post("/api/named-sessions", json={
        "name": "admin", "role": "admin",
        "cookies": [{"name": "sid", "value": "A", "domain": ".app.test", "httpOnly": True}]})
    assert r.status_code == 200, r.text
    assert store.get_named_sessions()[0].cookies["sid"]["httpOnly"] is True


@pytest.mark.parametrize("body,code,msg", [
    ({"role": "x", "cookies": {"a": "b"}, "domain": "d"}, 400, "name required"),
    ({"name": "n", "cookies": {"a": "b"}}, 400, "domain required"),
    ({"name": "n", "cookies": [{"name": "a", "value": "b"}]}, 400, "needs a domain"),
    ({"name": "n"}, 400, "cookies and/or auth_headers"),
    ({"name": "n", "auth_headers": {"A": 1}}, 400, "auth_headers"),
    ({"name": "n", "cookies": "sid=1"}, 400, "cookies must be"),
    ({"name": "n", "cookie": {"a": "b"}}, 400, "unexpected field"),
])
def test_validation(client_store, body, code, msg) -> None:
    client, store = client_store
    r = client.post("/api/named-sessions", json=body)
    assert r.status_code == code and msg in r.json()["error"]
    assert store.get_named_sessions() == []


def test_no_silent_overwrite(client_store) -> None:
    client, store = client_store
    body = {"name": "u", "auth_headers": {"Authorization": "Bearer 1"}}
    assert client.post("/api/named-sessions", json=body).status_code == 200
    assert client.post("/api/named-sessions", json=body).status_code == 409
    body2 = {**body, "auth_headers": {"Authorization": "Bearer 2"}, "replace": True}
    assert client.post("/api/named-sessions", json=body2).status_code == 200
    assert store.get_named_sessions()[0].auth_headers["Authorization"] == "Bearer 2"


def test_reaches_check_target(client_store) -> None:
    from dast.proxy.check_target_adapter import _entry_to_check_target
    client, store = client_store
    client.post("/api/named-sessions", json={"name": "user_b", "domain": "app.test",
                                             "cookies": {"sid": "B"}})
    eid = store.new_entry("GET", "http://app.test/api/basket/1", {"cookie": "sid=A"}, None)
    store.complete_entry(eid, 200, {"content-type": "application/json"}, b"{}", 1.0)
    target = _entry_to_check_target(store.get_entry(eid), store=store)
    assert [s.name for s in target.named_sessions] == ["user_b"]
