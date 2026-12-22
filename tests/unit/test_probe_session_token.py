"""An app that logs in by token, served on a port: the captured token must reach the
access-control probes, and only on the host it was captured for."""

from __future__ import annotations

from types import SimpleNamespace

import httpx
import pytest

from dast.ai.copilot import CopilotSession
from dast.proxy.session_store import SessionStore
from dast.tools.authz_diff_tools import _authz_differential_probe
from dast.tools.idor_tools import _idor_probe

BASE = "http://127.0.0.1:3000"
TOKEN = "captured-token"


class _TokenApp:
    """Answers 200 only to the captured token, as a token-login API does."""

    def __init__(self) -> None:
        self.sent = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc):
        return False

    async def request(self, method, url, headers=None, content=None):
        self.sent.append((method, url, dict(headers or {})))
        ok = (headers or {}).get("Authorization") == f"Bearer {TOKEN}"
        return SimpleNamespace(status_code=200 if ok else 401, text="victim-item marker-1" if ok else "no")


@pytest.fixture
def app(monkeypatch):
    client = _TokenApp()
    monkeypatch.setattr(httpx, "AsyncClient", lambda **_kw: client)
    return client


@pytest.fixture
def ctx():
    store = SessionStore()
    entry = store.get_entry(store.new_entry(
        "GET", f"{BASE}/rest/basket/31", {"Authorization": f"Bearer {TOKEN}"}, None))
    entry.response_status = 200
    return SimpleNamespace(is_in_scope=lambda _u: True, proxy_url="http://127.0.0.1:8080", store=store,
                           read_only=False, source_label="copilot", browser=None,
                           _session=CopilotSession("s-token"))


def test_token_of_an_app_on_a_port_is_found_by_hostname(ctx):
    session = ctx._session
    session._capture_bearer_tokens(ctx.store, "127.0.0.1")
    assert session._select_bearer("127.0.0.1", "/rest/basket/1")["token"] == TOKEN


@pytest.mark.asyncio
async def test_authz_probe_uses_the_captured_token(app, ctx):
    out = await _authz_differential_probe(ctx, {
        "control_url": f"{BASE}/rest/basket/31", "target_url": f"{BASE}/rest/basket/1",
        "victim_marker": "victim-item", "record": False})
    assert [s["status"] for s in out["steps"]] == [200, 200]
    assert out["confirmed"] is True


@pytest.mark.asyncio
async def test_authz_probe_keeps_the_token_from_other_hosts_and_from_the_victim(app, ctx):
    await _authz_differential_probe(ctx, {
        "control_url": "http://other.test/own", "target_url": f"{BASE}/rest/basket/1",
        "victim_readback_url": f"{BASE}/rest/basket/1", "victim_cookie": "sid=victim", "record": False})
    by_url = {(url, "cookie" in headers): headers for _m, url, headers in app.sent}
    assert "Authorization" not in by_url[("http://other.test/own", False)]
    assert by_url[(f"{BASE}/rest/basket/1", False)]["Authorization"] == f"Bearer {TOKEN}"
    assert "Authorization" not in by_url[(f"{BASE}/rest/basket/1", True)]


@pytest.mark.asyncio
async def test_idor_probe_uses_the_captured_token(app, ctx):
    out = await _idor_probe(ctx, {
        "write_url": f"{BASE}/rest/note/9", "read_url": f"{BASE}/rest/note/9",
        "marker": "marker-1", "write_body": '{"v": "marker-1"}', "record": False})
    assert out["confirmed"] is True
    assert all(h.get("Authorization") == f"Bearer {TOKEN}" for _m, _u, h in app.sent)
