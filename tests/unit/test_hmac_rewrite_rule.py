"""HMAC rewrite-rule signing keys must never be echoed back by the settings or
project-load API responses (they are masked, like GET /api/settings/match-replace)."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from dast.proxy import proxy_settings as ps_mod
from dast.proxy.api.settings_routes import make_router
from dast.proxy.proxy_settings import HMAC_KEY_MASK, ProxySettings

HMAC_KEY = "s3cr3t-signing-key-value"


@pytest.fixture(autouse=True)
def _no_disk(monkeypatch):
    """Never touch the developer's real ~/.dast-ai/ (same as test_rewrite_rules)."""
    monkeypatch.setattr(ProxySettings, "_load", lambda self: None)
    monkeypatch.setattr(ProxySettings, "_save", lambda self: None)


def _ps_with_hmac_rule() -> ProxySettings:
    ps = ProxySettings()
    ps.add_match_replace({"type": "hmac", "scope": "request", "match": "X-Signature",
                          "replace": "{body}", "hmac_key": HMAC_KEY})
    return ps


def _client(ps) -> TestClient:
    ctx = SimpleNamespace(settings=ps, scan_queue_state=None,
                          mcp_last_heartbeat=[0.0], _scan_cfg={})
    app = FastAPI()
    app.include_router(make_router(ctx))
    return TestClient(app)


def test_get_settings_masks_hmac_key() -> None:
    ps = _ps_with_hmac_rule()
    r = _client(ps).get("/api/settings")
    assert r.status_code == 200
    assert r.json()["match_replace"][0]["hmac_key"] == HMAC_KEY_MASK
    assert HMAC_KEY not in r.text
    # The masking is on the view only — the stored rule still has the real key.
    assert ps.get_match_replace()[0]["hmac_key"] == HMAC_KEY


def test_load_project_response_masks_hmac_key(tmp_path, monkeypatch) -> None:
    # load_project only replaces scope_rules (not match_replace), so the in-memory
    # hmac rule survives the load and must still be masked in the load response.
    monkeypatch.setattr(ps_mod, "_PROJECTS_DIR", tmp_path)
    (tmp_path / "p1.json").write_text(json.dumps({"id": "p1", "name": "p1", "scope_rules": []}))
    ps = _ps_with_hmac_rule()
    r = _client(ps).post("/api/projects/p1/load")
    assert r.status_code == 200
    assert r.json()["match_replace"][0]["hmac_key"] == HMAC_KEY_MASK
    assert HMAC_KEY not in r.text
