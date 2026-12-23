"""/api/entries/{id} alias (form-upload engagement, history API consistency).

The list endpoint is /api/entries (plural) but the detail endpoint was only
/api/entry/{id} (singular); the consistent plural path 404'd. The alias makes
/api/entries/{id} resolve to the same entry.
"""

from __future__ import annotations

import asyncio

import pytest
from fastapi.testclient import TestClient

from dast.proxy.dashboard_server import build_app
from dast.proxy.session_store import SessionStore


@pytest.fixture
def client():
    store = SessionStore()
    app = build_app(store=store, scan_queue=asyncio.Queue())
    with TestClient(app, base_url="http://127.0.0.1") as c:
        c._store = store
        yield c


def test_plural_detail_path_resolves_same_entry(client):
    entry_id = client._store.new_entry("GET", "https://example.com/page", {}, None)
    singular = client.get(f"/api/entry/{entry_id}")
    plural = client.get(f"/api/entries/{entry_id}")
    assert singular.status_code == 200
    assert plural.status_code == 200
    assert plural.json()["url"] == singular.json()["url"] == "https://example.com/page"


def test_plural_detail_unknown_is_404(client):
    assert client.get("/api/entries/does-not-exist").status_code == 404
