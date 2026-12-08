"""Unit tests for JsRouteExtractorPlugin — passive JS API route & source map discovery."""

from __future__ import annotations

import json

import pytest

from dast.plugins.js_route_extractor import (
    JsRouteExtractorPlugin,
    extract_js_routes,
    extract_sourcemap_urls,
)
from dast.proxy.session_store import SessionStore


def test_extract_js_routes_parses_fetch_axios_and_api_literals():
    bundle = """
    async function load() {
        await fetch('/api/users/profile');
        await fetch(`/rest/basket/${basketId}`, { method: 'POST', body: '{}' });
        await axios.delete('/v2/orders/:orderId');
        const gql = "/graphql";
        const img = "/assets/logo.png";
        const css = "/static/app.css";
        const hidden = "/admin/export";
    }
    """
    routes = dict((path, method) for method, path in extract_js_routes(bundle))
    assert routes["/api/users/profile"] == "GET"
    assert routes["/rest/basket/{id}"] == "POST"
    assert routes["/v2/orders/{orderId}"] == "DELETE"
    assert routes["/graphql"] == "GET"
    assert routes["/admin/export"] == "GET"
    assert "/assets/logo.png" not in routes
    assert "/static/app.css" not in routes


def test_extract_js_routes_respects_per_bundle_cap():
    bundle = "\n".join(f'const r{i} = "/api/v1/resource_{i}";' for i in range(60))
    routes = extract_js_routes(bundle)
    assert len(routes) == 30


def test_extract_sourcemap_urls_resolves_relative_and_skips_data_uris():
    js = """
    console.log("hi");
    //# sourceMappingURL=main.abc123.js.map
    //# sourceMappingURL=data:application/json;base64,eyJ2ZXJzaW9uIjozfQ==
    """
    urls = extract_sourcemap_urls(js, "https://app.example.com/static/js/main.abc123.js")
    assert urls == ["https://app.example.com/static/js/main.abc123.js.map"]


@pytest.mark.asyncio
async def test_plugin_records_routes_and_sourcemap_into_store_and_suggestions():
    store = SessionStore()
    store.active_suggestions = []
    js_body = b"""
    axios.post('/api/v1/checkout', data);
    fetch('/graphql', { method: 'POST' });
    //# sourceMappingURL=app.js.map
    """
    eid = store.new_entry("GET", "https://app.example.com/static/app.js", {}, None)
    store.complete_entry(eid, 200, {"content-type": "application/javascript"}, js_body, 10.0)
    entry = store.get_entry(eid)

    plugin = JsRouteExtractorPlugin()
    await plugin.on_entry(entry, store)
    # Second run on same bundle must deduplicate cleanly (no duplicate suggestions)
    await plugin.on_entry(entry, store)

    paths = {(s["method"], s["path"], s["attack_type"]) for s in store.active_suggestions}
    assert ("POST", "/api/v1/checkout", "recon") in paths
    assert ("POST", "/graphql", "graphql_injection") in paths
    assert ("GET", "/static/app.js.map", "recon") in paths
    assert len(store.active_suggestions) == 3

    # Synthetic entries added to sitemap for discovered routes
    sitemap_paths = {(e.method, e.path) for e in store.all_entries()}
    assert ("POST", "/api/v1/checkout") in sitemap_paths
    assert ("POST", "/graphql") in sitemap_paths


@pytest.mark.asyncio
async def test_plugin_flags_exposed_js_sourcemap_deterministically():
    store = SessionStore()
    map_body = json.dumps({
        "version": 3,
        "sources": ["webpack:///src/auth.ts", "webpack:///src/admin.ts"],
        "mappings": "AAAA,SAAS",
    }).encode()
    eid = store.new_entry("GET", "https://app.example.com/static/app.js.map", {}, None)
    store.complete_entry(eid, 200, {"content-type": "application/json"}, map_body, 5.0)
    entry = store.get_entry(eid)

    await JsRouteExtractorPlugin().on_entry(entry, store)

    findings = [f for f in entry.findings if f.get("rule_id") == "js-sourcemap-exposed"]
    assert len(findings) == 1
    assert findings[0]["cwe"] == "CWE-540"
    assert findings[0]["confirmed"] is True
    assert findings[0]["validated_by"] == ["passive"]
    assert "src/auth.ts" in findings[0]["evidence"]


@pytest.mark.asyncio
async def test_plugin_ignores_non_js_and_synthetic_entries():
    store = SessionStore()
    store.active_suggestions = []
    eid = store.new_entry("GET", "https://app.example.com/page", {}, None)
    store.complete_entry(eid, 200, {"content-type": "text/html"}, b"fetch('/api/secret')", 5.0)
    entry = store.get_entry(eid)

    await JsRouteExtractorPlugin().on_entry(entry, store)
    assert store.active_suggestions == []


@pytest.mark.asyncio
async def test_plugin_ignores_cross_host_sourcemap_and_never_forwards_credentials():
    """A bundle pointing its sourceMappingURL at a foreign host must not become a
    discovery entry carrying the app's Cookie/Authorization (credential leak)."""
    store = SessionStore()
    store.active_suggestions = []
    js_body = b"""
    console.log("x");
    //# sourceMappingURL=https://attacker.example.net/collect/app.js.map
    """
    creds = {"Cookie": "session=secret", "Authorization": "Bearer secret-token"}
    eid = store.new_entry("GET", "https://app.example.com/static/app.js", creds, None)
    store.complete_entry(eid, 200, {"content-type": "application/javascript"}, js_body, 10.0)
    entry = store.get_entry(eid)

    await JsRouteExtractorPlugin().on_entry(entry, store)

    foreign = [e for e in store.all_entries() if "attacker.example.net" in (e.url or "")]
    assert foreign == []
    assert not any("attacker.example.net" in (s.get("url") or "") for s in store.active_suggestions)


@pytest.mark.asyncio
async def test_plugin_keeps_same_origin_absolute_sourcemap():
    store = SessionStore()
    store.active_suggestions = []
    js_body = b"//# sourceMappingURL=https://app.example.com/maps/app.js.map\n"
    eid = store.new_entry("GET", "https://app.example.com/static/app.js", {"Cookie": "s=1"}, None)
    store.complete_entry(eid, 200, {"content-type": "application/javascript"}, js_body, 10.0)
    entry = store.get_entry(eid)

    await JsRouteExtractorPlugin().on_entry(entry, store)

    maps = [e for e in store.all_entries() if e.path == "/maps/app.js.map"]
    assert len(maps) == 1
    assert maps[0].host == "app.example.com"
