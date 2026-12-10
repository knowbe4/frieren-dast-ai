"""Recon suggestions: discovery hits and hidden params become deduplicated, neutral suggestions."""

from unittest.mock import patch

from dast.proxy.session_store import SessionStore
from dast.proxy.suggestions import record_discovery_hit, record_param_hit


def _store() -> SessionStore:
    store = SessionStore()
    store.active_suggestions = []
    return store


def test_discovery_hit_adds_entry_and_single_recon_suggestion():
    store = _store()
    hit = {"url": "https://app.test/backup/", "path": "/backup/", "status": 200, "kind": "dir"}
    with patch("dast.proxy.plugin_manager.log_event"):
        record_discovery_hit(store, hit, headers={})
        record_discovery_hit(store, hit, headers={})
    assert len(store.all_entries()) == 1
    assert [s["attack_type"] for s in store.active_suggestions] == ["recon"]
    assert store.active_suggestions[0]["source"] == "content-discovery"


def test_param_hits_dedup_per_parameter():
    store = _store()
    base = {"url": "https://app.test/search", "method": "GET", "location": "query", "reason": "reflected"}
    with patch("dast.proxy.plugin_manager.log_event"):
        record_param_hit(store, {**base, "parameter": "debug"})
        record_param_hit(store, {**base, "parameter": "debug"})
        record_param_hit(store, {**base, "parameter": "admin"})
    assert sorted(s["parameter"] for s in store.active_suggestions) == ["admin", "debug"]
    assert all(s["attack_type"] == "recon" for s in store.active_suggestions)


def test_discovery_entry_keeps_the_port_like_proxied_traffic():
    """Proxied entries carry host:port (SessionStore.new_entry). A discovered
    route on a non-default port must land under the same sitemap host and
    dedupe against the real request for the same path."""
    store = _store()
    hit = {"url": "http://127.0.0.1:3000/rest/user/whoami", "path": "/rest/user/whoami",
           "method": "GET", "status": 0, "kind": "js-route"}
    with patch("dast.proxy.plugin_manager.log_event"):
        record_discovery_hit(store, hit, headers={})
    (entry,) = store.all_entries()
    assert entry.host == "127.0.0.1:3000"
    assert store.active_suggestions[0]["host"] == "127.0.0.1"

    real = _store()
    assert real.new_entry("GET", "http://127.0.0.1:3000/rest/user/whoami", {}, None)
    before = len(real.all_entries())
    with patch("dast.proxy.plugin_manager.log_event"):
        record_discovery_hit(real, hit, headers={})
    assert len(real.all_entries()) == before
