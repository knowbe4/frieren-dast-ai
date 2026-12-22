"""
Unit tests for dast.proxy.dashboard_server — session/settings import validation,
settings apply logic, and the FastAPI app assembly (build_app + root route).
"""

from __future__ import annotations

import pytest

from dast.proxy.dashboard_server import (
    _apply_settings_data,
    _partition_session_entries,
    _validate_session_import,
    _validate_settings_import,
)
from dast.proxy.session_store import SessionStore


# ── _validate_session_import ────────────────────────────────────────────────

def _import_into_store(entries):
    """Filter entries the way the import route does, then load the survivors.
    Returns (store, rejected [(index, reason)])."""
    valid, rejected = _partition_session_entries(entries)
    store = SessionStore()
    store.load_from_session_data(valid, {})
    return store, rejected


class TestValidateSessionImport:
    def test_non_dict_rejected(self):
        assert _validate_session_import([1, 2, 3]) is not None

    def test_minimal_valid_session_accepted(self):
        assert _validate_session_import({"name": "my-session"}) is None

    def test_name_too_long_rejected(self):
        assert _validate_session_import({"name": "x" * 201}) is not None

    def test_name_wrong_type_rejected(self):
        assert _validate_session_import({"name": 123}) is not None

    def test_entries_not_a_list_rejected(self):
        assert _validate_session_import({"name": "s", "entries": "oops"}) is not None

    def test_too_many_entries_rejected(self):
        assert _validate_session_import({"name": "s", "entries": [{}] * 100_001}) is not None

    def test_valid_entries_accepted(self):
        data = {
            "name": "s",
            "entries": [{"id": "1-1", "method": "GET", "source": "proxy", "url": "https://example.com/"}],
        }
        assert _validate_session_import(data) is None
        store, rejected = _import_into_store(data["entries"])
        assert rejected == []
        assert [e.id for e in store.all_entries()] == ["1-1"]

    def test_entry_invalid_method_rejected(self):
        # Methods are checked by shape (an HTTP token), not against a list, so an
        # unknown verb such as TELEPORT is accepted; a non-token is not.
        store, rejected = _import_into_store([
            {"id": "1-1", "method": "TELEPORT", "url": "https://example.com/"},
            {"id": "1-2", "method": "TELE PORT", "url": "https://example.com/"},
        ])
        assert rejected == [(1, "invalid method")]
        assert [e.id for e in store.all_entries()] == ["1-1"]

    def test_entry_invalid_source_rejected(self):
        # Sources are checked by shape (a short lower-case label), not membership.
        store, rejected = _import_into_store([
            {"id": "1-1", "method": "GET", "source": "not-a-real-source", "url": "https://example.com/"},
            {"id": "1-2", "method": "GET", "source": "not a <source>", "url": "https://example.com/"},
        ])
        assert rejected == [(1, "invalid source")]
        assert [e.id for e in store.all_entries()] == ["1-1"]

    def test_entry_url_too_long_rejected(self):
        # The cap follows what the proxy can record (64 KiB request line).
        store, rejected = _import_into_store([
            {"id": "1-1", "method": "GET", "url": "https://example.com/" + "a" * 8200},
            {"id": "1-2", "method": "GET", "url": "https://example.com/" + "a" * 65_536},
        ])
        assert rejected == [(1, "invalid URL")]
        assert [e.id for e in store.all_entries()] == ["1-1"]

    def test_entry_url_wrong_type_rejected(self):
        store, rejected = _import_into_store([{"id": "1-1", "method": "GET", "url": 12345}])
        assert rejected == [(0, "invalid URL")]
        assert store.all_entries() == []

    @pytest.mark.parametrize("entry_id", [None, "", 7, "../sessions/x/load", "a b", "x" * 129])
    def test_entry_invalid_id_rejected(self, entry_id):
        # ids go into API paths (/api/entry/<id>, /api/replay/<id>) and DOM ids.
        store, rejected = _import_into_store([{"id": entry_id, "method": "GET", "url": "https://example.com/"}])
        assert rejected == [(0, "invalid id")]
        assert store.all_entries() == []

    def test_cookies_not_a_dict_rejected(self):
        assert _validate_session_import({"name": "s", "cookies": ["a", "b"]}) is not None

    def test_cookies_dict_accepted(self):
        assert _validate_session_import({"name": "s", "cookies": {"session": "abc"}}) is None

    def test_every_entry_is_validated_not_only_the_first_20(self):
        # Entry 20 has an invalid method; it used to sit beyond a first-20
        # validation window and reach the dashboard unchecked.
        entries = [{"id": f"1-{i}", "method": "GET", "url": "https://example.com/"} for i in range(20)]
        entries.append({"id": "1-20", "method": "<INVALID>", "url": "https://example.com/"})
        store, rejected = _import_into_store(entries)
        assert rejected == [(20, "invalid method")]
        assert "1-20" not in {e.id for e in store.all_entries()}
        assert len(store.all_entries()) == 20

    def test_late_entry_with_html_status_rejected(self):
        entries = [{"id": f"1-{i}", "method": "GET", "url": "https://example.com/", "status": 200}
                   for i in range(50)]
        entries.append({"id": "1-50", "method": "GET", "url": "https://example.com/",
                        "status": "<img src=x onerror=alert(1)>"})
        store, rejected = _import_into_store(entries)
        assert rejected == [(50, "invalid status")]
        assert "1-50" not in {e.id for e in store.all_entries()}
        assert all(isinstance(e.response_status, int) for e in store.all_entries())

    @pytest.mark.parametrize("field,value", [
        ("status", "200"),
        ("status", "<img src=x onerror=alert(1)>"),
        ("status", 200.5),
        ("status", True),
        ("status", [200]),
        ("duration_ms", "12"),
        ("duration_ms", {"x": 1}),
        ("duration_ms", True),
        ("duration_ms", float("nan")),
        ("duration_ms", float("inf")),
        ("ts", "yesterday"),
        ("ts", float("nan")),
        ("id", 7),
        ("id", {"__proto__": 1}),
        ("host", ["evil.test"]),
        ("path", 1),
        ("origin", {"x": 1}),
        ("content_type", 5),
        ("probe_payload", ["<svg onload=alert(1)>"]),
        ("method", ["GET"]),
        ("source", ["proxy"]),
    ])
    def test_entry_wrong_field_type_rejected(self, field, value):
        good = {"id": "1-0", "method": "GET", "url": "https://example.com/"}
        entry = {"id": "1-1", "method": "GET", "url": "https://example.com/", field: value}
        store, rejected = _import_into_store([good, entry])
        assert rejected == [(1, f"invalid {field}")]
        assert [e.id for e in store.all_entries()] == ["1-0"]

    def test_entry_with_well_typed_fields_accepted(self):
        entry = {
            "id": "1700000000000-1", "method": "GET", "url": "https://example.com/a?b=1",
            "host": "example.com", "path": "/a", "status": 200, "duration_ms": 12.5,
            "ts": 1700000000.25, "source": "proxy", "origin": None,
            "content_type": "text/html", "probe_payload": None,
        }
        assert _validate_session_import({"name": "s", "entries": [entry]}) is None
        assert _partition_session_entries([entry]) == ([entry], [])

    def test_entry_with_null_status_and_integer_duration_accepted(self):
        entry = {"id": "1-1", "method": "GET", "url": "https://example.com/", "status": None,
                 "duration_ms": 0, "ts": 1700000000}
        assert _validate_session_import({"name": "s", "entries": [entry]}) is None
        assert _partition_session_entries([entry]) == ([entry], [])

    @pytest.mark.parametrize("source", ["scan", "replay", "discovery", "probe-diff", "param-mining"])
    def test_sources_the_proxy_records_are_accepted(self, source):
        # The proxy itself records these sources (deterministic scan probes,
        # operator replays, content discovery, probe-diff pairs), so a session
        # exported after a scan must re-import.
        entry = {"id": "1-1", "method": "GET", "url": "https://example.com/", "source": source}
        assert _validate_session_import({"name": "s", "entries": [entry]}) is None
        assert _partition_session_entries([entry]) == ([entry], [])

    @pytest.mark.parametrize("method", ["TRACE", "TRACK", "PROPFIND", "M-SEARCH", "get"])
    def test_methods_frieren_records_are_accepted(self, method):
        entry = {"id": "1-1", "method": method, "url": "https://example.com/"}
        assert _partition_session_entries([entry]) == ([entry], [])

    def test_bad_entries_no_longer_fail_the_whole_file(self):
        entries = [{"id": "1-0", "method": "GET", "url": "https://example.com/"}, {"status": "x"}]
        assert _validate_session_import({"name": "s", "entries": entries}) is None


# ── _validate_settings_import ───────────────────────────────────────────────

class TestValidateSettingsImport:
    def test_non_dict_rejected(self):
        assert _validate_settings_import("nope") is not None

    def test_empty_dict_accepted(self):
        assert _validate_settings_import({}) is None

    def test_scope_rules_not_a_list_rejected(self):
        assert _validate_settings_import({"scope_rules": "oops"}) is not None

    def test_too_many_scope_rules_rejected(self):
        assert _validate_settings_import({"scope_rules": [{}] * 501}) is not None

    def test_valid_scope_rule_accepted(self):
        rule = {"protocol": "https", "kind": "include", "host": "example.com", "port": "", "file": ""}
        assert _validate_settings_import({"scope_rules": [rule]}) is None

    def test_scope_rule_invalid_protocol_rejected(self):
        rule = {"protocol": "ftp", "kind": "include"}
        assert _validate_settings_import({"scope_rules": [rule]}) is not None

    def test_scope_rule_invalid_kind_rejected(self):
        rule = {"protocol": "any", "kind": "sideways"}
        assert _validate_settings_import({"scope_rules": [rule]}) is not None

    def test_scope_rule_field_too_long_rejected(self):
        rule = {"protocol": "any", "kind": "include", "host": "x" * 501}
        assert _validate_settings_import({"scope_rules": [rule]}) is not None

    def test_bypass_domains_not_a_list_rejected(self):
        assert _validate_settings_import({"bypass_domains": "not-a-list"}) is not None

    def test_bypass_domains_too_many_rejected(self):
        assert _validate_settings_import({"bypass_domains": ["d.com"] * 1001}) is not None

    def test_bypass_domains_valid_accepted(self):
        assert _validate_settings_import({"bypass_domains": ["example.com", "other.com"]}) is None

    def test_bypass_domains_entry_too_long_rejected(self):
        assert _validate_settings_import({"bypass_domains": ["a" * 254]}) is not None

    def test_hidden_extensions_not_a_list_rejected(self):
        assert _validate_settings_import({"hidden_extensions": {}}) is not None

    def test_hidden_extensions_too_many_rejected(self):
        assert _validate_settings_import({"hidden_extensions": [".js"] * 201}) is not None

    def test_hidden_extensions_entry_too_long_rejected(self):
        assert _validate_settings_import({"hidden_extensions": ["." + "a" * 20]}) is not None

    def test_hidden_extensions_valid_accepted(self):
        assert _validate_settings_import({"hidden_extensions": [".js", ".css"]}) is None


# ── _apply_settings_data ─────────────────────────────────────────────────────

@pytest.fixture
def isolated_settings(tmp_path, monkeypatch):
    """A real ProxySettings instance with persistence redirected to a tmp file."""
    from dast.proxy import proxy_settings as ps_module

    monkeypatch.setattr(ps_module, "_SETTINGS_PATH", tmp_path / "proxy-settings.json")
    return ps_module.ProxySettings()


class TestApplySettingsData:
    def test_scope_rules_replaced_when_present(self, isolated_settings):
        _apply_settings_data(isolated_settings, {"scope_rules": [{"kind": "include", "host": "a.com"}]})
        assert isolated_settings.get_scope_rules() == [{"kind": "include", "host": "a.com"}]

    def test_scope_rules_untouched_when_absent(self, isolated_settings):
        isolated_settings._scope_rules = [{"kind": "include", "host": "existing.com"}]
        _apply_settings_data(isolated_settings, {})
        assert isolated_settings.get_scope_rules() == [{"kind": "include", "host": "existing.com"}]

    def test_bypass_domains_added_and_removed_to_match_import(self, isolated_settings):
        isolated_settings.add_bypass("stale.com")
        _apply_settings_data(isolated_settings, {"bypass_domains": ["fresh.com"]})
        snapshot = isolated_settings.to_dict()
        assert "fresh.com" in snapshot["bypass_domains"]
        assert "stale.com" not in snapshot["bypass_domains"]

    def test_hidden_extensions_added_and_removed_to_match_import(self, isolated_settings):
        isolated_settings.add_hidden_ext(".stale")
        _apply_settings_data(isolated_settings, {"hidden_extensions": [".fresh"]})
        snapshot = isolated_settings.to_dict()
        assert ".fresh" in snapshot["hidden_extensions"]
        assert ".stale" not in snapshot["hidden_extensions"]


# ── build_app ────────────────────────────────────────────────────────────────

def test_build_app_returns_fastapi_app_and_serves_ui(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from dast.proxy.dashboard_server import build_app
    from dast.proxy.session_store import SessionStore
    import asyncio

    monkeypatch.setattr("dast.proxy.api.status_routes.prefetch_ai_status", _noop_prefetch)

    store = SessionStore()
    app = build_app(store=store, scan_queue=asyncio.Queue())

    with TestClient(app, base_url="http://127.0.0.1") as client:
        resp = client.get("/")
        assert resp.status_code == 200
        assert "<!DOCTYPE html>" in resp.text or "<html" in resp.text.lower()


async def _noop_prefetch(ctx):
    return None


def test_status_reports_the_real_proxy_listener(monkeypatch):
    """The onboarding dialog and the Settings tab read the proxy address from
    /api/status; it must be the listener's, not the 8080 default."""
    from fastapi.testclient import TestClient
    from dast.ai import bedrock_client
    from dast.proxy.dashboard_server import build_app
    from dast.proxy.session_store import SessionStore
    import asyncio

    monkeypatch.setattr("dast.proxy.api.status_routes.prefetch_ai_status", _noop_prefetch)
    monkeypatch.setattr(bedrock_client, "get_active_provider", lambda: "anthropic")
    app = build_app(store=SessionStore(), scan_queue=asyncio.Queue(),
                    proxy_port=18555, proxy_host="127.0.0.2")

    with TestClient(app, base_url="http://127.0.0.1") as client:
        status = client.get("/api/status").json()
    assert (status["proxy_host"], status["proxy_port"]) == ("127.0.0.2", 18555)
