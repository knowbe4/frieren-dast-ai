"""
Unit tests for SessionStore — entry lifecycle, cookie jar,
deduplication, body_preview, noise filtering.
"""

from __future__ import annotations

import time

import pytest

from dast.proxy.session_store import SessionStore, ProxyEntry


def _make_store() -> SessionStore:
    store = SessionStore()
    return store


# ── new_entry ──────────────────────────────────────────────────────────────

class TestNewEntry:
    def test_creates_entry_and_returns_id(self):
        store = _make_store()
        eid = store.new_entry("GET", "https://example.com/page", {}, None)
        assert eid is not None
        entry = store.get_entry(eid)
        assert entry is not None
        assert entry.method == "GET"
        assert entry.url == "https://example.com/page"

    def test_filters_noise_domain(self):
        store = _make_store()
        eid = store.new_entry("GET", "https://www.google-analytics.com/collect", {}, None)
        assert eid is None

    def test_filters_noise_extension(self):
        store = _make_store()
        eid = store.new_entry("GET", "https://example.com/app.css", {}, None)
        assert eid is None

    def test_source_scanner_not_overridden_by_browse_session(self):
        store = _make_store()
        store.active_browse_session_id = "sess-1"
        eid = store.new_entry("GET", "https://example.com/api", {}, None, source="agent")
        entry = store.get_entry(eid)
        assert entry.source == "agent"

    def test_source_browse_when_browse_session_active(self):
        store = _make_store()
        store.active_browse_session_id = "sess-1"
        eid = store.new_entry("GET", "https://example.com/page", {}, None, source="proxy")
        entry = store.get_entry(eid)
        assert entry.source == "browse"
        assert entry.browse_session_id == "sess-1"

    # ── P4: dual-label — origin recorded ALONGSIDE source, scope tag unchanged ──
    def test_origin_defaults_to_none(self):
        store = _make_store()
        eid = store.new_entry("GET", "https://example.com/page", {}, None)
        assert store.get_entry(eid).origin is None

    def test_out_of_scope_entry_records_origin_without_changing_source(self):
        """An out-of-scope tool request (x-dast-source present) keeps the authoritative
        source='out-of-scope' scope tag while attributing the request via origin."""
        store = _make_store()
        eid = store.new_entry(
            "PUT", "https://bucket.s3.amazonaws.com/obj", {}, b"data",
            source="out-of-scope", origin="copilot",
        )
        entry = store.get_entry(eid)
        assert entry.source == "out-of-scope"   # scope signal unchanged
        assert entry.origin == "copilot"        # attribution preserved
        d = entry.to_dict()
        assert d["source"] == "out-of-scope" and d["origin"] == "copilot"

    def test_out_of_scope_with_origin_still_excluded_from_in_scope(self):
        """Recording origin must NOT regress the out-of-scope deny: an out-of-scope
        entry (even one attributed to a tool) stays out of in_scope_entries()."""
        store = _make_store()
        store.new_entry("GET", "https://example.com/in", {}, None)
        store.new_entry(
            "PUT", "https://bucket.s3.amazonaws.com/obj", {}, b"data",
            source="out-of-scope", origin="copilot",
        )
        urls = [e.url for e in store.in_scope_entries()]
        assert "https://example.com/in" in urls
        assert all("s3.amazonaws.com" not in u for u in urls)


# ── complete_entry ─────────────────────────────────────────────────────────

class TestCompleteEntry:
    def test_updates_status_and_headers(self):
        store = _make_store()
        eid = store.new_entry("GET", "https://example.com/", {}, None)
        store.complete_entry(eid, 200, {"content-type": "text/html"}, b"<html/>", 42.0)
        entry = store.get_entry(eid)
        assert entry.response_status == 200
        assert entry.duration_ms == 42.0
        assert entry.content_type == "text/html"

    def test_ignores_unknown_entry_id(self):
        store = _make_store()
        store.complete_entry("nonexistent", 200, {}, b"", 1.0)  # must not raise


# ── body_preview in to_dict ────────────────────────────────────────────────

class TestBodyPreview:
    def test_body_preview_truncated_to_120(self):
        store = _make_store()
        long_body = b"x" * 300
        eid = store.new_entry("POST", "https://example.com/api", {}, long_body)
        entry = store.get_entry(eid)
        d = entry.to_dict()
        assert d["body_preview"] is not None
        assert len(d["body_preview"]) == 120

    def test_body_preview_none_when_no_body(self):
        store = _make_store()
        eid = store.new_entry("GET", "https://example.com/", {}, None)
        d = store.get_entry(eid).to_dict()
        assert d["body_preview"] is None

    def test_body_preview_short_body_in_full(self):
        store = _make_store()
        eid = store.new_entry("POST", "https://example.com/", {}, b'{"key":"val"}')
        d = store.get_entry(eid).to_dict()
        assert d["body_preview"] == '{"key":"val"}'


# ── add_finding / deduplication ────────────────────────────────────────────

class TestAddFinding:
    def test_finding_stored(self):
        store = _make_store()
        eid = store.new_entry("GET", "https://example.com/api", {}, None)
        store.add_finding(eid, {"title": "XSS", "attack_type": "xss", "confirmed": True}, "vulnerable")
        entry = store.get_entry(eid)
        assert entry.scan_result == "vulnerable"
        assert len(entry.findings) == 1
        assert entry.findings[0]["title"] == "XSS"

    def test_duplicate_finding_ignored(self):
        store = _make_store()
        eid = store.new_entry("GET", "https://example.com/api", {}, None)
        f = {"title": "XSS", "attack_type": "xss"}
        store.add_finding(eid, f, "vulnerable")
        store.add_finding(eid, f, "vulnerable")
        assert len(store.get_entry(eid).findings) == 1

    def test_different_attack_types_not_deduplicated(self):
        store = _make_store()
        eid = store.new_entry("GET", "https://example.com/api", {}, None)
        store.add_finding(eid, {"title": "XSS", "attack_type": "xss"}, "vulnerable")
        store.add_finding(eid, {"title": "XSS", "attack_type": "sqli"}, "vulnerable")
        assert len(store.get_entry(eid).findings) == 2


# ── record_manual_finding (copilot / MCP path) ─────────────────────────────

class TestRecordManualFinding:
    def test_links_to_existing_entry_for_url(self):
        store = _make_store()
        eid = store.new_entry("POST", "https://example.com/graphql", {}, None)
        returned = store.record_manual_finding(
            {"title": "BAC", "attack_type": "broken-access-control", "confirmed": True},
            "https://example.com/graphql", "POST",
        )
        # Attached to the request already in history, not a new synthetic entry.
        assert returned == eid
        entry = store.get_entry(eid)
        assert entry.scan_result == "vulnerable"
        assert entry.findings[0]["title"] == "BAC"

    def test_creates_synthetic_entry_when_no_match(self):
        store = _make_store()
        returned = store.record_manual_finding(
            {"title": "SSRF", "attack_type": "ssrf"},
            "https://never-proxied.example.com/api", "GET",
        )
        assert returned is not None
        entry = store.get_entry(returned)
        assert entry is not None
        assert entry.source == "copilot"
        assert entry.url == "https://never-proxied.example.com/api"
        assert entry.findings[0]["title"] == "SSRF"

    def test_missing_url_returns_none(self):
        store = _make_store()
        assert store.record_manual_finding({"title": "x"}, "", "GET") is None

    def test_links_to_explicit_evidence_entry_ids(self):
        store = _make_store()
        e1 = store.new_entry("POST", "https://example.com/persona/graphql", {},
                             b'{"query":"mutation{createPersonaAsset}"}')
        e2 = store.new_entry("PUT", "https://example.com/upload/1", {}, b"bytes")
        returned = store.record_manual_finding(
            {"title": "Consent not revalidated", "confirmed": True,
             "evidence_entry_ids": [e1, e2]},
            "https://example.com/persona/graphql", "GET",
        )
        # Primary = first evidence id, NOT a fabricated synthetic entry.
        assert returned == e1
        assert not returned.startswith("copilot-")
        entry = store.get_entry(e1)
        assert entry.findings[0]["evidence_entry_ids"] == [e1, e2]
        assert not entry.findings[0].get("evidence_synthetic")

    def test_fallback_prefers_real_post_over_empty_get(self):
        store = _make_store()
        # An empty GET stub recorded first, then a REAL POST with a body for the same url.
        empty = store.new_entry("GET", "https://example.com/persona/graphql", {}, None)
        real = store.new_entry("POST", "https://example.com/persona/graphql", {},
                               b'{"query":"mutation{createPersonaAsset}"}')
        # Caller records with the default GET method and NO evidence ids.
        returned = store.record_manual_finding(
            {"title": "GraphQL BOLA", "confirmed": True},
            "https://example.com/persona/graphql", "GET",
        )
        assert returned == real
        assert returned != empty

    def test_fallback_does_not_fabricate_when_real_match_exists(self):
        store = _make_store()
        # Only an empty GET (no body/response) exists for the url — still a REAL history row.
        existing = store.new_entry("GET", "https://example.com/api/thing", {}, None)
        returned = store.record_manual_finding(
            {"title": "Issue", "confirmed": True},
            "https://example.com/api/thing?x=1", "GET",  # same host+path, different query
        )
        # Reuses the real matching entry rather than fabricating a synthetic one.
        assert returned == existing
        assert not returned.startswith("copilot-")
        assert not store.get_entry(returned).findings[0].get("evidence_synthetic")

    def test_synthetic_last_resort_is_flagged(self):
        store = _make_store()
        returned = store.record_manual_finding(
            {"title": "SSRF", "confirmed": True},
            "https://never-proxied.example.com/api", "GET",
        )
        entry = store.get_entry(returned)
        assert entry.source == "copilot"
        assert entry.findings[0].get("evidence_synthetic") is True
        assert entry.findings[0].get("evidence_note")

    def test_steps_resolve_to_real_entry_ids(self):
        store = _make_store()
        write = store.new_entry("POST", "https://example.com/persona/graphql", {},
                                b'{"query":"mutation"}')
        read = store.new_entry("POST", "https://example.com/consent/graphql", {},
                               b'{"query":"query consent"}')
        finding = {
            "title": "Consent chain", "confirmed": True,
            "evidence_entry_ids": [write],
            "steps": [
                {"label": "write", "method": "POST",
                 "url": "https://example.com/persona/graphql"},
                {"label": "read", "method": "POST",
                 "url": "https://example.com/consent/graphql"},
            ],
        }
        store.record_manual_finding(finding, "https://example.com/persona/graphql", "POST")
        assert finding["steps"][0]["entry_id"] == write
        assert finding["steps"][1]["entry_id"] == read

    def test_step_supplied_entry_id_is_kept(self):
        store = _make_store()
        real = store.new_entry("POST", "https://example.com/g", {}, b"{}")
        finding = {
            "title": "x", "confirmed": True,
            "steps": [{"label": "s", "method": "POST",
                       "url": "https://example.com/g", "entry_id": real}],
        }
        store.record_manual_finding(finding, "https://example.com/g", "POST")
        assert finding["steps"][0]["entry_id"] == real


class TestResolveSentEntryId:
    def test_returns_new_matching_entry(self):
        store = _make_store()
        old = store.new_entry("POST", "https://example.com/g", {}, b"a")
        known = {old}
        new = store.new_entry("POST", "https://example.com/g", {}, b"b")
        resolved = store.resolve_sent_entry_id("https://example.com/g", "POST", known)
        assert resolved == new

    def test_returns_none_when_no_new_entry(self):
        store = _make_store()
        store.new_entry("GET", "https://example.com/g", {}, None)
        known = {e.id for e in store.entries_newest_first()}
        resolved = store.resolve_sent_entry_id("https://example.com/g", "GET", known)
        assert resolved is None


# ── cookie jar ────────────────────────────────────────────────────────────

class TestCookieJar:
    def test_cookies_ingested_on_complete(self):
        store = _make_store()
        eid = store.new_entry("GET", "https://example.com/", {}, None)
        store.complete_entry(
            eid, 200,
            {"content-type": "text/html", "set-cookie": "session=abc123; HttpOnly; Secure"},
            b"", 10.0,
        )
        cookies = store.get_cookies_for_host("example.com")
        names = {c["name"] for c in cookies}
        assert "session" in names

    def test_get_crawl_cookies_includes_shared_jar(self):
        store = _make_store()
        eid = store.new_entry("GET", "https://example.com/", {}, None)
        store.complete_entry(
            eid, 200,
            {"content-type": "text/html", "set-cookie": "session=abc123"},
            b"", 10.0,
        )
        names = {c["name"] for c in store.get_crawl_cookies()}
        assert "session" in names

    def test_get_crawl_cookies_includes_named_sessions(self):
        """
        The regression this guards: a user who logged in via a NAMED session has
        cookies isolated in named_sessions (invisible to get_all_cookies), so the
        crawler used to run unauthenticated. get_crawl_cookies must surface them.
        """
        store = _make_store()
        store.save_named_session_from_playwright(
            "user_a", "member",
            [{"name": "auth", "value": "tok", "domain": "example.com", "path": "/"}],
        )
        crawl_names = {c["name"] for c in store.get_crawl_cookies()}
        all_names = {c["name"] for c in store.get_all_cookies()}
        assert "auth" in crawl_names
        assert "auth" not in all_names, "named-session cookies must stay out of the shared jar"

    def test_get_crawl_cookies_named_session_wins_on_collision(self):
        store = _make_store()
        eid = store.new_entry("GET", "https://example.com/", {}, None)
        store.complete_entry(
            eid, 200, {"set-cookie": "auth=stale"}, b"", 10.0,
        )
        store.save_named_session_from_playwright(
            "user_a", "member",
            [{"name": "auth", "value": "fresh", "domain": "example.com", "path": "/"}],
        )
        by_name = {c["name"]: c["value"] for c in store.get_crawl_cookies()}
        assert by_name["auth"] == "fresh", "an explicit named login must win over the passive jar"

    def test_reset_cookies_clears_shared_jar_keeps_named(self):
        store = _make_store()
        eid = store.new_entry("GET", "https://example.com/", {}, None)
        store.complete_entry(eid, 200, {"set-cookie": "session=abc123"}, b"", 10.0)
        store.save_named_session_from_playwright(
            "user_a", "member",
            [{"name": "auth", "value": "tok", "domain": "example.com", "path": "/"}],
        )
        out = store.reset_cookies()
        assert out["ok"] is True and out["hosts_cleared"] == 1
        # Shared jar is gone...
        assert store.get_cookies_for_host("example.com") == []
        # ...but the named session survives (reset without a name keeps named jars).
        assert "user_a" in store.named_sessions
        assert out["named_cleared"] == []

    def test_reset_cookies_named_drops_that_session(self):
        store = _make_store()
        store.save_named_session_from_playwright(
            "user_a", "member",
            [{"name": "auth", "value": "tok", "domain": "example.com", "path": "/"}],
        )
        out = store.reset_cookies(named="user_a")
        assert out["named_cleared"] == ["user_a"]
        assert "user_a" not in store.named_sessions


# ── ProxyEntry.from_dict round-trip ───────────────────────────────────────

class TestFromDict:
    def test_round_trip(self):
        store = _make_store()
        eid = store.new_entry("POST", "https://example.com/api", {"content-type": "application/json"}, b'{"a":1}')
        store.complete_entry(eid, 201, {"content-type": "application/json"}, b'{"id":2}', 55.0)
        entry = store.get_entry(eid)
        d = entry.to_dict(include_bodies=True)
        restored = ProxyEntry.from_dict(d)
        assert restored.url == entry.url
        assert restored.method == entry.method
        assert restored.response_status == 201
        assert restored.request_body == b'{"a":1}'

    @staticmethod
    def _snapshot(**overrides) -> dict:
        d = {"id": "1-1", "method": "GET", "url": "https://example.com/a",
             "host": "example.com", "path": "/a", "status": 200,
             "duration_ms": 12.5, "ts": 1700000000.0}
        d.update(overrides)
        return d

    @pytest.mark.parametrize("value,expected", [
        (200, 200),
        (404.0, 404),
        ("302", 302),
        (None, None),
        ("<img src=x onerror=alert(1)>", None),
        (True, None),
        (200.5, None),
        ([200], None),
        ({"code": 200}, None),
    ])
    def test_status_coerced_to_int_or_none(self, value, expected):
        restored = ProxyEntry.from_dict(self._snapshot(status=value))
        assert restored.response_status == expected
        assert restored.response_status is None or type(restored.response_status) is int

    @pytest.mark.parametrize("value,expected", [
        (12.5, 12.5),
        (7, 7.0),
        ("40.5", 40.5),
        ("slow", 0.0),
        (None, 0.0),
        (True, 0.0),
        ({"ms": 1}, 0.0),
        (float("nan"), 0.0),
        (float("inf"), 0.0),
        (10 ** 400, 0.0),
    ])
    def test_duration_coerced_to_finite_float(self, value, expected):
        restored = ProxyEntry.from_dict(self._snapshot(duration_ms=value))
        assert type(restored.duration_ms) is float
        assert restored.duration_ms == expected

    def test_invalid_ts_falls_back_to_now(self):
        before = time.time()
        restored = ProxyEntry.from_dict(self._snapshot(ts="<b>yesterday</b>"))
        assert type(restored.ts) is float
        assert restored.ts >= before

    def test_valid_ts_kept(self):
        restored = ProxyEntry.from_dict(self._snapshot(ts=1700000000))
        assert restored.ts == 1700000000.0

    def test_non_string_display_fields_dropped(self):
        restored = ProxyEntry.from_dict(self._snapshot(
            host=["evil.test"], path={"p": 1}, content_type=5,
            probe_payload=["<svg onload=alert(1)>"], source={"x": 1},
        ))
        assert restored.host == ""
        assert restored.path == ""
        assert restored.content_type == ""
        assert restored.probe_payload is None
        assert restored.source == "proxy"

    def test_hostile_snapshot_still_serialises(self):
        # to_dict() used to raise (round() on a string duration), which broke
        # /api/entries for the whole history, not only the bad entry.
        restored = ProxyEntry.from_dict(self._snapshot(
            status="<img src=x onerror=alert(1)>", duration_ms="12", ts="x"))
        d = restored.to_dict()
        assert d["status"] is None
        assert d["duration_ms"] == 12.0


# ── all_entries / clear ────────────────────────────────────────────────────

class TestAllEntriesClear:
    def test_all_entries_returns_all(self):
        store = _make_store()
        store.new_entry("GET", "https://example.com/a", {}, None)
        store.new_entry("GET", "https://example.com/b", {}, None)
        assert len(store.all_entries()) == 2

    def test_clear_removes_all(self):
        store = _make_store()
        store.new_entry("GET", "https://example.com/a", {}, None)
        store.clear()
        assert store.all_entries() == []


def test_subdomain_cookies_not_sent_to_parent_domain():
    from dast.proxy.session_store import SessionStore
    store = SessionStore()
    store._ingest_cookies("api.example.com", {"set-cookie": "api_session=abc; Path=/"})
    store._ingest_cookies("example.com", {"set-cookie": "root_session=xyz; Path=/; HttpOnly"})
    parent_names = {c["name"] for c in store.get_cookies_for_host("example.com")}
    child_names = {c["name"] for c in store.get_cookies_for_host("api.example.com")}
    assert parent_names == {"root_session"}
    assert child_names == {"api_session", "root_session"}
    root = next(c for c in store.get_cookies_for_host("example.com"))
    assert root["httpOnly"] is True


def test_transient_oidc_cookies_pruned_from_request_cookies():
    from dast.proxy.session_store import SessionStore
    store = SessionStore()
    store._ingest_cookies("example.com", {"set-cookie": ".AspNetCore.Cookies=auth; Path=/"})
    store._ingest_cookies("example.com", {"set-cookie": ".KB4.Session.AccessToken=jwt; Path=/"})
    store._ingest_cookies("example.com", {"set-cookie": ".AspNetCore.OpenIdConnect.Nonce.A=n1; Path=/"})
    store._ingest_cookies("example.com", {"set-cookie": ".AspNetCore.Correlation.B=c1; Path=/"})
    names = {c["name"] for c in store.get_cookies_for_host("example.com")}
    # Real session cookies kept; single-use OIDC handshake cookies dropped.
    assert ".AspNetCore.Cookies" in names
    assert ".KB4.Session.AccessToken" in names
    assert not any("nonce" in n.lower() or ".correlation." in n.lower() for n in names)


def test_prune_jobs_keeps_newest():
    from dast.proxy.api.context import prune_jobs
    jobs = {f"job{index}": {} for index in range(5)}
    prune_jobs(jobs, max_jobs=3)
    assert list(jobs) == ["job2", "job3", "job4"]


def test_add_synthetic_entry_and_newest_first():
    from dast.proxy.session_store import ProxyEntry, SessionStore
    store = SessionStore()
    seen = []
    store.add_listener(lambda entry: seen.append(entry.id))
    for index in range(3):
        store.add_synthetic_entry(ProxyEntry(
            id=f"syn-{index}", method="GET", url=f"https://a.test/{index}",
            host="a.test", path=f"/{index}", request_headers={}, request_body=None,
        ), notify=False)
    assert [e.id for e in store.entries_newest_first()] == ["syn-2", "syn-1", "syn-0"]
    assert [e.id for e in store.all_entries()] == ["syn-0", "syn-1", "syn-2"]
    assert seen == []
