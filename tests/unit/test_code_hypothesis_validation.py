"""
Unit tests for the code-hypothesis validation fixes:
  - Bug 3: resolved host is validated before a scan entry is created, so a
    placeholder like "<sentry-admin-platform-host>" is rejected instead of
    queueing a scan that can only fail with DNS errors.
  - Bug 1: hypothesis validation entries set skip_dedup so each hypothesis
    actually runs (two hypotheses on the same endpoint must both be tested).
"""

from __future__ import annotations

import pytest

from dast.proxy.api.code_routes import _is_valid_host


class TestIsValidHost:
    @pytest.mark.parametrize("host", [
        "example.com",
        "api-od-console-keycloak.staging.acme-corp.dev",
        "localhost:8080",
        "sub.domain.co.uk:443",
        "192.168.1.1",
        "single-label",
    ])
    def test_valid_hosts(self, host):
        assert _is_valid_host(host) is True

    @pytest.mark.parametrize("host", [
        "<sentry-admin-platform-host>",   # the exact placeholder from the bug report
        "{domain}",
        "has space.com",
        "",
        "host\twith\ttab",
        "<host>",
        "a<b",
    ])
    def test_invalid_hosts(self, host):
        assert _is_valid_host(host) is False


class TestHypothesisEntriesSkipDedup:
    """Bug 1: synthetic entries created for hypothesis validation must bypass the
    scan-worker dedup so distinct hypotheses on the same endpoint all run."""

    def test_proxy_entry_supports_skip_dedup(self):
        # The fix relies on ProxyEntry carrying a skip_dedup flag the scan worker
        # honours; guard that the field exists and defaults to False.
        from dast.proxy.session_store import ProxyEntry
        e = ProxyEntry(
            id="syn-x", method="GET", url="https://h/p", host="h", path="/p",
            request_headers={}, request_body=None, source="imported",
        )
        assert e.skip_dedup is False
        e.skip_dedup = True
        assert e.skip_dedup is True


class TestValidateHypothesisPathCap:
    """The path is capped before any regex runs (one of them is quadratic on a
    long run of unclosed '{')."""

    @staticmethod
    def _client():
        from types import SimpleNamespace

        from fastapi import FastAPI
        from fastapi.testclient import TestClient

        from dast.proxy.api import code_routes

        ctx = SimpleNamespace(store=SimpleNamespace(all_entries=lambda: []),
                              scan_queue_state=None, scan_queue=None)
        app = FastAPI()
        app.include_router(code_routes.make_router(ctx))
        return TestClient(app)

    def test_oversized_path_is_rejected(self):
        resp = self._client().post("/api/code/validate-hypothesis",
                                   json={"path": "/" + "{" * 5000})
        assert resp.status_code == 400
        assert resp.json() == {"error": "path too long (max 2048 characters)"}

    def test_normal_path_passes_the_cap(self):
        # No proxy history: the route gets past the cap and fails host resolution.
        resp = self._client().post("/api/code/validate-hypothesis",
                                   json={"path": "/api/users/{id}", "method": "GET"})
        assert resp.status_code == 400
        assert "No in-scope entries found" in resp.json()["error"]

    def test_path_at_the_limit_is_accepted(self):
        resp = self._client().post("/api/code/validate-hypothesis",
                                   json={"path": "/" + "a" * 2047})
        assert "path too long" not in resp.json().get("error", "")
