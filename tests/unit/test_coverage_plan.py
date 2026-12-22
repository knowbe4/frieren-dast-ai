"""Coverage plan (endpoint × class), operator waivers and persistence."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from dast.coverage import ledger as cov
from dast.coverage.plan import build_plan, open_items
from dast.proxy.session_store import ProxyEntry, SessionStore


def _entry(eid: str, url: str, source: str = "proxy", method: str = "GET", **kw) -> ProxyEntry:
    from urllib.parse import urlsplit
    parts = urlsplit(url)
    return ProxyEntry(id=eid, method=method, url=url, host=parts.hostname or "", path=parts.path,
                      request_headers=kw.pop("request_headers", {}), request_body=kw.pop("body", None),
                      source=source, **kw)


def _store(*entries, sessions=()):
    store = SessionStore()
    for entry in entries:
        store._entries[entry.id] = entry
        store._order.append(entry.id)
    store.named_sessions = {name: object() for name in sessions}
    return store


def _states(plan, i=0):
    return {c["risk_area"]: c["state"] for c in plan["surfaces"][i]["classes"]}


def test_endpoint_with_no_record_is_untested_never_clean():
    plan = build_plan(_store(_entry("1", "http://app.test/search?q=shoes")))
    states = _states(plan)
    assert states["xss"] == "untested" and set(states.values()) == {"untested"}
    assert plan["totals"]["tested"] == 0 and plan["truncated"] is False


def test_states_follow_the_ledger_and_only_for_that_host():
    store = _store(_entry("1", "http://b.test/search?q=shoes"), _entry("2", "http://a.test/search?q=shoes"))
    cov.record_scan_outcome("GET", "a.test", "/search", "search", "xss", probe_count=5)
    cov.record_scan_outcome("GET", "a.test", "/search", "search", "sqli", blockers=["waf_block"])
    plan = build_plan(store)
    a, b = _states(plan, 0), _states(plan, 1)
    assert (a["xss"], a["sqli"]) == ("tested", "open")
    assert (b["xss"], b["sqli"]) == ("untested", "untested")


def test_same_endpoint_with_another_id_is_one_surface_and_shares_the_record():
    store = _store(_entry("1", "http://a.test/users/1001"), _entry("2", "http://a.test/users/2002"))
    plan = build_plan(store)
    assert len(plan["surfaces"]) == 1
    s = plan["surfaces"][0]
    cov.record_scan_outcome("GET", "a.test", "/users/1001", s["op"].replace("2002", "1001"), "sqli",
                            probe_count=3)
    assert _states(build_plan(store))["sqli"] == "tested"


def test_probes_and_out_of_scope_requests_are_not_listed():
    store = _store(_entry("1", "http://a.test/x?q=%27--", source="agent"),
                   _entry("2", "http://other.test/x?q=1"),
                   _entry("3", "http://a.test/x?q=1"))
    plan = build_plan(store, is_in_scope=lambda u: "a.test" in u)
    assert [s["entry_id"] for s in plan["surfaces"]] == ["3"]


def test_long_history_says_it_was_cut():
    store = _store(*[_entry(str(i), f"http://a.test/page{chr(97 + i)}?q=1") for i in range(5)])
    plan = build_plan(store, max_surfaces=3)
    assert len(plan["surfaces"]) == 3 and plan["truncated"] is True


def test_a_capture_that_cannot_be_read_is_counted(monkeypatch):
    import dast.proxy.check_target_adapter as adapter
    monkeypatch.setattr(adapter, "_entry_to_check_target",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("odd capture")))
    plan = build_plan(_store(_entry("1", "http://a.test/x?q=1")))
    assert (plan["surfaces"], plan["skipped"]) == ([], 1)


def test_open_items_lists_gaps_but_not_waived_or_tested():
    store = _store(_entry("1", "http://a.test/search?q=shoes"))
    for area in _states(build_plan(store)):
        cov.record_scan_outcome("GET", "a.test", "/search", "search", area, probe_count=1)
    assert open_items(build_plan(store)) == []
    cov.waive("GET", "a.test", "/search", "search", "xss", "static page, agreed with the client")
    assert open_items(build_plan(store)) == []
    cov.record_scan_outcome("GET", "a.test", "/search", "search", "sqli", blockers=["login wall"])
    assert open_items(build_plan(store)) == ["GET a.test/search: sqli"]


# ── waivers ──────────────────────────────────────────────────────────────────

def test_waiver_needs_a_reason_and_can_be_undone():
    with pytest.raises(ValueError):
        cov.waive("GET", "a.test", "/x", "", "xss", "  ")
    cov.record_scan_outcome("GET", "a.test", "/x", "", "xss", blockers=["waf_block"])
    cov.waive("GET", "a.test", "/x", "", "xss", "out of contract")
    (row,) = cov.entries_for("GET", "/x", host="a.test")
    assert (row.outcome, row.reason) == ("waived", "out of contract")
    assert cov.planner_gap_lines("GET", "/x", candidate_classes=["xss"], host="a.test") == []
    assert cov.unwaive("GET", "a.test", "/x", "", "xss") is True
    (row,) = cov.entries_for("GET", "/x", host="a.test")
    assert row.outcome == "needs_follow_up"
    assert cov.unwaive("GET", "a.test", "/x", "", "xss") is False


def test_agents_and_models_cannot_waive():
    with pytest.raises(ValueError):
        cov.record("GET", "a.test", "/x", "", "xss", outcome="waived", reason="skip it")


# ── persistence ──────────────────────────────────────────────────────────────

def test_ledger_survives_a_round_trip_with_dates():
    cov.record_scan_outcome("GET", "a.test:8080", "/x", "op", "xss", findings=["XSS in q"])
    cov.waive("POST", "a.test", "/y", "", "csrf", "agreed")
    before = cov.export_rows()
    assert cov.load_rows(before) == 2
    assert cov.export_rows() == before


def test_loaded_rows_are_untrusted():
    good = {"method": "GET", "host": "a.test", "path": "/x", "risk_area": "xss",
            "outcome": "needs_follow_up", "reason": "a\nb", "ts": "soon"}
    assert cov.load_rows([good, {**good, "outcome": "clean"}, {**good, "path": ["/x"]},
                          {**good, "risk_area": ""}, "row", None]) == 1
    (row,) = cov.current_rows()
    assert row.reason == "a b"
    assert cov.load_rows({"not": "a list"}) == 0 and cov.current_rows() == []


def test_saved_session_file_brings_coverage_back(tmp_path, monkeypatch):
    from dast.proxy import session_manager
    from dast.proxy.session_store import SessionStore
    monkeypatch.setattr(session_manager, "_SESSIONS_DIR", tmp_path / "s")
    cov.record_scan_outcome("GET", "a.test", "/x", "", "xss", probe_count=2)
    meta = session_manager.save_session(SessionStore(), None, "t")
    cov.reset()
    assert cov.load_rows(session_manager.load_session(meta["id"])["coverage"]) == 1


def test_file_saved_before_coverage_was_stored_uses_the_entry_rows():
    from dast.proxy.api.session_routes import _restore_coverage
    cov.record_scan_outcome("GET", "a.test", "/x", "", "xss", probe_count=2)
    rows = [e.as_dict() for e in cov.current_rows()]
    cov.record_scan_outcome("GET", "previous.test", "/other", "", "xss", probe_count=2)
    _restore_coverage({}, [{"id": "1", "coverage_ledger": rows}, {"id": "2", "coverage_ledger": "bad"}, {"id": "3"}])
    assert [e.host for e in cov.current_rows()] == ["a.test"]


# ── routes ───────────────────────────────────────────────────────────────────

def test_plan_and_waive_routes():
    from dast.proxy.api.status_routes import make_router
    ctx = SimpleNamespace(scan_queue_state=None, mcp_last_heartbeat=[0.0], settings=None,
                          store=_store(_entry("1", "http://a.test/search?q=shoes")))
    app = FastAPI()
    app.include_router(make_router(ctx))
    client = TestClient(app)
    s = client.get("/api/coverage/plan").json()["surfaces"][0]
    body = {"method": s["method"], "host": s["host"], "path": s["path"], "op": s["op"], "risk_area": "xss"}
    assert client.post("/api/coverage/waive", json=body).status_code == 400
    assert client.post("/api/coverage/waive", json={**body, "reason": "agreed"}).json()["ok"] is True
    assert client.get("/api/coverage/plan").json()["totals"]["waived"] == 1
    assert client.post("/api/coverage/waive", json={**body, "undo": True}).json()["ok"] is True
    assert client.get("/api/coverage/plan").json()["totals"]["waived"] == 0
