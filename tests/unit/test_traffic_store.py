"""Durable, searchable traffic archive."""

import asyncio
import stat
from types import SimpleNamespace

import pytest

from dast.proxy.traffic_store import TrafficStore, _fts_query, open_default


def _entry(i=0, url="http://app.test/api/items?id=1", body=b"", resp=b"", headers=None,
           resp_headers=None, status=200):
    return SimpleNamespace(
        id=f"e{i}", ts=1000.0 + i, method="GET", url=url, host="app.test",
        path=url.split("app.test", 1)[1], response_status=status, source="proxy",
        content_type="application/json", duration_ms=5.0,
        request_headers=headers or {"cookie": "sid=abc"}, request_body=body,
        response_headers=resp_headers or {"content-type": "application/json"},
        response_body=resp,
    )


@pytest.fixture
def ts(tmp_path):
    store = TrafficStore(tmp_path / "traffic.db")
    yield store
    store.close()


def test_file_is_private(ts) -> None:
    assert stat.S_IMODE(ts.path.stat().st_mode) == 0o600


def test_db_is_0600_before_sqlite_opens_it(tmp_path, monkeypatch) -> None:
    import os

    records = []        # db-file mode as each _connect() is entered
    sibling_modes = []  # modes of -wal/-shm siblings seen after each connect
    orig_connect = TrafficStore._connect

    def spy(self):
        try:
            records.append(stat.S_IMODE(os.stat(self.path).st_mode))
        except FileNotFoundError:
            records.append("missing")
        conn = orig_connect(self)
        # The -wal/-shm siblings appear on the first write, not on the journal_mode
        # pragma; force one so their mode is observable while the conn is open.
        conn.execute("CREATE TABLE IF NOT EXISTS _mode_probe(x)")
        conn.commit()
        for suffix in ("-wal", "-shm"):
            sib = self.path.with_name(self.path.name + suffix)
            if sib.exists():
                sibling_modes.append(stat.S_IMODE(sib.stat().st_mode))
        return conn

    monkeypatch.setattr(TrafficStore, "_connect", spy)
    old = os.umask(0o022)
    try:
        store = TrafficStore(tmp_path / "t.db", start_writer=False)
    finally:
        os.umask(old)
    store.close()

    # The db file is already 0600 by the time SQLite first opens it, so the
    # -wal/-shm siblings SQLite creates inherit 0600 (not the umask default).
    assert records[0] == 0o600
    assert sibling_modes and all(m == 0o600 for m in sibling_modes)


def test_search_body_headers_and_url(ts) -> None:
    ts.archive(_entry(1, resp=b'{"token":"zq7SECRETzq7"}'))
    ts.archive(_entry(2, url="http://app.test/admin/panel", headers={"x-api-key": "K3Y9"}))
    ts.flush()
    assert [r["entry_id"] for r in ts.search("zq7SECRETzq7")] == ["e1"]
    assert [r["entry_id"] for r in ts.search("K3Y9")] == ["e2"]
    assert [r["entry_id"] for r in ts.search("panel")] == ["e2"]
    assert ts.search("nothing-like-this") == []
    assert {r["entry_id"] for r in ts.search("")} == {"e1", "e2"}


def test_fts_syntax_is_literal(ts) -> None:
    ts.archive(_entry(1, resp=b"alpha NEAR beta"))
    ts.flush()
    # Operators/quotes in user input must not raise or change semantics.
    assert ts.search('NEAR "x') == []
    assert _fts_query('a "b" OR c') == '"a" """b""" "OR" "c"'


def test_survives_restart_and_lists_runs(tmp_path) -> None:
    first = TrafficStore(tmp_path / "t.db")
    first.archive(_entry(1, resp=b"persisted-marker"))
    first.flush()
    first.close()
    second = TrafficStore(tmp_path / "t.db")
    try:
        hits = second.search("persisted-marker")
        assert len(hits) == 1 and hits[0]["run_id"] == first.run_id
        runs = {r["run_id"]: r for r in second.runs()}
        assert runs[first.run_id]["entries"] == 1 and not runs[first.run_id]["current"]
        assert runs[second.run_id]["current"]
        assert second.search("persisted-marker", run_id=second.run_id) == []
    finally:
        second.close()


def test_get_full_entry(ts) -> None:
    ts.archive(_entry(1, body=b"q=1", resp=b"hello"))
    ts.flush()
    (hit,) = ts.search("hello")
    rec = ts.get(hit["archive_id"])
    assert rec["request_headers"] == {"cookie": "sid=abc"}
    assert rec["request_body"] == "q=1" and rec["response_body"] == "hello"
    assert ts.get(999999) is None


def test_row_cap_prunes_oldest(tmp_path) -> None:
    store = TrafficStore(tmp_path / "t.db", max_rows=3)
    try:
        for i in range(5):
            store.archive(_entry(i, resp=f"marker{i}".encode()))
        store.flush()
        assert {r["entry_id"] for r in store.search("")} == {"e2", "e3", "e4"}
        assert store.search("marker0") == []  # pruned from the index too
    finally:
        store.close()


def test_full_queue_is_counted_not_silent(tmp_path) -> None:
    store = TrafficStore(tmp_path / "t.db", start_writer=False)
    import dast.proxy.traffic_store as mod
    store._queue = mod.queue.Queue(maxsize=2)
    results = [store.archive(_entry(i)) for i in range(4)]
    assert results == [True, True, False, False]
    assert store.stats()["dropped"] == 2


def test_disabled_by_env(monkeypatch) -> None:
    monkeypatch.setenv("DAST_TRAFFIC_DB", "0")
    assert open_default() is None


def test_session_store_archives_completed_entries(ts) -> None:
    from dast.proxy.session_store import SessionStore
    store = SessionStore()
    store.traffic_store = ts
    entry_id = store.new_entry(method="GET", url="http://app.test/x", request_headers={},
                               request_body=None)
    assert entry_id is not None
    store.complete_entry(entry_id, 200, {"content-type": "text/plain"}, b"archived-body", 1.0)
    ts.flush()
    assert [r["url"] for r in ts.search("archived-body")] == ["http://app.test/x"]


def test_archive_routes(tmp_path, monkeypatch) -> None:
    from fastapi.testclient import TestClient
    from dast.proxy.dashboard_server import build_app
    from dast.proxy.session_store import SessionStore

    async def _noop(ctx):
        return None

    monkeypatch.setattr("dast.proxy.api.status_routes.prefetch_ai_status", _noop)
    store = SessionStore()
    store.traffic_store = TrafficStore(tmp_path / "t.db")
    store.traffic_store.archive(_entry(1, resp=b"route-marker"))
    store.traffic_store.flush()
    try:
        app = build_app(store=store, scan_queue=asyncio.Queue())
        with TestClient(app, base_url="http://127.0.0.1") as client:
            body = client.get("/api/history/archive/search?q=route-marker").json()
            assert [r["entry_id"] for r in body["results"]] == ["e1"]
            aid = body["results"][0]["archive_id"]
            assert client.get(f"/api/history/archive/{aid}").json()["response_body"] == "route-marker"
            assert client.get("/api/history/archive/runs").json()["runs"][0]["entries"] == 1
    finally:
        store.traffic_store.close()


def test_archive_routes_404_when_disabled(monkeypatch) -> None:
    from fastapi.testclient import TestClient
    from dast.proxy.dashboard_server import build_app
    from dast.proxy.session_store import SessionStore

    async def _noop(ctx):
        return None

    monkeypatch.setattr("dast.proxy.api.status_routes.prefetch_ai_status", _noop)
    app = build_app(store=SessionStore(), scan_queue=asyncio.Queue())
    with TestClient(app, base_url="http://127.0.0.1") as client:
        assert client.get("/api/history/archive/search?q=x").status_code == 404
