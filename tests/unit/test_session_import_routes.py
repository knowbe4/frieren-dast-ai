"""Session import / saved-session load routes: what export writes, import takes.

A session file is untrusted JSON, so every entry is checked (field types and
shapes) before it reaches the store. A bad entry is dropped and counted; the rest
import. File-level problems, or a file where no entry is valid, answer 400 and
leave the current history untouched (an import replaces it).

The contract test collects every source label and method Frieren's own senders
can put on a history entry straight from the code (AST), so a label added later
is either covered or makes the test fail.
"""

from __future__ import annotations

import ast
import asyncio
import json
from pathlib import Path

import pytest

from dast.proxy.session_store import ProxyEntry, SessionStore

_DAST_ROOT = Path(__file__).resolve().parents[2] / "dast"

# Calls that put a request on the history (directly or through the proxy, which
# records the x-dast-source header as the entry source).
_ENTRY_CALLS = {"_send", "new_entry", "ProxyEntry"}

# Labels older builds wrote (kept so their exports stay importable).
_LEGACY_LABELS = {"passive", "scanner"}

# Methods a proxied client, Repeater, intercept edit or the copilot can send:
# no fixed list covers them, so a few representative ones.
_CLIENT_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD", "CONNECT",
                   "PROPFIND", "M-SEARCH", "get"}


async def _noop_prefetch(ctx):
    return None


@pytest.fixture
def app_factory(monkeypatch):
    from fastapi.testclient import TestClient

    from dast.proxy.dashboard_server import build_app

    monkeypatch.setattr("dast.proxy.api.status_routes.prefetch_ai_status", _noop_prefetch)
    clients = []

    def _make(store):
        client = TestClient(build_app(store=store, scan_queue=asyncio.Queue()),
                            base_url="http://127.0.0.1")
        client.__enter__()
        clients.append(client)
        return client

    yield _make
    for client in clients:
        client.__exit__(None, None, None)


def _entry(i, **fields):
    d = {"id": f"1700000000000-{i}", "method": "GET", "url": f"https://example.com/p{i}",
         "host": "example.com", "path": f"/p{i}", "status": 200, "duration_ms": 1.5,
         "ts": 1700000000.0 + i, "source": "proxy", "origin": None,
         "content_type": "text/html", "probe_payload": None}
    d.update(fields)
    return d


def _seed_history(store, n=3):
    for i in range(n):
        eid = store.new_entry("GET", f"https://example.test/old{i}", {}, None)
        store.complete_entry(eid, status=200, response_headers={}, response_body=b"",
                             duration_ms=1.0)
    return [e.to_dict(include_bodies=True) for e in store.all_entries()]


def _snapshot(store):
    return [e.to_dict(include_bodies=True) for e in store.all_entries()]


# ── what Frieren's own senders can write ────────────────────────────────────

def _func_scopes(tree):
    return [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))] + [tree]


def _resolve(node, scope, seen=None):
    """String constants an expression can evaluate to, following simple
    assignments / for-loops over literal tuples in the same scope."""
    seen = seen if seen is not None else set()
    if isinstance(node, ast.Constant):
        return {node.value} if isinstance(node.value, str) else set()
    if isinstance(node, ast.IfExp):
        return _resolve(node.body, scope, seen) | _resolve(node.orelse, scope, seen)
    if isinstance(node, ast.BoolOp):
        out = set()
        for value in node.values:
            out |= _resolve(value, scope, seen)
        return out
    if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "str" and node.args:
        return _resolve(node.args[0], scope, seen)
    if isinstance(node, ast.Name) and node.id not in seen:
        seen.add(node.id)
        out = set()
        for sub in ast.walk(scope):
            if isinstance(sub, ast.Assign) and any(
                    isinstance(t, ast.Name) and t.id == node.id for t in sub.targets):
                out |= _resolve(sub.value, scope, seen)
            elif (isinstance(sub, (ast.For, ast.AsyncFor)) and isinstance(sub.target, ast.Name)
                  and sub.target.id == node.id and isinstance(sub.iter, (ast.Tuple, ast.List))):
                for elt in sub.iter.elts:
                    out |= _resolve(elt, scope, seen)
        return out
    return set()


def _collect_written_labels_and_methods():
    labels, methods = set(), set()
    for path in _DAST_ROOT.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), str(path))
        for scope in _func_scopes(tree):
            for node in ast.walk(scope):
                if isinstance(node, ast.Call):
                    func = node.func
                    name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
                    for kw in node.keywords:
                        if kw.arg == "source_label" or (
                                name in _ENTRY_CALLS and kw.arg in ("source", "origin")):
                            labels |= _resolve(kw.value, scope)
                        if name in _ENTRY_CALLS and kw.arg == "method":
                            methods |= _resolve(kw.value, scope)
                    if name == "_send" and len(node.args) >= 2:
                        methods |= _resolve(node.args[1], scope)
                    if name == "new_entry" and node.args:
                        methods |= _resolve(node.args[0], scope)
                elif isinstance(node, ast.Assign):
                    for target in node.targets:
                        if (isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant)
                                and target.slice.value == "x-dast-source"):
                            labels |= _resolve(node.value, scope)
                        if isinstance(target, ast.Name) and target.id == "_SOURCE_LABEL":
                            labels |= _resolve(node.value, scope)
                elif isinstance(node, ast.Dict):
                    for key, value in zip(node.keys, node.values):
                        if isinstance(key, ast.Constant) and key.value == "x-dast-source":
                            labels |= _resolve(value, scope)
    return labels, methods


def test_label_collector_finds_the_known_writers():
    # Guards the AST walk itself: if it stopped seeing these, the contract test
    # below would pass vacuously.
    labels, methods = _collect_written_labels_and_methods()
    assert {"proxy", "crawler", "browse", "agent", "scan", "copilot", "replay", "imported",
            "out-of-scope", "discovery", "param-mining", "probe-diff"} <= labels
    assert {"GET", "POST", "TRACE", "TRACK"} <= methods


def test_export_then_import_round_trips_every_label_and_method(app_factory):
    labels, methods = _collect_written_labels_and_methods()
    labels |= _LEGACY_LABELS
    methods |= _CLIENT_METHODS
    src = SessionStore()
    n = 0
    for label in sorted(labels):
        n += 1
        src.add_synthetic_entry(ProxyEntry(
            id=f"1700000000000-{n}", method="GET", url=f"https://example.com/s{n}",
            host="example.com", path=f"/s{n}", request_headers={"accept": "*/*"},
            request_body=None, response_status=200, response_body=b"ok",
            content_type="text/plain", duration_ms=2.5, ts=1700000000.5, source=label,
            probe_payload="x" if label in ("agent", "scan") else None), notify=False)
        n += 1
        # An out-of-scope tool request keeps its tool as the origin.
        src.add_synthetic_entry(ProxyEntry(
            id=f"oos-{n}", method="GET", url=f"https://other.test/s{n}", host="other.test",
            path=f"/s{n}", request_headers={}, request_body=None, source="out-of-scope",
            origin=label), notify=False)
    for method in sorted(methods):
        n += 1
        src.add_synthetic_entry(ProxyEntry(
            id=f"1700000000000-{n}", method=method, url=f"https://example.com/m{n}",
            host="example.com", path=f"/m{n}", request_headers={}, request_body=b"a=1",
            response_status=405, source="scan"), notify=False)

    exported = app_factory(src).post("/api/sessions/export", json={"name": "rt"})
    assert exported.status_code == 200
    data = json.loads(exported.content)

    dst = SessionStore()
    resp = app_factory(dst).post("/api/sessions/import", json=data)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["skipped"] == 0
    assert body["errors"] == []
    assert body["entry_count"] == n
    assert _snapshot(dst) == _snapshot(src)


# ── the regression: labels and methods Frieren itself records ──────────────

def test_discovery_and_trace_track_entries_import_completely(app_factory):
    entries = [_entry(0)]
    entries += [_entry(i, source="discovery", status=404) for i in range(1, 4)]
    entries += [_entry(4, method="TRACE", source="agent"), _entry(5, method="TRACK", source="scan")]
    store = SessionStore()
    resp = app_factory(store).post("/api/sessions/import", json={"name": "s", "entries": entries})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["entry_count"] == 6
    assert body["skipped"] == 0
    by_id = {e.id: e for e in store.all_entries()}
    assert by_id["1700000000000-1"].source == "discovery"   # kept, not remapped
    assert by_id["1700000000000-4"].method == "TRACE"
    assert by_id["1700000000000-5"].method == "TRACK"


# ── mixed files: bad entries dropped and counted, good ones imported ───────

def test_mixed_file_imports_valid_entries_and_reports_bad_ones(app_factory):
    entries = [
        _entry(0),
        _entry(1, status="<img src=x onerror=alert(1)>"),
        _entry(2, source="discovery"),
        _entry(3, duration_ms="12"),
        _entry(4, host=["evil.test"]),
        "not an object",
        _entry(6, method="TRACE"),
    ]
    store = SessionStore()
    resp = app_factory(store).post("/api/sessions/import", json={"name": "s", "entries": entries})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["entry_count"] == 3
    assert body["skipped"] == 4
    assert body["errors"] == [
        "entry[1]: invalid status",
        "entry[3]: invalid duration_ms",
        "entry[4]: invalid host",
        "entry[5]: not an object",
    ]
    assert sorted(e.id for e in store.all_entries()) == [
        "1700000000000-0", "1700000000000-2", "1700000000000-6"]


def test_reported_reasons_are_capped(app_factory):
    entries = [_entry(0)] + [_entry(i, status="x") for i in range(1, 121)]
    resp = app_factory(SessionStore()).post("/api/sessions/import",
                                            json={"name": "s", "entries": entries})
    body = resp.json()
    assert body["skipped"] == 120
    assert len(body["errors"]) == 50
    assert body["errors"][0] == "entry[1]: invalid status"


@pytest.mark.parametrize("field,value", [
    ("method", "G" * 65),
    ("method", "GET /"),
    ("method", 'GE"T'),
    ("method", "<svg>"),
    ("method", ""),
    ("method", 7),
    ("method", None),
    ("source", "s" * 33),
    ("source", "pro xy"),
    ("source", "proxy'"),
    ("source", "<b>proxy</b>"),
    ("source", "Proxy"),
    ("source", ""),
    ("source", None),
    ("source", ["proxy"]),
    ("origin", "o" * 33),
    ("origin", "co pilot"),
    ("origin", '"><img src=x>'),
    ("origin", 3),
])
def test_method_source_origin_shape_limits(app_factory, field, value):
    store = SessionStore()
    entries = [_entry(0), _entry(1, **{field: value})]
    resp = app_factory(store).post("/api/sessions/import", json={"name": "s", "entries": entries})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["skipped"] == 1
    assert body["errors"] == [f"entry[1]: invalid {field}"]
    assert [e.id for e in store.all_entries()] == ["1700000000000-0"]


# ── nothing is replaced when the file cannot be imported ───────────────────

def test_all_invalid_file_is_rejected_and_history_kept(app_factory):
    store = SessionStore()
    before = _seed_history(store)
    entries = [_entry(0, status="200"), _entry(1, method="BAD METHOD"), 5]
    resp = app_factory(store).post("/api/sessions/import", json={"name": "s", "entries": entries})
    assert resp.status_code == 400
    body = resp.json()
    assert "No valid entries" in body["error"]
    assert body["skipped"] == 3
    assert body["errors"][0] == "entry[0]: invalid status"
    assert _snapshot(store) == before


@pytest.mark.parametrize("payload", [
    {"name": "s", "entries": "oops"},
    {"name": "x" * 201, "entries": [_entry(0)]},
    {"name": 5, "entries": [_entry(0)]},
    {"name": "s", "entries": [_entry(0)], "cookies": ["a"]},
    {"name": "s", "entries": [{}] * 100_001},
])
def test_structural_errors_reject_the_file_and_keep_history(app_factory, payload):
    store = SessionStore()
    before = _seed_history(store)
    resp = app_factory(store).post("/api/sessions/import", json=payload)
    assert resp.status_code == 400
    assert "error" in resp.json()
    assert _snapshot(store) == before


def test_empty_entries_list_still_imports(app_factory):
    # An empty session is a valid file (it clears the history, as before).
    store = SessionStore()
    _seed_history(store)
    resp = app_factory(store).post("/api/sessions/import", json={"name": "s", "entries": []})
    assert resp.status_code == 200
    assert resp.json()["entry_count"] == 0
    assert resp.json()["skipped"] == 0


# ── saved-session load uses the same per-entry filter ──────────────────────

def _write_saved_session(tmp_path, monkeypatch, entries):
    from dast.proxy import session_manager

    monkeypatch.setattr(session_manager, "_SESSIONS_DIR", tmp_path)
    (tmp_path / "saved-1.json").write_text(json.dumps(
        {"id": "saved-1", "name": "saved", "entries": entries, "cookies": {}}))


def test_saved_session_load_skips_bad_entries(app_factory, tmp_path, monkeypatch):
    _write_saved_session(tmp_path, monkeypatch, [
        _entry(0, source="discovery"), _entry(1, status="<b>x</b>"), _entry(2, method="TRACE")])
    store = SessionStore()
    resp = app_factory(store).post("/api/sessions/saved-1/load")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["entry_count"] == 2
    assert body["skipped"] == 1
    assert body["errors"] == ["entry[1]: invalid status"]
    assert sorted(e.id for e in store.all_entries()) == ["1700000000000-0", "1700000000000-2"]


def test_saved_session_load_all_invalid_keeps_history(app_factory, tmp_path, monkeypatch):
    _write_saved_session(tmp_path, monkeypatch, [_entry(0, status="x"), "nope"])
    store = SessionStore()
    before = _seed_history(store)
    resp = app_factory(store).post("/api/sessions/saved-1/load")
    assert resp.status_code == 400
    assert _snapshot(store) == before
