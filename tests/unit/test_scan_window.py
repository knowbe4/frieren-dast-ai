"""Authorised testing hours: the clock, and every automated path that obeys it."""

import asyncio
import json
from datetime import datetime, timezone

import pytest

from dast.utils import scan_window as sw

WEEKDAYS = ["mon", "tue", "wed", "thu", "fri"]


def at(monkeypatch, iso: str) -> None:
    now = datetime.fromisoformat(iso).replace(tzinfo=timezone.utc)
    monkeypatch.setattr(sw, "_now", lambda: now)


def close(monkeypatch) -> None:
    """A window open 09:00-10:00 UTC, seen at noon on a Monday."""
    sw.configure({"start": "09:00", "end": "10:00", "timezone": "UTC"})
    at(monkeypatch, "2026-12-21T12:00")


# ── the clock ──────────────────────────────────────────────────────────

def test_no_window_is_always_open() -> None:
    assert sw.is_open() and sw.status() == {"configured": False, "open": True, "reason": ""}


@pytest.mark.parametrize("now,expected", [
    ("2026-12-21T08:59", False), ("2026-12-21T09:00", True),
    ("2026-12-21T17:59", True), ("2026-12-21T18:00", False),
    ("2026-12-20T12:00", False),                         # Sunday
])
def test_day_window(monkeypatch, now, expected) -> None:
    sw.configure({"days": WEEKDAYS, "start": "09:00", "end": "18:00", "timezone": "UTC"})
    at(monkeypatch, now)
    assert sw.is_open() is expected


@pytest.mark.parametrize("now,expected", [
    ("2026-12-18T21:59", False), ("2026-12-18T22:00", True),   # Friday night
    ("2026-12-19T05:59", True),                                # still Friday's window
    ("2026-12-19T06:00", False), ("2026-12-19T23:00", False),  # Saturday is not listed
])
def test_window_past_midnight_belongs_to_the_day_it_opens(monkeypatch, now, expected) -> None:
    sw.configure({"days": ["fri"], "start": "22:00", "end": "06:00", "timezone": "UTC"})
    at(monkeypatch, now)
    assert sw.is_open() is expected


def test_timezone_is_the_clients(monkeypatch) -> None:
    sw.configure({"start": "22:00", "end": "23:00", "timezone": "America/Sao_Paulo"})
    at(monkeypatch, "2026-12-22T01:30")
    assert sw.is_open()
    at(monkeypatch, "2026-12-21T22:30")
    assert not sw.is_open()
    assert "2026-12-21 22:00" in sw.closed_reason()


def test_window_keeps_local_hours_across_a_clock_change(monkeypatch) -> None:
    sw.configure({"start": "09:00", "end": "10:00", "timezone": "America/New_York"})
    at(monkeypatch, "2026-03-07T14:30")      # EST, UTC-5
    assert sw.is_open()
    at(monkeypatch, "2026-03-08T13:30")      # EDT, UTC-4
    assert sw.is_open()
    at(monkeypatch, "2026-03-08T14:30")
    assert not sw.is_open()


def test_equal_times_mean_the_whole_day(monkeypatch) -> None:
    sw.configure({"days": ["mon"], "start": "00:00", "end": "00:00", "timezone": "UTC"})
    at(monkeypatch, "2026-12-21T23:59")
    assert sw.is_open()
    at(monkeypatch, "2026-12-22T00:00")
    assert not sw.is_open()


def test_disabled_window_is_kept_but_does_not_limit(monkeypatch) -> None:
    at(monkeypatch, "2026-12-21T12:00")
    value = sw.configure({"enabled": False, "start": "01:00", "end": "02:00"})
    assert sw.is_open() and value["start"] == "01:00"


@pytest.mark.parametrize("bad", [
    "always", {"start": "9:00", "end": "10:00"}, {"start": "09:00"}, {"start": "24:00", "end": "25:00"},
    {"start": "09:00", "end": "10:00", "days": []}, {"start": "09:00", "end": "10:00", "days": ["monday"]},
    {"start": "09:00", "end": "10:00", "timezone": "Mars/Base"},
    {"start": "09:00", "end": "10:00", "timezone": "../etc/passwd"},
])
def test_bad_window_is_refused_and_the_current_one_stays(monkeypatch, bad) -> None:
    close(monkeypatch)
    with pytest.raises(ValueError):
        sw.configure(bad)
    assert not sw.is_open()


def test_unreadable_saved_window_blocks_instead_of_opening() -> None:
    sw.configure_stored({"start": "garbage"})
    assert not sw.is_open() and "cannot be read" in sw.closed_reason()
    sw.configure({})
    assert sw.is_open()


# ── stopping work at closing time ──────────────────────────────────────

def test_run_inside_stops_the_work_and_waits_for_its_cleanup(monkeypatch) -> None:
    monkeypatch.setattr(sw, "_POLL_S", 0.01)
    seen = []

    async def work():
        try:
            close(monkeypatch)
            await asyncio.sleep(30)
        finally:
            await asyncio.sleep(0)
            seen.append("released")

    with pytest.raises(sw.WindowClosedError):
        asyncio.run(sw.run_inside(work()))
    assert seen == ["released"]


def test_a_result_that_arrives_after_closing_is_not_trusted(monkeypatch) -> None:
    async def work():
        close(monkeypatch)
        return "nothing found"

    with pytest.raises(sw.WindowClosedError):
        asyncio.run(sw.run_inside(work()))


def test_run_inside_passes_results_errors_and_cancellation_through() -> None:
    async def ok():
        return 7

    async def boom():
        raise KeyError("x")

    async def cancelled_from_outside():
        started = asyncio.Event()
        stopped = []

        async def work():
            started.set()
            try:
                await asyncio.sleep(30)
            except asyncio.CancelledError:
                stopped.append(True)
                raise

        task = asyncio.create_task(sw.run_inside(work()))
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        return stopped

    assert asyncio.run(sw.run_inside(ok())) == 7
    with pytest.raises(KeyError):
        asyncio.run(sw.run_inside(boom()))
    assert asyncio.run(cancelled_from_outside()) == [True]


# ── the paths that send ────────────────────────────────────────────────

def test_probe_is_not_sent(monkeypatch) -> None:
    from dast.scanners import active_checks as ac
    close(monkeypatch)

    class Client:
        async def request(self, *a, **k):
            raise AssertionError("sent outside the window")
        send = build_request = request

    assert asyncio.run(ac._send(Client(), "GET", "http://t.example/", {}, None)) is None


def test_scan_is_refused_not_reported_clean(monkeypatch) -> None:
    from dast.scanners import active_checks as ac
    close(monkeypatch)
    target = ac.CheckTarget(url="http://t.example/?a=1", method="GET", headers={}, body=None, params={"a": "1"})
    with pytest.raises(sw.WindowClosedError):
        asyncio.run(ac.run_active_checks(target))


def test_retest_says_it_could_not_check(monkeypatch) -> None:
    from dast.triage import retest
    close(monkeypatch)
    result = asyncio.run(retest.retest_finding(object(), {"attack_type": "sqli"}))
    assert result.verdict == retest.CANNOT_CONFIRM and "testing window" in result.reason


def test_tools_that_send_are_refused_and_offline_ones_still_work(monkeypatch) -> None:
    from dast.tools.base import run_tool
    from dast.tools.context import ToolContext
    close(monkeypatch)
    ctx = ToolContext()
    refused = asyncio.run(run_tool(ctx, "send_request", {"url": "http://t.example/"}))
    assert refused["ok"] is False and refused["window_closed"] is True
    assert "do not record it as tested" in refused["error"]
    assert asyncio.run(run_tool(ctx, "base64_encode", {"text": "a"})).get("window_closed") is None


def test_offline_list_names_real_tools() -> None:
    import dast.tools  # noqa: F401 — registers the tools
    from dast.tools.base import all_tools
    assert sw.OFFLINE_TOOLS <= {t.name for t in all_tools()}


@pytest.mark.parametrize("tag,blocked", [
    ({"x-dast-source": "agent"}, True), ({"x-dast-source": "copilot"}, True),
    ({"x-dast-crawler": "1"}, True), ({"x-dast-source": "replay"}, False), ({}, False),
])
def test_proxy_refuses_its_own_traffic_but_not_the_operators(monkeypatch, tag, blocked) -> None:
    from dast.proxy.proxy_server import ProxyServer
    close(monkeypatch)
    server = ProxyServer.__new__(ProxyServer)

    class Writer:
        data = b""

        def write(self, chunk):
            self.data += chunk

        async def drain(self):
            pass

    class Reached(Exception):
        pass

    def stop(*_a):
        raise Reached

    monkeypatch.setattr("dast.proxy.proxy_server.is_websocket_upgrade", stop)
    writer = Writer()
    call = server._handle_http(None, writer, "GET", "http://t.example/", dict(tag),
                               remote=False, trusted=True)
    if blocked:
        asyncio.run(call)
        assert writer.data.startswith(b"HTTP/1.1 503") and b"testing window" in writer.data
    else:
        with pytest.raises(Reached):
            asyncio.run(call)


# ── storage and API ────────────────────────────────────────────────────

@pytest.fixture
def settings(tmp_path, monkeypatch):
    from dast.proxy import proxy_settings as ps
    monkeypatch.setattr(ps, "_SETTINGS_PATH", tmp_path / "proxy-settings.json")
    monkeypatch.setattr(ps, "_PROJECTS_DIR", tmp_path / "projects")
    return ps.ProxySettings


def test_window_survives_a_restart(settings, monkeypatch) -> None:
    at(monkeypatch, "2026-12-21T12:00")
    settings().set_scan_window({"start": "09:00", "end": "10:00", "timezone": "UTC"})
    sw.reset()
    assert settings().to_dict()["scan_window"]["start"] == "09:00"
    assert not sw.is_open()


def test_corrupt_saved_window_blocks_after_a_restart(settings, tmp_path) -> None:
    (tmp_path / "proxy-settings.json").write_text(json.dumps({"scan_window": {"start": 5}}))
    settings()
    assert not sw.is_open()


def test_settings_api_and_import(settings, monkeypatch) -> None:
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from dast.ai import bedrock_client
    from dast.proxy.api.context import DashboardContext
    from dast.proxy.api.settings_routes import make_router
    monkeypatch.setattr(bedrock_client, "set_tiered_models", lambda **_k: None)
    at(monkeypatch, "2026-12-21T12:00")
    app = FastAPI()
    app.include_router(make_router(DashboardContext(
        store=None, scan_queue=asyncio.Queue(), scan_config={}, settings=settings())))
    client = TestClient(app)
    window = {"start": "09:00", "end": "10:00", "timezone": "UTC"}
    saved = client.post("/api/settings/scan-window", json={"window": window}).json()
    assert saved["ok"] and saved["open"] is False
    assert client.post("/api/settings/scan-window", json={"window": {"start": "x"}}).status_code == 400
    assert client.get("/api/settings/scan-window").json()["open"] is False
    assert client.post("/api/settings/import", json={"scan_window": {"start": "x"}}).status_code == 400
    exported = client.get("/api/settings").json()
    client.post("/api/settings/scan-window", json={"window": None})
    assert sw.is_open()
    assert client.post("/api/settings/import", json=exported).status_code == 200
    assert not sw.is_open()


# ── the scan queue ─────────────────────────────────────────────────────

def test_scan_cut_by_closing_time_runs_again_when_the_window_opens(monkeypatch) -> None:
    """The cut scan leaves no verdict, keeps its class restriction, and is not
    dropped as a duplicate of itself."""
    from types import SimpleNamespace
    from unittest.mock import AsyncMock, MagicMock

    from dast.proxy.scan_queue_state import ScanQueueState
    from dast.proxy.session_store import SessionStore
    from dast.proxy.workers.scan_worker import run_scan_worker
    monkeypatch.setattr(sw, "_POLL_S", 0.01)
    monkeypatch.setattr("dast.proxy.plugin_manager.log_event", lambda *a, **k: None)

    store = SessionStore()
    entry_id = store.new_entry("GET", "http://a.test/x?id=1", {}, None, source="proxy")
    store.complete_entry(entry_id, status=200, response_headers={}, response_body=b"ok", duration_ms=1)
    entry = store.get_entry(entry_id)
    entry.only_attack_types = ["sqli"]
    store.ai_mode = True
    restrictions, verdict_while_closed = [], []

    async def checks(target, *_a, **_k):
        restrictions.append(target.only_attack_types)
        if len(restrictions) == 1:
            close(monkeypatch)
            await asyncio.sleep(30)
        return SimpleNamespace(findings=[], observations=[], agents_ran=[], suggested_followups=[],
                               blockers=[], needs=[], agent_runs=[], not_tested={})
    monkeypatch.setattr("dast.scanners.active_checks.run_active_checks", checks)

    queue_state = ScanQueueState()
    runner = MagicMock()
    runner._store, runner._scan_queue, runner._scan_queue_state = store, asyncio.Queue(), queue_state
    runner._workers, runner._proxy_port, runner._ai_model_id = 1, 8080, None
    runner._engine_config = {}
    runner._settings.is_in_scope = MagicMock(return_value=True)
    runner._plugin_manager.dispatch_active = AsyncMock()

    async def scenario():
        worker = asyncio.create_task(run_scan_worker(runner, MagicMock(), MagicMock()))
        queue_state.enqueue(entry_id, "GET", entry.url, entry.host)
        await runner._scan_queue.put(entry_id)
        for _ in range(200):
            await asyncio.sleep(0.01)
            if queue_state.pending and not sw.is_open():
                break
        await asyncio.sleep(0.05)
        verdict_while_closed.append((entry.scan_result, len(restrictions), len(queue_state.pending)))
        sw.reset()
        for _ in range(200):
            await asyncio.sleep(0.01)
            if entry.scan_result == "safe":
                break
        worker.cancel()
        await asyncio.gather(worker, return_exceptions=True)

    asyncio.run(scenario())
    assert verdict_while_closed == [(None, 1, 1)]
    assert restrictions == [["sqli"], ["sqli"]]
    assert entry.scan_result == "safe"
