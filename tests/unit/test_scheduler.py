"""Recurring autonomous runs."""

import asyncio
import json

import pytest
from click.testing import CliRunner

from dast.proxy.scheduler import (
    MIN_INTERVAL_MINUTES,
    RunScheduler,
    ScheduleBook,
    copilot_is_running,
)

_RUN = {"objective": "map and test the app", "focus_hosts": ["app.test"], "profile_slug": "admin"}


@pytest.fixture
def book(tmp_path):
    return ScheduleBook(tmp_path)


class _Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


class TestScheduleBook:
    def test_add_list_remove(self, book) -> None:
        s = book.add("nightly", 60, _RUN)
        (row,) = book.listing(now=5.0)
        assert row["name"] == "nightly" and row["next_run_at"] == 5.0  # never ran → due
        assert book.remove(s["id"]) and book.listing() == []
        assert not book.remove("nightly")

    @pytest.mark.parametrize("run,msg", [
        ({"objective": "x", "profile": "admin", "profle_slug": "typo"}, "unexpected field"),
        ({"focus_hosts": ["a"]}, "objective required"),
        ({"objective": "x", "mode": "yolo"}, "mode must be"),
    ])
    def test_run_body_validated_like_the_api(self, book, run, msg) -> None:
        with pytest.raises(ValueError, match=msg):
            book.add("bad", 60, run)

    def test_interval_floor_and_unique_name(self, book) -> None:
        with pytest.raises(ValueError, match=">="):
            book.add("fast", MIN_INTERVAL_MINUTES - 1, _RUN)
        book.add("n", 60, _RUN)
        with pytest.raises(ValueError, match="already exists"):
            book.add("n", 60, _RUN)

    def test_enable_toggle(self, book) -> None:
        book.add("n", 60, _RUN)
        assert book.set_enabled("n", False)
        assert book.listing()[0]["enabled"] is False
        assert not book.set_enabled("missing", True)

    def test_corrupt_file_is_ignored(self, book) -> None:
        book.defs_path.parent.mkdir(parents=True, exist_ok=True)
        book.defs_path.write_text("{not json")
        assert book.definitions() == []


class TestRunScheduler:
    def _sched(self, book, clock, running=None, fail=False):
        launched = []

        def launch(run):
            if fail:
                raise RuntimeError("could not start")
            sid = f"s{len(launched)}"
            launched.append((sid, run))
            return sid

        return RunScheduler(book, launch, lambda sid: sid in (running or set()), clock), launched

    def test_fires_when_due_then_waits_interval(self, book) -> None:
        clock = _Clock()
        book.add("n", 10, _RUN)
        sched, launched = self._sched(book, clock)
        assert sched.tick() == ["s0"]
        assert launched[0][1] == _RUN
        clock.t += 9 * 60
        assert sched.tick() == []
        clock.t += 61
        assert sched.tick() == ["s1"]

    def test_never_overlaps_itself(self, book) -> None:
        clock = _Clock()
        book.add("n", 10, _RUN)
        running = set()
        sched, _ = self._sched(book, clock, running)
        assert sched.tick() == ["s0"]
        running.add("s0")
        clock.t += 11 * 60
        assert sched.tick() == []
        assert book.listing()[0]["skipped_overlap"] == 1

    def test_failed_start_recorded_and_not_retried_in_tight_loop(self, book) -> None:
        clock = _Clock()
        book.add("n", 10, _RUN)
        sched, _ = self._sched(book, clock, fail=True)
        assert sched.tick() == []
        row = book.listing()[0]
        assert row["last_error"] == "could not start"
        clock.t += 30
        assert sched.tick() == []  # waits an interval, not every tick
        assert book.state()[row["id"]]["last_run_at"] == clock.t - 30

    def test_disabled_never_fires(self, book) -> None:
        book.add("n", 10, _RUN, enabled=False)
        sched, _ = self._sched(book, _Clock())
        assert sched.tick() == []

    def test_cadence_survives_restart(self, book) -> None:
        clock = _Clock()
        book.add("n", 10, _RUN)
        self._sched(book, clock)[0].tick()
        clock.t += 5 * 60
        fresh, _ = self._sched(ScheduleBook(book.defs_path.parent), clock)
        assert fresh.tick() == []  # restart does not re-fire early

    def test_hand_edited_invalid_run_is_not_launched(self, book) -> None:
        book.add("n", 10, _RUN)
        defs = book.definitions()
        defs[0]["run"] = {"objective": "x", "profile_slg": "typo"}
        book.defs_path.write_text(json.dumps(defs))
        sched, launched = self._sched(book, _Clock())
        assert sched.tick() == [] and launched == []
        assert "invalid run" in book.listing()[0]["last_error"]


def test_is_running_reads_session_and_autonomous_status() -> None:
    class _Svc:
        def session_dict(self, sid):
            return {"a": {"status": "running"}, "b": {"status": "idle", "autonomous": {"status": "paused"}},
                    "c": {"status": "idle", "autonomous": {"status": "completed"}}}.get(sid, {})
    running = copilot_is_running(_Svc())
    assert running("a") and running("b") and not running("c") and not running("zz")


def test_cli_add_list_remove(tmp_path, monkeypatch) -> None:
    from dast.cli import main
    monkeypatch.setattr("dast.proxy.scheduler._dir", lambda: tmp_path)
    r = CliRunner()
    out = r.invoke(main, ["schedule", "add", "--name", "nightly", "--every", "60",
                          "--run-json", json.dumps(_RUN)])
    assert out.exit_code == 0, out.output
    assert "nightly" in r.invoke(main, ["schedule", "list"]).output
    bad = r.invoke(main, ["schedule", "add", "--name", "x", "--every", "60",
                          "--run-json", '{"objective": "x", "profile_slg": "a"}'])
    assert bad.exit_code != 0 and "unexpected field" in bad.output
    assert r.invoke(main, ["schedule", "remove", "nightly"]).exit_code == 0


def test_routes(tmp_path, monkeypatch) -> None:
    from fastapi.testclient import TestClient
    from dast.proxy.dashboard_server import build_app
    from dast.proxy.session_store import SessionStore

    async def _noop(ctx):
        return None

    monkeypatch.setattr("dast.proxy.api.status_routes.prefetch_ai_status", _noop)
    monkeypatch.setattr("dast.proxy.scheduler._dir", lambda: tmp_path)
    app = build_app(store=SessionStore(), scan_queue=asyncio.Queue())
    with TestClient(app, base_url="http://127.0.0.1") as c:
        r = c.post("/api/schedules", json={"name": "n", "every_minutes": 30, "run": _RUN})
        assert r.status_code == 200, r.text
        assert [s["name"] for s in c.get("/api/schedules").json()["schedules"]] == ["n"]
        assert c.post("/api/schedules", json={"name": "m", "every_minutes": 30,
                                              "run": {"objective": "x", "profle": "a"}}).status_code == 400
        assert c.post("/api/schedules/n/enabled", json={"enabled": False}).json() == {"ok": True}
        assert c.delete("/api/schedules/n").json() == {"ok": True}
        assert c.delete("/api/schedules/n").status_code == 404
