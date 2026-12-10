"""
Recurring autonomous runs.

A schedule is "every N minutes, start this autonomous run" — the same body
POST /api/copilot/autonomous accepts (objective, focus hosts, login profile,
budget, mode, read_only ...), validated by the same parser so a schedule can
never launch a run the API would refuse (e.g. a misspelled profile key that
would start an UNAUTHENTICATED run).

Files (both under ~/.dast-ai, written atomically):
- schedules.json        — definitions; edited by the API and by `dast-ai schedule`
- schedules-state.json  — last run time / session per schedule; written only by
                          the scheduler loop, so the CLI never races it

Rules: a schedule never overlaps itself (if its previous run is still going the
tick is skipped and counted); a run that fails to start is recorded with its
error and retried on the next interval, not in a tight loop. Restarting the
proxy keeps the cadence (next run = last run + interval). Resume of an
interrupted run itself is the copilot's job (copilot_persist).
"""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from pathlib import Path
from typing import Callable, List, Optional

from dast.utils.logger import get_logger

logger = get_logger(__name__)

MIN_INTERVAL_MINUTES = 5
_RUNNING_STATES = {"running", "paused", "starting", "waiting_for_operator"}


def _dir() -> Path:
    return Path.home() / ".dast-ai"


def _read_json(path: Path, default):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return default
    except (OSError, ValueError) as exc:
        logger.warning("Unreadable scheduler file — ignoring", path=str(path), error=str(exc))
        return default


def _write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True))
    tmp.replace(path)


def validate_run(run: dict) -> Optional[str]:
    from dast.proxy.api.copilot_routes import parse_autonomous_body
    _, error = parse_autonomous_body(run)
    return error


class ScheduleBook:
    """Definitions + state on disk. Pure file I/O — no proxy needed (CLI-safe)."""

    def __init__(self, directory: Optional[Path] = None) -> None:
        d = Path(directory or _dir())
        self.defs_path = d / "schedules.json"
        self.state_path = d / "schedules-state.json"

    def definitions(self) -> List[dict]:
        data = _read_json(self.defs_path, [])
        return data if isinstance(data, list) else []

    def state(self) -> dict:
        data = _read_json(self.state_path, {})
        return data if isinstance(data, dict) else {}

    def validate(self, name: str, every_minutes, run: dict) -> Optional[str]:
        """The reason these params would be rejected (as a deliberate message),
        or None. Same checks as :meth:`add`, in the same order with identical
        messages, so a caller (the API) can surface a controlled error without
        catching — and leaking — a raw exception string."""
        name = name.strip()
        if not name:
            return "name required"
        try:
            every = int(every_minutes)
        except (TypeError, ValueError):
            return "every_minutes must be an integer"
        if every < MIN_INTERVAL_MINUTES:
            return f"every_minutes must be >= {MIN_INTERVAL_MINUTES}"
        error = validate_run(run)
        if error:
            return f"invalid run: {error}"
        if any(d.get("name") == name for d in self.definitions()):
            return f"schedule {name!r} already exists"
        return None

    def add(self, name: str, every_minutes: int, run: dict, enabled: bool = True) -> dict:
        name = name.strip()  # the stored (and looked-up) form — dedupe on it too
        problem = self.validate(name, every_minutes, run)
        if problem:
            raise ValueError(problem)
        sched = {"id": uuid.uuid4().hex[:10], "name": name,
                 "every_minutes": int(every_minutes), "run": run, "enabled": bool(enabled),
                 "created_at": time.time()}
        defs = self.definitions()
        defs.append(sched)
        _write_json(self.defs_path, defs)
        return sched

    def remove(self, key: str) -> bool:
        defs = self.definitions()
        kept = [d for d in defs if d.get("id") != key and d.get("name") != key]
        if len(kept) == len(defs):
            return False
        _write_json(self.defs_path, kept)
        return True

    def set_enabled(self, key: str, enabled: bool) -> bool:
        defs = self.definitions()
        hit = False
        for d in defs:
            if d.get("id") == key or d.get("name") == key:
                d["enabled"] = bool(enabled)
                hit = True
        if hit:
            _write_json(self.defs_path, defs)
        return hit

    def listing(self, now: Optional[float] = None) -> List[dict]:
        now = time.time() if now is None else now
        st = self.state()
        out = []
        for d in self.definitions():
            s = st.get(d.get("id"), {})
            last = s.get("last_run_at")
            out.append({**d, "last_run_at": last, "last_session_id": s.get("last_session_id"),
                        "last_error": s.get("last_error"), "skipped_overlap": s.get("skipped_overlap", 0),
                        "next_run_at": self.next_due(d, s, now)})
        return out

    @staticmethod
    def next_due(definition: dict, state: dict, now: float) -> float:
        last = state.get("last_run_at")
        if last is None:
            return now  # never ran → due now
        return float(last) + int(definition.get("every_minutes", 60)) * 60


class RunScheduler:
    """The loop that fires due schedules inside the running proxy."""

    def __init__(self, book: ScheduleBook, launch: Callable[[dict], str],
                 is_running: Callable[[str], bool], clock: Callable[[], float] = time.time) -> None:
        self.book = book
        self.launch = launch
        self.is_running = is_running
        self.clock = clock

    def tick(self) -> List[str]:
        now = self.clock()
        state = self.book.state()
        launched: List[str] = []
        changed = False
        for d in self.book.definitions():
            if not d.get("enabled", True):
                continue
            sid_key = d.get("id")
            s = state.setdefault(sid_key, {})
            if self.book.next_due(d, s, now) > now:
                continue
            prev = s.get("last_session_id")
            if prev and self.is_running(prev):
                s["skipped_overlap"] = s.get("skipped_overlap", 0) + 1
                changed = True
                continue
            s["last_run_at"] = now  # set before launching: a failure waits one interval
            changed = True
            error = validate_run(d.get("run") or {})
            if error:
                s["last_error"] = f"invalid run: {error}"
                continue
            try:
                sid = self.launch(d["run"])
            except Exception as exc:  # noqa: BLE001
                s["last_error"] = str(exc)[:300]
                logger.warning("Scheduled run failed to start", schedule=d.get("name"), error=str(exc))
                continue
            s["last_session_id"] = sid
            s["last_error"] = None
            launched.append(sid)
            logger.info("Scheduled run started", schedule=d.get("name"), session_id=sid)
        if changed:
            _write_json(self.book.state_path, state)
        return launched

    async def loop(self, interval_s: float = 30.0) -> None:
        while True:
            try:
                # On the event loop, NOT in a worker thread: launch() ends in
                # CopilotService.run_autonomous, which spawns the driver task with
                # get_running_loop() and mutates loop-owned store state. The file
                # I/O here is two small JSON files.
                self.tick()
            except Exception as exc:  # noqa: BLE001
                logger.warning("Scheduler tick failed", error=str(exc))
            await asyncio.sleep(interval_s)


def copilot_launcher(service) -> Callable[[dict], str]:
    from dast.proxy.api.copilot_routes import parse_autonomous_body

    def _launch(run: dict) -> str:
        kwargs, error = parse_autonomous_body(run)
        if error:
            raise ValueError(error)
        objective = kwargs.pop("objective")
        return service.run_autonomous(objective, **kwargs)
    return _launch


def copilot_is_running(service) -> Callable[[str], bool]:
    def _running(sid: str) -> bool:
        d = service.session_dict(sid) or {}
        auto = d.get("autonomous") or {}
        return d.get("status") in _RUNNING_STATES or auto.get("status") in _RUNNING_STATES
    return _running
