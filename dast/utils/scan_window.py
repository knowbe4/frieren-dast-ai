"""The hours in which this engagement may send traffic to the target.

A client often authorises testing only at given hours. The window is part of the
scope settings. With none configured (the default) everything here is a cheap
"yes". Outside the window nothing automated is sent:

  - the scan queue waits, and a scan caught by the closing time is stopped and
    put back in the queue, so half a scan is never read as "nothing found";
  - agent tools that reach the target are refused, and an autonomous run waits;
  - the proxy refuses any request tagged as Frieren's own, whoever sent it.

The operator's own browsing and single manual replays are not automated traffic
and are not blocked.
"""

from __future__ import annotations

import asyncio
import re
from datetime import datetime, time, timedelta, timezone, tzinfo
from typing import Any, Coroutine, Dict, List, Optional, Tuple, TypeVar
from zoneinfo import ZoneInfo

from dast.utils.logger import get_logger

logger = get_logger(__name__)

T = TypeVar("T")

DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
_TIME_RE = re.compile(r"([01]\d|2[0-3]):([0-5]\d)")
_POLL_S = 2.0

# Tools that only read what was already captured, record a note or transform
# text. Every other tool may reach the target and is refused outside the window,
# so a new tool is held back until someone lists it here.
OFFLINE_TOOLS = frozenset({
    "base64_decode", "base64_encode", "html_decode", "html_encode", "url_decode", "url_encode",
    "code_file", "code_list", "code_lookup_path", "code_search", "diff_responses",
    "find_backend_selectors", "get_findings", "get_history", "get_playbook", "get_transport_capability", "graphql_type_info",
    "import_scan_output", "list_login_profiles", "list_login_sessions", "oob_poll",
    "record_app_knowledge", "record_coverage", "record_finding", "record_transport_capability",
    "responder_poll", "responder_stop", "token_inventory", "triage_report",
})


class WindowClosedError(RuntimeError):
    """The authorised window is closed. Says when it opens again."""

    def __init__(self) -> None:
        super().__init__(closed_reason())


class _Window:
    def __init__(self, days: List[str], start: time, end: time, tz_name: str) -> None:
        self.days, self.start, self.end, self.tz_name = days, start, end, tz_name
        self.tz: Optional[tzinfo] = ZoneInfo(tz_name) if tz_name else None

    def _periods(self, now: datetime) -> List[Tuple[datetime, datetime]]:
        """Every opening from yesterday to a week ahead. A window that ends at or
        before its start runs past midnight and belongs to the day it opens."""
        today = now.astimezone(self.tz).date()
        periods = []
        for offset in range(-1, 9):
            day = today + timedelta(days=offset)
            if DAYS[day.weekday()] not in self.days:
                continue
            end_day = day if self.end > self.start else day + timedelta(days=1)
            periods.append((self._at(day, self.start), self._at(end_day, self.end)))
        return periods

    def _at(self, day: Any, clock: time) -> datetime:
        local = datetime.combine(day, clock)
        return local.replace(tzinfo=self.tz) if self.tz else local.astimezone()

    def is_open(self, now: datetime) -> bool:
        return any(start <= now < end for start, end in self._periods(now))

    def next_open(self, now: datetime) -> Optional[datetime]:
        return min((start for start, _ in self._periods(now) if start > now), default=None)


_window: Optional[_Window] = None
_blocked_reason = ""   # a stored window that cannot be read keeps everything closed


def _now() -> datetime:
    return datetime.now(timezone.utc)


def normalise(raw: Any) -> Dict[str, Any]:
    """Validate operator input: ``{"enabled", "days", "start", "end", "timezone"}``.
    Returns the canonical form; raises ValueError saying what is wrong."""
    if not raw:
        return {}
    if not isinstance(raw, dict):
        raise ValueError("the window must be an object")
    days = raw.get("days") if raw.get("days") is not None else list(DAYS)
    if not isinstance(days, list) or not days or any(d not in DAYS for d in days):
        raise ValueError(f"days must be a non-empty list of {', '.join(DAYS)}")
    for field in ("start", "end"):
        if not _TIME_RE.fullmatch(str(raw.get(field) or "")):
            raise ValueError(f"{field} must be a time like 09:00")
    tz_name = str(raw.get("timezone") or "").strip()
    if tz_name:
        try:
            ZoneInfo(tz_name)
        except Exception as exc:   # KeyError subclass, ValueError or OSError by input
            raise ValueError(f"unknown timezone '{tz_name}'") from exc
    return {"enabled": bool(raw.get("enabled", True)), "days": [d for d in DAYS if d in days],
            "start": raw["start"], "end": raw["end"], "timezone": tz_name}


def configure(raw: Any) -> Dict[str, Any]:
    """Apply a window (empty or disabled = no restriction). Raises ValueError."""
    global _window, _blocked_reason
    value = normalise(raw)
    _blocked_reason = ""
    _window = None
    if value and value["enabled"]:
        _window = _Window(value["days"], time.fromisoformat(value["start"]),
                          time.fromisoformat(value["end"]), value["timezone"])
    return value


def configure_stored(raw: Any) -> Dict[str, Any]:
    """Apply a window read from disk. One that cannot be read means somebody set a
    limit we no longer understand, so nothing is sent until it is fixed."""
    global _window, _blocked_reason
    try:
        return configure(raw)
    except ValueError as exc:
        _window, _blocked_reason = None, f"the saved testing window cannot be read ({exc})"
        logger.error("saved testing window is invalid; automated traffic is blocked",
                     error=str(exc))
        return raw if isinstance(raw, dict) else {}


def reset() -> None:
    configure(None)


def is_open() -> bool:
    if _blocked_reason:
        return False
    return _window is None or _window.is_open(_now())


def closed_reason() -> str:
    if _blocked_reason:
        return f"{_blocked_reason}; set it again in Settings, Scope"
    opens = _window.next_open(_now()) if _window else None
    when = opens.strftime("%a %Y-%m-%d %H:%M %Z") if opens else "unknown"
    return f"outside the authorised testing window; it opens {when}"


def status() -> Dict[str, Any]:
    opened = is_open()
    return {"configured": _window is not None or bool(_blocked_reason), "open": opened,
            "reason": "" if opened else closed_reason()}


def tool_refusal(name: str) -> Optional[Dict[str, Any]]:
    """The answer for a tool call that may not run now, or None when it may."""
    if name in OFFLINE_TOOLS or is_open():
        return None
    return {"ok": False, "window_closed": True,
            "error": f"{closed_reason()}. '{name}' can reach the target, so it did not run. "
                     "This says nothing about the target: do not record it as tested."}


async def wait_until_open() -> None:
    while not is_open():
        await asyncio.sleep(_POLL_S)


async def _wait_until_closed() -> None:
    while is_open():
        await asyncio.sleep(_POLL_S)


async def run_inside(work: Coroutine[Any, Any, T]) -> T:
    """Await ``work``, stopping it when the window closes (WindowClosedError).

    A result that arrives after closing time is refused too: its last probes may
    have been dropped, so it cannot be trusted as a clean run."""
    if not is_open():
        work.close()
        raise WindowClosedError()
    task = asyncio.ensure_future(work)
    closing = asyncio.ensure_future(_wait_until_closed())
    try:
        await asyncio.wait({task, closing}, return_when=asyncio.FIRST_COMPLETED)
        if task.done() and is_open():
            return task.result()
        raise WindowClosedError()
    finally:
        for pending in (task, closing):
            pending.cancel()
        # Let the work release its slots before the caller goes on.
        await asyncio.gather(task, closing, return_exceptions=True)
