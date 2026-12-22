"""Record LLM calls to a file and play them back without a network.

A wrong decision by the assistant is hard to test: the next run may answer
something else, and every try costs money. Recording once (``LLM_RECORD_FILE``)
and replaying (``LLM_REPLAY_FILE``) turns it into an ordinary test that needs no
API key. Off by default.

A request is found again by a hash of its text. Two kinds of value are taken out
before hashing and before anything is written:

  - secrets (credentials, cookies, tokens), so none reaches the file;
  - values that differ on every run (record ids, times, local ports), which
    would otherwise make every request look new.

Each becomes a numbered mark. On playback the marks in the stored answer are
filled with the values of the live request, so an answer such as "look at entry
<id>" points at the entry of this run.

The file still holds what the target answered. Treat it like a scan report.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional

from dast.utils.logger import get_logger

logger = get_logger(__name__)

# Order matters where two patterns can match the same text: the first one wins.
_SECRET_KEYS = (r"password|passwd|pwd|secret|client_secret|api[_-]?key|access_?token|refresh_?token|"
                r"id_token|auth_?token|session_?id|sessid|phpsessid|jsessionid|csrf_?token|x-api-key")
_PATTERNS = (
    ("secret", re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}(?:\.[A-Za-z0-9_-]*)?")),
    ("secret", re.compile(r"(?i)\b(?:bearer|basic)\s+([A-Za-z0-9+/._~=-]{8,})")),
    ("secret", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|(?:AKIA|ASIA)[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{20,}|"
                          r"xox[abprs]-[A-Za-z0-9-]{10,})")),
    ("secret", re.compile(r"(?i)\b(?:set-)?cookie[\"'\\]*\s*[:=]\s*[\"'\\]*([^\r\n\"'\\]{3,})")),
    ("secret", re.compile(rf"(?i)\b(?:{_SECRET_KEYS})[\"'\\]*\s*[:=]\s*[\"'\\]*([^\s\"'\\,&;<>{{}}\[\]()]{{3,}})")),
    ("uuid", re.compile(r"\b[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\b")),
    ("entry", re.compile(r"\b1\d{12}-\d+\b")),
    ("time", re.compile(r"\b20\d\d-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d\d:?\d\d)?")),
    ("time", re.compile(r"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d\d [A-Z][a-z]{2} 20\d\d \d\d:\d\d:\d\d GMT")),
    ("duration", re.compile(r"(?i)\b(?:elapsed|duration|latency)(?:_ms|_s)?[\"'\\]*\s*[:=]\s*(\d+(?:\.\d+)?)")),
    ("host", re.compile(r"\b(?:127\.0\.0\.1|localhost):\d{2,5}\b")),
)
# A value this long is replaced wherever it appears, not only next to its label.
_SPREAD_MIN = 8
_MARK_RE = re.compile(r"<<(?:" + "|".join(sorted({kind for kind, _ in _PATTERNS})) + r"):\d+>>")


class UnknownRequestError(RuntimeError):
    """Strict playback met a request that was never recorded."""


class SafetyBlockReplay(RuntimeError):
    """The recorded call had been refused by the provider's safety filter."""


class _Scrubber:
    """Replaces secrets and per-run values by numbered marks, one numbering per
    request, in order of appearance."""

    def __init__(self) -> None:
        self.marks: Dict[str, str] = {}      # value -> mark
        self._count: Dict[str, int] = defaultdict(int)

    def _mark(self, kind: str, value: str) -> str:
        if value not in self.marks:
            self._count[kind] += 1
            self.marks[value] = f"<<{kind}:{self._count[kind]}>>"
        return self.marks[value]

    def request(self, text: str) -> str:
        for kind, pattern in _PATTERNS:
            text = pattern.sub(lambda m, kind=kind: self._replace(kind, m), text)
        return self._spread(text)

    def answer(self, text: str) -> str:
        """An answer may repeat values of its request. Of the rest only secrets
        are taken out: another per-run value has no live counterpart to restore."""
        text = self._spread(text)
        for kind, pattern in _PATTERNS:
            if kind == "secret":
                text = pattern.sub(lambda m: self._replace("secret", m), text)
        return text

    def _replace(self, kind: str, match: "re.Match[str]") -> str:
        group = 1 if match.re.groups else 0
        value = match.group(group)
        if _MARK_RE.fullmatch(value):
            return match.group(0)
        start, end = match.start(group) - match.start(), match.end(group) - match.start()
        whole = match.group(0)
        return whole[:start] + self._mark(kind, value) + whole[end:]

    def _spread(self, text: str) -> str:
        for value in sorted(self.marks, key=len, reverse=True):
            if len(value) >= _SPREAD_MIN:
                text = text.replace(value, self.marks[value])
        return text

    def restore(self, text: str) -> str:
        values = {mark: value for value, mark in self.marks.items()}
        return _MARK_RE.sub(lambda m: values.get(m.group(0), m.group(0)), text)


def _walk(value: Any, change: Any) -> Any:
    if isinstance(value, str):
        return change(value)
    if isinstance(value, list):
        return [_walk(item, change) for item in value]
    if isinstance(value, dict):
        return {key: _walk(item, change) for key, item in value.items()}
    return value


class _Request:
    """One request as the file sees it. Provider and model are left out, so a
    recording plays under whatever provider the machine has configured."""

    def __init__(self, system: str, user: str, max_tokens: int, temperature: Optional[float],
                 schema: Optional[Dict[str, Any]], image_b64: Optional[str]) -> None:
        self.scrubber = _Scrubber()
        # The user text first: it holds the live values, so its numbering does not
        # move when the fixed instructions change.
        user = self.scrubber.request(user)
        self.fields = {
            "user": user, "system": self.scrubber.request(system), "max_tokens": max_tokens,
            "temperature": temperature, "schema": schema,
            "image": hashlib.sha256(image_b64.encode()).hexdigest() if image_b64 else None,
        }
        self.key = hashlib.sha256(
            json.dumps(self.fields, sort_keys=True).encode("utf-8", "replace")).hexdigest()


_lock = threading.Lock()
_loaded = False
_record_path: Optional[Path] = None
_answers: Optional[Dict[str, List[dict]]] = None   # None = not replaying
_served: Dict[str, int] = {}
_strict = True
_misses: List[str] = []


def record_to(path: "str | Path") -> None:
    """Append every call to ``path`` (owner-only)."""
    global _record_path, _answers, _loaded
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    os.close(os.open(target, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600))
    target.chmod(0o600)
    with _lock:
        _record_path, _answers, _loaded = target, None, True


def replay_from(path: "str | Path", strict: bool = True) -> None:
    """Answer from ``path``. Strict: a request that is not there is an error;
    otherwise it goes to the provider."""
    global _record_path, _answers, _strict, _loaded
    answers: Dict[str, List[dict]] = defaultdict(list)
    for number, line in enumerate(Path(path).expanduser().read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            answers[row["key"]].append(row)
        except (ValueError, KeyError, TypeError) as exc:
            raise ValueError(f"{path}, line {number}: not a recorded call") from exc
    with _lock:
        _record_path, _answers, _strict, _loaded = None, dict(answers), strict, True
        _served.clear()
        _misses.clear()


def off() -> None:
    global _record_path, _answers, _loaded
    with _lock:
        _record_path, _answers, _loaded = None, None, True
        _served.clear()
        _misses.clear()


def misses() -> List[str]:
    """What strict playback could not answer. Callers of the LLM layer degrade on
    any error, so a test must check this is empty."""
    with _lock:
        return list(_misses)


def _load_settings() -> None:
    global _loaded
    if _loaded:
        return
    from dast.config import settings
    if settings.llm_record_file and settings.llm_replay_file:
        raise ValueError("set LLM_RECORD_FILE or LLM_REPLAY_FILE, not both")
    if settings.llm_replay_file:
        replay_from(settings.llm_replay_file, strict=settings.llm_replay_strict)
    elif settings.llm_record_file:
        record_to(settings.llm_record_file)
    _loaded = True


def replay(**request: Any) -> Optional[Dict[str, Any]]:
    """The recorded answer to this request, or None to call the provider.

    The same request recorded several times gets its answers in that order; after
    the last one, the last one repeats."""
    _load_settings()
    if _answers is None:
        return None
    wanted = _Request(**request)
    with _lock:
        rows = _answers.get(wanted.key)
        if rows:
            index = _served.get(wanted.key, 0)
            _served[wanted.key] = index + 1
            row = rows[min(index, len(rows) - 1)]
        elif not _strict:
            return None
        else:
            problem = _describe_miss(wanted, _answers)
            _misses.append(problem)
    if not rows:
        logger.error("LLM playback: request was never recorded", detail=problem)
        raise UnknownRequestError(problem)
    if row.get("blocked"):
        raise SafetyBlockReplay("recorded call was refused by the provider's safety filter")
    return _walk(row["answer"], wanted.scrubber.restore)


def record(answer: Optional[Dict[str, Any]], *, purpose: str = "", model: str = "",
           **request: Any) -> None:
    """Append one finished call; ``answer`` None = refused by the safety filter.
    Never raises: a full disk must not break a scan."""
    _load_settings()
    path = _record_path
    if path is None:
        return
    seen = _Request(**request)
    row: Dict[str, Any] = {"key": seen.key, "purpose": purpose, "model": model, "request": seen.fields}
    if answer is None:
        row["blocked"] = True
    else:
        row["answer"] = _walk(answer, seen.scrubber.answer)
    try:
        with _lock, path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(row) + "\n")
    except (OSError, TypeError, ValueError) as exc:
        logger.warning("could not record LLM call", error=str(exc))


def _describe_miss(wanted: _Request, answers: Dict[str, List[dict]]) -> str:
    """Where the request first departs from the most similar recorded one."""
    def shared(a: str, b: str) -> int:
        return next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))

    recorded = [row["request"] for rows in answers.values() for row in rows if row.get("request")]
    if not recorded:
        return "request was never recorded: the file is empty"
    user = wanted.fields["user"]
    nearest = max(recorded, key=lambda r: shared(str(r.get("user", "")), user))
    for field, value in wanted.fields.items():
        other = nearest.get(field)
        if other == value:
            continue
        if isinstance(value, str) and isinstance(other, str):
            at = shared(value, other)
            return (f"request was never recorded: '{field}' differs at character {at}: "
                    f"recorded {other[at:at + 60]!r}, now {value[at:at + 60]!r}")
        return f"request was never recorded: '{field}' differs"
    return "request was never recorded"
