"""
Validator audit trail.

Every candidate finding the red-team validator does NOT confirm used to leave
only a log line, so an operator could not tell a correctly rejected false
positive from a real vulnerability the validator dropped (a false negative).
This module keeps a bounded, structured record of those verdicts for the
dashboard.

It is an audit trail only: the validator stays the owner of the verdict. A
record here never becomes a finding, never enters needs_review, and never
changes bench scoring.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import asdict, dataclass
from typing import Deque, List, Optional
from urllib.parse import urlparse

_MAX_RECORDS = 500
_REASON_CHARS = 300

# Ordered (substring, category): first match wins. The substrings mirror the
# fixed reason strings red_team.validate() returns; anything else is the LLM's
# own reasoning for an explicit reject.
_REASON_CATEGORIES = (
    ("deterministic fp filter", "deterministic_fp_filter"),
    ("judge rejected", "judge_rejected"),
    ("judge flagged ambiguous", "judge_ambiguous"),
    ("verdict confirmed=false", "llm_said_no"),
    ("but confidence", "below_threshold"),
    ("llm validator disabled", "validator_disabled"),
    ("ai unavailable", "ai_unavailable"),
    ("validation error", "validation_error"),
)


@dataclass(frozen=True)
class ValidatorVerdict:
    ts: float
    host: str
    method: str
    url: str
    attack_type: str
    title: str
    confidence: float
    verdict: str        # "rejected" | "held_for_review" | "error"
    category: str
    reason: str


def categorize(reason: str) -> str:
    low = (reason or "").lower().strip()
    # The judge path returns "<LLM reasoning> [<judge note>]": classify on the
    # code-owned note only, never on free text the model wrote.
    if low.endswith("]") and "[" in low:
        low = low[low.rindex("[") + 1:-1]
    for needle, category in _REASON_CATEGORIES:
        if needle in low:
            return category
    return "llm_rejected"


class ValidatorAudit:
    def __init__(self, max_records: int = _MAX_RECORDS) -> None:
        self._records: Deque[ValidatorVerdict] = deque(maxlen=max_records)
        self._lock = threading.Lock()

    def record(
        self,
        *,
        url: str,
        method: str,
        attack_type: str,
        title: str,
        confidence: float,
        verdict: str,
        reason: str,
        category: Optional[str] = None,
    ) -> ValidatorVerdict:
        rec = ValidatorVerdict(
            ts=time.time(),
            host=urlparse(url or "").netloc,
            method=(method or "").upper(),
            url=url or "",
            attack_type=attack_type or "",
            title=(title or "")[:200],
            confidence=round(float(confidence or 0.0), 3),
            verdict=verdict,
            category=category or categorize(reason),
            reason=(reason or "")[:_REASON_CHARS],
        )
        with self._lock:
            self._records.append(rec)
        return rec

    def list(
        self,
        *,
        host: Optional[str] = None,
        attack_type: Optional[str] = None,
        verdict: Optional[str] = None,
        limit: int = 100,
    ) -> List[dict]:
        with self._lock:
            records = list(self._records)
        out = [
            asdict(r) for r in reversed(records)
            if (not host or r.host == host)
            and (not attack_type or r.attack_type == attack_type)
            and (not verdict or r.verdict == verdict)
        ]
        return out[: max(0, limit)]

    def counts(self) -> dict:
        with self._lock:
            records = list(self._records)
        by: dict = {}
        for r in records:
            by[r.category] = by.get(r.category, 0) + 1
        return by

    def clear(self) -> None:
        with self._lock:
            self._records.clear()


# Process-wide trail: the coordinator writes, the dashboard route reads.
audit = ValidatorAudit()
