"""Proof that a value is evaluated as a query expression, from page content alone.

Four probes: two expressions that are true and two that are false, written so that
no single character or word separates the true pair from the false pair. An
application that treats the value as text, or a filter that blocks some character,
cannot sort the four answers by truth. Only an interpreter of that query language can.

The proof is something readable: a word or a status that both true answers have and
both false answers lack (or the other way round), seen again when the four probes are
repeated in reverse order.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Awaitable, Callable, FrozenSet, Optional, Set, Tuple
from urllib.parse import quote, quote_plus

if TYPE_CHECKING:
    import httpx

_WORD_RE = re.compile(r"\w{2,}")
_READ_CHARS = 200_000
# Answers of a filter in front of the application or of an overloaded one, not of a query.
_NOT_AN_ANSWER = frozenset({403, 406, 429})

SendValue = Callable[[str], Awaitable[Optional["httpx.Response"]]]


@dataclass(frozen=True)
class LogicProbe:
    """``true_a``/``false_a`` and ``true_b``/``false_b``; the ``b`` pair negates the ``a`` pair."""

    true_a: str
    false_a: str
    true_b: str
    false_b: str


@dataclass(frozen=True)
class LogicProof:
    probe: LogicProbe
    witness: str
    true_response: "httpx.Response"
    false_response: "httpx.Response"


def _usable(resp: Optional["httpx.Response"]) -> bool:
    return resp is not None and resp.status_code < 500 and resp.status_code not in _NOT_AN_ANSWER


def _features(resp: "httpx.Response", payload: str) -> Set[str]:
    """What the answer says, without the echo of the payload that caused it."""
    text = f"{resp.text[:_READ_CHARS]} {resp.headers.get('location', '')}"
    for echo in {payload, html.escape(payload), html.escape(payload, quote=False),
                 quote(payload), quote(payload, safe=""), quote_plus(payload)}:
        text = text.replace(echo, " ")
    return set(_WORD_RE.findall(text)) | {f"HTTP status {resp.status_code}"}


def _witnesses(true_side: list, false_side: list, ignore: FrozenSet[str]) -> Set[Tuple[str, bool]]:
    """(feature, whether it marks the true answers) for each feature that separates the sides."""
    in_true, in_false = set.intersection(*true_side), set.intersection(*false_side)
    any_true, any_false = set.union(*true_side), set.union(*false_side)
    return {(f, True) for f in in_true - any_false - ignore} \
        | {(f, False) for f in in_false - any_true - ignore}


async def prove_logic(send: SendValue, probe: LogicProbe) -> Optional[LogicProof]:
    """Two requests when the answers do not differ, eight for a proof."""
    payloads = (probe.true_a, probe.false_a, probe.true_b, probe.false_b)
    ignore = frozenset(word for payload in payloads for word in _WORD_RE.findall(payload))

    seen = {}
    for payload in payloads:
        resp = await send(payload)
        if not _usable(resp):
            return None
        seen[payload] = resp
        if payload == probe.false_a and not _witnesses(
                [_features(seen[probe.true_a], probe.true_a)], [_features(resp, payload)], ignore):
            return None

    def found(answers: dict) -> Set[Tuple[str, bool]]:
        return _witnesses([_features(answers[p], p) for p in (probe.true_a, probe.true_b)],
                          [_features(answers[p], p) for p in (probe.false_a, probe.false_b)], ignore)

    witnesses = found(seen)
    if not witnesses:
        return None
    again = {}
    for payload in reversed(payloads):
        resp = await send(payload)
        if not _usable(resp):
            return None
        again[payload] = resp
    witnesses &= found(again)
    if not witnesses:
        return None
    # The status says more than a word, then a longer word more than a shorter one.
    word, marks_true = max(witnesses, key=lambda w: (w[0].startswith("HTTP status"), len(w[0]), w))
    witness = f"'{word}', only in the {'true' if marks_true else 'false'} answers"
    return LogicProof(probe, witness, seen[probe.true_a], seen[probe.false_a])


async def prove_error(send: SendValue, breaking: str, harmless: str,
                      signature: "re.Pattern[str]") -> Optional["httpx.Response"]:
    """The answer to ``breaking`` when it carries an interpreter error, twice, that a
    harmless value of similar length does not cause."""
    first = await send(breaking)
    if first is None or not signature.search(_without_echo(first, breaking)):
        return None
    control = await send(harmless)
    if control is None or signature.search(_without_echo(control, harmless)):
        return None
    second = await send(breaking)
    return first if second is not None and signature.search(_without_echo(second, breaking)) else None


def _without_echo(resp: "httpx.Response", payload: str) -> str:
    return resp.text[:_READ_CHARS].replace(payload, " ").replace(html.escape(payload), " ")


def broad_match_allowed(method: str, param_names: "list[str]") -> bool:
    """Whether a value that matches every record may be sent. On a write request it
    could select every record for the write, so only reads and sign-in forms qualify."""
    if method.upper() in ("GET", "HEAD"):
        return True
    names = " ".join(param_names).lower()
    return method.upper() == "POST" and ("passw" in names or "pwd" in names)
