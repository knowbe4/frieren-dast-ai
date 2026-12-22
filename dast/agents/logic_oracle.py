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
from typing import TYPE_CHECKING, Awaitable, Callable, FrozenSet, List, Optional, Set, Tuple
from urllib.parse import quote, quote_plus

from dast.agents import probe_common
from dast.ai.agent_base import AgentFinding, VulnAgent
from dast.proxy.plugin_manager import log_event
from dast.scanners.active_checks import _fmt_http_pair, _send

if TYPE_CHECKING:
    import httpx
    from dast.scanners.active_checks import CheckTarget
    from dast.scanners.collaborator import CollaboratorService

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


def usable(resp: Optional["httpx.Response"]) -> bool:
    return resp is not None and resp.status_code < 500 and resp.status_code not in _NOT_AN_ANSWER


def features(resp: "httpx.Response", payload: str) -> Set[str]:
    """What the answer says, without the echo of the payload that caused it."""
    text = f"{resp.text[:_READ_CHARS]} {resp.headers.get('location', '')}"
    for echo in {payload, html.escape(payload), html.escape(payload, quote=False),
                 quote(payload), quote(payload, safe=""), quote_plus(payload)}:
        text = text.replace(echo, " ")
    cookies = {f"cookie {line.split('=', 1)[0].strip()}" for line in resp.headers.get_list("set-cookie")}
    return set(_WORD_RE.findall(text)) | cookies | {f"HTTP status {resp.status_code}"}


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
        if not usable(resp):
            return None
        seen[payload] = resp
        if payload == probe.false_a and not _witnesses(
                [features(seen[probe.true_a], probe.true_a)], [features(resp, payload)], ignore):
            return None

    def found(answers: dict) -> Set[Tuple[str, bool]]:
        return _witnesses([features(answers[p], p) for p in (probe.true_a, probe.true_b)],
                          [features(answers[p], p) for p in (probe.false_a, probe.false_b)], ignore)

    witnesses = found(seen)
    if not witnesses:
        return None
    again = {}
    for payload in reversed(payloads):
        resp = await send(payload)
        if not usable(resp):
            return None
        again[payload] = resp
    witnesses &= found(again)
    if not witnesses:
        return None
    # The status says more than a word, then a longer word more than a shorter one.
    word, marks_true = max(witnesses, key=lambda w: (w[0].startswith("HTTP status"), len(w[0]), w))
    witness = f"'{word}', only in the {'true' if marks_true else 'false'} answers"
    return LogicProof(probe, witness, seen[probe.true_a], seen[probe.false_a])


async def _error_repeats(send: SendValue, breaking: str, signature: "re.Pattern[str]") -> bool:
    again = await send(breaking)
    return again is not None and bool(signature.search(_without_echo(again, breaking)))


def _without_echo(resp: "httpx.Response", payload: str) -> str:
    return resp.text[:_READ_CHARS].replace(payload, " ").replace(html.escape(payload), " ")


def broad_match_allowed(method: str, param_names: List[str]) -> bool:
    """Whether a value that matches every record may be sent. On a write request it
    could select every record for the write, so only reads and sign-in forms qualify."""
    if method.upper() in ("GET", "HEAD"):
        return True
    names = " ".join(param_names).lower()
    return method.upper() == "POST" and ("passw" in names or "pwd" in names)


class QueryLogicAgent(VulnAgent):
    """An agent for one query language. Subclasses say what its syntax looks like.

    Two proofs: an interpreter error that a harmless value does not cause, and the
    logic of the answers (``prove_logic``). Four to six requests on a clean parameter.
    """

    language: str = ""          # as read in a title: "LDAP"
    cwe: str = ""
    fix: str = ""
    param_name_re: "re.Pattern[str]"
    error_re: "re.Pattern[str]"
    max_params: int = 4

    def breaking(self, value: str) -> str:
        """``value`` plus text that is a syntax error in the language."""
        raise NotImplementedError

    def probes(self, value: str, broad: bool) -> List[LogicProbe]:
        """One probe per place the value may sit in, most likely first. ``broad``:
        a probe may match every record."""
        raise NotImplementedError

    async def run(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        collaborator: Optional["CollaboratorService"] = None,
    ) -> List[AgentFinding]:
        params = [p for p in (target.params or []) if self.param_name_re.search(p.get("name") or "")]
        for param in params[:self.max_params]:
            finding = await self._probe(target, client, param)
            if finding:
                return [finding]
        return []

    async def _probe(self, target: "CheckTarget", client: "httpx.AsyncClient",
                     param: dict) -> Optional[AgentFinding]:
        async def send(value: str) -> Optional["httpx.Response"]:
            return await probe_common.send_probe(target, client, param, value, send=_send)

        name, value = param["name"], str(param.get("value") or "")
        breaking, harmless = self.breaking(value), f"{value}zqd"
        broken, control = await send(breaking), await send(harmless)
        if broken is None or control is None:
            return None
        if self.error_re.search(_without_echo(broken, breaking)) \
                and not self.error_re.search(_without_echo(control, harmless)) \
                and await _error_repeats(send, breaking, self.error_re):
            return self._finding(
                target, name, breaking, broken, None,
                f"A syntax error added to '{name}' was reported by the {self.language} "
                "interpreter, twice. A harmless value was not.")

        probes = self.probes(value, broad_match_allowed(
            target.method, [p.get("name") or "" for p in target.params]))
        if features(broken, breaking) == features(control, harmless):
            probes = probes[:2]  # the syntax error changed nothing: two tries, in case it is hidden
        for probe in probes:
            proof = await prove_logic(send, probe)
            if proof:
                return self._finding(
                    target, name, probe.true_a, proof.true_response, proof.false_response,
                    f"Conditions added to '{name}' were evaluated as {self.language}. The two that "
                    "are always true and the two that are always false were told apart by "
                    f"{proof.witness}. The result was the same when repeated in reverse order.\n\n"
                    f"True:  {probe.true_a}\nTrue:  {probe.true_b}\n"
                    f"False: {probe.false_a}\nFalse: {probe.false_b}")
        return None

    def _finding(self, target: "CheckTarget", name: str, payload: str, proof: "httpx.Response",
                 contrast: Optional["httpx.Response"], evidence: str) -> AgentFinding:
        raw_request, raw_response = _fmt_http_pair(proof)
        if contrast is not None:
            evidence += f"\n\nAnswer to a false condition:\n{_fmt_http_pair(contrast)[1][:1500]}"
        log_event("agent", "finding", f"{self.language} injection on {target.url} ({name})",
                  url=target.url, finding=f"{self.language} Injection", source="agent")
        return AgentFinding(
            title=f"{self.language} Injection in '{name}'",
            severity="high",
            cwe=self.cwe,
            attack_type=self.attack_type,
            evidence=evidence,
            payload=payload,
            parameter=name,
            url=target.url,
            request_method=target.method,
            bypass_validation=True,
            proof_level=3,
            proof_step="syntax error" if contrast is None else "query logic",
            probe_request=raw_request,
            probe_response=raw_response,
            reasoning=f"The value is part of the {self.language} text. {self.fix}",
        )
