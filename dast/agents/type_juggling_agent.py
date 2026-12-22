"""Type juggling agent: a secret compared with a loose operator (PHP ``==``, ``strcmp``).

A loose comparison converts the types first, so a value of another type can equal any
secret: JSON ``true``, JSON ``0`` (PHP before 8, and MySQL), or a list where PHP's
``strcmp`` expects text (``password[]=x``, PHP before 8).

Proof: the value of the wrong type is accepted as the captured, valid secret is, while two
wrong strings and a value of the wrong type that cannot match anything are refused. An
application that ignores the secret, or answers a wrong type with an error, gives no
finding. A clean parameter costs two or three refused attempts, so no account is locked.

Hash collisions of the ``0e…`` kind are not tested: they need a known stored hash.
"""

from __future__ import annotations

import dataclasses
import json
import re
from typing import TYPE_CHECKING, Any, List, Optional, Set, Tuple
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from dast.agents import probe_common
from dast.agents.logic_oracle import features, usable
from dast.ai.agent_base import AgentFinding, VulnAgent
from dast.ai.coordinator import Coordinator
from dast.proxy.plugin_manager import log_event
from dast.scanners.active_checks import _fmt_http_pair, _send
from dast.utils.logger import get_logger

if TYPE_CHECKING:
    import httpx
    from dast.scanners.active_checks import CheckTarget
    from dast.scanners.collaborator import CollaboratorService

logger = get_logger(__name__)

SECRET_NAME_RE = re.compile(
    r"passw|passwd|pwd|passphrase|passcode|^pass$|^pin$|_pin$|otp|secret|token|signature|^sig$|hmac|"
    r"^hash$|_hash$|api_?key|licen[sc]e|coupon|voucher|(?:reset|verify|verification|access)_?code",
    re.IGNORECASE)
_ANTI_FORGERY_RE = re.compile(r"csrf|xsrf|nonce|captcha|requestverification|authenticity", re.IGNORECASE)
_WRONG = ("zqdwrongone", "zqdwrongtwo")
_OMIT = object()
_MAX_PARAMS = 2


@dataclasses.dataclass(frozen=True)
class _Trick:
    value: Any          # what is sent in place of the secret
    control: Any        # the same kind of change, which no comparison accepts
    shown: str
    why: str


_JSON_TRICKS = (
    _Trick(True, False, "true", "a loose comparison of true with any text is true"),
    _Trick(0, 1, "0", "PHP before 8 and MySQL turn text into the number 0"),
)
_FORM_TRICKS = (
    _Trick(["zqd"], _OMIT, "[]=zqd", "strcmp() of a list returns null, which loosely equals 0 (PHP before 8)"),
)


def secret_params(target: "CheckTarget") -> List[dict]:
    return [p for p in (target.params or [])
            if p.get("location") in ("query", "body") and p.get("value")
            and SECRET_NAME_RE.search(p.get("name") or "")
            and not _ANTI_FORGERY_RE.search(p.get("name") or "")]


def _is_json(target: "CheckTarget") -> bool:
    return "json" in (target.headers or {}).get("content-type", "").lower()


def _replace_in_json(node: Any, key: str, value: Any) -> bool:
    """Set the first ``key`` found, at any depth. False when there is none."""
    if isinstance(node, dict):
        if key in node:
            if value is _OMIT:
                del node[key]
            else:
                node[key] = value
            return True
        return any(_replace_in_json(child, key, value) for child in node.values())
    if isinstance(node, list):
        return any(_replace_in_json(child, key, value) for child in node)
    return False


def _replace_pair(encoded: str, name: str, value: Any) -> Optional[str]:
    pairs, found = [], False
    for key, old in parse_qsl(encoded, keep_blank_values=True):
        if key != name:
            pairs.append((key, old))
            continue
        found = True
        if isinstance(value, list):
            pairs.append((f"{name}[]", value[0]))
        elif value is not _OMIT:
            pairs.append((name, str(value)))
    return urlencode(pairs) if found else None


def with_secret(target: "CheckTarget", param: dict, value: Any) -> Optional[Tuple[str, Optional[str]]]:
    """(url, body) with ``param`` set to ``value``, or None when it is not where expected."""
    name = param["name"]
    if param["location"] == "query":
        parts = urlsplit(target.url)
        query = _replace_pair(parts.query, name, value)
        return None if query is None else (urlunsplit(parts._replace(query=query)), target.body)
    if not _is_json(target):
        body = _replace_pair(target.body or "", name, value)
        return None if body is None else (target.url, body)
    try:
        document = json.loads(target.body or "")
    except ValueError:
        return None
    if not _replace_in_json(document, name.rsplit(".", 1)[-1], value):
        return None
    return target.url, json.dumps(document)


class TypeJugglingAgent(VulnAgent):
    name = "Type Juggling Agent"
    attack_type = "type_juggling"
    description = (
        "Loose comparison of a password, code, token or signature: a value of another "
        "type (true, 0, a list) is accepted as if it were the secret"
    )

    async def run(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        collaborator: Optional["CollaboratorService"] = None,
    ) -> List[AgentFinding]:
        for param in secret_params(target)[:_MAX_PARAMS]:
            finding = await self._probe(target, client, param)
            if finding:
                return [finding]
        return []

    async def _probe(self, target: "CheckTarget", client: "httpx.AsyncClient",
                     param: dict) -> Optional[AgentFinding]:
        async def attempt(value: Any = None, original: bool = False) -> Optional["httpx.Response"]:
            fresh = target
            if getattr(target, "csrf_form", None):
                fresh = await probe_common._with_fresh_csrf(target, client, param, _send)
            request = (fresh.url, fresh.body) if original else with_secret(fresh, param, value)
            if request is None:
                return None
            # Without the shared cookie jar: a session opened by an accepted attempt
            # must not make the next, refused one look accepted.
            return await _send(client, target.method, request[0], target.headers, request[1],
                               use_cookie_jar=False)

        refused = await attempt(_WRONG[0])
        if not usable(refused):
            return None
        in_json = param["location"] == "body" and _is_json(target)
        accepted: Optional["httpx.Response"] = None
        for trick in _JSON_TRICKS if in_json else _FORM_TRICKS:
            tried = await attempt(trick.value)
            if not usable(tried) or _said(tried) == _said(refused):
                continue
            if accepted is None:
                accepted = await attempt(original=True)
                if not usable(accepted):
                    return None
            marks = _marks([accepted, tried], [refused])
            if not marks or tried.status_code != accepted.status_code:
                continue
            others = [refused, await attempt(_WRONG[1]), await attempt(trick.control)]
            again = await attempt(trick.value)
            if not all(usable(r) for r in (*others, again)):
                continue
            marks = _marks([accepted, tried, again], others)
            if marks:
                return self._finding(target, param, trick, tried, others[1], sorted(marks, key=len)[-1])
        return None

    def _finding(self, target: "CheckTarget", param: dict, trick: _Trick, proof: "httpx.Response",
                 refused: "httpx.Response", mark: str) -> AgentFinding:
        name = param["name"]
        raw_request, raw_response = _fmt_http_pair(proof)
        log_event("agent", "finding", f"Loose comparison of '{name}' on {target.url}",
                  url=target.url, finding="Type Juggling", source="agent")
        return AgentFinding(
            title=f"Loose Comparison Accepts Any '{name}'",
            severity="critical" if re.search(r"pass|pwd|otp|pin", name, re.IGNORECASE) else "high",
            cwe="CWE-1024",
            attack_type=self.attack_type,
            evidence=(
                f"'{name}' sent as {trick.shown} was accepted twice, like the captured valid value: "
                f"'{mark}' is in those answers only. Two wrong strings and a control of the same kind "
                f"were refused. Cause: {trick.why}.\n\n"
                f"Answer to a wrong value:\n{_fmt_http_pair(refused)[1][:1500]}"),
            payload=f"{name}{'' if trick.shown.startswith('[') else '='}{trick.shown}",
            parameter=name,
            url=target.url,
            request_method=target.method,
            bypass_validation=True,
            proof_level=3,
            proof_step="accepted in place of the secret",
            probe_request=raw_request,
            probe_response=raw_response,
            reasoning="Compare with a strict, constant-time function (hash_equals, password_verify) "
                      "and refuse values that are not text.",
        )


def _said(resp: "httpx.Response") -> Set[str]:
    return features(resp, "zqd")


def _marks(accepted: list, refused: list) -> Set[str]:
    return set.intersection(*map(_said, accepted)) - set.union(*map(_said, refused))


Coordinator.register(TypeJugglingAgent)
