"""
NoSQL injection agent — MongoDB operator injection and $where JavaScript injection.

Strategy:
  1. JSON body params: inject operator objects ({"$gt":""}, {"$ne":null})
  2. URL query params: inject [$gt]= / [$ne]= notation
  3. $where injection: inject JavaScript tautologies
  4. Detection: response diff (more results than baseline), error patterns, time-based

Does NOT use time-based sleep > 5s per safety policy.
"""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, List, Optional

from dast.ai.agent_base import AgentFinding, VulnAgent
from dast.ai.coordinator import Coordinator
from dast.payloads.loader import get_payloads
from dast.proxy.plugin_manager import log_event
from dast.scanners.active_checks import _fmt_http_pair, _inject_query, _send
from dast.utils.logger import get_logger

if TYPE_CHECKING:
    import httpx
    from dast.scanners.active_checks import CheckTarget
    from dast.scanners.collaborator import CollaboratorService

logger = get_logger(__name__)

# Unambiguous Mongo/NoSQL engine errors — safe for deterministic confirmation
# (bypass_validation=True) when absent from the clean baseline.
_DETERMINISTIC_NOSQL_ERROR_RE = re.compile(
    r"(\$where|operator.*not.*allowed|bson.*error|"
    r"MongoError|BSONTypeError|"
    r"Cannot use.*\$.*operator|unknown operator|"
    r"E11000|OperationFailure|WriteConflict|"
    r"SyntaxError.*javascript)",
    re.I,
)

# Softer errors that can come from safe schema validation (Mongoose CastError /
# ValidationError rejecting an injected object) or ordinary JSON.parse() errors
# ("Unexpected token"). Still surfaced as candidates, but MUST go through the
# Red Team validator rather than auto-confirming.
_SOFT_NOSQL_ERROR_RE = re.compile(
    r"(cast.*failed|CastError|ValidationError.*path|unexpected token)",
    re.I,
)

_NOSQL_ERROR_RE = re.compile(
    _DETERMINISTIC_NOSQL_ERROR_RE.pattern + "|" + _SOFT_NOSQL_ERROR_RE.pattern,
    re.I,
)

_JSON_ARRAY_RE = re.compile(r'^\s*\[')

# Explicit database write-result fields that report how many documents an
# update/delete matched or modified. A scalar filter touches one document; an
# injected operator object touches many — a deterministic operator-injection
# oracle (Juice Shop's ``PATCH /rest/products/reviews`` returns
# ``{"modified": 29, ...}``). Generic keys like single-letter ``n`` or
# arbitrary list fields are deliberately excluded to avoid false positives on
# unrelated counters/pagination.
_AFFECTED_COUNT_KEYS = (
    "modified", "nModified", "modifiedCount", "deletedCount",
    "matchedCount", "insertedCount", "upsertedCount",
)


def _affected_count(body: str) -> Optional[int]:
    """Extract the number of documents a write operation affected, if present."""
    try:
        data = json.loads(body)
    except (json.JSONDecodeError, TypeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    for key in _AFFECTED_COUNT_KEYS:
        val = data.get(key)
        if isinstance(val, bool) or not isinstance(val, int):
            continue
        return val
    return None


def _response_item_count(body: str) -> int:
    """Estimate the number of items/records in a JSON response."""
    body = body.strip()
    try:
        data = json.loads(body)
        if isinstance(data, list):
            return len(data)
        if isinstance(data, dict):
            for key in ("data", "results", "items", "records", "users", "entries"):
                val = data.get(key)
                if isinstance(val, list):
                    return len(val)
            return 1
    except (json.JSONDecodeError, TypeError, ValueError):
        return -1
    return -1


class NosqlAgent(VulnAgent):
    name = "NoSQL Injection Agent"
    attack_type = "nosql"
    description = "Tests for MongoDB operator injection and $where JavaScript injection"

    async def run(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        collaborator: Optional["CollaboratorService"] = None,
    ) -> List[AgentFinding]:
        findings: List[AgentFinding] = []

        params = [p for p in target.params if p.get("type") not in ("token", "boolean")]
        if not params:
            return []

        logger.info("nosql: testing %d param(s) on %s", len(params), target.url)

        # Get baseline response for comparison
        baseline_resp = await _send(client, target.method, target.url, target.headers, target.body)
        if not baseline_resp:
            return []
        baseline_full = baseline_resp.text
        baseline_count = _response_item_count(baseline_full)
        baseline_affected = _affected_count(baseline_full)
        # Measured on the full body: _check_response compares len(resp.text)
        # untruncated, so a truncated baseline makes any big page look "grown".
        baseline_len = len(baseline_full)
        # Error signatures are only evidence about THIS parameter when the
        # unmodified request does not already produce one (a page can contain
        # "MongoError" in a changelog/help snippet for every input).
        baseline_has_error = bool(_NOSQL_ERROR_RE.search(baseline_full))

        operator_payloads = get_payloads("nosql", "mongodb_operator") or []
        # 4-A: the old group name "where_injection" never existed in nosql.yaml —
        # the agent silently fell back to 3 hardcoded strings. The real JS-injection
        # group is mongodb_js_injection. (elasticsearch/redis_crlf groups remain
        # unwired pending tech-stack hints — see payload_filter.)
        where_payloads = get_payloads("nosql", "mongodb_js_injection") or []

        for param in params[:6]:
            param_name = param.get("name", "")
            if not param_name:
                continue

            # Phase 1: Operator injection (JSON body). $where payloads are JSON
            # objects too — a scalar field replaced by an operator object is the
            # same injection primitive whether the operator is $ne or $where.
            is_json_body = bool(target.body and target.body.strip().startswith(("{", "[")))
            if is_json_body:
                body_payloads = [str(p) for p in operator_payloads[:8]]
                body_payloads += [str(p) for p in where_payloads[:4]]
                for payload_str in body_payloads:
                    if not payload_str.startswith("{"):
                        continue
                    finding = await self._probe_json_body(
                        target, client, param_name, payload_str,
                        baseline_count, baseline_len,
                        baseline_affected=baseline_affected,
                        baseline_has_error=baseline_has_error,
                    )
                    if finding:
                        findings.append(finding)
                        return findings

            # Phase 2: Query string operator injection (param[$op]=value).
            # The yaml entries are ``[$ne]=null`` (name suffix + value); the old
            # code used the whole string as the parameter NAME and sent an empty
            # value, so the server saw a parameter literally called "q[$ne]=" and
            # the operator never reached the query parser. Split on the first "="
            # and skip the multi-parameter ``&`` variants.
            for payload in operator_payloads:
                payload_str = str(payload)
                if not payload_str.startswith("[") or "&" in payload_str:
                    continue
                suffix, _, value = payload_str.partition("=")
                injected_param = f"{param_name}{suffix}"
                url = _inject_query(target.url, injected_param, value)
                finding = await self._probe_query(
                    target, client, url, param_name, payload_str,
                    baseline_count, baseline_len,
                    baseline_affected=baseline_affected,
                    baseline_has_error=baseline_has_error,
                    is_operator_payload=True,
                )
                if finding:
                    findings.append(finding)
                    return findings

            # Phase 3: $where JavaScript injection via query string.
            for payload in (where_payloads or ['this.a==this.a', '1==1', 'function(){return true}']):
                payload_str = str(payload)
                url = _inject_query(target.url, param_name, payload_str)
                finding = await self._probe_query(
                    target, client, url, param_name, payload_str,
                    baseline_count, baseline_len,
                    baseline_affected=baseline_affected,
                    baseline_has_error=baseline_has_error,
                    is_operator_payload=False,
                )
                if finding:
                    findings.append(finding)
                    return findings

        return findings

    async def _probe_json_body(
        self, target: "CheckTarget", client: "httpx.AsyncClient",
        param_name: str, payload: str, baseline_count: int, baseline_len: int,
        baseline_affected: Optional[int] = None,
        baseline_has_error: bool = False,
    ) -> Optional[AgentFinding]:
        try:
            body_dict = json.loads(target.body)
            if not isinstance(body_dict, dict):
                return None
            if param_name not in body_dict:
                return None
            injected = dict(body_dict)
            injected[param_name] = json.loads(payload)
            new_body = json.dumps(injected)
        except (json.JSONDecodeError, TypeError, KeyError) as exc:
            logger.debug("nosql: body injection failed", param=param_name, error=str(exc))
            return None

        resp = await _send(client, target.method, target.url, target.headers, new_body, payload=payload)
        if not resp:
            return None

        return self._check_response(
            resp, target, param_name, payload, baseline_count, baseline_len,
            baseline_affected=baseline_affected,
            baseline_has_error=baseline_has_error,
            is_operator_payload=True,
        )

    async def _probe_query(
        self, target: "CheckTarget", client: "httpx.AsyncClient",
        url: str, param_name: str, payload: str,
        baseline_count: int, baseline_len: int,
        baseline_affected: Optional[int] = None,
        baseline_has_error: bool = False,
        is_operator_payload: bool = False,
    ) -> Optional[AgentFinding]:
        resp = await _send(client, target.method, url, target.headers, target.body, payload=payload)
        if not resp:
            return None

        return self._check_response(
            resp, target, param_name, payload, baseline_count, baseline_len,
            baseline_affected=baseline_affected,
            baseline_has_error=baseline_has_error,
            is_operator_payload=is_operator_payload,
        )

    def _check_response(
        self, resp: "httpx.Response", target: "CheckTarget",
        param_name: str, payload: str, baseline_count: int, baseline_len: int,
        baseline_affected: Optional[int] = None,
        baseline_has_error: bool = False,
        is_operator_payload: bool = False,
    ) -> Optional[AgentFinding]:
        full = resp.text
        body = full[:8000]

        # Deterministic oracle: replacing a scalar filter with an operator object
        # makes a single-document write affect many documents. Baseline scalar id
        # -> {"modified": 1}; operator id -> {"modified": 29}. The ONLY change is
        # the value type, so this cannot be page churn. Gated strictly to
        # operator payloads so unrelated query probes cannot trigger it.
        resp_affected = _affected_count(full) if is_operator_payload else None
        if (
            baseline_affected is not None
            and resp_affected is not None
            and resp_affected > baseline_affected
            and resp_affected > 1
            and not baseline_has_error
        ):
            raw_req, raw_resp = _fmt_http_pair(resp)
            log_event("agent", "finding",
                      f"NoSQL operator affected {resp_affected} documents on {param_name}",
                      url=target.url, finding="NoSQL operator injection", source="agent")
            return AgentFinding(
                title="NoSQL Injection — Operator Injection",
                severity="critical",
                cwe="CWE-943",
                attack_type="nosql",
                evidence=(
                    f"Parameter '{param_name}' is interpolated into a NoSQL query as an "
                    f"object: operator payload '{payload}' affected {resp_affected} "
                    f"documents, while the original scalar value affected "
                    f"{baseline_affected}. The operator changed the query predicate "
                    f"itself (multi-document write), not just the supplied value.\n\n"
                    f"Request:\n{raw_req}\n\nResponse:\n{raw_resp[:2000]}"
                ),
                confirmed=True,
                payload=payload,
                parameter=param_name,
                url=target.url,
                request_method=target.method,
                bypass_validation=True,
                raw_request=raw_req,
                raw_response=raw_resp[:2000],
            )

        # Check for NoSQL error disclosure — only when the clean baseline does
        # not already carry the same signature (baseline attribution). Only
        # unambiguous engine errors bypass validation; soft errors such as
        # Mongoose CastError (schema rejecting an operator) or generic
        # JSON.parse "Unexpected token" must go through the red-team validator.
        # A server that only repeats the rejected value ("$where") is not an engine error.
        def _signature(pattern: "re.Pattern[str]") -> "Optional[re.Match[str]]":
            return next((m for m in pattern.finditer(body)
                         if m.group(0).lower() not in payload.lower()), None)

        det_error_match = _signature(_DETERMINISTIC_NOSQL_ERROR_RE)
        error_match = det_error_match or _signature(_SOFT_NOSQL_ERROR_RE)
        if error_match and not baseline_has_error:
            raw_req, raw_resp = _fmt_http_pair(resp)
            log_event("agent", "finding",
                      f"NoSQL error: {param_name} on {target.url}",
                      url=target.url, finding="NoSQL injection error", source="agent")
            return AgentFinding(
                title="NoSQL Injection — Error Disclosure",
                severity="high",
                cwe="CWE-943",
                attack_type="nosql",
                evidence=(
                    f"Parameter '{param_name}' with payload '{payload}' triggered a "
                    f"NoSQL/MongoDB error: '{error_match.group(0)}'. The unmodified "
                    f"request does not produce this signature, so the payload reached "
                    f"the query interpreter.\n\n"
                    f"Request:\n{raw_req}\n\nResponse:\n{raw_resp[:2000]}"
                ),
                confirmed=True,
                payload=payload,
                parameter=param_name,
                url=target.url,
                request_method=target.method,
                bypass_validation=bool(det_error_match),
                raw_request=raw_req,
                raw_response=raw_resp[:2000],
            )

        # Check for response diff (more results = bypassed filter)
        resp_count = _response_item_count(full)
        resp_len = len(full)
        if baseline_count >= 0 and resp_count > baseline_count and resp_count > 1:
            raw_req, raw_resp = _fmt_http_pair(resp)
            log_event("agent", "finding",
                      f"NoSQL injection: response count diff on {param_name}",
                      url=target.url, finding="NoSQL injection", source="agent")
            return AgentFinding(
                title="NoSQL Injection — Authentication/Filter Bypass",
                severity="critical",
                cwe="CWE-943",
                attack_type="nosql",
                evidence=(
                    f"Parameter '{param_name}' with operator '{payload}' returned "
                    f"{resp_count} items vs baseline {baseline_count}. "
                    f"The operator bypassed the query filter, returning unauthorized data.\n\n"
                    f"Request:\n{raw_req}\n\nResponse:\n{raw_resp[:2000]}"
                ),
                confirmed=True,
                payload=payload,
                parameter=param_name,
                url=target.url,
                request_method=target.method,
                bypass_validation=True,
                raw_request=raw_req,
                raw_response=raw_resp[:2000],
            )

        # Significant response length change (>50% larger) can indicate bypass.
        # Kept NON-deterministic on purpose: a generic growth heuristic alone is
        # not proof, so it still goes through the LLM validator when available.
        if baseline_len > 100 and resp_len > baseline_len * 1.5 and resp.status_code == 200:
            raw_req, raw_resp = _fmt_http_pair(resp)
            return AgentFinding(
                title="NoSQL Injection — Possible Query Manipulation",
                severity="medium",
                cwe="CWE-943",
                attack_type="nosql",
                evidence=(
                    f"Parameter '{param_name}' with payload '{payload}' caused response "
                    f"body to grow from {baseline_len} to {resp_len} bytes (+{resp_len - baseline_len}). "
                    f"This may indicate the operator modified the query behaviour.\n\n"
                    f"Request:\n{raw_req}\n\nResponse:\n{raw_resp[:2000]}"
                ),
                payload=payload,
                parameter=param_name,
                url=target.url,
                request_method=target.method,
                raw_request=raw_req,
                raw_response=raw_resp[:2000],
            )

        return None


Coordinator.register(NosqlAgent)
