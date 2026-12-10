"""
File read agent — path traversal and local file inclusion.
Payloads from lfi.yaml. LLM mutator generates encoding bypasses when WAF strips sequences.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, List, Optional
from urllib.parse import unquote

from dast.agents import probe_common
from dast.ai.agent_base import AgentFinding, VulnAgent
from dast.ai.mutator import build_mutator_context, next_payload
from dast.agents.block_detector import detect_block
from dast.agents.payload_filter import get_filtered_payloads
from dast.payloads.loader import get_payloads, get_signatures
from dast.scanners.active_checks import _fmt_http_pair, _send
from dast.utils.logger import get_logger

if TYPE_CHECKING:
    import httpx
    from dast.scanners.active_checks import CheckTarget
    from dast.scanners.collaborator import CollaboratorService

logger = get_logger(__name__)


def _build_match_re() -> re.Pattern:
    sigs = get_signatures("lfi", "match_signatures")
    if not sigs:
        sigs = [r"root:.*:0:0:", r"\[fonts\]", r"\[boot loader\]"]
    return re.compile("|".join(sigs), re.IGNORECASE)


def _build_match_patterns() -> List[re.Pattern]:
    """One compiled regex per signature, so a match can be attributed to the
    signature family that produced it (``root:…:0:0:`` vs ``[fonts]``)."""
    sigs = get_signatures("lfi", "match_signatures")
    if not sigs:
        sigs = [r"root:.*:0:0:", r"\[fonts\]", r"\[boot loader\]"]
    return [re.compile(sig, re.IGNORECASE) for sig in sigs]


def _attributable_match(
    probe_text: str,
    baseline_text: Optional[str],
    patterns: List[re.Pattern],
) -> Optional[re.Match]:
    """Return the first file marker present in the probe response and ABSENT
    from the baseline. A marker the unmodified request already returns proves
    nothing about the payload; a new marker family does."""
    for pattern in patterns:
        match = pattern.search(probe_text)
        if match is None:
            continue
        if baseline_text is not None and pattern.search(baseline_text):
            continue
        return match
    return None


def _is_traversal_value(value: str) -> bool:
    """True when the parameter's captured value is itself a file-traversal
    payload — i.e. the request came from history already exploiting the bug."""
    decoded = value
    for _ in range(2):
        decoded = unquote(decoded)
    lowered = decoded.lower().replace("\\", "/")
    return (
        ".." in lowered
        or "/etc/passwd" in lowered
        or "win.ini" in lowered
        or "boot.ini" in lowered
    )





class FileReadAgent(VulnAgent):
    name = "File Read Agent"
    attack_type = "lfi"
    description = "Tests for path traversal and LFI with adaptive encoding bypass"

    async def run(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        collaborator: Optional["CollaboratorService"] = None,
    ) -> List[AgentFinding]:
        findings: List[AgentFinding] = []
        match_re = _build_match_re()
        match_patterns = _build_match_patterns()

        for param in target.params:
            finding = await self._probe_param(target, client, param, match_re, match_patterns)
            if finding:
                findings.append(finding)
                # Short-circuit once a deterministic file read is proven (matches
                # SqliAgent/NosqlAgent/SstiAgent): continuing to spray secondary
                # cookie/header params risks losing the confirmed finding to the
                # per-endpoint scan budget timeout.
                if finding.bypass_validation:
                    return findings

        return findings

    async def _probe_param(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        param: dict,
        match_re: re.Pattern,
        match_patterns: List[re.Pattern],
    ) -> Optional[AgentFinding]:
        seed = get_filtered_payloads("lfi", target) or (
            get_payloads("lfi", "unix") + get_payloads("lfi", "null_byte")
            + get_payloads("lfi", "canaries")
        )
        payloads_to_try = list(seed)
        tried: set = set()
        mutation_iteration = 0
        block_seen = False  # did an earlier probe on this param get blocked?
        tech_context = build_mutator_context(target, "lfi")
        original_value = str(param.get("value", ""))

        async def _send_value(value: str):
            # Shared dispatch (NO_PATH preset — historically no path injection).
            # LFI queries are sent as bare GETs (no body): a traversal probe in a
            # query param is a GET-shaped request by definition.
            request = probe_common.build_probe_request(
                target, param, value, locations=probe_common.LOCATIONS_NO_PATH)
            if request is None:
                return None
            url, headers, body = request
            if param.get("location") == "query":
                return await _send(client, "GET", url, headers, None)
            return await _send(client, target.method, url, headers, body)

        # Lazy baseline: a clean parameter must not pay an extra request unless a
        # payload response actually contains a file marker. Fetched at most once.
        baseline_resp = None
        baseline_checked = False
        baseline_text: Optional[str] = None

        for iteration, payload in enumerate(payloads_to_try):
            if payload in tried:
                continue
            tried.add(payload)

            resp = await _send_value(payload)

            if resp is not None and match_re.search(resp.text):
                if not baseline_checked:
                    baseline_checked = True
                    try:
                        baseline_resp = await _send_value(original_value)
                    except Exception as exc:
                        logger.debug("failed to capture LFI baseline", error=str(exc))
                    if baseline_resp is not None:
                        baseline_text = baseline_resp.text

                attributable = _attributable_match(resp.text, baseline_text, match_patterns)
                if attributable is not None:
                    if block_seen:
                        self.observe("waf_bypass", payload=payload, signal="payload succeeded after prior block")
                    snippet = resp.text[
                        max(0, attributable.start() - 30):attributable.end() + 80
                    ].strip()
                    raw_request, raw_response = _fmt_http_pair(resp)
                    return AgentFinding(
                        title="Path Traversal / Local File Inclusion",
                        proof_level=3,
                        proof_step="canary_file",
                        severity="high",
                        cwe="CWE-22",
                        attack_type="lfi",
                        evidence=f"File content pattern detected for payload {payload!r}",
                        payload=payload,
                        parameter=param["name"],
                        url=target.url,
                        request_method=target.method,
                        bypass_validation=True,
                        raw_response_snippet=snippet,
                        raw_request=raw_request,
                        raw_response=raw_response,
                    )

                # The baseline itself may be an exploiting request captured from
                # history: if its value is already a traversal and its response
                # shows file content, the file read is proven by that request.
                if (
                    baseline_resp is not None
                    and _is_traversal_value(original_value)
                    and match_re.search(baseline_text or "")
                ):
                    m = match_re.search(baseline_text or "")
                    snippet = baseline_text[
                        max(0, m.start() - 30):m.end() + 80
                    ].strip() if m else ""
                    raw_request, raw_response = _fmt_http_pair(baseline_resp)
                    return AgentFinding(
                        title="Path Traversal / Local File Inclusion",
                        proof_level=3,
                        proof_step="canary_file",
                        severity="high",
                        cwe="CWE-22",
                        attack_type="lfi",
                        evidence=(
                            f"Captured request value {original_value!r} already reads a local "
                            f"file: the unmodified request returns file content."
                        ),
                        payload=original_value,
                        parameter=param["name"],
                        url=target.url,
                        request_method=target.method,
                        bypass_validation=True,
                        raw_response_snippet=snippet,
                        raw_request=raw_request,
                        raw_response=raw_response,
                    )

            if resp is not None and iteration >= len(seed) - 1:
                verdict = detect_block(resp.status_code, resp.text)
                if verdict.is_block:
                    block_seen = True
                    self.observe("waf_block", payload=payload, signal=verdict.signal)
                mutation = await next_payload(
                    attack_type="lfi",
                    original_payload=payload,
                    parameter=param["name"],
                    response_status=resp.status_code,
                    response_snippet=resp.text[:400],
                    iteration=mutation_iteration,
                    tried_payloads=list(tried),
                    tech_context=tech_context,
                )
                mutation_iteration += 1
                if mutation is None:
                    break
                logger.debug(
                    "LFI mutator", param=param["name"], action=mutation.action,
                    rationale=mutation.rationale,
                )
                payloads_to_try.append(mutation.payload)

        return None


from dast.ai.coordinator import Coordinator
Coordinator.register(FileReadAgent)
