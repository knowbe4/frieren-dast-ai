"""
SSRF agent — server-side request forgery via OOB callback + inline response detection.
Payloads from ssrf.yaml. {{COLLAB_HOST}}, {{COLLAB_PORT}}, {{TOKEN}} substituted at runtime.

Two further surfaces live in their own modules: request values that choose the backend the
server talks to (``upstream_probe``), and what a server-side fetch reaches, ``file://`` and
the server's own loopback ports (``ssrf_sinks``).
"""

from __future__ import annotations

import asyncio
import re
from typing import TYPE_CHECKING, List, Optional

from dast.agents import probe_common
from dast.agents.ssrf_sinks import compare_loopback_ports, metadata_structure, read_local_file
from dast.agents.upstream_probe import probe_backend_selectors
from dast.ai.agent_base import AgentFinding, VulnAgent
from dast.ai.mutator import build_mutator_context, next_payload
from dast.agents.block_detector import detect_block
from dast.agents.payload_filter import get_filtered_payloads
from dast.discovery.backend_selector import STRONG, URL_VALUE, find_backend_selectors
from dast.payloads.loader import get_payloads, get_value
from dast.scanners.active_checks import _fmt_http_pair, _send
from dast.scanners import collaborator as collab_api
from dast.utils.logger import get_logger

if TYPE_CHECKING:
    import httpx
    from dast.scanners.active_checks import CheckTarget
    from dast.scanners.collaborator import CollaboratorService

logger = get_logger(__name__)


_GRAPHQL_ECHO_RE = re.compile(
    r'"errors"\s*:\s*\[.*?"(to be one of|expected type|provided invalid value|'
    r'variable \$|coercion|enum value)',
    re.IGNORECASE | re.DOTALL,
)


def _is_graphql_echo(response_text: str, payload: str) -> bool:
    """
    Returns True when the response is a GraphQL validation error that merely
    echoes the payload back (e.g. 'Expected X to be one of: ...'). In this
    case the server rejected the value at the schema layer and never made any
    outbound request — the payload reflection is not SSRF evidence.
    """
    text_lower = response_text.lower()
    if '"errors"' not in text_lower:
        return False
    if not _GRAPHQL_ECHO_RE.search(response_text):
        return False
    # The payload URL must appear verbatim in the error text (it was echoed)
    return payload.lower() in text_lower


def _resolve(template: str, host: str, port: int, token: str) -> str:
    return (
        template
        .replace("{{COLLAB_HOST}}", host)
        .replace("{{COLLAB_PORT}}", str(port))
        .replace("{{TOKEN}}", token)
    )


# Cloud metadata endpoints whose readable body IS the SSRF impact (5-B-2).
_METADATA_TARGET_RE = re.compile(
    r"169\.254\.169\.254|metadata\.google\.internal|169\.254\.170\.2|100\.100\.100\.200",
    re.IGNORECASE,
)

# Long credential-shaped values (AWS keys, JWTs, opaque tokens) — redacted to a
# short prefix before the metadata body leaves the agent (no full secrets in
# findings/reports; the evidence stays verifiable by shape, not by value).
_SECRET_VALUE_RE = re.compile(r"([A-Za-z0-9+/=_.\-]{24,})")


def _redact_secrets(text: str) -> str:
    """Redact credential-shaped values to a 6-char prefix + marker."""
    return _SECRET_VALUE_RE.sub(lambda m: m.group(1)[:6] + "…[redacted]", text)


class SsrfAgent(VulnAgent):
    name = "SSRF Agent"
    attack_type = "ssrf"
    description = "Tests for SSRF via OOB callbacks and internal response signatures"

    async def run(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        collaborator: Optional["CollaboratorService"] = None,
    ) -> List[AgentFinding]:
        if collaborator is None:
            return []

        # The caller names the server the target talks to: the URL that matters is in that
        # server's answer, so no parameter below would ever carry it.
        selectors = find_backend_selectors(target.url, target.params)
        backend_findings = await probe_backend_selectors(
            self, target, client, selectors, collaborator, _send)
        if backend_findings:
            return backend_findings

        url_keywords = get_value("ssrf", "url_param_keywords") or []
        url_params = [
            p for p in target.params
            if any(kw in p["name"].lower() for kw in url_keywords)
        ]

        # Layer 3: also target params observed carrying URL-like values in call chains
        if target.discovery_context and target.discovery_context.call_edges:
            seen_names = {p["name"] for p in url_params}
            for edge in target.discovery_context.call_edges:
                if edge.target_url == target.url:
                    extra = next(
                        (p for p in target.params if p["name"] == edge.target_param and p["name"] not in seen_names),
                        None,
                    )
                    if extra and ("http" in edge.sample_value.lower() or "/" in edge.sample_value):
                        url_params.append(extra)
                        seen_names.add(extra["name"])
                        logger.debug(
                            "SSRF agent: added param from call chain",
                            param=extra["name"],
                            source=edge.source_url,
                        )

        # A parameter whose value is a URL, whatever its name.
        url_valued = {s.param for s in selectors if s.kind == URL_VALUE and s.confidence == STRONG}
        url_params += [p for p in target.params
                       if p["name"] in url_valued and p.get("location") != "path" and p not in url_params]

        if not url_params:
            return []

        # Layer 2: add sibling hosts from service graph as additional internal probe targets
        extra_internal: list = []
        if target.service_context and target.service_context.sibling_hosts:
            for sibling in target.service_context.sibling_hosts:
                extra_internal.append(f"http://{sibling}/")
                extra_internal.append(f"https://{sibling}/")
            logger.debug(
                "SSRF agent: probing sibling hosts from service graph",
                url=target.url,
                siblings=target.service_context.sibling_hosts,
            )

        internal_sigs = get_value("ssrf", "internal_response_signatures") or []
        internal_re = re.compile("|".join(re.escape(s) for s in internal_sigs), re.IGNORECASE) if internal_sigs else None

        findings: List[AgentFinding] = []

        for param in url_params:
            finding = await self._probe_param(
                target, client, param, collaborator, internal_re, extra_internal
            )
            fetched = finding is not None and finding.bypass_validation
            findings.extend(f for f in (finding, *await self._probe_reach(
                target, client, param, fetched, param["name"] in url_valued)) if f)
            if any(f.bypass_validation for f in findings):
                return findings

        return findings

    async def _probe_reach(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        param: dict,
        fetched: bool,
        url_valued: bool,
    ) -> List[AgentFinding]:
        """What else the server opens through ``param``: local files, and loopback ports.

        Files are always tried, because a fetch that cannot leave the network, or that no
        callback can prove, still reads them. Ports cost more requests, so they are compared
        only when the server is known to fetch, or the parameter normally holds a URL."""
        findings: List[AgentFinding] = []

        async def fetch(url: str):
            return await self._send_probe(target, client, param, url)

        baseline = await fetch(str(param.get("value", "")))
        if baseline is None:
            return []
        common = {"cwe": "CWE-918", "attack_type": "ssrf", "parameter": param["name"],
                  "url": target.url, "request_method": target.method}

        file = await read_local_file(fetch, baseline.text, spellings=fetched or url_valued)
        if file is not None:
            raw_request, raw_response = _fmt_http_pair(file.response)
            if file.proven:
                evidence = (f"The server opened {file.url} and the answer contains the file ({file.snippet}). The "
                            "original request and a file that does not exist give no such content.")
            else:
                evidence = (f"{file.url} and a file that does not exist give different answers, twice in a row: the "
                            "server appears to open file:// addresses, but the content was not seen.")
            findings.append(AgentFinding(
                title="Local File Read via Server-Side Fetch (file://)" if file.proven
                else "Server-Side Fetch Appears to Accept file://",
                severity="critical" if file.proven else "medium",
                evidence=evidence, payload=file.url, bypass_validation=file.proven,
                raw_response_snippet=file.snippet, raw_request=raw_request, raw_response=raw_response,
                proof_level=3 if file.proven else 2, proof_step="local_file" if file.proven else "file_existence",
                **common))

        if fetched or url_valued:
            ports = await compare_loopback_ports(fetch, baseline.text)
            if ports is not None:
                raw_request, raw_response = _fmt_http_pair(ports.open_response or ports.closed_response)
                findings.append(AgentFinding(
                    title="Loopback Port Scan via Server-Side Fetch (SSRF)",
                    severity="high" if ports.proven and ports.answering else "medium",
                    evidence=f"The server connects to its own loopback address: {ports.summary}.",
                    payload="http://127.0.0.1:<port>/", bypass_validation=ports.proven,
                    raw_request=raw_request, raw_response=raw_response,
                    proof_level=3 if ports.proven else 2, proof_step="loopback_ports", **common))
        return findings

    async def _probe_param(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        param: dict,
        collaborator: "CollaboratorService",
        internal_re: Optional[re.Pattern],
        extra_internal_urls: Optional[list] = None,
    ) -> Optional[AgentFinding]:
        # OOB probes — filtered to groups relevant for this target
        oob_templates = get_filtered_payloads("ssrf", target) or (
            get_payloads("ssrf", "oob_http") + get_payloads("ssrf", "internal_probe")
        )
        # 5-B-2: redirect-chain bypass group — always worth one probe when a
        # collaborator is available (the allowlist sees the collaborator, the
        # server-side fetch follows our 302 to internal space).
        # Backends that cannot serve our 302 (interactsh) skip the group — it
        # could never produce its follow/<token> proof there.
        if collab_api.supports(collaborator, "redirect", default=True):
            oob_templates = list(oob_templates) + list(get_payloads("ssrf", "redirect_chain"))
        payloads_to_try = []
        token_map = {}
        tech_context = build_mutator_context(target, "ssrf")

        for template in oob_templates:
            token = collaborator.issue_token()
            # Per-token host (interactsh: <token>.<cid><nonce>.<domain>) so even a
            # DNS-only callback is attributable; the local listener's host as-is.
            resolved = _resolve(template, collab_api.callback_host(collaborator, token),
                                collaborator.port, token)
            # Replace literal decimal-encoded IP (no template vars)
            if "{{" not in resolved:
                payloads_to_try.append((resolved, token))
                token_map[resolved] = token

        def _check_oob_hit(
            payload: str, token: str, resp: "Optional[httpx.Response]",
        ) -> Optional[AgentFinding]:
            # 5-B-2 redirect-chain proof: the payload pointed the collaborator's
            # 302 back at /follow/<TOKEN> — if the fetch FOLLOWED the redirect,
            # that second-stage request landed here. Deterministic allowlist-
            # bypass proof (redirect/ prefix distinguishes the group).
            if payload.startswith(f"http://{collaborator.host}:{collaborator.port}/redirect/") \
                    and collaborator.was_hit(f"follow/{token}"):
                raw_request, raw_response = _fmt_http_pair(resp) if resp else ("", "")
                return AgentFinding(
                    title="SSRF via Redirect-Chain Allowlist Bypass",
                    severity="critical",
                    cwe="CWE-918",
                    attack_type="ssrf",
                    evidence=(
                        f"The server fetched the collaborator URL (allowlisted as "
                        f"external) and FOLLOWED its 302 — the second-stage request "
                        f"to follow/{token} landed on the collaborator. URL "
                        f"allowlists that trust the initial host are bypassed via "
                        f"redirect chains. Internal redirects served by the "
                        f"collaborator reach private/metadata space only."
                    ),
                    payload=payload,
                    parameter=param["name"],
                    url=target.url,
                    request_method=target.method,
                    bypass_validation=True,
                    raw_request=raw_request,
                    raw_response=raw_response,
                )

            if collaborator.was_hit(token):
                raw_request, raw_response = _fmt_http_pair(resp) if resp else ("", "")
                if collab_api.hit_protocols(collaborator, token) == {"dns"}:
                    # DNS lookup only, no fetch: proves the host was RESOLVED, not
                    # requested — a URL validator, link-preview or WAF also does
                    # that. Report the interaction, let the validator adjudicate.
                    return AgentFinding(
                        title="External Service Interaction (DNS) — Possible Blind SSRF",
                        severity="medium",
                        cwe="CWE-918",
                        attack_type="ssrf",
                        evidence=(f"DNS lookup of the collaborator host for token {token!r} "
                                  f"was observed, but no HTTP request — the server resolved "
                                  f"the attacker-controlled host; a fetch is not proven."),
                        payload=payload,
                        parameter=param["name"],
                        url=target.url,
                        request_method=target.method,
                        bypass_validation=False,
                        raw_request=raw_request,
                        raw_response=raw_response,
                    )
                return AgentFinding(
                    title="Server-Side Request Forgery (SSRF)",
                    severity="high",
                    cwe="CWE-918",
                    attack_type="ssrf",
                    evidence=f"OOB callback received for token {token!r} — server fetched attacker-controlled URL",
                    payload=payload,
                    parameter=param["name"],
                    url=target.url,
                    request_method=target.method,
                    bypass_validation=True,
                    raw_request=raw_request,
                    raw_response=raw_response,
                )
            return None

        sent_oob: List[tuple] = []
        baseline_cache: dict = {}
        for payload, token in payloads_to_try:
            resp = await self._send_probe(target, client, param, payload)
            sent_oob.append((payload, token, resp))

            # Opportunistic zero-sleep OOB check: catches instant callbacks
            # (and synchronous test doubles) without sleeping per payload.
            hit_finding = _check_oob_hit(payload, token, resp)
            if hit_finding is not None:
                return hit_finding

            # Inline: check for internal service responses.
            # Guard: GraphQL type/enum validation errors echo the payload back verbatim —
            # the internal URL appears in "Expected X to be one of: ..." and the server
            # never made any outbound request. Discard if the match is inside an errors block.
            if resp and internal_re and internal_re.search(resp.text):
                if _is_graphql_echo(resp.text, payload):
                    continue
                raw_request, raw_response = _fmt_http_pair(resp)
                # 5-B-2 impact: when the hit is a cloud metadata endpoint, the
                # response body IS the impact — attach it (capped + redacted,
                # no full secrets) so the finding demonstrates readable impact
                # instead of mere detection.
                extract_data = None
                structural = None
                if _METADATA_TARGET_RE.search(payload):
                    extract_data = {
                        "note": "cloud metadata readable via SSRF (GET read-only; capped + redacted)",
                        "metadata_body": _redact_secrets(resp.text)[:800],
                    }
                    shape = metadata_structure(resp.text)
                    if shape:
                        if "baseline" not in baseline_cache:
                            base = await self._send_probe(target, client, param, param.get("value", ""))
                            baseline_cache["baseline"] = base.text if base is not None else None
                        base_text = baseline_cache["baseline"]
                        # Proof only when the original request does NOT already
                        # return that document (and we could fetch the baseline).
                        if base_text is not None and metadata_structure(base_text) != shape:
                            structural = shape
                            extract_data["structure"] = shape
                return AgentFinding(
                    title="Server-Side Request Forgery (SSRF) — Internal Response Detected",
                    severity="critical",
                    cwe="CWE-918",
                    attack_type="ssrf",
                    evidence=(
                        f"Internal service response pattern detected in body for payload {payload!r}"
                        + (f"; response has the structure of a real cloud metadata document "
                           f"({structural}) absent from the baseline" if structural else "")
                    ),
                    payload=payload,
                    parameter=param["name"],
                    url=target.url,
                    request_method=target.method,
                    # Structural metadata match absent from the baseline is a
                    # deterministic proof; a bare signature match is not.
                    bypass_validation=bool(structural),
                    raw_request=raw_request,
                    raw_response=raw_response,
                    extracted_data=extract_data,
                )

            # Blocked? Only invoke the LLM WAF-bypass mutator when a defence
            # actually blocked this probe (matches sqli_agent discipline and
            # avoids burning budget on every clean 200 OK).
            if resp is not None:
                verdict = detect_block(resp.status_code, resp.text)
                if verdict.is_block:
                    self.observe("waf_block", payload=payload, signal=verdict.signal)
                    mutation = await next_payload(
                        attack_type="ssrf",
                        original_payload=payload,
                        parameter=param["name"],
                        response_status=resp.status_code,
                        response_snippet=resp.text[:400],
                        iteration=0,
                        tech_context=tech_context,
                    )
                    if mutation:
                        mut_token = collaborator.issue_token()
                        mut_payload = _resolve(
                            mutation.payload,
                            collab_api.callback_host(collaborator, mut_token),
                            collaborator.port, mut_token,
                        )
                        await self._send_probe(target, client, param, mut_payload)
                        await asyncio.sleep(collab_api.settle_seconds(collaborator, 1.5))
                        await collab_api.sync(collaborator)
                        if collaborator.was_hit(mut_token) and \
                                collab_api.hit_protocols(collaborator, mut_token) != {"dns"}:
                            self.observe("waf_bypass", payload=mut_payload, signal="OOB callback via mutated bypass payload")
                            return AgentFinding(
                                title="Server-Side Request Forgery (SSRF)",
                                severity="high",
                                cwe="CWE-918",
                                attack_type="ssrf",
                                evidence=f"OOB callback via bypass payload: {mutation.rationale}",
                                payload=mut_payload,
                                parameter=param["name"],
                                url=target.url,
                                request_method=target.method,
                                bypass_validation=True,
                            )

        # Single consolidated OOB settle wait per parameter (replaces per-payload
        # 1.5s sleeps that burned >30s/param on non-vulnerable endpoints).
        if sent_oob:
            await asyncio.sleep(collab_api.settle_seconds(collaborator, 1.5))
            await collab_api.sync(collaborator)
            for payload, token, resp in sent_oob:
                hit_finding = _check_oob_hit(payload, token, resp)
                if hit_finding is not None:
                    return hit_finding

        # Layer 2: probe sibling hosts from service graph
        # These are real services in the same application — SSRF into them is high impact
        if extra_internal_urls:
            # Fetch baseline with the original param value so we can compare response sizes
            baseline_resp = await self._send_probe(target, client, param, param.get("value", ""))
            baseline_len = len(baseline_resp.text) if baseline_resp else 0

            for internal_url in extra_internal_urls:
                resp = await self._send_probe(target, client, param, internal_url)
                if resp is None:
                    continue
                # Only flag when: status < 400 AND response length differs meaningfully from baseline.
                # An endpoint that ignores the param entirely returns the same size regardless —
                # that's not SSRF, it's a parameter being silently dropped.
                if resp.status_code >= 400:
                    continue
                probe_len = len(resp.text)
                size_ratio = probe_len / baseline_len if baseline_len > 0 else 1.0
                if 0.85 <= size_ratio <= 1.15 and baseline_len > 0:
                    # Response is within 15% of baseline — param likely ignored
                    continue
                return AgentFinding(
                    title="Server-Side Request Forgery (SSRF) — Internal Service Reached",
                    severity="critical",
                    cwe="CWE-918",
                    attack_type="ssrf",
                    evidence=(
                        f"Injecting sibling service URL {internal_url!r} returned "
                        f"status {resp.status_code} (baseline: {baseline_resp.status_code if baseline_resp else 'N/A'}, "
                        f"size change: {baseline_len} → {probe_len} bytes) — server fetched the internal URL"
                    ),
                    payload=internal_url,
                    parameter=param["name"],
                    url=target.url,
                    request_method=target.method,
                    bypass_validation=False,  # LLM validator confirms — could be coincidental
                )

        return None

    async def _send_probe(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        param: dict,
        payload: str,
    ):
        return await probe_common.send_probe(
            target, client, param, payload, send=_send,
            locations=probe_common.LOCATIONS_NO_PATH,
        )


from dast.ai.coordinator import Coordinator
Coordinator.register(SsrfAgent)
