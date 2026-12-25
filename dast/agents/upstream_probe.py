"""
Does the target trust what its backend answers, when the caller chooses the backend?

``backend_selector`` finds a request value that names a server. This probe names one the
scanner controls (``mock_upstream``) and watches three things, each worse than the last:

  1. the target contacts it: the caller chooses the backend
  2. the answer carries a URL and the target fetches it: the backend chooses the next request
  3. that URL is ``file://`` or an internal address and the target still fetches it

Step 2 is proven by a request for an unguessable path on the scanner's server, step 3 by
the content of the file, or by how the target's answers differ.

The target must be able to reach the server. When it cannot (a remote target and no
``OOB_RESPONDER_HOST``) only step 1 is checked, through the collaborator if that one is
reachable; otherwise the value is recorded as an observation for the operator to test.
"""

from __future__ import annotations

import asyncio
import dataclasses
from typing import TYPE_CHECKING, Awaitable, Callable, List, Optional
from urllib.parse import urlsplit

from dast.agents import probe_common
from dast.agents.ssrf_sinks import (
    LocalFileRead,
    LoopbackPorts,
    compare_loopback_ports,
    metadata_structure,
    read_local_file,
)
from dast.ai.agent_base import AgentFinding, VulnAgent
from dast.discovery.backend_selector import NAME_ONLY, BackendSelector
from dast.scanners import collaborator as collab_api
from dast.scanners.active_checks import _LOOPBACK_NAMES, _fmt_http_pair, _is_local_ip, _normalise_host, _parse_ip
from dast.scanners.mock_upstream import MockUpstream, Plan
from dast.utils.logger import get_logger

if TYPE_CHECKING:
    import httpx
    from dast.scanners.active_checks import CheckTarget
    from dast.scanners.collaborator import CollaboratorService

logger = get_logger(__name__)

_CONTACT_WAIT_S = 1.5
_MAX_SELECTORS = 3
_METADATA_URLS = (
    "http://169.254.169.254/latest/meta-data/",
    "http://169.254.169.254/metadata/instance?api-version=2021-02-01",
)
# A fixed port can only be held by one probe at a time.
_fixed_port = asyncio.Semaphore(1)

SendValue = Callable[[str], Awaitable[Optional["httpx.Response"]]]


def reachable_from(target_url: str) -> bool:
    """Whether the target can be expected to reach the scanner's own server."""
    from dast.config import settings

    if settings.oob_responder_host:
        return True
    host = _normalise_host(urlsplit(target_url).hostname or "")
    if host in _LOOPBACK_NAMES or host.endswith(".localhost"):
        return True
    address = _parse_ip(host)
    return address is not None and _is_local_ip(address)


def _sender(target: "CheckTarget", client: "httpx.AsyncClient", selector: BackendSelector, send) -> SendValue:
    """Sends the target's request with another value in place of the selector's."""
    param = {"name": selector.param, "location": selector.location, "value": selector.value}

    async def send_value(value: str):
        if selector.location == "path":
            moved = dataclasses.replace(target, url=selector.place_in_path(target.url, value))
            return await send(client, moved.method, moved.url, moved.headers, moved.body)
        return await probe_common.send_probe(target, client, param, value, send=send,
                                             locations=probe_common.LOCATIONS_NO_PATH)
    return send_value


@dataclasses.dataclass
class _Outcome:
    contact: str = ""                       # the request the target made to the server
    followed: str = ""                      # "" | "document" | "redirect"
    file: Optional[LocalFileRead] = None
    ports: Optional[LoopbackPorts] = None
    metadata: str = ""
    response: Optional["httpx.Response"] = None


async def _ask(upstream: MockUpstream, send_value: SendValue, selector: BackendSelector, plan: Plan):
    upstream.plan = plan
    return await send_value(selector.render(upstream.url))


async def _examine(upstream: MockUpstream, send_value: SendValue, selector: BackendSelector) -> Optional[_Outcome]:
    from dast.config import settings

    outcome = _Outcome()
    redirects = (False,) if selector.carries_url else (False, True)
    for redirect in redirects:
        before = len(upstream.requests)
        token, stage_url = upstream.new_stage()
        response = await _ask(upstream, send_value, selector, Plan(url=stage_url, redirect=redirect))
        # Wait for a request from THIS pass, not one the previous pass already left behind
        # (upstream.requests is non-empty on the redirect pass, so a bare truthiness check
        # would return at once and only give the slow redirect-follow 0.5s to arrive).
        if not await upstream.wait_for(lambda: len(upstream.requests) > before, _CONTACT_WAIT_S):
            if before == 0:
                return None     # the target never contacted the backend at all
            continue            # it reached us earlier but did not act on this plan
        followed = await upstream.wait_for(lambda: upstream.stages[token], _CONTACT_WAIT_S)
        outcome.response = outcome.response or response
        if followed:
            outcome.followed = "redirect" if redirect else "document"
            outcome.response = response
            break
    seen = [request.summary for request in upstream.requests]
    outcome.contact = seen[0]
    if not outcome.followed:
        if selector.carries_url:
            return outcome
        # A public address also hears from strangers: the same request must come each time.
        if settings.oob_responder_host and max(map(seen.count, seen)) < 2:
            return None

    async def fetch(url: str):
        return await _ask(upstream, send_value, selector,
                          Plan(url=url, redirect=outcome.followed == "redirect"))

    if upstream.requests[0].tls:
        return outcome      # it expects a certificate: no answer reaches it
    baseline = await send_value(selector.value) if selector.kind != NAME_ONLY else None
    baseline_text = baseline.text if baseline is not None else ""
    # Tried even when the URL was not seen being followed: a filter for the scheme or the
    # host can let through exactly the addresses it should stop.
    if outcome.followed != "redirect":      # HTTP clients do not follow a redirect to file://
        outcome.file = await read_local_file(fetch, baseline_text)
    if outcome.followed:
        for url in _METADATA_URLS:
            response = await fetch(url)
            shape = metadata_structure(response.text) if response is not None else None
            if shape and shape != metadata_structure(baseline_text):
                outcome.metadata = shape
                break
        outcome.ports = await compare_loopback_ports(fetch, baseline_text)
    return outcome


def _finding(target: "CheckTarget", selector: BackendSelector, outcome: _Outcome, payload: str) -> AgentFinding:
    story = [f"The value {selector.value!r} names a backend ({selector.reason}). With the scanner's server in its "
             f"place, the target contacted that server: {outcome.contact}."]
    if outcome.followed:
        how = "in a redirect" if outcome.followed == "redirect" else "in its document"
        story.append(f"The server returned a URL {how} and the target fetched it, proven by a request for a "
                     "random path that only that answer contained.")
    proof = outcome.response
    data = {"contact": outcome.contact}
    title, severity, level, step = "Server Contacts a Backend Chosen by the Caller (SSRF)", "medium", 3, "backend_contacted"
    if outcome.followed:
        title, severity, step = "Server Fetches a URL Returned by a Caller-Chosen Backend (SSRF)", "high", "upstream_url_followed"
    if outcome.ports is not None:
        story.append(f"Internal addresses are accepted: {outcome.ports.summary}.")
        data["loopback"] = outcome.ports.summary
        proof = outcome.ports.open_response or outcome.ports.closed_response or proof
    if outcome.metadata:
        severity, level, step = "critical", 4, "cloud_metadata"
        story.append(f"The cloud metadata service answered ({outcome.metadata}).")
        data["metadata"] = outcome.metadata
    if outcome.file is not None and outcome.file.proven:
        title, severity, level, step = ("Local File Read via a URL Returned by a Caller-Chosen Backend (SSRF)",
                                        "critical", 4, "local_file")
        story.append(f"With {outcome.file.url} as that URL the answer contains the file ({outcome.file.snippet}); "
                     "a file that does not exist gives no such content.")
        data["file"] = f"{outcome.file.url}: {outcome.file.snippet}"
        proof = outcome.file.response
    elif outcome.file is not None:
        story.append(f"file:// looks accepted: {outcome.file.url} and a file that does not exist give different "
                     "answers, twice in a row. Confirm it by hand.")
        data["file"] = f"{outcome.file.url} differs from a missing file"
    raw_request, raw_response = _fmt_http_pair(proof) if proof is not None else ("", "")
    return AgentFinding(
        title=title, severity=severity, cwe="CWE-918", attack_type="ssrf", evidence=" ".join(story),
        payload=payload, parameter=selector.param, url=target.url, request_method=target.method,
        bypass_validation=True, raw_request=raw_request, raw_response=raw_response,
        raw_response_snippet=outcome.file.snippet if outcome.file else "",
        extracted_data=data if level == 4 else {}, proof_level=level, proof_step=step,
    )


async def _through_collaborator(send_value: SendValue, target: "CheckTarget", selector: BackendSelector,
                                collaborator: "CollaboratorService") -> Optional[AgentFinding]:
    """Contact only, for a target that cannot reach this machine."""
    token = collaborator.issue_token()
    value = selector.render(collab_api.callback_url(collaborator, token))
    response = await send_value(value)
    if not await probe_common.oob_confirm(collaborator, token):
        return None
    protocols = collab_api.hit_protocols(collaborator, token) or set()
    raw_request, raw_response = _fmt_http_pair(response) if response is not None else ("", "")
    only_resolved = protocols == {"dns"}
    seen = "was only resolved (DNS)" if only_resolved else "received a request from the target"
    return AgentFinding(
        title="Server Contacts a Backend Chosen by the Caller (SSRF)", severity="medium", cwe="CWE-918",
        attack_type="ssrf",
        evidence=(f"The value {selector.value!r} names a backend ({selector.reason}). With the collaborator's host in "
                  f"its place, that host {seen}. What the target does with the answer was not tested: set "
                  "OOB_RESPONDER_HOST to an address it can reach to check for file:// and internal fetches."),
        payload=value, parameter=selector.param, url=target.url, request_method=target.method,
        bypass_validation=not only_resolved, raw_request=raw_request, raw_response=raw_response,
        proof_level=2 if only_resolved else 3, proof_step="backend_resolved" if only_resolved else "backend_contacted",
    )


async def _probe(agent: VulnAgent, target: "CheckTarget", client: "httpx.AsyncClient", selector: BackendSelector,
                 collaborator: Optional["CollaboratorService"], send) -> Optional[AgentFinding]:
    send_value = _sender(target, client, selector, send)
    if not reachable_from(target.url):
        if collab_api.supports(collaborator, "dns") and not selector.carries_url:
            return await _through_collaborator(send_value, target, selector, collaborator)
        if not collab_api.supports(collaborator, "dns"):
            agent.observe("backend_selector", payload=selector.template,
                          signal=f"{selector.param}: {selector.reason}; not tested, the target cannot reach the scanner")
        return None
    async with MockUpstream() as upstream:
        outcome = await _examine(upstream, send_value, selector)
        if outcome is None:
            return None
        # A plain fetch of a URL parameter is the SSRF agent's own finding. What is new
        # here is that the ANSWER decided the next request.
        if selector.carries_url and outcome.followed != "document":
            return None
        return _finding(target, selector, outcome, selector.render(upstream.url))


async def probe_backend_selectors(agent: VulnAgent, target: "CheckTarget", client: "httpx.AsyncClient",
                                  selectors: List[BackendSelector],
                                  collaborator: Optional["CollaboratorService"], send) -> List[AgentFinding]:
    """One finding, the worst that was proven, for each value that names a backend."""
    from dast.config import settings

    findings: List[AgentFinding] = []
    for selector in selectors[:_MAX_SELECTORS]:
        try:
            if settings.oob_responder_port:
                async with _fixed_port:
                    finding = await _probe(agent, target, client, selector, collaborator, send)
            else:
                finding = await _probe(agent, target, client, selector, collaborator, send)
        except OSError as exc:
            logger.warning("backend probe could not listen", bind=settings.oob_responder_bind,
                           port=settings.oob_responder_port, error=str(exc))
            agent.observe("backend_selector", payload=selector.template,
                          signal=f"{selector.param}: {selector.reason}; not tested, the responder could not listen")
            continue
        if finding is not None:
            findings.append(finding)
    return findings
