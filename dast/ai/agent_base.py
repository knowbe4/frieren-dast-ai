"""
Base class for all specialized vulnerability agents.

Each agent targets a single vulnerability class, embeds its own
LLM system prompt, and returns structured AgentFinding objects.
Agents that find deterministic evidence (e.g. secret patterns) can
set bypass_validation=True to skip the LLM exploit-validator step.

Safety policy — all agents MUST follow:
  - Time-based blind payloads (SLEEP, WAITFOR) allowed with max 5s delay
  - No destructive SQL (DROP, TRUNCATE, DELETE without WHERE)
  - No OS commands that write, delete, or modify files
  - No payloads that exhaust CPU/memory/connections
  - Detection only: observe server behaviour, never modify application state
"""

from __future__ import annotations

import asyncio
from abc import ABC, abstractmethod
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Dict, List, Optional

from dast.utils.logger import get_logger

if TYPE_CHECKING:
    import httpx
    from dast.scanners.collaborator import CollaboratorService
    from dast.scanners.active_checks import CheckTarget

logger = get_logger(__name__)


@dataclass
class TargetDirective:
    """Per-agent targeting directive produced by Coordinator signals or LLM Planner."""
    agent: str
    focus_params: List[str] = field(default_factory=list)
    encoding_hint: str = ""
    hypothesis: str = ""


def get_target_directive(target: object, attack_type: str) -> Optional[TargetDirective]:
    """Return normalized ``TargetDirective`` for ``attack_type`` on ``target``, if any."""
    raw_map = getattr(target, "target_directives", None)
    if not isinstance(raw_map, dict) or not attack_type:
        return None
    entry = raw_map.get(attack_type)
    if isinstance(entry, TargetDirective):
        return entry
    if isinstance(entry, dict):
        focus = [str(p) for p in (entry.get("focus_params") or []) if str(p).strip()]
        return TargetDirective(
            agent=str(entry.get("agent") or attack_type),
            focus_params=focus,
            encoding_hint=str(entry.get("encoding_hint") or ""),
            hypothesis=str(entry.get("hypothesis") or ""),
        )
    return None


def prioritize_target_params(target: "CheckTarget", attack_type: str) -> "CheckTarget":
    """Return ``target`` with ``directive.focus_params`` moved to the front of ``params``.

    Returns ``target`` unchanged when no ``focus_params`` apply or the order is already
    optimal, preserving object identity for callers and unit tests.
    """
    params = getattr(target, "params", None)
    if not isinstance(params, list) or len(params) <= 1:
        return target
    directive = get_target_directive(target, attack_type)
    if directive is None or not directive.focus_params:
        return target

    focus_order = [p.strip().lower() for p in directive.focus_params if p.strip()]
    if not focus_order:
        return target

    focused: List[dict] = []
    used_indices: set = set()
    for fname in focus_order:
        for idx, p in enumerate(params):
            if idx in used_indices:
                continue
            if str(p.get("name", "")).lower() == fname:
                focused.append(p)
                used_indices.add(idx)

    if not focused:
        return target

    rest_primary: List[dict] = []
    rest_secondary: List[dict] = []
    for idx, p in enumerate(params):
        if idx in used_indices:
            continue
        if p.get("location") in ("header", "cookie"):
            rest_secondary.append(p)
        else:
            rest_primary.append(p)

    reordered = focused + rest_primary + rest_secondary
    if reordered == params:
        return target
    try:
        return replace(target, params=reordered)
    except Exception:
        return target


@dataclass
class AgentObservation:
    """
    Non-finding signal from an agent — observations that don't constitute a
    vulnerability but inform the coordinator and session intelligence:
    - WAF blocked a payload (payload_prefix + block signal)
    - WAF bypass succeeded (a payload got through after earlier blocks)
    - Rate limiting observed (429 / Retry-After)
    - Endpoint returned structural error (wrong schema, 404)
    """
    attack_type: str
    kind: str          # "waf_block" | "waf_bypass" | "rate_limit" | "structural_error" | "no_signal"
    payload: str = ""
    signal: str = ""   # what the server returned that indicates this kind


@dataclass
class AgentFinding:
    title: str
    severity: str           # critical | high | medium | low | info
    cwe: str
    attack_type: str
    evidence: str
    payload: str
    parameter: str
    url: str
    request_method: str
    confirmed: bool = True
    bypass_validation: bool = False  # skip LLM validator for deterministic findings
    ai_validated: bool = False  # True only when the red-team LLM call succeeded and returned a verdict
    needs_review: bool = False  # True when the AI validator could not run (offline/errored) but
                                # pattern confidence was plausible — held for human review, NOT confirmed
    reasoning: str = ""
    raw_response_snippet: str = ""
    browser_confirmed: Optional[bool] = None   # None = not attempted, True/False = browser result
    browser_confirm_reason: str = ""           # "confirmed" | "csp_or_sink" | "timeout" | "error:..."
    raw_request: str = ""        # original intercepted request (baseline)
    raw_response: str = ""       # original intercepted response (baseline)
    probe_request: str = ""      # exploit proof request (when a before/after pair exists)
    probe_response: str = ""     # exploit proof response
    # Read-only data extracted while proving impact (e.g. DBMS version/name/user
    # for SQLi). Keys are free-form; presence means the injection was exploited,
    # not merely detected. Rendered as concrete proof in the dashboard.
    extracted_data: Dict[str, str] = field(default_factory=dict)
    confidence: Optional[float] = None  # red-team final confidence (None = not validated)
    # Proof ladder: the PoE level THIS oracle reached (0-4) and its
    # name. Deterministic, set by the agent; derive_poe trusts it over the
    # generic field-based inference (a URLDNS callback is PoE 2, not 3).
    proof_level: Optional[int] = None
    proof_step: str = ""
    # Downstream render/execution URL for cross-endpoint second-order findings
    # (Stored XSS, Second-Order SSTI, Second-Order SQLi) when sink != source url.
    sink_url: str = ""


class VulnAgent(ABC):
    """
    Abstract base for a single-class vulnerability agent.

    Subclasses implement `run()` to probe a CheckTarget and return
    a list of AgentFinding objects. Each agent is responsible for:
      - Generating payloads (static list or LLM-generated)
      - Sending requests via the shared httpx client
      - Analysing responses (deterministically or via LLM)
      - Returning only confirmed findings

    Agents may also accumulate AgentObservations during run() by calling
    self.observe(...). The coordinator collects these via self.observations
    after run_safe() completes and feeds them into session intelligence.
    """

    # Agent metadata — subclasses must set these
    name: str = ""
    attack_type: str = ""
    description: str = ""

    # Agents that drive a browser through the live MITM proxy (XSS confirmation)
    # must be constructed with the scan's proxy port instead of the default 8080.
    accepts_proxy_port: bool = False

    def __init__(self) -> None:
        self.observations: List[AgentObservation] = []
        # Number of probes this agent actually sent during run(). Reset by
        # run_safe(); incremented by active_checks._send via the task-local
        # _CURRENT_AGENT contextvar. Zero probes + zero findings means the
        # agent self-gated (nothing applicable here) — not that the attack
        # class was tested and found absent.
        self.probe_count: int = 0
        # How many of those got no answer. Requests that all timed out tested nothing.
        self.unanswered_count: int = 0
        # Probes the HTTP client refused to send (not part of probe_count), and
        # why the last one was refused.
        self.unsent_count: int = 0
        self.unsent_reason: str = ""
        # Payloads that cannot exist where they were aimed, such as a line break
        # inside a header. Not sent, and not a gap in the test.
        self.skipped_count: int = 0
        # Why the last run_safe() crashed, "" when it completed. An empty result
        # from a crashed agent is not evidence that the class is absent.
        self.error: str = ""

    @property
    def unanswered(self) -> bool:
        """It tried to probe and got no answer to any request, sent or not."""
        return self.probe_count + self.unsent_count > 0 and self.probe_count <= self.unanswered_count

    @property
    def unsent_summary(self) -> str:
        """How many of its probes never left the scanner, "" when all did."""
        if not self.unsent_count:
            return ""
        total = self.probe_count + self.unsent_count
        return f"{self.unsent_count} of {total} probes could not be sent ({self.unsent_reason})"

    def observe(self, kind: str, payload: str = "", signal: str = "") -> None:
        """Record a non-finding observation for the coordinator to consume."""
        self.observations.append(AgentObservation(
            attack_type=self.attack_type,
            kind=kind,
            payload=payload,
            signal=signal[:200],
        ))

    def directive_for(self, target: object) -> Optional[TargetDirective]:
        """Return any Coordinator/Planner ``TargetDirective`` for this agent."""
        return get_target_directive(target, self.attack_type)

    @abstractmethod
    async def run(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        collaborator: Optional["CollaboratorService"] = None,
    ) -> List[AgentFinding]:
        """Run this agent against target; return findings (empty list if none)."""

    async def run_safe(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        collaborator: Optional["CollaboratorService"] = None,
    ) -> List[AgentFinding]:
        """Wrapper that catches all exceptions so one agent can't kill others."""
        from dast.scanners.active_checks import _CURRENT_AGENT

        self.probe_count = 0
        self.unanswered_count = 0
        self.unsent_count = 0
        self.unsent_reason = ""
        self.skipped_count = 0
        self.error = ""
        token = _CURRENT_AGENT.set(self)
        try:
            effective_target = prioritize_target_params(target, self.attack_type)
            findings = await self.run(effective_target, client, collaborator)
            if not findings:
                if self.unsent_count:
                    self.error = self.unsent_summary
                elif self.unanswered:
                    self.error = "the target answered none of its requests"
            return findings
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.error = str(exc)[:200] or type(exc).__name__
            logger.warning("Agent crashed", agent=type(self).__name__, url=getattr(target, "url", ""), error=str(exc))
            return []
        finally:
            _CURRENT_AGENT.reset(token)
