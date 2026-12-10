"""
Red-Team Exploit Validator — Stage 2 confirmation.

Inspired by the orchestrator-ai attacker simulation pattern.

After an agent produces a finding, the red-team validator:
  1. Runs deterministic FP rules (fp_filter.py) — immediate discard if matched
  2. Runs the LLM validator with a structured exploit-proof prompt that asks
     for a concrete exploitation scenario, not just "is this real?"
  3. Aggregates confidence from three independent sources:
       - Pattern strength: how strong was the agent's detection evidence
       - Browser confirmation: was JS execution confirmed in headless browser
       - LLM confidence: what the LLM reported as confidence (0.0–1.0)
     Final confidence = max(pattern_confidence, browser_confidence, llm_confidence)
  4. Returns (confirmed: bool, confidence: float, reasoning: str)

This replaces the simple Coordinator._validate() for all non-bypass findings.
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Optional, Tuple

from dast.ai.canaries import OPEN_REDIRECT_CANARY_HOST, SSTI_ARITHMETIC_PRODUCT
from dast.ai.prompt_safety import UNTRUSTED_CONTENT_DIRECTIVE, wrap_untrusted
from dast.ai.schemas import RED_TEAM_SCHEMA
from dast.utils.logger import get_logger

if TYPE_CHECKING:
    from dast.ai.agent_base import AgentFinding
    from dast.scanners.active_checks import CheckTarget

logger = get_logger(__name__)

_SYSTEM = """\
You are a senior application security analyst validating an automated scanner finding.
Review the HTTP request/response evidence, headers, and any source code context,
and answer the six closed factual criteria in ``judge_answers`` strictly and honestly.
The host code computes the final confirmed / needs_review / rejected verdict from
your factual answers (fail-closed).

You may be given source code for the relevant endpoint. Use it to:
- Identify sanitisation, encoding, or escaping that neutralises the input
- Find hidden parameters or route constraints that affect behaviour
- Spot auth guards, rate limiters, CSP, SameSite, or schema checks that block impact
- Verify vulnerable patterns (e.g. unsanitised SQL interpolation, raw innerHTML)

Respond ONLY with JSON matching this shape:
{
  "judge_answers": {
    "payload_reached_sink": true|false,
    "response_context_allows_impact": true|false,
    "differs_from_clean_or_safe_behavior": true|false,
    "no_visible_mitigation": true|false,
    "concrete_impact_evidenced": true|false,
    "ambiguous_evidence": true|false
  },
  "confirmed": true|false,
  "confidence": <0.0-1.0>,
  "exploit_scenario": "<one sentence describing the concrete security impact, or empty>",
  "reasoning": "<one sentence explaining which criteria passed or failed, referencing code if relevant>"
}

Rules:
- Answer each boolean in judge_answers independently and strictly from evidence:
  - payload_reached_sink=false for GraphQL/JSON schema validation errors, type/cast rejections, or mere string echo
  - response_context_allows_impact=false when Content-Type prevents execution (e.g. application/json for XSS) or status code disproves impact
  - differs_from_clean_or_safe_behavior=false when the response looks like normal/public behavior or a pre-existing baseline error
  - no_visible_mitigation=false when CSP, escaping, auth checks, or schema validation visibly block impact
  - concrete_impact_evidenced=false for weak hints without concrete execution, data exposure, or authorization bypass
  - ambiguous_evidence=true when the response is truncated or missing key headers/body needed to be sure
- confidence must reflect your actual certainty (0.0-1.0)
- GraphQL enum/type errors echoing input are NEVER vulnerabilities
- JSON application/json responses can NEVER execute injected JavaScript

Examples:

Finding: sqli, payload `' OR '1'='1`, response snippet contains `You have an error in your SQL syntax near ''1'='1'`.
Good: {"judge_answers": {"payload_reached_sink": true, "response_context_allows_impact": true, "differs_from_clean_or_safe_behavior": true, "no_visible_mitigation": true, "concrete_impact_evidenced": true, "ambiguous_evidence": false}, "confirmed": true, "confidence": 0.9, "exploit_scenario": "Unsanitised input reaches the SQL query and allows arbitrary query manipulation.", "reasoning": "The database echoed a raw SQL syntax error quoting the probe, proving the input reached the SQL parser unescaped."}

Finding: xss, payload `<script>alert(1)</script>`, response is application/json and the body contains `{"name":"<script>alert(1)</script>"}`.
Good: {"judge_answers": {"payload_reached_sink": false, "response_context_allows_impact": false, "differs_from_clean_or_safe_behavior": false, "no_visible_mitigation": false, "concrete_impact_evidenced": false, "ambiguous_evidence": false}, "confirmed": false, "confidence": 0.05, "exploit_scenario": "", "reasoning": "The input is reflected inside an application/json response, which a browser never parses as HTML."}"""

# Closed-question judge rubric — every positive criterion MUST be strictly True
# for code to confirm a finding. Missing/non-boolean values fail closed.
_JUDGE_REQUIRED_TRUE = (
    "payload_reached_sink",
    "response_context_allows_impact",
    "differs_from_clean_or_safe_behavior",
    "no_visible_mitigation",
    "concrete_impact_evidenced",
)


def _decide_from_judge(
    answers: dict,
    final_confidence: float,
    threshold: float,
    llm_verdict: object = None,
) -> Tuple[bool, bool, str]:
    """Deterministically compute ``(confirmed, needs_review, decision_note)``
    from the LLM's closed-question answers (fail-closed).

    Code owns the final decision:
      * any required positive criterion not strictly ``True`` -> REJECTED
      * all 5 positive criteria ``True`` but ``ambiguous_evidence`` is not
        strictly ``False`` (True, missing or non-boolean) -> HELD FOR REVIEW
        (never auto-confirmed on ambiguous evidence)
      * all 5 positive criteria ``True`` but the LLM's own verdict
        (``llm_verdict``) is ``confirmed: false`` -> HELD FOR REVIEW (the
        criteria and the verdict disagree)
      * all 5 positive criteria ``True``, not ambiguous, no disagreement, and
        confidence >= threshold -> CONFIRMED
    """
    failed = [key for key in _JUDGE_REQUIRED_TRUE if answers.get(key) is not True]
    if failed:
        return False, False, f"judge rejected ({', '.join(f'{k}=False' for k in failed)})"
    if answers.get("ambiguous_evidence") is not False:
        return False, True, "judge flagged ambiguous evidence — held for review"
    if llm_verdict is False:
        return False, True, "judge passed 5/5 but LLM verdict confirmed=false — held for review"
    if final_confidence < threshold:
        return False, False, f"judge passed 5/5 but confidence {final_confidence:.2f} < {threshold:.2f}"
    return True, False, "judge confirmed (5/5 criteria met)"

# The user message embeds target-controlled content (response snippet, code,
# hints), so append the structural untrusted-content directive.
_SYSTEM += UNTRUSTED_CONTENT_DIRECTIVE


def _pattern_confidence(finding: "AgentFinding") -> float:
    """
    Estimate confidence from the agent's own evidence strength.
    Deterministic agents (bypass_validation=True) are not routed here.
    """
    attack = getattr(finding, "attack_type", "")
    evidence = (getattr(finding, "evidence", "") or "").lower()
    snippet = (getattr(finding, "raw_response_snippet", "") or "").lower()

    # Time-based SQLi: confirmed by delay — high confidence
    if attack == "sqli" and "ms" in evidence and "delay" in evidence:
        return 0.85

    # Error-based SQLi with SQL error message in snippet
    if attack == "sqli" and snippet and any(
        marker in snippet for marker in
        ("sql syntax", "ora-", "pg_query", "sqlite_error", "unclosed quotation")
    ):
        return 0.80

    # LFI with actual file content
    import re as _re
    if attack in ("lfi", "path_traversal") and snippet and _re.search(
        r"root:.*:0:0:|\[fonts\]|\[boot loader\]", snippet
    ):
        return 0.90

    # SSTI math expression evaluated
    if attack == "ssti" and (SSTI_ARITHMETIC_PRODUCT in snippet or "evaluated" in evidence):
        return 0.85

    # Open redirect with confirmed redirect to our probe domain
    if attack == "open_redirect" and OPEN_REDIRECT_CANARY_HOST in evidence:
        return 0.80

    # CRLF with injected header confirmed
    if attack == "crlf" and "crlf=injected" in snippet:
        return 0.80

    # IDOR with non-identical non-error response
    if attack == "idor" and "different non-empty data" in evidence:
        return 0.70

    # XSS reflected (without browser confirmation): lower base confidence
    if attack == "xss":
        return 0.45

    # SSRF — OOB callback or internal probe with response
    if attack == "ssrf" and ("callback" in evidence or "internal" in evidence):
        return 0.75

    # MFA bypass — param removed or invalid OTP accepted
    if attack == "mfa_bypass":
        if "accepted" in evidence or "200" in evidence:
            return 0.80
        if "no rate" in evidence or "429" in evidence:
            return 0.65
        return 0.50

    return 0.40


_RESPONSE_HEAD_MAX_CHARS = 800


def _response_head(finding: "AgentFinding") -> str:
    """Status line + headers of the exploit-proof response (falls back to the baseline)."""
    raw = getattr(finding, "probe_response", "") or getattr(finding, "raw_response", "") or ""
    head = raw.replace("\r\n", "\n").split("\n\n", 1)[0]
    return head[:_RESPONSE_HEAD_MAX_CHARS]


def _browser_confidence(finding: "AgentFinding") -> Optional[float]:
    """Return confidence from browser confirmation if attempted."""
    bc = getattr(finding, "browser_confirmed", None)
    if bc is None:
        return None
    return 0.92 if bc else 0.30


async def validate(
    finding: "AgentFinding",
    target: "CheckTarget",
    model_id: Optional[str] = None,
    confidence_threshold: float = 0.5,
    app_profile_hint: str = "",
    llm_enabled: bool = True,
) -> Tuple[bool, float, str]:
    """
    Full red-team validation pipeline.
    Returns (confirmed, confidence, reasoning).
    """
    from dast.ai import bedrock_client, fp_filter, purpose_gate

    # An agent may already have flagged its own finding for human review (e.g.
    # a host-header OOB callback that may be a CDN artifact). Every verdict
    # below can only ADD the review flag, never wipe the agent's own.
    agent_needs_review = bool(getattr(finding, "needs_review", False))

    # Stage 1: deterministic FP filter — no LLM needed
    fp_reason = fp_filter.check(finding, target)
    if fp_reason:
        logger.debug("Red-team: deterministic FP", attack=finding.attack_type, reason=fp_reason)
        return False, 0.0, f"Deterministic FP filter: {fp_reason}"

    # Stage 2: pattern-based confidence estimate
    pattern_conf = _pattern_confidence(finding)
    browser_conf = _browser_confidence(finding)

    # Operator disabled the LLM validator (either via explicit parameter or via
    # the central purpose gate). Keep the EXACT same semantics as the "AI
    # unavailable" branch: never auto-confirm without validator review, hold
    # plausible findings for human review, drop weak patterns, and skip prompt
    # construction / code lookups / provider calls completely.
    if not llm_enabled or not purpose_gate.is_enabled("validator"):
        finding.ai_validated = False
        finding.needs_review = agent_needs_review or pattern_conf >= confidence_threshold
        finding.confidence = pattern_conf
        logger.debug(
            "Red-team: LLM validator disabled — held for review (not confirmed)",
            attack=finding.attack_type, url=finding.url,
            pattern_conf=round(pattern_conf, 2), needs_review=finding.needs_review,
        )
        return False, pattern_conf, "LLM validator disabled — held for review (not AI-confirmed)"

    # Build tech context for the LLM. These hints are derived from analysis of the
    # target application, so they are untrusted-adjacent — fence them in XML tags
    # so injected instructions cannot flip the validator's verdict.
    discovery_hint = ""
    if target.discovery_context:
        summary = target.discovery_context.to_agent_summary()
        if summary:
            discovery_hint = f"Tech context:\n{wrap_untrusted(summary, 'discovery_context')}"

    app_intelligence_hint = ""
    if app_profile_hint:
        app_intelligence_hint = f"App intelligence:\n{wrap_untrusted(app_profile_hint, 'app_intelligence')}"

    threat_model_hint = ""
    threat_model_text = getattr(target, "threat_model_hint", "") or ""
    if threat_model_text:
        threat_model_hint = f"Architectural constraints (security invariants for this host):\n{wrap_untrusted(threat_model_text, 'threat_model')}"

    browser_note = ""
    if finding.attack_type == "xss":
        bc = getattr(finding, "browser_confirmed", None)
        bcr = getattr(finding, "browser_confirm_reason", "")
        if bc is True:
            browser_note = "Browser confirmation: JavaScript executed in headless browser — strong signal.\n"
        elif bc is False:
            reason_map = {
                "csp_or_sink": "CSP blocked or payload reaches different sink",
                "timeout":     "page timed out",
            }
            label = reason_map.get(bcr, bcr)
            browser_note = f"Browser confirmation attempted — JS did NOT execute ({label}).\n"

    # Always consult source code repository — code context reveals auth guards,
    # sanitisation, hidden params, route constraints, and framework protections
    # that directly affect whether a finding is exploitable.
    code_hint = getattr(target, "code_hint", "") or ""
    if not code_hint:
        # No pre-fetched hint — do a targeted lookup now
        try:
            from urllib.parse import urlparse as _urlp2
            from dast.code_analysis import lookup_code_for_path
            _path2 = _urlp2(finding.url).path
            if _path2 and _path2 != "/":
                code_hint = lookup_code_for_path(_path2, max_snippets=3)
        except Exception as exc:
            logger.debug("code lookup for finding path failed", url=finding.url, error=str(exc))
    code_section = (
        f"Source code context (relevant to this endpoint):\n{wrap_untrusted(code_hint, 'source_code')}"
        if code_hint else ""
    )

    # Attack-type-scoped few-shot examples from our vulnerability knowledge base.
    # These are authored by our team (trusted, static) — they anchor what a REAL
    # vuln of this type looks like vs. the common false-positive look-alikes, so
    # they are interpolated directly (no untrusted-content fencing).
    examples_section = ""
    try:
        from dast.vuln_knowledge import format_examples_block
        examples_block = format_examples_block(finding.attack_type)
        if examples_block:
            examples_section = f"{examples_block}\n"
    except Exception as exc:
        logger.warning("Vuln-knowledge lookup failed", attack=finding.attack_type, error=str(exc))

    # Evidence and the raw response snippet are target-controlled — fence the
    # response snippet as untrusted data (wrap_untrusted also applies the denylist
    # sanitizer as a second layer). Finding metadata (title, severity) is
    # scanner-derived and safe to interpolate directly.
    response_snippet = getattr(finding, "raw_response_snippet", "") or ""
    response_head = _response_head(finding)
    response_head_section = (
        f"Response status line and headers:\n{wrap_untrusted(response_head, 'response_headers')}"
        if response_head else ""
    )
    user = (
        f"Finding: {finding.title}\n"
        f"Attack type: {finding.attack_type}\n"
        f"Severity: {finding.severity}\n"
        f"Endpoint: {finding.request_method} {finding.url}\n"
        f"Parameter: {finding.parameter}\n"
        f"Payload used:\n{wrap_untrusted(finding.payload or '', 'payload', 200) or '(none)\n'}"
        f"Evidence:\n{wrap_untrusted(finding.evidence or '', 'evidence', 500) or '(none)\n'}"
        f"{response_head_section}"
        f"Response snippet:\n{wrap_untrusted(response_snippet, 'target_response', 400)}"
        f"{browser_note}"
        f"{examples_section}"
        f"{discovery_hint}"
        f"{app_intelligence_hint}"
        f"{threat_model_hint}"
        f"{code_section}"
    )

    # AI known to be unavailable (expired/absent credentials, a prior Bedrock
    # failure that tripped the sticky flag). Do NOT attempt the LLM call, and do
    # NOT confirm on pattern confidence alone — a finding the exploit-validator
    # never reviewed must never be auto-confirmed. Instead HOLD it for human
    # review when pattern confidence was plausible, and drop it otherwise.
    # Leave finding.ai_validated False so it is never mislabeled "AI validated".
    if not bedrock_client.is_ai_available():
        finding.ai_validated = False
        finding.needs_review = agent_needs_review or pattern_conf >= confidence_threshold
        finding.confidence = pattern_conf
        logger.debug(
            "Red-team: AI unavailable — held for review (not confirmed)",
            attack=finding.attack_type, url=finding.url,
            pattern_conf=round(pattern_conf, 2), needs_review=finding.needs_review,
        )
        return False, pattern_conf, "AI unavailable — held for review (not AI-confirmed)"

    try:
        # Validation uses the highest-tier model — it is the final exploit-proof
        # stage where false negatives are costly.
        validation_model = model_id or bedrock_client.get_validation_model()
        loop = asyncio.get_running_loop()
        result = await loop.run_in_executor(
            None,
            lambda: bedrock_client.invoke_json(
                system=_SYSTEM, user=user, model_id=validation_model,
                schema=RED_TEAM_SCHEMA, temperature=0, cache_system=True,
                purpose="validator",
            ),
        )

        # The LLM call succeeded and returned a verdict — this finding was
        # genuinely reviewed by the AI, regardless of the confirm/reject outcome.
        finding.ai_validated = True

        judge_answers = result.get("judge_answers")
        reasoning = str(result.get("reasoning", ""))
        exploit_scenario = str(result.get("exploit_scenario", ""))

        if isinstance(judge_answers, dict):
            # Closed-Question Judge path: code computes the verdict fail-closed
            # from the 6 boolean criteria. A hallucinated `confirmed: true` never
            # overrides a failed criterion, and an explicit `confirmed: false`
            # vetoes auto-confirmation (held for review on disagreement).
            all_five_true = all(judge_answers.get(k) is True for k in _JUDGE_REQUIRED_TRUE)
            is_ambiguous = judge_answers.get("ambiguous_evidence") is not False
            llm_verdict = result.get("confirmed")
            llm_confirmed = all_five_true and not is_ambiguous and llm_verdict is not False
            llm_confidence = float(result.get("confidence", 0.85 if llm_confirmed else 0.15))

            sources = [pattern_conf, llm_confidence]
            if browser_conf is not None:
                sources.append(browser_conf)
            final_confidence = max(sources)
            if not llm_confirmed or getattr(finding, "browser_confirmed", None) is False:
                final_confidence = min(final_confidence, llm_confidence)
            finding.confidence = final_confidence

            confirmed, judge_needs_review, judge_note = _decide_from_judge(
                judge_answers, final_confidence, confidence_threshold, llm_verdict,
            )
            finding.needs_review = judge_needs_review or agent_needs_review

            base_reason = f"{reasoning} [{judge_note}]" if reasoning else f"[{judge_note}]"
            if confirmed and exploit_scenario:
                finding.reasoning = f"{base_reason} | Exploit: {exploit_scenario}"
            else:
                finding.reasoning = base_reason
            return_reasoning = base_reason
        else:
            # Legacy compatibility path (older mocks returning only `confirmed`).
            llm_confirmed = bool(result.get("confirmed", False))
            llm_confidence = float(result.get("confidence", 1.0 if llm_confirmed else 0.0))

            sources = [pattern_conf, llm_confidence]
            if browser_conf is not None:
                sources.append(browser_conf)
            final_confidence = max(sources)
            if not llm_confirmed or getattr(finding, "browser_confirmed", None) is False:
                final_confidence = min(final_confidence, llm_confidence)
            finding.confidence = final_confidence

            confirmed = llm_confirmed and final_confidence >= confidence_threshold
            if confirmed and exploit_scenario:
                finding.reasoning = f"{reasoning} | Exploit: {exploit_scenario}"
            elif confirmed:
                finding.reasoning = reasoning
            return_reasoning = reasoning

        logger.debug(
            "Red-team validation",
            attack=finding.attack_type,
            url=finding.url,
            llm_confirmed=llm_confirmed,
            llm_conf=round(llm_confidence, 2),
            pattern_conf=round(pattern_conf, 2),
            browser_conf=round(browser_conf, 2) if browser_conf is not None else None,
            final_conf=round(final_confidence, 2),
            threshold=confidence_threshold,
            confirmed=confirmed,
            needs_review=getattr(finding, "needs_review", False),
        )
        return confirmed, final_confidence, return_reasoning

    except Exception as e:
        # The LLM call did not complete — the finding was NOT AI-validated.
        # Leave the flag False so it is never labeled "ai". As with the offline
        # branch, do NOT auto-confirm on pattern confidence: hold plausible
        # findings for human review and drop the weak ones.
        finding.ai_validated = False
        finding.needs_review = agent_needs_review or pattern_conf >= confidence_threshold
        finding.confidence = pattern_conf
        logger.warning(
            "Red-team LLM call failed — held for review (not AI validated)",
            attack=finding.attack_type, url=finding.url, error=str(e),
            needs_review=finding.needs_review,
        )
        return False, pattern_conf, "Validation error — held for review (not AI-confirmed)"
