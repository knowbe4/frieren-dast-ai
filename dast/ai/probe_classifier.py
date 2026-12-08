"""
LLM classification of a probe-diff transformation signature.

``dast/agents/probe_diff.py`` produces a ``DiffSignature`` — a deterministic
record of how a parameter's break/repair probe pairs diverged. This module
interprets that signature: it asks the LLM which injection *class* and *context*
the divergence implies, so the coordinator can dispatch the right agents with a
high prior instead of spraying every payload set.

This is the "deep contextual reasoning" step from the product vision: the
transformation signature tells us *why* a parameter is injectable
(a single quote breaks it but an escaped quote does not → it lives in a quoted
string), which is far more actionable than a URL-pattern guess.

Degrades gracefully: any LLM failure returns a low-confidence "unknown"
verdict so the caller falls back to normal canary-driven planning — probe-diff
is an *enhancement* to targeting, never a gate on it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional

from dast.ai import bedrock_client
from dast.ai.prompt_safety import UNTRUSTED_CONTENT_DIRECTIVE, wrap_untrusted
from dast.ai.schemas import PROBE_CLASSIFIER_SCHEMA
from dast.utils.logger import get_logger

logger = get_logger(__name__)

# ── deterministic classification ────────────────────────────────────────────
# The signature already contains the evidence a human would use: which probe
# pair diverged, whether the break input produced an interpreter error, and
# whether arithmetic was evaluated. Mapping that evidence to an injection
# class needs no LLM. The LLM classifier remains the fallback for ambiguous
# divergences, but a deterministic verdict is preferred when one exists — the
# code owns the decision.

_SQL_ERROR_RE = re.compile(
    r"sql syntax|you have an error in your sql|warning:\s*\w*_?(mysqli?|pg|oci)|"
    r"unclosed quotation|unterminated string|ora-\d{5}|sqlite3?\.|psycopg2?\.|pdoexception",
    re.I,
)
_TEMPLATE_ERROR_RE = re.compile(
    r"template.*(syntax|error)|jinja2|twig|freemarker|velocity",
    re.I,
)
_EVAL_PAIR_LABELS = frozenset({"template_expr", "brace_expr"})
_QUOTE_PAIR_LABELS = frozenset({"string_quote", "double_quote", "backslash"})

_SYSTEM = """\
You are a web application security expert interpreting a differential probe.

A single request parameter was probed with break/repair input PAIRS. For each
pair, a "break" input (designed to disturb an interpreter) and its
syntactically-neutralised "repair" twin were sent, and the two responses were
diffed. A pair that DIVERGED (break and repair produced different
status/structure/errors/arithmetic-evaluation) is strong evidence the parameter
flows into a parser or interpreter — the transformation signature reveals which
one and in what syntactic context.

Reason from the divergence signatures, NOT from the URL or parameter name:
- A quote breaks but its escaped twin does not -> the value sits in a quoted
  string context that honours escaping (classic SQL / string interpolation).
- 7*7 renders "49" but 7*'7 errors -> the value flows into a server-side
  template evaluator (SSTI).
- Break echoes unencoded while repair is encoded/stripped -> reflected-input /
  XSS context.
- A lone backslash changes behaviour -> an escape-honouring string context.

If no pair diverged, or the divergence is not injection-related (e.g. pure
caching/length noise), report injection_class "none" with low confidence.

Respond ONLY via the provided tool."""


@dataclass
class ProbeVerdict:
    injection_class: str          # e.g. "sqli", "ssti", "xss", "cmdi", "none"
    context: str                  # human-readable parsing context
    confidence: float             # 0.0–1.0
    recommended_agents: List[str] # attack-type ids to dispatch with a high prior
    reasoning: str

    @property
    def has_hypothesis(self) -> bool:
        return (
            self.injection_class not in ("", "none")
            and self.confidence > 0.0
        )


_UNKNOWN = ProbeVerdict(
    injection_class="none",
    context="",
    confidence=0.0,
    recommended_agents=[],
    reasoning="classification unavailable",
)


def classify_deterministic(signature) -> ProbeVerdict:
    """Map a divergent probe-diff signature to an injection class without an LLM.

    Evidence precedence (strongest first):
      1. Arithmetic evaluated on the break input but not the repair twin
         (``7*7`` → 49 while ``7*'7`` does not) → SSTI.
      2. A database error on the broken input → SQLi.
      3. A template-engine error on the broken input → SSTI.
      4. Any interpreter error on a quote/backslash pair (no class-specific
         text) → SQLi with lower confidence: the value sits in a quoted
         string context that honours escaping.

    Returns the inert verdict when no pair carries class evidence.
    """
    if signature is None or not getattr(signature, "has_signal", False):
        return _UNKNOWN

    evaluated = False
    sql_error = ""
    template_error = ""
    generic_quote_error = ""
    for pair in getattr(signature, "pairs", []) or []:
        if not getattr(pair, "diverged", False):
            continue
        break_attrs = getattr(pair, "break_attrs", None)
        repair_attrs = getattr(pair, "repair_attrs", None)
        if (
            pair.label in _EVAL_PAIR_LABELS
            and break_attrs is not None
            and getattr(break_attrs, "eval_marker", False)
            and not (repair_attrs is not None and getattr(repair_attrs, "eval_marker", False))
        ):
            evaluated = True
        err = str(getattr(break_attrs, "error_signature", "") or "")
        if not err:
            continue
        if _SQL_ERROR_RE.search(err):
            sql_error = err
        elif _TEMPLATE_ERROR_RE.search(err):
            template_error = err
        elif pair.label in _QUOTE_PAIR_LABELS:
            generic_quote_error = err

    if evaluated:
        return ProbeVerdict(
            injection_class="ssti",
            context="server-side template evaluator",
            confidence=0.9,
            recommended_agents=["ssti"],
            reasoning="break input evaluated arithmetic (49) while the repaired twin did not",
        )
    if sql_error:
        return ProbeVerdict(
            injection_class="sqli",
            context="database query",
            confidence=0.85,
            recommended_agents=["sqli"],
            reasoning=f"broken input produced a database error: {sql_error!r}",
        )
    if template_error:
        return ProbeVerdict(
            injection_class="ssti",
            context="template engine",
            confidence=0.8,
            recommended_agents=["ssti"],
            reasoning=f"broken input produced a template error: {template_error!r}",
        )
    if generic_quote_error:
        return ProbeVerdict(
            injection_class="sqli",
            context="quoted string context",
            confidence=0.55,
            recommended_agents=["sqli"],
            reasoning=(
                "quote/backslash break input disturbed an interpreter while its "
                f"escaped twin did not: {generic_quote_error!r}"
            ),
        )
    return _UNKNOWN


def classify(signature, model_id: Optional[str] = None) -> ProbeVerdict:
    """
    Classify a ``DiffSignature`` into an injection-class hypothesis.

    Only called when the signature actually has signal — a no-signal signature
    returns the inert verdict without an LLM round-trip. Any exception degrades
    to the low-confidence unknown verdict so planning proceeds normally.
    """
    if signature is None or not getattr(signature, "has_signal", False):
        return _UNKNOWN

    try:
        summary = signature.to_classifier_summary()
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("Probe-diff summary failed", error=str(exc))
        return _UNKNOWN

    # The summary embeds target-controlled fragments (matched error strings), so
    # fence it as untrusted evidence.
    user = (
        "Interpret this differential-probe signature and identify the injection "
        "class, context, and which agents to run.\n\n"
        f"{wrap_untrusted(summary, 'probe_signature')}"
    )
    system = _SYSTEM + UNTRUSTED_CONTENT_DIRECTIVE

    try:
        from dast.ai.bedrock_client import get_fast_model
        result = bedrock_client.invoke_json(
            system=system,
            user=user,
            model_id=model_id or get_fast_model(),
            temperature=0,
            schema=PROBE_CLASSIFIER_SCHEMA,
            purpose="probe_classifier",
        )
    except Exception as exc:
        logger.warning("Probe-diff classification failed", error=str(exc))
        return _UNKNOWN

    try:
        return ProbeVerdict(
            injection_class=str(result.get("injection_class", "none")).lower().strip(),
            context=str(result.get("context", "")),
            confidence=float(result.get("confidence", 0.0)),
            recommended_agents=[
                str(a).lower().strip()
                for a in (result.get("recommended_agents") or [])
                if str(a).strip()
            ],
            reasoning=str(result.get("reasoning", "")),
        )
    except (ValueError, TypeError) as exc:
        logger.warning("Probe-diff verdict parse failed", error=str(exc))
        return _UNKNOWN
