"""
AI-native probe-diffing ("Backslash Powered", done our way).

Instead of spraying fixed payloads and pattern-matching the response, this
module sends probe *pairs* — a "break" input and its "repaired" twin — into a
single parameter and diffs the two responses. The transformation signature
(what changed between break and repair) reveals the injection *class* and
*context* far more reliably than any single payload, because it isolates the
parameter's effect from the page's normal variance.

Classic Backslash-Powered pairs:
  * ``'``      vs ``\\'``        — a broken string quote vs an escaped one.
    If ``'`` errors/changes but ``\\'`` does not, the value sits in a
    string context that honours backslash escaping → likely SQL / quoted
    string interpolation.
  * ``${{7*7}}`` vs ``${{7*'7}}`` — a template expression vs a broken one.
    If the first renders ``49`` and the second errors, the value flows into
    a template evaluator → SSTI.
  * ``\\`` vs (two backslashes) — a lone backslash vs an escaped backslash,
    the language-agnostic escaping probe.

This module is a PURE PRIMITIVE, not a per-vuln agent: it probes and diffs,
producing a ``DiffSignature``. Interpretation (which injection class, whether
to dispatch an agent) is the caller's job — the LLM classifier in
``dast/ai/probe_classifier.py`` and the coordinator's planner. Keeping probe
and classification separate mirrors the repo's split between
``content_discovery`` (find) and the coordinator (decide).

Safety:
  * Every probe input is non-destructive by construction — a quote, a
    backslash, or an arithmetic template expression, never a payload with a
    side effect. There is nothing here that reads a file, sleeps, or reaches
    out of band.
  * EVERY built URL is filtered through ``ProxySettings.is_in_scope()`` BEFORE
    any request is issued — the same hard safety guarantee as
    ``content_discovery`` and ``param_miner``.
  * Reuses ``dast.scanners.active_checks._client()/_send()`` so every probe is
    proxy-routed, rate-limited, and circuit-broken (dead-host short-circuit).
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set
from urllib.parse import urlparse

from dast.scanners.active_checks import (
    _client,
    _inject_body,
    _inject_query,
    _send,
    is_host_dead,
)
from dast.utils.logger import get_logger

logger = get_logger(__name__)

# Marker used to detect arithmetic evaluation (SSTI). 7*7 collapsing to "49"
# in the response body means the parameter flowed into a template evaluator.
_SSTI_EVAL_MARKER = "49"

# Error-signature fragments that indicate the input reached an interpreter and
# broke it — the strongest single diff signal. Kept small and high-signal.
_ERROR_SIGNATURES: List[re.Pattern] = [
    re.compile(r"sql syntax|syntax error|unclosed quotation|unterminated string", re.I),
    re.compile(r"you have an error in your sql|warning:\s*\w*_?(mysqli?|pg|oci)", re.I),
    re.compile(r"ora-\d{5}|sqlite3?\.|psycopg2?\.|pdoexception", re.I),
    re.compile(r"template.*(syntax|error)|jinja2|twig|freemarker|velocity", re.I),
    re.compile(r"unexpected token|parse error|nameerror|typeerror", re.I),
    re.compile(r"stack trace|traceback \(most recent call last\)", re.I),
]


@dataclass(frozen=True)
class ProbePair:
    """
    One break/repair input pair injected into a single parameter.

    ``break_input`` is expected to disturb an interpreter; ``repair_input`` is
    the syntactically-neutralised twin. A difference between the two responses
    (while both differ from a static baseline in the same way would be noise)
    is the signal.
    """
    label: str
    break_input: str
    repair_input: str
    hint: str  # what a break!=repair divergence suggests (for the classifier)


# The standard non-destructive probe set. Order matters only for logging.
DEFAULT_PROBE_PAIRS: List[ProbePair] = [
    ProbePair(
        label="string_quote",
        break_input="dast'",
        repair_input="dast\\'",
        hint="single quote breaks but escaped quote does not -> quoted string / SQL context",
    ),
    ProbePair(
        label="double_quote",
        break_input='dast"',
        repair_input='dast\\"',
        hint="double quote breaks but escaped does not -> double-quoted string context",
    ),
    ProbePair(
        label="backslash",
        break_input="dast\\",
        repair_input="dast\\\\",
        hint="lone backslash breaks but doubled does not -> escape-honouring string context",
    ),
    ProbePair(
        label="template_expr",
        break_input="dast${{7*7}}",
        repair_input="dast${{7*'7}}",
        hint="7*7 renders 49 while 7*'7 errors -> server-side template evaluation (SSTI)",
    ),
    ProbePair(
        label="brace_expr",
        break_input="dast{{7*7}}",
        repair_input="dast{{7*'7}}",
        hint="{{7*7}} renders 49 -> template context (Jinja2/Twig-style)",
    ),
]


@dataclass
class ResponseAttrs:
    """Extracted, comparable attributes of a single response."""
    status: int
    length: int
    word_count: int
    structure_hash: str          # hash of the HTML tag skeleton (structural fingerprint)
    reflected: bool              # did the injected marker echo in the body?
    error_signature: str         # first matched interpreter-error fragment, or ""
    eval_marker: bool            # did an arithmetic-eval marker (49) appear?

    def differs_from(self, other: "ResponseAttrs") -> List[str]:
        """Return the list of attribute names that differ meaningfully."""
        diffs: List[str] = []
        if self.status != other.status:
            diffs.append("status")
        # Length noise threshold mirrors param_miner's _LENGTH_NOISE_BYTES.
        if abs(self.length - other.length) >= 32:
            diffs.append("length")
        if self.structure_hash != other.structure_hash:
            diffs.append("structure")
        if self.error_signature != other.error_signature:
            diffs.append("error_signature")
        if self.eval_marker != other.eval_marker:
            diffs.append("eval_marker")
        if self.reflected != other.reflected:
            diffs.append("reflection")
        return diffs


@dataclass
class PairResult:
    """The diff outcome for one probe pair on one parameter."""
    label: str
    hint: str
    break_attrs: Optional[ResponseAttrs]
    repair_attrs: Optional[ResponseAttrs]
    diverged: bool               # break and repair responses differ (the signal)
    divergent_attrs: List[str] = field(default_factory=list)


@dataclass
class DiffSignature:
    """
    The full probe-diff outcome for one parameter — the primitive's return
    value. ``has_signal`` is a cheap deterministic pre-filter; the LLM
    classifier turns divergent pairs into an injection-class hypothesis.
    """
    parameter: str
    location: str
    url: str
    method: str
    baseline_attrs: Optional[ResponseAttrs]
    pairs: List[PairResult] = field(default_factory=list)

    @property
    def has_signal(self) -> bool:
        return any(p.diverged for p in self.pairs)

    @property
    def divergent_labels(self) -> List[str]:
        return [p.label for p in self.pairs if p.diverged]

    def to_classifier_summary(self) -> str:
        """Compact, LLM-readable summary of the divergent probe pairs."""
        lines = [
            f"Parameter: {self.parameter} ({self.location}) on {self.method} "
            f"{urlparse(self.url).path or '/'}",
        ]
        if self.baseline_attrs is not None:
            b = self.baseline_attrs
            lines.append(f"Baseline: status {b.status}, len {b.length}, "
                         f"words {b.word_count}")
        for p in self.pairs:
            if not p.diverged:
                continue
            lines.append(
                f"- pair '{p.label}': break vs repair diverged on "
                f"{', '.join(p.divergent_attrs)} | hint: {p.hint}"
            )
            if p.break_attrs and p.break_attrs.error_signature:
                lines.append(f"    break error: {p.break_attrs.error_signature!r}")
            if p.break_attrs and p.break_attrs.eval_marker and not (
                p.repair_attrs and p.repair_attrs.eval_marker
            ):
                lines.append("    break evaluated arithmetic (49) but repair did not")
        if not self.has_signal:
            lines.append("- no probe pair diverged (parameter appears inert)")
        return "\n".join(lines)


# ── attribute extraction ────────────────────────────────────────────────────

_TAG_RE = re.compile(r"<\s*(/?)\s*([a-zA-Z][a-zA-Z0-9]*)")


def _structure_hash(text: str) -> str:
    """
    Hash the HTML tag skeleton (ordered open/close tag names, attributes
    stripped) so a structural change is detected even when text content or
    reflected values differ. Non-HTML bodies hash their own length bucket so
    JSON/text responses still get a stable-ish fingerprint.
    """
    tags = _TAG_RE.findall(text)
    if not tags:
        # Non-markup body: bucket by rounded length so small content changes
        # don't churn the hash but structural size shifts do.
        bucket = len(text) // 128
        return f"nomarkup:{bucket}"
    skeleton = "".join(f"{slash}{name.lower()}" for slash, name in tags)
    return hashlib.sha1(skeleton.encode("utf-8", "replace")).hexdigest()[:16]


def _match_error_signature(text: str) -> str:
    for pattern in _ERROR_SIGNATURES:
        m = pattern.search(text)
        if m:
            return m.group(0)[:80]
    return ""


def _extract_attrs(resp, marker: str) -> ResponseAttrs:
    try:
        text = resp.text
    except Exception:
        text = ""
    return ResponseAttrs(
        status=resp.status_code,
        length=len(resp.content or b""),
        word_count=len(text.split()),
        structure_hash=_structure_hash(text),
        reflected=marker in text,
        error_signature=_match_error_signature(text),
        eval_marker=_SSTI_EVAL_MARKER in text,
    )


# ── probing ──────────────────────────────────────────────────────────────────

def _build_probe(
    target_url: str,
    method: str,
    body: Optional[str],
    content_type: str,
    param: dict,
    value: str,
) -> tuple[str, Optional[str]]:
    """Return (url, body) with `value` injected into `param` at its location."""
    loc = param.get("location", "query")
    if loc == "query":
        return _inject_query(target_url, param["name"], value), body
    if loc in ("body", "body_graphql"):
        new_body = _inject_body(body or "", param["name"], value, content_type, location=loc)
        return target_url, new_body
    # Unknown location — fall back to query, always safe.
    return _inject_query(target_url, param["name"], value), body


async def run_probe_pairs(
    target,
    param: dict,
    settings,
    proxy_url: Optional[str] = None,
    pairs: Optional[List[ProbePair]] = None,
    client=None,
) -> Optional[DiffSignature]:
    """
    Send break/repair probe pairs into ONE parameter and diff the responses.

    `target` must expose ``url``, ``method``, ``headers``, ``body`` (the
    CheckTarget shape). `settings`, if given, must expose
    ``is_in_scope(url) -> bool`` — every built URL is gated through it before
    any request. Pass None only when the target is already known in-scope AND
    the probe cannot change the host/path (probe-diff only mutates param
    *values*, so the scope decision is identical to the target's), matching the
    coordinator's own canary-probe pattern.

    `client`, if given, is reused (so the caller's proxy-routed client is
    honoured); otherwise a fresh proxy-routed client is opened from `proxy_url`.

    Returns a ``DiffSignature``, or None if the baseline could not be
    established or the host is dead. Pure probe + diff — no classification.
    """
    pairs = pairs or DEFAULT_PROBE_PAIRS
    url = getattr(target, "url", "")
    method = (getattr(target, "method", "GET") or "GET").upper()
    headers = getattr(target, "headers", {}) or {}
    body = getattr(target, "body", None)
    content_type = ""
    for k, v in headers.items():
        if k.lower() == "content-type":
            content_type = v
            break

    hostname = urlparse(url).hostname or url
    location = param.get("location", "query")

    if settings is not None and not settings.is_in_scope(url):
        logger.warning("Probe-diff target out of scope", url=url)
        return None
    if is_host_dead(hostname):
        return None

    args = (target, param, pairs, settings, url, method, headers,
            body, content_type, hostname, location)
    if client is not None:
        return await _probe_all_pairs(client, *args)
    async with _client(proxy_url) as owned_client:
        return await _probe_all_pairs(owned_client, *args)


async def _probe_all_pairs(
    client, target, param, pairs, settings, url, method, headers,
    body, content_type, hostname, location,
) -> Optional[DiffSignature]:
    # Baseline: a benign marker value — anchors "normal" for this parameter.
    baseline_marker = "dastbaseline"
    b_url, b_body = _build_probe(url, method, body, content_type, param, baseline_marker)
    if settings is not None and not settings.is_in_scope(b_url):
        return None
    baseline_resp = await _send(
        client, method, b_url, headers, b_body, source="probe-diff"
    )
    if baseline_resp is None:
        logger.warning("Probe-diff baseline failed", url=url, parameter=param.get("name"))
        return None
    baseline_attrs = _extract_attrs(baseline_resp, baseline_marker)

    sig = DiffSignature(
        parameter=param.get("name", ""),
        location=location,
        url=url,
        method=method,
        baseline_attrs=baseline_attrs,
    )

    for pair in pairs:
        if is_host_dead(hostname):
            break
        break_url, break_body = _build_probe(
            url, method, body, content_type, param, pair.break_input
        )
        repair_url, repair_body = _build_probe(
            url, method, body, content_type, param, pair.repair_input
        )
        # HARD SAFETY GATE on both built URLs before sending either.
        if settings is not None and (
            not settings.is_in_scope(break_url)
            or not settings.is_in_scope(repair_url)
        ):
            continue

        break_resp = await _send(
            client, method, break_url, headers, break_body, source="probe-diff"
        )
        repair_resp = await _send(
            client, method, repair_url, headers, repair_body, source="probe-diff"
        )
        break_attrs = _extract_attrs(break_resp, pair.break_input) if break_resp else None
        repair_attrs = _extract_attrs(repair_resp, pair.repair_input) if repair_resp else None

        diverged = False
        divergent_attrs: List[str] = []
        if break_attrs is not None and repair_attrs is not None:
            divergent_attrs = break_attrs.differs_from(repair_attrs)
            diverged = bool(divergent_attrs)

        sig.pairs.append(PairResult(
            label=pair.label,
            hint=pair.hint,
            break_attrs=break_attrs,
            repair_attrs=repair_attrs,
            diverged=diverged,
            divergent_attrs=divergent_attrs,
        ))

    logger.info(
        "Probe-diff complete",
        host=hostname,
        parameter=sig.parameter,
        signal=sig.has_signal,
        divergent=sig.divergent_labels,
    )
    return sig


# ── Stage 0 Agentless Syntactic Funnel ───────────────────────────────────────
# Purely syntactic interpreter-injection classes that can be pruned ONLY when an
# endpoint's primary parameters show zero break/repair divergence and zero error/
# reflection/timing signal. Semantic, protocol, DOM, OOB, and business-logic
# classes (idor, csrf, auth_bypass, jwt, type_juggling, ssrf, open_redirect,
# dom_clobbering, discovery/crlf, business_logic, race_condition, xxe, ...) are
# NEVER in this set and are NEVER pruned by the syntactic funnel.
SYNTACTIC_FUNNEL_CLASSES = frozenset({
    "sqli", "nosql", "ldap", "xpath", "ssti", "cmdi", "xss", "lfi",
})

_PATH_PARAM_HINT_RE = re.compile(
    r"(?:file|path|dir|folder|include|load|template|doc|page|view|read|download|src)",
    re.IGNORECASE,
)
_TEMPLATE_ERR_RE = re.compile(
    r"template.*(syntax|error)|jinja2|twig|freemarker|velocity|thymeleaf|mako|pebble",
    re.IGNORECASE,
)
_SHELL_ERR_RE = re.compile(
    r"sh:\s*\d*:|syntax error near unexpected token|unterminated quoted string|command not found",
    re.IGNORECASE,
)


@dataclass
class AgentlessFunnelResult:
    """Decision of the Stage 0 deterministic syntactic probe-diff funnel."""

    kept_types: List[str]
    probed_types: Set[str] = field(default_factory=set)
    signalled_params: Dict[str, List[str]] = field(default_factory=dict)
    pruned_reasons: Dict[str, str] = field(default_factory=dict)


def _non_reflection_diffs(a: ResponseAttrs, b: ResponseAttrs) -> List[str]:
    return [d for d in a.differs_from(b) if d != "reflection"]


def _has_break_anomaly(break_attrs: Optional[ResponseAttrs], ref_attrs: ResponseAttrs) -> bool:
    if break_attrs is None:
        return False
    if break_attrs.status >= 500 and ref_attrs.status < 500:
        return True
    if break_attrs.error_signature and break_attrs.error_signature != ref_attrs.error_signature:
        return True
    return False


async def run_agentless_funnel(
    client,
    target,
    candidate_types: List[str],
    blind_time_checker=None,
) -> AgentlessFunnelResult:
    """Filter ``SYNTACTIC_FUNNEL_CLASSES`` in no-LLM mode using anchored break/repair probes.

    Anti-false-negative invariants:
      - Non-syntactic classes (IDOR, CSRF, SSRF, Open Redirect, Type Juggling, DOM
        Clobbering, CRLF/Discovery, Business Logic, Auth/JWT, XXE, ...) are NEVER pruned.
      - Endpoints with rotating ``csrf_form``, ``path``-segment params, or ``multipart_*``
        parts bypass pruning completely so full agents handle stateful/path encoding.
      - ``xss`` and ``ssti`` are NEVER pruned on state-changing methods (POST/PUT/PATCH)
        where payloads may be stored for rendering on another endpoint.
      - ``nosql`` is NEVER pruned on JSON bodies / ``body_graphql`` (operator-object sinks).
      - ``lfi`` is NEVER pruned on path-like parameter names or values.
      - Opaque parameters (where baseline(orig) == benign(orig+suffix), so in-band boolean
        differentials cannot see query output) run one fast 2-second blind time check via
        ``blind_time_checker`` before pruning ``sqli`` or ``cmdi``.
    """
    from typing import Set as _Set
    from dast.scanners.active_checks import get_baseline_response

    candidates = list(candidate_types or [])
    active_syntactic = set(candidates) & SYNTACTIC_FUNNEL_CLASSES
    if not active_syntactic:
        return AgentlessFunnelResult(kept_types=candidates)

    params = list(getattr(target, "params", None) or [])
    if getattr(target, "csrf_form", None):
        return AgentlessFunnelResult(kept_types=candidates)
    if any(
        p.get("location") == "path" or str(p.get("location", "")).startswith("multipart_")
        for p in params
    ):
        return AgentlessFunnelResult(kept_types=candidates)

    primary_params = [
        p for p in params
        if p.get("location", "query") in ("query", "body", "body_graphql")
    ]
    if not primary_params:
        return AgentlessFunnelResult(kept_types=candidates)

    url = getattr(target, "url", "")
    method = (getattr(target, "method", "GET") or "GET").upper()
    headers = getattr(target, "headers", {}) or {}
    body = getattr(target, "body", None)
    content_type = ""
    for k, v in headers.items():
        if k.lower() == "content-type":
            content_type = v
            break
    is_write = method in ("POST", "PUT", "PATCH", "DELETE")
    is_json_body = "json" in content_type.lower() or any(
        p.get("location") in ("body", "body_graphql") and (body or "").lstrip().startswith("{")
        for p in primary_params
    )

    # Protected syntactic classes due to structural/stored semantics on this endpoint.
    protected: _Set[str] = set()
    if is_write:
        protected.update({"xss", "ssti"} & active_syntactic)
    taint_store = getattr(target, "taint_store", None)
    if taint_store is not None and hasattr(taint_store, "cross_endpoint_sinks_for"):
        if taint_store.cross_endpoint_sinks_for(url):
            protected.update({"xss", "ssti", "sqli"} & active_syntactic)
    if is_json_body and "nosql" in active_syntactic:
        protected.add("nosql")
    for p in primary_params:
        pname = str(p.get("name", ""))
        pval = str(p.get("value", ""))
        if _PATH_PARAM_HINT_RE.search(pname) or re.search(r"[./\\]", pval):
            if "lfi" in active_syntactic:
                protected.add("lfi")

    baseline_resp = await get_baseline_response(client, target)
    if baseline_resp is None:
        return AgentlessFunnelResult(kept_types=candidates)
    baseline_attrs = _extract_attrs(baseline_resp, "dast_orig_baseline")

    signalled: Dict[str, List[str]] = {}
    probed_types: _Set[str] = set()

    def _mark_signal(types_hit, pname: str) -> None:
        for at in types_hit:
            if at in active_syntactic:
                lst = signalled.setdefault(at, [])
                if pname not in lst:
                    lst.append(pname)

    async def _probe_val(p: dict, val: str):
        p_url, p_body = _build_probe(url, method, body, content_type, p, val)
        return await _send(client, method, p_url, headers, p_body, source="probe-diff")

    for param in primary_params:
        pname = str(param.get("name", ""))
        orig = str(param.get("value", "") or "test")
        is_num = orig.isdigit()

        benign_val = f"{orig}7" if is_num else f"{orig}dast77"
        benign_resp = await _probe_val(param, benign_val)
        if benign_resp is None:
            # Fail-open on transport hiccup: never prune when a probe went unanswered.
            return AgentlessFunnelResult(kept_types=candidates, probed_types=set(probed_types))
        benign_attrs = _extract_attrs(benign_resp, benign_val)
        benign_text = benign_resp.text or ""
        data_responsive = bool(_non_reflection_diffs(baseline_attrs, benign_attrs))

        # 1. Quote / boolean / XPath / SQL / query-NoSQL pair
        quote_targets = {"sqli", "xpath", "nosql"} & (active_syntactic - protected)
        if quote_targets:
            probed_types.update(quote_targets)
            q_break_val = f"{orig}'"
            q_repair_val = f"{orig} AND 1=1" if is_num else f"{orig}' AND '1'='1"
            qb_resp = await _probe_val(param, q_break_val)
            qr_resp = await _probe_val(param, q_repair_val)
            if qb_resp is None or qr_resp is None:
                _mark_signal(quote_targets, pname)
            else:
                qb_attrs = _extract_attrs(qb_resp, q_break_val)
                qr_attrs = _extract_attrs(qr_resp, q_repair_val)
                hit = bool(_non_reflection_diffs(qb_attrs, qr_attrs)) or _has_break_anomaly(qb_attrs, benign_attrs)
                if not hit and not is_num:
                    # LIKE '%...%' / ANSI SQL doubled-quote repair check (1 extra probe)
                    qe_val = f"{orig}''"
                    qe_resp = await _probe_val(param, qe_val)
                    if qe_resp is None:
                        hit = True
                    else:
                        qe_attrs = _extract_attrs(qe_resp, qe_val)
                        hit = bool(_non_reflection_diffs(qb_attrs, qe_attrs))
                if hit:
                    _mark_signal(quote_targets | ({"lfi"} & active_syntactic), pname)

        # 2. LDAP filter parenthesis / wildcard pair
        if "ldap" in (active_syntactic - protected):
            probed_types.add("ldap")
            lb_val = f"{orig})("
            lr_val = f"{orig}*"
            lb_resp = await _probe_val(param, lb_val)
            lr_resp = await _probe_val(param, lr_val)
            if lb_resp is None or lr_resp is None:
                _mark_signal({"ldap"}, pname)
            else:
                lb_attrs = _extract_attrs(lb_resp, lb_val)
                lr_attrs = _extract_attrs(lr_resp, lr_val)
                if _non_reflection_diffs(lb_attrs, lr_attrs) or _has_break_anomaly(lb_attrs, benign_attrs):
                    _mark_signal({"ldap"}, pname)

        # 3. Combined XSS tag reflection + SSTI template arithmetic probe
        xs_targets = {"xss", "ssti"} & (active_syntactic - protected)
        if xs_targets:
            probed_types.update(xs_targets)
            xs_val = f"{orig}<dast>{{{{7*7}}}}${{7*7}}"
            xs_resp = await _probe_val(param, xs_val)
            if xs_resp is None:
                _mark_signal(xs_targets, pname)
            else:
                xs_text = xs_resp.text or ""
                xs_attrs = _extract_attrs(xs_resp, "<dast>")
                if "xss" in xs_targets and "<dast>" in xs_text:
                    _mark_signal({"xss"}, pname)
                if "ssti" in xs_targets:
                    eval_hit = "49" in xs_text and "49" not in benign_text and "7*7" not in xs_text
                    if eval_hit or _TEMPLATE_ERR_RE.search(xs_text) or _has_break_anomaly(xs_attrs, benign_attrs):
                        _mark_signal({"ssti"}, pname)

        # 4. Shell quote / metacharacter pair for command injection
        if "cmdi" in (active_syntactic - protected):
            probed_types.add("cmdi")
            cb_val = f'{orig}"\\;$'
            cr_val = f'{orig}""'
            cb_resp = await _probe_val(param, cb_val)
            cr_resp = await _probe_val(param, cr_val)
            if cb_resp is None or cr_resp is None:
                _mark_signal({"cmdi"}, pname)
            else:
                cb_attrs = _extract_attrs(cb_resp, cb_val)
                cr_attrs = _extract_attrs(cr_resp, cr_val)
                cb_text = cb_resp.text or ""
                if (
                    _non_reflection_diffs(cb_attrs, cr_attrs)
                    or _has_break_anomaly(cb_attrs, benign_attrs)
                    or (_SHELL_ERR_RE.search(cb_text) and not _SHELL_ERR_RE.search(benign_text))
                ):
                    _mark_signal({"cmdi"}, pname)

        if "lfi" in (active_syntactic - protected):
            probed_types.add("lfi")

        # 5. Opaque-endpoint blind time guard (only when baseline == benign, so query
        # results are not visible in-band; costs ~4ms on non-sleeping endpoints).
        if not data_responsive and blind_time_checker is not None:
            for blind_at in ("sqli", "cmdi"):
                if (
                    blind_at in (active_syntactic - protected)
                    and blind_at not in signalled
                ):
                    probed_types.add(blind_at)
                    try:
                        if await blind_time_checker(param, blind_at):
                            _mark_signal({blind_at}, pname)
                    except Exception:
                        _mark_signal({blind_at}, pname)

    kept: List[str] = []
    pruned_reasons: Dict[str, str] = {}
    for at in candidates:
        if at not in active_syntactic or at in protected or at in signalled:
            kept.append(at)
        else:
            pruned_reasons[at] = "no syntactic differential or reflection in Stage 0 probe-diff funnel"

    if pruned_reasons:
        logger.info(
            "Agentless Stage 0 funnel pruned inert syntactic classes",
            url=url,
            kept=kept,
            pruned=sorted(pruned_reasons.keys()),
        )
    return AgentlessFunnelResult(
        kept_types=kept,
        probed_types=set(probed_types),
        signalled_params=signalled,
        pruned_reasons=pruned_reasons,
    )
