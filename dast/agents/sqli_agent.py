"""
SQLi agent — error-based, boolean-based, and time-based blind SQL injection.

Payloads loaded from sqli.yaml. After each blocked probe the LLM mutator
generates obfuscated variants (comment tricks, URL encoding, hex values, etc.)
targeting the specific WAF or filter observed in the response.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, List, Optional

from dast.agents import probe_common
from dast.ai.agent_base import AgentFinding, VulnAgent
from dast.ai.mutator import build_mutator_context, next_payload
from dast.agents.block_detector import (
    detect_block,
    detect_validation_filter,
    synthesize_validation_evasions,
)
from dast.agents.payload_filter import get_filtered_payloads
from dast.agents.sqli_exploit import ExploitProof, extract_db_facts
from dast.payloads.loader import get_payloads, get_signatures, get_value
from dast.proxy.plugin_manager import log_event
from dast.scanners.active_checks import _fmt_http_pair, _send, prepend_import_payloads, scaled_delay_variant, serialize_time_probe, zero_delay_variant
from dast.scanners.taint import second_order_sink_urls
from dast.utils.logger import get_logger

if TYPE_CHECKING:
    import httpx
    from dast.scanners.active_checks import CheckTarget
    from dast.scanners.collaborator import CollaboratorService

logger = get_logger(__name__)

# Read timeout for time-based blind probes. A 5s SLEEP stacks on top of ambient
# latency the target is under from concurrent probing (observed >8s on a loaded
# DVWA); the response must be allowed to return so the delay is actually measured
# rather than discarded as a timeout. Kept well above max_sleep (5s) + realistic
# ambient, below the point where a truly hung endpoint would stall the scan.
_TIME_PROBE_TIMEOUT_S = 30.0

# Cap on how many standard time-based payloads (escape/dialect variants) are
# measured per parameter before giving up when no block was seen. Each variant
# costs a control + a full ~5s SLEEP probe (and a confirm pair on a hit), so under
# the per-endpoint budget and the serialized time-probe lock, sampling the whole
# seed list would time out before the injectable escape is reached. The seed list
# is ordered so these first few cover the common escape contexts (quote / numeric /
# bare); an un-blocked endpoint that did not delay for any of them is not
# time-injectable. A WAF block still escalates to the mutator regardless.
_MAX_TIME_PAYLOADS = 4

# sqlmap-style delay-scaling confirmation. A candidate found with the primary ~5s
# SLEEP is confirmed by re-probing with a distinct shorter sleep: a real injection's
# measured delay tracks the requested one, ambient jitter does not. The shorter
# probe must clearly delay (>= _CONFIRM_DELAY_S * _CONFIRM_FLOOR_RATIO) AND the
# primary probe must add at least _SCALING_MARGIN_MS more delay than it — proving
# the delay scales with the requested value rather than being a slow-response fluke.
_CONFIRM_DELAY_S = 2
_CONFIRM_FLOOR_RATIO = 600.0   # ms of measured delay required per requested second
_SCALING_MARGIN_MS = 1500.0    # min extra delay the primary sleep adds over the confirm


def _build_error_re() -> re.Pattern:
    sigs = get_signatures("sqli", "error_signatures")
    if not sigs:
        sigs = ["you have an error in your sql syntax", "ORA-", "SQLiteException"]
    pattern = "|".join(sigs)
    return re.compile(pattern, re.IGNORECASE)


# ── boolean-oracle helpers ──────────────────────────────────────────────────
# Comparison attributes that say something about the QUERY RESULT. Reflection
# is deliberately excluded: the two payloads echo themselves differently, so it
# can never distinguish a real oracle from a page that just prints the input.
# Error signatures ARE included — an error on only one branch is still a
# boolean oracle (and often the only observable one on JSON APIs).
_BOOLEAN_DIFF_ATTRS = frozenset({"status", "length", "structure", "error_signature"})

# Break-out prefixes for the unanchored oracle, ordered by likelihood: a plain
# quote first, then the close-paren stacks a query wrapped in ``LIKE '%...%'``
# needs (Juice Shop's search is ``((name LIKE '%q%' OR description LIKE ...))``,
# so ``'))`` closes the string and both parens before the injected condition).
_BOOLEAN_CONTEXT_PREFIXES = ("'", "'))", "')", '"))', '")')


# Grammar oracle: (valid SQL, the same text calling a function that does not exist, the same
# text left unbalanced). COALESCE exists in every SQL engine and in no other query or script
# language the agents meet. ``{v}`` is the captured value.
_GRAMMAR_CONTEXTS = (
    ("{v} AND coalesce(1,1)=1", "{v} AND coalesci(1,1)=1", "{v} AND coalesce(1,1=1"),
    ("{v}' AND coalesce(1,1)=1 AND '1'='1", "{v}' AND coalesci(1,1)=1 AND '1'='1",
     "{v}' AND coalesce(1,1=1 AND '1'='1"),
    ("coalesce(1,1)", "coalesci(1,1)", "coalesce(1,1"),
)


def _boolean_content_diffs(a, b) -> List[str]:
    """Meaningful response differences, ignoring payload reflection."""
    return [d for d in a.differs_from(b) if d in _BOOLEAN_DIFF_ATTRS]


def _boolean_oracle_direction(true_attrs, false_attrs) -> Optional[tuple]:
    """Describe HOW the true branch differs from the false branch.

    Returning a comparable tuple (rather than "they differ") lets the probe
    demand the SAME relation on a reproduction send and on an independent
    tautology; random page churn cannot satisfy that. Direction is not assumed:
    some apps return a long error page for the false branch, so both orders are
    accepted.
    """
    if true_attrs.status != false_attrs.status:
        return ("status", true_attrs.status, false_attrs.status)
    if abs(true_attrs.length - false_attrs.length) >= 32:
        return ("length", true_attrs.length > false_attrs.length)
    if true_attrs.structure_hash != false_attrs.structure_hash:
        return ("structure",)
    if true_attrs.error_signature != false_attrs.error_signature:
        return ("error", bool(true_attrs.error_signature),
                bool(false_attrs.error_signature))
    return None


def _boolean_relation_text(direction: tuple) -> str:
    kind = direction[0]
    if kind == "status":
        return f"HTTP {direction[1]} on true vs HTTP {direction[2]} on false"
    if kind == "length":
        return "true branch longer" if direction[1] else "false branch longer"
    if kind == "structure":
        return "different page structure"
    if kind == "error":
        return "SQL error on only one branch"
    return kind


def _grammar_relation_text(direction: tuple) -> str:
    if direction[0] == "status":
        return f"HTTP {direction[1]} on valid vs HTTP {direction[2]} on invalid"
    return {"length": "different response length", "structure": "different page structure",
            "error": "SQL error only on invalid"}[direction[0]]


def _derive_alt_boolean_pair(
    true_payload: str, false_payload: str,
) -> Optional[tuple[str, str]]:
    """Derive a syntactically identical independent tautology/contradiction pair
    (e.g. ``1=1``/``1=2`` -> ``2=2``/``2=3``) so anchored confirmation proves the
    server evaluates boolean logic rather than reacting to a specific string or
    transient session flash."""
    substitutions = (
        ("1=1", "1=2", "2=2", "2=3"),
        ("'x'='x'", "'x'='y'", "'y'='y'", "'y'='z'"),
        ("'1'='1'", "'1'='2'", "'2'='2'", "'2'='3'"),
    )
    for t_old, f_old, t_new, f_new in substitutions:
        if t_old in true_payload and f_old in false_payload:
            return (
                true_payload.replace(t_old, t_new, 1),
                false_payload.replace(f_old, f_new, 1),
            )
    return None


class SqliAgent(VulnAgent):
    name = "SQLi Agent"
    attack_type = "sqli"
    description = (
        "Tests for SQL injection via error-based, boolean-based, and time-based blind probes. "
        "Uses LLM-guided mutations to bypass WAF filters."
    )

    async def run(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        collaborator: Optional["CollaboratorService"] = None,
    ) -> List[AgentFinding]:
        findings: List[AgentFinding] = []
        error_re = _build_error_re()
        time_threshold = get_value("sqli", "time_threshold_ms", 4500)

        tech_context: Optional[str] = build_mutator_context(target, "sqli")
        if target.discovery_context:
            summary = target.discovery_context.to_agent_summary()
            if summary:
                ts = target.discovery_context.tech_stack
                if ts and (ts.orm_hints or ts.database_hints):
                    logger.debug(
                        "SQLi agent: tech stack context available",
                        url=target.url,
                        orm=ts.orm_hints,
                        database=ts.database_hints,
                        framework=ts.framework,
                    )

        # Probe each parameter with error-based seeds FIRST (fast, a few requests,
        # the most reliable confirmation) and, if that misses, time-based blind on
        # the SAME parameter before moving on — then RETURN on the first hit anywhere.
        #
        # Interleaving per parameter (rather than sweeping error-based across ALL
        # params before ANY time-based probe) is what makes blind SQLi detectable
        # under load. On a blind endpoint error-based can never hit, so a full
        # error-based sweep of every parameter burns the shared per-endpoint budget
        # before time-based — the ONLY detector for blind injection — ever runs. The
        # injectable parameter is usually first, so giving it its time-based probe
        # after just its own error seeds (not the whole sweep) lets the SLEEP payload
        # land within budget. (Observed on DVWA sqli_blind: the error-based seeds on
        # 'id' then 'Submit' consumed the whole 75s budget and no SLEEP probe ever
        # ran, so a genuinely-injectable endpoint was forfeited to timeout as "safe".)
        #
        # Returning on the first confirmation also avoids grinding a non-injectable
        # parameter's LLM mutator after we already have a finding, which under the
        # coordinator's per-agent-on-return publishing would otherwise delay the
        # return past the budget and forfeit the finding in hand.
        for param in target.params:
            finding = await self._probe_error_based(target, client, param, error_re, tech_context)
            if finding:
                return [finding]
            finding = await self._probe_boolean_based(target, client, param)
            if finding:
                return [finding]
            finding = await self._probe_grammar(target, client, param)
            if finding:
                return [finding]
            finding = await self._probe_time_based(target, client, param, time_threshold, tech_context)
            if finding:
                return [finding]

        return findings

    async def _probe_boolean_based(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        param: dict,
    ) -> Optional[AgentFinding]:
        """Boolean differential oracle — the cheap middle blind detector (no sleeps).

        Two paths, both deterministic:

        1. **Anchored** (historical): the yaml tautology/contradiction pairs are
           valid SQL, so the true branch should render like the clean baseline
           while the false branch empties or changes the result set. Requires
           ``true ≈ baseline`` + a structural differential + reproduction.
        2. **Unanchored** (new): many injectable queries cannot return the clean
           page for a tautology (Juice Shop's search wraps the term in
           ``LIKE '%…%'``; the payload must close ``'))`` and the true branch
           then returns ALL rows, not the ``apple`` subset). The proof becomes:
           a stable true/false differential, reproduced on a second send, and
           reproduced again by an independent tautology/contradiction in the same
           context. The direction of the difference (status/length/structure/
           error) must match across all three, so page churn cannot fake it.

        Comparison is structural — probe_diff.ResponseAttrs (status / length-
        noise ≥32B / HTML-skeleton hash / SQL error signature) — never byte
        equality, and reflection deltas are excluded (the two payloads' echoes
        trivially differ). WAF/edge block pages are rejected on both branches.
        """
        from dast.agents.probe_diff import _extract_attrs

        entries = get_payloads("sqli", "boolean_based") or []
        pairs = [(str(entries[i]), str(entries[i + 1]))
                 for i in range(0, len(entries) - 1, 2)][:2]
        if not pairs:
            return None

        clean_value = str(param.get("value", "") or "1")

        async def _send(value: str):
            try:
                return await self._send_probe(target, client, param, value)
            except Exception as exc:
                logger.debug("SQLi boolean probe: send failed",
                             payload=value[:40], error=str(exc))
                return None

        baseline_resp = await _send(clean_value)
        if baseline_resp is None:
            return None
        baseline_attrs = _extract_attrs(baseline_resp, clean_value)

        def _blocked(resp) -> bool:
            # No baseline_len: the size-collapse rule would discard the oracle
            # itself (a rich true page vs a short `{"data":[]}` / `404 Not Found`
            # false page). Status and block-page signatures still apply.
            return detect_block(resp.status_code, resp.text).is_block

        def _make_finding(true_payload: str, false_payload: str,
                          proof: str, false_resp) -> AgentFinding:
            raw_req, raw_resp = _fmt_http_pair(false_resp)
            log_event("agent", "finding",
                      f"SQLi boolean-blind confirmed on {target.url} ({param['name']})",
                      url=target.url, finding="Boolean-blind SQLi", source="agent")
            return AgentFinding(
                title="SQL Injection — Boolean-Based Blind",
                severity="high",
                cwe="CWE-89",
                attack_type="sqli",
                evidence=(
                    f"Parameter '{param['name']}' is boolean-injectable: {proof} "
                    f"The response body is a controllable true/false oracle.\n\n"
                    f"Request:\n{raw_req}\n\nResponse:\n{raw_resp[:2000]}"
                ),
                confirmed=True,
                payload=false_payload,
                parameter=param["name"],
                url=target.url,
                request_method=target.method,
                bypass_validation=True,
                raw_request=raw_req,
                raw_response=raw_resp[:2000],
            )

        # ── 1. Anchored yaml pairs (historical semantics) ────────────────────
        # For quote-prefixed pairs (`' AND 1=1-- -`), also try preserving the
        # captured clean_value (`1' AND 1=1-- -`): queries like
        # `WHERE user_id = '$id'` return 404/empty when the leading value is
        # stripped (`'' AND 1=1`), so both branches look identical without it.
        anchored_pairs: List[tuple[str, str]] = []
        seen_pairs: set[tuple[str, str]] = set()
        for t, f in pairs:
            if (t, f) not in seen_pairs:
                seen_pairs.add((t, f))
                anchored_pairs.append((t, f))
            if clean_value and t.startswith(("'", '"')) and not clean_value.startswith(("'", '"')):
                prefixed = (f"{clean_value}{t}", f"{clean_value}{f}")
                if prefixed not in seen_pairs:
                    seen_pairs.add(prefixed)
                    anchored_pairs.append(prefixed)

        for true_payload, false_payload in anchored_pairs:
            true_resp = await _send(true_payload)
            false_resp = await _send(false_payload)
            if true_resp is None or false_resp is None:
                continue
            if _blocked(true_resp) or _blocked(false_resp):
                continue
            true_attrs = _extract_attrs(true_resp, true_payload)
            false_attrs = _extract_attrs(false_resp, false_payload)

            direction = _boolean_oracle_direction(true_attrs, false_attrs)
            if direction is None:
                continue

            # Anchor: the true branch must render the clean page. Exception for a
            # STATUS-CODE oracle: the true branch only needs to return the
            # baseline's status. A concurrent probe on another parameter (e.g.
            # cookie fuzzing) can push a one-shot session flash banner into the
            # baseline body, changing its length/HTML skeleton without touching
            # the status split; requiring body equality there discarded a
            # reproducible 200 vs 404 oracle (observed on DVWA sqli_blind in a
            # full multi-agent scan).
            anchor_diffs = _boolean_content_diffs(true_attrs, baseline_attrs)
            if anchor_diffs and not (
                direction[0] == "status" and true_attrs.status == baseline_attrs.status
            ):
                continue

            # Reproduce in INVERTED order (false immediately after false, then true):
            # sending false back-to-back breaks periodic-phase / one-shot session
            # flash collisions (e.g. a concurrent probe pushing a flash message
            # that lands on the second request of each pair).
            false_resp2 = await _send(false_payload)
            true_resp2 = await _send(true_payload)
            if true_resp2 is None or false_resp2 is None:
                continue
            if _blocked(true_resp2) or _blocked(false_resp2):
                continue
            true_attrs2 = _extract_attrs(true_resp2, true_payload)
            false_attrs2 = _extract_attrs(false_resp2, false_payload)
            # When the differential IS a status-code split (e.g. 200 vs 404),
            # status stability across all passes is the invariant — a concurrent
            # session flash banner changing body length on one 200 response must
            # not discard a reproducible 200 vs 404 oracle.
            is_status_oracle = direction[0] == "status"
            if not is_status_oracle:
                if _boolean_content_diffs(true_attrs, true_attrs2):
                    continue  # the "true" page itself is unstable — no anchor
                if _boolean_content_diffs(false_attrs, false_attrs2):
                    continue  # the "false" page is unstable — differential is churn
            if _boolean_oracle_direction(true_attrs2, false_attrs2) != direction:
                continue

            # Independent condition in the same syntactic context (e.g. 2=2 vs 2=3):
            # proves the backend actually evaluates boolean logic rather than
            # suffering two coincidental response jitters on the same pair.
            alt_pair = _derive_alt_boolean_pair(true_payload, false_payload)
            if alt_pair is not None:
                alt_true, alt_false = alt_pair
                alt_true_resp = await _send(alt_true)
                alt_false_resp = await _send(alt_false)
                if alt_true_resp is None or alt_false_resp is None:
                    continue
                if _blocked(alt_true_resp) or _blocked(alt_false_resp):
                    continue
                alt_true_attrs = _extract_attrs(alt_true_resp, alt_true)
                alt_false_attrs = _extract_attrs(alt_false_resp, alt_false)
                if _boolean_oracle_direction(alt_true_attrs, alt_false_attrs) != direction:
                    continue
                if not is_status_oracle:
                    if _boolean_content_diffs(true_attrs2, alt_true_attrs):
                        continue
                    if _boolean_content_diffs(false_attrs2, alt_false_attrs):
                        continue

            return _make_finding(
                true_payload, false_payload,
                f"'{true_payload}' returned the clean baseline page while "
                f"'{false_payload}' changed the response "
                f"({_boolean_relation_text(direction)}), and the relation "
                f"reproduced on an inverted send and independent condition.",
                false_resp2,
            )

        # ── 2. Unanchored context break-outs + independent tautology ─────────
        # The true branch is NOT expected to look like the clean page here, so a
        # second, independent condition pair is required. Both pairs must show
        # the same direction AND the true branches must render the same class of
        # page (same for the false branches) — otherwise it is page churn or an
        # unrelated payload-text effect, not a boolean oracle.
        for prefix in _BOOLEAN_CONTEXT_PREFIXES:
            true_payload = f"{prefix} AND 2=2-- -"
            false_payload = f"{prefix} AND 2=3-- -"
            alt_true = f"{prefix} AND 3=3-- -"
            alt_false = f"{prefix} AND 3=4-- -"

            true_resp = await _send(true_payload)
            false_resp = await _send(false_payload)
            if true_resp is None or false_resp is None:
                continue
            if _blocked(true_resp) or _blocked(false_resp):
                continue
            true_attrs = _extract_attrs(true_resp, true_payload)
            false_attrs = _extract_attrs(false_resp, false_payload)
            direction = _boolean_oracle_direction(true_attrs, false_attrs)
            if direction is None:
                continue

            # Reproduce the primary pair in inverted order (false then true).
            false_resp2 = await _send(false_payload)
            true_resp2 = await _send(true_payload)
            if true_resp2 is None or false_resp2 is None:
                continue
            if _blocked(true_resp2) or _blocked(false_resp2):
                continue
            true_attrs2 = _extract_attrs(true_resp2, true_payload)
            false_attrs2 = _extract_attrs(false_resp2, false_payload)
            if _boolean_content_diffs(true_attrs, true_attrs2):
                continue
            if _boolean_content_diffs(false_attrs, false_attrs2):
                continue
            if _boolean_oracle_direction(true_attrs2, false_attrs2) != direction:
                continue

            # Independent condition in the SAME syntactic context.
            alt_true_resp = await _send(alt_true)
            alt_false_resp = await _send(alt_false)
            if alt_true_resp is None or alt_false_resp is None:
                continue
            if _blocked(alt_true_resp) or _blocked(alt_false_resp):
                continue
            alt_true_attrs = _extract_attrs(alt_true_resp, alt_true)
            alt_false_attrs = _extract_attrs(alt_false_resp, alt_false)
            if _boolean_oracle_direction(alt_true_attrs, alt_false_attrs) != direction:
                continue
            if _boolean_content_diffs(true_attrs2, alt_true_attrs):
                continue  # "true" pages are not even the same class
            if _boolean_content_diffs(false_attrs2, alt_false_attrs):
                continue  # "false" pages are not even the same class

            return _make_finding(
                true_payload, false_payload,
                f"'{true_payload}' vs '{false_payload}' produced a stable "
                f"differential ({_boolean_relation_text(direction)}); it "
                f"reproduced on a second send and the independent pair "
                f"'{alt_true}' / '{alt_false}' produced the same oracle.",
                false_resp2,
            )

        return None

    async def _probe_grammar(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        param: dict,
    ) -> Optional[AgentFinding]:
        """Tell valid SQL from invalid SQL when true and false look the same.

        Some queries give no true/false difference (the row is discarded, or an access check
        answers the same either way), yet a statement that does not compile is answered
        differently. A call to COALESCE must behave as valid while the misspelled call AND the
        unbalanced one behave alike as invalid, twice, in mixed order. A filter that reacts to
        the function name fails this: it treats the unbalanced call like the valid one."""
        from dast.agents.probe_diff import _extract_attrs

        async def _attrs(payload: str):
            try:
                resp = await self._send_probe(target, client, param, payload)
            except Exception as exc:
                logger.debug("SQLi grammar probe: send failed", payload=payload[:40], error=str(exc))
                return None, None
            return resp, (_extract_attrs(resp, payload) if resp is not None else None)

        value = str(param.get("value", "") or "1")
        safe_method = (target.method or "GET").upper() in ("GET", "HEAD", "OPTIONS")
        for context in _GRAMMAR_CONTEXTS:
            if "{v}" not in context[0] and not safe_method:
                continue  # replacing the value could make a write act on another record
            valid, misspelled, unbalanced = (text.replace("{v}", value) for text in context)
            valid_resp, ok = await _attrs(valid)
            _, bad = await _attrs(misspelled)
            if ok is None or bad is None:
                continue
            direction = _boolean_oracle_direction(ok, bad)
            # A plain 403 is not a block here: it can be the app's own answer to a valid query.
            block = detect_block(valid_resp.status_code, valid_resp.text)
            if direction is None or block.is_rate_limit or block.reason == "content":
                continue
            stable = True
            for payload, expected in ((unbalanced, bad), (misspelled, bad), (valid, ok),
                                      (unbalanced, bad), (valid, ok)):
                last_resp, seen = await _attrs(payload)
                if seen is None or _boolean_content_diffs(seen, expected):
                    stable = False
                    break
            if not stable:
                continue
            raw_req, raw_resp = _fmt_http_pair(valid_resp)
            log_event("agent", "finding",
                      f"SQLi (valid/invalid SQL) confirmed on {target.url} ({param['name']})",
                      url=target.url, finding="Blind SQLi", source="agent")
            return AgentFinding(
                title="SQL Injection — Blind (valid vs invalid SQL)",
                severity="high",
                cwe="CWE-89",
                attack_type="sqli",
                evidence=(
                    f"Parameter '{param['name']}' is compiled as SQL: '{valid}' is accepted, while the "
                    f"same text with a function that does not exist ('{misspelled}') and with a missing "
                    f"parenthesis ('{unbalanced}') both fail the same way "
                    f"({_grammar_relation_text(direction)}). Reproduced in mixed order.\n\n"
                    f"Request:\n{raw_req}\n\nResponse:\n{raw_resp[:2000]}"
                ),
                confirmed=True,
                payload=valid,
                parameter=param["name"],
                url=target.url,
                request_method=target.method,
                bypass_validation=True,
                raw_request=raw_req,
                raw_response=raw_resp[:2000],
            )
        return None

    async def _probe_error_based(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        param: dict,
        error_re: re.Pattern,
        tech_context: Optional[str] = None,
    ) -> Optional[AgentFinding]:
        seed = get_filtered_payloads("sqli", target) or (
            get_payloads("sqli", "error_based")
        )
        # Remove time-based from error probe — time-based has its own method.
        seed = [p for p in seed if "SLEEP" not in p and "WAITFOR" not in p and "pg_sleep" not in p]
        # Remove boolean tautologies (' OR '1'='1, 1 AND 1=1, ...). They are VALID
        # SQL that returns rows rather than raising an error, so they can never
        # match an error signature — sending them through the error-signature probe
        # is wasted budget that (under load) starves the time-based blind probe of
        # the per-endpoint budget it needs to confirm blind injection. They are
        # handled by _probe_boolean_based's differential-response oracle instead.
        boolean_payloads = set(get_payloads("sqli", "boolean_based"))
        seed = [p for p in seed if p not in boolean_payloads]
        payloads_to_try = prepend_import_payloads(list(seed), param["name"], "sqli", target)
        tried: set = set()
        mutation_iteration = 0
        block_seen = False   # did an earlier probe on this param get blocked?
        filter_seen = False  # did an earlier probe hit an HTTP 400/422 validation filter?
        filter_adapted = False
        last_defense: Optional[tuple[str, int, str]] = None

        # Capture a baseline (clean) request/response pair before sending any payload.
        # The baseline body length feeds detect_block's size-collapse heuristic so a
        # silent WAF (200 stub replacing a rich response) is recognised as a block.
        baseline_raw_request = ""
        baseline_raw_response = ""
        baseline_body_len: Optional[int] = None
        baseline_text: Optional[str] = None
        baseline_status: Optional[int] = None
        try:
            baseline_resp = await self._send_probe(target, client, param, param.get("value", "1"))
            if baseline_resp is not None:
                baseline_raw_request, baseline_raw_response = _fmt_http_pair(baseline_resp)
                baseline_body_len = len(baseline_resp.text)
                baseline_text = baseline_resp.text
                baseline_status = baseline_resp.status_code
        except Exception as exc:
            logger.debug("failed to capture SQLi baseline request/response", error=str(exc))

        # A SQL-error signature is only evidence about THIS parameter when the
        # unmodified request does not already produce it. A page that fails on a
        # different parameter (e.g. ``sort=bogus_col``) carries the same signature
        # for every value of ``id`` — confirming ``id`` on it is a false positive.
        # ``None`` means the baseline could not be fetched: the signatures are
        # specific, so the historical confirmation is kept.
        baseline_has_error = (
            bool(error_re.search(baseline_text)) if baseline_text is not None else None
        )
        sink_urls = second_order_sink_urls(target, param["name"])

        for iteration, payload in enumerate(payloads_to_try):
            if payload in tried:
                continue
            tried.add(payload)

            resp = await self._send_probe(target, client, param, payload)
            if resp is None:
                continue

            m = error_re.search(resp.text)
            if m:
                # When the baseline ALREADY errors, the signature is not
                # attributable to the payload by itself (the error may come from
                # another parameter or from a request captured mid-exploitation).
                # The differential control is the quote-escaped twin: if doubling
                # the payload's quotes repairs the syntax, the unescaped payload's
                # quoting is what broke the query — that is the injection proof.
                # A control that still errors (or cannot be sent) proves nothing.
                if baseline_has_error:
                    escaped = payload.replace("'", "''").replace('"', '""')
                    if escaped == payload:
                        continue
                    try:
                        control_resp = await self._send_probe(target, client, param, escaped)
                    except Exception as exc:
                        logger.debug("SQLi error-based escape control failed", error=str(exc))
                        continue
                    if control_resp is None or error_re.search(control_resp.text):
                        continue

                # If this payload landed after an earlier block, it is a proven
                # bypass — record it so later endpoints of this host try it first.
                if block_seen:
                    self.observe("waf_bypass", payload=payload, signal="payload succeeded after prior block")
                snippet = resp.text[max(0, m.start() - 30):m.end() + 60].strip()
                probe_request, probe_response = _fmt_http_pair(resp)
                finding = AgentFinding(
                    title="SQL Injection (Error-Based)",
                    severity="critical",
                    cwe="CWE-89",
                    attack_type="sqli",
                    evidence=f"SQL error in response: {snippet!r}",
                    payload=payload,
                    parameter=param["name"],
                    url=target.url,
                    request_method=target.method,
                    bypass_validation=True,
                    raw_response_snippet=snippet,
                    raw_request=baseline_raw_request,
                    raw_response=baseline_raw_response,
                    probe_request=probe_request,
                    probe_response=probe_response,
                )
                return await self._prove_impact(target, client, param, finding, payload)

            # Second-order SQLi error check: when TaintStore/TrafficGraph proved that
            # this parameter flows to a downstream endpoint, test break-then-repair on
            # the sink (bounded to the first 3 quote-carrying seeds; zero extra requests
            # when sink_urls is empty).
            if sink_urls and iteration < 3 and ("'" in payload or '"' in payload):
                so_finding = await self._check_second_order_sqli_error(
                    target,
                    client,
                    param,
                    payload,
                    resp,
                    sink_urls,
                    error_re,
                    baseline_raw_request,
                    baseline_raw_response,
                )
                if so_finding is not None:
                    return so_finding

            # Record WAF/filter signal on EVERY seed response (not just the last),
            # so a block on any seed is seen. The central detector catches block
            # pages even on HTTP 200, so a WAF that hides behind a 200 still
            # surfaces as a bypass opportunity for the mutator. Thread the captured
            # baseline body length so the size-collapse heuristic activates (a 200
            # stub returned over a rich baseline is a silent block).
            verdict = detect_block(resp.status_code, resp.text, baseline_len=baseline_body_len)
            if verdict.is_block:
                if not block_seen:
                    block_seen = True
                    self.observe("waf_block", payload=payload, signal=verdict.signal)
                last_defense = (payload, resp.status_code, resp.text[:600])
            else:
                vfilter = detect_validation_filter(
                    resp.status_code, resp.text, baseline_status=baseline_status
                )
                if vfilter.is_filter:
                    if not filter_seen:
                        filter_seen = True
                        self.observe("validation_filter", payload=payload, signal=vfilter.signal)
                    last_defense = (payload, resp.status_code, resp.text[:600])
                    if not filter_adapted:
                        filter_adapted = True
                        for ev in synthesize_validation_evasions("sqli", payload, vfilter):
                            if ev not in tried and ev not in payloads_to_try[iteration + 1:]:
                                payloads_to_try.append(ev)
            if verdict.is_rate_limit:
                self.observe("rate_limit", signal="429 Too Many Requests")

            if iteration < len(payloads_to_try) - 1:
                continue

            # The LLM mutator is a WAF-BYPASS tool: it only helps when a defence
            # actually blocked a payload. If no block was observed, obfuscating a
            # payload that produced no SQL error will not produce one either —
            # mutating here just burns the per-endpoint budget and starves the
            # time-based blind probe that runs next (observed on DVWA sqli_blind:
            # the error-based mutator grind on 'id' consumed the whole budget and
            # the SLEEP probes that detect blind injection never ran, so the
            # endpoint was forfeited to timeout despite being injectable). So only
            # mutate after a block or 400/422 validation filter; otherwise stop and
            # let time-based blind run.
            if not (block_seen or filter_seen):
                break

            mut_payload, mut_status, mut_snippet = (
                last_defense
                if last_defense is not None
                else (payload, resp.status_code, resp.text[:600])
            )
            mutation = await next_payload(
                attack_type="sqli",
                original_payload=mut_payload,
                parameter=param["name"],
                response_status=mut_status,
                response_snippet=mut_snippet,
                iteration=mutation_iteration,
                tried_payloads=list(tried),
                tech_context=tech_context,
            )
            mutation_iteration += 1
            if mutation is None:
                break
            logger.debug(
                "SQLi mutator", param=param["name"], action=mutation.action,
                rationale=mutation.rationale,
            )
            payloads_to_try.append(mutation.payload)

        return None

    async def _check_second_order_sqli_error(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        param: dict,
        payload: str,
        inject_resp: "httpx.Response",
        sink_urls: List[str],
        error_re: re.Pattern,
        baseline_raw_request: str,
        baseline_raw_response: str,
    ) -> Optional[AgentFinding]:
        """Confirm second-order error-based SQLi across ``target.url -> sink_url``.

        Requires break-then-repair differential on ``sink_url``: the unescaped quote
        payload stored at ``target.url`` triggers a DBMS syntax error on ``GET sink_url``,
        and storing the quote-doubled repair twin clears that error on ``GET sink_url``.
        """
        escaped = payload.replace("'", "''").replace('"', '""')
        if escaped == payload:
            return None
        read_headers = {
            k: v for k, v in (target.headers or {}).items()
            if k.lower() not in ("content-type", "content-length")
        }

        for sink_url in sink_urls:
            try:
                sink_resp = await _send(client, "GET", sink_url, read_headers, None)
            except Exception as exc:
                logger.debug("sqli: second-order GET failed", url=sink_url, error=str(exc))
                continue
            if sink_resp is None:
                continue
            m = error_re.search(sink_resp.text or "")
            if not m:
                continue

            # Repair control: store quote-doubled variant and verify the SQL error disappears.
            try:
                repair_inject = await self._send_probe(target, client, param, escaped)
                if repair_inject is None:
                    continue
                repair_sink = await _send(client, "GET", sink_url, read_headers, None)
            except Exception as exc:
                logger.debug("sqli: second-order repair control failed", error=str(exc))
                continue
            if repair_sink is None or error_re.search(repair_sink.text or ""):
                continue

            # Best-effort restore of original parameter value.
            try:
                await self._send_probe(target, client, param, str(param.get("value", "1")))
            except Exception:
                pass

            snippet = sink_resp.text[max(0, m.start() - 30):m.end() + 60].strip()
            inject_req, _ = _fmt_http_pair(inject_resp)
            _, sink_raw_resp = _fmt_http_pair(sink_resp)
            log_event(
                "agent",
                "finding",
                f"Second-Order SQLi confirmed: {param['name']} on {target.url} -> {sink_url}",
                url=target.url,
                finding="Second-Order SQLi",
                source="agent",
            )
            return AgentFinding(
                title="Second-Order SQL Injection (Error-Based)",
                severity="critical",
                cwe="CWE-89",
                attack_type="sqli",
                evidence=(
                    f"Payload {payload!r} stored via parameter '{param['name']}' on "
                    f"{target.method} {target.url} triggered DBMS SQL error {snippet!r} "
                    f"when rendered at GET {sink_url}; storing the quote-escaped control "
                    f"{escaped!r} repaired the query on {sink_url}."
                ),
                confirmed=True,
                payload=payload,
                parameter=param["name"],
                url=target.url,
                sink_url=sink_url,
                request_method=target.method,
                bypass_validation=True,
                proof_level=3,
                proof_step="second_order_error",
                raw_response_snippet=snippet,
                raw_request=baseline_raw_request or inject_req,
                raw_response=baseline_raw_response,
                probe_request=inject_req,
                probe_response=sink_raw_resp,
            )
        return None

    async def _probe_time_based(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        param: dict,
        threshold_ms: float,
        tech_context: Optional[str] = None,
    ) -> Optional[AgentFinding]:
        seed = get_payloads("sqli", "time_based")  # always use full time-based group here
        payloads_to_try = prepend_import_payloads(list(seed), param["name"], "sqli", target)
        tried: set = set()
        mutation_iteration = 0
        clean_value = param.get("value", "1")

        for iteration, payload in enumerate(payloads_to_try):
            if payload in tried:
                continue
            tried.add(payload)

            # Stage 1 (candidate): compare the SLEEP probe against a FALSE control
            # sent immediately before it — the same payload with the sleep zeroed
            # (SLEEP(0), sqlmap's true/false differential). Identical query-parsing
            # path and same ambient-load epoch, so the delta isolates the server-side
            # sleep. The adaptive per-host limiter keeps a saturated single-worker
            # target near-serial, so these requests stay fast and the delta clean (an
            # un-throttled target inflates every round-trip to 10-20s and buries the
            # signal). Falls back to the clean value when the payload has no
            # recognizable sleep construct (e.g. the SQLite heavy-query form).
            control_value = zero_delay_variant(payload) or clean_value
            finding = None
            # Hold the global time-probe lock across BOTH the candidate measurement
            # AND the confirmation. Releasing between them lets the confirm re-queue
            # behind other endpoints' time-probe loops on this globally-contended
            # lock; under the per-endpoint deadline it then starves and the agent
            # task is cancelled mid-confirm, silently dropping a strong candidate
            # (observed: a clean 5157ms 'id' candidate lost because its confirm
            # waited ~60s on the lock and never sent a request). The confirm adds
            # only a control + one shorter SLEEP, and only when a candidate is
            # found, so the extra hold is bounded and rare.
            async with serialize_time_probe():
                control_ms, probe_ms, resp = await probe_common.time_candidate_pair(
                    self._send_probe, target, client, param, payload, control_value,
                    _TIME_PROBE_TIMEOUT_S,
                )

                delta_ms = probe_ms - control_ms
                # The delay must show up both as a delta over the control AND in
                # absolute terms (the probe itself must be at least a sleep-duration
                # long), so an anomalously slow control cannot hide a real sleep nor
                # a fast one manufacture a delta from noise.
                candidate = (
                    resp is not None
                    and delta_ms >= threshold_ms
                    and probe_ms >= threshold_ms
                )
                logger.debug(
                    "SQLi time-based probe",
                    param=param["name"],
                    payload=payload,
                    control_value=control_value,
                    control_ms=round(control_ms),
                    probe_ms=round(probe_ms),
                    delta_ms=round(delta_ms),
                    threshold_ms=threshold_ms,
                    resp=None if resp is None else resp.status_code,
                    candidate=candidate,
                )

                if candidate:
                    finding = await self._confirm_time_scaling(
                        target, client, param, payload, control_value,
                        delta_ms, resp, threshold_ms,
                    )

            # Turn a confirmed time-based injection into proof: attempt safe,
            # read-only DBMS metadata extraction. Detection is unchanged — this
            # only enriches an already-confirmed finding and never alters the
            # verdict (a failed/blocked extraction leaves the finding intact).
            if finding is not None:
                return await self._prove_impact(target, client, param, finding, payload)

            if resp is not None and iteration >= min(len(seed), _MAX_TIME_PAYLOADS) - 1:
                # Only drive the (very expensive: ~5s/probe) time-based mutator
                # when a WAF actually blocked the standard SLEEP seeds. With no
                # block, an obfuscated SLEEP is no more likely to land than the
                # plain one, and each mutated probe costs another full delay —
                # grinding here forfeits the endpoint to the per-endpoint budget.
                verdict = detect_block(resp.status_code, resp.text)
                if not verdict.is_block:
                    break
                mutation = await next_payload(
                    attack_type="sqli",
                    original_payload=payload,
                    parameter=param["name"],
                    response_status=resp.status_code,
                    response_snippet=resp.text[:400] if resp else "",
                    iteration=mutation_iteration,
                    tried_payloads=list(tried),
                    tech_context=tech_context,
                )
                mutation_iteration += 1
                if mutation is None:
                    break
                payloads_to_try.append(mutation.payload)

        return None

    async def _confirm_time_scaling(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        param: dict,
        payload: str,
        control_value: str,
        primary_delta_ms: float,
        primary_resp: "Optional[httpx.Response]",
        threshold_ms: float,
    ) -> Optional[AgentFinding]:
        """Confirm a time-based candidate by delay scaling (sqlmap's method): a real
        injection's measured delay tracks the requested sleep. Re-probe with a
        distinct, shorter sleep and require (a) the shorter sleep to clearly delay the
        response and (b) the original (longer) sleep to add measurably MORE delay than
        it. Ambient spikes are uncorrelated with the requested delay, so they cannot
        satisfy the scaling relation — only an attacker-controlled sleep does.

        When the payload has no rewritable sleep construct (e.g. the SQLite
        heavy-query form), scaling is impossible, so fall back to reproducing the same
        delay over the zero-delay control.

        The caller invokes this while already holding the global time-probe lock
        (serialize_time_probe), so the confirmation runs atomically after the
        candidate measurement and cannot starve re-acquiring that contended lock
        under the per-endpoint deadline. Do NOT take the lock again here."""
        confirm_payload = scaled_delay_variant(payload, _CONFIRM_DELAY_S)

        if confirm_payload is None:
            control_ms, _ = await self._timed_send(target, client, param, control_value)
            probe_ms, resp = await self._timed_send(target, client, param, payload)
            reproduce_delta_ms = probe_ms - control_ms
            confirmed = (
                resp is not None
                and reproduce_delta_ms >= threshold_ms
                and probe_ms >= threshold_ms
            )
            logger.debug(
                "SQLi time-based re-confirm (reproduce)",
                param=param["name"], payload=payload,
                control_ms=round(control_ms), probe_ms=round(probe_ms),
                delta_ms=round(reproduce_delta_ms), confirmed=confirmed,
            )
            confirm_resp = resp if resp is not None else primary_resp
            evidence_tail = (
                f"the delay reproduced ({primary_delta_ms:.0f}ms then "
                f"{reproduce_delta_ms:.0f}ms), confirming server-side execution "
                f"independent of ambient load"
            )
            if not confirmed:
                return None
            return self._time_based_finding(
                target, param, payload, control_value, evidence_tail, confirm_resp
            )

        # Delay-scaling confirmation (caller holds the time-probe lock).
        confirm_floor_ms = _CONFIRM_DELAY_S * _CONFIRM_FLOOR_RATIO
        scaled, confirm_delta_ms, resp = await probe_common.time_confirm_scaling(
            self._send_probe, target, client, param, payload, control_value,
            primary_delta_ms,
            confirm_delay_s=_CONFIRM_DELAY_S,
            confirm_floor_ms=confirm_floor_ms,
            scaling_margin_ms=_SCALING_MARGIN_MS,
            timeout_s=_TIME_PROBE_TIMEOUT_S,
        )
        logger.debug(
            "SQLi time-based re-confirm (scaling)",
            param=param["name"], payload=payload, confirm_payload=confirm_payload,
            confirm_delay_s=_CONFIRM_DELAY_S, confirm_delta_ms=round(confirm_delta_ms),
            primary_delta_ms=round(primary_delta_ms), confirmed=scaled,
        )
        if not scaled:
            return None
        evidence_tail = (
            f"the delay scaled with the requested sleep — {primary_delta_ms:.0f}ms for a "
            f"5s SLEEP versus {confirm_delta_ms:.0f}ms for a {_CONFIRM_DELAY_S}s SLEEP over a "
            f"matched zero-delay control — proving the delay is attacker-controlled, not "
            f"ambient load"
        )
        return self._time_based_finding(
            target, param, payload, control_value, evidence_tail, resp
        )

    def _time_based_finding(
        self,
        target: "CheckTarget",
        param: dict,
        payload: str,
        control_value: str,
        evidence_tail: str,
        confirm_resp: "Optional[httpx.Response]",
    ) -> AgentFinding:
        probe_request, probe_response = _fmt_http_pair(confirm_resp)
        return AgentFinding(
            title="SQL Injection (Time-Based Blind)",
            severity="critical",
            cwe="CWE-89",
            attack_type="sqli",
            evidence=(
                f"Response to '{param['name']}' with a SLEEP payload delayed over a "
                f"matched zero-delay control ('{control_value}'): {evidence_tail}."
            ),
            payload=payload,
            parameter=param["name"],
            url=target.url,
            request_method=target.method,
            bypass_validation=True,
            probe_request=probe_request,
            probe_response=probe_response,
        )

    async def _prove_impact(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        param: dict,
        finding: AgentFinding,
        confirmed_payload: str,
    ) -> AgentFinding:
        """Attempt safe read-only data extraction to turn detection into proof.

        On success, enrich the finding with the extracted DBMS metadata and use
        the extraction request/response as the exploit-proof pair (stronger
        evidence than the bare detection probe). Never raises — a failed or
        blocked extraction leaves the confirmed finding untouched.
        """
        dbms_hints: Optional[list] = None
        if target.discovery_context and target.discovery_context.tech_stack:
            hints = target.discovery_context.tech_stack.database_hints
            dbms_hints = list(hints) if hints else None

        async def _send(payload: str):
            return await self._send_probe(target, client, param, payload)

        try:
            proof: Optional[ExploitProof] = await extract_db_facts(
                _send, confirmed_payload, dbms_hints
            )
        except Exception as exc:
            logger.debug(
                "SQLi exploitation failed", url=target.url,
                parameter=param["name"], error=str(exc),
            )
            return finding

        if proof is None:
            return finding

        finding.extracted_data = dict(proof.facts)
        finding.evidence = f"{finding.evidence} | {proof.summary()}"
        # The extraction pair proves data exfiltration, not just an error — use
        # it as the exploit-proof shown in the dashboard.
        if proof.request:
            finding.probe_request = proof.request
        if proof.response:
            finding.probe_response = proof.response
        return finding

    async def _timed_send(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        param: dict,
        payload: str,
    ):
        """Send one probe and return (server_elapsed_ms, response). Uses httpx's
        `.elapsed` (server round-trip only) rather than wall-clock, so time spent
        waiting to acquire the shared probe semaphore under concurrent load does not
        pollute the measurement — see active_checks.response_elapsed_ms.

        Time-based probes get a generous per-request read timeout: the injected
        SLEEP delay stacks on top of whatever ambient latency the target is under
        from concurrent probing, and if the response exceeds the default client
        timeout it is discarded (resp=None) and the delay we were measuring is never
        observed. The paired-adjacent-control delta cancels the ambient component,
        but only when the probe actually returns."""
        return await probe_common.timed_probe_ms(
            self._send_probe, target, client, param, payload, _TIME_PROBE_TIMEOUT_S
        )

    async def _send_probe(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        param: dict,
        payload: str,
        timeout: "Optional[float]" = None,
    ):
        # Full-superset dispatch (query/body/graphql/multipart/path/header/cookie)
        # via the shared injector; `send=self-module _send` keeps per-module test
        # patches working.
        return await probe_common.send_probe(
            target, client, param, payload, timeout=timeout, send=_send,
        )


from dast.ai.coordinator import Coordinator
Coordinator.register(SqliAgent)
