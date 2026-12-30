"""
Scan worker — drains the scan queue and runs the deterministic layer (param
mining) and, with AI on, the coordinator + agents for each entry.
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING
from datetime import datetime, timezone

from dast.proxy.check_target_adapter import _entry_to_check_target
from dast.utils.destructive_paths import destructive_segment
from dast.proxy.scan_support import detection_method, normalise_dedup_path, update_import_stubs
from dast.proxy.session_store import is_identity_host
from dast.proxy.suggestions import record_param_hit
from dast.scanners.redirect_guard import is_reached_from_outside
from dast.utils import scan_window
from dast.utils.tasks import spawn_tracked

from dast.utils.logger import get_logger

if TYPE_CHECKING:
    from dast.models import ScanConfig
    from dast.proxy.runner import ProxyRunner

logger = get_logger(__name__)


def not_tested_note(not_tested: dict[str, str]) -> str:
    """One line for the classes that a scan left out, grouped by the reason."""
    by_reason: dict[str, list[str]] = {}
    for attack_type, why in sorted(not_tested.items()):
        by_reason.setdefault(why, []).append(attack_type)
    return "; ".join(f"Not tested: {', '.join(types)} ({why})" for why, types in by_reason.items())


async def mine_params_for_entry(runner: "ProxyRunner", entry, proxy_url: str) -> int:
    """
    Run deterministic hidden-parameter mining against a single captured
    request and record each discovered parameter as a recon suggestion.

    This is the AI-off deterministic scan path (invoked from _attack_one when
    AI mode is off but the user explicitly requested a scan) — no LLM, inert
    canary probes only. All HTTP + scope safety lives in
    param_miner.run_param_mining. Returns the number of hidden params found.
    """
    from dast.proxy.plugin_manager import log_event
    from dast.scanners.param_miner import run_param_mining

    base_url = entry.url
    headers = dict(entry.request_headers or {})
    content_type = headers.get("content-type", headers.get("Content-Type", ""))
    body = None
    if entry.request_body:
        try:
            body = entry.request_body.decode("utf-8", errors="replace")
        except Exception:
            body = None

    async def _log_cb(msg: str) -> None:
        log_event("param-mining", "debug", msg, url=base_url, source="agent")

    hits = await run_param_mining(
        base_url=base_url,
        headers=headers,
        settings=runner._settings,
        method=entry.method,
        body=body,
        content_type=content_type,
        proxy_url=proxy_url,
        log_cb=_log_cb,
    )

    recorded = 0
    for hit in hits:
        try:
            record_param_hit(runner._store, hit)
            recorded += 1
        except Exception as e:
            logger.warning("Failed to record param hit",
                           parameter=hit.get("parameter", ""), error=str(e))
    return len(hits)


async def run_scan_worker(runner: "ProxyRunner", config: "ScanConfig", session_mgr) -> None:
    from dast.scanners import active_checks as _ac
    from dast.scanners.active_checks import run_active_checks
    qs = runner._scan_queue_state

    runner._scan_sem = asyncio.Semaphore(runner._workers)
    # `probe_concurrency` is the concurrent-probe budget PER endpoint scan, but
    # the probe semaphore is GLOBAL across all endpoints scanning at once. Sizing
    # it as a flat global cap (previously max(pc, workers)) collapses to roughly
    # one probe slot per worker: a single slow probe — a 5s time-based SLEEP for
    # blind SQLi or command injection — then monopolises a worker's only slot and
    # starves every other probe on that endpoint. Under N concurrent workers the
    # endpoint never finishes its time-based probes within the per-endpoint budget
    # and an injectable endpoint is forfeited to timeout (the root cause of flaky
    # blind-SQLi / cmdi detection). Scale the global pool by worker count so each
    # concurrent scan gets its full probe budget instead of fighting for one slot.
    per_scan_probe_concurrency = max(1, int(runner._engine_config.get("probe_concurrency", 4) or 4))
    global_probe_slots = per_scan_probe_concurrency * runner._workers
    _ac.set_probe_concurrency(global_probe_slots)
    # Endpoint scans against ONE host are serialized by default so a single-worker
    # target's slower agents keep their per-endpoint budget (see _admit below and
    # active_checks._HostScanGate). Cross-host parallelism is unaffected.
    host_scan_concurrency = max(1, int(runner._engine_config.get("host_scan_concurrency", 1) or 1))
    _ac.configure_host_scan_concurrency(host_scan_concurrency)
    logger.info(
        "Scan worker started", workers=runner._workers,
        probe_concurrency=per_scan_probe_concurrency, global_probe_slots=global_probe_slots,
        host_scan_concurrency=host_scan_concurrency,
    )
    proxy_url = f"http://127.0.0.1:{runner._proxy_port}"
    # Dedup: track (method, host, normalised-path, operation) tuples completed this session
    _scanned_keys: set = set()

    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def _admit(entry_id: str):
        # Admission control for one endpoint scan. Acquire the per-host endpoint
        # gate FIRST, then the global scan semaphore — so a host waiting its turn
        # never pins a global worker slot that a different host could use. The
        # semaphore is read at acquire time so runtime worker-count changes take
        # effect even for tasks already waiting in the queue.
        peek = runner._store.get_entry(entry_id)
        host = peek.host if peek else None
        if host:
            await _ac.acquire_host_scan_slot(host)
        try:
            async with runner._scan_sem:  # type: ignore[attr-defined]
                yield
        finally:
            if host:
                await _ac.release_host_scan_slot(host)

    from dast.triage.variants import VariantHunter
    variant_hunter = VariantHunter(runner._store, runner._scan_queue, qs)
    runner.variant_hunter = variant_hunter  # shared, so its limits cover every caller

    _scan_keys_by_entry: dict = {}

    async def _attack_one(entry_id: str) -> None:
        """Run one queued scan inside the authorised hours. A scan stopped by the
        closing time goes back to the queue: half a scan proves nothing."""
        # Wait here if paused — enter admission only once we're ready to run
        await qs.wait_if_paused()
        await scan_window.wait_until_open()
        entry = runner._store.get_entry(entry_id)
        only = getattr(entry, "only_attack_types", None)
        try:
            await scan_window.run_inside(_attack_inside_window(entry_id))
        except scan_window.WindowClosedError as exc:
            if entry is None or qs.is_cancelled(entry_id):
                return
            from dast.proxy.plugin_manager import log_event
            _scanned_keys.discard(_scan_keys_by_entry.pop(entry_id, None))
            entry.only_attack_types = only
            qs.enqueue(entry_id, entry.method, entry.url, entry.host)
            log_event("scan-worker", "warn", f"Scan stopped and queued again: {exc}",
                      url=entry.url, source="agent")
            await runner._scan_queue.put(entry_id)

    async def _attack_inside_window(entry_id: str) -> None:
        from dast.proxy.plugin_manager import log_event

        # The queue may have been paused while this scan waited for the window.
        await qs.wait_if_paused()

        # Check cancellation before acquiring any slot
        if qs.is_cancelled(entry_id):
            qs.finish(entry_id, 0, "cancelled")
            return

        async with _admit(entry_id):
            # Re-check after acquiring (may have been cancelled while waiting)
            if qs.is_cancelled(entry_id):
                qs.finish(entry_id, 0, "cancelled")
                return

            entry = runner._store.get_entry(entry_id)
            if not entry:
                qs.finish(entry_id, 0, "skipped", "Entry not found in store")
                return

            # ai_queued=True means the user explicitly clicked Scan/Send to AI.
            # Its ONLY effect is to bypass dedup so a deliberate re-scan runs;
            # it does NOT bypass the ai_mode or scope gates below (an earlier
            # version let it, which fired agents at an out-of-scope SSO host
            # with AI mode off).
            # skip_dedup=True means AppContextWorker wants to re-scan without dedup.
            manually_queued = getattr(entry, "ai_queued", False)
            skip_dedup      = getattr(entry, "skip_dedup", False)
            # Only a genuinely imported target list is a deliberate, specific
            # scan request that may run with AI off / fall out of scope.
            is_imported     = entry.source == "imported"

            # Three-layer scan model (see CLAUDE.md "AI Disabled By Default"):
            #   1. Passive plugins — always run on the wire (not here).
            #   2. Deterministic scanners (param mining) — run on an EXPLICIT
            #      scan request even with AI off. No LLM, inert canary probes,
            #      scope-gated. This is the normal scan without agents.
            #   3. AI agents (coordinator + LLM planner) — only with AI on.
            # `ai_mode` off is NOT a reason to skip the whole scan anymore: it
            # only downgrades this entry to the deterministic layer.
            # Agents run when: an import targeted this entry, ambient AI mode is on, OR this
            # was an EXPLICIT scan (run_scan/scan_surface set ai_queued). The explicit case is
            # what lets a session_safe autonomous run — which keeps ambient ai_mode OFF to avoid
            # flooding a strict single-session target — still run the full VulnAgent arsenal on
            # the endpoints it deliberately scans (ambient crawl-queued entries stay deterministic).
            ai_enabled = bool(runner._store.ai_mode)
            agentless_active = bool(runner._engine_config.get("agentless_active", False))
            run_agents = bool(
                is_imported
                or ai_enabled
                or agentless_active
                or getattr(entry, "ai_queued", False)
            )

            # Scope is a hard safety boundary — never bypassed by a queue click.
            # Only an explicit import (a deliberate, specific target list) may
            # fall out of scope.
            if not is_imported and not runner._settings.is_in_scope(entry.url):
                logger.debug("Scan skipped — out of scope", url=entry.url)
                qs.finish(entry_id, 0, "skipped", "URL is out of scope — set the scope in Settings → Scope & rules")
                return

            # The dashboard's "Active scanning" switch is an operator-level kill
            # switch: off means no active probes at all (plugins, mining, agents).
            # It was persisted but never read, so disabling it did nothing.
            # Nothing is probed here, so the entry is only reported "skipped" —
            # never persisted as scanned-safe, which would hide an untested
            # endpoint from coverage and from a later real scan.
            if runner._engine_config.get("active_enabled", True) is False:
                logger.info("Scan skipped — active scanning disabled", url=entry.url)
                log_event("scan-worker", "info",
                          f"Active scanning disabled — {entry.method} {entry.url}",
                          url=entry.url, source="agent")
                qs.finish(entry_id, 0, "skipped", "Active scanning is disabled in Scan Settings")
                return

            # Active plugins (deterministic, no AI) run on every in-scope scan,
            # with AI mode on or off — they confirm with deterministic evidence.
            # Endpoints without injectable params still qualify (e.g. header
            # checks), so this runs before the param gate below. Never for an
            # out-of-scope imported entry.
            if runner._settings.is_in_scope(entry.url):
                try:
                    await runner._plugin_manager.dispatch_active(entry, runner._store, proxy_url)
                except Exception as exc:
                    logger.warning("Active plugins failed", url=entry.url, error=str(exc))

            # SSO keep-alive: refresh an OIDC access token that is about to
            # expire before the adapter builds the target (the adapter swaps it in), and
            # hand an expired SAML session to the re-login path.
            try:
                from dast.session.sso_keepalive import keep_sso_session_alive
                await keep_sso_session_alive(runner._store, entry)
            except Exception as exc:
                logger.warning("SSO keep-alive failed", url=entry.url, error=str(exc))

            # Read the live listener port at build time: a runtime rebind can
            # move it after the worker started.
            target = _entry_to_check_target(entry, store=runner._store,
                                            proxy_port=runner._proxy_port)
            # A restriction to given classes is for this one scan. Left on the entry,
            # every later scan of the endpoint would silently test only those.
            entry.only_attack_types = None
            if target:
                from dast.agents.subdomain_takeover_agent import related_hosts
                target.related_hosts = related_hosts(entry, runner._settings.is_in_scope)
                target.test_sign_in = bool(runner._engine_config.get("test_sign_in", False))
            if not target:
                segment = destructive_segment(entry.url)
                if segment:
                    log_event("scan-worker", "warn",
                              f"Scan skipped — session-destructive path: {entry.url}",
                              url=entry.url, source="agent")
                    qs.finish(entry_id, 0, "skipped", f"Destructive path blocked: /{segment}")
                else:
                    qs.finish(entry_id, 0, "skipped", "No injectable parameters found (no query params or JSON body)")
                runner._store.add_finding(entry_id, {}, "safe")
                return

            # Dedup by method + normalised path + host + operation — manually queued
            # or skip_dedup entries re-scan. Path is normalised (UUIDs/IDs → {id}) so
            # /users/<uuid-a> and /users/<uuid-b> count as the same logical endpoint
            # and we don't re-scan it once per distinct ID. Matches the enqueue-time
            # dedup key (_ai_mode_seen) so both layers group endpoints identically.
            from dast.ai.coordinator import _extract_operation
            operation = _extract_operation(target)
            scan_key = (entry.method, entry.host, normalise_dedup_path(entry.path), operation)
            if not manually_queued and not skip_dedup and scan_key in _scanned_keys:
                logger.debug("Scan skipped — duplicate operation already scanned",
                             url=entry.url, operation=operation)
                # Set a terminal scan_result so status polling (e.g. code-hypothesis
                # validation) stops reporting "scanning" forever — a skip is terminal.
                runner._store.add_finding(entry_id, {}, "safe")
                qs.finish(entry_id, 0, "skipped", "Duplicate — same endpoint+operation already scanned this session")
                return
            _scanned_keys.add(scan_key)
            _scan_keys_by_entry[entry_id] = scan_key

            # Host circuit breaker: if this host was already confirmed
            # unreachable this session, skip immediately instead of spending a
            # scan slot on requests that will all fail (DNS/connection error).
            from dast.scanners.active_checks import is_host_dead
            if is_host_dead(entry.host):
                logger.info("Scan skipped — host unreachable", url=entry.url, host=entry.host)
                log_event("scan-worker", "warn",
                          f"Scan skipped — host unreachable: {entry.host}",
                          url=entry.url, source="agent")
                # Terminal result so status polling stops reporting "scanning".
                runner._store.add_finding(entry_id, {}, "error")
                qs.finish(entry_id, 0, "skipped", f"Host unreachable: {entry.host}")
                return

            current_task = asyncio.current_task()
            op_label = f" [{operation}]" if operation else ""
            qs.start(entry_id, entry.method, entry.url, entry.host,
                     task=current_task, operation=operation)

            # ── Deterministic layer (AI off) ──────────────────────────────
            # AI mode is off but the user explicitly requested this scan.
            # Run only the deterministic scanners (hidden-parameter mining) —
            # no LLM, no agents. Hits become recon suggestions the operator
            # can act on (or that the AI planner picks up once AI is enabled).
            if not run_agents:
                log_event("scan-worker", "info",
                          f"Deterministic scan (AI off) — {entry.method} {entry.url}{op_label}",
                          url=entry.url, source="agent")
                logger.info("Deterministic scan started (AI off)",
                            method=entry.method, url=entry.url)
                try:
                    hidden = await mine_params_for_entry(runner, entry, proxy_url)
                except asyncio.CancelledError:
                    logger.info("Deterministic scan cancelled by user", url=entry.url)
                    qs.finish(entry_id, 0, "cancelled")
                    return
                except Exception as e:
                    logger.error("Deterministic scan error", url=entry.url, error=str(e))
                    log_event("scan-worker", "error",
                              f"Param mining error: {e}", url=entry.url, source="agent")
                    runner._store.add_finding(entry_id, {}, "error")
                    qs.finish(entry_id, 0, "error")
                    return
                # Terminal "safe" result — deterministic mining found no vuln,
                # only (optionally) fresh attack surface as recon suggestions.
                runner._store.add_finding(entry_id, {}, "safe")
                log_event("scan-worker", "info",
                          f"Deterministic scan complete — {hidden} hidden param(s); "
                          f"enable AI mode for full agent testing",
                          url=entry.url, source="agent")
                qs.finish(entry_id, 0, "safe",
                          f"Deterministic scan (AI off): {hidden} hidden param(s) found")
                return

            log_event("scan-worker", "info",
                      f"Active scan started — {entry.method} {entry.url}{op_label}",
                      url=entry.url, source="agent")
            logger.info("Active scan started", method=entry.method, url=entry.url)
            outcome = None  # set by run_active_checks; read in the finally for coverage + scan_outcome
            try:
                model_id = runner._engine_config.get("model_id") or runner._ai_model_id or None
                confidence_threshold = float(runner._engine_config.get("confidence_threshold", 0.5))
                # Imported entries and code-hypothesis entries get the full ceiling budget —
                # the user explicitly requested them so adaptive cost-cutting is wrong.
                budget_override = None
                if entry.source == "imported" or getattr(entry, "import_hints", None):
                    budget_override = float(
                        runner._engine_config.get("scan_budget_seconds", 300) or 300
                    )
                # The operator's "Scan Budget per Endpoint" is the hard ceiling
                # for every scan, not only imported entries (the UI promises it).
                budget_ceiling = float(
                    runner._engine_config.get("scan_budget_seconds", 300) or 300
                )
                # Hard "AI Disabled By Default" invariant: when ai_mode is off
                # (Agentless Active scan, explicit Scan click with AI off, or imported
                # targets with AI off), run deterministic VulnAgents with ZERO LLM calls.
                effective_llm_planner = bool(
                    ai_enabled and runner._engine_config.get("llm_planner", True)
                )
                effective_llm_validator = bool(
                    ai_enabled and runner._engine_config.get("llm_validator", True)
                )
                outcome = await run_active_checks(
                    target, proxy_url=proxy_url, model_id=model_id,
                    confidence_threshold=confidence_threshold,
                    session_intelligence=runner._store.session_intelligence,
                    budget_seconds=budget_override,
                    probe_diff=bool(runner._engine_config.get("probe_diff", False)),
                    replan=bool(runner._engine_config.get("coordinator_replan", False)),
                    taint_store=runner._store.taint_store,
                    budget_ceiling=budget_ceiling,
                    return_outcome=True,
                    use_llm_planner=effective_llm_planner,
                    use_llm_validator=effective_llm_validator,
                    agentless_funnel=bool(
                        runner._engine_config.get("agentless_funnel_enabled", True)
                    ),
                    host_scoped_header_fuzz=bool(
                        runner._engine_config.get("host_scoped_header_fuzz", True)
                    ),
                )
                findings = outcome.findings
            except asyncio.CancelledError:
                logger.info("Active scan cancelled by user", url=entry.url)
                log_event("scan-worker", "info", "Scan cancelled by user", url=entry.url, source="agent")
                qs.finish(entry_id, 0, "cancelled")
                return
            except Exception as e:
                from dast.ai.bedrock_client import AiUnavailableError
                if isinstance(e, scan_window.WindowClosedError):
                    qs.finish(entry_id, 0, "cancelled", str(e))
                    return   # _attack_one queues it again
                if isinstance(e, AiUnavailableError):
                    logger.warning("AI unavailable — pausing scan queue", error=str(e))
                    log_event("scan-worker", "warn",
                              "AI offline: AWS credentials expired — scan queue paused. "
                              "Run 'aws sso login' then click Resume in the dashboard.",
                              url=entry.url, source="agent")
                    qs.pause()
                    qs.finish(entry_id, 0, "error")
                    return
                logger.error("Active scan error", url=entry.url, error=str(e))
                log_event("scan-worker", "error", f"Scan error: {e}", url=entry.url, source="agent")
                update_import_stubs(entry, False, error=True)
                runner._store.add_finding(entry_id, {"error": str(e)}, "error")
                qs.finish(entry_id, 0, "error")
                return
            finally:
                # Persist which attack types the coordinator evaluated on this endpoint
                # (side-channel set on the target) for per-dimension coverage. In a FINALLY
                # so it is recorded even when run_active_checks is CANCELLED / times out
                # mid-run: the coordinator sets attempted_attack_types EARLY (before the LLM
                # validation phase), so it is valid data even for a cut-short scan. Without
                # this, long scans (cancelled during validation) left the coverage matrix
                # empty — the per-dimension coverage was effectively blind.
                _attempted = getattr(target, "attempted_attack_types", None)
                if _attempted:
                    try:
                        entry.scanned_attack_types = sorted(
                            set(entry.scanned_attack_types or []) | set(_attempted))
                    except Exception as _cov_exc:
                        logger.debug("recording scanned attack types failed",
                                     url=entry.url, error=str(_cov_exc))
                # Persist the structured scan outcome (observations/followups/blockers/needs) so
                # the copilot-as-coordinator can re-plan on it. Codes only + capped observations
                # (keep to_dict small); findings are already surfaced via add_finding.
                if outcome is not None:
                    try:
                        entry.scan_outcome = {
                            "agents_ran": list(outcome.agents_ran),
                            "suggested_followups": list(outcome.suggested_followups),
                            "blockers": list(outcome.blockers),
                            "needs": list(outcome.needs),
                            "not_tested": dict(outcome.not_tested),
                            "observations": [
                                {"attack_type": o.attack_type, "kind": o.kind,
                                 "signal": (o.signal or "")[:160]}
                                for o in list(outcome.observations)[:25]
                            ],
                        }
                    except Exception as _out_exc:
                        logger.debug("recording scan_outcome failed",
                                     url=entry.url, error=str(_out_exc))
                # Copy the coverage ledger rows the coordinator wrote for THIS
                # endpoint (3-H) onto the entry, so the per-endpoint record
                # survives session save/restore and drives the dashboard card.
                try:
                    from urllib.parse import urlparse as _cov_up
                    from dast.coverage import ledger as _cov_ledger
                    _cov_rows = _cov_ledger.entries_for(
                        target.method, _cov_up(target.url).path or "/",
                        _extract_operation(target),
                        host=_cov_ledger.host_key(target.url))
                    if _cov_rows:
                        entry.coverage_ledger = [e.as_dict() for e in _cov_rows]
                except Exception as _led_exc:
                    logger.debug("recording coverage ledger failed",
                                 url=entry.url, error=str(_led_exc))

            # Update any stub imported findings on this entry to reflect scan outcome
            update_import_stubs(entry, bool(findings))
            left_out = not_tested_note(outcome.not_tested)
            if left_out:
                log_event("scan-worker", "info", left_out, url=entry.url, source="agent")

            if findings:
                attached_to_self = False
                for f in findings:
                    # A finding held for review (AI validator offline/errored,
                    # pattern confidence plausible) is NOT confirmed — it is
                    # surfaced separately with an "unvalidated" label so a human
                    # can review it. It is never counted as an AI/pattern vuln.
                    held = getattr(f, "needs_review", False)
                    validated_by = ["unvalidated"] if held else detection_method(f)
                    finding_dict = {
                        "title":        getattr(f, "title", ""),
                        "severity":     getattr(f, "severity", "info"),
                        "cwe":          getattr(f, "cwe", ""),
                        "attack_type":  getattr(f, "attack_type", ""),
                        "evidence":     (getattr(f, "evidence", "") or "")[:400],
                        "payload":      (getattr(f, "payload", "") or "")[:200],
                        "parameter":    getattr(f, "parameter", ""),
                        "confirmed":    not held,
                        "needs_review": held,
                        "validated_by": validated_by,
                        "reasoning":    getattr(f, "reasoning", ""),
                    }
                    # Record WHEN the AI confirmed this finding so the UI can
                    # distinguish a historical AI verdict from current AI
                    # availability (the live "AI offline" status is decoupled).
                    if "ai" in validated_by:
                        finding_dict["validated_at"] = datetime.now(timezone.utc).isoformat()
                    confidence = getattr(f, "confidence", None)
                    if confidence is not None:
                        finding_dict["confidence"] = round(float(confidence), 2)
                    snippet = getattr(f, "raw_response_snippet", "")
                    if snippet:
                        finding_dict["snippet"] = snippet[:400]
                    browser_confirmed = getattr(f, "browser_confirmed", None)
                    if browser_confirmed is not None:
                        finding_dict["browser_confirmed"] = browser_confirmed
                    browser_reason = getattr(f, "browser_confirm_reason", "")
                    if browser_reason:
                        finding_dict["browser_confirm_reason"] = browser_reason
                    raw_request = getattr(f, "raw_request", "")
                    if raw_request:
                        finding_dict["raw_request"] = raw_request[:6000]
                    raw_response = getattr(f, "raw_response", "")
                    if raw_response:
                        finding_dict["raw_response"] = raw_response[:6000]
                    probe_request = getattr(f, "probe_request", "")
                    if probe_request:
                        finding_dict["probe_request"] = probe_request[:6000]
                    probe_response = getattr(f, "probe_response", "")
                    if probe_response:
                        finding_dict["probe_response"] = probe_response[:6000]
                    extracted_data = getattr(f, "extracted_data", None)
                    if extracted_data:
                        finding_dict["extracted_data"] = {
                            str(k): str(v)[:200] for k, v in extracted_data.items()
                        }
                    proof_level = getattr(f, "proof_level", None)
                    if isinstance(proof_level, int):
                        finding_dict["proof_level"] = max(0, min(4, proof_level))
                        finding_dict["proof_step"] = str(getattr(f, "proof_step", "") or "")[:40]
                    target_entry_id = entry_id
                    sink_url = str(getattr(f, "sink_url", "") or "").strip()
                    if sink_url and hasattr(runner._store, "_best_entry_for_url"):
                        matched_sink_id = (
                            runner._store._best_entry_for_url(sink_url, "GET")
                            or runner._store._best_entry_for_url(sink_url)
                        )
                        if matched_sink_id and matched_sink_id != entry_id:
                            target_entry_id = matched_sink_id
                            finding_dict["source_url"] = entry.url
                            finding_dict["sink_url"] = sink_url
                    if target_entry_id == entry_id:
                        attached_to_self = True
                    runner._store.add_finding(target_entry_id, finding_dict, "vulnerable")
                    log_event(
                        getattr(f, "attack_type", "agent"),
                        "finding",
                        f"{getattr(f, 'title', '')} — param: {getattr(f, 'parameter', '')}",
                        url=sink_url or entry.url,
                        finding=getattr(f, "title", ""),
                        source="agent",
                    )
                if not attached_to_self:
                    runner._store.add_finding(entry_id, {}, "safe")
                n_held = sum(1 for f in findings if getattr(f, "needs_review", False))
                n_confirmed = len(findings) - n_held
                if n_held:
                    log_event("scan-worker", "warn",
                              f"{n_held} finding(s) held for review — AI validator offline; "
                              "confirm manually or re-run when AI is available.",
                              url=entry.url, source="agent")
                logger.warning("Active scan: VULNERABLE", url=entry.url,
                               confirmed=n_confirmed, needs_review=n_held)
                # Before finish(), so the queue never looks drained in between.
                if runner._engine_config.get("variant_hunt", False):
                    for f in findings:
                        if getattr(f, "needs_review", False):
                            continue
                        for variant in await variant_hunter.hunt(
                                entry, {"attack_type": f.attack_type, "parameter": f.parameter},
                                runner._settings.is_in_scope):
                            log_event("scan-worker", "info",
                                      f"Checking a similar endpoint for {variant.attack_type} "
                                      f"({variant.why}): {variant.entry.method} {variant.entry.url}",
                                      url=variant.entry.url, source="agent")
                qs.finish(entry_id, len(findings), "vulnerable", left_out)
            else:
                runner._store.add_finding(entry_id, {}, "safe")
                log_event("scan-worker", "info", "Scan complete — no findings",
                          url=entry.url, source="agent")
                logger.info("Active scan: safe", url=entry.url)
                qs.finish(entry_id, 0, "safe", left_out)

    # Tracks normalised path patterns already queued in AI mode this session
    # e.g. ("GET", "api.x.com", "/users/{id}") — avoids scanning 100 user IDs
    _ai_mode_seen: set = set()

    async def _ai_mode_listener(entry) -> None:
        """Queue completed in-scope entries for scan when AI mode is active.

        Uses LLM planner (via Coordinator) to decide which agents to run —
        so header-only attacks on GET /health are still caught.
        Deduplicates on normalised path pattern so /users/123 and /users/456
        don't both get scanned.
        """
        if not runner._store.ai_mode:
            return
        if entry.source in ("agent", "out-of-scope", "imported"):
            return
        if entry.response_status is None:
            return
        if entry.queued_for_scan or entry.scan_result:
            return
        if not runner._settings.is_in_scope(entry.url):
            return
        # Defer identity-provider hosts during an autonomous run: scanning the IdP's
        # login/token endpoints invalidates the shared SSO session every other host
        # depends on, so they are tested only in the run's final phase.
        if getattr(runner._store, "defer_identity_hosts", False) and is_identity_host(entry.host):
            return

        # Any website can make the browser request the router or a local service. That is
        # not the operator choosing to test it; an explicit scan or a scope rule is.
        if not runner._settings.has_include_scope() and await is_reached_from_outside(
                entry.url, entry.request_headers or {}):
            logger.info("Not auto-scanned — a public page requested an internal address", url=entry.url)
            return

        # Normalise path: replace UUIDs, numeric IDs, and hex strings with {id}
        norm_path = normalise_dedup_path(entry.path)
        pattern_key = (entry.method, entry.host, norm_path)
        if pattern_key in _ai_mode_seen:
            return
        _ai_mode_seen.add(pattern_key)

        entry.queued_for_scan = True
        qs.enqueue(entry.id, entry.method, entry.url, entry.host)
        try:
            # Non-blocking so a backed-up scan queue never stalls proxy ingestion.
            runner._scan_queue.put_nowait(entry.id)
        except asyncio.QueueFull:
            # Revert so the entry can be re-queued later (manually or on next pass)
            entry.queued_for_scan = False
            qs.dequeue(entry.id)
            logger.warning("Scan queue full — dropping auto-queued entry",
                           url=entry.url, qsize=runner._scan_queue.qsize())
            from dast.proxy.plugin_manager import log_event
            log_event("scan-worker", "warn",
                      f"Scan queue full ({runner._scan_queue.qsize()}) — skipped auto-queue for {entry.url}",
                      url=entry.url, source="agent")

    runner._store.add_listener(_ai_mode_listener)

    # Bounded dispatch: at most a few waiting tasks per worker leave the queue at a
    # time. Pulling everything into tasks immediately made the queue's maxsize
    # meaningless and let in-flight task count grow without bound; tasks are also
    # strongly referenced here so none is garbage-collected mid-scan.
    in_flight: set = set()
    while True:
        max_in_flight = max(1, runner._workers) * 4
        while len(in_flight) >= max_in_flight:
            await asyncio.wait(in_flight, return_when=asyncio.FIRST_COMPLETED)
        entry_id = await runner._scan_queue.get()
        qs.dequeue(entry_id)
        spawn_tracked(_attack_one(entry_id), name=f"scan-{entry_id}", registry=in_flight)
