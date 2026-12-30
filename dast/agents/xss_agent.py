"""
XSS agent — reflected, stored, and DOM cross-site scripting.

Detection strategy:
  1. Probe each parameter with seed payloads from xss.yaml
  2. If a payload appears unencoded in the response, launch browser validation
     to confirm JS execution (handles cases where source != sink)
  3. If probe was blocked/encoded, ask the LLM mutator for a bypass variant
     and retry (up to MAX_ITERATIONS times per parameter)
  4. Also crawls follow-up URLs from the response looking for stored XSS sinks
"""

from __future__ import annotations

from contextvars import ContextVar
import re
from typing import TYPE_CHECKING, Dict, List, Optional

from dast.agents import probe_common
from dast.ai.agent_base import AgentFinding, VulnAgent
from dast.ai.mutator import build_mutator_context, next_payload
from dast.agents.block_detector import (
    detect_block,
    detect_validation_filter,
    synthesize_validation_evasions,
)
from dast.agents.payload_filter import get_filtered_payloads
from dast.browser.launch import launch_chromium
from dast.payloads.loader import get_payloads
from dast.scanners.active_checks import _fmt_http_pair, _send, prepend_import_payloads
from dast.scanners.taint import second_order_sink_urls
from dast.utils.logger import get_logger

if TYPE_CHECKING:
    import httpx
    from dast.scanners.active_checks import CheckTarget
    from dast.scanners.collaborator import CollaboratorService

logger = get_logger(__name__)

_REFLECTED_RE = re.compile(
    r'<(?:img[^>]+onerror|script|svg[^>]+onload|body[^>]+onload|details[^>]+ontoggle|input[^>]+onfocus)[^>]*>'
    r'|javascript:alert',
    re.IGNORECASE,
)
_CONFIRM_MARKER = "DAST_XSS_CONFIRM"
# Settle window before checking collaborator tokens for blind-XSS callbacks —
# target-side renderers (email previews, admin queues) fire asynchronously.
_OOB_SETTLE_SECONDS = 2.0

# Carries the real server HTTP response for non-GET (POST/PUT/PATCH/multipart)
# reflected-XSS confirmation probes into ``_browser_confirm_once`` without altering
# ``_browser_confirm(url, proxy_port, cookie_header="")``'s call signature.
_CONFIRM_HTTP_RESPONSE: ContextVar[Optional["httpx.Response"]] = ContextVar(
    "_dast_xss_confirm_resp", default=None
)
_PRESERVED_BROWSER_HEADERS = frozenset({
    "content-type",
    "content-security-policy",
    "content-security-policy-report-only",
    "x-xss-protection",
    "x-content-type-options",
})


def _extract_fulfill_headers(resp: object) -> Dict[str, str]:
    headers_out: Dict[str, str] = {}
    raw_headers = getattr(resp, "headers", None)
    if raw_headers is not None and hasattr(raw_headers, "items"):
        for k, v in raw_headers.items():
            kl = str(k).lower()
            if kl in _PRESERVED_BROWSER_HEADERS:
                headers_out[kl] = str(v)
    headers_out.setdefault("content-type", "text/html; charset=utf-8")
    return headers_out


def _param_marker(param_name: str) -> str:
    """Generate a unique short marker per parameter for stored XSS identification."""
    import hashlib
    h = hashlib.md5(param_name.encode()).hexdigest()[:6]
    return f"dxss_{h}"


def _tagged_payload(payload: str, param_name: str) -> str:
    """Embed a unique param marker into an XSS payload so we can identify
    which field rendered it on the output page."""
    marker = _param_marker(param_name)
    # Replace the alert argument with our marker
    if "alert(1)" in payload:
        return payload.replace("alert(1)", f"alert('{marker}')")
    if "alert(" in payload:
        return payload.replace("alert(", f"alert('{marker}',")
    # For payloads without alert, append marker as a comment
    return f"{payload}<!--{marker}-->"


def _cookies_from_header(cookie_header: str, url: str) -> list[dict]:
    """Parse a request ``Cookie:`` header into Playwright cookie dicts scoped to
    ``url``. Scoping by URL (not domain) lets Playwright infer domain/path/secure
    correctly, which matters for hosts like ``127.0.0.1`` where a bare domain
    cookie is rejected."""
    cookies: list[dict] = []
    for pair in cookie_header.split(";"):
        pair = pair.strip()
        if not pair or "=" not in pair:
            continue
        name, value = pair.split("=", 1)
        name = name.strip()
        if name:
            cookies.append({"name": name, "value": value.strip(), "url": url})
    return cookies


async def _browser_confirm_once(url: str, proxy_port: int, cookie_header: str = "") -> tuple[bool, str]:
    """
    Single browser attempt. See ``_browser_confirm`` for the retry wrapper.
    """
    import asyncio
    try:
        from playwright.async_api import async_playwright, TimeoutError as PwTimeout
        async with async_playwright() as pw:
            browser = await launch_chromium(
                pw.chromium,
                headless=True,
                proxy={"server": f"http://127.0.0.1:{proxy_port}"},
            )
            ctx = await browser.new_context(ignore_https_errors=True)
            cookies = _cookies_from_header(cookie_header, url)
            if cookies:
                try:
                    await ctx.add_cookies(cookies)
                except Exception as exc:
                    logger.warning("XSS browser confirm: cookie injection failed",
                                   error=str(exc))
            page = await ctx.new_page()

            seeded_resp = _CONFIRM_HTTP_RESPONSE.get(None)
            has_csp = False
            if seeded_resp is not None:
                fulfill_headers = _extract_fulfill_headers(seeded_resp)
                has_csp = "content-security-policy" in fulfill_headers
                fulfill_status = int(getattr(seeded_resp, "status_code", 200) or 200)
                fulfill_body = str(getattr(seeded_resp, "text", "") or "")
                main_fulfilled = False

                async def _fulfill_seeded_document(route):
                    nonlocal main_fulfilled
                    if not main_fulfilled and route.request.resource_type == "document":
                        main_fulfilled = True
                        await route.fulfill(
                            status=fulfill_status,
                            headers=fulfill_headers,
                            body=fulfill_body,
                        )
                        return
                    await route.continue_()

                await page.route("**/*", _fulfill_seeded_document)

            confirmed = False

            def handle_dialog(dialog):
                nonlocal confirmed
                if _CONFIRM_MARKER in dialog.message:
                    confirmed = True
                asyncio.create_task(dialog.dismiss())

            page.on("dialog", handle_dialog)

            try:
                resp_nav = await page.goto(url, wait_until="domcontentloaded", timeout=10000)
                if resp_nav is not None and not has_csp:
                    nav_hdrs = getattr(resp_nav, "headers", None) or {}
                    has_csp = any(str(k).lower() == "content-security-policy" for k in nav_hdrs)
            except PwTimeout:
                await browser.close()
                return False, "timeout"

            await page.wait_for_timeout(1500)

            if not confirmed and not has_csp:
                content = await page.content()
                if _CONFIRM_MARKER in content and _REFLECTED_RE.search(content):
                    confirmed = True

            await browser.close()
            return (True, "confirmed") if confirmed else (False, "csp_or_sink")
    except Exception as e:
        logger.debug("XSS browser validation failed", error=str(e))
        return False, f"error:{str(e)[:120]}"


async def _browser_confirm(url: str, proxy_port: int, cookie_header: str = "") -> tuple[bool, str]:
    """
    Open URL in a headless browser via proxy and check if DAST_XSS_CONFIRM
    was called. Returns (confirmed, reason).

    ``cookie_header`` is the request ``Cookie:`` header the agent authenticated
    with — injected into the browser context so the headless page loads the same
    authenticated session. Without it, an authenticated target bounces the
    browser to its login page, the payload never reflects, and a genuine XSS is
    misreported as "did not execute" (a false negative).

    Transient failures (navigation timeout / browser launch error) get ONE
    retry: under a loaded bench/CI machine a single slow load was enough to
    turn a real XSS into ``browser_confirmed=False`` (and therefore an
    unconfirmed finding when no LLM validator is available). A deterministic
    "browser ran but JS did not execute" (CSP/sink) is NOT retried — retrying
    would not change it.

    reason values:
      "confirmed"       — JS executed (alert fired or marker in DOM)
      "csp_or_sink"     — browser ran but JS did not execute (CSP, DOM sink, different page)
      "timeout"         — page did not load within timeout
      "error:<msg>"     — browser failed to launch or crashed
    """
    confirmed, reason = await _browser_confirm_once(url, proxy_port, cookie_header)
    transient = reason == "timeout" or reason.startswith("error:")
    if confirmed or not transient:
        return confirmed, reason

    logger.warning("XSS browser confirmation failed — retrying once",
                   url=url[:200], reason=reason)
    confirmed, retry_reason = await _browser_confirm_once(url, proxy_port, cookie_header)
    if not confirmed:
        logger.warning("XSS browser confirmation failed after retry",
                       url=url[:200], reason=retry_reason)
    return confirmed, retry_reason


class XssAgent(VulnAgent):
    name = "XSS Agent"
    attack_type = "xss"
    description = (
        "Tests for reflected, stored, and DOM XSS. "
        "Uses browser validation to confirm JS execution even when source != sink."
    )
    # The confirmation browser must reach the target through the same proxy
    # listener this scan uses; the coordinator injects target.proxy_port.
    accepts_proxy_port = True

    def __init__(self, proxy_port: int = 8080):
        # Base __init__ sets up self.observations; without this super() call,
        # self.observe(...) raises AttributeError and crashes every XSS scan.
        super().__init__()
        self._proxy_port = proxy_port

    async def run(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        collaborator: Optional["CollaboratorService"] = None,
    ) -> List[AgentFinding]:
        findings: List[AgentFinding] = []

        # Payload groups filtered to what is relevant for this target's tech stack.
        seed_payloads = get_filtered_payloads("xss", target) or get_payloads("xss", "basic")

        # Includes the per-host WAF memory (vendor, blocked + bypassed payloads)
        # so the mutator can reuse a bypass proven on another endpoint.
        tech_context: Optional[str] = build_mutator_context(target, "xss")

        for param in target.params:
            finding = await self._probe_param(
                target, client, param, seed_payloads, tech_context, collaborator
            )
            if finding:
                findings.append(finding)
                # Short-circuit once browser execution is deterministically proven
                # (matches SqliAgent/NosqlAgent/SstiAgent) so secondary cookie/header
                # params cannot burn the scan budget and cancel the confirmed finding.
                if finding.bypass_validation:
                    return findings

        return findings

    async def _probe_param(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        param: dict,
        seed_payloads: List[str],
        tech_context: Optional[str] = None,
        collaborator: Optional["CollaboratorService"] = None,
    ) -> Optional[AgentFinding]:
        payloads_to_try = prepend_import_payloads(list(seed_payloads), param["name"], "xss", target)
        tried: set = set()

        # Capture baseline (clean) request/response before any payload injection.
        # The baseline body length feeds detect_block's size-collapse heuristic so a
        # silent WAF (200 stub replacing a rich response) is recognised as a block.
        baseline_raw_request = ""
        baseline_raw_response = ""
        baseline_body_len: Optional[int] = None
        baseline_resp = None
        try:
            baseline_resp, _ = await self._send_probe(target, client, param, param.get("value", "test"))
            if baseline_resp is not None:
                baseline_raw_request, baseline_raw_response = _fmt_http_pair(baseline_resp)
                baseline_body_len = len(baseline_resp.text)
        except Exception as exc:
            logger.debug("failed to capture XSS baseline request/response", error=str(exc))

        # A GET whose baseline is JSON/204 has no HTML rendering context and
        # cannot store state on the server: every payload spray costs a request
        # and can never execute in a browser. Stored XSS via a GET param is
        # covered by the OOB/browser second channel on state-changing endpoints;
        # spraying 30+ XSS payloads here only burns the per-endpoint budget
        # (observed: JSON API GETs dominated a full Juice Shop run).
        if baseline_resp is not None and (target.method or "").upper() == "GET":
            baseline_ct = baseline_resp.headers.get("content-type", "").lower()
            if "json" in baseline_ct or baseline_resp.status_code == 204:
                logger.debug(
                    "xss: GET baseline is JSON/204 — no HTML sink, skipping payload spray",
                    url=target.url, param=param.get("name"),
                )
                # Keep the cheap blind/OOB channel: a GET value can still be
                # stored and rendered by another page (search history, admin
                # queue). One callback probe is far cheaper than the full spray.
                if collaborator is not None:
                    return await self._probe_blind_oob(
                        target, client, param, collaborator)
                return None

        mutation_iteration = 0
        block_seen = False  # did an earlier probe on this param get blocked?
        for iteration, payload in enumerate(payloads_to_try):
            if payload in tried:
                continue
            tried.add(payload)

            # Tag payload with unique per-param marker for stored XSS identification
            tagged = _tagged_payload(payload, param["name"])
            resp, injected_url = await self._send_probe(target, client, param, tagged)
            if resp is None:
                continue

            body_text = resp.text
            content_type = resp.headers.get("content-type", "").lower()

            # JSON/204 responses: payload was stored, not reflected.
            # Check for stored XSS by fetching a page that renders the value.
            known_sinks = second_order_sink_urls(target, param["name"], resp)
            if "application/json" in content_type or resp.status_code == 204:
                stored_finding = await self._check_stored_xss(
                    target, client, param, tagged, resp
                )
                if stored_finding:
                    # Restore original value to undo the mutation
                    await self._restore_value(target, client, param)
                    return stored_finding
                continue

            # Non-JSON mutating endpoints (HTML confirmation page or 3xx redirect)
            # that have a proven taint/redirect/call-edge sink and did not reflect
            # the payload in-band: check the downstream render page (bounded to the
            # first 3 seeds so non-vulnerable forms do not multiply requests).
            is_write = (target.method or "").upper() in ("POST", "PUT", "PATCH")
            is_redirect_or_created = resp.status_code in (201, 301, 302, 303, 307, 308)
            if (
                is_write
                and (known_sinks or is_redirect_or_created)
                and iteration < 3
                and not (tagged in body_text and _REFLECTED_RE.search(body_text))
            ):
                stored_finding = await self._check_stored_xss(
                    target, client, param, tagged, resp
                )
                if stored_finding:
                    await self._restore_value(target, client, param)
                    return stored_finding

            # Check for unencoded reflection — must appear in an HTML context
            if tagged in body_text and _REFLECTED_RE.search(body_text):
                if block_seen:
                    self.observe("waf_bypass", payload=payload, signal="payload reflected unencoded after prior block")
                confirm_payload = f'<img src=x onerror=alert("{_CONFIRM_MARKER}")>'
                confirm_resp, confirm_url = await self._send_probe(target, client, param, confirm_payload)
                # Carry the session the agent authenticated with into the browser
                # so it loads the reflected page, not the login redirect. For non-GET
                # methods (POST/PUT/PATCH/multipart), bind confirm_resp via ContextVar
                # so Chromium renders the exact POST response under the server's real
                # Content-Type and Content-Security-Policy headers instead of issuing
                # an empty GET.
                cookie_header = target.headers.get("cookie", "") or target.headers.get("Cookie", "")
                _resp_tok = None
                if (target.method or "GET").upper() not in ("GET", "HEAD") and confirm_resp is not None:
                    _resp_tok = _CONFIRM_HTTP_RESPONSE.set(confirm_resp)
                try:
                    browser_confirmed, browser_reason = await _browser_confirm(
                        confirm_url or target.url, self._proxy_port, cookie_header
                    )
                finally:
                    if _resp_tok is not None:
                        _CONFIRM_HTTP_RESPONSE.reset(_resp_tok)

                # Extract the response snippet around the ACTUAL reflection
                # point. Anchor on where the tagged payload landed — a generic
                # _REFLECTED_RE match can sit in unrelated page chrome
                # (header/nav), producing a snippet with no trace of the
                # payload. This snippet is the validator's only
                # target-controlled evidence, so it must contain the reflection.
                reflect_index = body_text.find(tagged)
                if reflect_index == -1:
                    # Payload partially transformed — fall back to the marker.
                    reflect_index = body_text.find(_param_marker(param["name"]))
                if reflect_index == -1:
                    match = _REFLECTED_RE.search(body_text)
                    reflect_index = match.start() if match else 0
                snippet_start = max(0, reflect_index - 80)
                snippet_end = min(len(body_text), reflect_index + len(tagged) + 80)
                snippet = body_text[snippet_start:snippet_end].strip()

                # The probe with payload is the exploit proof.
                probe_request, probe_response = _fmt_http_pair(resp)

                _reason_label = {
                    "confirmed":  "JS executed in browser",
                    "csp_or_sink": "browser ran — JS did not execute (CSP, different sink, or alert suppressed)",
                    "timeout":    "browser timed out loading the page",
                }.get(browser_reason, browser_reason)

                # A compact view of the reflected region, so the evidence
                # string itself carries proof the payload rendered unencoded.
                reflected_context = " ".join(snippet.split())[:200]

                # 4-B: fragment second chance — DOM sinks often read
                # location.hash, and the fragment never reaches the server
                # (same delivery the copilot xss_probe tool uses). Only tried
                # when the query-reflection did not execute in the browser.
                if not browser_confirmed:
                    base_no_query = target.url.split("?")[0]
                    fragment_url = f"{base_no_query}#{param['name']}={confirm_payload}"
                    frag_confirmed, frag_reason = await _browser_confirm(
                        fragment_url, self._proxy_port, cookie_header)
                    if frag_confirmed:
                        browser_confirmed = True
                        browser_reason = "confirmed via #fragment delivery (DOM sink reads location.hash)"

                if browser_confirmed:
                    evidence = (
                        f"Payload reflected unencoded and JS executed in browser "
                        f"(status {resp.status_code}) — parameter '{param['name']}'. "
                        f"Reflected context: {reflected_context}"
                    )
                else:
                    evidence = (
                        f"Payload reflected unencoded (status {resp.status_code}) — "
                        f"{_reason_label}. "
                        f"Parameter '{param['name']}' — manual review recommended. "
                        f"Reflected context: {reflected_context}"
                    )

                return AgentFinding(
                    title="Reflected Cross-Site Scripting (XSS)",
                    severity="high",
                    cwe="CWE-79",
                    attack_type="xss",
                    evidence=evidence,
                    payload=payload,
                    parameter=param["name"],
                    url=target.url,
                    request_method=target.method,
                    bypass_validation=browser_confirmed,
                    browser_confirmed=browser_confirmed,
                    browser_confirm_reason=browser_reason,
                    raw_response_snippet=snippet,
                    raw_request=baseline_raw_request,
                    raw_response=baseline_raw_response,
                    probe_request=probe_request,
                    probe_response=probe_response,
                )

            # Still have seed payloads — don't burn LLM budget yet
            if iteration < len(seed_payloads) - 1:
                continue

            verdict = detect_block(resp.status_code, body_text, baseline_len=baseline_body_len)
            if verdict.is_block:
                block_seen = True
                self.observe("waf_block", payload=payload, signal=verdict.signal)
            else:
                vfilter = detect_validation_filter(resp.status_code, body_text)
                if vfilter.is_filter:
                    self.observe("validation_filter", payload=payload, signal=vfilter.signal)
                    for ev in synthesize_validation_evasions("xss", payload, vfilter):
                        if ev not in tried and ev not in payloads_to_try[iteration + 1:]:
                            payloads_to_try.append(ev)
                    if iteration < len(payloads_to_try) - 1:
                        continue

            mutation = await next_payload(
                attack_type="xss",
                original_payload=payload,
                parameter=param["name"],
                response_status=resp.status_code,
                response_snippet=body_text[:600],
                iteration=mutation_iteration,
                tried_payloads=list(tried),
                tech_context=tech_context,
            )
            mutation_iteration += 1
            if mutation is None:
                break
            logger.debug(
                "XSS mutator", param=param["name"], action=mutation.action,
                rationale=mutation.rationale,
            )
            payloads_to_try.append(mutation.payload)

        # In-band confirmation failed for this param — the blind/stored OOB
        # second channel is exactly what catches sinks that render on another
        # page (admin previews, email renderers, queued viewers). 5-B-1.
        if collaborator is not None:
            return await self._probe_blind_oob(target, client, param, collaborator)

        return None

    async def _probe_blind_oob(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        param: dict,
        collaborator: "CollaboratorService",
    ) -> Optional[AgentFinding]:
        """Blind/stored XSS confirmation via OOB callback (5-B-1).

        Injects the blind_oob payload group carrying unique collaborator tokens;
        a callback on a token is proof the payload EXECUTED in a real browser
        somewhere — the channel XBOW uses for stored/blind XSS, which in-band
        reflection and this scan's own browser can never see. When the inject
        response looks stored (JSON/204), the likely render pages are also
        fetched in the headless browser (via the proxy) to trigger execution
        now instead of waiting for a target-side viewer. Non-destructive: the
        payloads only reference the collaborator URL.

        interactsh fallback (no local collaborator) is a documented follow-up:
        the OobCorrelator is a long-lived plugin construct (header_oob_scanner
        already covers the header channel), and wiring a per-agent poll loop is
        tracked in the roadmap.
        """
        import asyncio

        templates = get_payloads("xss", "blind_oob")
        if not templates:
            return None
        sent: List = []  # (payload, token, resp, injected_url)
        stored_response = False

        for template in templates:
            token = collaborator.issue_token()
            payload = (
                template
                .replace("{{COLLAB_HOST}}", collaborator.host)
                .replace("{{COLLAB_PORT}}", str(collaborator.port))
                .replace("{{TOKEN}}", token)
            )
            try:
                resp, injected_url = await self._send_probe(target, client, param, payload)
            except Exception as exc:
                logger.debug("blind_xss: probe send failed", error=str(exc))
                continue
            if resp is None:
                continue
            content_type = resp.headers.get("content-type", "").lower()
            if "application/json" in content_type or resp.status_code == 204:
                stored_response = True
            sent.append((payload, token, resp, injected_url))

        if not sent:
            return None

        if stored_response:
            # Visit the likely render pages in the browser (same candidates
            # _check_stored_xss uses) so a locally-renderable sink fires now.
            cookie_header = target.headers.get("cookie", "") or target.headers.get("Cookie", "")
            referer = target.headers.get("referer", "") or target.headers.get("Referer", "")
            taint_sinks = second_order_sink_urls(target, param["name"])
            render_urls = [
                u for u in (*taint_sinks, referer, target.url.split("?")[0])
                if u and u.startswith("http")
            ]
            for render_url in list(dict.fromkeys(render_urls))[:3]:
                await _browser_confirm(render_url, self._proxy_port, cookie_header)

        # Target-side renderers (email preview, admin queues) may also fire —
        # give callbacks a short settle window before checking.
        await asyncio.sleep(_OOB_SETTLE_SECONDS)

        for payload, token, resp, injected_url in sent:
            if not collaborator.was_hit(token):
                continue
            probe_request, probe_response = _fmt_http_pair(resp)
            from dast.proxy.plugin_manager import log_event
            log_event("agent", "finding",
                      f"Blind XSS confirmed via OOB callback on {target.url}",
                      url=target.url, finding="Blind XSS (OOB)", source="agent")
            logger.info("Blind XSS OOB callback", param=param["name"],
                        url=target.url, token=token)
            return AgentFinding(
                title="Blind/Stored XSS — OOB Callback Confirms Remote Execution",
                severity="high",
                cwe="CWE-79",
                attack_type="xss",
                evidence=(
                    f"Payload injected into parameter '{param['name']}' via "
                    f"{target.method} {target.url} fetched the collaborator URL "
                    f"(token {token!r}) from a rendered page — the payload EXECUTED "
                    f"in a real browser without any in-band reflection.\n\n"
                    f"Inject response status: {resp.status_code}\n"
                    f"Probe request:\n{probe_request}\n\n"
                    f"Probe response:\n{probe_response[:2000]}"
                ),
                confirmed=True,
                payload=payload,
                parameter=param["name"],
                url=target.url,
                request_method=target.method,
                bypass_validation=True,
                raw_request=probe_request,
                raw_response=probe_response[:2000],
                probe_request=probe_request,
                probe_response=probe_response[:2000],
            )

        return None

    async def _send_probe(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        param: dict,
        payload: str,
    ):
        # Returns (resp, injected_url) — the URL matters for reflection analysis.
        request = probe_common.build_probe_request(
            target, param, payload, locations=probe_common.LOCATIONS_NO_PATH)
        if request is None:
            return None, target.url
        url, headers, body = request
        resp = await _send(client, target.method, url, headers, body)
        return resp, url


    async def _check_stored_xss(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        param: dict,
        payload: str,
        inject_resp: "httpx.Response",
    ) -> Optional[AgentFinding]:
        """After injecting into a stored endpoint (PUT/POST → 204/JSON),
        fetch pages that might render the stored value.

        Strategy (in order):
          1. Referer header — the page the user was on when submitting (most likely render page)
          2. Origin + path variations — the SPA page that displays this data
          3. GET on same URL — REST resources sometimes return the full object
        """
        import asyncio
        await asyncio.sleep(0.05)

        # Build list of URLs to check for rendered payload:
        # 0. Proven cross-endpoint taint sinks, redirect Location, and TrafficGraph edges
        urls_to_check: list = list(second_order_sink_urls(target, param["name"], inject_resp))

        # 1. Referer — page that triggered the write
        referer = target.headers.get("referer", "") or target.headers.get("Referer", "")
        if referer and referer.startswith("http") and referer not in urls_to_check:
            urls_to_check.append(referer)

        # 2. Origin path — SPA root that renders data from this API
        origin = target.headers.get("origin", "") or target.headers.get("Origin", "")
        if origin and origin.startswith("http") and (origin + "/") not in urls_to_check and origin != referer:
            urls_to_check.append(origin + "/")

        # 3. GET on same URL
        get_url = target.url.split("?")[0]
        if get_url not in urls_to_check:
            urls_to_check.append(get_url)

        logger.debug("stored_xss: checking %d render URLs", len(urls_to_check),
                     param=param["name"], urls=urls_to_check[:4])

        read_headers = {
            k: v for k, v in (target.headers or {}).items()
            if k.lower() not in ("content-type", "content-length")
        }

        for check_url in urls_to_check:
            try:
                get_resp = await _send(client, "GET", check_url, read_headers, None)
            except Exception as exc:
                logger.debug("stored_xss: GET failed", url=check_url, error=str(exc))
                continue

            if get_resp is None:
                continue

            body_text = get_resp.text
            content_type = get_resp.headers.get("content-type", "").lower()

            # Check HTML responses for unencoded payload: require either the exact
            # HTML tag payload unescaped OR an unescaped executable tag carrying our
            # marker (so an HTML-escaped '&lt;img ... dxss_...&gt;' on a page that has
            # its own '<script src=...>' never false-positives).
            marker = _param_marker(param["name"])
            if "html" in content_type:
                unencoded_hit = (
                    (payload in body_text and bool(_REFLECTED_RE.search(payload)))
                    or any(marker in m.group(0) for m in _REFLECTED_RE.finditer(body_text))
                )
                if unencoded_hit:
                    return self._build_stored_finding(
                        target, param, payload, inject_resp, get_resp, check_url
                    )

            # Check JSON responses — payload stored unescaped means the backend
            # doesn't sanitize; if any HTML page consumes this JSON, it's exploitable
            if "json" in content_type and (payload in body_text or marker in body_text):
                raw_req, raw_resp = _fmt_http_pair(get_resp)
                inject_req, _ = _fmt_http_pair(inject_resp)

                from dast.proxy.plugin_manager import log_event
                log_event("agent", "finding",
                          f"Stored XSS (JSON): {param['name']} — payload stored unescaped",
                          url=target.url, finding="Stored XSS (JSON)", source="agent")
                logger.info("Stored XSS in JSON", param=param["name"],
                            inject_url=target.url, render_url=check_url)

                return AgentFinding(
                    title="Stored XSS — Payload Stored Unescaped in API Response",
                    severity="medium",
                    cwe="CWE-79",
                    attack_type="xss",
                    evidence=(
                        f"Payload '{payload}' was injected via {target.method} into parameter "
                        f"'{param['name']}' (returned {inject_resp.status_code}). "
                        f"GET {check_url} returns the payload unescaped in JSON. "
                        f"If any frontend renders this field as innerHTML, stored XSS is exploitable.\n\n"
                        f"Injection:\n{inject_req}\n\n"
                        f"API response containing payload:\n{raw_resp[:2000]}"
                    ),
                    payload=payload,
                    parameter=param["name"],
                    url=target.url,
                    request_method=target.method,
                    raw_request=inject_req,
                    raw_response=raw_resp[:2000],
                )

        return None

    def _build_stored_finding(
        self, target: "CheckTarget", param: dict, payload: str,
        inject_resp: "httpx.Response", render_resp: "httpx.Response", render_url: str,
    ) -> AgentFinding:
        raw_req, raw_resp = _fmt_http_pair(render_resp)
        inject_req, _ = _fmt_http_pair(inject_resp)

        from dast.proxy.plugin_manager import log_event
        log_event("agent", "finding",
                  f"Stored XSS confirmed: {param['name']} renders on {render_url}",
                  url=target.url, finding="Stored XSS", source="agent")
        logger.info("Stored XSS confirmed", param=param["name"],
                    inject_url=target.url, render_url=render_url)

        cross_sink = (
            render_url
            if render_url and render_url.split("?", 1)[0] != (target.url or "").split("?", 1)[0]
            else ""
        )
        return AgentFinding(
            title="Stored Cross-Site Scripting (XSS)",
            proof_level=3,
            proof_step="stored_render",
            severity="high",
            cwe="CWE-79",
            attack_type="xss",
            evidence=(
                f"Payload '{payload}' was injected via {target.method} into parameter "
                f"'{param['name']}' (returned {inject_resp.status_code}). "
                f"The payload renders unencoded in HTML at {render_url}.\n\n"
                f"Injection request:\n{inject_req}\n\n"
                f"Rendered page:\n{raw_resp[:2000]}"
            ),
            confirmed=True,
            payload=payload,
            parameter=param["name"],
            url=target.url,
            sink_url=cross_sink,
            request_method=target.method,
            bypass_validation=True,
            raw_request=inject_req,
            raw_response=raw_resp[:2000],
            probe_request=inject_req,
            probe_response=raw_resp[:2000],
        )

    async def _restore_value(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        param: dict,
    ) -> None:
        """Restore the original value after a stored XSS probe to avoid data corruption."""
        original_value = param.get("value", "")
        if not original_value and not target.body:
            return
        try:
            resp = await _send(client, target.method, target.url, target.headers, target.body)
            if resp and resp.status_code in (200, 204):
                logger.debug("xss: restored original value", param=param["name"], url=target.url)
            else:
                logger.warning("xss: restore failed",
                               param=param["name"], status=resp.status_code if resp else None)
        except Exception as exc:
            logger.warning("xss: restore error", param=param["name"], error=str(exc))


from dast.ai.coordinator import Coordinator
Coordinator.register(XssAgent)
