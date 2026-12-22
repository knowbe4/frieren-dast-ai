"""
CSRF Agent — detects missing or bypassable CSRF protection on state-changing endpoints.

Checks:
1. Token removal — omit CSRF token param/header and see if request still succeeds
2. Token swap — replace CSRF token with a random value and see if accepted
3. Token header removal — strip a CSRF token header and see if accepted
4. Tokenless cookie-authenticated request — flag only when ALL affirmative CSRF
   preconditions hold (ambient cookie auth + no token + no SameSite=Strict/Lax +
   server ignores Origin/Referer). The cross-origin probe rules OUT Origin/Referer
   defense; it is never treated as positive evidence on its own.

Targets: POST/PUT/PATCH/DELETE requests with form bodies or JSON bodies.
CSRF on JSON endpoints is real when the server accepts text/plain content-type
or lacks CORS restrictions.

bypass_validation=True for Check 4 only when every affirmative precondition is
proven (ambient cookie auth + no token + no SameSite + forged cross-origin
request accepted with the baseline's body + a no-cookie control rejected);
if any of those guards cannot be established the finding goes to the Red
Team validator instead. Checks 1-3
still go through the Red Team validator: acceptance alone does not prove
cross-site exploitability.
"""

from __future__ import annotations

import difflib
import re
import secrets
from typing import TYPE_CHECKING, List, Optional

from dast.ai.agent_base import AgentFinding, VulnAgent
from dast.scanners.active_checks import _fmt_http_pair, _send
from dast.utils.logger import get_logger

if TYPE_CHECKING:
    import httpx
    from dast.scanners.active_checks import CheckTarget
    from dast.scanners.collaborator import CollaboratorService

logger = get_logger(__name__)

# CSRF token parameter/header names to detect
_CSRF_PARAM_RE = re.compile(
    r'csrf|xsrf|_token|authenticity_token|anti.?forgery|request.?verification',
    re.IGNORECASE,
)
_CSRF_HEADER_RE = re.compile(
    r'x-csrf-token|x-xsrf-token|x-requested-with|x-request-token',
    re.IGNORECASE,
)

_STATE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# Response status codes that indicate a successful request (not rejected)
_SUCCESS_CODES = frozenset({200, 201, 202, 204})

# How similar must the stripped response be to the baseline to call it accepted?
# We measure the ratio of response lengths. If it's within 30% and both are 2xx,
# we consider the CSRF protection absent.
_SIMILARITY_RATIO = 0.70


def _responses_similar(baseline_status: int, baseline_len: int,
                        probe_status: int, probe_len: int) -> bool:
    """Return True if the probe response looks like it was accepted, not rejected."""
    if probe_status not in _SUCCESS_CODES:
        return False
    if baseline_status not in _SUCCESS_CODES:
        return False
    if baseline_len == 0:
        return probe_len == 0
    ratio = probe_len / baseline_len if baseline_len > 0 else 0.0
    return ratio >= _SIMILARITY_RATIO


def _find_csrf_params(target: "CheckTarget") -> List[str]:
    """Return parameter names that look like CSRF tokens."""
    return [
        p["name"] for p in target.params
        if _CSRF_PARAM_RE.search(p["name"])
    ]


def _find_csrf_headers(target: "CheckTarget") -> List[str]:
    """Return header names that look like CSRF tokens."""
    return [
        k for k in target.headers
        if _CSRF_HEADER_RE.search(k)
    ]


# CORS-safelisted ("simple") Content-Types a cross-site HTML <form> can send
# without triggering a CORS preflight. Non-simple types (e.g. application/json)
# cannot be forged cross-site unless the server also accepts text/plain.
_SIMPLE_CONTENT_TYPES = frozenset({
    "application/x-www-form-urlencoded",
    "multipart/form-data",
    "text/plain",
})

# ALLOWLIST of request headers a cross-site HTML <form> POST can carry. Every
# other header (Authorization, X-Api-Key, X-Auth-Token, X-Session-Id, any custom
# credential header) is something the attacker's page cannot attach, so Check 4's
# forged replay drops it; a blocklist would let an unknown custom auth header
# survive and misclassify a header-authenticated endpoint as cookie-CSRF.
# Content-Type is re-added (downgraded to a simple type) and Origin/Referer are
# forged separately.
_FORM_SENDABLE_HEADERS = frozenset({
    "cookie", "accept", "accept-language", "content-language", "user-agent", "host",
})

# Body markers of an application-level rejection served with a 2xx status
# ({"success": false}, {"error": "..."}, "invalid csrf token", ...). A forged
# replay whose body gains one of these vs the baseline was NOT accepted.
_ERROR_MARKER_RE = re.compile(
    r'"(?:success|ok)"\s*:\s*false'
    r'|"(?:error|errors)"\s*:\s*(?!null\b|false\b|""|\[\s*\]|\{\s*\})'
    r'|\b(?:invalid\s+(?:csrf|token|origin|referr?er|request)|csrf|forbidden'
    r'|access\s+denied|unauthori[sz]ed|not\s+authenticated|login\s+required)\b',
    re.IGNORECASE,
)

# Minimum content similarity (difflib ratio over the first _SIMILARITY_CHARS)
# for a forged replay to count as "the same accepted response" as the baseline.
_CONTENT_SIMILARITY_MIN = 0.75
_SIMILARITY_CHARS = 4000


def _is_simple_content_type(headers: dict) -> bool:
    """True when the request has no Content-Type or uses a CORS-safelisted type."""
    for name, value in (headers or {}).items():
        if name.lower() == "content-type":
            media_type = str(value).split(";", 1)[0].strip().lower()
            return not media_type or media_type in _SIMPLE_CONTENT_TYPES
    return True


def _build_forged_cross_origin_headers(headers: dict) -> dict:
    """Build headers that faithfully model a cross-site browser POST (a <form>, or
    fetch in no-cors mode): keep ONLY form-sendable headers (allowlist: Cookie, Accept*,
    Content-Language, User-Agent), keep a simple Content-Type or downgrade a non-simple
    one (e.g. application/json) to text/plain, and attach forged Origin/Referer.

    An API call that loses its JSON Content-Type asks for JSON in Accept: some servers
    decide by either header whether a request is for the API, and a cross-site fetch may
    set Accept without a preflight."""
    headers = headers or {}
    forged = {k: v for k, v in headers.items() if k.lower() in _FORM_SENDABLE_HEADERS}
    content_type = next(
        ((k, v) for k, v in headers.items() if k.lower() == "content-type"), None,
    )
    if content_type is not None and _is_simple_content_type({content_type[0]: content_type[1]}):
        forged[content_type[0]] = content_type[1]
    elif content_type is not None:
        forged["Content-Type"] = "text/plain"
        if "json" in str(content_type[1]).lower():
            forged = {k: v for k, v in forged.items() if k.lower() != "accept"}
            forged["Accept"] = "application/json"
    forged["Origin"] = "https://evil.example.com"
    forged["Referer"] = "https://evil.example.com/attack.html"
    return forged


def _resp_text(resp: "httpx.Response") -> str:
    text = getattr(resp, "text", None)
    if isinstance(text, str):
        return text
    content = getattr(resp, "content", b"") or b""
    return content.decode("utf-8", "replace") if isinstance(content, bytes) else str(content)


def _body_accepted_like_baseline(baseline_text: str, probe_text: str) -> bool:
    """True when a 2xx probe body is the same accepted response as the baseline:
    it gains no application-error marker AND its content is similar (not just its
    size). Guards against a same-size 200 error page / login shell."""
    def _markers(text: str) -> set:
        return {m.group(0).lower() for m in _ERROR_MARKER_RE.finditer(text or "")}
    if _markers(probe_text) - _markers(baseline_text):
        return False
    if not baseline_text and not probe_text:
        return True
    ratio = difflib.SequenceMatcher(
        None, baseline_text[:_SIMILARITY_CHARS], probe_text[:_SIMILARITY_CHARS],
        autojunk=False,
    ).ratio()
    return ratio >= _CONTENT_SIMILARITY_MIN


def _request_carries_cookie_auth(target: "CheckTarget") -> bool:
    """True when the request carries an ambient cookie credential. CSRF is only
    exploitable against cookie-borne authority: a forged cross-site request cannot
    read or attach a header/bearer token, so a tokenless header-authenticated API
    is NOT CSRF-susceptible. Gating on this eliminates the false positive of
    flagging every tokenless state-changing endpoint."""
    for name, value in (target.headers or {}).items():
        if name.lower() == "cookie" and str(value).strip():
            return True
    shared = getattr(target, "shared_cookies", None)
    return bool(shared)


_SESSION_COOKIE_RE = re.compile(
    r"sess|sid|auth|token|jwt|login|account|remember|jsessionid|phpsessid|asp\.net",
    re.IGNORECASE,
)
# Anti-CSRF cookies (csrftoken, XSRF-TOKEN, ...) match the session heuristic via
# "token" but are not the credential: their SameSite says nothing about the
# session cookie, so they must not count as session protection.
_ANTI_CSRF_COOKIE_RE = re.compile(r"csrf|xsrf", re.IGNORECASE)


def _sent_cookie_names(target: "CheckTarget") -> List[str]:
    """Extract lowercase cookie names sent in the request's Cookie header."""
    names: List[str] = []
    for k, v in (target.headers or {}).items():
        if k.lower() != "cookie" or not v:
            continue
        for part in str(v).split(";"):
            name = part.split("=", 1)[0].strip().lower()
            if name:
                names.append(name)
    return names


def _samesite_protects(resp: "httpx.Response", target: Optional["CheckTarget"] = None) -> bool:
    """True when either:
    1. A Set-Cookie in this response marks a cookie SameSite=Strict/Lax, OR
    2. Earlier Set-Cookie headers captured in ``target.cookie_samesite`` show
       that the request's session cookie (or every sent cookie with a known
       SameSite attribute) is SameSite=Strict/Lax.

    Because session cookies are usually set at ``/login`` and not re-emitted on
    every POST, consulting ``target.cookie_samesite`` avoids false positives on
    apps that already enforce SameSite at login, while an incidental protected
    cookie (e.g. ``theme=dark; SameSite=Lax``) cannot mask an unprotected
    session cookie.
    """
    try:
        headers = resp.headers
        get_list = getattr(headers, "get_list", None)
        if callable(get_list):
            set_cookies = get_list("set-cookie")
        else:
            raw = headers.get("set-cookie", "") if hasattr(headers, "get") else ""
            set_cookies = [raw] if raw else []
    except Exception as exc:
        logger.debug("CSRF SameSite parse skipped", error=str(exc))
        set_cookies = []
    for cookie in set_cookies:
        if re.search(r"samesite\s*=\s*(strict|lax)", str(cookie), re.IGNORECASE):
            return True

    jar_ss = getattr(target, "cookie_samesite", None) if target is not None else None
    if jar_ss:
        sent = _sent_cookie_names(target)
        # If a session-shaped cookie sent on this request is explicitly
        # SameSite=Strict/Lax, the browser withholds the auth cookie cross-site.
        for name in sent:
            if (_SESSION_COOKIE_RE.search(name)
                    and not _ANTI_CSRF_COOKIE_RE.search(name)
                    and jar_ss.get(name) in ("strict", "lax")):
                return True
        # Otherwise, if EVERY sent cookie is present in the jar and marked
        # SameSite=Strict/Lax, no ambient cookie rides cross-site.
        if sent and all(jar_ss.get(name) in ("strict", "lax") for name in sent):
            return True
    return False


def _remove_param_from_body(body: str, param: str) -> str:
    """Remove a JSON or form field from a request body."""
    if not body:
        return body
    # JSON body
    try:
        import json as _json
        data = _json.loads(body)
        if isinstance(data, dict) and param in data:
            data_copy = dict(data)
            del data_copy[param]
            return _json.dumps(data_copy)
    except Exception as exc:
        logger.debug("failed to remove param from JSON body; falling back to form parsing", param=param, error=str(exc))
    # Form body
    pairs = [(k, v) for part in body.split("&") if "=" in part
             for k, v in [part.split("=", 1)] if k != param]
    return "&".join(f"{k}={v}" for k, v in pairs)


def _replace_param_in_body(body: str, param: str, value: str) -> str:
    """Replace a JSON or form field value in a request body."""
    if not body:
        return body
    try:
        import json as _json
        data = _json.loads(body)
        if isinstance(data, dict):
            data_copy = dict(data)
            data_copy[param] = value
            return _json.dumps(data_copy)
    except Exception as exc:
        logger.debug("failed to replace param in JSON body; falling back to form parsing", param=param, error=str(exc))
    pairs = []
    for part in body.split("&"):
        if "=" in part:
            k, _, v = part.partition("=")
            pairs.append(f"{k}={value if k == param else v}")
    return "&".join(pairs)


class CsrfAgent(VulnAgent):
    name = "CSRF Agent"
    attack_type = "csrf"
    description = (
        "Detects missing or bypassable CSRF protection on state-changing endpoints "
        "by removing or swapping CSRF tokens and testing cross-origin Origin headers."
    )

    async def run(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        collaborator: Optional["CollaboratorService"] = None,
    ) -> List[AgentFinding]:
        if target.method not in _STATE_METHODS:
            return []

        findings: List[AgentFinding] = []

        # Baseline request
        baseline_resp = await _send(
            client, target.method, target.url, target.headers, target.body
        )
        if baseline_resp is None:
            return []

        baseline_status = baseline_resp.status_code
        baseline_len = len(baseline_resp.content)

        # Real CSRF token headers (x-requested-with is a marker, not a token). When the
        # token lives in a header, mutating a BODY param is a false positive — the valid
        # header token still rides along — so the body-param checks below are skipped.
        token_headers = [h for h in _find_csrf_headers(target)
                         if h.lower() != "x-requested-with"]

        # ── Check 1: CSRF token removal from BODY params ───────────────────
        # Only meaningful when the token is NOT in a header (else removing a body field
        # while the valid header token remains proves nothing).
        csrf_params = _find_csrf_params(target) if not token_headers else []
        for param_name in csrf_params:
            stripped_body = _remove_param_from_body(target.body or "", param_name)
            probe_resp = await _send(
                client, target.method, target.url, target.headers, stripped_body
            )
            if probe_resp is None:
                continue
            if _responses_similar(baseline_status, baseline_len,
                                   probe_resp.status_code, len(probe_resp.content)):
                baseline_req, baseline_resp_text = _fmt_http_pair(baseline_resp)
                probe_req, probe_resp_text = _fmt_http_pair(probe_resp)
                findings.append(AgentFinding(
                    title="CSRF — Token Removal Accepted",
                    severity="high",
                    cwe="CWE-352",
                    attack_type="csrf",
                    evidence=(
                        f"Removing CSRF parameter '{param_name}' from the request body "
                        f"still returned {probe_resp.status_code} (baseline: {baseline_status}). "
                        f"The server does not enforce CSRF token presence."
                    ),
                    payload=f"(omit {param_name})",
                    parameter=param_name,
                    url=target.url,
                    request_method=target.method,
                    bypass_validation=False,
                    raw_request=baseline_req,
                    raw_response=baseline_resp_text,
                    probe_request=probe_req,
                    probe_response=probe_resp_text,
                ))
                break  # one finding per endpoint is enough

        # ── Check 2: CSRF token replacement with a RANDOM value ────────────
        # The token the server validates may live in a HEADER (SPA double-submit, e.g.
        # x-csrf-token) OR in a BODY param. Swap it WHERE IT ACTUALLY IS: swapping a body
        # field while the valid header token still rides along proves nothing and was a
        # false positive (the probe kept sending the real token). ``token_headers`` was
        # computed above (x-requested-with excluded).

        # 2a: swap the CSRF HEADER value to random (header-based double-submit apps).
        if not findings:
            for header_name in token_headers:
                fake_token = secrets.token_hex(16)
                real_key = next((k for k in target.headers
                                 if k.lower() == header_name.lower()), header_name)
                swapped_headers = {**target.headers, real_key: fake_token}
                probe_resp = await _send(
                    client, target.method, target.url, swapped_headers, target.body
                )
                if probe_resp is None:
                    continue
                if _responses_similar(baseline_status, baseline_len,
                                       probe_resp.status_code, len(probe_resp.content)):
                    baseline_req, baseline_resp_text = _fmt_http_pair(baseline_resp)
                    probe_req, probe_resp_text = _fmt_http_pair(probe_resp)
                    findings.append(AgentFinding(
                        title="CSRF — Random Token Accepted",
                        severity="high",
                        cwe="CWE-352",
                        attack_type="csrf",
                        evidence=(
                            f"Replacing the CSRF header '{real_key}' value with a random token "
                            f"still returned {probe_resp.status_code}. The server does not validate "
                            f"the CSRF token value (it accepts any value)."
                        ),
                        # Full injected value so the UI highlights it in the probe request.
                        payload=f"{real_key}: {fake_token}",
                        parameter=real_key,
                        url=target.url,
                        request_method=target.method,
                        bypass_validation=False,
                        raw_request=baseline_req,
                        raw_response=baseline_resp_text,
                        probe_request=probe_req,
                        probe_response=probe_resp_text,
                    ))
                    break

        # 2b: swap a BODY-param token to random — ONLY when there is NO CSRF token header,
        # otherwise the server may still be validating the header token and a body swap is a
        # false positive (this is the bug the operator caught on the app SPA).
        if not findings and not token_headers:
            for param_name in csrf_params:
                fake_token = secrets.token_hex(16)
                swapped_body = _replace_param_in_body(target.body or "", param_name, fake_token)
                probe_resp = await _send(
                    client, target.method, target.url, target.headers, swapped_body
                )
                if probe_resp is None:
                    continue
                if _responses_similar(baseline_status, baseline_len,
                                       probe_resp.status_code, len(probe_resp.content)):
                    baseline_req, baseline_resp_text = _fmt_http_pair(baseline_resp)
                    probe_req, probe_resp_text = _fmt_http_pair(probe_resp)
                    findings.append(AgentFinding(
                        title="CSRF — Random Token Accepted",
                        severity="high",
                        cwe="CWE-352",
                        attack_type="csrf",
                        evidence=(
                            f"Replacing CSRF body parameter '{param_name}' with a random value "
                            f"still returned {probe_resp.status_code}. The server does not validate "
                            f"the CSRF token value."
                        ),
                        payload=f"{param_name}={fake_token}",
                        parameter=param_name,
                        url=target.url,
                        request_method=target.method,
                        bypass_validation=False,
                        raw_request=baseline_req,
                        raw_response=baseline_resp_text,
                        probe_request=probe_req,
                        probe_response=probe_resp_text,
                    ))
                    break

        # ── Check 3: CSRF token removal from headers ───────────────────────
        # X-Requested-With is left to check 4: that a request without it is accepted proves
        # nothing by itself, but the cross-site replay, which cannot carry it, does.
        for header_name in token_headers:
            stripped_headers = {k: v for k, v in target.headers.items()
                                 if k.lower() != header_name.lower()}
            probe_resp = await _send(
                client, target.method, target.url, stripped_headers, target.body
            )
            if probe_resp is None:
                continue
            if _responses_similar(baseline_status, baseline_len,
                                   probe_resp.status_code, len(probe_resp.content)):
                baseline_req, baseline_resp_text = _fmt_http_pair(baseline_resp)
                probe_req, probe_resp_text = _fmt_http_pair(probe_resp)
                findings.append(AgentFinding(
                    title="CSRF — Token Header Removal Accepted",
                    severity="high",
                    cwe="CWE-352",
                    attack_type="csrf",
                    evidence=(
                        f"Removing CSRF header '{header_name}' still returned "
                        f"{probe_resp.status_code} (baseline: {baseline_status}). "
                        f"The server does not enforce CSRF token header."
                    ),
                    payload=f"(omit {header_name} header)",
                    parameter=header_name,
                    url=target.url,
                    request_method=target.method,
                    bypass_validation=False,
                    raw_request=baseline_req,
                    raw_response=baseline_resp_text,
                    probe_request=probe_req,
                    probe_response=probe_resp_text,
                ))
                break

        # ── Check 4: Tokenless cookie-authenticated state-changing request ──
        # CSRF is exploitable only when a forged cross-site request rides an
        # ambient cookie credential the browser attaches automatically without a
        # CORS preflight. So this fires only when EVERY affirmative precondition
        # holds — never on the mere fact that a forged Origin header returned 200:
        #   - method is POST (PUT/PATCH/DELETE always require a CORS preflight
        #     and cannot be sent by an HTML <form>), AND
        #   - no anti-CSRF token in params or headers (checks 1-3 found none; an
        #     X-Requested-With that the server requires makes the replay fail), AND
        #   - the request carries an ambient cookie, AND
        #   - the session cookie is not SameSite=Strict/Lax, AND
        #   - the state-changing request is accepted (2xx), AND
        #   - a faithful cross-site <form> replay (allowlisted form-sendable
        #     headers only, non-simple Content-Type downgraded to text/plain,
        #     forged Origin/Referer) is STILL accepted.
        # The finding is auto-confirmed (bypass_validation=True) only when two
        # more guards hold; otherwise the Red Team validator decides:
        #   - the forged replay's body is the baseline's accepted response (no new
        #     error marker, similar content — not merely a same-size 2xx), AND
        #   - a no-cookie control (same forged request, no Cookie, no client jar)
        #     is REJECTED, proving the authority really is cookie-borne (a
        #     tracking cookie such as _ga on an unauthenticated endpoint is not).
        if (target.method == "POST"
                and not csrf_params and not token_headers and not findings
                and _request_carries_cookie_auth(target)
                and baseline_status in _SUCCESS_CODES
                and not _samesite_protects(baseline_resp, target)):
            cross_origin_headers = _build_forged_cross_origin_headers(target.headers)
            probe_resp = await _send(
                client, target.method, target.url, cross_origin_headers, target.body
            )
            # A forged cross-site replay that is REJECTED (401/403/415/dissimilar)
            # means auth depended on a non-ambient header, strict JSON Content-Type,
            # or Origin/Referer checking -> CSRF-protected -> no finding.
            if probe_resp is not None and _responses_similar(
                baseline_status, baseline_len,
                probe_resp.status_code, len(probe_resp.content),
            ):
                baseline_text = _resp_text(baseline_resp)
                unproven: List[str] = []
                if not _body_accepted_like_baseline(baseline_text, _resp_text(probe_resp)):
                    unproven.append(
                        "the forged response body differs from the baseline or carries "
                        "an error marker"
                    )
                else:
                    no_cookie_headers = {
                        k: v for k, v in cross_origin_headers.items()
                        if k.lower() != "cookie"
                    }
                    control_resp = await _send(
                        client, target.method, target.url, no_cookie_headers,
                        target.body, use_cookie_jar=False,
                    )
                    if control_resp is None:
                        unproven.append("the no-cookie control request failed")
                    elif _responses_similar(
                        baseline_status, baseline_len,
                        control_resp.status_code, len(control_resp.content),
                    ) and _body_accepted_like_baseline(baseline_text, _resp_text(control_resp)):
                        unproven.append(
                            "the same request is also accepted WITHOUT any cookie, so "
                            "its authority may not be cookie-borne"
                        )
                deterministic = not unproven
                baseline_req, baseline_resp_text = _fmt_http_pair(baseline_resp)
                probe_req, probe_resp_text = _fmt_http_pair(probe_resp)
                evidence = (
                    f"State-changing {target.method} is authenticated by an ambient "
                    f"cookie, carries no anti-CSRF token, its session cookie is not "
                    f"SameSite=Strict/Lax, and the server does not validate "
                    f"Origin/Referer (a forged cross-origin request still returned "
                    f"{probe_resp.status_code}). A cross-site page can forge this "
                    f"request with the victim's cookie."
                )
                if not deterministic:
                    evidence += (
                        " Not deterministically confirmed: " + "; ".join(unproven) + "."
                    )
                findings.append(AgentFinding(
                    title="CSRF — Cookie-Authenticated State Change Without Token or SameSite",
                    severity="medium",
                    cwe="CWE-352",
                    attack_type="csrf",
                    evidence=evidence,
                    payload="(no CSRF token; cross-site forgeable)",
                    parameter="(request)",
                    url=target.url,
                    request_method=target.method,
                    bypass_validation=deterministic,
                    raw_request=baseline_req,
                    raw_response=baseline_resp_text,
                    probe_request=probe_req,
                    probe_response=probe_resp_text,
                ))

        return findings


from dast.ai.coordinator import Coordinator
Coordinator.register(CsrfAgent)
