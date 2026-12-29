"""
LLM Coordinator — scan orchestrator.

Flow:
  1. _plan(): LLM examines the endpoint and selects which agents to run
  2. Run selected agents in parallel (all implement VulnAgent.run())
  3. _validate(): LLM re-examines each finding; keeps only confirmed ones
     (agents with bypass_validation=True skip this step)

Agent registration is deferred: each agent module calls
Coordinator.register(AgentClass) at import time. The dast.agents package
triggers all imports via its __init__.py.
"""

from __future__ import annotations

import asyncio
import collections
import time
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Dict, List, Optional, Set, Tuple, Type, Union

from dast.ai import bedrock_client
from dast.ai.agent_base import (
    AgentFinding,
    AgentObservation,
    TargetDirective,
    VulnAgent,
    get_target_directive,
)
from dast.ai.prompt_safety import UNTRUSTED_CONTENT_DIRECTIVE, wrap_untrusted
from dast.ai.schemas import BASELINE_SCHEMA, PLANNER_SCHEMA
from dast.ai.session_intelligence import ENDPOINT_LOCAL_CLASSES
from dast.scanners import noise_governor
from dast.coverage import ledger as coverage_ledger
from dast.discovery.backend_selector import find_backend_selectors
from dast.utils.logger import get_logger

if TYPE_CHECKING:
    import httpx
    from dast.scanners.active_checks import CheckTarget
    from dast.scanners.collaborator import CollaboratorService

logger = get_logger(__name__)


@dataclass
class AgentRun:
    """One agent's completed run, as observed by the coordinator."""

    attack_type: str
    probes: int = 0
    raw_findings: List[AgentFinding] = field(default_factory=list)    # before validation
    error: str = ""                    # non-empty = crashed, never answered or probes not sent


@dataclass
class ScanOutcome:
    """Structured result of one ``Coordinator.run`` — for a driver that dispatches agents and
    re-plans on the result (the copilot acting as the coordinator). Assembled entirely from data
    the Coordinator already has; the per-agent contract (``VulnAgent.run -> List[AgentFinding]``)
    is unchanged. ``blockers`` are stable code strings (not prose) so a caller can switch on them."""

    findings: List[AgentFinding] = field(default_factory=list)        # confirmed + held-for-review
    observations: List[AgentObservation] = field(default_factory=list)
    agents_ran: List[str] = field(default_factory=list)               # attack_types dispatched
    suggested_followups: List[str] = field(default_factory=list)      # evidence_router implications
    blockers: List[str] = field(default_factory=list)                 # stable codes (below)
    needs: List[str] = field(default_factory=list)                    # e.g. "auth-refresh"
    # What each dispatched agent did, before validation. Lets a caller tell "tested and
    # clean" apart from "never tested", "crashed" or "signal seen but not confirmed".
    agent_runs: List["AgentRun"] = field(default_factory=list)
    # Classes that apply to the endpoint and were left out: attack_type -> why.
    not_tested: Dict[str, str] = field(default_factory=dict)


@dataclass
class _OutcomeSink:
    """Mutable accumulator threaded into ``_run_inner`` (like the ``collected`` findings list) so
    the structured outcome survives the early-abort returns and a budget timeout. ``run()`` freezes
    it into a :class:`ScanOutcome`."""

    observations: List[AgentObservation] = field(default_factory=list)
    agents_ran: List[str] = field(default_factory=list)
    suggested_followups: List[str] = field(default_factory=list)
    blockers: List[str] = field(default_factory=list)
    needs: List[str] = field(default_factory=list)
    agent_runs: List[AgentRun] = field(default_factory=list)
    not_tested: Dict[str, str] = field(default_factory=dict)


@dataclass
class SelectionNotes:
    """What the host's record changed in a candidate selection."""

    not_tested: Dict[str, str] = field(default_factory=dict)          # left out: attack_type -> why
    behind: Set[str] = field(default_factory=set)                     # kept, with a later and shorter run
    untested_secondary: Set[str] = field(default_factory=set)         # classes needed for an unswept header/cookie on this host


# ── Activity log ───────────────────────────────────────────────────────────
# Rolling buffer of the last 200 scan events — exposed via /api/ai/log.
# Each entry: {ts, method, url, agents_selected, plan_reason, outcomes}
# outcomes: [{agent, attack_type, finding_title, confirmed, reasoning}]
_activity_log: collections.deque = collections.deque(maxlen=200)

_SYSTEM_PLAN = """\
You are a senior web application penetration tester with 15 years of experience across bug bounties,
red team engagements, and deep OWASP research. You are the coordinator of an automated DAST scanner.

Your job is NOT to map URL patterns to vulnerability categories.
Your job is to READ AND UNDERSTAND what this specific endpoint does — what it accepts, what it
returns, what state it changes — and from that understanding, derive which tests are worth running.

STEP 1 — UNDERSTAND THE ENDPOINT
Before selecting any agents, reason about:
- What does this endpoint actually do? (create a resource? query a database? process a file?
  handle financial data? verify identity? call an external service?)
- What fields does the request send? What does the response return that the request did NOT send?
  (extra response fields = potential mass assignment targets)
- Does the response reveal anything surprising? (internal paths, stack traces, DB field names,
  user IDs from other users, prices, permissions, role names?)
- Is there auth context? (cookies, Authorization header → access control tests are relevant)
- What does the baseline response tell you about the backend? (errors, framework clues, field types)

STEP 2 — DERIVE SPECIFIC TESTS
Only AFTER understanding the endpoint, select agents whose tests make sense given what you found.
Never select an agent because the URL "looks like" a certain type. Select it because the observed
request/response gives concrete evidence it might be vulnerable to that specific attack.

Selection rules:
- INJECTION (sqli, xss, lfi, ssrf, cmdi, ssti, xxe, nosql):
  Select only when canary probes showed signal OR the response reveals evidence of the relevant
  backend (DB errors → sqli, file paths → lfi, template rendering → ssti, XML/SOAP → xxe).
  Never select injection types just because the param name sounds injectable.

- OTHER QUERY LANGUAGES (ldap, xpath):
  ldap: select for sign-in forms and for searches of people, groups or contacts.
  xpath: select when the application reads its data from XML (XML answers, SOAP, an XML error).
  Both agents prove the flaw from the logic of the answers, so no canary signal is needed.

- TYPE JUGGLING (type_juggling):
  Select when the request carries a password, one-time code, token or signature that the server
  checks, most of all with a JSON body or a PHP application.

- BUSINESS LOGIC (business_logic):
  Select when: the response returns fields the request did NOT send (mass assignment candidates),
  the endpoint handles prices/quantities/discounts/quotas/roles/permissions/status transitions,
  or the response shows the server is computing and storing a derived value the client shouldn't
  control. SKIP for pure GET reads and search/filter endpoints.

- ACCESS CONTROL (idor, auth_bypass):
  idor: select when URL or body contains numeric IDs or UUIDs that could reference other users.
  auth_bypass: select when auth headers are present and the endpoint looks like it checks them.
  Both: skip if the endpoint clearly doesn't gate access on identity.

- mfa_bypass: ONLY for MFA/OTP verification endpoints. Never for generic auth or other endpoints.

- CSRF: select for state-changing endpoints where the response shows NO CSRF token rotation.

- SECRETS: always run — passive, reads response only, zero noise.

- RACE CONDITION (race_condition): select for state-changing operations where a
  single-use resource, balance, quota, or vote could be applied twice by concurrent
  duplicate requests — redemption, claiming, voting, transferring, checkout. The agent
  replays the exact original request concurrently, so it is safe on any of those. SKIP
  for pure reads, searches, uploads, and idempotent updates.

- HOST HEADER (host_header): select when the endpoint generates links or sends email —
  password reset, email verification, invitations, magic links, or any response with
  absolute URLs built from the request host. The agent overrides Host /
  X-Forwarded-Host and proves impact via OOB callback or link reflection. SKIP for
  static assets and APIs that never build absolute URLs.

Respond ONLY with JSON: {"agents": ["<agent_attack_type>", ...], "reason": "<one concrete sentence explaining what the endpoint does and why these agents follow from that understanding>", "skip_agents": ["<affirmatively_ruled_out_type>", ...], "directives": [{"agent": "<type>", "focus_params": ["<param>"], "encoding_hint": "<raw|url-encoded|double-url-encoded|backslash-path|json|multipart>", "hypothesis": "<why>"}]}
(`skip_agents` and `directives` are optional: populate `skip_agents` ONLY when endpoint semantics or baseline/probe-diff affirmatively rule a class out — never from a single silent echo canary; populate `directives` when specific parameters or encodings deserve priority.)

The reason must describe the endpoint's behaviour, not a URL pattern. Bad: "POST endpoint with id param". Good: "Checkout endpoint that accepts a price field and returns order total — price manipulation and quantity overflow are the primary risks."
"""

_SYSTEM_BASELINE = """\
You are an expert web application penetration tester.
You sent a baseline request to an endpoint and received a response.
Analyse the response and decide what should happen next.

Respond ONLY with JSON:
{
  "status": "<ok|abort|adapt>",
  "reason": "<one sentence>",
  "structural_error": "<exact error message if the request body/schema is wrong, else empty>",
  "auth_issue": <true if the response indicates auth failure (401/403/session expired), else false>,
  "endpoint_hint": "<if the error reveals the correct endpoint path or operation name, put it here, else empty>"
}

status meanings:
- "ok":     Baseline succeeded (2xx or expected app response). Proceed with agents.
- "abort":  The request is fundamentally broken (wrong schema, unknown field/type, endpoint
            doesn't exist). No amount of payload mutation will fix this. Stop immediately.
- "adapt":  The request has a fixable problem (auth failure, minor field mismatch). Agents
            may still find something, or the coordinator should try to repair the request.

Be conservative with "abort" — only use it when the error is clearly structural and not
something an agent payload could trigger (e.g. SQL error on a benign value is "ok").

Examples:

Response: 200 with a normal JSON object matching the endpoint's purpose.
{"status": "ok", "reason": "Endpoint returned the expected resource.", "structural_error": "", "auth_issue": false, "endpoint_hint": ""}

Response: 400 `{"errors":[{"message":"Unknown field 'foo' on type 'Query'. Did you mean 'food'?"}]}`.
{"status": "abort", "reason": "Request targets a field that does not exist in the schema.", "structural_error": "Unknown field 'foo' on type 'Query'", "auth_issue": false, "endpoint_hint": "food"}

Response: 401 `{"message":"session expired"}`.
{"status": "adapt", "reason": "Auth failure — session must be refreshed before agents run.", "structural_error": "", "auth_issue": true, "endpoint_hint": ""}
"""

# Both system prompts embed target-controlled content in their user message, so
# append the structural untrusted-content directive to each.
_SYSTEM_PLAN += UNTRUSTED_CONTENT_DIRECTIVE
_SYSTEM_BASELINE += UNTRUSTED_CONTENT_DIRECTIVE


def _extract_operation(target: "CheckTarget") -> str:
    """Extract a human-readable operation label from a CheckTarget.

    For GraphQL: returns operationName or the first word of the query string.
    For REST: returns the path tail (last non-empty segment).
    """
    if target.body:
        try:
            import json as _json
            data = _json.loads(target.body)
            if isinstance(data, dict) and "query" in data:
                op = data.get("operationName")
                if op:
                    return str(op)
                # Extract first identifier from the query string
                import re as _re
                m = _re.search(r'\b(query|mutation|subscription)\s+(\w+)', data["query"])
                if m:
                    return f"{m.group(1)} {m.group(2)}"
                m2 = _re.search(r'(?:query|mutation)\s*\{?\s*(\w+)', data["query"])
                if m2:
                    return m2.group(1)
        except Exception as exc:
            logger.debug("failed to extract GraphQL operation label", error=str(exc))

    from urllib.parse import urlparse as _urlparse
    parts = [p for p in _urlparse(target.url).path.split("/") if p]
    return parts[-1] if parts else ""


import re as _re


# Parameter names that are auth/OIDC tokens — injecting into these is pointless
# because the server validates them cryptographically, not via SQL/LFI/etc.
_AUTH_TOKEN_PARAMS = frozenset({
    "nonce", "state", "code", "id_token", "access_token", "refresh_token",
    "token", "assertion", "client_assertion", "jwt", "saml_response",
    "relay_state", "relaystate", "resume", "session_token", "session_id",
    "auth_token", "api_token", "api_key", "apikey",
})

# Path segments that identify auth/SSO/OIDC endpoints — scanning these produces
# only noise: 302 redirects, 400 bad requests, and no exploitable surface.
# Pure SSO/OIDC/relay paths — no exploitable application logic; scanning produces
# only 302/400 noise.  MFA verification endpoints are intentionally excluded from
# this list so the mfa_agent can test them for rate-limit, reuse and bypass flaws.
_AUTH_PATH_RE = _re.compile(
    r"/(signin|sign-in|sign_in|login|logon|logout|sign-out|sign_out"
    r"|oauth|oauth2|oidc|authorize|authorise|callback|token"
    r"|saml|sso|idp|identity"
    r"|u/login|u/authorize|u/authorise"
    r"|api/signin|api/login|api/idp|api/sso|api/session|api/token"
    r"|auth/relay|auth/callback|auth/token|auth/signin"
    r"|session/new|users/sign_in|users/sign_out"
    r"|account/login|account/signin"
    r"|connect/token|connect/authorize"
    r")(/|$)",
    _re.I,
)

# MFA/2FA verification endpoints — exploitable for rate-limit bypass, OTP reuse,
# backup code enumeration, etc.  Routed to the mfa_agent, not skipped entirely.
_MFA_PATH_RE = _re.compile(
    r"/(mfa|mfa-challenge|mfa_challenge|mfa-verify|mfa_verify"
    r"|two-factor|two_factor|2fa|totp|otp"
    r"|verify-code|verify_code|confirm-code|confirm_code"
    r"|u/mfa|u/otp"
    r")(/|$)",
    _re.I,
)


_REDIRECT_PARAM_NAMES = frozenset({
    "returnurl", "return_url", "redirecturl", "redirect_url", "next", "goto",
    "dest", "destination", "continue", "redirect", "redir", "forward", "target",
    "url", "to", "ref", "callback", "back", "from", "out",
})


def _is_auth_host(hostname: str) -> bool:
    """Return True when the hostname itself denotes an SSO/login/identity service.

    A dedicated auth host serves login relays on paths as bare as ``/`` — path-only
    detection (``_AUTH_PATH_RE``) misses those, so an agent would fire redirect/
    header payloads at a login host. This matches the common naming subdomains and
    labels used for identity providers.
    """
    host = (hostname or "").lower()
    if not host:
        return False
    labels = host.split(".")
    _AUTH_LABELS = {
        "login", "logon", "signin", "auth", "sso", "idp", "oauth", "oauth2",
        "oidc", "identity", "accounts", "account", "hrd", "adfs", "openid",
    }
    # Any DNS label that is exactly an auth marker (e.g. login.example.com,
    # hrd.test.example.com → the 'hrd' label).
    if any(label in _AUTH_LABELS for label in labels):
        return True
    # Or a label that starts with an auth marker followed by a separator
    # (login-web, auth-gateway, sso2, ...).
    for label in labels:
        for marker in ("login", "signin", "auth", "sso", "identity", "accounts"):
            if label.startswith(marker) and label != marker and not label[len(marker)].isalpha():
                return True
    return False


def _is_auth_endpoint(url: str) -> bool:
    """Return True when the URL is a pure SSO/OIDC relay with no exploitable logic.

    Detected either by the hostname being a dedicated auth/identity service
    (catches bare ``/`` on a login host) or by the path matching a known auth
    route. Exception: if the URL carries a redirect/return param that points to an
    absolute URL or protocol-relative URL, allow through for open_redirect testing.
    """
    from urllib.parse import urlparse as _up, parse_qs as _qs
    parsed = _up(url)
    is_auth = _is_auth_host(parsed.hostname or "") or bool(_AUTH_PATH_RE.search(parsed.path))
    if not is_auth:
        return False
    # Check if any query param looks like an open-redirect target
    for name, values in _qs(parsed.query).items():
        if name.lower() in _REDIRECT_PARAM_NAMES:
            for v in values:
                # Absolute URL or protocol-relative — worth testing for redirect
                if v.startswith(("http://", "https://", "//", "/\\")):
                    return False
    return True


def _is_mfa_endpoint(url: str) -> bool:
    """Return True when the URL path is an MFA/OTP verification endpoint."""
    from urllib.parse import urlparse as _up
    path = _up(url).path
    return bool(_MFA_PATH_RE.search(path))


# Race-condition candidate filter: parameter names / body text suggesting a
# limited-resource or single-use operation the RaceConditionAgent can replay
# concurrently. Must stay in sync with race_condition_agent._RACE_PARAM_RE.
_RACE_CANDIDATE_RE = _re.compile(
    r"coupon|voucher|gift|promo|vote|ballot|like|follow|reward|point|credit|"
    r"balance|withdraw|transfer|claim|redeem|ticket|checkout|quantity|qty|amount",
    _re.IGNORECASE,
)

# Host-header candidate filter: endpoints that plausibly generate absolute links
# or send email — where an injected Host ends up in someone's inbox or a cache.
_LINK_ENDPOINT_RE = _re.compile(
    r"reset|recover|password|verify|verification|confirm|activation|invite|"
    r"magic|register|signup|subscribe|unsubscribe|email|newsletter|share|export|report",
    _re.IGNORECASE,
)


def _params_are_all_auth_tokens(target: "CheckTarget") -> bool:
    """Return True if every injectable param looks like an auth/OIDC token."""
    params = target.params or []
    if not params:
        return False
    return all(p.get("name", "").lower() in _AUTH_TOKEN_PARAMS for p in params)


# ── Parameter value classification ─────────────────────────────────────────

_NUMERIC_RE = _re.compile(r'^\d+$')
_UUID_RE = _re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', _re.I)
_PATH_VALUE_RE = _re.compile(r'[./\\]')
_LONG_TOKEN_RE = _re.compile(r'^[A-Za-z0-9\-_]{32,}$')
# JWT: three base64url segments separated by dots
_JWT_RE = _re.compile(r'^[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]*$')


# All agents share one queue per host. On a target that answers one slow request at a
# time, agents that need a few requests can lose their turn until the scan budget ends,
# so the ones that queue many requests for a less common flaw wait for them.
_SHORT_AGENTS = frozenset({"auth_bypass", "cors", "csrf", "rate_limit_trust", "sensitive_data"})
_STARTS_AFTER_SHORT_AGENTS = frozenset({"ldap", "xpath"})
# On a host where it found nothing twice, xss waits for every other agent: it sends about 34
# requests per text field, and on a form with three fields the scan time ended before sqli
# and cmdi were done. llm_injection is not here although it sends more: only chat-like endpoints
# get it, and on one with three text fields the scan time ended before it could start.
_LAST_WHEN_BEHIND = frozenset({"xss"})

# Classes that one canary request cannot rule out: a blind flaw shows nothing in the answer,
# and a filter or an allow-list that stops the canary may still let another form through.
# The planner sees only "no signal", so it may add checks but not drop these.
_CANARY_CANNOT_RULE_OUT = ("sqli", "nosql", "ldap", "xpath", "open_redirect", "cmdi", "lfi", "ssrf")

# Names of on/off parameters. Any other name with the value 0 or 1 is a number: "?id=1" is
# the most common injection point there is.
_FLAG_NAME_RE = _re.compile(
    r"^(?:is|has|can|show|hide|allow|use|with|no|enable|disable|include|exclude|want)(?:[_-]|[A-Z]|$)|"
    r"(?i:enabled|disabled|active|flag|debug|verbose|checked|visible|hidden|public|private|"
    r"confirm|agree|accept|remember|submit|preview|draft|force|dry_?run|async|bool)")


_HEADER_META_NAMES = frozenset({
    "user-agent", "accept-language", "x-api-version", "forwarded", "x-forwarded-proto",
})
_HEADER_IP_NAMES = frozenset({
    "x-forwarded-for", "x-real-ip", "x-client-ip", "x-originating-ip", "true-client-ip",
})
_HEADER_URL_NAMES = frozenset({
    "referer", "origin", "x-forwarded-host", "x-forwarded-url",
})


def _classify_param(name: str, value: str, location: str = "query") -> str:
    """
    Classify a parameter by its name, value, and location into a semantic type.

    Returns one of: "numeric_id", "uuid", "path", "search", "token", "boolean",
                    "json", "empty", "string", "header_meta", "header_ip", "header_url"
    """
    name_l = name.lower()
    val = (value or "").strip()

    if not val:
        return "empty"
    if location == "header":
        if name_l in _HEADER_META_NAMES:
            return "header_meta"
        if name_l in _HEADER_IP_NAMES:
            return "header_ip"
        if name_l in _HEADER_URL_NAMES:
            return "header_url"
    if val in ("true", "false") or (val in ("1", "0") and _FLAG_NAME_RE.search(name)):
        return "boolean"
    if _NUMERIC_RE.match(val):
        return "numeric_id"
    if _UUID_RE.match(val):
        return "uuid"
    # JWT / long opaque tokens before path — they contain dots/dashes but aren't file paths
    if _JWT_RE.match(val) or _LONG_TOKEN_RE.match(val):
        return "token"
    if _PATH_VALUE_RE.search(val) and len(val) > 3:
        return "path"
    if val.startswith("{") or val.startswith("["):
        return "json"
    # Name-based hints
    if name_l in _AUTH_TOKEN_PARAMS or any(kw in name_l for kw in ("token", "secret", "nonce", "hmac", "signature", "sig", "hash")):
        return "token"
    if any(kw in name_l for kw in ("search", "query", "q", "filter", "keyword", "term", "text", "name")):
        return "search"
    if any(kw in name_l for kw in ("file", "path", "dir", "folder", "include", "load", "template")):
        return "path"
    if any(kw in name_l for kw in ("id", "uid", "user_id", "item_id", "record", "pk", "fk")):
        return "numeric_id"
    return "string"


# Attack types that produce deterministic signals — no LLM needed to confirm
_CONTEXTUAL_TYPES = frozenset({
    "xss", "auth_bypass", "llm_injection", "discovery", "nosql",
    "business_logic", "csrf", "idor", "cross_session_idor", "graphql_idor",
    "blazor", "sensitive_data",
})

# Which attack types are relevant for each param classification.
# Only listed types will be attempted on a param of that class.
# 4-B bfla dispatch helpers: admin-looking surfaces + versioned API paths
_AUTHZ_PATH_RE_OAUTH = _re.compile(r"/(authorize|oauth2?/|openid|auth)(?:[/?]|$)", _re.IGNORECASE)
_ADMIN_PATH_RE_BFLA = _re.compile(r"/(?:admin|manage|console|backoffice|internal)(?:/|$)", _re.IGNORECASE)
_VERSION_RE_BFLA = _re.compile(r"^(.*?)/v(\d+)(/.*|$)", _re.IGNORECASE)

_PARAM_ATTACK_MAP: Dict[str, List[str]] = {
    "numeric_id": ["sqli", "idor", "business_logic", "xpath"],
    "uuid":       ["idor", "business_logic"],
    "path":       ["lfi", "ssrf", "cmdi", "open_redirect"],
    "search":     ["sqli", "xss", "ssrf", "lfi", "open_redirect", "ldap", "xpath"],
    "string":     ["sqli", "xss", "ssrf", "lfi", "ssti", "cmdi", "open_redirect", "ldap", "xpath"],
    "json":       ["sqli", "nosql", "business_logic", "prototype_pollution"],
    "token":      ["jwt"],  # cryptographic token — the JWT VulnAgent (round 3-E)
                            # tests verification bypasses on `?token=<jwt>` params;
                            # injection classes still don't apply
    "boolean":    ["prototype_pollution"],  # value flips ARE the pollution surface —
                        # injection classes genuinely don't apply, but flipping a
                        # boolean while polluting Object.prototype is a real pattern
    "empty":      ["sqli", "xss", "ldap", "xpath"],  # try basic canaries on empty params
    "header_meta": ["sqli", "xss", "ssti", "cmdi", "ldap"],
    "header_ip":   ["sqli", "xss", "cmdi"],
    "header_url":  ["sqli", "xss", "ssrf", "open_redirect"],
}

# Canary payloads for the pre-probe pass — 1 fast payload per attack type.
# These are purely to detect signal (error, reflection, delay) — not full exploitation.
_CANARY_PAYLOADS: Dict[str, str] = {
    "sqli":   "'",
    "xss":    "<dast>",
    "lfi":    "../etc/passwd",
    "ssrf":   "http://169.254.169.254/",
    "nosql":  '{"$gt":""}',
    "ssti":   "{{8887*8893}}",
    "cmdi":   ";id",
    "xxe":    '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY xxe "dast">]><x>&xxe;</x>',
    # Detection is a 3xx Location (or meta-refresh) pointing at the canary
    # host, handled in _run_canary_probe — there is no body pattern to match.
    "open_redirect": "https://dast-redirect-canary.invalid/probe",
}

# Params worth an open-redirect canary. Spraying the canary URL into every
# string param is pure noise: the redirect can only exist where the server
# treats the value as a location.
_REDIRECT_CANARY_PARAM_RE = _re.compile(
    r"return|redirect|next|url|goto|dest(?:ination)?|continue|redir|"
    r"forward|target|location|to|ref|referrer|callback|back|from|out",
    _re.IGNORECASE,
)


def _canary_applies_to_param(attack_type: str, param: dict) -> bool:
    """Whether ``attack_type``'s canary is meaningful on ``param``."""
    if attack_type != "open_redirect":
        return True
    name = str(param.get("name", "") or "")
    value = str(param.get("value", "") or "")
    return bool(
        _REDIRECT_CANARY_PARAM_RE.search(name)
        or value.startswith(("http://", "https://", "/", "//"))
    )


# Header/cookie/multipart params are usually numerous (User-Agent, Accept,
# tracking cookies) while a single injection surface is what matters. Cap the
# number of those canaries per attack type so a request with a dozen headers
# and cookies cannot multiply the pre-probe pass into hundreds of requests.
_CANARY_MAX_SECONDARY_PARAMS = 2
_PRIMARY_CANARY_LOCATIONS = frozenset({"query", "body", "body_graphql", "path"})


def _build_canary_combos(candidate_types, params) -> list:
    """(param, attack_type) pairs for the echo canary pass.

    Primary locations (query/body/path) are all probed. Header/cookie/multipart
    params are capped per attack type — they are numerous and usually only one
    carries an injection surface.
    """
    combos: list = []
    for at in candidate_types or []:
        if at not in _CANARY_PAYLOADS:
            continue
        secondary = 0
        for param in (params or []):
            if param.get("name", "").lower() in _AUTH_TOKEN_PARAMS:
                continue
            if not _canary_applies_to_param(at, param):
                continue
            loc = param.get("location", "query")
            if loc not in _PRIMARY_CANARY_LOCATIONS:
                if secondary >= _CANARY_MAX_SECONDARY_PARAMS:
                    continue
                secondary += 1
            combos.append((param, at))
    return combos


def _no_llm_fallback_types(signal_attack_types, candidate_types) -> list:
    """Agent types to dispatch when no LLM planner is available.

    Deterministic-first means the canary is a *hint*, not a gate: a boolean-blind
    SQLi on a JSON search endpoint (Juice Shop's ``/rest/products/search``) never
    echoes an error, so the old signal-only fallback skipped the SQLi agent
    entirely whenever the LLM was offline or disabled. Run every type that is
    relevant to the endpoint instead. The canary-signalled types go first so the
    most likely classes start probing immediately; each agent still has to prove
    its finding, so breadth costs scan time but not precision.
    """
    ordered = list(dict.fromkeys([
        *(signal_attack_types or []),
        *(candidate_types or []),
    ]))
    return ordered

# Prefix of the _baseline_check() abort reason for a 401/403 auth wall
_AUTH_WALL_REASON_PREFIX = "[auth-wall]"


def _should_record_miss(agent: "VulnAgent") -> bool:
    """Whether a no-finding agent result is real evidence of ineffectiveness.

    True only when the agent actually probed (``probe_count`` > 0, incremented
    by active_checks._send for the running agent's task) or recorded an
    observation. An agent that self-gated — zero requests, zero observations —
    did not test its class on this endpoint, so its silence must not be fed
    into host-wide "consistently ineffective" learning. Neither did one whose
    requests all went unanswered, or one with probes that could not be sent.
    """
    return bool(
        (int(getattr(agent, "probe_count", 0) or 0) > 0 and not getattr(agent, "unanswered", False)
         and not getattr(agent, "unsent_count", 0))
        or getattr(agent, "observations", None)
    )

# ── Blind canary tuning ────────────────────────────────────────────────────────
# The echo canaries above only fire when the target REPLAYS the payload's error or
# reflection — by definition, blind variants (SQLi/CMDi time-based, SSRF/XXE
# out-of-band) never do. Without the blind probes below, the canary gate silently
# excluded those classes from no-LLM dispatch on every endpoint. Costs are bounded:
# a short delay, few params, and OOB probes require a live collaborator.
_BLIND_TIME_SECONDS = 2
_BLIND_TIME_MIN_DELTA_MS = 1500.0     # probe must outlast its zero-delay control
_BLIND_TIME_MIN_PROBE_MS = 1200.0     # and be a real delay, not jitter
_BLIND_TIME_PROBE_TIMEOUT_S = 15.0
_BLIND_OOB_SETTLE_SECONDS = 1.5
_BLIND_CANARY_MAX_PARAMS = 2          # per attack type, per endpoint

# Boolean SQLi canary: two independent tautology/contradiction pairs per
# context prefix. ``'`` covers plain quoted contexts, ``'))`` the wrapped
# ``LIKE '%...%'`` contexts a search box commonly produces.
_BOOLEAN_CANARY_PREFIXES = ("'", "'))")
_BOOLEAN_CANARY_PAIRS = (
    (" AND 1=1-- -", " AND 1=2-- -"),
    (" AND 2=2-- -", " AND 2=3-- -"),
)

# Patterns that indicate signal for each attack type in the canary response
_SIGNAL_PATTERNS: Dict[str, _re.Pattern] = {
    "sqli": _re.compile(
        r"sql syntax|syntax error|mysql|ora-\d{5}|sqlite|pg::|unclosed quotation|"
        r"you have an error in your sql|warning: mysql|"
        r"microsoft ole db provider for sql|odbc sql",
        _re.I,
    ),
    "xss":  _re.compile(r"<dast>", _re.I),
    "lfi":  _re.compile(r"root:.*:0:0:|bin/bash|etc/passwd|\[boot loader\]|windows/system32", _re.I),
    "ssrf": _re.compile(r"169\.254\.169\.254|ec2\.internal|metadata\.google\.internal", _re.I),
    "cmdi": _re.compile(r"uid=\d+|gid=\d+|root:|command not found", _re.I),
    "xxe":  _re.compile(r"xml.*parsing|entity.*not.*allowed|dtd.*not.*allowed|unexpected.*<!DOCTYPE", _re.I),
    "nosql":_re.compile(r"\$where|operator.*not.*allowed|cast.*failed|bson.*error", _re.I),
    "ssti": _re.compile(r"\b79032091\b", _re.I),
}


# Patterns for interpreter errors already present in the ORIGINAL baseline
# response (Fase 5a). Separate from _SIGNAL_PATTERNS because e.g. SSTI's canary
# signal is the arithmetic product "79032091", whereas a baseline SSTI hint is a
# template-engine error (Jinja2/Twig/Freemarker/Velocity).
_BASELINE_ERROR_PATTERNS: Dict[str, _re.Pattern] = {
    "sqli": _re.compile(
        r"sql syntax|syntax error|you have an error in your sql|"
        r"warning:\s*\w*_?(mysqli?|pg|oci)|ora-\d{5}|sqlite3?\.|psycopg2?\.|"
        r"pdoexception|unclosed quotation|microsoft ole db provider for sql|odbc sql",
        _re.I,
    ),
    "ssti": _re.compile(
        r"template.*(syntax|error)|jinja2|twig|freemarker|velocity|mako\.exceptions|thymeleaf",
        _re.I,
    ),
    "nosql": _SIGNAL_PATTERNS["nosql"],
    "xxe": _SIGNAL_PATTERNS["xxe"],
}

# Redirect sinks in an HTTP 200 body (meta-refresh or JS location assignment)
# targeting our non-resolving open-redirect canary host. Plain reflection of the
# canary URL in JSON or prose must NOT count as an open-redirect signal.
_OPEN_REDIRECT_BODY_RE = _re.compile(
    r"(?:http-equiv\s*=\s*['\"]?refresh['\"]?[^>]*url\s*=|"
    r"location(?:\.href|\.replace|\.assign)?\s*[=(]\s*['\"])"
    r"[^'\"<>]{0,40}dast-redirect-canary\.invalid",
    _re.I,
)


def _strip_payload_echo(response_text: str, payload: str) -> str:
    """Remove verbatim / URL-encoded / HTML-escaped echoes of the canary payload.

    Several canaries contain their own signal string (``../etc/passwd`` matches the
    LFI pattern, ``http://169.254.169.254/`` the SSRF one). A page that merely
    reflects the input would otherwise count as a signal for every such type.
    """
    import html
    from urllib.parse import quote, quote_plus

    stripped = response_text
    for variant in {payload, quote(payload, safe=""), quote_plus(payload), html.escape(payload),
                    html.escape(payload, quote=False)}:
        if variant:
            stripped = stripped.replace(variant, "")
    return stripped


def _has_canary_signal(attack_type: str, payload: str, response_text: str, baseline_text: str) -> bool:
    """True when the canary response shows a signal the unmodified request did not.

    XSS keeps raw reflection as its signal (reflection IS the precondition). Every
    other type must match its pattern outside the echoed payload AND the pattern
    must be absent from the baseline — an error string the page always shows is
    not evidence that our input caused it.
    """
    if attack_type == "xss":
        return payload in response_text
    pattern = _SIGNAL_PATTERNS.get(attack_type)
    if pattern is None:
        return False
    if not pattern.search(_strip_payload_echo(response_text, payload)):
        return False
    return not (baseline_text and pattern.search(baseline_text))


async def _send_canary_payload(
    client: "httpx.AsyncClient",
    target: "CheckTarget",
    param: dict,
    payload: str,
    timeout: "Optional[float]" = None,
):
    """Inject ``payload`` into ``param`` at its recorded location and send it.
    Shared by the echo canary and the blind canary probes. Header, cookie and
    multipart params use the same injectors the agents use, so injection
    surfaces outside query/body/path are no longer invisible to the canary
    pass (a classic second-order SQLi/XSS sink lives in a tracking cookie or
    User-Agent-like header)."""
    from dast.scanners.active_checks import (
        _inject_body,
        _inject_cookie,
        _inject_header,
        _inject_multipart,
        _inject_path,
        _inject_query,
        _send,
    )
    loc = param.get("location", "query")
    if loc == "query":
        url = _inject_query(target.url, param["name"], payload)
        return await _send(client, target.method, url, target.headers, target.body, timeout=timeout)
    if loc in ("body", "body_graphql"):
        body = _inject_body(
            target.body or "", param["name"], payload,
            target.headers.get("content-type", ""),
            location=loc,
        )
        return await _send(client, target.method, target.url, target.headers, body, timeout=timeout)
    if loc == "path":
        # REST path parameters (/users/v1/{id}) are injectable too — probe them
        # so injection signals in the path reach the planner (else the agent is
        # never selected). See check_target_adapter path-segment enumeration.
        url = _inject_path(target.url, param.get("path_index", 0), payload)
        return await _send(client, target.method, url, target.headers, target.body, timeout=timeout)
    if loc == "header":
        headers = _inject_header(target.headers or {}, param["name"], payload)
        return await _send(client, target.method, target.url, headers, target.body, timeout=timeout)
    if loc == "cookie":
        from dast.scanners.control_cookies import is_control_cookie, observe_cookie_probe
        if is_control_cookie(target.url, param["name"]):
            return None
        headers = _inject_cookie(target.headers or {}, param["name"], payload)
        resp = await _send(client, target.method, target.url, headers, target.body, timeout=timeout)
        observe_cookie_probe(target.url, param["name"], payload, resp)
        return resp
    if loc.startswith("multipart_") and getattr(target, "raw_body", None) is not None:
        # The adapter records the kind in ``location`` and the part name in
        # ``name``; ``_inject_multipart`` wants the combined
        # ``multipart_body:<part>`` form.
        inject_name = (
            param["name"] if ":" in param.get("name", "")
            else f"{loc}:{param.get('name', '')}"
        )
        raw = _inject_multipart(target.raw_body, inject_name, payload)
        return await _send(client, target.method, target.url, target.headers, raw, timeout=timeout)
    return None


async def _run_canary_probe(
    client: "httpx.AsyncClient",
    target: "CheckTarget",
    param: dict,
    attack_type: str,
    baseline_text: str = "",
) -> bool:
    """
    Send a single canary payload for attack_type into param.
    Returns True if the response contains a signal indicating potential vulnerability
    that is absent from ``baseline_text`` and not just an echo of the payload.
    Time-based types (sqli blind) return False here — the full agent handles timing,
    and _run_blind_canary_probe covers the signal case.
    """
    payload = _CANARY_PAYLOADS.get(attack_type)
    if not payload:
        return False

    try:
        resp = await _send_canary_payload(client, target, param, payload)
        if resp is None:
            return False
        if attack_type == "open_redirect":
            # The signal is a redirect to our non-resolving canary host, read
            # from the Location header (or a meta-refresh / JS location body).
            # Plain reflection in JSON/HTML prose is NOT a redirect signal.
            from dast.ai.canaries import is_redirect_to_canary

            if resp.status_code in (301, 302, 303, 307, 308):
                return is_redirect_to_canary(resp.headers.get("location", ""))
            if resp.status_code == 200:
                try:
                    return bool(_OPEN_REDIRECT_BODY_RE.search(resp.text[:4000]))
                except Exception:  # noqa: BLE001 — unreadable body is no signal
                    return False
            return False
        return _has_canary_signal(attack_type, payload, resp.text, baseline_text)
    except Exception as exc:
        logger.debug("Canary probe failed", attack_type=attack_type,
                     parameter=param.get("name"), error=str(exc))
        return False


async def _run_boolean_sqli_canary(
    client: "httpx.AsyncClient",
    target: "CheckTarget",
    param: dict,
) -> bool:
    """Boolean-differential SQLi canary: tautology/contradiction pairs.

    A single quote canary only fires when the target echoes a database error;
    boolean-blind SQLi (the common case on JSON APIs) echoes nothing. Two
    independent tautology/contradiction pairs in the same syntactic context
    must produce the SAME directional difference, and the tautology branch must
    resemble the unmodified request more than the contradiction branch. Random
    page churn cannot satisfy the reproduction requirement. This is a dispatch
    hint only — the SQLi agent still has to prove the finding.
    """
    from dast.agents.probe_diff import _extract_attrs
    from dast.agents.sqli_agent import _boolean_content_diffs, _boolean_oracle_direction

    async def _attrs(value: str):
        resp = await _send_canary_payload(client, target, param, value)
        return None if resp is None else _extract_attrs(resp, "dastboolcanary")

    try:
        clean_val = str(param.get("value", "") or "1")
        baseline = await _attrs(clean_val)
        if baseline is None:
            return False
        prefixes = list(_BOOLEAN_CANARY_PREFIXES)
        if clean_val and not clean_val.startswith(("'", '"')):
            prefixes = [f"{clean_val}'"] + prefixes
        for prefix in prefixes:
            true_a = await _attrs(prefix + _BOOLEAN_CANARY_PAIRS[0][0])
            false_a = await _attrs(prefix + _BOOLEAN_CANARY_PAIRS[0][1])
            if true_a is None or false_a is None:
                continue
            direction = _boolean_oracle_direction(true_a, false_a)
            if direction is None:
                continue
            true_diffs = _boolean_content_diffs(baseline, true_a)
            false_diffs = _boolean_content_diffs(baseline, false_a)
            if len(true_diffs) > len(false_diffs):
                continue
            # Independent reproduction: a second pair must show the same
            # relation in the same direction. One lucky diff is not an oracle.
            true_b = await _attrs(prefix + _BOOLEAN_CANARY_PAIRS[1][0])
            false_b = await _attrs(prefix + _BOOLEAN_CANARY_PAIRS[1][1])
            if true_b is None or false_b is None:
                continue
            if _boolean_oracle_direction(true_b, false_b) != direction:
                continue
            if len(_boolean_content_diffs(baseline, true_b)) > len(
                    _boolean_content_diffs(baseline, false_b)):
                continue
            return True
    except Exception as exc:  # noqa: BLE001 — a canary must never raise
        logger.debug("Boolean SQLi canary failed",
                     parameter=param.get("name"), error=str(exc))
    return False


async def _run_blind_canary_probe(
    client: "httpx.AsyncClient",
    target: "CheckTarget",
    param: dict,
    attack_type: str,
    collaborator: Optional["CollaboratorService"] = None,
) -> bool:
    """One capped blind-canary probe: the signal path for classes whose vuln is by
    definition invisible to the echo canary.

    - sqli / cmdi (time-based): send a SLEEP-bearing seed scaled to
      ``_BLIND_TIME_SECONDS`` and its zero-delay control back-to-back under the
      global time-probe lock (same primitives the full agents use); a signal is a
      real delay that outlasts the control.
    - ssrf / xxe (out-of-band): embed a tokened collaborator URL (a bare URL for
      ssrf; an external-DTD parameter-entity wrapper for xxe) and check
      ``was_hit(token)`` after the settle window.

    Never raises. Only runs when collaborator is available for the OOB types."""
    from dast.scanners.active_checks import (
        response_elapsed_ms,
        scaled_delay_variant,
        serialize_time_probe,
        zero_delay_variant,
    )
    try:
        if attack_type in ("sqli", "cmdi"):
            seed = None
            try:
                from dast.payloads.loader import get_payloads
                group = "time_based" if attack_type == "sqli" else "unix_blind_time"
                for candidate in (get_payloads(attack_type, group) or []):
                    if scaled_delay_variant(str(candidate), _BLIND_TIME_SECONDS):
                        seed = str(candidate)
                        break
            except Exception as exc:  # noqa: BLE001 — yaml optional; fallback below
                logger.debug("Blind canary seed from yaml unavailable",
                             attack_type=attack_type, error=str(exc)[:120])
            if seed is None:
                seed = "' AND SLEEP(3)-- -" if attack_type == "sqli" else "; sleep 3"
            probe_payload = scaled_delay_variant(seed, _BLIND_TIME_SECONDS) or seed
            control_payload = zero_delay_variant(probe_payload)
            async with serialize_time_probe():
                probe_resp = await _send_canary_payload(
                    client, target, param, probe_payload,
                    timeout=_BLIND_TIME_PROBE_TIMEOUT_S)
                if probe_resp is None:
                    return False
                probe_ms = response_elapsed_ms(probe_resp)
                control_ms = 0.0
                if control_payload:
                    control_resp = await _send_canary_payload(
                        client, target, param, control_payload,
                        timeout=_BLIND_TIME_PROBE_TIMEOUT_S)
                    control_ms = response_elapsed_ms(control_resp) if control_resp else 0.0
            return ((probe_ms - control_ms) >= _BLIND_TIME_MIN_DELTA_MS
                    and probe_ms >= _BLIND_TIME_MIN_PROBE_MS)

        if attack_type in ("ssrf", "xxe") and collaborator is not None:
            from dast.scanners import collaborator as collab_api
            token = collaborator.issue_token()
            collab_url = collab_api.callback_url(collaborator, token)
            if attack_type == "ssrf":
                payload = collab_url
            else:
                # External DTD via parameter entity — the minimal shape that makes a
                # compliant parser fetch an external resource out-of-band.
                payload = ('<?xml version="1.0"?><!DOCTYPE r ['
                           f'<!ENTITY % d SYSTEM "{collab_url}"><!ENTITY % f "%d;">%d;]>')
            resp = await _send_canary_payload(client, target, param, payload)
            if resp is None:
                return False
            import asyncio as _asyncio_canary
            await _asyncio_canary.sleep(
                collab_api.settle_seconds(collaborator, _BLIND_OOB_SETTLE_SECONDS))
            await collab_api.sync(collaborator)
            return bool(collaborator.was_hit(token))

        return False
    except Exception as exc:
        logger.debug("Blind canary probe failed", attack_type=attack_type,
                     parameter=param.get("name"), error=str(exc))
        return False


# A WAF that blocks an attack type this many times on a host, with no confirmed
# bypass or finding, gets that type disabled for the host. Instead of dropping it
# silently, the coordinator escalates it to the Exploration Copilot (see
# _waf_suppressed_attack_types + the escalation sink in _run_inner).
_WAF_BLOCK_DISABLE_THRESHOLD = 5


def _waf_suppressed_attack_types(host_intel: Optional[object]) -> List[str]:
    """Attack types disabled on this host purely because a WAF blocked them
    >= _WAF_BLOCK_DISABLE_THRESHOLD times with no confirmed bypass/finding.

    These are the escalation candidates for the Exploration Copilot — the types
    the scanner would otherwise silently stop attempting. Deterministic, no LLM.
    """
    if host_intel is None:
        return []
    effective = getattr(host_intel, "effective_attack_types", set()) or set()
    waf_obs = getattr(host_intel, "waf_observations", []) or []
    counts: Dict[str, int] = {}
    for _, _, at in waf_obs:
        counts[at] = counts.get(at, 0) + 1
    return sorted(
        at for at, count in counts.items()
        if count >= _WAF_BLOCK_DISABLE_THRESHOLD and at not in effective
    )


def _audit_verdict(finding: "AgentFinding", target: "CheckTarget", confidence: float,
                   verdict: str, reason: str) -> None:
    """Structured record of a candidate the validator did not confirm (9b).
    Audit only — never changes the verdict; best-effort, never fails a scan."""
    try:
        from dast.ai.validator_audit import audit
        audit.record(
            url=getattr(finding, "url", "") or getattr(target, "url", ""),
            method=getattr(target, "method", ""),
            attack_type=getattr(finding, "attack_type", ""),
            title=getattr(finding, "title", ""),
            confidence=confidence or 0.0,
            verdict=verdict,
            reason=reason,
        )
    except Exception as exc:  # noqa: BLE001
        logger.debug("validator audit record failed", error=str(exc))


# Planner prompt budget for the parameter listing. The planner used to see only
# the first 10 params, so with an LLM in the loop the 11th onward could never be
# picked out as interesting. Budget by characters instead of item count: names
# with values while the detailed budget lasts, then bare names, then a count.
_PLANNER_PARAMS_DETAILED_CHARS = 1200
_PLANNER_PARAMS_TOTAL_CHARS = 2400
_PLANNER_PARAM_VALUE_CHARS = 60


def _sessions_distinct(sessions) -> bool:
    """Two saved sessions that carry the same identity (one login
    saved twice) make every cross-account replay a self-replay — skip the
    cross-session agents instead of spending the endpoint budget on noise."""
    try:
        from dast.session.session_diff import any_distinct_pair
        return any_distinct_pair(list(sessions))
    except Exception as exc:  # noqa: BLE001 — never lose coverage to a diff bug
        logger.debug("session diff failed; assuming distinct", error=str(exc))
        return True


def _planner_param_listing(params: List[dict]) -> str:
    parts: List[str] = []
    used = 0
    for i, p in enumerate(params):
        name = str(p.get("name", ""))
        val = str(p.get("value", ""))[:_PLANNER_PARAM_VALUE_CHARS]
        detailed = f"{name}={val!r}" if val else name
        if used + len(detailed) + 2 <= _PLANNER_PARAMS_DETAILED_CHARS:
            part = detailed
        elif used + len(name) + 2 <= _PLANNER_PARAMS_TOTAL_CHARS:
            part = name
        else:
            parts.append(f"(+{len(params) - i} more params not shown)")
            break
        parts.append(part)
        used += len(part) + 2
    return ", ".join(parts) or "(none)"


def _select_attack_types_for_params(
    target: "CheckTarget",
    host_intel: Optional[object],
    notes: Optional[SelectionNotes] = None,
    host_scoped_header_fuzz: bool = False,
) -> List[str]:
    """
    Deterministically select which attack types to attempt based on parameter
    classifications. Never calls the LLM. Returns a deduplicated ordered list.

    Rules:
    1. Skip params that are auth tokens or have class "token"/"boolean"
    2. Map each param to a set of candidate attack types from _PARAM_ATTACK_MAP
    3. Apply host intelligence: skip types consistently ineffective, except a class of
       ENDPOINT_LOCAL_CLASSES that this request calls for, which only loses priority.
       ``notes`` receives both
    4. For GraphQL: always include sqli + nosql; add business_logic for mutations
    5. For state-changing methods (POST/PUT/PATCH/DELETE): add csrf + business_logic
    """
    effective = getattr(host_intel, "effective_attack_types", set()) if host_intel else set()
    # Suppress only types proven ineffective across MULTIPLE endpoints. A single
    # failed speculative probe (e.g. sqli on a search field) must not blacklist the
    # type on a later endpoint where it is the real vuln (that was a whole class of
    # false negatives — error-based sqli on /sqli/, csrf on /exec/ — masked before).
    if host_intel is not None and hasattr(host_intel, "consistently_ineffective_types"):
        ineffective = host_intel.consistently_ineffective_types()
    else:
        ineffective = getattr(host_intel, "ineffective_attack_types", set()) if host_intel else set()
    waf_obs = getattr(host_intel, "waf_observations", []) if host_intel else []

    waf_blocks: Dict[str, int] = {}
    for _, _, at in waf_obs:
        waf_blocks[at] = waf_blocks.get(at, 0) + 1

    notes = notes if notes is not None else SelectionNotes()
    candidate_types: set = set()  # classes that this request calls for
    common_types: set = set()     # classes that only something every request has calls for, such as a header or a cookie

    is_graphql = "graphql" in target.url.lower()
    if is_graphql:
        candidate_types.update(["sqli", "nosql"])

    tested_secondary_map = (
        (getattr(host_intel, "tested_secondary_params", None) or {})
        if (host_scoped_header_fuzz and host_intel is not None)
        else {}
    )
    for param in (target.params or []):
        pname = param.get("name", "")
        pval = param.get("value", "")
        ploc = param.get("location", "query")
        if pname.lower() in _AUTH_TOKEN_PARAMS:
            continue
        ptype = _classify_param(pname, pval, ploc)
        mapped = list(_PARAM_ATTACK_MAP.get(ptype, []))
        if ptype == "numeric_id" and pval and not str(pval).isdigit():
            mapped.append("ldap")
        if ploc in ("header", "cookie"):
            pname_l = pname.lower()
            for at in mapped:
                if host_scoped_header_fuzz and pname_l in tested_secondary_map.get(at, ()):
                    continue
                common_types.add(at)
                if host_scoped_header_fuzz:
                    notes.untested_secondary.add(at)
        else:
            candidate_types.update(mapped)

    # JSON-body parameters are NoSQL sinks regardless of the scalar's shape.
    # A body param named `id` holding an opaque seed string classifies as
    # numeric_id (or string) — neither maps to nosql — yet that value is exactly
    # what an Express/Mongo handler feeds into its query filter (Juice Shop's
    # `PATCH /rest/products/reviews` does `{ _id: req.body.id }`). The location
    # is the structural signal; the value label is not.
    if any(
        p.get("location") == "body" for p in (target.params or [])
    ):
        candidate_types.add("nosql")

    # A value that names the server the target talks to is an SSRF surface whatever it looks
    # like: "<guid>@<host>" reads as an identifier.
    if find_backend_selectors(target.url, target.params):
        candidate_types.add("ssrf")

    # State-changing methods are candidates for csrf and business_logic, but
    # the LLM planner decides whether they're worth running based on the actual
    # response — e.g. business_logic only makes sense if the response shows
    # the server computes/returns extra fields the client didn't send.
    # We add them as candidates here; the planner filters from the baseline response.
    if target.method in ("POST", "PUT", "PATCH", "DELETE"):
        candidate_types.update(["business_logic", "csrf"])

    # Race-condition candidates: state-changing operations on params whose names
    # (or body) suggest limited-resource / single-use semantics. The agent's own
    # LLM gate — or its keyword fallback in no-LLM mode — does the finer filtering.
    if target.method in ("POST", "PUT", "PATCH", "DELETE") and _RACE_CANDIDATE_RE.search(
        " ".join([p.get("name", "") for p in (target.params or [])]) + " " + (target.body or "")
    ):
        candidate_types.add("race_condition")

    # Host-header injection candidates: endpoints that plausibly generate links or
    # send email (reset/verify/invite/magic-link shapes). Header-based, no param
    # canary; the agent bails fast on static content and reflects nothing.
    if _LINK_ENDPOINT_RE.search(target.url):
        candidate_types.add("host_header")
        # The same link/email-shape endpoints get the dedicated password-reset-flow
        # agent (token generation / poisoning semantics) — it self-gates on JSON
        # + a token param being present.
        candidate_types.add("password_reset")

    # Framing-ambiguity candidates: requests carrying BOTH Content-Length and
    # Transfer-Encoding — the smuggling agent is otherwise only dispatched via the
    # hints plugin's focus list.
    _lower_headers = {k.lower() for k in (target.headers or {})}
    if "content-length" in _lower_headers and "transfer-encoding" in _lower_headers:
        candidate_types.add("request_smuggling")

    # HTTP/2 (4-D): TLS targets are h2 candidates — the agent negotiates ALPN
    # itself and memoizes per (host, port), so exactly one handshake + desync
    # probe happens per server no matter how many endpoints dispatch it.
    # Plain-http targets never negotiate ALPN; don't dispatch there.
    if target.url.startswith(("https://", "wss://")):
        candidate_types.add("http2")

    # JWT-bearing requests (Authorization/cookie/param) are candidates for the
    # JWT verification agent; it self-gates via _find_jwts on the same detector.
    from dast.agents.jwt_agent import has_jwt_target
    if has_jwt_target(target):
        candidate_types.add("jwt")

    # OAuth/OIDC authorization flows (4-C): authorize-shaped requests go to the
    # flow agent (state/PKCE/redirect_uri/implicit); it self-gates further.
    if _AUTHZ_PATH_RE_OAUTH.search(target.url) or "response_type=" in target.url \
            or ("client_id=" in target.url and "redirect_uri=" in target.url):
        candidate_types.add("oauth")

    # LLM-endpoint markers (4-A): llm_injection was the only registered agent
    # with NO deterministic dispatch rule — it only ever ran via the evidence
    # router's focus list. Coarse markers in the URL/body make it dispatchable
    # without that path; the agent's own probes stay the source of truth.
    _llm_haystack = f"{target.url} {(target.body or '')[:400]}".lower()
    if any(_m in _llm_haystack for _m in (
        "/chat/completions", "/completions", "/v1/messages",
        "chatmessages", "chat/messages", "openai", "anthropic", "llm/",
    )):
        candidate_types.add("llm_injection")

    # XML surfaces are XXE candidates (XML content-type or XML-shaped body). The
    # canary pass already carries an xxe payload — it was dead code until this rule
    # existed, because nothing ever added "xxe" to the candidates (the agent
    # re-gates on the same shape itself, so a coarse rule is safe).
    _ct_lower = (target.headers or {}).get("content-type", "").lower()
    _body_head = (target.body or "")[:200].lstrip().lower()
    _xml_shaped = _body_head.startswith(("<?xml", "<!doctype")) or (
        _body_head.startswith("<") and ">" in _body_head)
    if any(x in _ct_lower for x in ("application/xml", "text/xml", "application/soap+xml")) \
            or _xml_shaped:
        candidate_types.add("xxe")

    # GraphQL endpoints (or any request carrying GraphQL-variable params) are
    # candidates for the dedicated GraphQL IDOR agent — it hard-requires
    # body_graphql-located ID-shaped params and bails otherwise.
    if is_graphql or any(p.get("location") == "body_graphql" for p in (target.params or [])):
        candidate_types.add("graphql_idor")
        # graphql_abuse (4-A): introspection/alias/batching/GET-depth probes own
        # exactly the half the IDOR agent excludes.
        candidate_types.add("graphql_abuse")

    # Cross-session IDOR needs TWO named sessions to replay between — the agent
    # hard-gates on the same prerequisite; adding it when the prerequisite exists
    # lights up the cross-tenant coverage dimension deterministically.
    _sessions = getattr(target, "named_sessions", None) or []
    if len(_sessions) >= 2 and _sessions_distinct(_sessions):
        candidate_types.add("cross_session_idor")
        # bfla (4-B): admin-looking surfaces replayed with the other session —
        # GET/HEAD only (the agent hard-gates; state-changing methods never sent).
        if _ADMIN_PATH_RE_BFLA.search(target.url):
            candidate_types.add("bfla")
        # authz_ladder (5-B-3): the role-ladder sweep — needs >=2 sessions on
        # DISTINCT roles so a low → high rung actually exists; the agent
        # hard-gates on the same prerequisite and never sends state-changing
        # methods.
        _ladder_sessions = getattr(target, "named_sessions", None) or []
        if len({
            (getattr(s, "role", "") or "").lower()
            for s in _ladder_sessions if getattr(s, "role", "")
        }) >= 2:
            candidate_types.add("authz_ladder")
    # bfla version-downgrade half: /vN/ URLs answer with the SAME credentials
    if _VERSION_RE_BFLA.match(target.url):
        candidate_types.add("bfla")

    # GET endpoints are candidates for cache poisoning — an unkeyed request
    # header reflected into a cacheable response. Header-based, no param canary;
    # the agent itself bails fast if the response is not cacheable.
    if target.method == "GET":
        candidate_types.add("cache_poisoning")
        # Blazor: the agent probes base-URL assets and bails fast when the app is not Blazor.
        candidate_types.add("blazor")
        # Discovery tries CRLF injection in each query parameter. Without one, only its
        # TRACE/TRACK check is left, and that is decided for the whole host.
        has_query = any(p.get("location") == "query" for p in (target.params or []))
        (candidate_types if has_query else common_types).add("discovery")
        # Opens a browser only when a page script reads a global that HTML can replace.
        if "text/html" in {k.lower(): v for k, v in (target.headers or {}).items()}.get("accept", ""):
            candidate_types.add("dom_clobbering")

    # MFA/OTP verification endpoints — dedicated agent for rate-limit and bypass tests
    if _is_mfa_endpoint(target.url):
        candidate_types.add("mfa_bypass")

    # A request that carries a password, code or signature: is it compared by type?
    from dast.agents.type_juggling_agent import secret_params
    if secret_params(target):
        candidate_types.add("type_juggling")

    # Always include secrets scanning — passive, low noise
    candidate_types.add("sensitive_data")

    # DNS aliases that nobody holds: each host is looked at once per run, and only DNS is
    # asked unless the alias ends at a known provider.
    candidate_types.add("subdomain_takeover")

    # CORS validation (4-A) — one crafted-Origin probe per endpoint; the agent
    # returns after the first probe unless an attacker origin is reflected.
    candidate_types.add("cors")

    # Rate-limit trust confusion (4-A) — 2 XFF probes + path variants, low noise.
    candidate_types.add("rate_limit_trust")

    # Deserialization sink (4-B): state-changing requests with serialized-shape
    # signals (magic bytes, content types, param names). The agent self-gates
    # further and never re-sends captured bodies.
    if (target.method or "").upper() in ("POST", "PUT", "PATCH"):
        _body_head = (target.body or b"")[:4]
        _ct_lower = (target.headers or {}).get("content-type", "").lower()
        if (_body_head == b"\xac\xed\x00\x05"
                or "serial" in _ct_lower or "octet-stream" in _ct_lower
                or any(_p.get("name") and _re.search(
                    r"data|state|viewstate|payload|serial|session|blob|object",
                    _p["name"], _re.IGNORECASE)
                    for _p in (target.params or []))):
            candidate_types.add("deserialization")

    # HPP (4-A) — only when a security-relevant parameter name is present
    # (role/admin/priv/level/debug…); the agent self-gates further.
    import re as _hpp_re
    if any(_hpp_re.search(r"role|admin|priv|is_|level|debug|user_type|access",
                          p.get("name", "")) for p in (target.params or [])):
        candidate_types.add("hpp")

    # Auth bypass for any authenticated endpoint
    auth_headers = {k.lower() for k in (target.headers or {})}

    # Cache deception (4-A): GET + authenticated — the agent self-gates on the
    # authed-vs-anonymous marker diff, so a coarse rule is safe.
    if auth_headers & {"cookie", "authorization"}:
        candidate_types.add("cache_deception")
    if "authorization" in auth_headers or "cookie" in auth_headers:
        candidate_types.add("auth_bypass")

    # Filter by host intelligence
    result = []
    _retest = getattr(host_intel, "allow_suppressed_retest", None) if host_intel else None
    from urllib.parse import urlparse as _up
    _path = _up(target.url).path or "/"
    for at in sorted(candidate_types | common_types):
        waf_blocked = waf_blocks.get(at, 0) >= _WAF_BLOCK_DISABLE_THRESHOLD and at not in effective
        if waf_blocked:
            why_not = f"a firewall blocked it {waf_blocks[at]} times on this host"
        else:
            missed_on = (getattr(host_intel, "ineffective_paths", None) or {}).get(at, ())
            misses = len(set(missed_on) - {_path})
            why_not = f"no signal on {misses} other path{'' if misses == 1 else 's'} of this host"
        if at in ineffective and at not in effective:
            # Param-scoped: a param this type never saw on the host is a new
            # test, not a repeat of the failures that suppressed it.
            _untested = getattr(host_intel, "has_untested_params", None)
            if callable(_untested) and _untested(
                    at, [p.get("name", "") for p in (target.params or [])
                         if p.get("location") not in ("header", "cookie")]):
                result.append(at)
                continue
            if at in ENDPOINT_LOCAL_CLASSES and at in candidate_types and not waf_blocked:
                notes.behind.add(at)
                result.append(at)
                continue
            # Consistently failed, no new signal — skip, unless the periodic
            # re-test is due (a suppressed type can never clear itself otherwise).
            if callable(_retest) and _retest(at, _path):
                logger.info("Re-testing suppressed attack type %s on %s", at, _path)
                result.append(at)
            else:
                notes.not_tested[at] = why_not
            continue
        if waf_blocked:
            notes.not_tested[at] = why_not
            continue  # WAF blocks everything for this type — escalated in _run_inner
        result.append(at)

    # Sort: deterministic types first (faster, no LLM needed), contextual last
    result.sort(key=lambda t: (t in _CONTEXTUAL_TYPES, t))
    return result


def _shorter_target(
    target: "CheckTarget",
    host_intel: object,
    attack_type: str,
    *,
    host_scoped_header_fuzz: bool = False,
    secondary_only: bool = False,
) -> "CheckTarget":
    """``target`` without the headers and cookies that ``attack_type`` already tried on this
    host. When ``secondary_only`` is True (primary params were ruled out by Stage 0 funnel,
    but a new header/cookie on this host still needs its one-time sweep), keep only the
    untested secondary params."""
    tried = set((getattr(host_intel, "ineffective_params", None) or {}).get(attack_type, ()))
    if host_scoped_header_fuzz:
        tried |= set((getattr(host_intel, "tested_secondary_params", None) or {}).get(attack_type, ()))
    kept_params = []
    for p in (target.params or []):
        is_sec = p.get("location") in ("header", "cookie")
        if is_sec:
            if str(p.get("name", "")).lower() not in tried:
                kept_params.append(p)
        elif not secondary_only:
            kept_params.append(p)
    return replace(target, params=kept_params)


class Coordinator:
    _registry: Dict[str, Type[VulnAgent]] = {}

    @classmethod
    def register(cls, agent_class: Type[VulnAgent]) -> None:
        cls._registry[agent_class.attack_type] = agent_class
        logger.debug("Agent registered", attack_type=agent_class.attack_type, name=agent_class.name)

    @classmethod
    def registered_types(cls) -> List[str]:
        return list(cls._registry.keys())

    @classmethod
    def _instantiate_agent(cls, attack_type: str, target: "CheckTarget") -> "VulnAgent":
        """Build an agent, injecting the scan's proxy port where the agent needs it.

        Agents that drive a browser through the MITM proxy (XSS confirmation)
        declare ``accepts_proxy_port``. Passing the live listener's port is what
        makes browser confirmation work on a non-default ``--proxy-port``;
        otherwise Playwright dials :8080 and every confirmation fails with
        ERR_PROXY_CONNECTION_FAILED.
        """
        agent_class = cls._registry[attack_type]
        if getattr(agent_class, "accepts_proxy_port", False):
            port = int(getattr(target, "proxy_port", 8080) or 8080)
            return agent_class(proxy_port=port)
        return agent_class()

    # Ceiling used only when budget_seconds is not passed in and the caller gives
    # no budget_ceiling (the operator's "Scan Budget per Endpoint" setting).
    # The actual per-scan budget is computed adaptively by _adaptive_budget().
    SCAN_BUDGET_SECONDS: float = 300.0

    # A local model (Ollama/LM Studio on one machine) answers each LLM call in
    # seconds-to-tens-of-seconds and serves calls one at a time, so the adaptive
    # budgets tuned for cloud latency expire before the agents send their real
    # payloads (observed: 19 LLM calls across a whole Juice Shop bench run).
    LOCAL_BUDGET_MULTIPLIER: float = 4.0

    @classmethod
    def _adaptive_budget(
        cls,
        target: "CheckTarget",
        host_intel: Optional[object],
    ) -> float:
        """
        Compute a context-aware scan budget in seconds.

        Rules (applied in order, most restrictive wins):
        - Host has many confirmed vulns already → 60s (we know it's vulnerable, find fast)
        - Attack types all previously ineffective on this host → 45s (low confidence)
        - Many params (>10) with no prior findings → 60s per 5-param block, cap 180s
        - Normal endpoint (≤10 params) → 90s base
        - Simple GET with ≤3 params and no prior findings → 45s
        - Endpoint has confirmed prior finding → 180s (rich target, explore fully)
        """
        num_params = len(target.params or [])
        effective = getattr(host_intel, "effective_attack_types", set()) if host_intel else set()
        ineffective = getattr(host_intel, "ineffective_attack_types", set()) if host_intel else set()
        confirmed_vulns = getattr(host_intel, "confirmed_vulns", {}) if host_intel else {}

        # Rich target — AI has already confirmed something here
        if effective:
            return 180.0

        # Host has confirmed vulns on this path — scan deeply
        if confirmed_vulns:
            return 180.0

        # Host-level learning says the attack types tried so far were ineffective
        # ON OTHER ENDPOINTS of this host. Deprioritize, but do NOT starve: a type
        # is marked ineffective for the whole host as soon as it finds nothing on
        # any one endpoint, yet the ONE endpoint that IS vulnerable to that type
        # then inherits the penalty. This bites blind/time-based classes hardest —
        # they emit no signal anywhere except their own vulnerable endpoint, so
        # they are always "ineffective" host-wide, and the old 45s starved the
        # exact scan that needed the most time (several ~5s SLEEP probes, run late
        # after planning, under concurrent-scan contention). Observed on DVWA
        # /exec/: cmdi marked ineffective from earlier endpoints, /exec/ capped at
        # 45s, the agent started ~30s in and timed out before confirming a real
        # command injection. Keep it below the normal 150s ceiling as a mild
        # deprioritization, but high enough for a contended time-based sweep.
        all_types_ineffective = ineffective and not effective
        if all_types_ineffective:
            return 120.0

        # Scale with param count, capped
        if num_params > 10:
            return min(60.0 * ((num_params // 5) + 1), 180.0)

        # Simple GET with few params and no prior intel → quicker pass, but still
        # enough for the selected agents plus LLM validation to actually finish.
        # This budget is a CEILING, not a floor: an endpoint with nothing to find
        # returns as soon as its agents finish (a few seconds), so raising it does
        # not slow clean scans — it only gives more time to endpoints that are slow
        # to CONFIRM, which are precisely the injectable ones. 45s then 75s were
        # both too tight: time-based blind SQLi / command injection needs several
        # ~5s SLEEP probes that run after the deterministic checks and, under the
        # contention of several endpoints scanning at once, could not complete
        # before the budget expired — so a genuinely-injectable endpoint was
        # forfeited to timeout and reported "safe" (observed on DVWA sqli_blind).
        if target.method == "GET" and num_params <= 3 and not effective:
            return 150.0

        return 150.0

    @classmethod
    def _effective_budget(
        cls,
        target: "CheckTarget",
        host_intel: Optional[object],
        budget_ceiling: Optional[float] = None,
    ) -> float:
        """Adaptive budget, stretched for a local model, capped by the ceiling.

        ``budget_ceiling`` is the operator's "Scan Budget per Endpoint" setting;
        without it the class-level SCAN_BUDGET_SECONDS applies.
        """
        from dast.ai import bedrock_client

        adaptive_budget = cls._adaptive_budget(target, host_intel)
        if bedrock_client.is_local_provider():
            adaptive_budget *= cls.LOCAL_BUDGET_MULTIPLIER
        return min(adaptive_budget, budget_ceiling or cls.SCAN_BUDGET_SECONDS)

    @classmethod
    async def run(
        cls,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        collaborator: Optional["CollaboratorService"] = None,
        use_llm_planner: bool = True,
        model_id: Optional[str] = None,
        confidence_threshold: float = 0.5,
        session_intelligence: Optional[object] = None,
        budget_seconds: Optional[float] = None,
        probe_diff: bool = False,
        budget_ceiling: Optional[float] = None,
        replan: bool = False,
        return_outcome: bool = False,
        use_llm_validator: bool = True,
        agentless_funnel: bool = False,
        host_scoped_header_fuzz: bool = False,
    ) -> "Union[List[AgentFinding], ScanOutcome]":
        # return_outcome=False keeps the historical List[AgentFinding] contract (every existing
        # caller + test); True returns a structured ScanOutcome for the copilot-as-coordinator.
        if not cls._registry:
            return ScanOutcome(blockers=["no_registry"]) if return_outcome else []

        # Compute adaptive budget unless caller explicitly set one
        if budget_seconds is None:
            from urllib.parse import urlparse as _up0
            _h0 = _up0(target.url).netloc
            _host_intel0 = None
            if session_intelligence is not None:
                try:
                    _host_intel0 = session_intelligence.get(_h0)
                except Exception as exc:
                    logger.debug("failed to read session intelligence for budget", host=_h0, error=str(exc))
            effective_budget = cls._effective_budget(target, _host_intel0, budget_ceiling)
        else:
            effective_budget = budget_seconds

        # Shared collector so findings already CONFIRMED before the deadline
        # survive a timeout instead of being thrown away. _run_inner extends this
        # the moment validation finalises the confirmed set; on timeout we return
        # whatever was confirmed rather than an empty list (which had marked a
        # genuinely-vulnerable endpoint "safe").
        collected: List[AgentFinding] = []
        sink = _OutcomeSink()
        extra_inner_kw = {}
        if agentless_funnel:
            extra_inner_kw["agentless_funnel"] = True
        if host_scoped_header_fuzz:
            extra_inner_kw["host_scoped_header_fuzz"] = True
        try:
            findings = await asyncio.wait_for(
                cls._run_inner(
                    target, client, collaborator, use_llm_planner,
                    model_id, confidence_threshold, session_intelligence,
                    probe_diff, collected, replan, sink,
                    use_llm_validator=use_llm_validator,
                    **extra_inner_kw,
                ),
                timeout=effective_budget,
            )
            return cls._freeze_outcome(findings, sink) if return_outcome else findings
        except asyncio.TimeoutError:
            from dast.proxy.plugin_manager import log_event as _le
            kept = len(collected)
            _le(
                "coordinator", "warn",
                f"Scan budget exceeded ({effective_budget:.0f}s) — "
                f"kept {kept} confirmed finding(s) validated before the deadline",
                url=target.url, source="agent",
            )
            logger.warning("Coordinator scan timed out", url=target.url,
                           budget_s=effective_budget, kept_findings=kept)
            if "budget_timeout" not in sink.blockers:
                sink.blockers.append("budget_timeout")
            kept_findings = list(collected)
            return cls._freeze_outcome(kept_findings, sink) if return_outcome else kept_findings

    @staticmethod
    def _freeze_outcome(findings: List[AgentFinding], sink: "_OutcomeSink") -> "ScanOutcome":
        """Snapshot the mutable sink into an immutable ScanOutcome result."""
        return ScanOutcome(
            findings=findings,
            observations=list(sink.observations),
            agents_ran=list(sink.agents_ran),
            suggested_followups=list(sink.suggested_followups),
            blockers=list(sink.blockers),
            needs=list(sink.needs),
            agent_runs=list(sink.agent_runs),
            not_tested=dict(sink.not_tested),
        )

    @classmethod
    def _record_coverage(cls, target: "CheckTarget", agents: List["VulnAgent"],
                         agent_raw: Dict[str, List[AgentFinding]]) -> None:
        """Write one coverage-ledger entry per dispatched attack_type (3-H).

        Machine-observed mapping (see dast/coverage/ledger.py): raw findings →
        ``reported`` with the titles as evidence; an agent's own waf/rate-limit/
        structural observations → ``needs_follow_up`` with the blocker as the
        reason; a clean run → ``no_issue_found`` with probe-count evidence. The
        ledger is what later makes "ran and found nothing" readable as EXAMINED
        instead of silently implying clean."""
        from urllib.parse import urlparse as _up
        _host = coverage_ledger.host_key(target.url)
        _path = _up(target.url).path or "/"
        _operation = _extract_operation(target)
        for agent in agents:
            titles = [f.title for f in (agent_raw.get(agent.attack_type) or [])
                      if getattr(f, "title", "")]
            obs = list(getattr(agent, "observations", []) or [])
            probes_sent = int(getattr(agent, "probe_count", 0) or 0)
            # A self-gated agent sent nothing and observed nothing: it did not
            # examine its class on this endpoint, so recording "no_issue_found"
            # would overstate coverage. Leave the ledger entry absent.
            unsent = str(getattr(agent, "unsent_summary", "") or "")
            if not titles and not obs and probes_sent == 0 and not unsent:
                continue
            blockers = [f"{o.kind}: {str(getattr(o, 'signal', '') or '')[:80]}"
                        for o in obs
                        if getattr(o, "kind", "") in ("waf_block", "rate_limit",
                                                      "structural_error")]
            if unsent:
                blockers.insert(0, unsent)
            try:
                coverage_ledger.record_scan_outcome(
                    target.method, _host, _path, _operation, agent.attack_type,
                    findings=titles, probe_count=max(len(obs), probes_sent),
                    blockers=blockers)
            except Exception as exc:  # one bad entry never skips the others
                logger.warning("Coverage entry skipped", url=target.url,
                               attack_type=agent.attack_type, error=str(exc))

    @classmethod
    async def _run_inner(
        cls,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        collaborator: Optional["CollaboratorService"] = None,
        use_llm_planner: bool = True,
        model_id: Optional[str] = None,
        confidence_threshold: float = 0.5,
        session_intelligence: Optional[object] = None,
        probe_diff: bool = False,
        collected: Optional[List[AgentFinding]] = None,
        replan: bool = False,
        outcome_sink: Optional["_OutcomeSink"] = None,
        use_llm_validator: bool = True,
        agentless_funnel: bool = False,
        host_scoped_header_fuzz: bool = False,
    ) -> List[AgentFinding]:
        from urllib.parse import urlparse as _urlparse
        _parsed_url = _urlparse(target.url)
        _host = _parsed_url.netloc
        _path = _parsed_url.path

        def _sink_blocker(code: str) -> None:
            if outcome_sink is not None and code not in outcome_sink.blockers:
                outcome_sink.blockers.append(code)

        # Extract operation label for per-operation intelligence scoping
        _operation = _extract_operation(target)

        # Read session intelligence for this host — gives the planner context
        # about what has already been found/blocked/failed in this session.
        host_intel = None
        intel_hint = ""
        if session_intelligence is not None:
            try:
                host_intel = session_intelligence.get(_host)
                intel_hint = host_intel.to_planner_hint(_path, target.params)
            except Exception as exc:
                logger.debug("failed to build planner hint from session intelligence", host=_host, error=str(exc))

        # Early abort: auth/SSO/OIDC endpoint — path-based detection.
        # These endpoints process cryptographic tokens (SAML assertions, OIDC codes,
        # session cookies) that are validated before any business logic runs.
        # Injecting SQL/LFI/XSS payloads into them produces only 302/400 noise.
        # The application's own user and password form is the exception: see sign_in.py.
        _sign_in = _is_auth_endpoint(target.url) and not target.sign_in_part
        if _sign_in and (target.test_sign_in or target.only_attack_types):
            from dast.ai.sign_in import parts as _sign_in_parts
            _parts = _sign_in_parts(target, target.only_attack_types)
            _found: List[AgentFinding] = []
            for _part in _parts:
                _found += await cls._run_inner(
                    _part, client, collaborator, use_llm_planner=use_llm_planner, model_id=model_id,
                    confidence_threshold=confidence_threshold, session_intelligence=session_intelligence,
                    collected=collected, outcome_sink=outcome_sink, use_llm_validator=use_llm_validator,
                    agentless_funnel=agentless_funnel, host_scoped_header_fuzz=host_scoped_header_fuzz)
            if _parts:
                return _found
        if _sign_in:
            _log_reason = "Skipping scan — auth/SSO endpoint detected by path"
            from dast.ai.sign_in import parts as _sign_in_parts
            if _sign_in_parts(target):
                _log_reason = ("Sign-in form NOT tested. To test its user name for injection, turn on "
                               "'Test sign-in forms' in the scan settings")
            from dast.proxy.plugin_manager import log_event as _le_auth
            _le_auth("coordinator", "info", _log_reason, url=target.url, source="agent")
            logger.debug("Coordinator early abort: auth endpoint by path", url=target.url)
            _sink_blocker("auth_endpoint")
            _activity_log.appendleft({
                "ts": time.time(),
                "method": target.method,
                "url": target.url,
                "params": [p["name"] for p in target.params[:10]],
                "operation": _operation,
                "agents_selected": [],
                "plan_reason": _log_reason,
                "outcomes": [],
            })
            return []

        # Early abort: if every injectable parameter is an auth/OIDC token
        # (nonce, code, state, id_token, etc.) there is nothing useful to probe.
        # These values are validated cryptographically — SQL/LFI/XSS injection
        # into them will always be rejected before any business logic runs.
        if _params_are_all_auth_tokens(target):
            _log_reason = f"Skipping scan — all parameters are auth/OIDC tokens ({', '.join(p['name'] for p in target.params[:5])})"
            from dast.proxy.plugin_manager import log_event as _le0
            _le0("coordinator", "info", _log_reason, url=target.url, source="agent")
            logger.debug("Coordinator early abort: auth-token params only", url=target.url)
            _sink_blocker("all_auth_tokens")
            _activity_log.appendleft({
                "ts": time.time(),
                "method": target.method,
                "url": target.url,
                "params": [p["name"] for p in target.params[:10]],
                "operation": _operation,
                "agents_selected": [],
                "plan_reason": _log_reason,
                "outcomes": [],
            })
            return []

        # ── Pre-probe canary pass ─────────────────────────────────────────────
        # Deterministically select candidate attack types from param values.
        # Then send one cheap canary payload per (attack_type, param) pair.
        # The LLM planner sees which types got a signal and selects full agents
        # ONLY for those — so no agent runs on an endpoint unless there is
        # evidence it may be injectable.
        plan_reason = ""

        # Deterministic candidate selection — never calls LLM
        selection = SelectionNotes()
        candidate_types = _select_attack_types_for_params(
            target, host_intel, selection, host_scoped_header_fuzz=host_scoped_header_fuzz
        )

        # Escalate WAF-disabled attack types to the Exploration Copilot instead of
        # silently dropping them. If the dashboard has wired an escalation sink,
        # hand each blocked type to the conversational agent (deduped per
        # host+attack_type inside the sink) so it can attempt a bypass or flag
        # that a human is needed. Best-effort — never fail the scan on this.
        if session_intelligence is not None:
            escalation_sink = getattr(session_intelligence, "escalation_sink", None)
            if escalation_sink is not None:
                try:
                    for blocked_type in _waf_suppressed_attack_types(host_intel):
                        escalation_sink(_host, blocked_type, host_intel)
                except Exception as exc:
                    logger.warning("block escalation failed",
                                   host=_host, error=str(exc))

        # Targeted dispatch: a caller (the copilot acting as coordinator) may RESTRICT the scan
        # to an exact agent set, bypassing the LLM planner. Unknown/unregistered types are
        # filtered out here; if the caller passed types but NONE are registered, `restrict` is
        # empty and we fall through to the normal planner — never run zero agents by accident.
        restrict = [t for t in (getattr(target, "only_attack_types", None) or [])
                    if t in cls._registry]

        # Signal probes only pay off when a planner reads them. Without the LLM
        # planner every candidate type is dispatched anyway (signals merely
        # reorder them), and targeted dispatch ignores them outright — so the
        # echo/boolean/blind canaries there are pure pre-dispatch latency that
        # eats the per-endpoint budget before a single agent starts. On a
        # slow endpoint whose session serialises requests (DVWA /exec/ runs a
        # ~3s ping per request) that was ~75s of the 150s ceiling, and agents
        # that needed it were cut off. The baseline fetch stays: an interpreter
        # error already in the original response still PROMOTES classes into
        # candidate_types, which does change dispatch.
        canary_signals_matter = use_llm_planner and not restrict

        # Run canary probes in parallel for all (attack_type, param) combos
        # that have a canary payload defined.  Collect signal map.
        signal_map: Dict[str, List[str]] = {}   # attack_type → param names with signal
        baseline_error_types: List[str] = []
        # Attack types that actually received at least one canary request. Only
        # these (plus the dispatched agents) count as "attempted" for coverage:
        # a candidate type whose canary was skipped was never exercised.
        canary_probed_types: set = set()
        if candidate_types and (target.params or []):
            canary_combos = _build_canary_combos(candidate_types, target.params)
            if canary_combos:
                canary_baseline_text = await cls._fetch_canary_baseline(client, target)
                # A database/template error already present in the ORIGINAL
                # response is the strongest possible injection hint: the page
                # is talking to an interpreter right now. It is deliberately
                # NOT a finding (the error is not ours), but it must reach the
                # planner as a dispatch signal (and promote the class into
                # candidate_types even when a param-name heuristic like `name`
                # or `template` did not list it) — the old canary gate treated
                # "pattern present in baseline" as "no signal" and let the
                # planner skip the injection agents on exactly the endpoint
                # most likely to be injectable. Confirmation stays protected by
                # the agents' baseline attribution.
                baseline_error_types = [
                    at for at in ("sqli", "ssti", "nosql", "xxe")
                    if (pattern := _BASELINE_ERROR_PATTERNS.get(at)) is not None
                    and canary_baseline_text
                    and pattern.search(canary_baseline_text)
                ]
                for at in baseline_error_types:
                    if at not in candidate_types:
                        candidate_types.append(at)
                if canary_signals_matter:
                    canary_tasks = [
                        _run_canary_probe(client, target, param, at, canary_baseline_text)
                        for param, at in canary_combos
                    ]
                    canary_results = await asyncio.gather(*canary_tasks, return_exceptions=True)
                    canary_probed_types.update(at for _, at in canary_combos)
                    for (param, at), hit in zip(canary_combos, canary_results):
                        if hit is True:
                            signal_map.setdefault(at, []).append(param.get("name", ""))

        # ── Boolean SQLi canary ──────────────────────────────────────────────
        # The quote canary only fires on an echoed database error; a
        # boolean-blind endpoint (Juice Shop's JSON search) never echoes one.
        # One cheap differential pass on the first param gives the planner a
        # real signal instead of "sqli: no signal" for the most common blind
        # SQLi shape. The agent still proves the finding.
        if canary_signals_matter and "sqli" in candidate_types and "sqli" not in signal_map:
            _bool_param = next(
                (p for p in (target.params or [])
                 if p.get("name", "").lower() not in _AUTH_TOKEN_PARAMS),
                None,
            )
            if _bool_param is not None:
                canary_probed_types.add("sqli")
            if _bool_param is not None and await _run_boolean_sqli_canary(
                    client, target, _bool_param):
                signal_map.setdefault("sqli", []).append(_bool_param.get("name", ""))
                logger.info("Boolean SQLi canary signal",
                            parameter=_bool_param.get("name"))

        # ── Blind canaries: a signal path for classes the echo canary cannot see ──
        # A blind vuln (SQLi/CMDi time-based, SSRF/XXE out-of-band) produces NO
        # in-band echo, so with echo canaries alone the gate excluded these classes
        # from no-LLM dispatch on every endpoint. Run capped blind probes only for
        # types that got NO echo signal, and fold hits into signal_map like echoes.
        if canary_signals_matter and candidate_types and (target.params or []):
            _blind_candidates = [at for at in ("sqli", "cmdi", "ssrf", "xxe")
                                 if at in candidate_types and at not in signal_map]
            if _blind_candidates:
                _blind_probeable = [p for p in (target.params or [])
                                    if p.get("name", "").lower() not in _AUTH_TOKEN_PARAMS]
                blind_combos = []
                for at in _blind_candidates:
                    for param in _blind_probeable[:_BLIND_CANARY_MAX_PARAMS]:
                        if at in ("ssrf", "xxe") and collaborator is None:
                            break  # OOB probes need a live collaborator
                        blind_combos.append((param, at))
                if blind_combos:
                    blind_results = await asyncio.gather(
                        *(_run_blind_canary_probe(client, target, param, at, collaborator)
                          for param, at in blind_combos),
                        return_exceptions=True,
                    )
                    canary_probed_types.update(at for _, at in blind_combos)
                    for (param, at), hit in zip(blind_combos, blind_results):
                        if hit is True:
                            signal_map.setdefault(at, []).append(param.get("name", ""))
                            logger.info("Blind canary signal", attack_type=at,
                                        parameter=param.get("name"))

        # Fold baseline interpreter errors into signal_map BEFORE formatting
        # canary_summary so the summary never contradicts itself ("no signal"
        # followed by "baseline already contains error"). Dispatch hint only —
        # never a finding by itself.
        if baseline_error_types:
            for at in baseline_error_types:
                if "(baseline error)" not in signal_map.setdefault(at, []):
                    signal_map[at].append("(baseline error)")
            logger.info("Baseline response carries an interpreter error — treating as "
                        "injection dispatch signal", url=target.url,
                        attack_types=baseline_error_types)

        # Always include non-injectable types (no canary) — they're always worth running
        # if the param classification says they're relevant.
        no_canary_types = [t for t in candidate_types if t not in _CANARY_PAYLOADS]

        # Build signal summary for the LLM planner prompt
        signal_lines: List[str] = []
        for at in sorted(signal_map):
            params_hit = ", ".join(signal_map[at])
            signal_lines.append(f"  {at}: SIGNAL on param(s) [{params_hit}]")
        for at in candidate_types:
            if at not in signal_map and at in _CANARY_PAYLOADS:
                signal_lines.append(f"  {at}: no signal" if canary_signals_matter
                                    else f"  {at}: not probed (dispatched without canary gate)")
        for at in no_canary_types:
            signal_lines.append(f"  {at}: (no canary — always run if relevant)")
        canary_summary = "\n".join(signal_lines) if signal_lines else "(no canary probes sent)"

        if baseline_error_types:
            canary_summary += (
                "\n\nThe ORIGINAL response already contains "
                f"{', '.join(baseline_error_types)} error signature(s): the "
                "endpoint is probably injectable. Agents must attribute the "
                "error to their own probe — a baseline error alone is not a finding."
            )

        # ── Probe-diff pass (opt-in) ──────────────────────────────────────────
        # Deeper than the single-payload canary: send break/repair PAIRS per
        # param and diff the responses, then let the LLM read the transformation
        # signature to name the injection class + context. Feeds the planner a
        # high-prior targeting hint. Degrades to a no-op on any failure.
        if probe_diff and (target.params or []):
            probe_summary = await cls._run_probe_diff_pass(
                target, client, model_id, signal_map, use_llm_planner=use_llm_planner
            )
            if probe_summary:
                canary_summary += "\n\nProbe-diff transformation analysis:\n" + probe_summary

        if signal_map:
            _log_signal = ", ".join(f"{at}:{','.join(params)}" for at, params in signal_map.items())
            from dast.proxy.plugin_manager import log_event as _le_canary
            _le_canary(
                "coordinator", "info",
                f"Canary signals: {_log_signal} — escalating to full agents",
                url=target.url, source="agent",
            )

        from dast.proxy.plugin_manager import log_event as _log_event

        # Baseline check: send the original request BEFORE planning.
        # This serves two purposes:
        # 1. Abort early if the endpoint is structurally broken (wrong schema, 404, etc.)
        # 2. Feed the real response to the LLM planner so it reasons about
        #    what the endpoint actually does, not just what its URL suggests.
        # Short-circuit: if session intel already recorded a structural error for
        # this exact path, skip the network round-trip entirely.
        if host_intel is not None:
            prev_error = host_intel.has_structural_error_for(_path, _operation)
            if prev_error:
                _log_event(
                    "coordinator", "warn",
                    f"Skipping scan — structural error already known for [{_operation or _path}]: {prev_error}",
                    url=target.url, source="agent",
                )
                _sink_blocker("structural_error")
                return []

        baseline_response_summary = ""
        # Run the baseline for any request we might scan — not only injectable ones.
        # Even with no params/body to inject, the baseline's deterministic checks catch
        # an auth wall (401/403 -> run auth_bypass only + signal needs=auth-refresh) and
        # structural dead-ends (404/405). A no-param GET to a protected endpoint would
        # otherwise skip the baseline and let the non-injection agents (sensitive_data,
        # cache_poisoning, header probes) flood it blindly without recognizing the wall.
        # Cost is one request (the agents hit the endpoint anyway) and _baseline_check
        # still gates the LLM call behind should_ask_llm, so a clear 200/401 costs no tokens.
        _run_baseline = target.method in ("GET", "POST", "PUT", "PATCH", "DELETE")
        auth_wall = False
        if _run_baseline:
            from dast.ai.bedrock_client import get_fast_model as _get_fast
            baseline_abort, baseline_response_summary = await cls._baseline_check(
                target, client, model_id=model_id or _get_fast(), use_llm=use_llm_planner
            )
            if (target.sign_in_part and baseline_abort
                    and baseline_abort.startswith(_AUTH_WALL_REASON_PREFIX)):
                baseline_abort = None  # a sign-in captured with a wrong password is still a query
            if baseline_abort and baseline_abort.startswith(_AUTH_WALL_REASON_PREFIX):
                # An auth wall is not a structural error (it is session state and
                # must not blacklist the path), and it is exactly where header-based
                # auth bypass applies — so run that agent alone instead of aborting.
                auth_wall = True
                if outcome_sink is not None and "auth-refresh" not in outcome_sink.needs:
                    outcome_sink.needs.append("auth-refresh")
                _log_event(
                    "coordinator", "info",
                    f"Baseline hit an auth wall — running auth bypass only: "
                    f"{baseline_abort[len(_AUTH_WALL_REASON_PREFIX):].strip()}",
                    url=target.url, source="agent",
                )
                baseline_abort = None
            if baseline_abort:
                # Record structural error in session intelligence so future scans
                # on the same path don't repeat the same mistake
                if host_intel is not None and session_intelligence is not None:
                    try:
                        session_intelligence.record_scan_complete(
                            host=_host, path=_path,
                            attack_type="all", found=False,
                            operation=_operation,
                            structural_error=baseline_abort,
                        )
                    except Exception as exc:
                        logger.warning("failed to record baseline structural error in session intelligence", host=_host, path=_path, error=str(exc))
                _log_event(
                    "coordinator", "warn",
                    f"Baseline check failed — aborting scan: {baseline_abort}",
                    url=target.url, source="agent",
                )
                logger.warning(
                    "Coordinator aborting: baseline structural error",
                    url=target.url, reason=baseline_abort,
                )
                _sink_blocker("baseline_structural")
                _activity_log.appendleft({
                    "ts": time.time(),
                    "method": target.method,
                    "url": target.url,
                    "params": [p["name"] for p in target.params[:10]],
                    "operation": _operation,
                    "agents_selected": [],
                    "plan_reason": f"Aborted: {baseline_abort}",
                    "outcomes": [],
                })
                return []

        # ── LLM planner: select which agents to run ───────────────────────
        # The planner now receives the baseline response so it can reason about
        # what the endpoint actually does, not just its URL structure.
        mine_params = False
        # Coverage feed (3-H): what prior scans of THIS endpoint examined /
        # left open, so a replan or rescan doesn't repeat covered classes and
        # prefers the unrecorded ones (a human tester doesn't re-run sqli on an
        # endpoint they just cleared). Empty ledger → empty summary → the
        # prompt section is absent entirely.
        coverage_summary = ""
        try:
            from urllib.parse import urlparse as _cov_up
            _cov_gap_lines = coverage_ledger.planner_gap_lines(
                target.method, _cov_up(target.url).path or "/",
                _extract_operation(target), candidate_classes=candidate_types,
                host=coverage_ledger.host_key(target.url))
            if _cov_gap_lines:
                coverage_summary = "\n".join(
                    "- " + (wrap_untrusted(line, "coverage_gap", 200) or line)
                    for line in _cov_gap_lines)
        except Exception as exc:  # pragma: no cover - bookkeeping must not gate planning
            logger.warning("Coverage summary build failed", url=target.url, error=str(exc))
            coverage_summary = ""
        # Stage 0 deterministic syntactic probe-diff funnel for Agentless / no-LLM scans.
        # Prunes ONLY inert syntactic classes on primary params while preserving a one-time
        # host-scoped sweep of any untested header/cookie surface.
        funnel_pruned: Set[str] = set()
        secondary_only_types: Set[str] = set()
        if agentless_funnel and not use_llm_planner and not restrict and not auth_wall and candidate_types:
            from dast.agents.probe_diff import run_agentless_funnel

            async def _blind_time_check(p: dict, at: str) -> bool:
                return await _run_blind_canary_probe(client, target, p, at, collaborator)

            funnel_res = await run_agentless_funnel(
                client, target, candidate_types, blind_time_checker=_blind_time_check
            )
            canary_probed_types.update(funnel_res.probed_types)
            for at, pnames in funnel_res.signalled_params.items():
                for pn in pnames:
                    if pn not in signal_map.setdefault(at, []):
                        signal_map[at].append(pn)
            kept_set = set(funnel_res.kept_types)
            for at, reason in funnel_res.pruned_reasons.items():
                if host_scoped_header_fuzz and at in selection.untested_secondary:
                    # Primary param was inert, but an unswept header/cookie on this host
                    # still needs its one-time host sweep -> run against secondary params only.
                    secondary_only_types.add(at)
                    kept_set.add(at)
                else:
                    funnel_pruned.add(at)
                    selection.not_tested[at] = reason
            candidate_types = [at for at in candidate_types if at in kept_set]

        # `restrict` (targeted dispatch) was computed before the canary pass.
        _restricted = False
        if auth_wall:
            selected_types = ["auth_bypass"]
            plan_reason = "Baseline returned 401/403 — only auth bypass applies"
        elif restrict:
            selected_types = list(dict.fromkeys(restrict))  # exactly these, de-duped, order-kept
            plan_reason = f"Targeted dispatch (planner bypassed): {', '.join(selected_types)}"
            _restricted = True
            logger.info("coordinator: targeted dispatch", url=target.url, agents=selected_types)
        elif use_llm_planner:
            from dast.ai.bedrock_client import get_fast_model
            plan_model = model_id or get_fast_model()
            selected_types, plan_reason, mine_params = await cls._plan(
                target, model_id=plan_model, session_intel_hint=intel_hint,
                canary_summary=canary_summary, signal_attack_types=list(signal_map.keys()),
                candidate_types=candidate_types,
                baseline_response=baseline_response_summary,
                coverage_summary=coverage_summary,
            )
            explicitly_pruned = {
                t for t in (getattr(target, "planner_skip_agents", None) or [])
                if t not in signal_map
                and t not in (getattr(target, "focus_attack_types", None) or [])
            }
            if explicitly_pruned:
                for t in explicitly_pruned:
                    if t in candidate_types and t not in selected_types:
                        selection.not_tested.setdefault(
                            t, "ruled out by planner structural analysis"
                        )
                candidate_types = [t for t in candidate_types if t not in explicitly_pruned]
                selected_types = [t for t in selected_types if t not in explicitly_pruned]
        else:
            selected_types = _no_llm_fallback_types(signal_map.keys(), candidate_types)
            plan_reason = "No-LLM mode: full candidate dispatch (canary signals first)"

        # CSRF is a deterministic protocol property (anti-CSRF token presence,
        # SameSite, Origin/Referer enforcement), not a response-semantics judgment
        # the planner should gate — and the CsrfAgent self-gates hard (it only
        # confirms when every CSRF precondition holds), so it is inherently
        # low-false-positive. Guarantee it runs on any state-changing endpoint
        # rather than trusting the fast planner model to remember to select it:
        # otherwise a real tokenless state-changing request (e.g. DVWA /exec/) is
        # silently skipped. business_logic stays planner-gated — it genuinely
        # needs the LLM to judge whether the response computes extra state.
        # Targeted dispatch means EXACTLY the requested set — skip the CSRF force-add and the
        # additive focus union so "only these agents" is honored literally (the caller can
        # include "csrf" explicitly if it wants it).
        if not _restricted and "csrf" in candidate_types and "csrf" in cls._registry \
                and "csrf" not in selected_types:
            selected_types = [*selected_types, "csrf"]

        if not _restricted:
            selected_types = [*selected_types, *(
                t for t in _CANARY_CANNOT_RULE_OUT
                if t in candidate_types and t not in funnel_pruned
                and t in cls._registry and t not in selected_types)]

        # Caller-requested attack focus (e.g. run_scan recommended by the evidence
        # router for an LLM endpoint -> guarantee llm_injection runs). Additive, so
        # it never REDUCES the planner's selection — it only ensures the requested,
        # evidence-backed types are included.
        if not _restricted:
            focus = [t for t in (getattr(target, "focus_attack_types", None) or [])
                     if t in cls._registry and t not in selected_types]
            if focus:
                selected_types = [*selected_types, *focus]
                logger.info("coordinator: focus attack types added", url=target.url, focus=focus)

        # ── Automatic hidden-parameter mining (planner-decided) ───────────────
        # When the planner judges this endpoint likely to accept undocumented
        # parameters, mine them now. Discovered names become recon suggestions
        # (fresh attack surface) — no vuln is inferred from a name alone.
        # Deterministic, scope-gated, inert canary probes; degrades to a no-op.
        if mine_params:
            try:
                await cls._run_param_mining_pass(target, client)
            except Exception as exc:  # pragma: no cover - defensive
                logger.warning("Param-mining pass failed", url=target.url, error=str(exc))

        cls._populate_target_directives(target, signal_map)

        agents = [
            cls._instantiate_agent(t, target)
            for t in selected_types
            if t in cls._registry
        ]

        # A class left out is not a clean one: say so. With a targeted dispatch the caller chose.
        if outcome_sink is not None and not _restricted:
            running = {a.attack_type for a in agents}
            outcome_sink.not_tested.update({
                at: why for at, why in selection.not_tested.items()
                if at in cls._registry and at not in running})

        # Side-channel OUT for per-dimension coverage: record which attack types this
        # endpoint was actually EVALUATED for — canary-probed types (a probe is a test,
        # even with no signal) plus the dispatched agents. Candidates whose canary was
        # skipped (no LLM planner, targeted dispatch) or that have no canary and were not
        # dispatched received zero requests and must NOT be claimed as tested. The scan
        # worker persists this onto the ProxyEntry so the autonomous coverage gate can
        # tell e.g. "injection tested, access-control not" instead of a single bit.
        try:
            target.attempted_attack_types = sorted(
                canary_probed_types
                | {getattr(a, "attack_type", "") for a in agents if getattr(a, "attack_type", "")}
            )
        except Exception as exc:
            logger.debug("recording attempted attack types failed",
                         url=target.url, error=str(exc))

        if not agents:
            _activity_log.appendleft({
                "ts": time.time(),
                "method": target.method,
                "url": target.url,
                "params": [p["name"] for p in target.params[:10]],
                "operation": _extract_operation(target),
                "agents_selected": [],
                "plan_reason": plan_reason or "No matching agents for this endpoint",
                "outcomes": [],
            })
            _log_event(
                "coordinator", "info",
                f"No agents selected — {plan_reason or 'no matching agents'}",
                url=target.url, source="agent",
            )
            _sink_blocker("no_agents")
            return []

        agent_names = ", ".join(a.name for a in agents)
        canary_hit_count = sum(len(v) for v in signal_map.values()) if signal_map else 0
        mode_label = f"canary+AI ({canary_hit_count} signal(s))" if signal_map else "AI"
        _log_event(
            "coordinator", "info",
            f"[{mode_label}] Running {len(agents)} agent(s): {agent_names}",
            url=target.url, source="agent",
        )
        if plan_reason:
            _log_event(
                "coordinator", "info",
                f"Planner: {plan_reason}",
                url=target.url, source="agent",
            )
        logger.debug(
            "Coordinator running agents",
            url=target.url,
            agents=[a.name for a in agents],
        )

        # Attach host_intel so agents can read it without coordinator coupling
        if host_intel is not None:
            target.host_intel = host_intel

        # Run all selected agents in parallel, but process each agent's results
        # the moment it finishes rather than awaiting the whole batch. A slow
        # agent (e.g. time-based SQLi) must not force the faster agents' already
        # confirmed findings to be discarded when the scan budget expires
        # mid-run: each agent's findings are validated and published to the
        # shared collector as soon as that agent completes.
        # Per-agent cost telemetry: which agents spend the endpoint budget, and
        # which ones the budget cuts off, is otherwise invisible (proxy logs
        # carry no agent attribution).
        dispatch_started = time.monotonic()

        async def _run_and_tag(agent: VulnAgent) -> Tuple[VulnAgent, List[AgentFinding]]:
            behind = agent.attack_type in selection.behind
            first: frozenset = frozenset()
            if behind and agent.attack_type in _LAST_WHEN_BEHIND:
                first = frozenset(a.attack_type for a in agents) - _LAST_WHEN_BEHIND
            elif agent.attack_type not in _SHORT_AGENTS and (  # a short one would wait for itself
                    behind or agent.attack_type in _STARTS_AFTER_SHORT_AGENTS):
                first = _SHORT_AGENTS
            waited_for = [t for a, t in zip(agents, agent_tasks) if a.attack_type in first]
            if waited_for:
                await asyncio.wait(waited_for)
            sec_only = agent.attack_type in secondary_only_types
            should_shorten = (behind or host_scoped_header_fuzz or sec_only) and not _restricted
            tested = (
                _shorter_target(
                    target,
                    host_intel,
                    agent.attack_type,
                    host_scoped_header_fuzz=host_scoped_header_fuzz,
                    secondary_only=sec_only,
                )
                if should_shorten else target
            )
            tested_secondary_names = [
                str(p.get("name", "")).lower()
                for p in (tested.params or [])
                if p.get("location") in ("header", "cookie") and p.get("name")
            ]
            result = await agent.run_safe(tested, client, collaborator)
            setattr(agent, "_tested_secondary_names", tested_secondary_names)
            findings_out = result if isinstance(result, list) else []
            logger.info("Agent finished", url=target.url, agent=agent.attack_type,
                        elapsed_s=round(time.monotonic() - dispatch_started, 1),
                        probes=int(getattr(agent, "probe_count", 0) or 0),
                        findings=len(findings_out))
            unsent = str(getattr(agent, "unsent_summary", "") or "")
            if unsent:
                _log_event("coordinator", "warn", f"{agent.name}: {unsent}",
                           url=target.url, source="agent")
            skipped = int(getattr(agent, "skipped_count", 0) or 0)
            if skipped:
                _log_event("coordinator", "info",
                           f"{agent.name}: {skipped} payload(s) skipped, a header cannot carry them",
                           url=target.url, source="agent")
            return agent, findings_out

        raw_findings: List[AgentFinding] = []
        agent_raw: Dict[str, List[AgentFinding]] = {}  # attack_type → findings
        confirmed: List[AgentFinding] = []
        # Findings the validator could not confirm because the AI was offline or
        # errored, but pattern confidence deemed plausible. They are NOT confirmed
        # vulns — they are surfaced separately for a human to review.
        review: List[AgentFinding] = []

        agent_tasks = [asyncio.ensure_future(_run_and_tag(agent)) for agent in agents]
        try:
            for completed in asyncio.as_completed(agent_tasks):
                agent, findings = await completed
                agent_raw[agent.attack_type] = findings
                raw_findings.extend(findings)
                if outcome_sink is not None:
                    outcome_sink.agent_runs.append(AgentRun(
                        attack_type=agent.attack_type,
                        probes=int(getattr(agent, "probe_count", 0) or 0),
                        raw_findings=list(findings),
                        error=str(getattr(agent, "error", "") or ""),
                    ))
                if (getattr(agent, "unanswered", False) and not findings
                        and agent.attack_type not in canary_probed_types
                        and agent.attack_type in (target.attempted_attack_types or [])):
                    target.attempted_attack_types.remove(agent.attack_type)  # not tested

                # Deterministic findings (time-based SQLi, LFI match, secrets)
                # bypass LLM validation; all others go through the 3-stage
                # Red-Team Validator.
                deterministic = [f for f in findings if f.bypass_validation]
                non_deterministic = [f for f in findings if not f.bypass_validation]

                if non_deterministic:
                    validation_results = await asyncio.gather(
                        *(
                            cls._validate(
                                finding, target, model_id=model_id,
                                confidence_threshold=confidence_threshold,
                                llm_enabled=use_llm_validator,
                            )
                            for finding in non_deterministic
                        ),
                        return_exceptions=True,
                    )
                    for finding, result in zip(non_deterministic, validation_results):
                        if isinstance(result, BaseException):
                            logger.warning("Validation error — finding NOT confirmed",
                                           title=finding.title, error=str(result))
                            _audit_verdict(finding, target, 0.0, "error",
                                           f"Validation error: {result}")
                            continue
                        if result:
                            confirmed.append(finding)
                        elif getattr(finding, "needs_review", False):
                            # Validator could not run (AI disabled/offline/errored)
                            # and pattern confidence cleared the threshold — hold
                            # for human review without auto-confirming.
                            review.append(finding)
                confirmed.extend(deterministic)

                # Publish the running confirmed + held-for-review set after every
                # agent so a scan-budget timeout still returns everything decided
                # so far (held findings survive the timeout too, flagged separately).
                if collected is not None:
                    collected.clear()
                    collected.extend(confirmed)
                    collected.extend(review)
        finally:
            # If the scan budget expired (this coroutine was cancelled mid-run),
            # cancel any agent still in flight so it does not run detached from
            # the scan. asyncio.gather() used to do this for its children.
            for agent, task in zip(agents, agent_tasks):
                if not task.done():
                    logger.info("Agent cut off by scan budget", url=target.url,
                                agent=agent.attack_type,
                                elapsed_s=round(time.monotonic() - dispatch_started, 1),
                                probes=int(getattr(agent, "probe_count", 0) or 0))
                    task.cancel()
                    # Cut off before its first request: not tested.
                    started = bool(getattr(agent, "probe_count", 0))
                    if (not started and agent.attack_type not in canary_probed_types
                            and agent.attack_type in (target.attempted_attack_types or [])):
                        target.attempted_attack_types.remove(agent.attack_type)
                    if outcome_sink is not None:
                        outcome_sink.not_tested[agent.attack_type] = (
                            f"the scan time ended before it {'finished' if started else 'started'}")

        # Write back scan results to session intelligence
        if host_intel is not None and session_intelligence is not None:
            try:
                confirmed_set = {c.title for c in confirmed}
                for agent in agents:
                    agent_findings = agent_raw.get(agent.attack_type, [])
                    confirmed_by_agent = [f for f in agent_findings if f.title in confirmed_set]
                    found = bool(confirmed_by_agent)
                    for cf in confirmed_by_agent:
                        session_intelligence.record_scan_complete(
                            host=_host, path=_path,
                            attack_type=agent.attack_type,
                            found=True,
                            operation=_operation,
                            confirmed_param=cf.parameter,
                            auth_headers=target.headers,
                        )
                    if not found:
                        # A self-gated agent (zero probes sent — e.g. the open
                        # redirect agent on an endpoint with no redirect-carrying
                        # param) has NOT tested its class here. Recording that as
                        # a miss lets two irrelevant endpoints mark the class
                        # "consistently ineffective" host-wide and suppress it on
                        # the one endpoint where it is the real vulnerability
                        # (observed: /redirect skipped as safe after two JSON API
                        # scans in which open_redirect never sent a request).
                        if _should_record_miss(agent):
                            session_intelligence.record_scan_complete(
                                host=_host, path=_path,
                                attack_type=agent.attack_type,
                                found=False,
                                operation=_operation,
                                auth_headers=target.headers,
                                params=[p.get("name", "") for p in (target.params or [])],
                            )
                    if host_scoped_header_fuzz and hasattr(session_intelligence, "record_secondary_tested"):
                        sec_names = list(getattr(agent, "_tested_secondary_names", None) or [])
                        if sec_names and (_should_record_miss(agent) or found):
                            confirmed_params_lower = {
                                str(cf.parameter or "").lower() for cf in confirmed_by_agent
                            }
                            clean_sec = [n for n in sec_names if n not in confirmed_params_lower]
                            if clean_sec:
                                session_intelligence.record_secondary_tested(
                                    _host, agent.attack_type, clean_sec
                                )

                    # Collect observations the agent recorded during its run
                    for obs in getattr(agent, "observations", []):
                        if obs.kind == "waf_block" and obs.payload:
                            session_intelligence.record_scan_complete(
                                host=_host, path=_path,
                                attack_type=obs.attack_type,
                                found=False,
                                operation=_operation,
                                waf_signal=(obs.payload, obs.signal),
                            )
                        elif obs.kind == "waf_bypass" and obs.payload:
                            # A payload that got through a block on this host — reused
                            # by the mutator on later endpoints of the same host.
                            session_intelligence.record_scan_complete(
                                host=_host, path=_path,
                                attack_type=obs.attack_type,
                                found=True,
                                operation=_operation,
                                bypass_payload=obs.payload,
                            )
                        elif obs.kind == "rate_limit":
                            session_intelligence.record_scan_complete(
                                host=_host, path=_path,
                                attack_type=obs.attack_type,
                                found=False,
                                operation=_operation,
                                rate_limited=True,
                            )
                        elif obs.kind == "structural_error" and obs.signal:
                            session_intelligence.record_scan_complete(
                                host=_host, path=_path,
                                attack_type=obs.attack_type,
                                found=False,
                                operation=_operation,
                                structural_error=obs.signal,
                            )
            except Exception as exc:
                logger.warning("Session intelligence write-back failed", url=target.url, error=str(exc))

        # Structured-outcome aggregation (for the copilot-as-coordinator): which agents ran and
        # every observation they recorded. Independent of session_intelligence being present.
        if outcome_sink is not None:
            outcome_sink.agents_ran = [a.attack_type for a in agents]
            for _a in agents:
                outcome_sink.observations.extend(getattr(_a, "observations", []))

        # Coverage ledger (3-H): one machine-observed entry per dispatched
        # attack_type — findings → reported; waf/rate-limit/structural →
        # needs_follow_up; ran clean → no_issue_found with probe-count evidence.
        # A later planner/rescan reads coverage facts instead of inferring
        # "clean" from an absent finding. Bookkeeping never breaks a scan.
        try:
            cls._record_coverage(target, agents, agent_raw)
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("Coverage ledger update failed", url=target.url, error=str(exc))

        # Build per-agent outcome log entries
        confirmed_titles = {f.title for f in confirmed}
        outcomes = []
        for agent in agents:
            agent_findings = agent_raw.get(agent.attack_type, [])
            if agent_findings:
                for f in agent_findings:
                    outcomes.append({
                        "agent": agent.name,
                        "attack_type": agent.attack_type,
                        "finding_title": f.title,
                        "confirmed": f.title in confirmed_titles,
                        "reasoning": getattr(f, "reasoning", ""),
                    })
            else:
                outcomes.append({
                    "agent": agent.name,
                    "attack_type": agent.attack_type,
                    "finding_title": None,
                    "confirmed": False,
                    "reasoning": str(getattr(agent, "unsent_summary", "") or ""),
                })

        _activity_log.appendleft({
            "ts": time.time(),
            "method": target.method,
            "url": target.url,
            "params": [p["name"] for p in target.params[:10]],
            "operation": _extract_operation(target),
            "agents_selected": [a.attack_type for a in agents],
            "plan_reason": plan_reason,
            "outcomes": outcomes,
        })

        logger.info(
            "Coordinator scan complete",
            url=target.url,
            raw=len(raw_findings),
            confirmed=len(confirmed),
            needs_review=len(review),
        )

        # Log per-agent outcome to the Logs tab
        for agent in agents:
            agent_findings = agent_raw.get(agent.attack_type, [])
            confirmed_by_agent = [f for f in agent_findings if f.title in confirmed_titles]
            if confirmed_by_agent:
                titles = ", ".join(f.title for f in confirmed_by_agent)
                _log_event(
                    agent.name, "finding",
                    f"Confirmed: {titles}",
                    url=target.url, source="agent",
                )
            else:
                _log_event(
                    agent.name, "info",
                    "No findings, but the test is incomplete" if getattr(agent, "unsent_count", 0)
                    else "No findings",
                    url=target.url, source="agent",
                )

        # ── Within-target observe -> replan (bounded feedback loop) ───────────────
        # A confirmed injection means this endpoint reaches an interpreter with
        # unsanitised input, so the adjacent injection classes are worth one more
        # pass on the SAME target. Gated (replan=False by default), single extra
        # pass, only newly-implied agents not already run — reuses the shared
        # implication map in evidence_router so the decision logic lives in one place.
        if replan:
            try:
                confirmed_types = {
                    atype for atype, fs in agent_raw.items()
                    if any(f.title in confirmed_titles for f in fs)
                }
                if confirmed_types:
                    from dast.ai.evidence_router import implied_followups
                    implied = [
                        t for t in implied_followups(confirmed_types, selected_types)
                        if t in cls._registry
                    ]
                    if implied:
                        extra = await cls._run_followup_pass(
                            implied, target, client, collaborator, model_id,
                            confidence_threshold, confirmed_titles, collected,
                            confirmed, review,
                            use_llm_validator=use_llm_validator,
                        )
                        if extra:
                            _log_event(
                                "coordinator", "info",
                                f"Replan: confirmed {sorted(confirmed_types)} -> tested "
                                f"follow-up {implied}; {len(extra)} new confirmed",
                                url=target.url, source="agent",
                            )
            except Exception as exc:  # noqa: BLE001 — replan must never break the base scan
                logger.warning("Coordinator replan pass failed", url=target.url, error=str(exc))

        # Suggested follow-ups for a re-planning driver: the injection-adjacent agents a
        # confirmed finding implies (same shared implication map the replan pass uses), computed
        # regardless of the replan flag so the copilot-as-coordinator can decide whether to dispatch.
        if outcome_sink is not None:
            try:
                _confirmed_types = {
                    atype for atype, fs in agent_raw.items()
                    if any(f.title in confirmed_titles for f in fs)
                }
                if _confirmed_types:
                    from dast.ai.evidence_router import implied_followups
                    outcome_sink.suggested_followups = [
                        t for t in implied_followups(_confirmed_types, selected_types)
                        if t in cls._registry
                    ]
            except Exception as exc:  # noqa: BLE001 — never break the scan over a hint
                logger.debug("suggested_followups computation failed", url=target.url, error=str(exc))

        # Return confirmed vulns plus any held-for-review findings. Held findings
        # carry needs_review=True so the runner serializes them as unconfirmed;
        # they are not in confirmed_titles, so session intelligence and outcome
        # logs above never treat them as confirmed vulns.
        return confirmed + review

    @classmethod
    async def _run_followup_pass(
        cls, attack_types, target, client, collaborator, model_id,
        confidence_threshold, confirmed_titles, collected, confirmed, review,
        use_llm_validator: bool = True,
    ) -> List[AgentFinding]:
        """Run a bounded second batch of agents (the replan-implied types) on the
        same target, validate, and fold results into the running confirmed/review/
        collected sets. Returns the newly-confirmed findings."""
        agents = [cls._instantiate_agent(t, target) for t in attack_types if t in cls._registry]
        if not agents:
            return []
        if getattr(target, "host_intel", None) is None:
            pass  # host_intel already attached in the main pass when available
        new_confirmed: List[AgentFinding] = []
        for agent in agents:
            findings = await agent.run_safe(target, client, collaborator)
            findings = findings if isinstance(findings, list) else []
            deterministic = [f for f in findings if f.bypass_validation]
            non_deterministic = [f for f in findings if not f.bypass_validation]
            for finding in non_deterministic:
                try:
                    ok = await cls._validate(
                        finding, target, model_id=model_id,
                        confidence_threshold=confidence_threshold,
                        llm_enabled=use_llm_validator,
                    )
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Replan validation error — not confirmed",
                                   title=finding.title, error=str(exc))
                    _audit_verdict(finding, target, 0.0, "error",
                                   f"Validation error: {exc}")
                    continue
                if ok and finding.title not in confirmed_titles:
                    confirmed.append(finding)
                    confirmed_titles.add(finding.title)
                    new_confirmed.append(finding)
                elif getattr(finding, "needs_review", False):
                    review.append(finding)
            for finding in deterministic:
                if finding.title not in confirmed_titles:
                    confirmed.append(finding)
                    confirmed_titles.add(finding.title)
                    new_confirmed.append(finding)
        if collected is not None:
            collected.clear()
            collected.extend(confirmed)
            collected.extend(review)
        return new_confirmed

    @classmethod
    async def _fetch_canary_baseline(cls, client: "httpx.AsyncClient", target: "CheckTarget") -> str:
        """Send the unmodified request once so canary signals and _baseline_check share it."""
        from dast.scanners.active_checks import get_baseline_response
        try:
            resp = await get_baseline_response(client, target)
        except Exception as exc:
            logger.debug("Canary baseline request failed", url=target.url, error=str(exc))
            return ""
        return resp.text if resp is not None else ""

    @classmethod
    async def _baseline_check(
        cls,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        model_id: Optional[str] = None,
        use_llm: bool = True,
    ) -> tuple[Optional[str], str]:
        """
        Send (or reuse cached) original request and analyse the response.

        Returns (abort_reason_or_None, response_summary).
        - abort_reason: non-None means stop scanning this endpoint.
        - response_summary: human-readable summary of the baseline response for the planner.

        The LLM classifies the response as ok / abort / adapt when ``use_llm`` is True.
        Fast deterministic checks run first to avoid an LLM call on clear-cut cases.
        """
        import json as _json
        from dast.scanners.active_checks import get_baseline_response

        try:
            resp = await get_baseline_response(client, target)
        except Exception:
            return None, ""

        if resp is None:
            return None, ""

        # Build a compact, sanitized summary of the response for downstream use.
        # Truncated to avoid poisoning the planner prompt with huge bodies.
        try:
            _resp_body_preview = resp.text[:1200]
        except Exception:
            _resp_body_preview = ""
        # The body is target-controlled (untrusted) and this summary is fed
        # verbatim into the planner prompt — fence it in an XML tag so injected
        # instructions in the response cannot hijack agent selection. Status and
        # content-type are scanner-derived and safe to interpolate directly.
        response_summary = (
            f"Baseline response: HTTP {resp.status_code}\n"
            f"Content-Type: {resp.headers.get('content-type', 'unknown')}\n"
            f"Body ({len(_resp_body_preview)} chars shown):\n"
            f"{wrap_untrusted(_resp_body_preview, 'target_response')}"
        )

        # ── Fast deterministic abort ──────────────────────────────────────
        if resp.status_code in (404, 405, 501):
            return f"HTTP {resp.status_code} — endpoint not found at this URL", response_summary

        # 401/403 on a POST/JSON endpoint where all params are auth tokens means
        # the server rejects the request before any business logic runs.
        if resp.status_code in (401, 403) and _params_are_all_auth_tokens(target):
            return f"HTTP {resp.status_code} — all parameters are auth/OIDC tokens, injection not applicable", response_summary

        # GraphQL structural errors — detectable without LLM
        if "json" in resp.headers.get("content-type", ""):
            try:
                data = _json.loads(resp.text)
                errors = data.get("errors") if isinstance(data, dict) else None
                if errors and isinstance(errors, list):
                    _STRUCTURAL_CODES = {
                        "undefinedField", "variableRequiresValidType", "unknownType",
                        "variableNotUsed", "undefinedDirective", "fragmentDoesNotExist",
                    }
                    _STRUCTURAL_PHRASES = (
                        "isn't a defined input type",
                        "doesn't exist on type",
                        "is not defined",
                        "Unknown type",
                        "Unknown argument",
                        "Field does not exist",
                    )
                    for err in errors:
                        code = (err.get("extensions") or {}).get("code", "")
                        msg = err.get("message", "")
                        if code in _STRUCTURAL_CODES or any(p in msg for p in _STRUCTURAL_PHRASES):
                            return f"GraphQL schema error: {msg[:120]}", response_summary
            except Exception as exc:
                logger.debug("failed to parse GraphQL errors in baseline response", error=str(exc))

        # 401/403 on a baseline request — auth wall. The caller runs only the
        # auth-bypass agent (injection agents would just flood 401s).
        if resp.status_code in (401, 403):
            return f"{_AUTH_WALL_REASON_PREFIX} HTTP {resp.status_code} — server rejected baseline request (auth required or forbidden)", response_summary

        # ── LLM analysis for ambiguous cases ─────────────────────────────
        should_ask_llm = (
            resp.status_code >= 400
        ) or (
            resp.status_code == 200
            and len(resp.text) < 500
            and any(w in resp.text.lower() for w in ("error", "invalid", "not found", "undefined"))
        )

        if not should_ask_llm or not use_llm:
            return None, response_summary

        try:
            # target.body and resp.text are controlled by the scanned application
            # (untrusted) — fence them in XML tags so injected instructions in the
            # response cannot hijack the classification. URL/method/status are
            # scanner-derived and safe to interpolate directly.
            req_summary = (
                f"Request: {target.method} {target.url}\n"
                f"Content-Type: {target.headers.get('content-type', '')}\n"
                f"Request body:\n{wrap_untrusted(target.body or '', 'request_body', 600)}"
            )
            resp_llm_summary = (
                f"Response status: {resp.status_code}\n"
                f"Response body:\n{wrap_untrusted(resp.text, 'target_response', 800)}"
            )
            loop = asyncio.get_running_loop()
            result = await loop.run_in_executor(
                None,
                lambda: bedrock_client.invoke_json(
                    system=_SYSTEM_BASELINE,
                    user=req_summary + resp_llm_summary,
                    model_id=model_id or None,
                    max_tokens=256,
                    schema=BASELINE_SCHEMA,
                    temperature=0,
                    cache_system=True,
                    purpose="baseline_classifier",
                ),
            )
            status = result.get("status", "ok")
            reason = result.get("reason", "")
            structural = result.get("structural_error", "")

            if status == "abort":
                return structural or reason or "LLM determined request is structurally broken", response_summary
        except Exception as e:
            logger.debug("Baseline LLM analysis failed", error=str(e))

        return None, response_summary

    @classmethod
    async def _run_probe_diff_pass(
        cls,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        model_id: Optional[str],
        signal_map: Dict[str, List[str]],
        use_llm_planner: bool = True,
    ) -> str:
        """
        Run break/repair probe pairs on each injectable param, classify any
        divergence, and fold the resulting injection-class hypotheses into
        ``signal_map`` (so agents get dispatched) while returning an
        LLM-readable summary for the planner prompt.

        Classification is deterministic-first: a signature carrying direct
        evidence (database error, template error, arithmetic evaluation) is
        mapped by code and never sent to the LLM. Only ambiguous divergences
        fall back to the LLM classifier, and only when the planner is enabled
        (``use_llm_planner``) — with AI off the pass still produces actionable
        signals instead of being a no-op.

        Reuses the coordinator's proxy-routed client. Fully defensive — any
        failure yields an empty summary and leaves signal_map untouched.
        """
        from dast.agents.probe_diff import run_probe_pairs
        from dast.ai.probe_classifier import classify, classify_deterministic

        probe_params = [
            p for p in (target.params or [])
            if p.get("name", "").lower() not in _AUTH_TOKEN_PARAMS
            and p.get("location", "query") in ("query", "body", "body_graphql")
        ]
        if not probe_params:
            return ""

        summary_lines: List[str] = []
        for param in probe_params:
            try:
                signature = await run_probe_pairs(
                    target, param, settings=None, client=client
                )
            except Exception as exc:
                logger.warning("Probe-diff pass failed", parameter=param.get("name"), error=str(exc))
                continue
            if signature is None or not signature.has_signal:
                continue

            # Deterministic-first: direct evidence in the signature is mapped
            # by code and never sent to the LLM. Only an ambiguous divergence
            # needs the classifier — and only when the planner is enabled.
            verdict = classify_deterministic(signature)
            if not verdict.has_hypothesis and use_llm_planner:
                # classify() makes a blocking LLM call — keep it off the event loop.
                verdict = await asyncio.to_thread(classify, signature, model_id=model_id)
            pname = param.get("name", "")
            if verdict.has_hypothesis:
                summary_lines.append(
                    f"  {pname}: {verdict.injection_class} "
                    f"(context: {verdict.context}, conf {verdict.confidence:.2f}) "
                    f"— {verdict.reasoning}"
                )
                # Fold recommended agents into signal_map so the planner treats
                # them as signalled. Fall back to the classified class itself.
                agents = verdict.recommended_agents or [verdict.injection_class]
                for at in agents:
                    if at and at != "none":
                        if pname not in signal_map.setdefault(at, []):
                            signal_map[at].append(pname)
            else:
                summary_lines.append(
                    f"  {pname}: diverged on {', '.join(signature.divergent_labels)} "
                    f"but no injection-class hypothesis"
                )

        summary = "\n".join(summary_lines)
        if summary_lines:
            # Expose to the mutator (via build_mutator_context) so payload
            # discovery aims at the proven syntactic context, not just the class.
            try:
                target.probe_diff_hint = "Probe-diff injection-context analysis:\n" + summary
            except Exception as exc:  # pragma: no cover - defensive; target is a dataclass
                logger.debug("failed to attach probe-diff hint to target", error=str(exc))
            from dast.proxy.plugin_manager import log_event as _le_probe
            _le_probe(
                "coordinator", "info",
                f"Probe-diff analysis: {len(summary_lines)} param(s) with transformation signal",
                url=target.url, source="agent",
            )
        return summary

    @classmethod
    async def _run_param_mining_pass(
        cls,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
    ) -> None:
        """
        Brute-force hidden/undocumented parameter NAMES on this endpoint (the
        planner judged it likely to accept some) and fold every discovered name
        onto ``target.params`` as fresh attack surface the just-selected agents
        will then test — plus a ``param_mining_hint`` the mutator can read.

        Reuses the coordinator's proxy-routed client (never opened/closed here).
        Detection-only: injects an inert canary, never a payload. Scope-gating
        happens inside run_param_mining (settings=None here because the shared
        client is already scope-constrained by the proxy). Fully defensive — any
        failure leaves target.params untouched.
        """
        from urllib.parse import urlparse
        from dast.scanners.param_miner import run_param_mining

        headers = dict(target.headers or {})
        content_type = headers.get("content-type", headers.get("Content-Type", ""))

        try:
            hits = await run_param_mining(
                base_url=target.url,
                headers=headers,
                settings=None,
                method=target.method,
                body=target.body,
                content_type=content_type,
                client=client,
            )
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("Param-mining pass failed", url=target.url, error=str(exc))
            return

        if not hits:
            return

        # Map the miner's location vocabulary (query/form/json) onto the agent
        # vocabulary (query/body) and append names not already on the target.
        existing_names = {p.get("name", "") for p in (target.params or [])}
        discovered: List[str] = []
        for hit in hits:
            name = hit.get("parameter", "")
            if not name or name in existing_names:
                continue
            miner_loc = hit.get("location", "query")
            agent_loc = "query" if miner_loc == "query" else "body"
            target.params.append({"name": name, "location": agent_loc, "value": ""})
            existing_names.add(name)
            discovered.append(name)

        if not discovered:
            return

        hint = (
            "Hidden parameters discovered by param mining (undocumented, now "
            "under test as fresh attack surface): " + ", ".join(discovered)
        )
        try:
            target.param_mining_hint = hint
        except Exception as exc:  # pragma: no cover - defensive; target is a dataclass
            logger.debug("failed to attach param-mining hint to target", error=str(exc))

        from dast.proxy.plugin_manager import log_event as _le_mine
        _le_mine(
            "coordinator", "info",
            f"Param mining: {len(discovered)} hidden param(s) discovered — "
            f"{', '.join(discovered[:8])}",
            url=target.url, source="agent",
        )
        logger.info(
            "Param-mining pass complete",
            url=target.url,
            host=urlparse(target.url).hostname,
            discovered=len(discovered),
        )

    @classmethod
    async def _plan(
        cls,
        target: "CheckTarget",
        model_id: Optional[str] = None,
        session_intel_hint: str = "",
        canary_summary: str = "",
        signal_attack_types: Optional[List[str]] = None,
        candidate_types: Optional[List[str]] = None,
        baseline_response: str = "",
        coverage_summary: str = "",
    ) -> tuple[List[str], str, bool]:
        available = ", ".join(cls._registry.keys())

        param_names = _planner_param_listing(target.params or [])

        # Hints below are derived from analysis of the target application, so they
        # are untrusted-adjacent — fence them so injected instructions in a crawled
        # response or analysed source file cannot hijack agent selection.
        discovery_summary = ""
        if target.discovery_context:
            summary = target.discovery_context.to_agent_summary()
            if summary:
                discovery_summary = f"\nDiscovery context:\n{wrap_untrusted(summary, 'discovery_context')}"

        app_profile_hint = ""
        if getattr(target, "app_profile_hint", ""):
            app_profile_hint = f"\nApp intelligence (from background analysis):\n{wrap_untrusted(target.app_profile_hint, 'app_intelligence')}"

        session_section = ""
        if session_intel_hint:
            session_section = f"\nSession intelligence (accumulated from this scan session):\n{wrap_untrusted(session_intel_hint, 'session_intelligence')}"

        code_section = ""
        if getattr(target, "code_hint", ""):
            code_section = f"\n{wrap_untrusted(target.code_hint, 'source_code')}"

        canary_section = ""
        if canary_summary:
            canary_section = (
                f"\nCanary probe results (cheap single-payload tests sent before this decision):\n"
                f"{canary_summary}\n"
                f"\nIMPORTANT: Strongly prefer attack types that showed SIGNAL in the canary pass."
                f" You MAY still include types with no canary if the endpoint structure strongly"
                f" suggests them (e.g. business_logic on a state-changing endpoint, secrets always)."
                f" Skip types with no canary and no structural reason.\n"
            )

        # If no signal at all and we have candidate types, restrict to non-injectable
        # types only so we don't waste time running full agents on clean params.
        restrict_note = ""
        if signal_attack_types is not None and not signal_attack_types and candidate_types:
            no_canary = [t for t in (candidate_types or []) if t not in _CANARY_PAYLOADS]
            if no_canary:
                restrict_note = (
                    f"\nNo canary signals detected. Restrict agents to: {', '.join(no_canary)}."
                    f" Do NOT select injection-type agents (sqli, xss, lfi, ssrf, cmdi, ssti, nosql, xxe)"
                    f" unless the endpoint structure strongly justifies it. Blind variants still"
                    f" confirm without echo signal: sqli/cmdi time-based, ssrf/xxe out-of-band.\n"
                )
            else:
                restrict_note = (
                    "\nNo canary signals detected. Canary probes found no injection signal on any"
                    " parameter. Only select secrets and non-injection agents.\n"
                )

        baseline_section = ""
        if baseline_response:
            baseline_section = f"\n{baseline_response}\n"

        # Noise governor (3-G): when the operator paced egress, tell the planner —
        # code-owned text only (profile name/limits, no target content), and with
        # the profile off the prompt is byte-for-byte identical to before.
        noise_section = ""
        if noise_governor.active():
            _prof = noise_governor.PROFILES[noise_governor.profile_name()]
            noise_section = (
                f"\n[Noise profile: {_prof.name}. Operator setting, not a target fact.]\n"
                f"Egress is paced to {_prof.rps:g} requests/second per host with at most"
                f" {_prof.per_host} request(s) in flight per host; after a 429/503 the whole"
                f" host pauses up to {_prof.max_delay_s:g}s. Favour precision over volume:"
                f" fewer, well-chosen payloads beat repeated spraying. Do not run parallel"
                f" bursts against the same host; if probes come back rate-limited, do not"
                f" request more agents to compensate — the governor is the operator's brake.\n"
            )

        # Coverage ledger (3-H): what prior scans of THIS endpoint examined /
        # ruled out / left open. Header is code-owned; the gap lines carry
        # agent-derived text (finding titles, blocker reasons), so each line is
        # fenced as untrusted. Empty ledger → absent section → the prompt is
        # byte-for-byte identical to the pre-3-H shape.
        coverage_section = ""
        if coverage_summary:
            coverage_section = (
                "\n[Coverage ledger — prior scans of this endpoint; the gap lines below"
                " are agent-reported data]\n"
                f"{coverage_summary}\n"
                "Classes covered with a clean outcome were EXAMINED — not skipped. Prefer"
                " the unrecorded classes when selecting what to run; re-run a covered class"
                " only if you can test something materially deeper.\n"
            )

        # Sanitize body before embedding — MongoDB/NoSQL operators trigger Bedrock content filter
        _body_snippet = (target.body or "")[:600]
        _body_snippet = _re.sub(r'\$(?:where|ne|eq|gt|lt|gte|lte|in|nin|regex|exists|or|and|not|nor|all|elemMatch)\b', r'[op]', _body_snippet)
        # Request body is target-controlled — fence it as untrusted data.
        _body_section = wrap_untrusted(_body_snippet, 'request_body') or "(none)\n"

        user = (
            f"Endpoint: {target.method} {target.url}\n"
            f"Parameters: {param_names}\n"
            f"Content-Type: {target.headers.get('content-type', 'unknown')}\n"
            f"Request body:\n{_body_section}"
            f"Available agent types: {available}\n"
            f"{baseline_section}"
            f"{discovery_summary}"
            f"{app_profile_hint}"
            f"{session_section}"
            f"{code_section}"
            f"{canary_section}"
            f"{restrict_note}"
            f"{noise_section}"
            f"{coverage_section}"
            f"\nSelect only the agents worth running for this endpoint."
            f" Use the baseline response above to understand what this endpoint does before deciding."
            f" Prioritise attack types that showed canary signal or have worked on this host before."
            f" Skip attack types marked as ineffective unless this endpoint looks different."
            f" Use the source code context above (if present) to identify hidden parameters,"
            f" protections (CSRF tokens, rate limiters, auth checks), and likely vuln types."
        )

        try:
            loop = asyncio.get_running_loop()
            result = await loop.run_in_executor(
                None,
                lambda: bedrock_client.invoke_json(
                    system=_SYSTEM_PLAN, user=user, model_id=model_id or None,
                    schema=PLANNER_SCHEMA, temperature=0, cache_system=True,
                    purpose="planner",
                ),
            )
            selected = result.get("agents", [])
            reason = str(result.get("reason", ""))
            mine_params = bool(result.get("mine_params", False))
            raw_skip = result.get("skip_agents")
            if isinstance(raw_skip, list):
                cleaned_skip = [str(s).strip() for s in raw_skip if str(s).strip()]
                if cleaned_skip:
                    try:
                        target.planner_skip_agents = cleaned_skip
                    except Exception:
                        pass
            raw_directives = result.get("directives")
            if isinstance(raw_directives, list) and raw_directives:
                cls._merge_raw_directives(target, raw_directives)
            if isinstance(selected, list):
                return [str(t) for t in selected], reason, mine_params
        except Exception as e:
            logger.warning("Planner LLM failed, falling back to full candidate dispatch", error=str(e))
            # Fall back to every type that is relevant to this endpoint. The old
            # signal-only fallback silently dropped injectable classes whose canary
            # did not echo (e.g. boolean-blind SQLi on a JSON search API), so with
            # no LLM the engine tested far less than the deterministic probes can.
            # Agents still have to prove each finding, so breadth costs time, not
            # precision. Mining stays OFF: it is an LLM decision.
            fallback = _no_llm_fallback_types(signal_attack_types, candidate_types)
            from dast.ai.bedrock_client import AiContentBlockedError
            why = ("the AI model refused this request (safety classifier); use another model"
                   if isinstance(e, AiContentBlockedError) else "LLM failed")
            return fallback or list(cls._registry.keys()), f"{why} — full candidate fallback", False

        # Reached only if invoke_json succeeded but returned no "agents" key.
        # Fall back to the full candidate set rather than a narrow signal subset.
        fallback = _no_llm_fallback_types(signal_attack_types, candidate_types)
        return fallback or list(cls._registry.keys()), "LLM returned no agent list — full candidate fallback", False

    @classmethod
    def _merge_raw_directives(cls, target: "CheckTarget", raw_directives: List[object]) -> None:
        """Normalize and merge planner-emitted ``directives`` onto ``target.target_directives``."""
        try:
            store: Dict[str, TargetDirective] = dict(getattr(target, "target_directives", None) or {})
            for item in raw_directives:
                if not isinstance(item, dict):
                    continue
                agent_name = str(item.get("agent") or "").strip()
                if not agent_name:
                    continue
                existing = get_target_directive(target, agent_name)
                focus: List[str] = list(existing.focus_params) if existing else []
                for p in (item.get("focus_params") or []):
                    ps = str(p).strip()
                    if ps and ps not in focus:
                        focus.append(ps)
                enc = str(item.get("encoding_hint") or "").strip() or (
                    existing.encoding_hint if existing else ""
                )
                hyp = str(item.get("hypothesis") or "").strip() or (
                    existing.hypothesis if existing else ""
                )
                store[agent_name] = TargetDirective(
                    agent=agent_name,
                    focus_params=focus,
                    encoding_hint=enc,
                    hypothesis=hyp,
                )
            if store:
                target.target_directives = store
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("failed to merge planner directives", error=str(exc))

    @classmethod
    def _populate_target_directives(
        cls,
        target: "CheckTarget",
        signal_map: Dict[str, List[str]],
    ) -> None:
        """Populate deterministic ``TargetDirective`` entries from canary/probe-diff signals,
        wire encoding clues (e.g. double-URL-encoded ``%3D``/``%26`` forms), and path-classified
        parameters without overwriting planner-supplied hypotheses."""
        try:
            store: Dict[str, TargetDirective] = {
                k: (v if isinstance(v, TargetDirective) else get_target_directive(target, k))
                for k, v in (getattr(target, "target_directives", None) or {}).items()
            }
            store = {k: v for k, v in store.items() if v is not None}

            raw_body = str(getattr(target, "body", "") or "")
            ctype = str((getattr(target, "headers", None) or {}).get("content-type", "")).lower()
            wire_encoding = ""
            if raw_body and ("%3D" in raw_body or "%3d" in raw_body or "%26" in raw_body) and "json" not in ctype:
                wire_encoding = "double-url-encoded"
            elif "multipart/form-data" in ctype:
                wire_encoding = "multipart"
            elif "json" in ctype:
                wire_encoding = "json"

            # 1. Canary / probe-diff signalled parameters go to the very front.
            for at, pnames in (signal_map or {}).items():
                real_params = [p for p in pnames if p and not p.startswith("(")]
                if not real_params and not wire_encoding:
                    continue
                cur = store.get(at)
                merged_focus = list(real_params)
                if cur is not None:
                    for p in cur.focus_params:
                        if p not in merged_focus:
                            merged_focus.append(p)
                store[at] = TargetDirective(
                    agent=at,
                    focus_params=merged_focus,
                    encoding_hint=(cur.encoding_hint if cur and cur.encoding_hint else wire_encoding),
                    hypothesis=(
                        cur.hypothesis
                        if cur and cur.hypothesis
                        else (f"Signal observed on {', '.join(real_params)}" if real_params else "")
                    ),
                )

            # 2. Path-classified primary parameters should always lead LFI/SSRF/OpenRedirect
            #    ahead of generic text fields, headers, or cookies.
            path_params = [
                str(p.get("name", ""))
                for p in (getattr(target, "params", None) or [])
                if p.get("name")
                and p.get("location") not in ("header", "cookie")
                and _classify_param(str(p.get("name", "")), str(p.get("value", ""))) == "path"
            ]
            if path_params:
                for at in ("lfi", "ssrf", "open_redirect"):
                    cur = store.get(at)
                    merged_focus = list(cur.focus_params) if cur else []
                    for pp in path_params:
                        if pp not in merged_focus:
                            merged_focus.append(pp)
                    store[at] = TargetDirective(
                        agent=at,
                        focus_params=merged_focus,
                        encoding_hint=(cur.encoding_hint if cur and cur.encoding_hint else wire_encoding),
                        hypothesis=(cur.hypothesis if cur else ""),
                    )

            if store:
                target.target_directives = store
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("failed to populate deterministic directives", error=str(exc))

    @classmethod
    async def _validate(
        cls,
        finding: AgentFinding,
        target: "CheckTarget",
        model_id: Optional[str] = None,
        confidence_threshold: float = 0.5,
        llm_enabled: bool = True,
    ) -> bool:
        from dast.ai import red_team
        confirmed, confidence, reasoning = await red_team.validate(
            finding,
            target,
            model_id=model_id,
            confidence_threshold=confidence_threshold,
            app_profile_hint=getattr(target, "app_profile_hint", "") or "",
            llm_enabled=llm_enabled,
        )
        # Log the verdict — especially rejections. Without this, a real finding
        # the agent raised but the validator dropped ("raw=N confirmed=0") is a
        # black box, and there is no way to tell a correct FP-rejection from a
        # false negative. warning on reject (actionable), debug on confirm.
        if confirmed:
            logger.debug("Finding confirmed by validator", title=finding.title,
                         attack_type=finding.attack_type, confidence=confidence)
        else:
            logger.warning("Finding rejected by validator", title=finding.title,
                           attack_type=finding.attack_type, confidence=confidence,
                           reason=(reasoning or "")[:300])
            _audit_verdict(
                finding, target, confidence,
                "held_for_review" if getattr(finding, "needs_review", False) else "rejected",
                reasoning or "",
            )
        return confirmed
