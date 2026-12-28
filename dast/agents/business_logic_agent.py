"""
Business Logic Agent — LLM-driven detection of application business logic flaws.

Tests for vulnerabilities that arise from incorrect implementation of application
logic rather than injection-class attacks:
  - Numeric boundary abuse: negative prices, zero quantities, integer overflow on financials
  - Privilege escalation via parameter injection: role/admin/plan fields in request body
  - Workflow bypass: setting status/state/step params to skip required transitions
  - Mass assignment: injecting response-visible sensitive fields back into modifying requests

Strategy:
  1. Baseline request captures the normal response
  2. LLM analyses the endpoint (method, URL, params, baseline response) and produces probes
  3. Each probe is sent. A deterministic mass-assignment proof runs first
     (`_deterministic_mass_assignment_proof`): a JSON field the client never sent that
     the server now returns with the injected value is confirmed WITHOUT an LLM
     (bypass_validation=True, CWE-915). Anything ambiguous falls through to the LLM
     evaluator (baseline vs probe).
  4. LLM-evaluated findings go through the Red Team Validator (bypass_validation=False)

Probe count capped at 8 per endpoint to stay within scan budget.
"""

from __future__ import annotations

import asyncio
import json as _json
import re
import secrets
from typing import TYPE_CHECKING, Any, Dict, List, NamedTuple, Optional, Tuple

from dast.ai import bedrock_client
from dast.ai.agent_base import AgentFinding, VulnAgent
from dast.ai.prompt_safety import _sanitize_for_prompt
from dast.ai.prompt_safety import UNTRUSTED_CONTENT_DIRECTIVE, wrap_untrusted
from dast.ai.schemas import BL_EVAL_SCHEMA, BL_HINT_PROBES_SCHEMA
from dast.scanners.active_checks import _fmt_http_pair, _inject_query, _send
from dast.scanners.taint import second_order_sink_urls
from dast.utils.jwt import b64url_encode_json, decode_jwt_claims, decode_jwt_header
from dast.utils.logger import get_logger

if TYPE_CHECKING:
    import httpx
    from dast.scanners.active_checks import CheckTarget
    from dast.scanners.collaborator import CollaboratorService

logger = get_logger(__name__)

_MAX_PROBES = 8

# Field name patterns for open redirect detection in request bodies
_REDIRECT_FIELD_RE = re.compile(
    r"^(redirect|return|next|goto|dest(?:ination)?|url|callback|continue|"
    r"forward|target|location|back|refer(?:rer)?|per_redirect|redirect_uri|"
    r"redirect_url|return_url|next_url|success_url|cancel_url)$",
    re.IGNORECASE,
)

# Field name patterns that strongly suggest privilege/role control
_PRIVILEGE_FIELD_RE = re.compile(
    r"(admin|superuser|super_user|is_admin|role|roles|permission|privilege|"
    r"plan|tier|level|access|scope|grant|elevated|staff|moderator|owner|"
    r"is_staff|is_superuser|is_elevated|is_owner|is_moderator|is_verified|"
    r"verified|trusted|is_trusted|internal|is_internal)",
    re.IGNORECASE,
)

# Deterministic (validator-bypassing) CWE-915 needs a field whose NAME is a
# privilege/authority control, matched on exact tokens of the name: the
# unanchored _PRIVILEGE_FIELD_RE above is fine for picking probes but matches
# last_access, loglevel, owner_name, explanation (plan) or parole (role).
# Tokens that make any field name privileged wherever they appear (user_role,
# is_admin, adminLevel, account_balance):
_PRIVILEGE_ANY_TOKENS = frozenset({
    "admin", "administrator", "superuser", "superadmin", "root",
    "role", "roles", "permission", "permissions", "privilege", "privileges",
    "staff", "moderator", "balance", "credit", "credits",
})
# Whole names (after an is/has/can prefix) that are privileged only on their
# own: "owner"/"is_owner" is, "owner_name" is not.
_PRIVILEGE_WHOLE_NAMES = frozenset({
    "owner", "verified", "email_verified", "trusted", "internal", "elevated",
    "plan", "tier", "level", "access_level", "user_level", "account_type",
    "user_type", "scope", "scopes", "grant", "grants", "premium", "subscription",
    "quota",
})
# Workflow-state names: deterministic only when the server already held the
# field (a state transition such as pending -> approved), never when absent.
_WORKFLOW_WHOLE_NAMES = frozenset({"status", "approved", "approval", "approval_status"})
_NAME_PREFIX_TOKENS = frozenset({"is", "has", "can"})


def _field_name_tokens(name: str) -> List[str]:
    """Split a field name on snake_case, kebab-case and camelCase boundaries."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(name or ""))
    spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", spaced)
    return [tok for tok in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if tok]


def _name_core(tokens: List[str]) -> str:
    if len(tokens) > 1 and tokens[0] in _NAME_PREFIX_TOKENS:
        tokens = tokens[1:]
    return "_".join(tokens)


def _is_privilege_field(name: str) -> bool:
    """True when the field name is a privilege/authority control (exact tokens)."""
    tokens = _field_name_tokens(name)
    if any(tok in _PRIVILEGE_ANY_TOKENS for tok in tokens):
        return True
    return _name_core(tokens) in _PRIVILEGE_WHOLE_NAMES


def _is_workflow_state_field(name: str) -> bool:
    tokens = _field_name_tokens(name)
    return bool(tokens) and (
        _name_core(tokens) in _WORKFLOW_WHOLE_NAMES or tokens[-1] == "status"
    )


_SYSTEM_BL_PLAN = """\
You are a senior penetration tester with deep expertise in business logic vulnerabilities,
having found critical flaws in payment systems, SaaS multi-tenant platforms, and REST APIs.

Given an HTTP endpoint, its request body, and baseline response, generate targeted probes that
a real expert would try — not generic fuzzing, but specific parameter manipulations grounded in
what this endpoint actually does.

Think: "What is this endpoint's business purpose? What would break if I manipulate X? What fields
does the server trust from the client that it shouldn't?"

Vulnerability categories to reason about:

mass_assignment:
  The server returns fields in the response that the client didn't send. This often means the
  server's ORM or deserialiser accepts those fields too. Compare response vs request — every
  extra response field is a candidate. Focus on: booleans (false→true), roles/plans/tiers
  (user→admin), status fields, limit/quota fields.
  Example: POST {"email":"x"} → 200 {"email":"x","is_admin":false,"plan":"free"}
  Probes: is_admin=true, plan="enterprise"

privilege_escalation:
  Fields in the request that control access level — try escalating them.
  role="user" → role="admin", plan="basic" → plan="enterprise", scope="read" → scope="write"

workflow_bypass:
  State machine fields that should only advance via server logic.
  status="pending" → status="approved", step=1 → step=5, verified=false → verified=true

numeric_boundary:
  Financial/quantity fields. Try: negative (-1), zero (0), extreme large (99999999),
  decimal precision abuse (0.001), integer overflow.

Respond ONLY with valid JSON:
{
  "operation_summary": "<one sentence: what this endpoint does and why it's a business logic target>",
  "probes": [
    {
      "description": "<specific exploit scenario: what flaw, what impact>",
      "param_name": "<exact field name>",
      "param_location": "<query|body|body_graphql>",
      "probe_value": "<value as string>",
      "test_type": "<numeric_boundary|privilege_escalation|workflow_bypass|mass_assignment>"
    }
  ]
}

Hard rules:
- Maximum 8 probes. Ruthlessly prioritise — only high-confidence candidates.
- mass_assignment: only fields visible in the response but absent from the request.
- numeric_boundary: only if the endpoint clearly handles financial or quantity data.
- Return empty probes list for pure-read GET endpoints, search/filter params, or auth flows.
- Never probe injection-class params (search terms, free-text fields) — that's for other agents.
"""

_SYSTEM_BL_EVAL = """\
You are a senior penetration tester evaluating whether a business logic probe produced a real
vulnerability. You have seen thousands of false positives and you are ruthlessly skeptical.

A baseline request was sent to establish normal behaviour. Then a modified probe was sent with
one parameter changed. Your job: decide if the response difference proves an exploitable flaw.

Respond ONLY with valid JSON:
{
  "confirmed": true|false,
  "finding_title": "<concise, specific vulnerability title — empty if not confirmed>",
  "severity": "<critical|high|medium|low>",
  "reasoning": "<2-3 sentences: what the response proves (or why it doesn't prove anything)>"
}

Confirm TRUE only when the evidence is unambiguous:
- Mass assignment accepted: the injected field appears in the response WITH its new value, AND
  the server responded 2xx (not a 422/400 validation error that accepted the field in the body
  but ignored it).
- Privilege escalation: the response now contains data or capabilities that were absent/restricted
  at baseline — e.g. response body shows role="admin", or returns admin-only fields.
- Workflow bypass: the resource's state in the response jumped to the injected state, bypassing
  expected validation (e.g. status changed from "pending" to "approved" without going through
  "reviewed").
- Numeric boundary: a negative/zero monetary value was accepted (2xx) and the response shows
  the transaction proceeded (e.g. balance decreased by a negative amount = credit gained).

Confirm FALSE for:
- Server returned 4xx for the probe (rejected). 422 Unprocessable Entity = field validated.
- Response body is identical to baseline — probe had no observable effect.
- The injected field appears in the response but with the original/server-assigned value (server
  ignored the client's value and set its own — this is CORRECT server behaviour, not a flaw).
- Generic error page, 500, or 404 response.
- The only difference is a timestamp, request ID, or other non-security field.

Severity guide:
- critical: account takeover, payment manipulation, admin access gained
- high:     privilege escalation to elevated role, bypass of security control
- medium:   workflow bypass, minor limit bypass, data exposure
- low:      informational anomaly with limited exploitability
""" + UNTRUSTED_CONTENT_DIRECTIVE


_JWT_RE = re.compile(
    r"^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$"
)

def _is_jwt(value: str) -> bool:
    return bool(_JWT_RE.match(str(value).strip()))

# JWT decode helpers now live in dast.utils.jwt; aliased for in-module callers.
_decode_jwt_claims = decode_jwt_claims
_decode_jwt_header = decode_jwt_header


def _build_jwt_alg_none(original_token: str, extra_claims: Optional[dict] = None) -> str:
    """
    Build an alg:none JWT preserving the original claims payload,
    optionally injecting extra claims (e.g. role: admin).
    """
    claims = _decode_jwt_claims(original_token) or {}
    if extra_claims:
        claims.update(extra_claims)

    for variant_alg in ("none", "None", "NONE"):
        header = {"alg": variant_alg, "typ": "JWT"}
        yield f"{b64url_encode_json(header)}.{b64url_encode_json(claims)}."


def _jwt_probes(key: str, location: str, original_token: str = "") -> List[Dict[str, Any]]:
    """
    JWT-specific probes for a field containing a JWT token.

    Strategy:
    1. Decode the claims — extract URLs from iss/aud/jku/x5u for SSRF probes
    2. alg:none — preserve original claims (+ admin escalation variant)
    3. kid injection — path traversal + SQL
    4. jku/x5u SSRF — if claims contain URL-type headers
    5. Malformed tokens — truncated, empty sig, wrong encoding
    """
    from dast.payloads.loader import get_payloads

    probes: List[Dict[str, Any]] = []

    claims = _decode_jwt_claims(original_token) if original_token else {}
    header = _decode_jwt_header(original_token) if original_token else {}
    alg = (header or {}).get("alg", "RS256")

    # ── 1. alg:none — preserve original claims ───────────────────────────
    for i, none_token in enumerate(_build_jwt_alg_none(original_token)):
        probes.append({
            "param_name": key,
            "param_location": location,
            "probe_value": none_token,
            "test_type": "privilege_escalation",
            "description": f"JWT alg:none bypass (variant {i+1}) — original claims preserved, signature removed",
            "_deterministic": True,
        })

    # alg:none with elevated claims
    for none_token in _build_jwt_alg_none(original_token, {"role": "admin", "is_admin": True}):
        probes.append({
            "param_name": key,
            "param_location": location,
            "probe_value": none_token,
            "test_type": "privilege_escalation",
            "description": "JWT alg:none + privilege escalation — role=admin injected into claims",
            "_deterministic": True,
        })
        break  # one variant enough

    # ── 2. URL scan — all parts of the JWT ───────────────────────────────
    # Decode header, claims, AND scan the raw base64 parts for embedded URLs.
    # URLs can appear in ANY claim (iss, aud, jku, x5u, resource, api_url, etc.)
    # or even embedded inside string values as sub-strings.
    # Strategy:
    #   a) Flatten ALL fields from header + claims into a single key→value map
    #   b) Extract every http/https URL found anywhere in any value (deep scan)
    #   c) For each URL-bearing field: build a token replacing that URL with OOB
    #   d) For header URL fields (jku, x5u): inject into header instead of claims

    _SSRF_URL = "https://collaborator.dast-ai.internal/jwt-ssrf"
    _URL_RE = re.compile(r'https?://[^\s"\'<>}\]){,]+', re.IGNORECASE)

    def _find_urls_in_value(val) -> List[str]:
        """Recursively find all http(s) URLs in a value (string, list, dict)."""
        found = []
        if isinstance(val, str):
            found.extend(_URL_RE.findall(val))
        elif isinstance(val, list):
            for item in val:
                found.extend(_find_urls_in_value(item))
        elif isinstance(val, dict):
            for v in val.values():
                found.extend(_find_urls_in_value(v))
        return found

    def _replace_url_in_value(val, old_url: str, new_url: str):
        """Replace a URL anywhere inside a value (string, list, dict)."""
        if isinstance(val, str):
            return val.replace(old_url, new_url)
        elif isinstance(val, list):
            return [_replace_url_in_value(item, old_url, new_url) for item in val]
        elif isinstance(val, dict):
            return {k: _replace_url_in_value(v, old_url, new_url) for k, v in val.items()}
        return val

    # Collect all URL-bearing locations: (section, claim_key, url)
    # section = "header" | "claims"
    url_locations: List[tuple] = []  # (section, claim_key, original_url)

    for section, data_dict in [("header", header or {}), ("claims", claims or {})]:
        for claim_key, claim_val in data_dict.items():
            for url in _find_urls_in_value(claim_val):
                url_locations.append((section, claim_key, url))

    # Deduplicate by URL — one probe per unique URL found
    seen_urls: set = set()
    for section, claim_key, original_url in url_locations:
        if original_url in seen_urls:
            continue
        seen_urls.add(original_url)

        # Build modified token with this URL replaced by OOB URL
        mod_header = dict(header or {"alg": "none", "typ": "JWT"})
        mod_claims = dict(claims or {})
        # Always use alg:none so the server actually processes the token
        mod_header["alg"] = "none"

        if section == "header":
            mod_header[claim_key] = _replace_url_in_value(
                mod_header.get(claim_key, original_url), original_url, _SSRF_URL
            )
        else:
            mod_claims[claim_key] = _replace_url_in_value(
                mod_claims.get(claim_key, original_url), original_url, _SSRF_URL
            )

        ssrf_token = f"{b64url_encode_json(mod_header)}.{b64url_encode_json(mod_claims)}."
        probes.append({
            "param_name": key,
            "param_location": location,
            "probe_value": ssrf_token,
            "test_type": "mass_assignment",
            "description": (
                f"JWT SSRF: {section}.{claim_key} URL replaced "
                f"({original_url[:60]}{'...' if len(original_url)>60 else ''} → OOB)"
            ),
            "_deterministic": True,
            "_attack_hint": "ssrf",
        })

    # ── 3. kid injection (only if header has kid or alg suggests key lookup) ──
    if (header or {}).get("kid") is not None or alg in ("RS256", "RS384", "RS512", "ES256"):
        kid_payloads = get_payloads("jwt", "kid_injection")

        for kid_val in kid_payloads[:3]:
            kid_header = {"alg": "none", "typ": "JWT", "kid": kid_val}
            kid_token = f"{b64url_encode_json(kid_header)}.{b64url_encode_json(claims or {'sub': 'test'})}."
            probes.append({
                "param_name": key,
                "param_location": location,
                "probe_value": kid_token,
                "test_type": "privilege_escalation",
                "description": f"JWT kid injection: kid={kid_val!r} — path traversal/SQL in key lookup",
                "_deterministic": True,
            })

    # ── 4. Malformed / truncated tokens ──────────────────────────────────
    for bad_token, desc in [
        ("invalid.token.here", "malformed JWT — not base64url encoded"),
        ("eyJhbGciOiJIUzI1NiJ9.e30.", "JWT with empty claims and no signature"),
        (original_token.rsplit(".", 1)[0] + "." if original_token and "." in original_token else "", "JWT with signature stripped"),
    ]:
        if bad_token:
            probes.append({
                "param_name": key,
                "param_location": location,
                "probe_value": bad_token,
                "test_type": "workflow_bypass",
                "description": f"JWT malformed: {desc}",
                "_deterministic": True,
            })

    return probes


def _deterministic_probes(target: "CheckTarget", baseline_text: str) -> List[Dict[str, Any]]:
    """
    Generate business logic probes deterministically from the request body — no LLM needed.

    Covers the cases the LLM often misses on auth/login endpoints:
      1. Boolean flip  — every true→false and false→true in the body
      2. Open redirect — any redirect/return/url field set to an attacker domain
      3. Mass assignment — common privilege-escalation fields injected into any JSON body
      4. Numeric boundary — any int/float field set to negative, zero, overflow values
    """
    import json as _json

    probes: List[Dict[str, Any]] = []
    body = target.body or ""
    ct = target.headers.get("content-type", "").lower()
    location = "body"

    # Only handle JSON bodies for now
    if "application/json" not in ct and not body.strip().startswith("{"):
        return probes

    try:
        data = _json.loads(body)
    except Exception:
        return probes

    if not isinstance(data, dict):
        return probes

    # ── 0. JWT fields — detect and test JWT-specific attacks ─────────────
    # When a string field contains a JWT, skip generic probes for it and
    # use JWT-specific attacks (alg:none, weak secret, etc.) instead.
    jwt_keys: set = set()
    for key, val in data.items():
        if isinstance(val, str) and _is_jwt(val):
            jwt_keys.add(key)
            probes.extend(_jwt_probes(key, location, original_token=val))

    # ── 1. Boolean flip ──────────────────────────────────────────────────
    for key, val in data.items():
        if isinstance(val, bool):
            flipped = not val
            probes.append({
                "param_name": key,
                "param_location": location,
                "probe_value": str(flipped).lower(),
                "test_type": "privilege_escalation",
                "description": f"Boolean flip: {key}={val} → {flipped} (may bypass auth/feature flag)",
                "_deterministic": True,
            })

    # ── 2. Open redirect via body field ──────────────────────────────────
    for key, val in data.items():
        if key in jwt_keys:
            continue  # JWT fields handled separately above
        if isinstance(val, str) and _REDIRECT_FIELD_RE.match(key):
            probes.append({
                "param_name": key,
                "param_location": location,
                "probe_value": "https://evil.attacker.com/steal",
                "test_type": "workflow_bypass",
                "description": f"Open redirect: {key}={val!r} → attacker URL",
                "_deterministic": True,
            })

    # ── 3. Numeric boundary ───────────────────────────────────────────────
    for key, val in data.items():
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            if val > 0:
                probes.append({
                    "param_name": key,
                    "param_location": location,
                    "probe_value": "-1",
                    "test_type": "numeric_boundary",
                    "description": f"Numeric boundary: {key}={val} → -1 (negative value abuse)",
                    "_deterministic": True,
                })
            probes.append({
                "param_name": key,
                "param_location": location,
                "probe_value": "99999999",
                "test_type": "numeric_boundary",
                "description": f"Numeric boundary: {key}={val} → 99999999 (overflow probe)",
                "_deterministic": True,
            })

    return probes[:_MAX_PROBES]


def _coerce_probe_value(value_str: str) -> Any:
    """Convert a string probe value to a Python type suitable for JSON serialization."""
    import json as _j
    low = value_str.strip().lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "none"):
        return None
    # JSON array or object (e.g. '["admin"]')
    if (value_str.startswith("[") or value_str.startswith("{")):
        try:
            return _j.loads(value_str)
        except Exception as exc:
            logger.debug("failed to coerce value as JSON; falling back to scalar parsing", error=str(exc))
    try:
        if "." in value_str:
            return float(value_str)
        return int(value_str)
    except (ValueError, TypeError):
        return value_str


def _inject_into_body(
    body: str,
    param_name: str,
    probe_value_str: str,
    content_type: str,
) -> Optional[str]:
    """
    Return a new request body with param_name set to probe_value.
    Handles JSON bodies and URL-encoded form bodies.
    Returns None if the body type is not injectable.
    """
    coerced = _coerce_probe_value(probe_value_str)
    ct = content_type.lower()

    if "application/json" in ct or (body and body.strip().startswith("{")):
        try:
            data = _json.loads(body) if body else {}
            if not isinstance(data, dict):
                return None
            data[param_name] = coerced
            return _json.dumps(data)
        except Exception:
            return None

    if "application/x-www-form-urlencoded" in ct or ("=" in body and not body.strip().startswith("{")):
        try:
            pairs: Dict[str, list] = {}
            for part in body.split("&"):
                if "=" in part:
                    k, _, v = part.partition("=")
                    pairs.setdefault(k, []).append(v)
            pairs[param_name] = [str(probe_value_str)]
            return "&".join(f"{k}={v}" for k, vals in pairs.items() for v in vals)
        except Exception:
            return None

    return None


def _inject_into_graphql_variables(
    body: str,
    param_name: str,
    probe_value_str: str,
) -> Optional[str]:
    """Inject probe_value into a GraphQL variables dict."""
    coerced = _coerce_probe_value(probe_value_str)
    try:
        data = _json.loads(body)
        if not isinstance(data, dict) or "query" not in data:
            return None
        variables = data.get("variables") or {}
        if not isinstance(variables, dict):
            return None
        # Support dotted paths like "input.price"
        parts = param_name.split(".", 1)
        if len(parts) == 2 and isinstance(variables.get(parts[0]), dict):
            variables[parts[0]][parts[1]] = coerced
        else:
            variables[param_name] = coerced
        data["variables"] = variables
        return _json.dumps(data)
    except Exception:
        return None


def _response_informed_probes(
    request_body: str,
    response_text: str,
    existing_probes: List[Dict],
) -> List[Dict[str, Any]]:
    """
    Mine the baseline response for fields absent from the request.
    These are mass assignment candidates — the server returns them so it may accept them.

    Example: POST {"host":"aaaa.com"} → 201 {"host":"aaaa.com","valid":false,"owner_id":7}
    Probes: valid=true (boolean flip), owner_id=-1 (numeric boundary)
    """
    import json as _j

    # Skip server-generated or read-only fields that can never be injected
    _SKIP_KEYS = frozenset({
        "id", "uuid", "created_at", "updated_at", "inserted_at", "deleted_at",
        "created_by", "updated_by", "timestamp", "ts", "etag", "version",
        "href", "url", "_links", "_meta", "self",
    })

    try:
        req_data = _j.loads(request_body) if request_body else {}
    except Exception:
        req_data = {}

    try:
        resp_data = _j.loads(response_text) if response_text else {}
    except Exception:
        resp_data = {}

    if not isinstance(req_data, dict):
        req_data = {}
    if not isinstance(resp_data, dict):
        resp_data = {}

    # Flatten one level of nesting (e.g. {"user": {"role": "member"}} → user.role)
    def _flatten(d: dict, prefix: str = "") -> dict:
        out = {}
        for k, v in d.items():
            key = f"{prefix}.{k}" if prefix else k
            if isinstance(v, dict):
                out.update(_flatten(v, key))
            else:
                out[key] = v
        return out

    resp_flat = _flatten(resp_data)
    req_keys = set(_flatten(req_data).keys())
    existing_keys = {p["param_name"] for p in existing_probes}

    probes: List[Dict[str, Any]] = []
    for key, val in resp_flat.items():
        base_key = key.split(".")[-1]
        if key in req_keys or key in existing_keys:
            continue
        if base_key.lower() in _SKIP_KEYS:
            continue

        # Boolean false → probe true (bypass feature flag / privilege check)
        if val is False:
            probes.append({
                "param_name": key,
                "param_location": "body",
                "probe_value": "true",
                "test_type": "mass_assignment",
                "description": f"Response-informed: {key}=false in response, probe true (feature/privilege bypass)",
                "_deterministic": True,
            })
        # Privilege-sounding string field → probe elevated value
        elif isinstance(val, str) and _PRIVILEGE_FIELD_RE.search(key):
            elevated = "admin" if val.lower() not in ("admin", "superadmin", "root") else "superadmin"
            probes.append({
                "param_name": key,
                "param_location": "body",
                "probe_value": elevated,
                "test_type": "mass_assignment",
                "description": f"Response-informed: {key}={val!r} in response, probe {elevated!r}",
                "_deterministic": True,
            })
        # Numeric field not in request — probe negative (boundary abuse)
        elif isinstance(val, (int, float)) and not isinstance(val, bool) and val > 0:
            probes.append({
                "param_name": key,
                "param_location": "body",
                "probe_value": "-1",
                "test_type": "numeric_boundary",
                "description": f"Response-informed: {key}={val} in response, probe -1 (negative boundary)",
                "_deterministic": True,
            })
        # Status/state string field — probe a value that skips transitions
        elif isinstance(val, str) and any(kw in key.lower() for kw in ("status", "state", "step", "phase", "stage")):
            probes.append({
                "param_name": key,
                "param_location": "body",
                "probe_value": "approved",
                "test_type": "workflow_bypass",
                "description": f"Response-informed: {key}={val!r} in response, probe 'approved' (workflow skip)",
                "_deterministic": True,
            })

        if len(probes) >= 6:
            break

    # If no response-informed probes found (204 or no body), add blind mass assignment
    # candidates — common privilege fields that applications often accept silently.
    if not probes:
        _BLIND_MASS_FIELDS = [
            ("role", "admin", "Blind mass assignment: inject role=admin"),
            ("isAdmin", "true", "Blind mass assignment: inject isAdmin=true"),
            ("is_admin", "true", "Blind mass assignment: inject is_admin=true"),
            ("admin", "true", "Blind mass assignment: inject admin=true"),
            ("permissions", "all", "Blind mass assignment: inject permissions=all"),
            ("plan", "enterprise", "Blind mass assignment: inject plan=enterprise"),
            ("tier", "premium", "Blind mass assignment: inject tier=premium"),
            ("verified", "true", "Blind mass assignment: inject verified=true"),
            ("active", "true", "Blind mass assignment: inject active=true"),
            ("scope", "admin:write", "Blind mass assignment: inject scope=admin:write"),
        ]
        existing_keys = set(p["param_name"].lower() for p in existing_probes)
        for field, value, desc in _BLIND_MASS_FIELDS:
            if field.lower() not in existing_keys and field.lower() not in req_keys:
                probes.append({
                    "param_name": field,
                    "param_location": "body",
                    "probe_value": value,
                    "test_type": "mass_assignment",
                    "description": desc,
                    "_deterministic": True,
                })

    return probes


_SYSTEM_BL_HINT = """\
You are a senior penetration tester who just intercepted an HTTP request. You've seen the
endpoint, the request body, and the server's baseline response. Your automated scanner already
covers the obvious cases. Now think like an expert: what application-specific business logic
fields would YOU probe that a generic scanner wouldn't know about?

Look at the response fields, the URL path, and the endpoint's apparent purpose. Think about:
- Fields the server sets automatically (ownership, quotas, billing, feature flags, access level)
  that a client might be able to override by including them in the request.
- Application-specific state transitions: what would happen if you skipped a required step?
- Limits that might not be enforced: max quantity, rate, or resource count.

Rules:
- Only suggest fields NOT already in the current probe list (listed in the prompt).
- Each probe must be specific to THIS endpoint's business logic — no generic injections.
- Probe values must make logical sense for the test (e.g. plan="enterprise" not plan="<script>").
- Maximum {max_probes} suggestions. Return empty if nothing compelling stands out.

Respond ONLY with valid JSON:
{{
  "probes": [
    {{
      "param_name": "<field name>",
      "param_location": "<body|query>",
      "probe_value": "<test value as string>",
      "test_type": "<mass_assignment|privilege_escalation|numeric_boundary|workflow_bypass>",
      "description": "<specific exploit scenario: what flaw, what impact>"
    }}
  ]
}}
""" + UNTRUSTED_CONTENT_DIRECTIVE


async def _llm_hint_probes(
    target: "CheckTarget",
    baseline_status: int,
    baseline_text: str,
    existing_probes: List[Dict],
    max_probes: int,
) -> List[Dict[str, Any]]:
    """
    Ask the LLM to suggest app-context-specific probe fields.
    The LLM returns field names + values — code sends all of them.
    The LLM never decides which probes fire or interprets individual responses.
    """
    existing_params = ", ".join(
        f"{p['param_name']}={p['probe_value']!r}"
        for p in existing_probes[:10]
    )
    user = (
        f"Method: {target.method}\n"
        f"URL: {_sanitize_for_prompt(target.url, 300)}\n"
        f"Request body: {wrap_untrusted(target.body or '', 'request_body', 400)}\n"
        f"Baseline status: {baseline_status}\n"
        f"Baseline response (first 600 chars):\n{wrap_untrusted(baseline_text, 'target_response', 600)}\n"
        f"Already testing these fields (skip them): {existing_params}\n"
    )
    try:
        loop = asyncio.get_running_loop()
        result = await loop.run_in_executor(
            None,
            lambda: bedrock_client.invoke_json(
                system=_SYSTEM_BL_HINT.format(max_probes=max_probes),
                user=user,
                model_id=bedrock_client.get_fast_model(),
                max_tokens=512,
                schema=BL_HINT_PROBES_SCHEMA,
                purpose="bola_hint_probes",
            ),
        )
        probes = result.get("probes") or []
        if isinstance(probes, list):
            return [
                {**p, "_llm_hint": True}
                for p in probes[:max_probes]
                if p.get("param_name") and p.get("probe_value")
            ]
    except Exception as exc:
        logger.debug("BusinessLogic LLM hint failed", error=str(exc))
    return []


async def _llm_evaluate(
    probe: Dict[str, Any],
    target: "CheckTarget",
    baseline_status: int,
    baseline_text: str,
    probe_status: int,
    probe_text: str,
) -> Tuple[bool, str, str, str]:
    """
    Evaluate baseline vs probe response.
    Returns (confirmed, finding_title, severity, reasoning).
    """
    user = (
        f"Endpoint: {target.method} {_sanitize_for_prompt(target.url, 200)}\n"
        f"Probe type: {probe.get('test_type', 'unknown')}\n"
        f"Probe description: {_sanitize_for_prompt(probe.get('description', ''), 200)}\n"
        f"Parameter modified: {probe.get('param_name', '')} → {_sanitize_for_prompt(str(probe.get('probe_value', '')), 100)}\n\n"
        f"--- Baseline response (status {baseline_status}) ---\n"
        f"{wrap_untrusted(baseline_text, 'target_response', 600)}\n"
        f"--- Probe response (status {probe_status}) ---\n"
        f"{wrap_untrusted(probe_text, 'target_response', 600)}\n"
    )
    try:
        loop = asyncio.get_running_loop()
        result = await loop.run_in_executor(
            None,
            lambda: bedrock_client.invoke_json(
                system=_SYSTEM_BL_EVAL,
                user=user,
                model_id=bedrock_client.get_validation_model(),
                max_tokens=512,
                schema=BL_EVAL_SCHEMA,
                purpose="bola_verdict",
            ),
        )
        confirmed = bool(result.get("confirmed", False))
        title = str(result.get("finding_title", ""))
        severity = str(result.get("severity", "medium"))
        reasoning = str(result.get("reasoning", ""))
        return confirmed, title, severity, reasoning
    except Exception as exc:
        logger.debug("BusinessLogic evaluator failed", error=str(exc))
        return False, "", "medium", ""


# ── Deterministic mass-assignment proof ─────────────────────────────────────
#
# A JSON field the client did NOT send in the original request, injected by a
# probe, that the server then returns with exactly the injected value where the
# baseline showed a different value (or no value, for privilege-named fields)
# proves the server bound a client-supplied field it should not have. That is a
# deterministic CWE-915 proof — no LLM needed. Anything short of that returns
# None so the caller falls back to the LLM evaluator unchanged.

_MASS_ASSIGNMENT_METHODS = frozenset({"POST", "PUT", "PATCH"})
_MASS_ASSIGNMENT_TEST_TYPES = frozenset({"mass_assignment", "privilege_escalation", "workflow_bypass"})
# One level of response envelope commonly wrapping the resource representation
_RESPONSE_WRAPPER_KEYS = ("data", "user", "account", "profile", "result")
_VALIDATION_ERROR_KEYS = ("error", "errors", "validation_errors")
# Per-request noise keys: their presence does not prove a persisted resource
# representation (an echo endpoint can add them to a reflected request body).
_VOLATILE_RESPONSE_KEYS = frozenset({
    "timestamp", "ts", "time", "date", "received_at", "request_id", "requestid",
    "trace_id", "traceid", "correlation_id", "message", "msg", "status",
    "success", "ok", "code",
})
_ECHO_CONTROL_PREFIX = "dastmaecho"
# Sentinel for "key not present" (distinct from an explicit JSON null)
_ABSENT: Any = object()


class MassAssignmentProof(NamedTuple):
    """Deterministic evidence that a client-injected JSON field was bound server-side."""

    field_path: str                 # e.g. "role" or "data.role"
    old_value: str                  # JSON-rendered baseline value, or "<absent>"
    new_value: str                  # JSON-rendered probe-response value
    baseline_absent: bool           # True when the baseline did not carry the field
    server_keys: Tuple[str, ...]    # server-owned keys proving an entity representation

    @property
    def evidence(self) -> str:
        return f"{self.field_path}: {self.old_value} -> {self.new_value}"


def _parse_json_document(text: Optional[str]) -> Any:
    """Parse a JSON document, returning None (logged) when it is not valid JSON."""
    if not text:
        return None
    try:
        return _json.loads(text)
    except (ValueError, TypeError) as exc:
        logger.debug("BusinessLogic: body is not valid JSON", error=str(exc))
        return None


def _normalize_json_value(value: Any) -> str:
    """Canonical comparison form: true=="true", 1=="1", case-insensitive strings."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "null"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return value.strip().lower()
    try:
        return _json.dumps(value, sort_keys=True).lower()
    except (TypeError, ValueError) as exc:
        logger.debug("BusinessLogic: value not JSON-serialisable", error=str(exc))
        return repr(value).lower()


def _display_json_value(value: Any) -> str:
    if value is _ABSENT:
        return "<absent>"
    try:
        return _json.dumps(value)
    except (TypeError, ValueError):
        return repr(value)


def _candidate_field_paths(param_name: str) -> List[Tuple[str, ...]]:
    """Where to look for the injected field in the response JSON."""
    if "." in param_name:
        # Response-informed probes use flattened names (e.g. "user.role")
        return [tuple(param_name.split("."))]
    return [(param_name,)] + [(wrapper, param_name) for wrapper in _RESPONSE_WRAPPER_KEYS]


def _lookup_field(document: Any, path: Tuple[str, ...]) -> Tuple[Optional[dict], Any]:
    """Return (containing dict, value) for path; value is _ABSENT when missing."""
    container = document
    for key in path[:-1]:
        if not isinstance(container, dict):
            return None, _ABSENT
        container = container.get(key)
    if not isinstance(container, dict):
        return None, _ABSENT
    return container, container.get(path[-1], _ABSENT)


def _has_validation_errors(document: dict) -> bool:
    """A non-empty error/errors/validation_errors key means the server rejected input."""
    return any(document.get(key) for key in _VALIDATION_ERROR_KEYS)


def _deterministic_mass_assignment_proof(
    probe: Dict[str, Any],
    target: "CheckTarget",
    baseline_status: int,
    baseline_text: str,
    probe_status: int,
    probe_text: str,
) -> Optional[MassAssignmentProof]:
    """
    Deterministic proof that a probe's injected JSON field was bound server-side.

    Returns a MassAssignmentProof only when ALL of the following hold:
      1. Mutating method (POST/PUT/PATCH), probe test_type in mass_assignment /
         privilege_escalation / workflow_bypass, injected into the JSON body.
      2. The field was NOT in the original request (otherwise it is a legitimately
         client-controlled field and only the LLM can judge the change).
      3. Baseline and probe are both 2xx with JSON-object bodies, and the probe
         response carries no non-empty error/errors/validation_errors key.
      4. The field (top-level or in a data/user/account/profile/result wrapper)
         holds the injected value in the probe response (the baseline held a
         different value or none), and the field NAME is a privilege control
         (_is_privilege_field, exact tokens) — or, only when the baseline
         already held a value, a workflow-state field (status/approved). Any
         other field is left to the LLM.
      5. Anti-echo: the probe response is not the sent request verbatim, and the
         field's containing object has at least one non-volatile server-owned key
         that was not sent and that also appears in the baseline (a persisted
         resource representation, not a reflected request body).

    Returns None when not proven — the caller must fall back to the LLM path.
    """
    method = (target.method or "").upper()
    if method not in _MASS_ASSIGNMENT_METHODS:
        return None
    if probe.get("test_type") not in _MASS_ASSIGNMENT_TEST_TYPES:
        return None
    if probe.get("param_location", "body") != "body":
        return None
    if not (200 <= baseline_status < 300 and 200 <= probe_status < 300):
        return None

    param_name = str(probe.get("param_name") or "")
    probe_value_str = str(probe.get("probe_value", ""))
    if not param_name or not probe_value_str:
        return None

    original_request = _parse_json_document(target.body) if target.body else {}
    if not isinstance(original_request, dict) or param_name in original_request:
        return None

    content_type = target.headers.get("content-type", "")
    sent_body = _inject_into_body(target.body or "", param_name, probe_value_str, content_type)
    sent_request = _parse_json_document(sent_body)
    if not isinstance(sent_request, dict):
        return None

    baseline_doc = _parse_json_document(baseline_text)
    probe_doc = _parse_json_document(probe_text)
    if not isinstance(baseline_doc, dict) or not isinstance(probe_doc, dict):
        return None
    if _has_validation_errors(probe_doc):
        return None
    if probe_doc == sent_request:
        return None  # pure echo of the request body

    injected = _normalize_json_value(_coerce_probe_value(probe_value_str))
    sent_keys = {str(key).lower() for key in sent_request}

    for path in _candidate_field_paths(param_name):
        if _lookup_field(original_request, path)[1] is not _ABSENT:
            return None  # client already controls this field in the real request
        probe_container, probe_value = _lookup_field(probe_doc, path)
        if probe_container is None or probe_value is _ABSENT:
            continue
        if _normalize_json_value(probe_value) != injected:
            continue
        if _has_validation_errors(probe_container):
            return None

        leaf_name = path[-1]
        baseline_container, baseline_value = _lookup_field(baseline_doc, path)
        baseline_absent = baseline_value is _ABSENT or baseline_value is None
        if baseline_absent:
            if not _is_privilege_field(leaf_name):
                continue  # absent non-privilege field: too weak, defer to LLM
        elif _normalize_json_value(baseline_value) == injected:
            return None  # baseline already had the injected value — nothing changed
        elif not (_is_privilege_field(leaf_name) or _is_workflow_state_field(leaf_name)):
            # A server-held field the frontend simply did not send (language,
            # notifications_enabled, is_public) may be legitimately writable;
            # only the LLM can judge it.
            continue

        if baseline_container is None:
            continue
        server_keys = tuple(sorted(
            str(key) for key in probe_container
            if key != leaf_name
            and str(key).lower() not in sent_keys
            and str(key).lower() not in _VOLATILE_RESPONSE_KEYS
            and key in baseline_container
        ))
        if not server_keys:
            continue  # only reflected request keys — no entity structure

        return MassAssignmentProof(
            field_path=".".join(path),
            old_value=_display_json_value(baseline_value),
            new_value=_display_json_value(probe_value),
            baseline_absent=baseline_absent,
            server_keys=server_keys,
        )
    return None


def _persistence_read_urls(target: "CheckTarget", probe_resp: "httpx.Response",
                           field_path: str) -> List[str]:
    """Where to re-read the mutated resource, most specific first:
    the probe's Location header, the same URL for PUT/PATCH, or URL/<id> when a
    POST response names the created entity's id. Never anything off-host."""
    from urllib.parse import urljoin, urlparse

    base = target.url.split("?", 1)[0]
    host = urlparse(target.url).netloc
    urls: List[str] = []
    location = (probe_resp.headers.get("location") or "").strip()
    if location:
        loc = urljoin(target.url, location)
        if urlparse(loc).netloc == host:
            urls.append(loc)
    method = (target.method or "").upper()
    if method in ("PUT", "PATCH"):
        urls.append(target.url)
    elif method == "POST":
        doc = _parse_json_document(probe_resp.text)
        path = tuple(field_path.split("."))
        container, _ = _lookup_field(doc, path) if isinstance(doc, dict) else (None, None)
        for holder in (container, doc):
            if isinstance(holder, dict):
                ident = holder.get("id")
                if isinstance(ident, (int, str)) and str(ident) and "/" not in str(ident):
                    urls.append(f"{base.rstrip('/')}/{ident}")
                    break

    # Append empirically observed same-host read URLs (proxy history GETs on the
    # same path, cross-endpoint taint sinks, TrafficGraph outbound edges, or
    # OpenAPI/JS-discovered GET endpoints) — catches singleton POST preferences/profile
    # echo traps without guessing unverified GET paths.
    for known_url in (getattr(target, "known_read_urls", None) or []):
        if urlparse(known_url).netloc == host:
            urls.append(known_url)
    for sink_url in second_order_sink_urls(target):
        if urlparse(sink_url).netloc == host:
            urls.append(sink_url)
    disc = getattr(target, "discovery_context", None)
    target_path = urlparse(target.url).path or "/"
    for ep in (getattr(disc, "api_endpoints", None) or []):
        if getattr(ep, "method", "").upper() == "GET" and getattr(ep, "path", "") == target_path:
            urls.append(base)
            break

    seen: set = set()
    return [u for u in urls if not (u in seen or seen.add(u))]


def _persisted_value(read_text: str, field_path: str) -> Any:
    """The field's value in a re-read resource, _ABSENT when the document has no
    such field, None when the body is not a JSON object."""
    doc = _parse_json_document(read_text)
    if not isinstance(doc, dict):
        return None
    for path in _candidate_field_paths(field_path):
        _, value = _lookup_field(doc, path)
        if value is not _ABSENT:
            return value
    return _ABSENT


def _echo_control_reflected(control_status: Optional[int], control_text: str, marker: str) -> bool:
    """
    Interpret the echo-control probe (an inert unknown field with a unique marker).

    Returns True (treat as echo / unproven) when the control was not answered, the
    server errored (5xx), or the marker came back in the response. A 2xx that drops
    the marker, or a 4xx strict-schema rejection, means the endpoint does NOT
    reflect arbitrary fields.
    """
    if control_status is None or control_status >= 500:
        return True
    return marker in (control_text or "")


def _mass_assignment_finding(
    proof: MassAssignmentProof,
    probe: Dict[str, Any],
    target: "CheckTarget",
    baseline_resp: "httpx.Response",
    probe_resp: "httpx.Response",
) -> AgentFinding:
    """Build the deterministic (validator-bypassing) CWE-915 finding."""
    param_name = str(probe.get("param_name", ""))
    probe_value_str = str(probe.get("probe_value", ""))
    leaf_name = proof.field_path.rsplit(".", 1)[-1]
    severity = "high" if _is_privilege_field(leaf_name) else "medium"
    reasoning = (
        f"Server bound client-injected field {proof.evidence} on {target.method} "
        f"(HTTP 2xx, no validation errors); the field was absent from the original "
        f"request and the response is a resource representation "
        f"(server-owned keys: {', '.join(proof.server_keys[:5])}), not an echo."
    )
    baseline_req, baseline_resp_text = _fmt_http_pair(baseline_resp)
    probe_req, probe_resp_text = _fmt_http_pair(probe_resp)
    return AgentFinding(
        title=f"Mass Assignment — '{proof.field_path}' accepted ({proof.old_value} -> {proof.new_value})",
        severity=severity,
        cwe="CWE-915",
        attack_type="business_logic",
        evidence=(
            f"[{probe.get('test_type', 'mass_assignment')}] Deterministic mass assignment on "
            f"{target.method} {target.url}: {proof.evidence}. "
            f"Injected '{param_name}' = {probe_value_str!r}; baseline HTTP "
            f"{baseline_resp.status_code}, probe HTTP {probe_resp.status_code}."
        ),
        payload=f"{param_name}={probe_value_str}",
        parameter=param_name,
        url=target.url,
        request_method=target.method,
        confirmed=True,
        bypass_validation=True,
        reasoning=reasoning,
        raw_request=baseline_req,
        raw_response=baseline_resp_text,
        probe_request=probe_req,
        probe_response=probe_resp_text,
    )


class BusinessLogicAgent(VulnAgent):
    name = "Business Logic Agent"
    attack_type = "business_logic"
    description = (
        "Detects business logic vulnerabilities by LLM-driven probe generation: "
        "numeric boundary abuse (negative prices/quantities), privilege escalation via "
        "parameter injection (role/admin/plan fields), workflow bypass (status/step "
        "manipulation), and mass assignment of response-visible sensitive fields."
    )

    async def run(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        collaborator: Optional["CollaboratorService"] = None,
    ) -> List[AgentFinding]:
        if not target.params and not target.body:
            return []

        # ── Step 1: Baseline ──────────────────────────────────────────────
        baseline_resp = getattr(target, "baseline_response", None)
        if baseline_resp is None:
            baseline_resp = await _send(
                client, target.method, target.url, target.headers, target.body
            )
        if baseline_resp is None:
            return []

        baseline_status = baseline_resp.status_code
        baseline_text = baseline_resp.text

        # ── Step 2: Generate ALL probes ───────────────────────────────────
        #
        # Probe generation has two tiers — the LLM never does the fuzzing itself:
        #
        # Tier A — deterministic (always runs, zero LLM cost):
        #   Boolean fields in body: flip true↔false
        #   Redirect/url fields: inject attacker URL
        #   Common privilege fields absent from request: admin, is_admin, role…
        #   Response-informed: fields in response absent from request
        #   Numeric fields: -1, 0, overflow
        #
        # Tier B — LLM hint (optional, context-aware additions only):
        #   LLM reads the endpoint + baseline response and suggests fields the
        #   code wouldn't know about (app-specific: coupon_code, promo_tier…).
        #   It returns field names + test values — NOT a decision to send them.
        #   Code sends all probes. LLM never sees individual probe responses here.

        det_probes = _deterministic_probes(target, baseline_text)
        resp_probes = _response_informed_probes(
            target.body or "", baseline_text, det_probes
        )

        # Deduplicate response-informed vs deterministic
        det_keys = {(p["param_name"], p["test_type"]) for p in det_probes}
        resp_probes = [
            p for p in resp_probes
            if (p["param_name"], p["test_type"]) not in det_keys
        ]

        # LLM hint tier: ask LLM for app-context-specific field suggestions.
        # Only runs if there are remaining probe slots. LLM returns field names,
        # not instructions to fuzz — code decides how to send.
        llm_hint_probes: List[Dict] = []
        combined_so_far = det_probes + resp_probes
        remaining = _MAX_PROBES - len(combined_so_far)
        if remaining > 0:
            llm_hint_probes = await _llm_hint_probes(
                target, baseline_status, baseline_text, combined_so_far, remaining
            )

        probes = combined_so_far + llm_hint_probes

        if not probes:
            logger.debug("BusinessLogic: no probes generated", url=target.url)
            return []

        logger.info(
            "BusinessLogic probes generated",
            url=target.url,
            deterministic=len(det_probes),
            response_informed=len(resp_probes),
            llm_hint=len(llm_hint_probes),
            total=len(probes),
            types=list({p["test_type"] for p in probes}),
        )

        # ── Step 3: Send all probes ────────────────────────────────────────
        # Fully parallel — probes are independent
        async def _run_probe(probe: Dict) -> Optional[tuple]:
            param_name = probe.get("param_name", "")
            param_location = probe.get("param_location", "body")
            probe_value_str = str(probe.get("probe_value", ""))
            if not param_name or not probe_value_str:
                return None
            is_det = probe.get("_deterministic", False)
            resp = await self._send_probe(
                target, client, param_name, param_location, probe_value_str,
                is_deterministic=is_det,
            )
            return (probe, resp) if resp is not None else None

        probe_results = await asyncio.gather(*[_run_probe(p) for p in probes])

        # ── Step 4: evaluate each (baseline, probe) pair ──────────────────
        # Deterministic mass-assignment proof first (no LLM). Anything it
        # cannot prove falls through to the LLM, whose ONLY job is to decide
        # if a response difference confirms a vuln — it does NOT choose what
        # to test, that already happened above.
        findings: List[AgentFinding] = []
        # Lazily-sent, once-per-endpoint echo control result (empty = not sent yet)
        echo_control: Dict[str, bool] = {}

        for result in probe_results:
            if result is None:
                continue
            probe, probe_resp = result
            test_type = probe.get("test_type", "")
            param_name = probe.get("param_name", "")
            probe_value_str = str(probe.get("probe_value", ""))

            proof = _deterministic_mass_assignment_proof(
                probe, target, baseline_status, baseline_text,
                probe_resp.status_code, probe_resp.text,
            )
            if proof is not None and proof.baseline_absent:
                # A field absent at baseline that appears after injection is
                # also what a request-echo endpoint does. Prove the endpoint
                # does NOT reflect arbitrary fields before trusting it.
                if "reflected" not in echo_control:
                    echo_control["reflected"] = await self._endpoint_reflects_unknown_fields(
                        target, client
                    )
                if echo_control["reflected"]:
                    logger.debug(
                        "BusinessLogic mass-assignment proof dropped: endpoint reflects "
                        "unknown fields (echo control)",
                        url=target.url, param=param_name,
                    )
                    proof = None
            if proof is not None:
                persisted, read_url = await self._verify_persistence(
                    target, client, probe, probe_resp, proof)
                finding = _mass_assignment_finding(
                    proof, probe, target, baseline_resp, probe_resp,
                )
                if persisted is False:
                    # The response showed the value but a re-read of the
                    # resource does not: an echo of the request, not a write.
                    # Never auto-confirm — hold for a human.
                    finding.confirmed = False
                    finding.bypass_validation = False
                    finding.needs_review = True
                    finding.evidence += (f" Re-read {read_url} does NOT show the injected value"
                                         f" — echoed, not persisted.")
                    logger.info("BusinessLogic mass assignment not persisted — held for review",
                                url=target.url, field=proof.field_path, read_url=read_url)
                elif persisted is True:
                    finding.evidence += f" Persisted: re-read {read_url} shows {proof.new_value}."
                    finding.reasoning += f" Persistence confirmed by re-reading {read_url}."
                    logger.info(
                        "BusinessLogic deterministic mass assignment confirmed (persisted)",
                        url=target.url, method=target.method,
                        field=proof.field_path, change=proof.evidence, read_url=read_url,
                    )
                else:
                    finding.evidence += " Persistence not verified (no readable resource URL)."
                    logger.info(
                        "BusinessLogic deterministic mass assignment confirmed",
                        url=target.url, method=target.method,
                        field=proof.field_path, change=proof.evidence,
                    )
                findings.append(finding)
                continue

            confirmed, title, severity, reasoning = await _llm_evaluate(
                probe, target, baseline_status, baseline_text,
                probe_resp.status_code, probe_resp.text,
            )
            if not confirmed:
                logger.debug(
                    "BusinessLogic probe not confirmed",
                    param=param_name, value=probe_value_str,
                    probe_status=probe_resp.status_code,
                )
                continue

            baseline_req, baseline_resp_text = _fmt_http_pair(baseline_resp)
            probe_req, probe_resp_text = _fmt_http_pair(probe_resp)
            llm_confirmed = True
            needs_review = False
            evidence_text = f"[{test_type}] '{param_name}' = {probe_value_str!r} — {reasoning}"
            if (
                (target.method or "").upper() in _MASS_ASSIGNMENT_METHODS
                and test_type in _MASS_ASSIGNMENT_TEST_TYPES
                and probe.get("param_location", "body") == "body"
            ):
                synthetic_proof = MassAssignmentProof(
                    field_path=param_name,
                    old_value="<baseline>",
                    new_value=_display_json_value(_coerce_probe_value(probe_value_str)),
                    baseline_absent=False,
                    server_keys=(),
                )
                persisted, read_url = await self._verify_persistence(
                    target, client, probe, probe_resp, synthetic_proof
                )
                if persisted is False:
                    llm_confirmed = False
                    needs_review = True
                    evidence_text += (
                        f" Re-read {read_url} does NOT show the injected value"
                        " — echoed, not persisted."
                    )
                elif persisted is True:
                    evidence_text += f" Persisted: re-read {read_url} confirms the state change."

            findings.append(AgentFinding(
                title=title or f"Business Logic Flaw — {probe.get('description', test_type)}",
                severity=severity,
                cwe=_cwe_for_type(test_type),
                attack_type="business_logic",
                evidence=evidence_text,
                payload=f"{param_name}={probe_value_str}",
                parameter=param_name,
                url=target.url,
                request_method=target.method,
                confirmed=llm_confirmed,
                needs_review=needs_review,
                bypass_validation=False,
                reasoning=reasoning,
                raw_request=baseline_req,
                raw_response=baseline_resp_text,
                probe_request=probe_req,
                probe_response=probe_resp_text,
            ))

        return findings

    async def _verify_persistence(self, target, client, probe, probe_resp,
                                  proof: MassAssignmentProof) -> Tuple[Optional[bool], str]:
        """Re-GET the mutated resource. Returns (True, url) when the
        injected value persisted, (False, url) when a readable representation of
        the resource does not carry it, (None, "") when nothing could be read."""
        injected = _normalize_json_value(_coerce_probe_value(str(probe.get("probe_value", ""))))
        read_headers = {k: v for k, v in (target.headers or {}).items()
                        if k.lower() not in ("content-type", "content-length")}
        for url in _persistence_read_urls(target, probe_resp, proof.field_path):
            try:
                resp = await _send(client, "GET", url, read_headers, None, source="agent")
            except Exception as exc:  # noqa: BLE001
                logger.debug("mass-assignment re-read failed", url=url, error=str(exc))
                continue
            if resp is None or not (200 <= resp.status_code < 300):
                continue
            value = _persisted_value(resp.text, proof.field_path)
            if value is None:
                continue  # not a JSON object — not a resource representation
            if value is _ABSENT:
                continue  # the read view may not expose the field: inconclusive
            return (_normalize_json_value(value) == injected), url
        return None, ""

    async def _endpoint_reflects_unknown_fields(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
    ) -> bool:
        """
        Echo control: send the original request plus one inert, uniquely-named
        field. True (unproven) if the marker comes back or the control fails.
        """
        marker = f"{_ECHO_CONTROL_PREFIX}{secrets.token_hex(4)}"
        control_body = _inject_into_body(
            target.body or "", marker, marker, target.headers.get("content-type", "")
        )
        if control_body is None:
            return True
        control_resp = await _send(
            client, target.method, target.url, target.headers, control_body, source="scan"
        )
        if control_resp is None:
            return True
        reflected = _echo_control_reflected(control_resp.status_code, control_resp.text, marker)
        logger.debug(
            "BusinessLogic echo control",
            url=target.url, status=control_resp.status_code, reflected=reflected,
        )
        return reflected

    async def _send_probe(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        param_name: str,
        param_location: str,
        probe_value_str: str,
        is_deterministic: bool = True,
    ):
        """Build and send one probe request. Returns httpx.Response or None."""
        ct = target.headers.get("content-type", "")
        # Deterministic probes = code-driven = "scan" source tag
        # LLM-hinted probes    = context-aware but still code-sent = "agent" source tag
        src = "scan" if is_deterministic else "agent"

        if param_location == "query":
            probe_url = _inject_query(target.url, param_name, probe_value_str)
            return await _send(client, target.method, probe_url, target.headers, target.body, source=src)

        if param_location == "body_graphql":
            new_body = _inject_into_graphql_variables(
                target.body or "", param_name, probe_value_str
            )
        else:
            new_body = _inject_into_body(target.body or "", param_name, probe_value_str, ct)

        if new_body is None:
            return None

        return await _send(client, target.method, target.url, target.headers, new_body, source=src)


def _cwe_for_type(test_type: str) -> str:
    _CWE_MAP = {
        "numeric_boundary":    "CWE-840",
        "privilege_escalation": "CWE-269",
        "workflow_bypass":     "CWE-841",
        "mass_assignment":     "CWE-915",
    }
    return _CWE_MAP.get(test_type, "CWE-840")


from dast.ai.coordinator import Coordinator
Coordinator.register(BusinessLogicAgent)
