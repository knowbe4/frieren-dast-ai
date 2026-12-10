"""
Cross-Session IDOR Agent — detects horizontal privilege escalation by replaying
requests from Session A using the credentials of Session B.

Requires at least two named sessions saved via the Browse tab
("Save as Session A", "Save as Session B"). The agent replays the current
request with each alternate session's cookies and auth headers. If the response
is structurally similar to the original (same status, similar body size) and
the LLM confirms the content belongs to a different user's data, it is an IDOR.

This is distinct from the existing IdorAgent (which mutates numeric/UUID IDs
within a single session). This agent keeps the URL and body identical but
swaps the entire auth context.
"""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Dict, List, Optional, Set
from urllib.parse import urlparse

import httpx

from dast.ai import bedrock_client
from dast.ai.agent_base import AgentFinding, VulnAgent
from dast.ai.prompt_safety import _sanitize_for_prompt
from dast.ai.prompt_safety import UNTRUSTED_CONTENT_DIRECTIVE, wrap_untrusted
from dast.ai.schemas import CROSS_SESSION_IDOR_SCHEMA
from dast.scanners.active_checks import _fmt_http_pair
from dast.utils.logger import get_logger

if TYPE_CHECKING:
    from dast.scanners.active_checks import CheckTarget
    from dast.scanners.collaborator import CollaboratorService
    from dast.proxy.session_store import NamedSession

logger = get_logger(__name__)

_AUTH_KEYS = frozenset({"authorization", "x-auth-token", "x-api-key", "cookie", "x-csrf-token"})
_CREDENTIAL_COMPARE_KEYS = frozenset({"authorization", "x-auth-token", "x-api-key", "cookie"})

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE
)
_HEX_ID_RE = re.compile(r"^[0-9a-f]{8,}$", re.IGNORECASE)
_VERSION_SEG_RE = re.compile(r"^v\d+$", re.IGNORECASE)
_EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")

_ID_PARAM_RE = re.compile(
    r"(?:^|_)(?:id|uid|uuid|user_?id|account_?id|order_?id|basket_?id|"
    r"invoice_?id|doc_?id|record_?id|item_?id|file_?id|owner_?id|customer_?id)$",
    re.IGNORECASE,
)

# JSON keys that identify an object or its owner.
_ID_JSON_KEYS = frozenset({
    "id", "_id", "uid", "uuid", "order_id", "orderid", "basket_id", "basketid",
    "invoice_id", "invoiceid", "record_id", "recordid", "item_id", "itemid",
    "doc_id", "docid", "file_id", "fileid",
})
_OWNER_PII_JSON_KEYS = frozenset({
    "user_id", "userid", "owner", "owner_id", "ownerid", "account_id", "accountid",
    "customer_id", "customerid", "email", "e_mail", "username", "user_name",
    "phone", "mobile", "address", "street", "ssn", "cpf", "iban",
    "credit_card", "card_number", "api_key", "apikey", "full_name", "fullname",
})
_TRIVIAL_SCALARS = frozenset({"", "null", "none", "true", "false", "0", "n/a", "undefined"})


# Cookie names that carry the session identity. Tracking/preference cookies
# (_ga, lang, theme) are often identical across users and refresh freely, so they
# must not decide who owns a request or whether two identities differ.
_SESSION_COOKIE_RE = re.compile(
    r"sess|sid|auth|token|jwt|login|account|remember|identity|user|asp\.net",
    re.IGNORECASE,
)


# Custom credential header names (X-Session-Token, X-Auth, ...) a named session
# may carry; anti-CSRF headers are per-page tokens, not the identity.
_CREDENTIAL_HEADER_RE = re.compile(r"auth|token|api[-_]?key|session|jwt", re.IGNORECASE)
_ANTI_CSRF_RE = re.compile(r"csrf|xsrf", re.IGNORECASE)


def _parse_cookie_header(value: str) -> Dict[str, str]:
    """Parse a ``Cookie`` request header into ``{name: value}`` (exact, no substrings)."""
    cookies: Dict[str, str] = {}
    for part in str(value or "").split(";"):
        name, sep, val = part.strip().partition("=")
        name = name.strip()
        if name and sep:
            cookies[name] = val.strip()
    return cookies


def _identity_cookies(cookies: Dict[str, str]) -> Dict[str, str]:
    """The session-identifying subset of ``cookies`` (all of them when none looks
    session-shaped, so an app with opaque cookie names is still compared)."""
    named = {k: v for k, v in cookies.items() if _SESSION_COOKIE_RE.search(k)}
    return named or dict(cookies)


def _credentials_differ(headers_a: Dict[str, str], headers_b: Dict[str, str]) -> bool:
    """True when the two request header maps carry distinct authentication material.

    The Cookie header is compared as parsed session-identifying name→value pairs,
    so a reordered cookie string or a refreshed tracking cookie is the SAME
    identity, while a different session cookie value is a different one."""
    def _norm(hdrs: Dict[str, str]) -> Dict[str, object]:
        norm: Dict[str, object] = {}
        for k, v in (hdrs or {}).items():
            key = k.lower()
            if key not in _CREDENTIAL_COMPARE_KEYS or not str(v).strip():
                continue
            if key == "cookie":
                parsed = _identity_cookies(_parse_cookie_header(str(v)))
                if parsed:
                    norm[key] = parsed
            else:
                norm[key] = str(v).strip()
        return norm
    return _norm(headers_a) != _norm(headers_b)


def _identify_owner(
    target_headers: Dict[str, str],
    sessions: List["NamedSession"],
) -> Optional["NamedSession"]:
    """Return the ONE named session whose credentials the request carries, or None.

    A session matches when one of its credential headers is sent with the exact
    value, or when every one of its session-identifying cookies is sent with the
    exact value (parsed name→value, never a substring of the raw header). Zero or
    several matches (e.g. only a shared tracking cookie matched) → None: the owner
    is unknown and must not be guessed for a deterministic proof."""
    hdrs_l = {k.lower(): str(v) for k, v in (target_headers or {}).items()}
    sent_cookies = _parse_cookie_header(hdrs_l.get("cookie", ""))

    def _matches(session: "NamedSession") -> bool:
        for k, v in (session.auth_headers or {}).items():
            key = k.lower()
            is_credential = key in _CREDENTIAL_COMPARE_KEYS or (
                _CREDENTIAL_HEADER_RE.search(key) and not _ANTI_CSRF_RE.search(key)
            )
            if is_credential and str(v).strip() and hdrs_l.get(key) == v:
                return True
        session_cookies = {
            name: str((c or {}).get("value", ""))
            for name, c in (session.cookies or {}).items()
        }
        identity = _identity_cookies(session_cookies)
        return bool(identity) and all(
            sent_cookies.get(name) == val for name, val in identity.items()
        )

    matches = [s for s in sessions if _matches(s)]
    return matches[0] if len(matches) == 1 else None


def _extract_resource_ids(target: "CheckTarget") -> Set[str]:
    """Extract explicit object identifiers referenced by the request URL/params.

    Distinguishes object-addressed endpoints (``/api/orders/42``,
    ``?basketId=7``) from self-scoped endpoints (``/api/me``) where Session B
    legitimately receives its own profile.
    """
    ids: Set[str] = set()
    path = urlparse(target.url).path or ""
    for seg in path.split("/"):
        seg = seg.strip()
        if not seg or _VERSION_SEG_RE.match(seg):
            continue
        if seg.isdigit() or _UUID_RE.match(seg) or _HEX_ID_RE.match(seg):
            ids.add(seg.lower())
    for p in (target.params or []):
        name = str(p.get("name", "") or "")
        val = str(p.get("value", "") or "").strip()
        if not val or val.lower() in _TRIVIAL_SCALARS:
            continue
        if _ID_PARAM_RE.search(name) or _UUID_RE.match(val):
            ids.add(val.lower())
    return ids


def _extract_json_identity_fields(body_text: str) -> Optional[Dict[str, Set[str]]]:
    """Parse JSON and collect non-trivial ID and owner/PII scalar values.

    Returns ``None`` when ``body_text`` is not valid JSON.
    """
    if not body_text or len(body_text) > 131_072:
        return None
    try:
        parsed = json.loads(body_text)
    except (ValueError, TypeError):
        return None
    if not isinstance(parsed, (dict, list)):
        return None

    collected: Dict[str, Set[str]] = {}
    visited = 0

    def _walk(node, depth: int) -> None:
        nonlocal visited
        if depth > 6 or visited >= 500:
            return
        visited += 1
        if isinstance(node, dict):
            for k, v in node.items():
                kl = str(k).strip().lower()
                if isinstance(v, (dict, list)):
                    _walk(v, depth + 1)
                    continue
                if isinstance(v, bool) or v is None:
                    continue
                sval = str(v).strip()
                sval_l = sval.lower()
                if sval_l in _TRIVIAL_SCALARS or len(sval) > 120:
                    continue
                if kl in _ID_JSON_KEYS or kl in _OWNER_PII_JSON_KEYS:
                    collected.setdefault(kl, set()).add(sval_l)
                if _EMAIL_RE.match(sval):
                    collected.setdefault("__email__", set()).add(sval_l)
        elif isinstance(node, list):
            for item in node[:50]:
                _walk(item, depth + 1)

    _walk(parsed, 0)
    return collected


def _deterministic_idor_proof(
    baseline_text: str,
    probe_text: str,
    resource_ids: Set[str],
) -> Optional[str]:
    """Deterministic proof that Session B received Session A's private JSON object.

    Requires:
      1. Explicit resource ID(s) in the request (rules out ``/api/me``),
      2. Both responses parse as JSON,
      3. Session B's response contains the SAME requested resource ID value as
         Session A's response, AND
      4. At least one additional owner/PII field (email, username, user_id,
         account_id, phone, address, etc.) matches identically across both
         responses — proving the same owner's record was leaked rather than
         Session B's own data or a generic static status payload.
    """
    if not resource_ids:
        return None
    fields_a = _extract_json_identity_fields(baseline_text)
    fields_b = _extract_json_identity_fields(probe_text)
    if not fields_a or not fields_b:
        return None

    shared_by_key: Dict[str, Set[str]] = {}
    for key in set(fields_a) & set(fields_b):
        common = fields_a[key] & fields_b[key]
        if common:
            shared_by_key[key] = common
    if not shared_by_key:
        return None

    all_shared_values = {v for vals in shared_by_key.values() for v in vals}
    matched_resource_ids = sorted(resource_ids & all_shared_values)
    if not matched_resource_ids:
        return None

    matched_owner_keys = sorted(
        k for k in shared_by_key
        if k in _OWNER_PII_JSON_KEYS or k == "__email__"
    )
    if not matched_owner_keys:
        return None

    return (
        f"requested resource ID(s) {matched_resource_ids[:3]} and identical "
        f"owner/PII field(s) {matched_owner_keys[:5]} were returned to both sessions"
    )


def _leaked_owner_fields(baseline_text: str, probe_text: str) -> Dict[str, str]:
    """The owner/PII fields Session B received identically from Session A's
    record, values masked (impact shown, data not kept)."""
    from dast.utils.redact import redact_secret

    fields_a = _extract_json_identity_fields(baseline_text)
    fields_b = _extract_json_identity_fields(probe_text)
    leaked: Dict[str, str] = {}
    for key in sorted(set(fields_a) & set(fields_b)):
        if key not in _OWNER_PII_JSON_KEYS and key != "__email__":
            continue
        common = sorted(fields_a[key] & fields_b[key])
        if common:
            leaked[key.strip("_")] = ", ".join(redact_secret(str(v)) for v in common[:3])
    return leaked


def _serves_same_resource(
    baseline_text: str,
    other_text: str,
    resource_ids: Set[str],
) -> bool:
    """True when ``other_text`` demonstrably is the baseline's resource: an
    identical non-empty body, or the same requested resource ID plus identical
    owner/PII JSON fields (the same oracle as the deterministic IDOR proof)."""
    if baseline_text and baseline_text.strip() and other_text == baseline_text:
        return True
    return _deterministic_idor_proof(baseline_text, other_text, resource_ids) is not None


_SYSTEM_CROSS_SESSION = """\
You are a web application security analyst reviewing a potential horizontal privilege escalation (IDOR).
Two HTTP responses are shown for the exact same URL:
- Baseline: sent with Session A credentials (the legitimate owner).
- Probe: sent with Session B credentials (a different user).

Determine if the probe response exposes data that belongs to Session A and should NOT be accessible to Session B.

Respond ONLY with JSON: {"confirmed": true|false, "reasoning": "<one sentence>"}

confirmed=true when:
- Probe response returns the same personal/private data as the baseline (same user record, order, file, etc.)
- Probe response is a 200 with meaningful body content from Session A's resource
- Data clearly belongs to a specific user/account (IDs, emails, names, tokens match the baseline)

confirmed=false when:
- Probe response is 401, 403, 404 or empty — server enforces access control correctly
- Probe response returns Session B's own data (different user data, not Session A's)
- Endpoint is a public resource intentionally accessible to all authenticated users
- Responses differ significantly in content — different objects, not the same resource leaked
""" + UNTRUSTED_CONTENT_DIRECTIVE


async def _llm_evaluate(
    url: str,
    session_a_name: str,
    session_b_name: str,
    baseline_text: str,
    probe_text: str,
    baseline_status: int,
    probe_status: int,
    unauth_status: Optional[int] = None,
) -> tuple[bool, str]:
    try:
        unauth_line = f"Unauthenticated control status: {unauth_status}\n" if unauth_status is not None else ""
        user = (
            f"URL: {_sanitize_for_prompt(url, 200)}\n"
            f"Session A (owner): {session_a_name}\n"
            f"Session B (attacker): {session_b_name}\n"
            f"{unauth_line}\n"
            f"--- Baseline response (Session A, status {baseline_status}) ---\n"
            f"{wrap_untrusted(baseline_text, 'target_response', 800)}\n"
            f"--- Probe response (Session B, status {probe_status}) ---\n"
            f"{wrap_untrusted(probe_text, 'target_response', 800)}\n"
        )
        import asyncio
        loop = asyncio.get_running_loop()
        result = await loop.run_in_executor(
            None,
            lambda: bedrock_client.invoke_json(
                system=_SYSTEM_CROSS_SESSION,
                user=user,
                model_id=bedrock_client.get_validation_model(),
                max_tokens=512,
                schema=CROSS_SESSION_IDOR_SCHEMA,
                purpose="idor_cross_session",
            ),
        )
        return bool(result.get("confirmed", False)), str(result.get("reasoning", ""))
    except Exception as exc:
        logger.debug("CrossSessionIdor LLM call failed", error=str(exc))
        return False, ""


def _build_session_headers(
    original_headers: Dict[str, str],
    session: "NamedSession",
) -> Dict[str, str]:
    """Replace auth headers and cookie header with the named session's credentials."""
    # Drop the owner/attacker CSRF token too: a stale token from the original request
    # would 403 the replayed probe, so we refresh it from THIS identity's own cookies below.
    headers = {k: v for k, v in original_headers.items() if k.lower() not in _AUTH_KEYS}
    headers.update(session.auth_headers)
    if session.cookies:
        cookie_str = "; ".join(
            f"{name}={c['value']}" for name, c in session.cookies.items()
        )
        if cookie_str:
            headers["cookie"] = cookie_str
        # Mirror this identity's CSRF cookie into X-CSRF-Token so cross-tenant WRITE
        # probes are not blanket-403'd by a CSRF-protected SPA (shared injector).
        try:
            from dast.proxy.auth_headers import inject_csrf
            inject_csrf(headers, session.cookies, refresh=True)
        except Exception:
            pass
    return headers


def _responses_similar(baseline_status: int, baseline_len: int,
                        probe_status: int, probe_len: int) -> bool:
    """Quick structural pre-filter before the deterministic/LLM oracle."""
    if probe_status not in (200, 201, 206):
        return False
    if baseline_len == 0:
        return False
    ratio = probe_len / baseline_len
    return 0.7 < ratio < 1.4


class CrossSessionIdorAgent(VulnAgent):
    name = "Cross-Session IDOR Agent"
    attack_type = "cross_session_idor"
    description = (
        "Detects horizontal privilege escalation by replaying requests from Session A "
        "using Session B credentials. Uses a deterministic auth-boundary + JSON "
        "ownership oracle first (works without AI) and falls back to LLM evaluation "
        "on ambiguous responses."
    )

    async def run(
        self,
        target: "CheckTarget",
        client: "httpx.AsyncClient",
        collaborator: Optional["CollaboratorService"] = None,
    ) -> List[AgentFinding]:
        sessions: List["NamedSession"] = list(target.named_sessions or [])
        if len(sessions) < 2:
            return []

        # Only test requests that are likely to return user-specific data
        method = (target.method or "GET").upper()
        if method not in ("GET", "POST", "PUT", "PATCH"):
            return []

        # Baseline: send with original headers (Session A's context)
        from dast.scanners.active_checks import _send
        baseline_resp = await _send(
            client, method, target.url, target.headers, target.body
        )
        if baseline_resp is None or baseline_resp.status_code not in (200, 201, 206):
            return []

        baseline_status = baseline_resp.status_code
        baseline_text = baseline_resp.text
        baseline_len = len(baseline_resp.content)

        resource_ids = _extract_resource_ids(target)

        # Unauthenticated control on safe reads (GET): if the endpoint serves
        # the owner's SAME resource with no credentials at all, it is a public
        # resource — NOT a cross-session IDOR. Conversely, 401/403 proves an
        # authentication boundary exists. A similar-size 200 that does not carry
        # the owner's data (a 200 {"error": ...} reply, an SPA shell) proves
        # neither: continue with unauth_denied=False (LLM path). The control is
        # sent without the shared client's cookie jar, or a cookie the target
        # set earlier would ride along and make it authenticated.
        unauth_status: Optional[int] = None
        unauth_denied = False
        if method == "GET":
            stripped_headers = {
                k: v for k, v in (target.headers or {}).items()
                if k.lower() not in _AUTH_KEYS
            }
            unauth_resp = await _send(
                client, "GET", target.url, stripped_headers, None, use_cookie_jar=False,
            )
            if unauth_resp is not None:
                unauth_status = unauth_resp.status_code
                if unauth_resp.status_code in (401, 403):
                    unauth_denied = True
                elif _responses_similar(
                    baseline_status, baseline_len,
                    unauth_resp.status_code, len(unauth_resp.content),
                ) and _serves_same_resource(baseline_text, unauth_resp.text, resource_ids):
                    return []

        # Identify which named session matches the current request headers
        # (Session A). When no session matches exactly, the owner is unknown: keep
        # sessions[0] as the nominal owner for the LLM path (pre-existing
        # behaviour) but never assert ownership in a deterministic proof.
        matched_owner = _identify_owner(target.headers or {}, sessions)
        owner_known = matched_owner is not None
        owner = matched_owner or sessions[0]
        others = [s for s in sessions if s.name != owner.name]

        findings: List[AgentFinding] = []

        for other_session in others:
            probe_headers = _build_session_headers(target.headers, other_session)
            if not _credentials_differ(target.headers, probe_headers):
                continue

            # Jar-less: the probe must carry ONLY the alternate session's
            # credentials (a bearer-only session would otherwise pick up the
            # owner's session cookie from the shared client's jar).
            probe_resp = await _send(
                client, method, target.url, probe_headers, target.body,
                use_cookie_jar=False,
            )
            if probe_resp is None:
                continue

            if not _responses_similar(baseline_status, baseline_len,
                                       probe_resp.status_code, len(probe_resp.content)):
                continue

            baseline_req_text, baseline_resp_text = _fmt_http_pair(baseline_resp)
            probe_req_text, probe_resp_text = _fmt_http_pair(probe_resp)

            # Deterministic-first proof (safe GET + unauth 401/403 + explicit
            # resource ID + identical owner/PII JSON fields across sessions).
            det_proof = (
                _deterministic_idor_proof(baseline_text, probe_resp.text, resource_ids)
                if (method == "GET" and unauth_denied and owner_known)
                else None
            )
            if det_proof:
                findings.append(AgentFinding(
                    title=f"Horizontal Privilege Escalation (IDOR) — {method} {target.url}",
                    severity="high",
                    cwe="CWE-639",
                    attack_type="cross_session_idor",
                    evidence=(
                        f"Deterministic cross-session IDOR on {method} {target.url}:\n"
                        f"  1. Session '{owner.name}' (owner) → HTTP {baseline_status}\n"
                        f"  2. Unauthenticated control → HTTP {unauth_status} (auth enforced)\n"
                        f"  3. Session '{other_session.name}' (alternate user) → HTTP {probe_resp.status_code}: "
                        f"{det_proof}."
                    ),
                    payload=f"(session swap: {owner.name} → {other_session.name})",
                    parameter="session",
                    url=target.url,
                    request_method=method,
                    confirmed=True,
                    bypass_validation=True,
                    reasoning=det_proof,
                    # Demonstrated impact (PoE 4): which of the owner's fields
                    # the other account read — masked, never stored in clear.
                    extracted_data={
                        "note": (f"session '{other_session.name}' read session "
                                 f"'{owner.name}''s record (values masked)"),
                        **_leaked_owner_fields(baseline_text, probe_resp.text),
                    },
                    raw_request=baseline_req_text,
                    raw_response=baseline_resp_text,
                    probe_request=probe_req_text,
                    probe_response=probe_resp_text,
                ))
                continue

            # Ambiguous case (HTML body, write method, or non-PII JSON): fall
            # back to LLM evaluation (gated by purpose_gate "idor_cross_session"
            # and routed through Red-Team Closed-Question Judge).
            confirmed, reasoning = await _llm_evaluate(
                url=target.url,
                session_a_name=owner.name,
                session_b_name=other_session.name,
                baseline_text=baseline_text,
                probe_text=probe_resp.text,
                baseline_status=baseline_status,
                probe_status=probe_resp.status_code,
                unauth_status=unauth_status,
            )
            if not confirmed:
                continue

            findings.append(AgentFinding(
                title=f"Horizontal Privilege Escalation (IDOR) — {method} {target.url}",
                severity="high",
                cwe="CWE-639",
                attack_type="cross_session_idor",
                evidence=(
                    f"Session '{other_session.name}' accessed a resource owned by "
                    f"'{owner.name}' — {reasoning}"
                ),
                payload=f"(session swap: {owner.name} → {other_session.name})",
                parameter="session",
                url=target.url,
                request_method=method,
                bypass_validation=False,
                reasoning=reasoning,
                raw_request=baseline_req_text,
                raw_response=baseline_resp_text,
                probe_request=probe_req_text,
                probe_response=probe_resp_text,
            ))

        return findings


from dast.ai.coordinator import Coordinator
Coordinator.register(CrossSessionIdorAgent)
