"""Recognise SAML and OIDC single-sign-on steps in ONE captured proxy entry.

Pure parsing, no state and no I/O: :func:`detect` reads an entry's request/response and
returns the SSO observations it carries. :mod:`dast.session.sso_tracker` folds them into
per-flow state that the scan path uses to keep an authenticated scan alive.

What is recognised (strict shapes only, so ordinary login APIs never match):

- OIDC authorization-code request: a URL (the request itself, or a 3xx ``Location``) whose
  query has ``response_type`` containing ``code`` plus ``client_id`` and ``redirect_uri``.
- OIDC token response: a POST whose body carries ``grant_type`` (``authorization_code`` or
  ``refresh_token``) answered by a 2xx JSON body holding ``access_token``. The request is
  what tells us how the client authenticates (HTTP Basic, ``client_secret`` in the body,
  or public client), which the refresh grant must mirror.
- SAML assertion: a POST to an ACS URL whose form body carries ``SAMLResponse``. The
  assertion VALUE is never kept — only a digest, the issuer and the lifetime attributes —
  because a SAML assertion is single-use and must never be replayed.
- SAML authentication request: a 3xx whose ``Location`` carries ``SAMLRequest`` or a 2xx
  HTML auto-post form with a ``SAMLRequest`` field — the SP sending the browser to its IdP.

Secrets that the refresh grant needs (refresh token, client secret, Basic header) are
returned in fields excluded from ``repr`` so an accidental log line cannot print them.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse, urlunparse

from dast.utils.logger import get_logger

logger = get_logger(__name__)

# Entries the scanner itself produced are not the application's SSO flow.
_SCANNER_SOURCES = frozenset({"agent", "copilot", "scanner"})

# A SAMLResponse larger than this is not decoded (assertions are a few KB).
_MAX_SAML_BYTES = 256 * 1024

_TOKEN_GRANTS = frozenset({"authorization_code", "refresh_token"})


@dataclass
class OidcAuthorizeObservation:
    """The RP sent the browser to an OIDC authorization endpoint (code flow)."""

    authorize_endpoint: str
    client_id: str
    redirect_uri: str
    rp_host: str


@dataclass
class OidcTokenObservation:
    """A token endpoint answered an authorization-code or refresh-token grant."""

    token_endpoint: str
    client_id: str
    client_auth: str  # "basic" | "post" | "none"
    grant_type: str
    token_type: str
    expires_at: Optional[float]
    observed_at: float
    access_token: str = field(repr=False, default="")
    refresh_token: str = field(repr=False, default="")
    client_secret: str = field(repr=False, default="")
    basic_header: str = field(repr=False, default="")


@dataclass
class SamlResponseObservation:
    """A SAMLResponse was posted to the SP's ACS URL (an SP session was established)."""

    acs_url: str
    sp_host: str
    issuer: str
    success: bool
    session_not_on_or_after: Optional[float]
    assertion_digest: str
    session_cookie_names: List[str]
    observed_at: float


@dataclass
class SamlRequestObservation:
    """The SP sent the browser to its IdP with an AuthnRequest (login needed)."""

    sp_host: str
    idp_url: str
    binding: str  # "redirect" | "post"
    observed_at: float


Observation = Any  # one of the four dataclasses above


def _field(entry: Any, name: str) -> Any:
    if isinstance(entry, dict):
        return entry.get(name)
    return getattr(entry, name, None)


def _header(headers: Optional[Dict[str, Any]], name: str) -> str:
    for key, value in (headers or {}).items():
        if str(key).lower() == name:
            if isinstance(value, list):
                return str(value[0]) if value else ""
            return str(value)
    return ""


def _set_cookie_values(headers: Optional[Dict[str, Any]]) -> List[str]:
    values: List[str] = []
    for key, value in (headers or {}).items():
        if str(key).lower() == "set-cookie":
            values.extend(value if isinstance(value, list) else [value])
    return [str(v) for v in values]


def _strip_query(url: str) -> str:
    parsed = urlparse(url)
    return urlunparse(parsed._replace(query="", fragment=""))


def _first(qs: Dict[str, List[str]], name: str) -> str:
    values = qs.get(name) or []
    return values[0] if values else ""


def _request_form(entry: Any) -> Dict[str, List[str]]:
    """Request body as a form map: urlencoded, or a flat JSON object (some SPAs post JSON)."""
    body = _field(entry, "request_body") or b""
    if isinstance(body, str):
        body = body.encode("utf-8", errors="replace")
    if not body:
        return {}
    text = body[:_MAX_SAML_BYTES * 2].decode("utf-8", errors="replace").strip()
    if text.startswith("{"):
        try:
            doc = json.loads(text)
        except ValueError:
            return {}
        if not isinstance(doc, dict):
            return {}
        return {str(k): [str(v)] for k, v in doc.items() if isinstance(v, (str, int, float))}
    return parse_qs(text, keep_blank_values=True)


def _response_json(entry: Any) -> Optional[Dict[str, Any]]:
    body = _field(entry, "response_body") or b""
    if isinstance(body, str):
        body = body.encode("utf-8", errors="replace")
    text = body[:65536].decode("utf-8", errors="replace").strip()
    if not text.startswith("{"):
        return None
    try:
        doc = json.loads(text)
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


def _decode_basic(header_value: str) -> Tuple[str, str]:
    """(client_id, client_secret) from an ``Authorization: Basic`` value, or ("", "")."""
    value = header_value.strip()
    if not value.lower().startswith("basic "):
        return "", ""
    try:
        raw = base64.b64decode(value[6:].strip(), validate=False).decode("utf-8", errors="replace")
    except (binascii.Error, ValueError):
        return "", ""
    client_id, _, secret = raw.partition(":")
    from urllib.parse import unquote
    return unquote(client_id), unquote(secret)


def _jwt_exp(token: str) -> Optional[float]:
    from dast.session.auth_provider import decode_jwt_exp
    return decode_jwt_exp(token)


def _detect_authorize(url: str) -> Optional[OidcAuthorizeObservation]:
    parsed = urlparse(url or "")
    if not parsed.query:
        return None
    qs = parse_qs(parsed.query, keep_blank_values=True)
    response_type = _first(qs, "response_type").split()
    client_id = _first(qs, "client_id")
    redirect_uri = _first(qs, "redirect_uri")
    if "code" not in response_type or not client_id or not redirect_uri:
        return None
    return OidcAuthorizeObservation(
        authorize_endpoint=_strip_query(url),
        client_id=client_id,
        redirect_uri=redirect_uri,
        rp_host=(urlparse(redirect_uri).hostname or "").lower(),
    )


def _detect_token(entry: Any, now: float) -> Optional[OidcTokenObservation]:
    if str(_field(entry, "method") or "").upper() != "POST":
        return None
    status = int(_field(entry, "response_status") or 0)
    if not 200 <= status < 300:
        return None
    form = _request_form(entry)
    grant_type = _first(form, "grant_type")
    if grant_type not in _TOKEN_GRANTS:
        return None
    doc = _response_json(entry)
    if not doc or not isinstance(doc.get("access_token"), str) or not doc["access_token"]:
        return None

    basic = _header(_field(entry, "request_headers"), "authorization")
    basic_id, basic_secret = _decode_basic(basic)
    body_secret = _first(form, "client_secret")
    if basic_id:
        client_auth, client_id = "basic", basic_id
    elif body_secret:
        client_auth, client_id = "post", _first(form, "client_id")
    else:
        client_auth, client_id = "none", _first(form, "client_id")

    access_token = doc["access_token"]
    expires_at = _jwt_exp(access_token)
    if expires_at is None:
        try:
            expires_in = float(doc.get("expires_in"))
            expires_at = now + expires_in if expires_in > 0 else None
        except (TypeError, ValueError):
            expires_at = None

    refresh_token = doc.get("refresh_token")
    return OidcTokenObservation(
        token_endpoint=_strip_query(str(_field(entry, "url") or "")),
        client_id=client_id,
        client_auth=client_auth,
        grant_type=grant_type,
        token_type=str(doc.get("token_type") or "Bearer"),
        expires_at=expires_at,
        observed_at=now,
        access_token=access_token,
        refresh_token=refresh_token if isinstance(refresh_token, str) else "",
        client_secret=body_secret if client_auth == "post" else (basic_secret if basic_id else ""),
        basic_header=basic.strip() if basic_id else "",
    )


_ISSUER_RE = re.compile(r"<(?:[\w-]+:)?Issuer\b[^>]*>\s*([^<\s][^<]*?)\s*</", re.IGNORECASE)
_SESSION_NOA_RE = re.compile(r'SessionNotOnOrAfter\s*=\s*"([^"]+)"')
_STATUS_CODE_RE = re.compile(r'<(?:[\w-]+:)?StatusCode\b[^>]*\bValue\s*=\s*"([^"]+)"', re.IGNORECASE)


def _parse_saml_time(value: str) -> Optional[float]:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def _decode_saml(value: str) -> str:
    """The XML of a POST-binding SAMLResponse (plain base64). Parsed with regexes, never an
    XML parser — the document is attacker-influenced and only three attributes are needed."""
    try:
        raw = base64.b64decode(value.strip() + "=" * (-len(value.strip()) % 4), validate=False)
    except (binascii.Error, ValueError):
        return ""
    return raw[:_MAX_SAML_BYTES].decode("utf-8", errors="replace")


def _detect_saml_response(entry: Any, now: float) -> Optional[SamlResponseObservation]:
    if str(_field(entry, "method") or "").upper() != "POST":
        return None
    form = _request_form(entry)
    saml_value = _first(form, "SAMLResponse")
    if not saml_value or len(saml_value) > _MAX_SAML_BYTES * 2:
        return None
    xml = _decode_saml(saml_value)
    issuer_match = _ISSUER_RE.search(xml)
    status_match = _STATUS_CODE_RE.search(xml)
    success = status_match is None or status_match.group(1).endswith(":Success")
    session_match = _SESSION_NOA_RE.search(xml)
    url = str(_field(entry, "url") or "")
    cookie_names: List[str] = []
    for cookie in _set_cookie_values(_field(entry, "response_headers")):
        name = cookie.split("=", 1)[0].strip()
        if name and name not in cookie_names:
            cookie_names.append(name)
    return SamlResponseObservation(
        acs_url=_strip_query(url),
        sp_host=(urlparse(url).hostname or "").lower(),
        issuer=issuer_match.group(1).strip() if issuer_match else "",
        success=success,
        session_not_on_or_after=_parse_saml_time(session_match.group(1)) if session_match else None,
        assertion_digest=hashlib.sha256(saml_value.encode("utf-8")).hexdigest()[:16],
        session_cookie_names=cookie_names,
        observed_at=now,
    )


_SAML_REQUEST_FORM_RE = re.compile(r"""name\s*=\s*["']SAMLRequest["']""", re.IGNORECASE)
_FORM_ACTION_RE = re.compile(r"""<form\b[^>]*\baction\s*=\s*["']([^"']+)["']""", re.IGNORECASE)


def _detect_saml_request(entry: Any, now: float) -> Optional[SamlRequestObservation]:
    status = int(_field(entry, "response_status") or 0)
    sp_host = str(_field(entry, "host") or "").split(":", 1)[0].lower()
    if not sp_host:
        sp_host = (urlparse(str(_field(entry, "url") or "")).hostname or "").lower()
    headers = _field(entry, "response_headers")
    if 300 <= status < 400:
        location = _header(headers, "location")
        if "SAMLRequest=" in location:
            return SamlRequestObservation(sp_host=sp_host, idp_url=_strip_query(location),
                                          binding="redirect", observed_at=now)
        return None
    if 200 <= status < 300 and "html" in _header(headers, "content-type").lower():
        body = _field(entry, "response_body") or b""
        if isinstance(body, str):
            body = body.encode("utf-8", errors="replace")
        text = body[:65536].decode("utf-8", errors="replace")
        if _SAML_REQUEST_FORM_RE.search(text):
            action = _FORM_ACTION_RE.search(text)
            return SamlRequestObservation(sp_host=sp_host,
                                          idp_url=_strip_query(action.group(1)) if action else "",
                                          binding="post", observed_at=now)
    return None


def is_scanner_entry(entry: Any) -> bool:
    """True for entries the scanner produced (agent/copilot probes, injected payloads).

    Their SSO-shaped responses are the probe's doing — an auth-bypass probe that drops the
    session cookie gets bounced to the IdP on purpose — never the application's flow."""
    if _field(entry, "probe_payload"):
        return True
    return (str(_field(entry, "source") or "") in _SCANNER_SOURCES
            or str(_field(entry, "origin") or "") in _SCANNER_SOURCES)


def detect(entry: Any, now: Optional[float] = None) -> List[Observation]:
    """Every SSO observation carried by one completed entry (often none). Never raises."""
    if entry is None or is_scanner_entry(entry):
        return []
    now = float(_field(entry, "ts") or 0.0) or (now if now is not None else time.time())
    found: List[Observation] = []
    try:
        authorize = _detect_authorize(str(_field(entry, "url") or ""))
        if authorize is None:
            status = int(_field(entry, "response_status") or 0)
            if 300 <= status < 400:
                authorize = _detect_authorize(_header(_field(entry, "response_headers"), "location"))
        if authorize is not None:
            found.append(authorize)
        for detector in (_detect_token, _detect_saml_response, _detect_saml_request):
            observation = detector(entry, now)
            if observation is not None:
                found.append(observation)
    except Exception as exc:  # noqa: BLE001 — detection must never break ingestion
        logger.warning("SSO detection failed", url=str(_field(entry, "url") or "")[:200],
                       error=str(exc))
    return found
