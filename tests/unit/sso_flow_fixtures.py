"""Captured-flow fixtures for the SAML/OIDC session-keeping tests.

Each builder returns a ``ProxyEntry`` shaped exactly like what the proxy records for that
step of a real flow (Keycloak-style OIDC code flow + refresh, and a SAML 2.0 POST-binding
login). Times are relative to *now* so token lifetimes stay meaningful; every token is a
synthetic value that only these tests know.
"""

from __future__ import annotations

import base64
import json
import time
from typing import Dict, Optional
from urllib.parse import urlencode, urlparse

from dast.proxy.session_store import ProxyEntry

IDP = "https://idp.example.test/realms/acme"
TOKEN_ENDPOINT = f"{IDP}/protocol/openid-connect/token"
AUTHORIZE_ENDPOINT = f"{IDP}/protocol/openid-connect/auth"
RP = "https://app.example.test"
CLIENT_ID = "acme-web"
CLIENT_SECRET = "s3cr3t-client-value-0001"
REFRESH_TOKEN = "rt-0001-captured-refresh-token-value-abcdefgh"

SP = "https://portal.example.test"
ACS_URL = f"{SP}/saml/acs"
SAML_IDP_SSO = "https://sso.example.test/adfs/ls/"

_COUNTER = {"n": 0}


def _b64url(doc: Dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(doc).encode()).rstrip(b"=").decode()


def jwt(exp: float, *, iss: str = IDP, azp: str = CLIENT_ID, iat: Optional[float] = None,
        jti: str = "") -> str:
    claims = {"iss": iss, "azp": azp, "sub": "user-1", "exp": int(exp),
              "iat": int(iat if iat is not None else exp - 300)}
    if jti:
        claims["jti"] = jti
    return f"{_b64url({'alg': 'RS256', 'typ': 'JWT'})}.{_b64url(claims)}.c2ln"


def entry(method: str, url: str, *, request_headers: Optional[Dict[str, str]] = None,
          request_body: bytes = b"", status: int = 200,
          response_headers: Optional[Dict[str, str]] = None, response_body: bytes = b"",
          source: str = "proxy", ts: Optional[float] = None,
          probe_payload: Optional[str] = None) -> ProxyEntry:
    _COUNTER["n"] += 1
    parsed = urlparse(url)
    return ProxyEntry(
        id=f"sso-{_COUNTER['n']}", method=method, url=url, host=parsed.netloc,
        path=parsed.path + (f"?{parsed.query}" if parsed.query else ""),
        request_headers=dict(request_headers or {}), request_body=request_body or None,
        response_status=status, response_headers=dict(response_headers or {}),
        response_body=response_body, ts=ts if ts is not None else time.time(), source=source,
        probe_payload=probe_payload,
    )


# ── OIDC ───────────────────────────────────────────────────────────────────

def oidc_login_redirect(ts: Optional[float] = None) -> ProxyEntry:
    """The RP bouncing an unauthenticated browser to the IdP's authorize endpoint."""
    query = urlencode({"response_type": "code", "client_id": CLIENT_ID,
                       "redirect_uri": f"{RP}/oauth/callback", "scope": "openid profile",
                       "state": "st-1", "code_challenge": "cc", "code_challenge_method": "S256"})
    return entry("GET", f"{RP}/dashboard", status=302,
                 response_headers={"location": f"{AUTHORIZE_ENDPOINT}?{query}"}, ts=ts)


def oidc_code_exchange(access_token: str, *, refresh_token: str = REFRESH_TOKEN,
                       client_auth: str = "post", expires_in: int = 300,
                       ts: Optional[float] = None) -> ProxyEntry:
    """The authorization-code grant against the token endpoint (confidential client)."""
    form = {"grant_type": "authorization_code", "code": "auth-code-1",
            "redirect_uri": f"{RP}/oauth/callback", "code_verifier": "verifier-1"}
    headers = {"content-type": "application/x-www-form-urlencoded"}
    if client_auth == "post":
        form.update({"client_id": CLIENT_ID, "client_secret": CLIENT_SECRET})
    elif client_auth == "basic":
        headers["authorization"] = "Basic " + base64.b64encode(
            f"{CLIENT_ID}:{CLIENT_SECRET}".encode()).decode()
    else:
        form["client_id"] = CLIENT_ID
    doc = {"access_token": access_token, "expires_in": expires_in, "token_type": "Bearer",
           "refresh_expires_in": 1800, "id_token": jwt(time.time() + expires_in),
           "scope": "openid profile"}
    if refresh_token:
        doc["refresh_token"] = refresh_token
    return entry("POST", TOKEN_ENDPOINT, request_headers=headers,
                 request_body=urlencode(form).encode(),
                 response_headers={"content-type": "application/json"},
                 response_body=json.dumps(doc).encode(), ts=ts)


def api_call(access_token: str, path: str = "/api/orders?page=1",
             ts: Optional[float] = None) -> ProxyEntry:
    return entry("GET", f"{RP}{path}", request_headers={"authorization": f"Bearer {access_token}"},
                 response_headers={"content-type": "application/json"},
                 response_body=b'{"orders": []}', ts=ts)


# ── SAML ───────────────────────────────────────────────────────────────────

def saml_response_xml(*, session_not_on_or_after: str = "",
                      status: str = "urn:oasis:names:tc:SAML:2.0:status:Success") -> str:
    session_attr = (f' SessionNotOnOrAfter="{session_not_on_or_after}"'
                    if session_not_on_or_after else "")
    return (
        '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
        'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1" Version="2.0" '
        f'Destination="{ACS_URL}">'
        "<saml:Issuer>https://sso.example.test/adfs/services/trust</saml:Issuer>"
        f'<samlp:Status><samlp:StatusCode Value="{status}"/></samlp:Status>'
        '<saml:Assertion ID="_a1"><saml:Issuer>https://sso.example.test/adfs/services/trust'
        "</saml:Issuer><saml:Subject><saml:NameID>user@example.test</saml:NameID></saml:Subject>"
        f'<saml:AuthnStatement AuthnInstant="2026-12-10T10:00:00Z"{session_attr}/>'
        "</saml:Assertion></samlp:Response>"
    )


def saml_acs_post(*, session_not_on_or_after: str = "", ts: Optional[float] = None,
                  status: str = "urn:oasis:names:tc:SAML:2.0:status:Success") -> ProxyEntry:
    """The browser auto-posting the IdP's SAMLResponse to the SP's ACS URL."""
    saml_value = base64.b64encode(saml_response_xml(
        session_not_on_or_after=session_not_on_or_after, status=status).encode()).decode()
    body = urlencode({"SAMLResponse": saml_value, "RelayState": "/home"}).encode()
    return entry("POST", ACS_URL,
                 request_headers={"content-type": "application/x-www-form-urlencoded"},
                 request_body=body, status=302,
                 response_headers={"location": f"{SP}/home",
                                   "set-cookie": "PORTALSESSION=abc123; Path=/; HttpOnly"},
                 ts=ts)


def saml_sp_redirect_to_idp(*, ts: Optional[float] = None, source: str = "proxy",
                            probe_payload: Optional[str] = None) -> ProxyEntry:
    """The SP answering an unauthenticated request with an HTTP-Redirect AuthnRequest."""
    location = f"{SAML_IDP_SSO}?SAMLRequest=fZJdT8IwFIb%2FSu%2B&RelayState=%2Faccount"
    return entry("GET", f"{SP}/account", status=302, response_headers={"location": location},
                 ts=ts, source=source, probe_payload=probe_payload)


def saml_sp_autopost_form(ts: Optional[float] = None) -> ProxyEntry:
    """POST-binding variant: a 200 HTML page that auto-submits the AuthnRequest."""
    html = (f'<html><body onload="document.forms[0].submit()"><form method="post" '
            f'action="{SAML_IDP_SSO}"><input type="hidden" name="SAMLRequest" value="PHNh"/>'
            "</form></body></html>").encode()
    return entry("GET", f"{SP}/reports", response_headers={"content-type": "text/html"},
                 response_body=html, ts=ts)
