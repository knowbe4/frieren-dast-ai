"""SAML/OIDC flow recognition in captured traffic."""

from __future__ import annotations

import json
import time
from urllib.parse import urlencode

from dast.session.sso_detect import (
    OidcAuthorizeObservation,
    OidcTokenObservation,
    SamlRequestObservation,
    SamlResponseObservation,
    detect,
)
from dast.session.sso_tracker import SsoTracker, token_digest

from tests.unit import sso_flow_fixtures as fx


def _only(observations, kind):
    matches = [o for o in observations if isinstance(o, kind)]
    assert len(matches) == 1, observations
    return matches[0]


# ── OIDC ───────────────────────────────────────────────────────────────────

def test_authorization_code_redirect_is_detected() -> None:
    obs = _only(detect(fx.oidc_login_redirect()), OidcAuthorizeObservation)
    assert obs.authorize_endpoint == fx.AUTHORIZE_ENDPOINT
    assert obs.client_id == fx.CLIENT_ID
    assert obs.rp_host == "app.example.test"


def test_token_response_with_refresh_token_is_detected_client_secret_post() -> None:
    access = fx.jwt(time.time() + 300)
    obs = _only(detect(fx.oidc_code_exchange(access)), OidcTokenObservation)
    assert obs.token_endpoint == fx.TOKEN_ENDPOINT
    assert obs.client_id == fx.CLIENT_ID
    assert obs.client_auth == "post"
    assert obs.grant_type == "authorization_code"
    assert obs.refresh_token == fx.REFRESH_TOKEN
    assert obs.client_secret == fx.CLIENT_SECRET
    assert obs.expires_at is not None and obs.expires_at > time.time()


def test_token_response_basic_client_auth_and_public_client() -> None:
    basic = _only(detect(fx.oidc_code_exchange(fx.jwt(time.time() + 300), client_auth="basic")),
                  OidcTokenObservation)
    assert basic.client_auth == "basic" and basic.client_id == fx.CLIENT_ID
    assert basic.basic_header.startswith("Basic ")
    public = _only(detect(fx.oidc_code_exchange(fx.jwt(time.time() + 300), client_auth="none")),
                   OidcTokenObservation)
    assert public.client_auth == "none" and public.client_secret == ""


def test_opaque_access_token_lifetime_comes_from_expires_in() -> None:
    ts = 1_000_000.0
    obs = _only(detect(fx.oidc_code_exchange("opaque-access-token-value", expires_in=600, ts=ts)),
                OidcTokenObservation)
    assert obs.expires_at == ts + 600


def test_plain_login_api_is_not_an_oidc_token_response() -> None:
    """Juice Shop / VAmPI style logins carry no grant_type — never an OIDC flow."""
    login = fx.entry("POST", "https://shop.example.test/rest/user/login",
                     request_headers={"content-type": "application/json"},
                     request_body=json.dumps({"email": "a@b.c", "password": "x"}).encode(),
                     response_headers={"content-type": "application/json"},
                     response_body=json.dumps({"access_token": "abc"}).encode())
    assert detect(login) == []


def test_failed_token_grant_is_not_detected() -> None:
    failed = fx.oidc_code_exchange(fx.jwt(time.time() + 300))
    failed.response_status = 400
    failed.response_body = b'{"error":"invalid_grant"}'
    assert not any(isinstance(o, OidcTokenObservation) for o in detect(failed))


def test_dpop_token_type_is_not_tracked() -> None:
    tracker = SsoTracker()
    dpop = fx.oidc_code_exchange(fx.jwt(time.time() + 300))
    doc = json.loads(dpop.response_body)
    doc["token_type"] = "DPoP"
    dpop.response_body = json.dumps(doc).encode()
    tracker.observe(dpop)
    assert tracker.oidc_flows() == []


# ── SAML ───────────────────────────────────────────────────────────────────

def test_saml_response_post_to_acs_is_detected_without_keeping_the_assertion() -> None:
    entry = fx.saml_acs_post(session_not_on_or_after="2026-12-10T18:00:00Z")
    obs = _only(detect(entry), SamlResponseObservation)
    assert obs.acs_url == fx.ACS_URL
    assert obs.sp_host == "portal.example.test"
    assert obs.issuer == "https://sso.example.test/adfs/services/trust"
    assert obs.success is True
    assert obs.session_not_on_or_after is not None
    assert obs.session_cookie_names == ["PORTALSESSION"]
    raw_value = entry.request_body.decode()
    assert obs.assertion_digest and obs.assertion_digest not in raw_value
    assert "SAMLResponse" not in repr(obs)


def test_saml_error_status_is_not_a_session() -> None:
    tracker = SsoTracker()
    tracker.observe(fx.saml_acs_post(status="urn:oasis:names:tc:SAML:2.0:status:Requester"))
    assert tracker.saml_session("portal.example.test") is None


def test_saml_request_redirect_and_autopost_form_are_detected() -> None:
    redirect = _only(detect(fx.saml_sp_redirect_to_idp()), SamlRequestObservation)
    assert redirect.binding == "redirect" and redirect.idp_url == fx.SAML_IDP_SSO
    form = _only(detect(fx.saml_sp_autopost_form()), SamlRequestObservation)
    assert form.binding == "post" and form.idp_url == fx.SAML_IDP_SSO


def test_scanner_probes_are_never_sso_observations() -> None:
    assert detect(fx.saml_sp_redirect_to_idp(source="agent")) == []
    assert detect(fx.saml_sp_redirect_to_idp(probe_payload="' OR 1=1--")) == []


# ── tracker ────────────────────────────────────────────────────────────────

def test_tracker_links_a_bearer_to_its_flow_by_digest_and_by_issuer() -> None:
    tracker = SsoTracker()
    tracker.observe(fx.oidc_login_redirect())
    issued = fx.jwt(time.time() + 300, jti="issued")
    tracker.observe(fx.oidc_code_exchange(issued))
    flow = tracker.oidc_flow_for_bearer(issued)
    assert flow is not None and flow.client_id == fx.CLIENT_ID
    assert token_digest(issued) in flow.issued_digests
    assert "app.example.test" in flow.rp_hosts
    # A token the proxy never saw issued (e.g. harvested from storage) links by iss + azp.
    assert tracker.oidc_flow_for_bearer(fx.jwt(time.time() + 300, jti="other")) is flow
    # Foreign issuer / other client / opaque token: no link, never a guess.
    assert tracker.oidc_flow_for_bearer(fx.jwt(time.time(), iss="https://evil.test")) is None
    assert tracker.oidc_flow_for_bearer(fx.jwt(time.time(), azp="other-client")) is None
    assert tracker.oidc_flow_for_bearer("opaque") is None


def test_refresh_grant_response_without_refresh_token_keeps_the_old_one() -> None:
    tracker = SsoTracker()
    tracker.observe(fx.oidc_code_exchange(fx.jwt(time.time() + 300), ts=time.time() - 10))
    form = {"grant_type": "refresh_token", "refresh_token": fx.REFRESH_TOKEN,
            "client_id": fx.CLIENT_ID, "client_secret": fx.CLIENT_SECRET}
    refreshed = fx.entry("POST", fx.TOKEN_ENDPOINT,
                         request_headers={"content-type": "application/x-www-form-urlencoded"},
                         request_body=urlencode(form).encode(),
                         response_headers={"content-type": "application/json"},
                         response_body=json.dumps({"access_token": fx.jwt(time.time() + 600),
                                                   "token_type": "Bearer"}).encode())
    tracker.observe(refreshed)
    (flow,) = tracker.oidc_flows()
    assert flow.refresh_token == fx.REFRESH_TOKEN
    assert len(flow.issued_digests) == 2


def test_store_feeds_the_tracker_on_complete_entry() -> None:
    from dast.proxy.session_store import SessionStore
    store = SessionStore()
    source = fx.oidc_code_exchange(fx.jwt(time.time() + 300))
    entry_id = store.new_entry(source.method, source.url, source.request_headers,
                               source.request_body)
    store.complete_entry(entry_id, 200, source.response_headers, source.response_body, 1.0)
    store._bg_executor.shutdown(wait=True)
    assert [f.client_id for f in store.sso_tracker.oidc_flows()] == [fx.CLIENT_ID]


def test_snapshot_and_repr_never_carry_token_values() -> None:
    tracker = SsoTracker()
    access = fx.jwt(time.time() + 300)
    tracker.observe(fx.oidc_code_exchange(access))
    tracker.observe(fx.saml_acs_post())
    dumped = json.dumps(tracker.snapshot()) + repr(tracker) + repr(tracker.oidc_flows()[0])
    for secret in (access, fx.REFRESH_TOKEN, fx.CLIENT_SECRET):
        assert secret not in dumped
    assert "chars)" in json.dumps(tracker.snapshot()["oidc"][0]["refresh_token"])
