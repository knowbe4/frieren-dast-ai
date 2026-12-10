"""Per-store, in-memory state of the SAML/OIDC flows seen in captured traffic.

Fed by ``SessionStore.complete_entry`` (alongside the service graph) with each entry's
:func:`dast.session.sso_detect.detect` observations. Two consumers:

- the OIDC refresh path (:mod:`dast.session.oidc_refresh`) asks which flow issued a
  scan target's expiring Bearer and refreshes it with that flow's refresh token;
- the SAML expiry path (:mod:`dast.session.saml_expiry`) asks whether an SP session
  established by a SAMLResponse has since expired.

Nothing here is persisted: the tracker is never serialised into a session file, its
``repr`` omits secrets, and :meth:`SsoTracker.snapshot` (the only export) redacts every
token with :func:`dast.utils.redact.redact_secret`. A SAML assertion's value is never
held at all — only its digest — so it cannot be replayed even by mistake.
"""

from __future__ import annotations

import hashlib
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

from dast.session.sso_detect import (
    OidcAuthorizeObservation,
    OidcTokenObservation,
    SamlRequestObservation,
    SamlResponseObservation,
    detect,
)
from dast.utils.logger import get_logger
from dast.utils.redact import redact_secret

logger = get_logger(__name__)


def token_digest(token: str) -> str:
    """Stable, non-reversible handle for a token (lets us map a Bearer to its flow
    without keeping every token value ever issued)."""
    return hashlib.sha256((token or "").encode("utf-8")).hexdigest()[:24]


@dataclass
class OidcFlow:
    """One OIDC client's token-endpoint relationship (key: token endpoint + client_id)."""

    token_endpoint: str
    client_id: str
    client_auth: str
    token_type: str = "Bearer"
    access_exp: Optional[float] = None
    updated_at: float = 0.0
    issued_digests: Set[str] = field(default_factory=set)
    rp_hosts: Set[str] = field(default_factory=set)
    refresh_dead: bool = False
    last_failure: str = ""
    retry_after: float = 0.0
    refresh_count: int = 0
    relogin_requested: bool = False
    access_token: str = field(repr=False, default="")
    refresh_token: str = field(repr=False, default="")
    client_secret: str = field(repr=False, default="")
    basic_header: str = field(repr=False, default="")

    @property
    def key(self) -> str:
        return f"{self.token_endpoint}|{self.client_id}"

    @property
    def can_refresh(self) -> bool:
        return bool(self.refresh_token) and not self.refresh_dead

    def record_tokens(self, access_token: str, refresh_token: str,
                      expires_at: Optional[float], now: float) -> None:
        """Adopt a new token set. A response without ``refresh_token`` keeps the current one
        (no rotation); a new one replaces it (rotation) and re-arms a dead flow."""
        if access_token:
            self.access_token = access_token
            self.issued_digests.add(token_digest(access_token))
        if refresh_token:
            if refresh_token != self.refresh_token:
                self.refresh_dead = False
                self.relogin_requested = False
                self.last_failure = ""
            self.refresh_token = refresh_token
        self.access_exp = expires_at
        self.updated_at = now

    def to_safe_dict(self) -> Dict[str, Any]:
        return {
            "token_endpoint": self.token_endpoint,
            "client_id": self.client_id,
            "client_auth": self.client_auth,
            "access_token": redact_secret(self.access_token) if self.access_token else "",
            "refresh_token": redact_secret(self.refresh_token) if self.refresh_token else "",
            "access_exp": self.access_exp,
            "rp_hosts": sorted(self.rp_hosts),
            "can_refresh": self.can_refresh,
            "refresh_dead": self.refresh_dead,
            "last_failure": self.last_failure,
            "refresh_count": self.refresh_count,
        }


@dataclass
class SamlSession:
    """An SP session established by a SAMLResponse posted to *acs_url*."""

    sp_host: str
    acs_url: str
    issuer: str = ""
    established_at: float = 0.0
    session_not_on_or_after: Optional[float] = None
    assertion_digest: str = ""
    session_cookie_names: List[str] = field(default_factory=list)
    idp_url: str = ""
    expired: bool = False
    expired_reason: str = ""
    expired_at: float = 0.0
    relogin_requested: bool = False

    def to_safe_dict(self) -> Dict[str, Any]:
        return {
            "sp_host": self.sp_host,
            "acs_url": self.acs_url,
            "issuer": self.issuer,
            "established_at": self.established_at,
            "session_not_on_or_after": self.session_not_on_or_after,
            "session_cookie_names": list(self.session_cookie_names),
            "idp_url": self.idp_url,
            "expired": self.expired,
            "expired_reason": self.expired_reason,
            "relogin_requested": self.relogin_requested,
        }


def _bare_host(host: str) -> str:
    return (host or "").split(":", 1)[0].lower()


class SsoTracker:
    """Thread-safe: observed from the store's background analyser thread, read from the
    scan worker's event loop."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._oidc: Dict[str, OidcFlow] = {}
        self._rp_hosts_by_client: Dict[str, Set[str]] = {}
        self._saml: Dict[str, SamlSession] = {}

    # ── ingestion ──────────────────────────────────────────────────────────

    def observe(self, entry: Any) -> List[Any]:
        """Fold one completed entry into the tracker. Returns the observations applied.
        Never raises."""
        observations = detect(entry)
        for observation in observations:
            try:
                if isinstance(observation, OidcAuthorizeObservation):
                    self._apply_authorize(observation)
                elif isinstance(observation, OidcTokenObservation):
                    self._apply_token(observation)
                elif isinstance(observation, SamlResponseObservation):
                    self._apply_saml_response(observation)
                elif isinstance(observation, SamlRequestObservation):
                    self._apply_saml_request(observation)
            except Exception as exc:  # noqa: BLE001 — one bad observation never breaks ingestion
                logger.warning("SSO tracker could not apply observation",
                               kind=type(observation).__name__, error=str(exc))
        return observations

    def _apply_authorize(self, obs: OidcAuthorizeObservation) -> None:
        with self._lock:
            hosts = self._rp_hosts_by_client.setdefault(obs.client_id, set())
            new = obs.rp_host and obs.rp_host not in hosts
            if obs.rp_host:
                hosts.add(obs.rp_host)
            for flow in self._oidc.values():
                if flow.client_id == obs.client_id and obs.rp_host:
                    flow.rp_hosts.add(obs.rp_host)
        if new:
            logger.info("OIDC authorization-code flow detected",
                        authorize_endpoint=obs.authorize_endpoint, client_id=obs.client_id,
                        rp_host=obs.rp_host)

    def _apply_token(self, obs: OidcTokenObservation) -> None:
        if obs.token_type.lower() not in ("bearer", ""):
            # DPoP / MAC-bound tokens cannot be refreshed by a plain replay.
            logger.info("OIDC token response ignored — token is not a plain Bearer",
                        token_endpoint=obs.token_endpoint, token_type=obs.token_type)
            return
        key = f"{obs.token_endpoint}|{obs.client_id}"
        with self._lock:
            flow = self._oidc.get(key)
            created = flow is None
            if flow is None:
                flow = OidcFlow(token_endpoint=obs.token_endpoint, client_id=obs.client_id,
                                client_auth=obs.client_auth)
                self._oidc[key] = flow
            flow.client_auth = obs.client_auth
            flow.token_type = obs.token_type
            if obs.client_secret:
                flow.client_secret = obs.client_secret
            if obs.basic_header:
                flow.basic_header = obs.basic_header
            flow.rp_hosts |= self._rp_hosts_by_client.get(obs.client_id, set())
            if obs.observed_at >= flow.updated_at:
                flow.record_tokens(obs.access_token, obs.refresh_token, obs.expires_at,
                                   obs.observed_at)
            else:
                flow.issued_digests.add(token_digest(obs.access_token))
        logger.info("OIDC token response detected" if created else "OIDC token response updated",
                    token_endpoint=obs.token_endpoint, client_id=obs.client_id,
                    client_auth=obs.client_auth, grant_type=obs.grant_type,
                    has_refresh_token=bool(obs.refresh_token),
                    access_token=redact_secret(obs.access_token))

    def _apply_saml_response(self, obs: SamlResponseObservation) -> None:
        if not obs.success or not obs.sp_host:
            logger.info("SAMLResponse without a success status ignored", acs_url=obs.acs_url)
            return
        with self._lock:
            previous = self._saml.get(obs.sp_host)
            session = SamlSession(
                sp_host=obs.sp_host, acs_url=obs.acs_url, issuer=obs.issuer,
                established_at=obs.observed_at,
                session_not_on_or_after=obs.session_not_on_or_after,
                assertion_digest=obs.assertion_digest,
                session_cookie_names=list(obs.session_cookie_names),
                idp_url=previous.idp_url if previous else "",
            )
            self._saml[obs.sp_host] = session
        logger.info("SAML SP session established" if previous is None
                    else "SAML SP session re-established",
                    sp_host=obs.sp_host, acs_url=obs.acs_url, issuer=obs.issuer,
                    session_not_on_or_after=obs.session_not_on_or_after,
                    assertion=f"sha256:{obs.assertion_digest}")

    def _apply_saml_request(self, obs: SamlRequestObservation) -> None:
        with self._lock:
            session = self._saml.get(obs.sp_host)
            if session is None:
                return  # first login, not an expiry: no SP session was established yet
            if obs.idp_url:
                session.idp_url = obs.idp_url
            if obs.observed_at <= session.established_at:
                return  # the AuthnRequest that LED to the current session
        if self.mark_saml_expired(obs.sp_host,
                                  f"SP redirected to the IdP ({obs.binding} binding)",
                                  now=obs.observed_at):
            self.request_saml_relogin(obs.sp_host)

    # ── OIDC queries / updates ─────────────────────────────────────────────

    def oidc_flows(self) -> List[OidcFlow]:
        with self._lock:
            return list(self._oidc.values())

    def oidc_flow_for_bearer(self, token: str) -> Optional[OidcFlow]:
        """The flow that issued *token*: by digest when the token response was captured,
        else by the JWT's ``iss`` (token endpoint under the issuer) and ``azp``/``client_id``
        claims. None when nothing links the token to a flow — never a guess."""
        token = (token or "").strip()
        if not token:
            return None
        digest = token_digest(token)
        with self._lock:
            flows = list(self._oidc.values())
        for flow in flows:
            if digest in flow.issued_digests:
                return flow
        try:
            from dast.utils.jwt import decode_jwt_claims
            claims = decode_jwt_claims(token) or {}
        except Exception:  # noqa: BLE001 — opaque token: no claim-based link
            return None
        issuer = str(claims.get("iss") or "").rstrip("/")
        if not issuer.startswith(("http://", "https://")):
            return None
        client = str(claims.get("azp") or claims.get("client_id") or "")
        candidates = [
            flow for flow in flows
            if (flow.token_endpoint == issuer or flow.token_endpoint.startswith(issuer + "/"))
            and (not client or client == flow.client_id)
        ]
        if not candidates:
            return None
        return max(candidates, key=lambda flow: flow.updated_at)

    # ── SAML queries / updates ─────────────────────────────────────────────

    def saml_session(self, host: str) -> Optional[SamlSession]:
        with self._lock:
            return self._saml.get(_bare_host(host))

    def mark_saml_expired(self, host: str, reason: str, now: Optional[float] = None) -> bool:
        """Flag the SP session on *host* as expired. Returns True only on the transition
        (already-expired sessions are not re-flagged, so callers request ONE re-login)."""
        with self._lock:
            session = self._saml.get(_bare_host(host))
            if session is None or session.expired:
                return False
            session.expired = True
            session.expired_reason = reason
            session.expired_at = now if now is not None else time.time()
        logger.info("SAML SP session expired", sp_host=session.sp_host, reason=reason)
        return True

    def check_saml_lifetime(self, host: str, now: Optional[float] = None) -> bool:
        """Time-based expiry: the IdP's ``SessionNotOnOrAfter`` has passed. Returns True on
        the transition to expired."""
        session = self.saml_session(host)
        if session is None or session.expired or session.session_not_on_or_after is None:
            return False
        now = now if now is not None else time.time()
        if session.session_not_on_or_after > now:
            return False
        return self.mark_saml_expired(host, "SessionNotOnOrAfter passed", now=now)

    def claim_relogin(self, host: str) -> bool:
        """True once per expiry: the caller that wins this requests the re-login."""
        with self._lock:
            session = self._saml.get(_bare_host(host))
            if session is None or not session.expired or session.relogin_requested:
                return False
            session.relogin_requested = True
            return True

    def request_saml_relogin(self, host: str) -> bool:
        """Request ONE re-login for an expired SP session (never by re-posting the captured
        assertion — it is single-use). Returns True when a re-login was queued."""
        if not self.claim_relogin(host):
            return False
        session = self.saml_session(host)
        if session is None:
            return False
        from dast.session.sso_relogin import request_sso_relogin
        return request_sso_relogin(session.sp_host, protocol="saml", endpoint=session.acs_url,
                                   reason=session.expired_reason)

    def claim_oidc_relogin(self, flow: OidcFlow) -> bool:
        """True once per dead refresh token: the caller that wins requests the re-login."""
        with self._lock:
            if not flow.refresh_dead or flow.relogin_requested:
                return False
            flow.relogin_requested = True
            return True

    # ── export ─────────────────────────────────────────────────────────────

    def snapshot(self) -> Dict[str, Any]:
        """Dashboard/log-safe view: every token redacted, no assertion values."""
        with self._lock:
            return {
                "oidc": [flow.to_safe_dict() for flow in self._oidc.values()],
                "saml": [session.to_safe_dict() for session in self._saml.values()],
            }

    def __repr__(self) -> str:
        with self._lock:
            return f"SsoTracker(oidc_flows={len(self._oidc)}, saml_sessions={len(self._saml)})"


def tracker_for(store: Any) -> Optional[SsoTracker]:
    """The store's tracker, or None for stores without one (tests, MCP stubs)."""
    tracker = getattr(store, "sso_tracker", None)
    return tracker if isinstance(tracker, SsoTracker) else None
