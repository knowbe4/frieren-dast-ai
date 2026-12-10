"""Keep an SSO-authenticated scan alive between the scan worker and the CheckTarget adapter.

:func:`keep_sso_session_alive` is the scan worker's single entry point. Two halves,
because the adapter is synchronous and must not send requests:

- :func:`ensure_fresh_sso_bearer` (async, called by the scan worker right before the
  adapter): when the entry's Bearer was issued by an observed OIDC flow and is expired or
  inside the expiry margin, and history holds nothing fresher, run the refresh-token grant.
- :func:`replacement_bearer` (sync, called by the adapter): the fresh access token the
  tracker now holds for that flow, to swap into the probe headers.

Sessions that cannot be refreshed in place — a SAML SP session past its IdP-declared
``SessionNotOnOrAfter``, or an OIDC flow whose refresh token was rejected — are handed to
the existing re-login path (:mod:`dast.session.sso_relogin`), once per expiry.
"""

from __future__ import annotations

import time
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

from dast.session.auth_provider import bearer_needs_swap, collect_host_bearer, rec_is_fresh
from dast.session.oidc_refresh import RefreshOutcome, flow_access_is_fresh, refresh_flow
from dast.session.sso_tracker import OidcFlow, token_digest, tracker_for
from dast.utils.logger import get_logger

logger = get_logger(__name__)


def _bearer_from(headers: Optional[Dict[str, Any]]) -> Tuple[Optional[str], str]:
    for key, value in (headers or {}).items():
        if str(key).lower() == "authorization":
            text = str(value).strip()
            if text.lower().startswith("bearer "):
                return key, text[7:].strip()
            return key, ""
    return None, ""


def _token_is_stale(token: str, flow: OidcFlow, now: float) -> bool:
    """JWTs carry their own ``exp`` (same margin rule as the adapter's history swap).
    Opaque tokens are judged by the flow: superseded by a newer token, or the flow's own
    ``expires_in``-derived expiry is inside the margin."""
    if token.count(".") == 2:
        return bearer_needs_swap(f"Bearer {token}", now)
    if token_digest(token) != token_digest(flow.access_token):
        return True
    return not flow_access_is_fresh(flow, now)


def replacement_bearer(store: Any, authorization: str, now: Optional[float] = None) -> Optional[str]:
    """A fresh access token from the OIDC flow that issued *authorization*'s stale Bearer,
    or None (not stale / not an observed flow / flow not fresh). No I/O; never raises."""
    try:
        tracker = tracker_for(store)
        if tracker is None:
            return None
        value = (authorization or "").strip()
        if not value.lower().startswith("bearer "):
            return None
        token = value[7:].strip()
        flow = tracker.oidc_flow_for_bearer(token)
        if flow is None:
            return None
        now = now if now is not None else time.time()
        if not _token_is_stale(token, flow, now) or not flow_access_is_fresh(flow, now):
            return None
        return flow.access_token if flow.access_token != token else None
    except Exception as exc:  # noqa: BLE001 — never break target construction
        logger.warning("SSO bearer replacement lookup failed", error=str(exc))
        return None


async def ensure_fresh_sso_bearer(store: Any, entry: Any, *, client: Any = None,
                                  now: Optional[float] = None) -> Optional[RefreshOutcome]:
    """Refresh the OIDC access token behind *entry*'s Bearer when it is about to expire.

    Returns None when nothing needed doing (no Bearer, not an observed OIDC flow, still
    fresh, or history already has a fresher token), else the :class:`RefreshOutcome`.
    Never raises."""
    try:
        tracker = tracker_for(store)
        if tracker is None:
            return None
        _, token = _bearer_from(getattr(entry, "request_headers", None))
        if not token:
            return None
        flow = tracker.oidc_flow_for_bearer(token)
        if flow is None:
            return None
        now = now if now is not None else time.time()
        if not _token_is_stale(token, flow, now) or flow_access_is_fresh(flow, now):
            return None  # nothing stale, or the adapter can already swap in the flow's token
        host = urlparse(str(getattr(entry, "url", "") or "")).hostname or ""
        history = collect_host_bearer(store, host) if host else None
        if rec_is_fresh(history, now) and history and history.get("token") != token:
            return None  # the app already refreshed it — the adapter's history swap wins
        outcome = await refresh_flow(flow, client=client, now=now)
        if not outcome.ok:
            logger.info("SSO bearer could not be refreshed before the probe",
                        url=str(getattr(entry, "url", ""))[:200], reason=outcome.reason,
                        permanent=outcome.permanent)
            if outcome.permanent and tracker.claim_oidc_relogin(flow):
                from dast.session.sso_relogin import request_sso_relogin
                request_sso_relogin(host or flow.token_endpoint, protocol="oidc",
                                    endpoint=flow.token_endpoint, reason=outcome.reason)
        return outcome
    except Exception as exc:  # noqa: BLE001 — the scan continues with the captured token
        logger.warning("SSO bearer refresh failed", error=str(exc))
        return None


def check_saml_session(store: Any, entry: Any, now: Optional[float] = None) -> bool:
    """Time-based SAML expiry for *entry*'s host: when the SP session established by a
    SAMLResponse is past ``SessionNotOnOrAfter``, mark it expired and request ONE re-login.
    Returns True when a re-login was queued. Never raises."""
    try:
        tracker = tracker_for(store)
        if tracker is None:
            return False
        host = urlparse(str(getattr(entry, "url", "") or "")).hostname or ""
        if not host or tracker.saml_session(host) is None:
            return False
        if tracker.check_saml_lifetime(host, now):
            return tracker.request_saml_relogin(host)
        return False
    except Exception as exc:  # noqa: BLE001 — the scan continues either way
        logger.warning("SAML session check failed", error=str(exc))
        return False


async def keep_sso_session_alive(store: Any, entry: Any, *, client: Any = None) -> None:
    """The scan worker's pre-probe step: refresh an expiring OIDC Bearer, and hand an
    expired SAML session to the re-login path. Never raises."""
    check_saml_session(store, entry)
    await ensure_fresh_sso_bearer(store, entry, client=client)
