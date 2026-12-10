"""OIDC refresh-token grant against a token endpoint observed in captured traffic.

When a scan target's access token is expired or inside the expiry margin and no fresher
token exists in history, the flow that issued it (see :mod:`dast.session.sso_tracker`) is
refreshed with ``grant_type=refresh_token``, mirroring the client authentication the
application itself used (HTTP Basic, ``client_secret`` in the body, or a public client).

Safety:
- The request goes ONLY to the exact token endpoint URL the application was seen using —
  never to a URL taken from response content.
- It is sent directly, not through the MITM proxy, so the refresh token and the new
  tokens never enter proxy history, the traffic archive or a saved session. Logs carry
  :func:`dast.utils.redact.redact_secret` forms only.
- One refresh per flow at a time (rotating refresh tokens are single-use: two concurrent
  grants would burn the token family). A rejected refresh token (``invalid_grant`` and
  friends) marks the flow dead so it is not retried; a transient failure backs off.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

import httpx

from dast.session.auth_provider import decode_jwt_exp, expiry_margin
from dast.session.sso_tracker import OidcFlow
from dast.utils.logger import get_logger
from dast.utils.redact import redact_secret

logger = get_logger(__name__)

# Back-off after a transient failure (network error, 5xx, unparseable body).
RETRY_BACKOFF_S = 30.0
_TIMEOUT_S = 10.0

# OAuth error codes that mean the refresh token (or the client) is no longer accepted:
# retrying cannot help, only a new interactive login can.
_PERMANENT_ERRORS = frozenset({"invalid_grant", "invalid_client", "unauthorized_client",
                               "unsupported_grant_type", "invalid_scope"})

_LOCKS: Dict[str, asyncio.Lock] = {}


@dataclass
class RefreshOutcome:
    ok: bool
    reason: str = ""
    permanent: bool = False  # refresh token rejected: a re-login is needed
    refreshed: bool = False  # a grant was actually sent and succeeded
    expires_at: Optional[float] = None
    access_token: str = field(repr=False, default="")


def flow_access_is_fresh(flow: OidcFlow, now: Optional[float] = None) -> bool:
    """The flow's current access token is usable (outside the expiry margin)."""
    if not flow.access_token:
        return False
    if flow.access_exp is None:
        return True
    now = now if now is not None else time.time()
    return flow.access_exp - expiry_margin(flow.access_exp, flow.updated_at or None) > now


def _grant_request(flow: OidcFlow) -> tuple[Dict[str, str], Dict[str, str]]:
    data = {"grant_type": "refresh_token", "refresh_token": flow.refresh_token}
    headers = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
    if flow.client_auth == "basic" and flow.basic_header:
        headers["Authorization"] = flow.basic_header
    else:
        if flow.client_id:
            data["client_id"] = flow.client_id
        if flow.client_auth == "post" and flow.client_secret:
            data["client_secret"] = flow.client_secret
    return data, headers


def _lock_for(key: str) -> asyncio.Lock:
    lock = _LOCKS.get(key)
    if lock is None:
        lock = asyncio.Lock()
        _LOCKS[key] = lock
    return lock


def reset_refresh_locks() -> None:
    """Test isolation: locks bind to the event loop that first contends them."""
    _LOCKS.clear()


def _fail(flow: OidcFlow, reason: str, *, permanent: bool, now: float) -> RefreshOutcome:
    flow.last_failure = reason
    if permanent:
        flow.refresh_dead = True
        logger.warning("OIDC refresh token rejected — re-login required",
                       token_endpoint=flow.token_endpoint, client_id=flow.client_id,
                       reason=reason, refresh_token=redact_secret(flow.refresh_token))
    else:
        flow.retry_after = now + RETRY_BACKOFF_S
        logger.warning("OIDC refresh failed — will retry after back-off",
                       token_endpoint=flow.token_endpoint, client_id=flow.client_id,
                       reason=reason, backoff_s=RETRY_BACKOFF_S)
    return RefreshOutcome(ok=False, reason=reason, permanent=permanent)


async def refresh_flow(flow: OidcFlow, *, client: Optional[httpx.AsyncClient] = None,
                       now: Optional[float] = None) -> RefreshOutcome:
    """Make *flow*'s access token fresh, sending a refresh grant only when needed.

    Returns ``ok=True`` with the (possibly unchanged) fresh access token, or ``ok=False``
    with the reason; ``permanent=True`` means the refresh token is dead. Never raises.
    A passed-in *client* is reused and never closed."""
    if flow.refresh_dead:
        return RefreshOutcome(ok=False, reason=flow.last_failure or "refresh token rejected",
                              permanent=True)
    if not flow.refresh_token:
        return RefreshOutcome(ok=False, reason="no refresh_token observed for this client")

    async with _lock_for(flow.key):
        now = now if now is not None else time.time()
        # Another worker may have refreshed while this one waited on the lock.
        if flow_access_is_fresh(flow, now):
            return RefreshOutcome(ok=True, reason="already fresh", access_token=flow.access_token,
                                  expires_at=flow.access_exp)
        if flow.refresh_dead:
            return RefreshOutcome(ok=False, reason=flow.last_failure, permanent=True)
        if now < flow.retry_after:
            return RefreshOutcome(ok=False, reason="backing off after a transient failure")

        data, headers = _grant_request(flow)
        logger.info("OIDC refresh grant", token_endpoint=flow.token_endpoint,
                    client_id=flow.client_id, client_auth=flow.client_auth,
                    refresh_token=redact_secret(flow.refresh_token))
        owned = client is None
        http = client or httpx.AsyncClient(follow_redirects=False, verify=False,
                                           timeout=httpx.Timeout(_TIMEOUT_S))
        try:
            response = await http.post(flow.token_endpoint, data=data, headers=headers)
        except Exception as exc:  # noqa: BLE001 — network failure is transient
            return _fail(flow, f"token endpoint unreachable: {type(exc).__name__}",
                         permanent=False, now=now)
        finally:
            if owned:
                await http.aclose()
        return _apply_response(flow, response, now)


def _apply_response(flow: OidcFlow, response: httpx.Response, now: float) -> RefreshOutcome:
    try:
        doc: Any = response.json()
    except ValueError:
        doc = None
    status = response.status_code
    if 200 <= status < 300:
        access = doc.get("access_token") if isinstance(doc, dict) else None
        if not isinstance(access, str) or not access:
            return _fail(flow, f"HTTP {status} without access_token", permanent=False, now=now)
        token_type = str(doc.get("token_type") or "Bearer")
        if token_type.lower() != "bearer":
            return _fail(flow, f"token_type {token_type} is not a plain Bearer",
                         permanent=True, now=now)
        expires_at = decode_jwt_exp(access)
        if expires_at is None:
            try:
                expires_in = float(doc.get("expires_in"))
                expires_at = now + expires_in if expires_in > 0 else None
            except (TypeError, ValueError):
                expires_at = None
        new_refresh = doc.get("refresh_token")
        rotated = isinstance(new_refresh, str) and bool(new_refresh) and new_refresh != flow.refresh_token
        flow.record_tokens(access, new_refresh if isinstance(new_refresh, str) else "",
                           expires_at, now)
        flow.refresh_count += 1
        flow.retry_after = 0.0
        flow.last_failure = ""
        logger.info("OIDC access token refreshed", token_endpoint=flow.token_endpoint,
                    client_id=flow.client_id, access_token=redact_secret(access),
                    expires_at=expires_at, refresh_token_rotated=rotated)
        return RefreshOutcome(ok=True, refreshed=True, access_token=access,
                              expires_at=expires_at, reason="refreshed")

    error = str(doc.get("error") or "") if isinstance(doc, dict) else ""
    reason = f"HTTP {status}" + (f" {error}" if error else "")
    permanent = error in _PERMANENT_ERRORS or (status in (400, 401) and not error)
    return _fail(flow, reason, permanent=permanent, now=now)
