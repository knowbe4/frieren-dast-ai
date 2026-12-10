"""Hand an SSO session that cannot be refreshed in place to the existing re-login path.

A SAML SP session cannot be refreshed by re-posting the captured assertion: assertions are
single-use (the SP rejects a replayed ID) and short-lived, so a replay is never attempted.
An OIDC flow whose refresh token was rejected is in the same position. In both cases the
only valid recovery is a fresh interactive login, which this module requests through the
machinery that already owns logins:

- the login journal records an ``expired`` outcome (informational — it does not
  invalidate the learned login endpoint/strategy, the login itself still works);
- the login coordinator forwards the request to the scan-time
  :class:`~dast.session.refresh_worker.SessionRefreshWorker`, whose cooldown and
  circuit breaker decide whether a re-login actually runs (profile replay / AuthAgent).

When no refresh worker is registered (proxy started without auth credentials) or its
breaker is tripped, the operator is told in the Logs tab to re-login via the Browse tab.
"""

from __future__ import annotations

from dast.proxy.plugin_manager import log_event
from dast.session import login_journal
from dast.session.login_coordinator import get_login_coordinator
from dast.utils.logger import get_logger

logger = get_logger(__name__)


def request_sso_relogin(host: str, *, protocol: str, endpoint: str, reason: str) -> bool:
    """Record the expiry and ask for a re-login. Returns True when a re-login was queued.

    *protocol* is ``"saml"`` or ``"oidc"``; *endpoint* the ACS URL / token endpoint (a URL,
    never a token). Never raises."""
    message = f"{protocol.upper()} session on {host} expired ({reason})"
    try:
        login_journal.record(host, "expired", strategy=f"{protocol}_sso", endpoint=endpoint,
                             reason=reason)
    except Exception as exc:  # noqa: BLE001 — journaling is best-effort
        logger.warning("SSO expiry could not be journaled", host=host, error=str(exc))
    queued = get_login_coordinator().request_reauth(f"{message} — re-login required")
    if queued:
        logger.info("SSO re-login requested", host=host, protocol=protocol, reason=reason)
    else:
        log_event("sso", "warn",
                  f"{message}. Automatic re-login is unavailable (no auth credentials or the "
                  "re-auth breaker is tripped) — re-login via the Browse tab to keep the scan "
                  "authenticated.", source="plugin")
        logger.warning("SSO session expired and no automatic re-login is available",
                       host=host, protocol=protocol, reason=reason)
    return queued
