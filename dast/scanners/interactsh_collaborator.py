"""
interactsh-backed out-of-band collaborator.

The built-in ``CollaboratorService`` listens on the scanner host, which a remote
target usually cannot reach (NAT, egress filtering, a laptop behind a VPN), so
the blind oracles that depend on a callback — cmdi OOB, SSRF, deserialization
URLDNS, blind XXE/XSS — silently never fire. This backend registers with an
interactsh server instead (self-hosted or ProjectDiscovery's public ones) and
exposes the SAME interface agents already use:

  - ``issue_token()``           unique, DNS-label-safe token per probe
  - ``host`` / ``port``         base interaction host (port 80) for path-style
                                templates (``http://{host}:{port}/{token}``)
  - ``callback_host(token)``    ``<token>.<correlation-id><nonce>.<domain>``
  - ``callback_url(token)``     ``http://<callback_host>/<token>``
  - ``was_hit(token)``          token-scoped hit check (sync, like the local one)
  - ``hit_protocols(token)``    which protocols carried it ({"dns"}, {"http"}, ...)
  - ``sync()``                  pull pending interactions now (async)

Attribution: interactsh reports each interaction's ``full-id`` as every label up
to and including the correlation-id label, so a per-token label
(``<token>.<cid><nonce>``) attributes even a DNS-only lookup to the exact probe.
HTTP interactions are additionally matched on the request path's first segment
(``/<token>`` or ``/<token>/xxe.dtd``), so the path-style templates that embed
only ``host``/``port`` keep working. Only tokens THIS process issued are ever
credited — a stray hit on the shared domain, or another probe's token, can never
confirm a different probe (no cross-token attribution).

Polling: one background loop per registered session (interactsh deletes
interactions once polled, so there must be exactly one poller), plus ``sync()``
for an immediate poll after an agent's settle window. Fetch + ingest run under a
lock so a loop tick and a ``sync()`` never race for the same batch.

Transport/crypto (RSA-2048 keypair, OAEP-SHA256-wrapped AES-256 key, AES-CTR per
interaction with the IV prepended) is the existing ``dast.utils.interactsh``
client, reused rather than duplicated.

SAFETY / privacy: enabling this sends every OOB probe's callback domain to the
configured interactsh server — a third party unless self-hosted. It is never on
by default; ``dast/scanners/oob_backend.py`` only selects it when the operator
opts in via scan config.
"""

from __future__ import annotations

import asyncio
import secrets
import string
from collections import OrderedDict
from typing import Any, Dict, List, Optional, Set
from urllib.parse import unquote, urlparse

from dast.utils.interactsh import InteractshSession
from dast.utils.logger import get_logger

logger = get_logger(__name__)

# Token = "dast" + 10 chars of [a-z0-9]: a valid lowercase DNS label (resolvers
# may 0x20-randomise case — matching is on the lowercased label), far shorter
# than interactsh's 33-char correlation-id window so it can never be mistaken
# for one, and ~51 bits of entropy so tokens are unguessable.
_TOKEN_PREFIX = "dast"
_TOKEN_ALPHABET = string.ascii_lowercase + string.digits
_TOKEN_RANDOM_LENGTH = 10

# Background poll cadence. Agents call sync() after their settle window, so the
# loop only needs to catch callbacks for agents that do not.
_DEFAULT_POLL_INTERVAL_SECONDS = 2.0

# Issued-token memory cap for a long-lived shared session (oldest evicted).
_MAX_TRACKED_TOKENS = 100_000


def _request_path(raw_request: str) -> str:
    """Path of an HTTP request line (``GET /a/b?x HTTP/1.1`` -> ``a/b``), lowercased,
    leading slash and query stripped; "" when the text is not an HTTP request."""
    if not raw_request:
        return ""
    first_line = raw_request.split("\n", 1)[0].strip()
    parts = first_line.split()
    if len(parts) < 2 or not parts[1].startswith("/"):
        return ""
    path = unquote(parts[1]).split("?", 1)[0].split("#", 1)[0]
    return path.lstrip("/").lower()


class InteractshCollaborator:
    """Collaborator backend backed by one registered interactsh session."""

    # Capability flags read via dast.scanners.collaborator.supports()/settle_seconds().
    supports_redirect = False   # interactsh answers with its own default body, never our 302
    supports_dns = True         # DNS-only callbacks are visible and attributable
    # Extra settle on top of an agent's own window: target -> interactsh server ->
    # our poll is a real network round-trip, unlike the in-process local listener.
    min_settle_seconds = 3.0

    def __init__(
        self,
        server_url: str = "",
        auth_token: str = "",
        poll_interval: float = _DEFAULT_POLL_INTERVAL_SECONDS,
        session: Optional[InteractshSession] = None,
    ) -> None:
        self._server_url = (server_url or "").strip().rstrip("/")
        self._auth_token = auth_token or ""
        self._poll_interval = max(0.2, float(poll_interval))
        self._session = session if session is not None else InteractshSession()
        self._base_host = ""
        self._issued: "OrderedDict[str, None]" = OrderedDict()
        self._token_protocols: Dict[str, Set[str]] = {}
        self._poll_lock = asyncio.Lock()
        self._poll_task: Optional[asyncio.Task] = None
        self._started = False

    # ── interface shared with CollaboratorService ────────────────────────────

    @property
    def host(self) -> str:
        """Base interaction host ``<correlation-id><nonce>.<domain>``."""
        return self._base_host

    @property
    def port(self) -> int:
        return 80

    @property
    def server(self) -> str:
        """The interactsh server this session registered with."""
        return getattr(self._session, "_server", "") or self._server_url

    @property
    def is_registered(self) -> bool:
        return self._started and bool(self._base_host)

    def issue_token(self) -> str:
        token = _TOKEN_PREFIX + "".join(
            secrets.choice(_TOKEN_ALPHABET) for _ in range(_TOKEN_RANDOM_LENGTH))
        self._issued[token] = None
        while len(self._issued) > _MAX_TRACKED_TOKENS:
            evicted, _ = self._issued.popitem(last=False)
            self._token_protocols.pop(evicted, None)
        return token

    def callback_host(self, token: str) -> str:
        return f"{token}.{self._base_host}" if self._base_host else token

    def callback_url(self, token: str) -> str:
        return f"http://{self.callback_host(token)}/{token}"

    def was_hit(self, token: str) -> bool:
        return bool(token) and token.lower() in self._token_protocols

    def hit_protocols(self, token: str) -> Set[str]:
        return set(self._token_protocols.get((token or "").lower(), set()))

    # ── lifecycle ────────────────────────────────────────────────────────────

    async def start(self) -> bool:
        """Register with the server and start the poll loop. False on failure
        (the caller falls back to the local collaborator)."""
        if self._started:
            return True
        servers: Optional[List[str]] = [self._server_url] if self._server_url else None
        try:
            registered = await self._session.register(servers=servers,
                                                      auth_token=self._auth_token)
        except Exception as exc:  # noqa: BLE001 — registration is best-effort
            logger.warning("interactsh collaborator registration failed",
                           server=self._server_url or "public", error=str(exc))
            return False
        base_host = urlparse(self._session.url).hostname if registered else ""
        if not base_host:
            logger.warning("interactsh collaborator registration failed",
                           server=self._server_url or "public")
            return False
        self._base_host = base_host.lower()
        self._started = True
        self._poll_task = asyncio.create_task(self._poll_loop())
        logger.info("interactsh collaborator registered", server=self.server,
                    host=self._base_host)
        return True

    async def stop(self) -> None:
        """Stop polling and deregister. Safe to call more than once."""
        task, self._poll_task = self._poll_task, None
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        if self._started:
            self._started = False
            try:
                await self._session.deregister()
            except Exception as exc:  # noqa: BLE001
                logger.warning("interactsh collaborator deregister failed", error=str(exc))
            logger.info("interactsh collaborator stopped", server=self.server)

    async def __aenter__(self) -> "InteractshCollaborator":
        if not await self.start():
            raise RuntimeError("interactsh registration failed")
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.stop()

    # ── polling ──────────────────────────────────────────────────────────────

    async def sync(self) -> int:
        """Poll once now and ingest; returns how many interactions were credited
        to an issued token."""
        if not self._started:
            return 0
        async with self._poll_lock:
            interactions = await self._session.fetch_interactions()
            return sum(1 for interaction in interactions if self._ingest(interaction))

    async def _poll_loop(self) -> None:
        while True:
            await asyncio.sleep(self._poll_interval)
            try:
                await self.sync()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 — keep polling; next tick retries
                logger.warning("interactsh collaborator poll failed", error=str(exc))

    def _ingest(self, interaction: Dict[str, Any]) -> bool:
        """Credit an interaction to the issued token(s) it carries. True when any."""
        if not isinstance(interaction, dict):
            return False
        protocol = str(interaction.get("protocol") or "unknown").lower()
        matched: Set[str] = set()
        full_id = str(interaction.get("full-id") or "").lower()
        for label in full_id.split("."):
            if label in self._issued:
                matched.add(label)
        first_segment = _request_path(str(interaction.get("raw-request") or "")).split("/", 1)[0]
        if first_segment and first_segment in self._issued:
            matched.add(first_segment)
        for token in matched:
            self._token_protocols.setdefault(token, set()).add(protocol)
            logger.debug("interactsh collaborator hit", token=token, protocol=protocol,
                         remote=str(interaction.get("remote-address", ""))[:64])
        if not matched:
            logger.debug("interactsh interaction not attributable to an issued token",
                         protocol=protocol, full_id=full_id[:80])
        return bool(matched)
