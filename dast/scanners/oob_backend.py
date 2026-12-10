"""
Out-of-band collaborator backend selection.

``open_collaborator()`` is what ``run_active_checks`` enters per endpoint scan:

  - ``local`` (default): a fresh ``CollaboratorService`` listener on the scanner
    host, exactly as before.
  - ``interactsh`` (opt-in): ONE process-wide ``InteractshCollaborator`` registered
    lazily on first use and shared by every endpoint scan (tokens are unique per
    probe, so sharing is safe; re-registering per endpoint would hammer the
    server). If registration fails the scan falls back to the local listener and
    registration is retried only after a cooldown.

Configured at runtime by ``POST /api/scan-config`` (``oob_backend``,
``interactsh_server_url``, ``interactsh_token``) via ``configure()``. Never on by
default: interactsh sends each probe's callback domain to a server that is a
third party unless self-hosted.
"""

from __future__ import annotations

import asyncio
import time
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Dict, Optional, Set

from dast.scanners.collaborator import CollaboratorService
from dast.scanners.interactsh_collaborator import InteractshCollaborator
from dast.utils.logger import get_logger

logger = get_logger(__name__)

BACKEND_LOCAL = "local"
BACKEND_INTERACTSH = "interactsh"
BACKENDS = (BACKEND_LOCAL, BACKEND_INTERACTSH)

# After a failed registration, endpoint scans use the local listener for this long
# before interactsh is tried again (a dead server must not cost every endpoint a
# registration timeout).
_REGISTER_RETRY_SECONDS = 60.0


class _State:
    backend: str = BACKEND_LOCAL
    server_url: str = ""
    auth_token: str = ""
    shared: Optional[InteractshCollaborator] = None
    shared_loop: Optional[asyncio.AbstractEventLoop] = None
    lock: Optional[asyncio.Lock] = None
    lock_loop: Optional[asyncio.AbstractEventLoop] = None
    last_failure: float = 0.0


_state = _State()
# Strong refs to fire-and-forget stop() tasks so they are not garbage-collected.
_background: Set[asyncio.Task] = set()


def configure(
    backend: str,
    server_url: Optional[str] = None,
    auth_token: Optional[str] = None,
) -> str:
    """Select the backend. ``None`` for ``server_url``/``auth_token`` keeps the
    current value. Unknown backends fall back to ``local``. Any change retires the
    shared interactsh session (deregistered in the background). Returns the
    effective backend."""
    name = (backend or "").strip().lower()
    if name not in BACKENDS:
        logger.warning("Unknown OOB backend, using local", backend=backend)
        name = BACKEND_LOCAL
    new_url = _state.server_url if server_url is None else server_url.strip().rstrip("/")
    new_token = _state.auth_token if auth_token is None else auth_token.strip()
    changed = (name, new_url, new_token) != (_state.backend, _state.server_url, _state.auth_token)
    _state.backend, _state.server_url, _state.auth_token = name, new_url, new_token
    if changed:
        _state.last_failure = 0.0
        _retire_shared()
        logger.info("OOB collaborator backend configured", backend=name,
                    server=new_url or ("public" if name == BACKEND_INTERACTSH else ""))
    return name


def status() -> Dict[str, Any]:
    """Current selection plus the registered interaction host (when any)."""
    shared = _state.shared
    return {
        "backend": _state.backend,
        "server_url": _state.server_url,
        "registered": bool(shared and shared.is_registered),
        "interaction_host": shared.host if shared and shared.is_registered else "",
    }


def _retire_shared() -> None:
    shared, _state.shared, _state.shared_loop = _state.shared, None, None
    if shared is None:
        return
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        logger.warning("interactsh session retired outside an event loop; not deregistered")
        return
    task = loop.create_task(shared.stop())
    _background.add(task)
    task.add_done_callback(_background.discard)


def _loop_lock(loop: asyncio.AbstractEventLoop) -> asyncio.Lock:
    if _state.lock is None or _state.lock_loop is not loop:
        _state.lock, _state.lock_loop = asyncio.Lock(), loop
    return _state.lock


async def _shared_interactsh() -> Optional[InteractshCollaborator]:
    """The registered shared session, registering it on first use. None when
    registration failed (or is cooling down after a failure)."""
    loop = asyncio.get_running_loop()
    if _state.shared is not None and _state.shared_loop is loop:
        return _state.shared
    async with _loop_lock(loop):
        if _state.shared is not None and _state.shared_loop is loop:
            return _state.shared
        if _state.shared is not None:
            # Registered on a loop that no longer runs (tests, restarted runner):
            # its poll task is dead with that loop — start a fresh session.
            _state.shared, _state.shared_loop = None, None
        if _state.last_failure and time.monotonic() - _state.last_failure < _REGISTER_RETRY_SECONDS:
            return None
        collaborator = InteractshCollaborator(_state.server_url, _state.auth_token)
        if await collaborator.start():
            _state.shared, _state.shared_loop = collaborator, loop
            _state.last_failure = 0.0
            return collaborator
        _state.last_failure = time.monotonic()
        logger.warning("interactsh unavailable — OOB probes use the local collaborator",
                       server=_state.server_url or "public",
                       retry_after_s=_REGISTER_RETRY_SECONDS)
        return None


@asynccontextmanager
async def open_collaborator() -> AsyncIterator[Any]:
    """The collaborator for one endpoint scan (see module docstring)."""
    shared: Optional[InteractshCollaborator] = None
    if _state.backend == BACKEND_INTERACTSH:
        try:
            shared = await _shared_interactsh()
        except Exception as exc:  # noqa: BLE001 — never block the scan on OOB setup
            logger.warning("interactsh setup failed, using local collaborator", error=str(exc))
            shared = None
    if shared is not None:
        yield shared  # shared: NOT stopped per scan
        return
    async with CollaboratorService() as local:
        yield local


async def shutdown() -> None:
    """Deregister the shared interactsh session (proxy shutdown)."""
    shared, _state.shared, _state.shared_loop = _state.shared, None, None
    if shared is not None:
        await shared.stop()


def _reset_for_tests() -> None:
    _state.backend, _state.server_url, _state.auth_token = BACKEND_LOCAL, "", ""
    _state.shared = _state.shared_loop = None
    _state.lock = _state.lock_loop = None
    _state.last_failure = 0.0
