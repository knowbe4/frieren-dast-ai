"""Tell a real target on this machine from a stand-in address written by a model."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1"})


def is_captured_local_target(store: Any, url: str) -> bool:
    """True when ``url`` is on this machine and its host and port are in the captured
    traffic. Models also write "localhost" when they do not know the address, so an
    address that was never seen stays a stand-in."""
    parsed = urlparse((url or "").strip())
    if (parsed.hostname or "").lower() not in _LOCAL_HOSTS or store is None:
        return False
    try:
        entries = store.all_entries()
    except Exception:  # noqa: BLE001 - no usable history means nothing was seen
        return False
    wanted = parsed.netloc.rpartition("@")[2].lower()
    return any(urlparse(getattr(entry, "url", "") or "").netloc.lower() == wanted for entry in entries)
