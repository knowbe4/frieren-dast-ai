"""Control cookies: cookies the app validates against a fixed set and resets.

Some cookies are not data the app processes but a control value
it checks first (DVWA's ``security`` level, a locale/theme enum, a consent
flag). Any fuzzed value is rejected before the request reaches the code under
test: the server answers with a redirect and ``Set-Cookie`` putting its own
value back. Every probe on such a cookie is wasted (on DVWA, ~760 of ~3500
probes per bench run were these 302s) and the redirects pollute flash messages
the boolean oracles read.

Detection is behavioural, never by cookie name: a cookie becomes a control
cookie for its host after ``_STRIKES`` distinct payloads each got a 3xx whose
``Set-Cookie`` overwrote that same cookie with a value other than the payload.
From then on probes on it are skipped and the adapter stops offering it as an
entrypoint. Process-wide, keyed by (host, cookie name), bounded.
"""

from __future__ import annotations

import threading
from typing import Any, Dict, Iterable, Optional, Set, Tuple
from urllib.parse import unquote, urlparse

from dast.utils.logger import get_logger

logger = get_logger(__name__)

_STRIKES = 2
_MAX_KEYS = 2000

_lock = threading.Lock()
_control: Set[Tuple[str, str]] = set()
_strikes: Dict[Tuple[str, str], Set[str]] = {}


def _key(url: str, name: str) -> Tuple[str, str]:
    return ((urlparse(url).hostname or "").lower(), (name or "").strip())


def is_control_cookie(url: str, name: str) -> bool:
    with _lock:
        return _key(url, name) in _control


def _set_cookie_values(resp: Any) -> Iterable[str]:
    headers = getattr(resp, "headers", None)
    if headers is None:
        return []
    get_list = getattr(headers, "get_list", None)
    if callable(get_list):
        try:
            return list(get_list("set-cookie"))
        except Exception:  # noqa: BLE001
            pass
    value = headers.get("set-cookie") if hasattr(headers, "get") else None
    return [value] if isinstance(value, str) and value else []


def _reset_value(resp: Any, name: str) -> Optional[str]:
    """The value the response's Set-Cookie gives cookie ``name``, if any."""
    for raw in _set_cookie_values(resp):
        first = raw.split(";", 1)[0]
        cname, sep, cvalue = first.partition("=")
        if sep and cname.strip() == name:
            return cvalue.strip()
    return None


def observe_cookie_probe(url: str, name: str, payload: str, resp: Any) -> bool:
    """Record one cookie probe's response. Returns True when this call marked
    the cookie as a control cookie."""
    if resp is None:
        return False
    status = getattr(resp, "status_code", 0) or 0
    if not 300 <= status < 400:
        return False
    reset = _reset_value(resp, name)
    if reset is None or reset in (payload, unquote(payload)):
        return False
    key = _key(url, name)
    with _lock:
        if key in _control:
            return False
        seen = _strikes.setdefault(key, set())
        seen.add(payload)
        if len(seen) < _STRIKES:
            return False
        _strikes.pop(key, None)
        if len(_control) < _MAX_KEYS:
            _control.add(key)
    logger.info("Control cookie detected — skipping further probes on it",
                host=key[0], cookie=name, status=status)
    return True


def reset() -> None:
    with _lock:
        _control.clear()
        _strikes.clear()
