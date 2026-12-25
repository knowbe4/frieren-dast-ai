"""Keep a site from redirecting Frieren's own requests into this machine or its network.

A redirect can keep the method, headers and body of the request it answers (307, 308), and a
hostile page may have chosen all three. A client that follows it would post for that page to
services the browser protects: the ones on loopback, the router, a cloud metadata address."""

from __future__ import annotations

import asyncio
from typing import Optional
from urllib.parse import urlsplit

import httpx

from dast.scanners.active_checks import (
    _LOOPBACK_NAMES,
    _guard_self_targeting_request,
    _normalise_host,
    _parse_ip,
)
from dast.utils.logger import get_logger

logger = get_logger(__name__)


class RedirectRefusedError(httpx.RequestError):
    """A public site tried to send the request to an internal address."""


async def is_internal_host(host: str) -> bool:
    """Whether ``host`` is, or resolves to, an address that is not public."""
    host = _normalise_host(host)
    if host in _LOOPBACK_NAMES or host.endswith(".localhost"):
        return True
    address = _parse_ip(host)
    if address is not None:
        return not address.is_global
    try:
        found = await asyncio.wait_for(asyncio.get_running_loop().getaddrinfo(host, None), 5.0)
    except (OSError, UnicodeError, asyncio.TimeoutError):
        return False
    addresses = [_parse_ip(str(info[4][0])) for info in found]
    return any(address is not None and not address.is_global for address in addresses)


def redirect_guard() -> dict:
    """``event_hooks`` for an httpx client that follows redirects and talks to ONE target.

    An internal target may redirect to internal addresses, as it does for its own users."""
    first: Optional[str] = None

    async def check(request: httpx.Request) -> None:
        nonlocal first
        await _guard_self_targeting_request(request)
        host = request.url.host
        if first is None:
            first = host
        elif host != first and await is_internal_host(host) and not await is_internal_host(first):
            logger.warning("Refused a redirect from a public site to an internal address", site=first, to=host)
            raise RedirectRefusedError(f"{first} redirected to the internal address {host}: not followed",
                                       request=request)

    return {"request": [check]}


async def is_reached_from_outside(url: str, headers: dict) -> bool:
    """Whether a page of a public site made the browser request an internal address."""
    if (headers.get("sec-fetch-site") or "cross-site") != "cross-site":
        return False
    try:
        page = urlsplit(headers.get("origin") or headers.get("referer") or "").hostname
        host = urlsplit(url).hostname
    except ValueError:
        return False
    if not page or not host or page == host:
        return False
    return await is_internal_host(host) and not await is_internal_host(page)
