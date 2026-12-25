"""Whether a URL stays inside private address space.

The servers Frieren opens during a scan hand out URLs (a redirect, a "download link"). They
listen where the target can reach them, so they must never send anyone to a third party."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

# A line break would start a new response header, and browsers read "\\" as "/", so they see
# another host than urlsplit does.
_AMBIGUOUS_RE = re.compile(r"[\x00-\x20\x7f-\x9f\\]")


def is_ambiguous(url: str) -> bool:
    """Whether ``url`` has characters that clients read in different ways."""
    return bool(_AMBIGUOUS_RE.search(url))


def is_internal_url(url: str) -> bool:
    """True only for an http(s) URL whose host is a local name or a non-public IP address."""
    if is_ambiguous(url):
        return False
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").rstrip(".")
        parts.port      # raises when it is not a number
    except ValueError:
        return False
    if parts.scheme not in ("http", "https"):
        return False
    if host == "localhost" or host.endswith((".localhost", ".internal")):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    address = getattr(address, "ipv4_mapped", None) or address
    return not address.is_global and not address.is_multicast
