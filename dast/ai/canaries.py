"""
Shared probe markers — one definition per marker so detectors and validators agree.

Kept dependency-free so agents, the FP filter, and the red-team validator can all
import it without creating import cycles.
"""

import re
from typing import Optional
from urllib.parse import unquote, urljoin, urlparse

# Open redirect: an RFC 2606 .invalid host that can never resolve, so a redirect to
# it is unambiguous proof the destination came from our input.
OPEN_REDIRECT_CANARY_HOST = "dast-redirect-canary.invalid"

# SSTI: product of two primes, unlikely to appear on a page by chance.
# 8887 * 8893 = 79032091
SSTI_ARITHMETIC_EXPR = "8887*8893"
SSTI_ARITHMETIC_PRODUCT = "79032091"

# A recognisable marker written into SPA form fields the explorer fills, so the
# submitted value is easy to spot in captured traffic and never looks like real
# data. Benign (no payload) — the explorer only submits to CAPTURE the request;
# the scanner mutates it afterwards.
FORM_CANARY_MARKER = "dastcanary7x9z"


def form_field_value(field_type: str, field_name: str = "") -> str:
    """A benign, type-valid value for a form input the explorer is filling.

    Type-aware so the value passes client-side validation and the form actually
    submits (reaching wizard step 2+ and capturing the update request). Carries
    FORM_CANARY_MARKER where free text is allowed so it is identifiable later.
    """
    kind = (field_type or "").lower()
    name = (field_name or "").lower()
    if kind in ("email",) or "email" in name:
        return f"{FORM_CANARY_MARKER}@example.com"
    if kind in ("number", "range") or "phone" in name or "zip" in name:
        return "1"
    if kind == "date":
        return "2000-01-01"
    if kind == "url" or "url" in name or "website" in name:
        return f"https://{FORM_CANARY_MARKER}.example.com"
    if kind == "password":
        # Non-trivial but obviously synthetic; never a real credential.
        return f"{FORM_CANARY_MARKER}-Aa1!"
    if kind == "tel":
        return "15555550100"
    return FORM_CANARY_MARKER


_C0_AND_SPACE = "".join(chr(c) for c in range(0x21))
_SCHEME_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.\-]*):")


def redirect_target_host(location: str, base_url: str = "") -> Optional[str]:
    """Hostname a browser would navigate to for a Location value.

    Follows the WHATWG URL parser where it matters for open-redirect checks:
    leading/trailing control characters and spaces are stripped and tabs/newlines
    removed; backslashes count as slashes (``/\\host`` and ``\\\\host`` are
    protocol-relative); any run of two or more leading slashes is an authority;
    ``https:host`` and ``https:///host`` reach ``host`` unless the scheme equals
    the base URL's (then they are relative). Userinfo (``a@host``), case, a
    trailing dot and percent-encoding in the host are normalised away.

    With ``base_url`` (the request URL), a relative Location resolves to the base
    host; without it, relative values return None. Non-http(s) schemes give None.
    """
    loc = (location or "").strip(_C0_AND_SPACE)
    loc = loc.replace("\t", "").replace("\n", "").replace("\r", "").replace("\\", "/")
    base_scheme = (urlparse(base_url).scheme or "").lower() if base_url else ""
    match = _SCHEME_RE.match(loc)
    if match:
        scheme = match.group(1).lower()
        if scheme not in ("http", "https"):
            return None
        rest = loc[match.end():]
        if rest.startswith("//") or scheme != base_scheme:
            absolute = f"{scheme}://{rest.lstrip('/')}"
        else:
            absolute = urljoin(base_url, rest)
    elif loc.startswith("//"):
        absolute = f"{base_scheme or 'http'}://{loc.lstrip('/')}"
    elif base_url:
        absolute = urljoin(base_url, loc)
    else:
        return None
    try:
        host = urlparse(absolute).hostname
    except ValueError:
        return None
    host = unquote(host or "").rstrip(".").lower()
    return host or None


def is_redirect_to_canary(location: str, base_url: str = "") -> bool:
    """True when the redirect leaves the site for the open-redirect canary host."""
    return redirect_target_host(location, base_url) == OPEN_REDIRECT_CANARY_HOST
