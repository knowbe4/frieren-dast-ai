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


# Minimal valid 1x1 transparent PNG (67 bytes) and minimal PDF stub for benign
# file-input exploration without writing temporary files to disk.
_TINY_PNG_BYTES = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\nIDATx\x9cc\x00\x01"
    b"\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
)
_TINY_PDF_BYTES = (
    b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
    b"2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
    b"3 0 obj<</Type/Page/MediaBox[0 0 612 792]/Parent 2 0 R>>endobj\n"
    b"xref\n0 4\n0000000000 65535 f \ntrailer<</Size 4/Root 1 0 R>>\n"
    b"startxref\n149\n%%EOF\n"
)


def form_file_payload(accept: str = "", field_name: str = "") -> dict:
    """Return an in-memory Playwright file payload ``{name, mimeType, buffer}``
    tailored to an ``<input type="file">``'s ``accept`` attribute or field name."""
    hint = f"{accept} {field_name}".lower()
    if any(tok in hint for tok in ("image/", ".png", ".jpg", ".jpeg", "avatar", "photo", "logo", "icon")):
        return {"name": f"{FORM_CANARY_MARKER}.png", "mimeType": "image/png", "buffer": _TINY_PNG_BYTES}
    if any(tok in hint for tok in ("application/pdf", ".pdf", "resume", "cv", "invoice")):
        return {"name": f"{FORM_CANARY_MARKER}.pdf", "mimeType": "application/pdf", "buffer": _TINY_PDF_BYTES}
    if any(tok in hint for tok in ("text/csv", ".csv", "spreadsheet")):
        buf = f"id,name\n1,{FORM_CANARY_MARKER}\n".encode("utf-8")
        return {"name": f"{FORM_CANARY_MARKER}.csv", "mimeType": "text/csv", "buffer": buf}
    if any(tok in hint for tok in ("application/json", ".json")):
        buf = f'{{"marker":"{FORM_CANARY_MARKER}"}}\n'.encode("utf-8")
        return {"name": f"{FORM_CANARY_MARKER}.json", "mimeType": "application/json", "buffer": buf}
    if any(tok in hint for tok in ("xml", ".xml", ".svg")):
        buf = f"<note>{FORM_CANARY_MARKER}</note>\n".encode("utf-8")
        return {"name": f"{FORM_CANARY_MARKER}.xml", "mimeType": "application/xml", "buffer": buf}
    return {
        "name": f"{FORM_CANARY_MARKER}.txt",
        "mimeType": "text/plain",
        "buffer": f"{FORM_CANARY_MARKER}\n".encode("utf-8"),
    }


def form_field_value(
    field_type: str,
    field_name: str = "",
    *,
    min_val: str = "",
    max_val: str = "",
    maxlength: int = 0,
    placeholder: str = "",
) -> str:
    """A benign, type-valid value for a form input the explorer is filling.

    Type-aware so the value passes client-side validation and the form actually
    submits (reaching wizard step 2+ and capturing the update request). Carries
    FORM_CANARY_MARKER where free text is allowed so it is identifiable later.
    """
    kind = (field_type or "").lower()
    name = (field_name or "").lower()
    hint = f"{name} {(placeholder or '').lower()}"
    if kind in ("email",) or "email" in name:
        val = f"{FORM_CANARY_MARKER}@example.com"
        if maxlength and 5 <= maxlength < len(val):
            local_len = max(1, maxlength - len("@a.co"))
            return f"{'a' * local_len}@a.co"
        return val
    if kind == "password" or "password" in name or "passwd" in name:
        # Matching value for both password and confirm_password fields.
        val = f"{FORM_CANARY_MARKER}-Aa1!"
        return val[:maxlength] if (maxlength and maxlength >= 8 and maxlength < len(val)) else val
    if kind in ("number", "range") or "phone" in name or "zip" in name or "postal" in name:
        if "zip" in hint or "postal" in hint:
            val = "10001"
            return val[:maxlength] if (maxlength and maxlength < len(val)) else val
        if "phone" in name:
            return "1" if not maxlength else "1"[:maxlength]
        chosen = 1
        try:
            if min_val != "":
                chosen = max(chosen, int(float(min_val)))
            if max_val != "":
                chosen = min(chosen, int(float(max_val)))
        except ValueError:
            chosen = 1
        return str(chosen)
    if kind == "date":
        return "2000-01-01"
    if kind == "datetime-local":
        return "2000-01-01T12:00"
    if kind == "time":
        return "12:00"
    if kind == "url" or "url" in name or "website" in name:
        return f"https://{FORM_CANARY_MARKER}.example.com"
    if kind == "tel":
        val = "15555550100"
        return val[:maxlength] if (maxlength and maxlength < len(val)) else val
    if any(k in name for k in ("otp", "totp", "pin", "verification_code")):
        digits = maxlength if (maxlength and 4 <= maxlength <= 8) else 6
        return "1" * digits
    val = FORM_CANARY_MARKER
    if maxlength and 0 < maxlength < len(val):
        return val[:maxlength]
    return val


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
