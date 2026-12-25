"""
Request values that choose which server the application talks to.

In ``/r/<guid>@keys.example.com`` the caller names the key server. Whoever controls that
value controls everything the application receives from "its" backend, so it is a
different surface from a URL the application merely fetches: the dangerous value may be a
field of the answer, which no request parameter ever carries.

``find_backend_selectors`` names those values and says how to put another server in their
place. It sends nothing. The SSRF agent points them at a server of its own
(``dast/agents/upstream_probe.py``); a tool lists them for the operator.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional
from urllib.parse import quote, unquote, urlsplit, urlunsplit

URL_VALUE = "url_value"         # the value is a complete URL
HOST_AFTER_AT = "host_after_at"  # <identifier>@<host>
HOST_VALUE = "host_value"       # the value is a host, with or without a port
NAME_ONLY = "name_only"         # only the name says so

STRONG = "strong"
WEAK = "weak"

_URL_RE = re.compile(r"^(?P<scheme>https?|wss?)://(?P<authority>[^/?#\s\\]+)", re.IGNORECASE)
_HOST = r"(?:localhost|\d{1,3}(?:\.\d{1,3}){3}|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23})"
_HOST_RE = re.compile(rf"^{_HOST}(?::(?P<port>\d{{1,5}}))?$", re.IGNORECASE)
_AT_RE = re.compile(rf"^(?P<left>[^@\s/]+)@(?P<host>{_HOST}(?::\d{{1,5}})?)$", re.IGNORECASE)

# What stands before the "@": an identifier, never the local part of an e-mail address.
_IDENTIFIER_RE = re.compile(
    r"^\{?[0-9a-f]{8}-?(?:[0-9a-f]{4}-?){3}[0-9a-f]{12}\}?$"        # GUID
    r"|^[0-9a-f]{16,}$|^\d{6,}$"                                    # hash, number
    r"|^(?=[^@]*\d)(?=[^@]*[A-Za-z])[A-Za-z0-9_-]{20,}$",           # opaque token
    re.IGNORECASE)
_MAIL_NAME_RE = re.compile(r"mail|user|login|account|contact|recipient|sender|^(?:to|from|cc|bcc)$", re.IGNORECASE)

# The name says "server". Split on case and separators, so "ghost" is not "host".
_WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
_SERVER_WORDS = frozenset({"server", "host", "hostname", "endpoint", "upstream", "backend", "gateway", "origin",
                           "authority", "proxy", "relay", "webhook", "callback", "idp", "issuer"})
_SERVER_COMPOUNDS = ("base_url", "base_uri", "api_url", "api_base", "service_url", "server_url", "metadata_url",
                     "jwks_uri", "discovery_url", "wsdl")
_CONTEXT_WORDS = frozenset({"proxy", "fetch", "relay", "remote", "gateway", "server", "host", "upstream", "forward"})

# Where the BROWSER goes next: the open redirect agent's surface, not the server's peer.
_BROWSER_NAME_RE = re.compile(r"redirect|return|(?:^|_)next$|continue|goto|referr?er|success_?url|cancel_?url|back_?url",
                              re.IGNORECASE)
# Sent by every client and proxy, and tested by the host header agent.
_CLIENT_HEADERS = frozenset({"origin", "referer", "forwarded", "x-forwarded-host", "x-forwarded-for", "x-forwarded-proto",
                             "x-forwarded-url", "x-forwarded-server", "x-real-ip", "x-client-ip", "x-originating-ip",
                             "true-client-ip", "user-agent", "accept-language"})
_JSONP_RE = re.compile(r"^[A-Za-z_$][\w$.]*$")
_FILE_SUFFIXES = frozenset(
    "js mjs css map html htm xhtml php asp aspx ashx asmx jsp jspx do action json xml txt csv pdf doc docx xls xlsx "
    "ppt pptx png jpg jpeg gif svg webp ico bmp woff woff2 ttf eot otf mp3 mp4 webm zip gz tar rar exe dll md yml "
    "yaml log bak ini conf rb py java cs ts tsx jsx vue scss less wasm properties min bundle chunk".split())


@dataclass(frozen=True)
class BackendSelector:
    """A request value that names a server, and how to name another one in its place."""

    param: str
    location: str           # as in CheckTarget.params
    kind: str
    confidence: str
    value: str
    template: str           # the value, with {authority} or {url} where the server goes
    reason: str
    path_index: Optional[int] = None

    @property
    def carries_url(self) -> bool:
        """The value holds a complete URL, so path and scheme can be chosen as well."""
        return "{url}" in self.template

    def render(self, url: str) -> str:
        """The value that names the server of ``url``."""
        parts = urlsplit(url)
        return self.template.replace("{url}", url).replace("{authority}", parts.netloc)

    def place_in_path(self, target_url: str, value: str) -> str:
        """``target_url`` with this selector's path segment replaced. In ``id@host:port`` the
        ``@`` and ``:`` stay as they are: they are what the application splits on."""
        parts = urlsplit(target_url)
        segments = parts.path.split("/")
        used = [position for position, segment in enumerate(segments) if segment]
        if self.path_index is None or self.path_index >= len(used):
            return target_url
        segments[used[self.path_index]] = quote(value, safe="" if self.carries_url else "@:")
        return urlunsplit(parts._replace(path="/".join(segments)))

    def to_dict(self) -> dict:
        return {"param": self.param, "location": self.location, "kind": self.kind, "confidence": self.confidence,
                "value": self.value[:200], "template": self.template[:200], "reason": self.reason}


def _names_a_server(name: str) -> bool:
    words = [word.lower() for word in _WORD_RE.findall(name)]
    joined = "_".join(words)
    return bool(words) and (words[-1] in _SERVER_WORDS or any(joined.endswith(c) for c in _SERVER_COMPOUNDS)
                            or (len(words) > 1 and words[-1] in ("url", "uri", "address") and words[-2] in _SERVER_WORDS))


def _is_host(value: str) -> bool:
    match = _HOST_RE.match(value)
    if match is None:
        return False
    host = value.rsplit(":", 1)[0] if match.group("port") else value
    if re.fullmatch(r"[\d.]+", host):
        return all(int(octet) <= 255 for octet in host.split("."))
    return bool(match.group("port")) or host.rsplit(".", 1)[-1].lower() not in _FILE_SUFFIXES


def _decoded(value: str) -> str:
    for _ in range(2):
        decoded = unquote(value)
        if decoded == value:
            break
        value = decoded
    return value.strip()


def _classify(name: str, value: str, in_path: bool, named: bool) -> Optional[tuple]:
    """(kind, confidence, template, reason) for one value, or None."""
    if _URL_RE.match(value):
        return URL_VALUE, STRONG, "{url}", "the value is a complete URL"
    at = _AT_RE.match(value)
    if at is not None:
        if _MAIL_NAME_RE.search("" if in_path else name) or not _IDENTIFIER_RE.match(at.group("left")):
            return None
        return (HOST_AFTER_AT, STRONG, f"{at.group('left')}@{{authority}}",
                "a host follows the '@' after an identifier")
    if _is_host(value):
        if named:
            return HOST_VALUE, STRONG, "{authority}", "the value is a host and the name says it is a server"
        if in_path or ":" in value:
            return HOST_VALUE, WEAK, "{authority}", "the value is a host"
        return None
    if named and not in_path:
        if name.lower() in ("callback", "jsonp") and _JSONP_RE.match(value):
            return None     # the name of a JavaScript function
        wants_url = re.search(r"ur[li]|endpoint|callback|webhook|issuer|wsdl|base", name, re.IGNORECASE)
        return NAME_ONLY, WEAK, "{url}" if wants_url else "{authority}", "the name says it is a server"
    return None


def path_selectors(url: str) -> List[BackendSelector]:
    """The selectors among the segments of the path of ``url``."""
    try:
        path = urlsplit(url).path
    except ValueError:
        return []
    found: List[BackendSelector] = []
    segments = [segment for segment in path.split("/") if segment]
    for index, raw in enumerate(segments):
        value = _decoded(raw)
        named = index > 0 and segments[index - 1].lower() in _CONTEXT_WORDS
        classified = _classify(raw, value, True, named)
        if classified is not None:
            kind, confidence, template, reason = classified
            found.append(BackendSelector(raw, "path", kind, confidence, value, template,
                                         f"{reason} (path segment {index + 1})", index))
    return found


def find_backend_selectors(url: str, params: Optional[List[dict]] = None) -> List[BackendSelector]:
    """Every value of a request that names a server, the most certain first."""
    found = path_selectors(url)
    for param in params or []:
        location = str(param.get("location") or "query")
        name = str(param.get("name") or "")
        if location == "path" or location.startswith("multipart") or not name:
            continue
        if location == "header" and name.lower() in _CLIENT_HEADERS:
            continue
        # "config.keyServer" and "servers[0].host" are named by their last part.
        leaf = re.split(r"[.\[\]]+", name.rstrip("]"))[-1] or name
        if _BROWSER_NAME_RE.search(leaf):
            continue
        classified = _classify(leaf, _decoded(str(param.get("value") or "")), False, _names_a_server(leaf))
        if classified is not None:
            kind, confidence, template, reason = classified
            found.append(BackendSelector(name, location, kind, confidence, str(param.get("value") or ""),
                                         template, reason))
    return sorted(found, key=lambda selector: selector.confidence != STRONG)
