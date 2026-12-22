"""Small vulnerable and fixed applications for the query-language injection agents.

Each application evaluates its query for real, so a test passes only if the agent's
probes mean what the agent thinks they mean."""

from __future__ import annotations

from typing import Callable, Dict, List, Tuple
from urllib.parse import parse_qsl, urlsplit

import httpx

App = Callable[[Dict[str, str]], Tuple[int, str]]


def sender(app: App, log: "List[str] | None" = None):
    """A replacement for ``_send`` that runs ``app`` on the query and form fields."""
    async def send(_client, method, url, headers, body, **_kwargs):
        fields = dict(parse_qsl(urlsplit(url).query, keep_blank_values=True))
        fields.update(parse_qsl(body if isinstance(body, str) else "", keep_blank_values=True))
        if log is not None:
            log.append(url if not body else f"{url} {body}")
        status, text = app(fields)
        return httpx.Response(status, text=text, request=httpx.Request(method, url, headers=headers))
    return send


PEOPLE = [
    {"objectclass": ["person"], "uid": ["alice"], "cn": ["Alice Moore"], "mail": ["alice@corp.example"]},
    {"objectclass": ["person"], "uid": ["bob"], "cn": ["Bob Stone"], "mail": ["bob@corp.example"]},
]


class FilterError(ValueError):
    pass


def ldap_match(text: str, entry: Dict[str, List[str]]) -> bool:
    """RFC 4515 filters: and, or, not, equality, presence and wildcards."""
    result, rest = _ldap_filter(text, entry)
    if rest:
        raise FilterError("Bad search filter")
    return result


def _ldap_filter(text: str, entry) -> Tuple[bool, str]:
    if not text.startswith("("):
        raise FilterError("Bad search filter")
    text = text[1:]
    if text[:1] in ("&", "|", "!"):
        operator, text, results = text[0], text[1:], []
        while text.startswith("("):
            value, text = _ldap_filter(text, entry)
            results.append(value)
        if not results or (operator == "!" and len(results) != 1):
            raise FilterError("Bad search filter")
        value = {"&": all(results), "|": any(results), "!": not results[0]}[operator]
    else:
        end = min((i for i in (text.find("("), text.find(")")) if i >= 0), default=-1)
        name, equals, wanted = text[:max(end, 0)].partition("=")
        if end < 0 or text[end] != ")" or not equals or not name.isalnum():
            raise FilterError("Bad search filter")
        text, value = text[end:], _ldap_equal(entry.get(name.lower(), []), wanted)
    if not text.startswith(")"):
        raise FilterError("Bad search filter")
    return value, text[1:]


def _ldap_equal(values: List[str], wanted: str) -> bool:
    import re
    parts = [re.escape(re.sub(r"\\([0-9a-fA-F]{2})", lambda m: chr(int(m[1], 16)), p))
             for p in wanted.split("*")]
    return any(re.fullmatch(".*".join(parts), v, re.IGNORECASE) for v in values)


def ldap_escape(value: str) -> str:
    return "".join(f"\\{ord(c):02x}" if c in "\\*()\0" else c for c in value)
