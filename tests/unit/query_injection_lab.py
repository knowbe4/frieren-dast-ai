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


# ── XPath ──────────────────────────────────────────────────────────────

PEOPLE_XML = ("<people><person id='1'><name>alice</name><full>Alice Moore</full><pin>4321</pin></person>"
              "<person id='2'><name>bob</name><full>Bob Stone</full><pin>8765</pin></person></people>")


class XpathError(ValueError):
    pass


def xpath_people(expression: str) -> List[str]:
    """Full names selected by ``//person[<predicate>]/full``. Evaluates the part of
    XPath 1.0 that predicates use: or, and, =, not(), contains(), count(/*)."""
    import re
    import xml.etree.ElementTree as ElementTree
    match = re.fullmatch(r"//person\[(.*)\]/full", expression, re.DOTALL)
    if not match:
        raise XpathError("Invalid expression")
    return [person.findtext("full", "") for person in ElementTree.fromstring(PEOPLE_XML)
            if _Predicate(match[1], person).value()]


class _Predicate:
    def __init__(self, text: str, node) -> None:
        import re
        token = re.compile(r"\s*('[^']*'|\"[^\"]*\"|/\*|[@]?[A-Za-z_][\w-]*|\d+|[()=,])")
        self.tokens: List[str] = []
        position = 0
        while text[position:].strip():
            found = token.match(text, position)
            if not found:
                raise XpathError("Invalid expression")
            self.tokens.append(found[1])
            position = found.end()
        self.node = node

    def value(self) -> bool:
        result = self._or()
        if self.tokens:
            raise XpathError("Invalid predicate")
        return bool(result)

    def _take(self, expected: "str | None" = None) -> str:
        if not self.tokens or (expected and self.tokens[0] != expected):
            raise XpathError("Invalid expression")
        return self.tokens.pop(0)

    def _or(self):
        result = self._and()
        while self.tokens[:1] == ["or"]:
            self._take()
            result = bool(self._and()) | bool(result)
        return result

    def _and(self):
        result = self._equal()
        while self.tokens[:1] == ["and"]:
            self._take()
            result = bool(self._equal()) & bool(result)
        return result

    def _equal(self):
        left = self._primary()
        if self.tokens[:1] == ["="]:
            self._take()
            return str(left) == str(self._primary())
        return left

    def _primary(self):
        token = self._take()
        if token[0] in "'\"":
            return token[1:-1]
        if token.isdigit():
            return int(token)
        if token == "(":
            result = self._or()
            self._take(")")
            return result
        if self.tokens[:1] == ["("]:
            return self._call(token)
        if token[0] == "@":
            return self.node.get(token[1:], "")
        if token[0].isalpha():
            return self.node.findtext(token, "")
        raise XpathError("Invalid expression")

    def _call(self, name: str):
        self._take("(")
        if name == "count":
            self._take("/*")
            result = 1
        elif name == "not":
            result = not self._or()
        elif name == "contains":
            text = str(self._or())
            self._take(",")
            result = str(self._or()) in text
        else:
            raise XpathError("Unregistered function")
        self._take(")")
        return result
