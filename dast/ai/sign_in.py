"""What may be tested on the application's own sign-in form.

The coordinator leaves authentication routes alone: single sign-on relays only validate
signed values, and wrong passwords can lock an account. A form that takes a user name and a
password is different, because the name goes straight into a query.

``parts`` splits such a request in two, so that the captured account is not locked:

- query injection, in the user name only. The password stays as captured and each probe
  names a user that does not exist.
- loose comparison of the password, which sends a few wrong values and stops.
"""

from __future__ import annotations

import dataclasses
import json
import re
from typing import TYPE_CHECKING, List, Optional, Sequence
from urllib.parse import parse_qsl, urlsplit

if TYPE_CHECKING:
    from dast.scanners.active_checks import CheckTarget

QUERY_CLASSES = ("sqli", "nosql", "ldap", "xpath")
_COMPARE_CLASS = "type_juggling"
_IDENTITY_RE = re.compile(r"user|login|e?mail|uid|account|phone|^name$|^id$|document|cpf", re.IGNORECASE)
_PASSWORD_RE = re.compile(r"pass|pwd|senha|secret|^pin$", re.IGNORECASE)
_RELAY_RE = re.compile(r"/(?:oauth2?|oidc|saml2?|sso|idp|authori[sz]e|callback|token|connect|relay|logout|"
                       r"sign[-_]?out)(?:/|$)", re.IGNORECASE)


def _body_names(target: "CheckTarget") -> List[str]:
    body = target.body or ""
    try:
        sent = json.loads(body)
    except ValueError:
        return [name for name, _ in parse_qsl(body, keep_blank_values=True)]
    return list(sent) if isinstance(sent, dict) else []


def parts(target: "CheckTarget", only: Optional[Sequence[str]] = None) -> "List[CheckTarget]":
    """The restricted scans for a sign-in request; empty when it is not one."""
    if target.method.upper() not in ("POST", "PUT") or _RELAY_RE.search(urlsplit(target.url).path):
        return []
    names = _body_names(target)
    if not any(map(_PASSWORD_RE.search, names)):
        return []
    in_body = [p for p in target.params or [] if str(p.get("location", "")).startswith("body")]
    identity = [p for p in in_body if _IDENTITY_RE.search(p["name"]) and not _PASSWORD_RE.search(p["name"])]
    wanted = set(only) if only else {*QUERY_CLASSES, _COMPARE_CLASS}
    queries = [c for c in QUERY_CLASSES if c in wanted]
    out = []
    if identity and queries:
        out.append(dataclasses.replace(target, params=identity[:1], only_attack_types=queries,
                                       focus_attack_types=None, sign_in_part=True))
    if _COMPARE_CLASS in wanted and any(_PASSWORD_RE.search(p["name"]) for p in in_body):
        out.append(dataclasses.replace(target, params=in_body, only_attack_types=[_COMPARE_CLASS],
                                       focus_attack_types=None, sign_in_part=True))
    return out
