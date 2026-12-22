"""CVSS 3.1 base score for proven findings.

The vector comes from code: the class of the flaw, the access the captured request
carried, and what the proof showed. No model picks it. A finding that no oracle proved
gets no vector, because its impact is still a guess.

The impact metrics state what the class's proof demonstrates, not the worst case an
attacker might reach: a confirmed SQL injection reads the database (C:H) and is not
credited with writing to it. Formula: FIRST, CVSS v3.1 specification, section 7.
"""

from __future__ import annotations

import re
from typing import Any
from collections.abc import Mapping

from dast.report.poc import derive_poe

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
_UI = {"N": 0.85, "R": 0.62}
_IMPACT = {"H": 0.56, "L": 0.22, "N": 0.0}
_VECTOR_RE = re.compile(
    r"CVSS:3\.1/AV:([NALP])/AC:([LH])/PR:([NLH])/UI:([NR])/S:([UC])/C:([NLH])/I:([NLH])/A:([NLH])")

MIN_PROOF = 3  # validated by an oracle

# attack_type -> (AC, UI, S, C, I, A). AV is always N and PR comes from the request.
_CLASS_METRICS = {
    "sqli": "L N U H N N",
    "nosql": "L N U H N N",
    "ldap": "L N U H N N",
    "xpath": "L N U H N N",
    "cmdi": "L N U H H H",
    "ssti": "L N U H L N",
    "deserialization": "L N U H H H",
    "lfi": "L N U H N N",
    "xxe": "L N U H N N",
    "ssrf": "L N C L N N",
    "xss": "L R C L L N",
    "dom_clobbering": "H R C L L N",
    "open_redirect": "L R C N L N",
    "crlf": "L R C L L N",
    "csrf": "L R U N L N",
    "cors": "L R U H N N",
    "cswsh": "L R U H L N",
    "idor": "L N U H N N",
    "graphql_idor": "L N U H N N",
    "cross_session_idor": "L N U H N N",
    "bfla": "L N U H L N",
    "authz_ladder": "L N U H N N",
    "auth_bypass": "L N U H N N",
    "type_juggling": "L N U H H N",
    "mfa_bypass": "L N U H L N",
    "jwt": "L N U H H N",
    "password_reset": "H R U H H N",
    "host_header": "H R U L L N",
    "cache_poisoning": "H N C L L N",
    "cache_deception": "L R U H N N",
    "request_smuggling": "H N C L L N",
    "race_condition": "H N U N L N",
}
# Classes whose point is that no valid login is needed.
_NO_LOGIN = frozenset({"auth_bypass", "jwt", "password_reset"})
_CREDENTIAL_RE = re.compile(r"^(?:cookie|authorization|x-api-key|x-auth-token)\s*:\s*\S", re.IGNORECASE | re.MULTILINE)
_CREDENTIAL_HEADERS = frozenset({"cookie", "authorization", "x-api-key", "x-auth-token"})


def _roundup(value: float) -> float:
    """The specification's Roundup: smallest one-decimal number >= value, computed on
    integers so binary floating point cannot shift the result."""
    scaled = round(value * 100_000)
    return scaled / 100_000 if scaled % 10_000 == 0 else (scaled // 10_000 + 1) / 10


def base_score(vector: str) -> float:
    """Base score of a full CVSS:3.1 vector. Raises ValueError for any other text."""
    match = _VECTOR_RE.fullmatch(vector or "")
    if not match:
        raise ValueError(f"not a CVSS 3.1 base vector: {vector!r}")
    av, ac, pr, ui, scope, c, i, a = match.groups()
    iss = 1 - (1 - _IMPACT[c]) * (1 - _IMPACT[i]) * (1 - _IMPACT[a])
    changed = scope == "C"
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * _AV[av] * _AC[ac] * _PR[scope][pr] * _UI[ui]
    total = impact + exploitability
    return _roundup(min(1.08 * total if changed else total, 10.0))


def rating(score: float) -> str:
    """Qualitative rating of the specification, section 5."""
    return ("none" if score <= 0 else "low" if score < 4 else "medium" if score < 7
            else "high" if score < 9 else "critical")


def _sent_credentials(finding: Mapping[str, Any], headers: Mapping[str, Any] | None) -> bool:
    raw = str(finding.get("probe_request") or finding.get("raw_request") or "")
    if raw:
        return bool(_CREDENTIAL_RE.search(re.split(r"\r?\n\r?\n", raw, maxsplit=1)[0]))
    return any(str(k).lower() in _CREDENTIAL_HEADERS and v for k, v in dict(headers or {}).items())


def cvss_for(finding: Mapping[str, Any], headers: Mapping[str, Any] | None = None) -> dict | None:
    """``{"vector", "score", "rating"}`` for a proven finding of a known class, else None.
    ``headers`` are the captured request's, used when the finding keeps no raw request."""
    metrics = _CLASS_METRICS.get(str(finding.get("attack_type") or "").strip().lower())
    if metrics is None or finding.get("needs_review") or derive_poe(dict(finding)) < MIN_PROOF:
        return None
    ac, ui, scope, c, i, a = metrics.split()
    pr = "L" if finding.get("attack_type") not in _NO_LOGIN and _sent_credentials(finding, headers) else "N"
    vector = f"CVSS:3.1/AV:N/AC:{ac}/PR:{pr}/UI:{ui}/S:{scope}/C:{c}/I:{i}/A:{a}"
    score = base_score(vector)
    return {"vector": vector, "score": score, "rating": rating(score)}
