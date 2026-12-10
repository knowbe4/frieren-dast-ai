"""Structural diff between two named sessions.

Cross-account agents (cross_session_idor, bfla, authz_ladder) replay one
identity's request with another's credentials. Whether that test means
anything depends on what actually differs between the two sessions:

- cookies whose VALUE differs are the identity material; cookies with the same
  value in both (tracking, locale) are shared noise;
- a Bearer JWT's claims tell WHICH identity attribute differs (subject only,
  or also role/tenant/scope — the difference authz_ladder needs).

Two sessions that differ in nothing (the same login saved twice) make every
cross-account replay a self-replay: guaranteed noise. ``SessionDiff`` lets
the coordinator skip that and lets the operator see it.

Values never leave this module: only names and claim KEYS are reported.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from dast.utils.jwt import decode_jwt_claims

# Claims that name an identity attribute (compared by value, reported by key).
_ROLE_CLAIMS = ("role", "roles", "groups", "scope", "scp", "permissions", "authorities",
                "is_admin", "admin", "tier", "plan")
_TENANT_CLAIMS = ("tenant", "tenant_id", "tid", "org", "org_id", "organization", "account_id")
_SUBJECT_CLAIMS = ("sub", "user_id", "uid", "email", "username", "preferred_username", "id")
# Volatile claims that differ between ANY two tokens.
_VOLATILE_CLAIMS = frozenset({"iat", "exp", "nbf", "jti", "auth_time", "nonce", "at_hash",
                              "c_hash", "sid", "session_state"})


@dataclass
class SessionDiff:
    a: str
    b: str
    identity_cookies: List[str] = field(default_factory=list)   # same name, different value
    shared_cookies: List[str] = field(default_factory=list)     # same name, same value
    only_a_cookies: List[str] = field(default_factory=list)
    only_b_cookies: List[str] = field(default_factory=list)
    differing_headers: List[str] = field(default_factory=list)  # auth headers whose value differs
    has_material: bool = False                                  # both sides carry credentials
    claims_differ: List[str] = field(default_factory=list)      # stable JWT claim keys that differ
    subject_differs: Optional[bool] = None                      # None = no JWT on both sides
    role_differs: Optional[bool] = None
    tenant_differs: Optional[bool] = None

    @property
    def distinct_identity(self) -> bool:
        """True when replaying A's request with B's credentials is a real
        cross-account test (some credential material differs)."""
        if not self.has_material:
            return True  # nothing to compare: unknown, never skip on a guess
        if self.subject_differs is False and not (self.role_differs or self.tenant_differs):
            # Both carry a JWT for the SAME subject: same user, whatever the cookies say.
            return False
        return bool(self.identity_cookies or self.only_a_cookies or self.only_b_cookies
                    or self.differing_headers or self.subject_differs)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "a": self.a, "b": self.b,
            "distinct_identity": self.distinct_identity,
            "identity_cookies": self.identity_cookies,
            "shared_cookies": self.shared_cookies,
            "only_a_cookies": self.only_a_cookies,
            "only_b_cookies": self.only_b_cookies,
            "differing_headers": self.differing_headers,
            "has_material": self.has_material,
            "claims_differ": self.claims_differ,
            "subject_differs": self.subject_differs,
            "role_differs": self.role_differs,
            "tenant_differs": self.tenant_differs,
        }


def _cookie_values(session: Any) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for name, c in (getattr(session, "cookies", None) or {}).items():
        value = c.get("value") if isinstance(c, dict) else c
        if value is not None:
            out[str(name)] = str(value)
    return out


def _headers(session: Any) -> Dict[str, str]:
    return {str(k).lower(): str(v).strip()
            for k, v in (getattr(session, "auth_headers", None) or {}).items() if str(v).strip()}


def _jwt_claims(session: Any) -> Optional[Dict[str, Any]]:
    auth = _headers(session).get("authorization", "")
    if auth.lower().startswith("bearer "):
        claims = decode_jwt_claims(auth[7:].strip())
        if isinstance(claims, dict):
            return claims
    for value in _cookie_values(session).values():
        if value.count(".") == 2 and value.startswith("eyJ"):
            claims = decode_jwt_claims(value)
            if isinstance(claims, dict):
                return claims
    return None


def _any_differs(ca: Dict[str, Any], cb: Dict[str, Any], keys: Tuple[str, ...]) -> Optional[bool]:
    present = [k for k in keys if k in ca or k in cb]
    if not present:
        return None
    return any(ca.get(k) != cb.get(k) for k in present)


def diff_sessions(a: Any, b: Any) -> SessionDiff:
    ca, cb = _cookie_values(a), _cookie_values(b)
    result = SessionDiff(a=str(getattr(a, "name", "a")), b=str(getattr(b, "name", "b")))
    for name in sorted(set(ca) & set(cb)):
        (result.shared_cookies if ca[name] == cb[name] else result.identity_cookies).append(name)
    result.only_a_cookies = sorted(set(ca) - set(cb))
    result.only_b_cookies = sorted(set(cb) - set(ca))

    ha, hb = _headers(a), _headers(b)
    result.has_material = bool((ca or ha) and (cb or hb))
    result.differing_headers = sorted(k for k in set(ha) | set(hb) if ha.get(k) != hb.get(k))

    ja, jb = _jwt_claims(a), _jwt_claims(b)
    if ja is not None and jb is not None:
        result.claims_differ = sorted(
            k for k in set(ja) | set(jb)
            if k not in _VOLATILE_CLAIMS and ja.get(k) != jb.get(k)
        )
        result.subject_differs = _any_differs(ja, jb, _SUBJECT_CLAIMS)
        result.role_differs = _any_differs(ja, jb, _ROLE_CLAIMS)
        result.tenant_differs = _any_differs(ja, jb, _TENANT_CLAIMS)
    return result


def any_distinct_pair(sessions: List[Any]) -> bool:
    """True when at least two of ``sessions`` are distinct identities."""
    for i, a in enumerate(sessions):
        for b in sessions[i + 1:]:
            if diff_sessions(a, b).distinct_identity:
                return True
    return False
