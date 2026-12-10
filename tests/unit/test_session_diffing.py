"""Structural diff between named sessions."""

import base64
import json

from dast.proxy.session_store import NamedSession
from dast.session.session_diff import any_distinct_pair, diff_sessions


def _jwt(**claims):
    b = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return f"{b({'alg': 'HS256'})}.{b(claims)}.sig"


def _s(name, cookies=None, headers=None, role="user"):
    return NamedSession(name=name, role=role,
                        cookies={k: {"name": k, "value": v} for k, v in (cookies or {}).items()},
                        auth_headers=headers or {})


def test_cookie_classification() -> None:
    d = diff_sessions(_s("a", {"sid": "1", "lang": "en", "a_only": "x"}),
                      _s("b", {"sid": "2", "lang": "en", "b_only": "y"}))
    assert d.identity_cookies == ["sid"] and d.shared_cookies == ["lang"]
    assert d.only_a_cookies == ["a_only"] and d.only_b_cookies == ["b_only"]
    assert d.distinct_identity


def test_same_login_saved_twice_is_not_distinct() -> None:
    a = _s("a", {"sid": "1"}, {"Authorization": "Bearer t"})
    assert not diff_sessions(a, _s("b", {"sid": "1"}, {"authorization": "Bearer t"})).distinct_identity
    assert not any_distinct_pair([a, _s("b", {"sid": "1"}, {"Authorization": "Bearer t"})])


def test_jwt_claims_tell_which_attribute_differs() -> None:
    a = _s("alice", headers={"Authorization": f"Bearer {_jwt(sub='1', role='user', iat=1)}"})
    b = _s("admin", headers={"Authorization": f"Bearer {_jwt(sub='2', role='admin', iat=2)}"})
    d = diff_sessions(a, b)
    assert d.claims_differ == ["role", "sub"]          # iat is volatile
    assert d.subject_differs and d.role_differs and d.tenant_differs is None
    assert "eyJ" not in json.dumps(d.to_dict())         # no token values leak


def test_fresh_token_for_same_subject_is_same_identity() -> None:
    a = _s("a", headers={"Authorization": f"Bearer {_jwt(sub='1', iat=1)}"})
    b = _s("b", headers={"Authorization": f"Bearer {_jwt(sub='1', iat=99)}"})
    assert not diff_sessions(a, b).distinct_identity


def test_no_material_is_unknown_not_identical() -> None:
    assert diff_sessions(_s("a"), _s("b")).distinct_identity
    assert any_distinct_pair(["alice", "bob"])


def test_coordinator_skips_cross_session_agents_for_identical_sessions() -> None:
    from dast.ai.coordinator import _select_attack_types_for_params
    from dast.scanners.active_checks import CheckTarget
    same = [_s("a", {"sid": "1"}), _s("b", {"sid": "1"})]
    distinct = [_s("a", {"sid": "1"}), _s("b", {"sid": "2"})]
    mk = lambda ss: CheckTarget(method="GET", url="https://app.test/api/orders/1", headers={},
                                body=None, params=[{"name": "id", "location": "query", "value": "1"}],
                                named_sessions=ss)
    assert "cross_session_idor" not in _select_attack_types_for_params(mk(same), None)
    assert "cross_session_idor" in _select_attack_types_for_params(mk(distinct), None)


def test_diff_route(monkeypatch) -> None:
    import asyncio
    from fastapi.testclient import TestClient
    from dast.proxy.dashboard_server import build_app
    from dast.proxy.session_store import SessionStore

    async def _noop(*a, **k):
        return None
    monkeypatch.setattr("dast.proxy.api.status_routes.prefetch_ai_status", _noop)
    store = SessionStore()
    for name, sid in (("alice", "1"), ("bob", "2")):
        store.save_named_session_from_playwright(
            name, "user", [{"name": "sid", "value": sid, "domain": "app.test"},
                           {"name": "lang", "value": "en", "domain": "app.test"}], {})
    client = TestClient(build_app(store=store, scan_queue=asyncio.Queue()), base_url="http://127.0.0.1")
    body = client.get("/api/named-sessions/diff", params={"a": "alice", "b": "bob"}).json()
    assert body["identity_cookies"] == ["sid"] and body["distinct_identity"] is True
    assert "1" not in str(body["identity_cookies"])
    assert client.get("/api/named-sessions/diff", params={"a": "alice", "b": "nope"}).status_code == 404
