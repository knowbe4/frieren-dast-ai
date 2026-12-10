"""Proactive Bearer refresh before exp."""

import base64
import json
import time

from dast.session.auth_provider import (
    EXPIRY_MARGIN_S,
    bearer_needs_swap,
    expiry_margin,
    rec_is_fresh,
)


def _jwt(exp: float) -> str:
    def b64(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return f"{b64({'alg': 'HS256'})}.{b64({'sub': 'u', 'exp': int(exp)})}.sig"


def test_margin_scales_with_short_lifetimes() -> None:
    assert expiry_margin(1000 + 3600, 1000) == EXPIRY_MARGIN_S       # long-lived: full margin
    assert expiry_margin(1000 + 60, 1000) == 6.0                      # 60s token: 10%
    assert expiry_margin(None, 1000) == 0.0
    assert expiry_margin(5000, None) == EXPIRY_MARGIN_S


def test_rec_is_fresh_honours_margin() -> None:
    now = 10_000.0
    assert rec_is_fresh({"token": "t", "exp": now + 3600, "captured_at": now}, now)
    assert not rec_is_fresh({"token": "t", "exp": now + 10, "captured_at": now - 3600}, now)
    assert rec_is_fresh({"token": "t", "exp": now + 10, "captured_at": now - 20}, now)  # 30s token
    assert rec_is_fresh({"token": "t", "exp": None}, now)
    assert not rec_is_fresh({"token": "", "exp": None}, now)


def test_bearer_needs_swap() -> None:
    now = time.time()
    assert bearer_needs_swap(f"Bearer {_jwt(now - 5)}", now)
    assert bearer_needs_swap(f"Bearer {_jwt(now + 5)}", now)
    assert not bearer_needs_swap(f"Bearer {_jwt(now + 3600)}", now)
    assert not bearer_needs_swap("Bearer opaque-token", now)
    assert not bearer_needs_swap("Basic dXNlcjpwYXNz", now)


def _store_with(entries):
    from dast.proxy.session_store import SessionStore
    store = SessionStore()
    ids = []
    for url, auth in entries:
        eid = store.new_entry("GET", url, {"authorization": f"Bearer {auth}"}, None)
        store.complete_entry(eid, 200, {"content-type": "application/json"}, b"{}", 1.0)
        ids.append(eid)
    return store, ids


def test_scan_target_swaps_expired_bearer_for_fresh_one() -> None:
    from dast.proxy.check_target_adapter import _entry_to_check_target
    now = time.time()
    stale, fresh = _jwt(now - 60), _jwt(now + 3600)
    store, ids = _store_with([("http://app.test/api/items/1", stale),
                              ("http://app.test/api/profile", fresh)])
    target = _entry_to_check_target(store.get_entry(ids[0]), store=store)
    auth = {k.lower(): v for k, v in target.headers.items()}["authorization"]
    assert auth == f"Bearer {fresh}"


def test_scan_target_keeps_valid_bearer() -> None:
    from dast.proxy.check_target_adapter import _entry_to_check_target
    now = time.time()
    tok = _jwt(now + 3600)
    store, ids = _store_with([("http://app.test/api/items/1", tok)])
    target = _entry_to_check_target(store.get_entry(ids[0]), store=store)
    assert {k.lower(): v for k, v in target.headers.items()}["authorization"] == f"Bearer {tok}"


def test_scan_target_keeps_stale_when_nothing_fresher() -> None:
    from dast.proxy.check_target_adapter import _entry_to_check_target
    stale = _jwt(time.time() - 60)
    store, ids = _store_with([("http://app.test/api/items/1", stale)])
    target = _entry_to_check_target(store.get_entry(ids[0]), store=store)
    assert {k.lower(): v for k, v in target.headers.items()}["authorization"] == f"Bearer {stale}"


def test_lifetime_comes_from_iat_not_collection_time() -> None:
    import base64 as _b64
    now = 10_000.0

    def tok(iat, exp):
        b = lambda d: _b64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
        return f"{b({'alg': 'HS256'})}.{b({'iat': iat, 'exp': exp})}.s"
    # Hour-long token with 10s left: stale, even though it was "captured" just now.
    assert not rec_is_fresh({"token": tok(now - 3590, now + 10), "exp": now + 10, "captured_at": now}, now)
    # 60s token with 10s left: margin is 6s -> still usable.
    assert rec_is_fresh({"token": tok(now - 50, now + 10), "exp": now + 10, "captured_at": now}, now)
