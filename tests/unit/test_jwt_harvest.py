"""Bearer harvest from browser localStorage/sessionStorage."""

import base64
import json
import time
from types import SimpleNamespace

import pytest

from dast.session.auth_provider import collect_host_bearer, storage_bearer


def _jwt(exp, **claims):
    b = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    payload = {"sub": "u", "exp": int(exp), **claims}
    return f"{b({'alg': 'HS256'})}.{b(payload)}.sig"


def _store(origins, entries=()):
    return SimpleNamespace(auth_storage_state={"cookies": [], "origins": origins},
                           all_entries=lambda: list(entries))


NOW = time.time()


def test_direct_and_json_wrapped_tokens() -> None:
    direct, wrapped = _jwt(NOW + 600), _jwt(NOW + 3600)
    store = _store([{"origin": "https://app.example.com",
                     "localStorage": [{"name": "token", "value": direct},
                                      {"name": "auth", "value": json.dumps({"session": {"access_token": wrapped}})},
                                      {"name": "theme", "value": "dark"}]}])
    rec = storage_bearer(store, "api.example.com", NOW)
    assert rec["token"] == wrapped and rec["source"] == "storage:auth"


def test_expired_foreign_and_free_text_are_ignored() -> None:
    store = _store([
        {"origin": "https://app.example.com", "localStorage": [
            {"name": "old", "value": _jwt(NOW - 5)},
            {"name": "note", "value": f"copy this: {_jwt(NOW + 600)}"}]},
        {"origin": "https://evil.test", "localStorage": [{"name": "t", "value": _jwt(NOW + 600)}]},
    ])
    assert storage_bearer(store, "app.example.com", NOW) is None


def test_session_storage_counts() -> None:
    tok = _jwt(NOW + 600)
    store = _store([{"origin": "https://example.com", "sessionStorage": [{"name": "t", "value": tok}]}])
    assert storage_bearer(store, "example.com", NOW)["token"] == tok


def test_collect_host_bearer_prefers_history_then_storage() -> None:
    hist, stored = _jwt(NOW + 900), _jwt(NOW + 3600)
    origins = [{"origin": "https://app.example.com", "localStorage": [{"name": "t", "value": stored}]}]
    entry = {"host": "app.example.com", "path": "/api/me", "id": "e1", "source": "proxy",
             "request_headers": {"Authorization": f"Bearer {hist}"}}
    assert collect_host_bearer(_store(origins, [entry]), "app.example.com")["token"] == hist
    assert collect_host_bearer(_store(origins), "app.example.com")["token"] == stored


def test_no_storage_state_is_none() -> None:
    assert storage_bearer(SimpleNamespace(auth_storage_state=None), "x.test") is None


# -- access/id/refresh ranking ------------------------------------------------

def test_access_token_beats_longer_lived_id_token() -> None:
    access, idt = _jwt(NOW + 300), _jwt(NOW + 3600)
    store = _store([{"origin": "https://app.example.com", "localStorage": [
        {"name": "auth", "value": json.dumps({"access_token": access, "id_token": idt})}]}])
    assert storage_bearer(store, "app.example.com", NOW)["token"] == access


@pytest.mark.parametrize("id_claims,access_claims", [
    ({"typ": "ID"}, {"typ": "Bearer"}),
    ({"token_use": "id"}, {"token_use": "access"}),
])
def test_typ_and_token_use_claims_rank_id_below_access(id_claims, access_claims) -> None:
    id_tok = _jwt(NOW + 3600, **id_claims)        # non-access, but longer-lived
    access_tok = _jwt(NOW + 300, **access_claims)
    store = _store([{"origin": "https://app.example.com", "localStorage": [
        {"name": "t1", "value": id_tok}, {"name": "t2", "value": access_tok}]}])
    assert storage_bearer(store, "app.example.com", NOW)["token"] == access_tok


def test_storage_key_name_marks_id_token() -> None:
    idt, access = _jwt(NOW + 3600), _jwt(NOW + 300)
    store = _store([{"origin": "https://app.example.com", "localStorage": [
        {"name": "app.idToken", "value": idt},
        {"name": "app.accessToken", "value": access}]}])
    assert storage_bearer(store, "app.example.com", NOW)["token"] == access


def test_lone_id_token_is_still_used() -> None:
    idt = _jwt(NOW + 600)
    store = _store([{"origin": "https://app.example.com", "localStorage": [
        {"name": "id_token", "value": idt}]}])
    assert storage_bearer(store, "app.example.com", NOW)["token"] == idt


def test_refresh_token_is_never_returned() -> None:
    # Lone refresh by typ claim, and lone refresh by key name → nothing usable.
    by_claim = _store([{"origin": "https://app.example.com", "localStorage": [
        {"name": "t", "value": _jwt(NOW + 600, typ="Refresh")}]}])
    assert storage_bearer(by_claim, "app.example.com", NOW) is None
    for key in ("refresh_token", "app.refreshToken"):
        by_name = _store([{"origin": "https://app.example.com", "localStorage": [
            {"name": key, "value": _jwt(NOW + 600)}]}])
        assert storage_bearer(by_name, "app.example.com", NOW) is None
    # A longer-lived refresh token next to a shorter-lived access token → access.
    access = _jwt(NOW + 300)
    mixed = _store([{"origin": "https://app.example.com", "localStorage": [
        {"name": "refresh_token", "value": _jwt(NOW + 3600)},
        {"name": "accessToken", "value": access}]}])
    assert storage_bearer(mixed, "app.example.com", NOW)["token"] == access


def test_id_token_name_match_is_not_a_substring_match() -> None:
    # `paid_token` must NOT be demoted as an "id_token" substring; the longer-lived
    # access token under it wins over an earlier-expiring plain access token.
    paid, other = _jwt(NOW + 3600), _jwt(NOW + 300)
    store = _store([{"origin": "https://app.example.com", "localStorage": [
        {"name": "paid_token", "value": paid}, {"name": "other", "value": other}]}])
    assert storage_bearer(store, "app.example.com", NOW)["token"] == paid
