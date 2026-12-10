"""Bearer harvest from browser localStorage/sessionStorage."""

import base64
import json
import time
from types import SimpleNamespace

from dast.session.auth_provider import collect_host_bearer, storage_bearer


def _jwt(exp):
    b = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return f"{b({'alg': 'HS256'})}.{b({'sub': 'u', 'exp': int(exp)})}.sig"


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
