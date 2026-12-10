"""hmac rewrite rules: re-sign the final request."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from dast.proxy import proxy_settings as ps_mod
from dast.proxy.api.settings_routes import make_router
from dast.proxy.proxy_settings import HMAC_KEY_MASK, ProxySettings, masked_rule

KEY = "s3cr3t-signing-key-value"


@pytest.fixture(autouse=True)
def _no_disk(monkeypatch):
    monkeypatch.setattr(ProxySettings, "_load", lambda self: None)
    monkeypatch.setattr(ProxySettings, "_save", lambda self: None)


@pytest.fixture
def ps():
    return ProxySettings()


def _hmac_rule(**kw):
    rule = {"enabled": True, "scope": "request", "type": "hmac",
            "match": "X-Signature", "replace": "{method}\n{path}\n{body}", "hmac_key": KEY}
    rule.update(kw)
    return rule


def _expected(msg: bytes, alg=hashlib.sha256) -> str:
    return hmac.new(KEY.encode(), msg, alg).hexdigest()


def test_signs_the_body_after_other_rules_rewrote_it(ps) -> None:
    # Added FIRST, but must run after the body rewrite.
    sig_id = ps.add_match_replace(_hmac_rule())["id"]
    ps.add_match_replace({"enabled": True, "scope": "request", "type": "body",
                          "match": '"role":"user"', "replace": '"role":"admin"'})
    url, headers, body, fired = ps.apply_to_request(
        "https://api.test/v1/profile?x=1", {"x-signature": "stale"},
        b'{"role":"user"}', method="post")
    assert body == b'{"role":"admin"}'
    assert headers["x-signature"] == _expected(b'POST\n/v1/profile\n{"role":"admin"}')
    assert sig_id in fired


def test_base64_prefix_alg_and_header_placeholder(ps) -> None:
    ps.add_match_replace(_hmac_rule(replace="{header:X-Timestamp}.{body}", hmac_alg="sha512",
                                    hmac_encoding="base64", hmac_prefix="sha512="))
    _, headers, _, _ = ps.apply_to_request("https://api.test/", {"X-Timestamp": "1700"}, b"{}",
                                           method="POST")
    digest = hmac.new(KEY.encode(), b"1700.{}", hashlib.sha512).digest()
    assert headers["x-signature"] == "sha512=" + base64.b64encode(digest).decode()


def test_unchanged_signature_does_not_count_as_fired(ps) -> None:
    rid = ps.add_match_replace(_hmac_rule(replace="{body}"))["id"]
    good = _expected(b"abc")
    _, headers, _, fired = ps.apply_to_request("https://api.test/", {"X-Signature": good}, b"abc",
                                               method="POST")
    assert headers["x-signature"] == good and rid not in fired


def test_encoded_body_is_not_signed(ps) -> None:
    ps.add_match_replace(_hmac_rule())
    _, headers, _, fired = ps.apply_to_request("https://api.test/", {"x-signature": "old"}, b"\x1f\x8b",
                                               method="POST", content_encoding="gzip")
    assert headers["x-signature"] == "old" and fired == []


@pytest.mark.parametrize("bad", [
    {"hmac_key": ""},
    {"hmac_key": HMAC_KEY_MASK},           # a masked listing cannot be re-submitted as a key
    {"scope": "response"},
    {"match": "bad header: x"},
    {"hmac_alg": "md5"},
    {"hmac_encoding": "rot13"},
])
def test_validation(ps, bad) -> None:
    with pytest.raises(ValueError):
        ps.add_match_replace(_hmac_rule(**bad))


def test_key_is_masked_in_api_view(ps) -> None:
    rule = ps.add_match_replace(_hmac_rule())
    assert masked_rule(rule)["hmac_key"] == HMAC_KEY_MASK
    assert rule["hmac_key"] == KEY  # stored for signing


# -- the API never echoes the key back (GET /api/settings, project load) -------

def _ps_with_hmac_rule() -> ProxySettings:
    ps = ProxySettings()
    ps.add_match_replace({"type": "hmac", "scope": "request", "match": "X-Signature",
                          "replace": "{body}", "hmac_key": KEY})
    return ps


def _client(ps) -> TestClient:
    ctx = SimpleNamespace(settings=ps, scan_queue_state=None,
                          mcp_last_heartbeat=[0.0], _scan_cfg={})
    app = FastAPI()
    app.include_router(make_router(ctx))
    return TestClient(app)


def test_get_settings_masks_hmac_key() -> None:
    ps = _ps_with_hmac_rule()
    r = _client(ps).get("/api/settings")
    assert r.status_code == 200
    assert r.json()["match_replace"][0]["hmac_key"] == HMAC_KEY_MASK
    assert KEY not in r.text
    # The masking is on the view only — the stored rule still has the real key.
    assert ps.get_match_replace()[0]["hmac_key"] == KEY


def test_load_project_response_masks_hmac_key(tmp_path, monkeypatch) -> None:
    # load_project only replaces scope_rules (not match_replace), so the in-memory
    # hmac rule survives the load and must still be masked in the load response.
    monkeypatch.setattr(ps_mod, "_PROJECTS_DIR", tmp_path)
    (tmp_path / "p1.json").write_text(json.dumps({"id": "p1", "name": "p1", "scope_rules": []}))
    ps = _ps_with_hmac_rule()
    r = _client(ps).post("/api/projects/p1/load")
    assert r.status_code == 200
    assert r.json()["match_replace"][0]["hmac_key"] == HMAC_KEY_MASK
    assert KEY not in r.text
