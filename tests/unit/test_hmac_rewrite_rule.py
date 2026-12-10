"""hmac rewrite rules: re-sign the final request."""

from __future__ import annotations

import base64
import hashlib
import hmac

import pytest

from dast.proxy.proxy_settings import HMAC_KEY_MASK, ProxySettings, masked_rule

KEY = "s3cr3t-signing-key"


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
