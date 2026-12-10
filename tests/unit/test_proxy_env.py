"""Proxy + CA trust environment for the operator's CLI tools."""

import os
import ssl
import time

import certifi
import pytest
from click.testing import CliRunner

from dast.proxy.proxy_env import build_ca_bundle, proxy_env, render

_FAKE_CA = b"-----BEGIN CERTIFICATE-----\nFRIERENFAKE\n-----END CERTIFICATE-----\n"


@pytest.fixture
def ca(tmp_path):
    p = tmp_path / "ca.crt"
    p.write_bytes(_FAKE_CA)
    return p


def test_bundle_has_public_roots_and_frieren_ca(ca) -> None:
    bundle = build_ca_bundle(ca)
    data = bundle.read_bytes()
    assert bundle.name == "ca-bundle.pem" and bundle.parent == ca.parent
    assert data.endswith(_FAKE_CA)
    assert open(certifi.where(), "rb").read().strip() in data


def test_bundle_rebuilt_when_ca_changes(ca) -> None:
    bundle = build_ca_bundle(ca)
    new_ca = _FAKE_CA.replace(b"FRIERENFAKE", b"ROTATED")
    ca.write_bytes(new_ca)
    future = time.time() + 5
    os.utime(ca, (future, future))
    assert build_ca_bundle(ca).read_bytes().endswith(new_ca)
    assert bundle.exists()


def test_missing_ca_is_a_clear_error(tmp_path) -> None:
    with pytest.raises(FileNotFoundError, match="dast-ai proxy"):
        build_ca_bundle(tmp_path / "nope.crt")


def test_env_routes_and_trusts(ca) -> None:
    env = proxy_env("127.0.0.1", 18080, ca_cert_path=ca)
    assert env["HTTPS_PROXY"] == env["https_proxy"] == "http://127.0.0.1:18080"
    bundle = str(ca.with_name("ca-bundle.pem"))
    for var in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO"):
        assert env[var] == bundle  # replaces the store → combined bundle
    assert env["NODE_EXTRA_CA_CERTS"] == str(ca)  # additive → bare CA
    assert "127.0.0.1" in env["NO_PROXY"]


def test_real_bundle_loads_in_openssl(tmp_path) -> None:
    from dast.proxy import cert_authority
    import dast.proxy.cert_authority as ca_mod
    orig = (ca_mod._CA_DIR, ca_mod._CA_KEY_PATH, ca_mod._CA_CERT_PATH)
    ca_mod._CA_DIR, ca_mod._CA_KEY_PATH, ca_mod._CA_CERT_PATH = (
        tmp_path, tmp_path / "ca.key", tmp_path / "ca.crt")
    try:
        cert_authority.CertAuthority()
        bundle = build_ca_bundle()
        ctx = ssl.create_default_context(cafile=str(bundle))
        names = {dict(x[0] for x in c["subject"]).get("commonName") for c in ctx.get_ca_certs()}
        assert "Frieren DAST-AI CA" in names
        assert len(names) > 10  # public roots kept
    finally:
        ca_mod._CA_DIR, ca_mod._CA_KEY_PATH, ca_mod._CA_CERT_PATH = orig


@pytest.mark.parametrize("shell,line", [
    ("sh", "export HTTPS_PROXY=http://127.0.0.1:8080"),
    ("fish", "set -gx HTTPS_PROXY http://127.0.0.1:8080"),
    ("powershell", "$env:HTTPS_PROXY = 'http://127.0.0.1:8080'"),
])
def test_render(shell, line) -> None:
    assert line in render({"HTTPS_PROXY": "http://127.0.0.1:8080"}, shell).splitlines()


def test_render_sh_quotes_spaces() -> None:
    assert render({"SSL_CERT_FILE": "/a b/c.pem"}, "sh") == "export SSL_CERT_FILE='/a b/c.pem'"


def test_route_missing_ca_does_not_echo_path(tmp_path) -> None:
    # The /api/proxy-env route must not leak the CA filesystem path in its error
    # body (CodeQL py/stack-trace-exposure) — fixed message, detail only logged.
    from types import SimpleNamespace

    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from dast.proxy.api.proxy_routes import make_router

    missing = tmp_path / "nope.crt"
    ctx = SimpleNamespace(ca=SimpleNamespace(ca_cert_path=missing, ca_cert_pem=""),
                          proxy_host="127.0.0.1", proxy_port=8080,
                          store=None, scan_queue=None, scan_queue_state=None)
    app = FastAPI()
    app.include_router(make_router(ctx))
    r = TestClient(app).get("/api/proxy-env")
    assert r.status_code == 404
    assert r.json()["error"] == "CA certificate not found — start `dast-ai proxy` once to create it"
    assert str(tmp_path) not in r.text


def test_cli_prints_exports(ca, monkeypatch) -> None:
    from dast.cli import main
    monkeypatch.setattr("dast.proxy.proxy_env._default_ca_path", lambda: ca)
    result = CliRunner().invoke(main, ["proxy-env", "--proxy-port", "18080"])
    assert result.exit_code == 0, result.output
    assert "export HTTPS_PROXY=http://127.0.0.1:18080" in result.output
    assert f"export NODE_EXTRA_CA_CERTS={ca}" in result.output
