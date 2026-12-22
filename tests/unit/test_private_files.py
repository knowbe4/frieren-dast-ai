"""Secrets under ~/.dast-ai stay owner-only: the proxy CA key and saved sessions."""

import json
import os
import stat
from types import SimpleNamespace

import pytest

from dast.proxy import cert_authority, session_manager
from dast.proxy.session_store import SessionStore
from dast.utils.private_files import tighten, write_private

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")


def _mode(path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@pytest.fixture(autouse=True)
def _permissive_umask():
    previous = os.umask(0o022)
    yield
    os.umask(previous)


@pytest.fixture
def ca_paths(monkeypatch, tmp_path):
    base = tmp_path / "ca"
    monkeypatch.setattr(cert_authority, "_CA_DIR", base)
    monkeypatch.setattr(cert_authority, "_CA_KEY_PATH", base / "ca.key")
    monkeypatch.setattr(cert_authority, "_CA_CERT_PATH", base / "ca.crt")
    return base


@pytest.fixture
def sessions(monkeypatch, tmp_path):
    base = tmp_path / "sessions"
    monkeypatch.setattr(session_manager, "_SESSIONS_DIR", base)
    return base


def _save(name="probe", **kwargs):
    settings = SimpleNamespace(to_dict=lambda: {})
    return session_manager.save_session(SessionStore(), settings, name, **kwargs)


def test_new_ca_key_is_owner_only(ca_paths):
    cert_authority.CertAuthority()
    assert _mode(ca_paths / "ca.key") == 0o600


def test_existing_ca_key_is_tightened_and_kept(ca_paths):
    first = cert_authority.CertAuthority()
    key = ca_paths / "ca.key"
    before = key.read_bytes()
    key.chmod(0o644)

    second = cert_authority.CertAuthority()

    assert _mode(key) == 0o600
    # Regenerating would break every browser that already trusts this CA.
    assert key.read_bytes() == before
    assert second.ca_cert_pem == first.ca_cert_pem


def test_ca_certificate_stays_readable(ca_paths):
    """The certificate is public: the operator (or an installer running as another
    account) imports it into a trust store."""
    cert_authority.CertAuthority()
    assert _mode(ca_paths / "ca.crt") == 0o644


def test_saved_session_is_owner_only(sessions):
    meta = _save()
    assert _mode(sessions) == 0o700
    assert _mode(sessions / f"{meta['id']}.json") == 0o600


def test_overwriting_an_exposed_session_restricts_it(sessions):
    meta = _save()
    path = sessions / f"{meta['id']}.json"
    path.chmod(0o644)
    _save(session_id=meta["id"])
    assert _mode(path) == 0o600
    assert json.loads(path.read_text())["id"] == meta["id"]


def test_existing_exposed_session_is_tightened_when_listed(sessions):
    meta = _save()
    path = sessions / f"{meta['id']}.json"
    path.chmod(0o644)
    assert [s["id"] for s in session_manager.list_sessions()] == [meta["id"]]
    assert _mode(path) == 0o600


def test_write_private_failure_keeps_the_previous_file(tmp_path, monkeypatch):
    folder = tmp_path / "private"
    folder.mkdir()
    path = folder / "secret"
    write_private(path, "old")

    def _fail(*_args):
        raise OSError("disk full")

    monkeypatch.setattr("dast.utils.private_files.os.replace", _fail)
    with pytest.raises(OSError):
        write_private(path, "new")
    assert path.read_text() == "old"
    assert [p.name for p in folder.iterdir()] == ["secret"]


def test_tighten_reports_only_real_exposure(tmp_path):
    path = tmp_path / "secret"
    write_private(path, b"x")
    assert tighten(path) is False
    path.chmod(0o640)
    assert tighten(path) is True
    assert _mode(path) == 0o600
    assert tighten(tmp_path / "missing") is False
