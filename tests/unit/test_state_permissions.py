"""Permission regression tests for sensitive on-disk state.

Traffic archive and auth-state already had permission checks; profiles (encryption
key + profile JSON) and copilot session snapshots must also stay 0700/0600 so they
never regress like ARTEX's world-readable state files.
"""

from __future__ import annotations

import stat


def _mode(path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_profiles_dir_key_and_file_are_private(tmp_path, monkeypatch):
    from dast.profiles import crypto, store
    from dast.profiles.models import LoginProfile

    pdir = tmp_path / "profiles"
    monkeypatch.setattr(crypto, "_PROFILES_DIR", pdir)
    monkeypatch.setattr(crypto, "_KEY_PATH", pdir / ".key")
    monkeypatch.setattr(crypto, "_fernet", None)

    crypto.get_or_create_key()
    assert _mode(pdir) == 0o700
    assert _mode(pdir / ".key") == 0o600

    store.save_profile(LoginProfile(name="acme", slug="acme", host_pattern="acme.test"))
    assert _mode(pdir / "acme.json") == 0o600


def test_copilot_session_state_is_private(tmp_path, monkeypatch):
    from dast.proxy.api import copilot_persist

    cdir = tmp_path / "copilot_sessions"
    monkeypatch.setattr(copilot_persist, "_DIR", cdir)

    assert copilot_persist.save_snapshot("s1", {"status": "idle"}) is True
    assert _mode(cdir) == 0o700
    assert _mode(cdir / "s1.json") == 0o600
