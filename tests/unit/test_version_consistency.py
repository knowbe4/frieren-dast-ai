"""
Version consistency check.

The project version is duplicated in 3 places with no single source of
truth: pyproject.toml, desktop/package.json, docs/ARCHITECTURE.md.
Nothing enforced they stay in sync, and they drifted apart (all sat at
0.8.0 for months while unrelated work shipped). This test is the guard —
any future bump that misses a site (instead of going through
`scripts/bump_version.py` / `make bump-version`) turns it red.

It also checks the project's own entry in uv.lock and
desktop/package-lock.json, and that docs/CHANGELOG.md has a dated section for
the current version (the GitHub Release notes come from it).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _pyproject_version() -> str:
    text = (_REPO_ROOT / "pyproject.toml").read_text()
    m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
    assert m, "version not found in pyproject.toml"
    return m.group(1)


def _package_json_version() -> str:
    data = json.loads((_REPO_ROOT / "desktop" / "package.json").read_text())
    return data["version"]


def _markdown_version(filename: str) -> str:
    text = (_REPO_ROOT / filename).read_text()
    m = re.search(r"\*\*Version:\*\*\s*([\d.]+)", text)
    assert m, f"Version line not found in {filename}"
    return m.group(1)


def test_desktop_package_json_matches_pyproject():
    assert _package_json_version() == _pyproject_version()


def test_architecture_md_matches_pyproject():
    assert _markdown_version("docs/ARCHITECTURE.md") == _pyproject_version()


def _uv_lock_version(root: Path = _REPO_ROOT) -> str:
    text = (root / "uv.lock").read_text()
    m = re.search(r'^name = "dast-ai"\nversion = "([^"]+)"', text, re.MULTILINE)
    assert m, "dast-ai package entry not found in uv.lock"
    return m.group(1)


def test_uv_lock_matches_pyproject():
    assert _uv_lock_version() == _pyproject_version()


def test_desktop_package_lock_matches_pyproject():
    lock = json.loads((_REPO_ROOT / "desktop" / "package-lock.json").read_text())
    version = _pyproject_version()
    assert lock["version"] == version, "desktop/package-lock.json: top-level version"
    assert lock["packages"][""]["version"] == version, 'desktop/package-lock.json: packages[""]'


# ── docs/CHANGELOG.md: the release notes source ──────────────────────────────

_CHANGELOG_HEADING_RE = re.compile(r"^## \[([^\]]+)\](.*)$", re.MULTILINE)
_DATED_SUFFIX_RE = re.compile(r"^ - (\d{4})-(\d{2})-(\d{2})$")


def _changelog_headings() -> list[tuple[str, str]]:
    """(name, rest-of-line) for every `## [...]` heading, in file order."""
    text = (_REPO_ROOT / "docs" / "CHANGELOG.md").read_text()
    return _CHANGELOG_HEADING_RE.findall(text)


def test_changelog_has_dated_section_for_current_version():
    from datetime import date

    version = _pyproject_version()
    rest = dict(_changelog_headings()).get(version)
    assert rest is not None, f"docs/CHANGELOG.md: no '## [{version}] - YYYY-MM-DD' section"
    m = _DATED_SUFFIX_RE.match(rest)
    assert m, f"docs/CHANGELOG.md: '## [{version}]' needs ' - YYYY-MM-DD', got {rest!r}"
    date(*map(int, m.groups()))  # a real calendar date


def test_changelog_unreleased_is_above_current_version():
    names = [name for name, _ in _changelog_headings()]
    version = _pyproject_version()
    assert "Unreleased" in names, "docs/CHANGELOG.md: no '## [Unreleased]' section"
    assert version in names, f"docs/CHANGELOG.md: no '## [{version}]' section"
    assert names.index("Unreleased") < names.index(version), (
        f"docs/CHANGELOG.md: '## [Unreleased]' must come before '## [{version}]'")


def test_changelog_versions_descending():
    versions = [name for name, _ in _changelog_headings() if name != "Unreleased"]
    keys = [tuple(int(part) for part in v.split(".")) for v in versions]
    assert keys == sorted(keys, reverse=True) and len(set(keys)) == len(keys), (
        f"docs/CHANGELOG.md: version sections must be unique and newest first, got {versions}")


def test_cli_version_option_reports_package_version():
    from importlib.metadata import version as pkg_version

    from click.testing import CliRunner

    from dast.cli import main

    result = CliRunner().invoke(main, ["--version"])
    assert result.exit_code == 0
    assert result.output == f"dast-ai, version {pkg_version('dast-ai')}\n"


def test_bump_version_script_updates_all_sites(tmp_path, monkeypatch):
    """Exercise scripts/bump_version.py against a copy of the real files, so
    a future edit to its file list or regexes is caught even though the
    script itself never runs as part of the normal test suite (running it
    for real would mutate the repo's actual version)."""
    import shutil
    import sys

    sys.path.insert(0, str(_REPO_ROOT / "scripts"))
    import bump_version as bv

    sys.path.remove(str(_REPO_ROOT / "scripts"))

    fake_root = tmp_path / "repo"
    (fake_root / "desktop").mkdir(parents=True)
    (fake_root / "docs").mkdir(parents=True)
    shutil.copy(_REPO_ROOT / "pyproject.toml", fake_root / "pyproject.toml")
    shutil.copy(_REPO_ROOT / "desktop" / "package.json", fake_root / "desktop" / "package.json")
    shutil.copy(_REPO_ROOT / "docs" / "ARCHITECTURE.md", fake_root / "docs" / "ARCHITECTURE.md")
    shutil.copy(_REPO_ROOT / "uv.lock", fake_root / "uv.lock")
    shutil.copy(_REPO_ROOT / "desktop" / "package-lock.json", fake_root / "desktop" / "package-lock.json")

    monkeypatch.setattr(bv, "_REPO_ROOT", fake_root)

    touched = bv.bump_version("9.9.9", today="2026-01-01")

    assert len(touched) == 5
    assert 'version = "9.9.9"' in (fake_root / "pyproject.toml").read_text()
    assert json.loads((fake_root / "desktop" / "package.json").read_text())["version"] == "9.9.9"
    assert "**Version:** 9.9.9" in (fake_root / "docs" / "ARCHITECTURE.md").read_text()
    assert "**Last Updated:** 2026-01-01" in (fake_root / "docs" / "ARCHITECTURE.md").read_text()
    assert _uv_lock_version(fake_root) == "9.9.9"
    lock = json.loads((fake_root / "desktop" / "package-lock.json").read_text())
    assert lock["version"] == lock["packages"][""]["version"] == "9.9.9"
    # Only the project's own version moved: dependency entries are untouched.
    orig = json.loads((_REPO_ROOT / "desktop" / "package-lock.json").read_text())
    for name, entry in orig["packages"].items():
        if name:
            assert lock["packages"][name] == entry


def test_bump_version_rejects_non_semver(tmp_path, monkeypatch):
    import sys

    sys.path.insert(0, str(_REPO_ROOT / "scripts"))
    import bump_version as bv

    sys.path.remove(str(_REPO_ROOT / "scripts"))

    import pytest
    with pytest.raises(ValueError):
        bv.bump_version("not-a-version")


def test_bump_version_is_idempotent_noop_when_already_at_target(tmp_path, monkeypatch):
    import shutil
    import sys

    sys.path.insert(0, str(_REPO_ROOT / "scripts"))
    import bump_version as bv

    sys.path.remove(str(_REPO_ROOT / "scripts"))

    fake_root = tmp_path / "repo2"
    (fake_root / "desktop").mkdir(parents=True)
    (fake_root / "docs").mkdir(parents=True)
    shutil.copy(_REPO_ROOT / "pyproject.toml", fake_root / "pyproject.toml")
    shutil.copy(_REPO_ROOT / "desktop" / "package.json", fake_root / "desktop" / "package.json")
    shutil.copy(_REPO_ROOT / "docs" / "ARCHITECTURE.md", fake_root / "docs" / "ARCHITECTURE.md")
    shutil.copy(_REPO_ROOT / "uv.lock", fake_root / "uv.lock")
    shutil.copy(_REPO_ROOT / "desktop" / "package-lock.json", fake_root / "desktop" / "package-lock.json")

    monkeypatch.setattr(bv, "_REPO_ROOT", fake_root)

    current = _pyproject_version()
    # Same version, same "today" as whatever's already in the files' Last
    # Updated line is NOT guaranteed, so only assert the version site itself
    # is untouched when nothing changes (the date-touch is a separate concern
    # from the version-consistency guarantee this test protects).
    bv.bump_version(current, today="2026-01-01")
    touched_again = bv.bump_version(current, today="2026-01-01")
    assert touched_again == []
