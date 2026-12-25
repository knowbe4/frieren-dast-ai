"""dast.config.export_dotenv_shell_vars: the project's own os.environ-read
variables take effect from .env, the shell always wins, and nothing outside
the allowlist (API keys, AWS credentials) is ever exported."""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from dast import config
from dast.ai import gateway_auth
from dast.browser import sso_domains


@pytest.fixture(autouse=True)
def _clean_environ(monkeypatch):
    """Start without the allowlisted names / the opt-out; restore os.environ
    exactly afterwards (the loader writes os.environ directly)."""
    saved = dict(os.environ)
    for name in (*config._DOTENV_SHELL_VARS, "DAST_DISABLE_DOTENV",
                 "ANTHROPIC_API_KEY", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.delenv(name, raising=False)
    yield
    os.environ.clear()
    os.environ.update(saved)


def _env_file(tmp_path, text: str) -> str:
    path = tmp_path / ".env"
    path.write_text(text, encoding="utf-8")
    return str(path)


def test_value_only_in_dotenv_reaches_the_reader(tmp_path):
    path = _env_file(tmp_path, "GATEWAY_JWT=fake.jwt.value\nDAST_SSO_DOMAINS=idp-a,idp-b\n")
    exported = config.export_dotenv_shell_vars(path)
    assert exported == ["DAST_SSO_DOMAINS", "GATEWAY_JWT"]
    assert gateway_auth._explicit_jwt() == "fake.jwt.value"
    assert sso_domains.sso_domains()[-2:] == ("idp-a", "idp-b")


def test_shell_wins_over_dotenv(tmp_path, monkeypatch):
    monkeypatch.setenv("GATEWAY_KEYCHAIN_SERVICE", "from-shell")
    monkeypatch.setenv("DAST_SCHEDULER", "")  # set-but-empty in the shell still wins
    path = _env_file(tmp_path, "GATEWAY_KEYCHAIN_SERVICE=from-dotenv\nDAST_SCHEDULER=0\n")
    assert config.export_dotenv_shell_vars(path) == []
    assert gateway_auth._keychain_service() == "from-shell"
    assert os.environ["DAST_SCHEDULER"] == ""


def test_non_allowlisted_keys_are_not_exported(tmp_path):
    path = _env_file(tmp_path, "ANTHROPIC_API_KEY=not-a-real-key\n"
                               "AWS_SECRET_ACCESS_KEY=not-a-real-secret\n"
                               "DAST_TRAFFIC_DB=0\n")
    assert config.export_dotenv_shell_vars(path) == ["DAST_TRAFFIC_DB"]
    assert "ANTHROPIC_API_KEY" not in os.environ
    assert "AWS_SECRET_ACCESS_KEY" not in os.environ


def test_opt_out_loads_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv("DAST_DISABLE_DOTENV", "1")
    path = _env_file(tmp_path, "GATEWAY_JWT=fake.jwt.value\n")
    assert config.export_dotenv_shell_vars(path) == []
    assert "GATEWAY_JWT" not in os.environ


def test_missing_file_or_no_file_is_a_no_op(tmp_path):
    assert config.export_dotenv_shell_vars(str(tmp_path / "absent.env")) == []
    assert config.export_dotenv_shell_vars(None) == []


def test_quotes_export_prefix_comments_and_empty_values(tmp_path):
    path = _env_file(tmp_path, "\n".join([
        "# a comment line",
        'GATEWAY_JWT="quoted value"',
        "export DAST_PROBE_DELAY_MS=350",
        "BROWSER_HEADLESS=true        # inline comment",
        "DAST_TEST_ACCOUNT_SUFFIXES='+qa,+test'",
        "DAST_PROFILES_KEY=",  # empty: skipped, not exported as ""
        "",
    ]))
    config.export_dotenv_shell_vars(path)
    assert os.environ["GATEWAY_JWT"] == "quoted value"
    assert os.environ["DAST_PROBE_DELAY_MS"] == "350"
    assert os.environ["BROWSER_HEADLESS"] == "true"
    assert os.environ["DAST_TEST_ACCOUNT_SUFFIXES"] == "+qa,+test"
    assert "DAST_PROFILES_KEY" not in os.environ


def test_unit_tests_run_with_the_opt_out_set():
    # conftest sets it before importing dast, so the import-time call is inert.
    assert config._ENV_FILE is None


def test_importing_the_tools_does_not_load_the_settings():
    # Whoever imports the agents or the tools can still choose the environment afterwards.
    code = "import sys, dast.tools; sys.exit('dast.config' in sys.modules)"
    assert subprocess.run([sys.executable, "-c", code], timeout=60).returncode == 0
