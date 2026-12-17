"""Chromium must be launched through ``dast.browser.launch`` and nowhere else.

The scanner's browser renders pages written by the target. These tests keep the
two launch flags that would weaken it (``--no-sandbox`` and the process-wide
``--ignore-certificate-errors``) out of every launch, including future ones.
"""

import re
from pathlib import Path

import pytest

from dast.browser import launch
from dast.browser.launch import (
    SANDBOX_OPT_OUT_ENV,
    chromium_launch_args,
    chromium_sandbox_enabled,
    launch_chromium,
)

_DAST_ROOT = Path(launch.__file__).resolve().parent.parent
_WEAK_FLAGS = ("--no-sandbox", "--ignore-certificate-errors")


class _FakeChromium:
    """Stands in for ``playwright.chromium`` and records what it was asked."""

    def __init__(self, fail: bool = False):
        self.fail = fail
        self.calls = []

    async def launch(self, **kwargs):
        self.calls.append(kwargs)
        if self.fail:
            raise RuntimeError("Failed to move to new namespace")
        return "browser"


def _dast_sources():
    for path in sorted(_DAST_ROOT.rglob("*.py")):
        yield path, path.read_text(encoding="utf-8")


# ── chromium_launch_args ─────────────────────────────────────────────────────

@pytest.mark.parametrize("flag", _WEAK_FLAGS)
def test_weak_flags_are_dropped(flag):
    assert chromium_launch_args(flag, "--window-size=1400,900") == ["--window-size=1400,900"]


def test_other_args_are_kept_in_order():
    args = ["--disable-dev-shm-usage", "--window-size=1400,900", "--start-maximized"]
    assert chromium_launch_args(*args) == args


def test_no_args_gives_empty_list():
    assert chromium_launch_args() == []


# ── chromium_sandbox_enabled ─────────────────────────────────────────────────

def test_sandbox_is_on_by_default(monkeypatch):
    monkeypatch.delenv(SANDBOX_OPT_OUT_ENV, raising=False)
    assert chromium_sandbox_enabled() is True


@pytest.mark.parametrize("value", ["1", "true", " YES ", "on"])
def test_sandbox_opt_out_values(monkeypatch, value):
    monkeypatch.setenv(SANDBOX_OPT_OUT_ENV, value)
    assert chromium_sandbox_enabled() is False


@pytest.mark.parametrize("value", ["", "0", "false", "no"])
def test_sandbox_stays_on_for_other_values(monkeypatch, value):
    monkeypatch.setenv(SANDBOX_OPT_OUT_ENV, value)
    assert chromium_sandbox_enabled() is True


# ── launch_chromium ──────────────────────────────────────────────────────────

async def test_launch_enables_sandbox_and_keeps_the_other_options(monkeypatch):
    monkeypatch.delenv(SANDBOX_OPT_OUT_ENV, raising=False)
    chromium = _FakeChromium()

    browser = await launch_chromium(
        chromium, headless=True, proxy={"server": "http://127.0.0.1:8080"},
        args=["--window-size=1400,900"],
    )

    assert browser == "browser"
    assert chromium.calls == [{
        "headless": True,
        "proxy": {"server": "http://127.0.0.1:8080"},
        "args": ["--window-size=1400,900"],
        "chromium_sandbox": True,
    }]


@pytest.mark.parametrize("flag", _WEAK_FLAGS)
async def test_launch_never_passes_a_weak_flag(monkeypatch, flag):
    monkeypatch.setenv(SANDBOX_OPT_OUT_ENV, "1")
    chromium = _FakeChromium()

    await launch_chromium(chromium, headless=True, args=[flag, "--disable-dev-shm-usage"])

    kwargs = chromium.calls[0]
    assert flag not in kwargs["args"]
    assert kwargs["args"] == ["--disable-dev-shm-usage"]


async def test_launch_without_args_passes_an_empty_list(monkeypatch):
    chromium = _FakeChromium()
    await launch_chromium(chromium, headless=True)
    assert chromium.calls[0]["args"] == []


async def test_opt_out_launches_without_the_sandbox(monkeypatch):
    monkeypatch.setenv(SANDBOX_OPT_OUT_ENV, "1")
    chromium = _FakeChromium()

    await launch_chromium(chromium, headless=True)

    assert chromium.calls[0]["chromium_sandbox"] is False


async def test_sandbox_failure_is_not_retried_without_the_sandbox(monkeypatch, caplog):
    monkeypatch.delenv(SANDBOX_OPT_OUT_ENV, raising=False)
    chromium = _FakeChromium(fail=True)

    with pytest.raises(RuntimeError):
        await launch_chromium(chromium, headless=True)

    # One attempt only: no silent fallback to an unsandboxed browser.
    assert len(chromium.calls) == 1
    assert chromium.calls[0]["chromium_sandbox"] is True
    assert any(SANDBOX_OPT_OUT_ENV in record.getMessage() for record in caplog.records)


# ── No launch site bypasses the helper ───────────────────────────────────────

def test_every_chromium_launch_goes_through_the_helper():
    helper = Path(launch.__file__).resolve()
    bypasses = [
        f"{path.relative_to(_DAST_ROOT)}:{number}"
        for path, text in _dast_sources()
        if path != helper
        for number, line in enumerate(text.splitlines(), start=1)
        if re.search(r"\.chromium\.launch\(", line)
    ]
    assert bypasses == [], "launch Chromium through dast.browser.launch.launch_chromium"


@pytest.mark.parametrize("flag", _WEAK_FLAGS)
def test_no_source_passes_a_weak_flag_as_a_literal(flag):
    helper = Path(launch.__file__).resolve()
    offenders = [
        f"{path.relative_to(_DAST_ROOT)}:{number}"
        for path, text in _dast_sources()
        if path != helper
        for number, line in enumerate(text.splitlines(), start=1)
        if f'"{flag}' in line or f"'{flag}" in line
    ]
    assert offenders == []
