"""Regression tests for the XSS browser-confirmation retry wrapper.

A single transient Playwright timeout used to turn a genuinely reflected XSS
into ``browser_confirmed=False`` (an unconfirmed finding → false negative when
no LLM validator is available). The wrapper retries exactly once, and only for
transient failures (timeout / launch error), never for a deterministic
"browser ran but JS did not execute".
"""

from __future__ import annotations

import pytest

from dast.agents import xss_agent


@pytest.mark.asyncio
async def test_retries_once_after_transient_timeout(monkeypatch):
    calls = []

    async def _once(url, port, cookie_header=""):
        calls.append((url, port, cookie_header))
        return (False, "timeout") if len(calls) == 1 else (True, "confirmed")

    monkeypatch.setattr(xss_agent, "_browser_confirm_once", _once)

    ok, reason = await xss_agent._browser_confirm("https://t/", 8080, "sid=1")

    assert ok is True
    assert reason == "confirmed"
    assert len(calls) == 2


@pytest.mark.asyncio
async def test_retries_once_after_browser_launch_error(monkeypatch):
    calls = []

    async def _once(url, port, cookie_header=""):
        calls.append(url)
        if len(calls) == 1:
            return False, "error:Target page, context or browser has been closed"
        return True, "confirmed"

    monkeypatch.setattr(xss_agent, "_browser_confirm_once", _once)

    ok, reason = await xss_agent._browser_confirm("https://t/", 8080)

    assert (ok, reason) == (True, "confirmed")
    assert len(calls) == 2


@pytest.mark.asyncio
async def test_does_not_retry_when_browser_ran_but_js_did_not_execute(monkeypatch):
    calls = []

    async def _once(url, port, cookie_header=""):
        calls.append(url)
        return False, "csp_or_sink"

    monkeypatch.setattr(xss_agent, "_browser_confirm_once", _once)

    ok, reason = await xss_agent._browser_confirm("https://t/", 8080)

    assert (ok, reason) == (False, "csp_or_sink")
    assert len(calls) == 1, "a deterministic CSP/sink result must not be retried"


@pytest.mark.asyncio
async def test_returns_second_failure_reason(monkeypatch):
    calls = []

    async def _once(url, port, cookie_header=""):
        calls.append(url)
        return False, "timeout" if len(calls) == 1 else "error:crash"

    monkeypatch.setattr(xss_agent, "_browser_confirm_once", _once)

    ok, reason = await xss_agent._browser_confirm("https://t/", 8080)

    assert ok is False
    assert reason == "error:crash"
    assert len(calls) == 2
