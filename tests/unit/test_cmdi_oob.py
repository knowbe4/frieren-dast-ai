"""Blind cmdi proven by an allowlisted OOB callback."""

import re
from datetime import timedelta
from unittest.mock import MagicMock, patch
from urllib.parse import unquote_plus as unquote

import pytest

from dast.agents import cmdi_agent
from dast.agents.cmdi_agent import CmdiAgent, build_oob_payloads
from dast.scanners.active_checks import CheckTarget
from dast.triage.payload_safety import classify


class _Collab:
    host, port = "10.9.9.9", 7777

    def __init__(self):
        self.n = 0
        self.hits = set()

    def issue_token(self):
        self.n += 1
        return f"tok{self.n:04d}"

    def was_hit(self, token):
        return token in self.hits


def _resp(text="ok"):
    m = MagicMock()
    m.status_code = 200
    m.text = text
    m.elapsed = timedelta(seconds=0.01)
    return m


def _target():
    return CheckTarget(method="GET", url="https://app.test/ping?host=example.com",
                       headers={}, body=None,
                       params=[{"name": "host", "location": "query", "value": "example.com"}])


def test_payloads_are_closed_allowlist_and_safe() -> None:
    c = _Collab()
    payloads = build_oob_payloads(c.host, c.port, c.issue_token)
    assert len(payloads) == 7
    tokens = [t for _, t in payloads]
    assert len(set(tokens)) == len(tokens)  # one token per payload
    for payload, token in payloads:
        assert f"http://{c.host}:{c.port}/{token}" in payload
        assert re.search(r"\b(curl -s|wget -q --spider)\b", payload)
        assert "|" not in payload and ">" not in payload and "<" not in payload
        assert not classify(payload, "cmdi").is_destructive


@pytest.mark.asyncio
async def test_callback_confirms_blind_cmdi(monkeypatch) -> None:
    monkeypatch.setattr(cmdi_agent, "_OOB_SETTLE_S", 0.0)
    collab = _Collab()

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        # Only command substitution executes on this "server".
        m = re.search(r"\$\(curl -s http://[^/]+/(tok\d+)\)", unquote(url))
        if m:
            collab.hits.add(m.group(1))
        return _resp()

    with patch("dast.agents.cmdi_agent._send", side_effect=fake_send):
        findings = await CmdiAgent().run(_target(), MagicMock(), collaborator=collab)
    (f,) = findings
    assert f.bypass_validation is True and f.cwe == "CWE-78"
    assert "OOB" in f.title and f.payload.startswith("$(curl")
    assert f.extracted_data["callback_token"] in collab.hits


@pytest.mark.asyncio
async def test_no_callback_no_finding_and_single_settle(monkeypatch) -> None:
    sleeps = []

    async def fake_sleep(s):
        sleeps.append(s)

    monkeypatch.setattr(cmdi_agent, "_TIME_THRESHOLD_S", 99.0)

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        return _resp()

    target = _target()
    target.params.append({"name": "x", "location": "query", "value": "1"})
    with patch("dast.agents.cmdi_agent._send", side_effect=fake_send), \
         patch("asyncio.sleep", side_effect=fake_sleep):
        findings = await CmdiAgent()._probe_oob(target, MagicMock(), target.params, _Collab())
    assert findings is None
    assert sleeps == [cmdi_agent._OOB_SETTLE_S]
