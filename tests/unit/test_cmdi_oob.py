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


class _DnsCollab(_Collab):
    """A DNS-aware collaborator double (interactsh-like): it can tell DNS-only
    callbacks apart from HTTP, and ``sync()`` applies queued ``pending`` hits."""

    supports_dns = True

    def __init__(self):
        super().__init__()
        self.protocols = {}        # token -> set of protocols already seen
        self.pending = {}          # token -> set of protocols applied on sync()

    def callback_host(self, token):
        return f"{token}.oast.test"

    def hit_protocols(self, token):
        return self.protocols.get(token, set())

    async def sync(self):
        for token, protos in self.pending.items():
            self.hits.add(token)
            self.protocols[token] = self.protocols.get(token, set()) | set(protos)
        self.pending.clear()


def _resp(text="ok", elapsed=0.01):
    m = MagicMock()
    m.status_code = 200
    m.text = text
    m.elapsed = timedelta(seconds=elapsed)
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


@pytest.mark.asyncio
async def test_dns_seen_mid_sweep_waits_for_http(monkeypatch) -> None:
    # A DNS-only interaction landing on a curl payload DURING the sweep must not
    # stop the sweep or skip the settle+sync: the HTTP callback for that very
    # token arrives on sync() and upgrades it to a confirmed RCE.
    monkeypatch.setattr(cmdi_agent, "_OOB_SETTLE_S", 0.0)
    collab = _DnsCollab()

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        m = re.search(r";curl -s http://[^/]+/(tok\d+);", unquote(url))
        if m:
            tok = m.group(1)
            collab.hits.add(tok)
            collab.protocols[tok] = {"dns"}   # resolved mid-sweep
            collab.pending[tok] = {"http"}     # the HTTP callback lands on sync()
        return _resp()

    with patch("dast.agents.cmdi_agent._send", side_effect=fake_send):
        finding = await CmdiAgent()._probe_oob(_target(), MagicMock(), _target().params, collab)
    assert finding is not None
    assert finding.bypass_validation is True
    assert finding.confirmed is True
    assert finding.severity == "critical"


@pytest.mark.asyncio
async def test_dns_only_hit_on_http_payload_is_not_confirmed(monkeypatch) -> None:
    monkeypatch.setattr(cmdi_agent, "_OOB_SETTLE_S", 0.0)
    monkeypatch.setattr(cmdi_agent, "_TIME_THRESHOLD_S", 99.0)
    collab = _DnsCollab()

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        m = re.search(r";curl -s http://[^/]+/(tok\d+);", unquote(url))
        if m:
            collab.hits.add(m.group(1))
            collab.protocols[m.group(1)] = {"dns"}   # resolver touched it, no HTTP
        return _resp()

    with patch("dast.agents.cmdi_agent._send", side_effect=fake_send):
        findings = await CmdiAgent().run(_target(), MagicMock(), collaborator=collab)
    (f,) = findings
    assert f.bypass_validation is False
    assert f.severity == "medium"
    assert f.proof_step == "dns_lookup_only"
    assert f.proof_level == 2


@pytest.mark.asyncio
async def test_time_based_still_runs_and_wins_after_dns_only_hit(monkeypatch) -> None:
    monkeypatch.setattr(cmdi_agent, "_OOB_SETTLE_S", 0.0)
    collab = _DnsCollab()

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        m = re.search(r";curl -s http://[^/]+/(tok\d+);", unquote(url))
        if m:
            collab.hits.add(m.group(1))
            collab.protocols[m.group(1)] = {"dns"}
        requested = 0.0
        if payload:
            sm = re.search(r"sleep\s+(\d+)", payload, re.IGNORECASE)
            if sm:
                requested = float(sm.group(1))
        return _resp(elapsed=0.05 + requested)

    with patch("dast.agents.cmdi_agent._send", side_effect=fake_send):
        findings = await CmdiAgent().run(_target(), MagicMock(), collaborator=collab)
    (f,) = findings
    assert "Time-Based Blind" in f.title


@pytest.mark.asyncio
async def test_http_callback_beats_earlier_dns_only_hit(monkeypatch) -> None:
    # Nothing is hit during the sweep; the callbacks land on sync(): the `;curl`
    # token is DNS-only, the `$(curl` token got a real HTTP request — that one wins.
    monkeypatch.setattr(cmdi_agent, "_OOB_SETTLE_S", 0.0)
    collab = _DnsCollab()

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        u = unquote(url)
        m1 = re.search(r";curl -s http://[^/]+/(tok\d+);", u)
        if m1:
            collab.pending[m1.group(1)] = {"dns"}
        m2 = re.search(r"\$\(curl -s http://[^/]+/(tok\d+)\)", u)
        if m2:
            collab.pending[m2.group(1)] = {"dns", "http"}
        return _resp()

    with patch("dast.agents.cmdi_agent._send", side_effect=fake_send):
        finding = await CmdiAgent()._probe_oob(_target(), MagicMock(), _target().params, collab)
    assert finding is not None
    assert finding.bypass_validation is True
    assert finding.payload.startswith("$(curl")


@pytest.mark.asyncio
async def test_nslookup_dns_hit_still_confirms(monkeypatch) -> None:
    # Guard: a DNS-only callback on an nslookup payload IS the proof (the lookup
    # is the whole point), so it still confirms critical.
    monkeypatch.setattr(cmdi_agent, "_OOB_SETTLE_S", 0.0)
    collab = _DnsCollab()

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        m = re.search(r"nslookup (tok\d+)\.oast\.test", unquote(url))
        if m:
            collab.hits.add(m.group(1))
            collab.protocols[m.group(1)] = {"dns"}
        return _resp()

    with patch("dast.agents.cmdi_agent._send", side_effect=fake_send):
        finding = await CmdiAgent()._probe_oob(_target(), MagicMock(), _target().params, collab)
    assert finding is not None
    assert finding.bypass_validation is True
    assert finding.severity == "critical"
    assert "nslookup" in finding.payload
