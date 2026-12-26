"""The history tag of a probe (x-dast-payload) must never stop the probe.

The HTTP client refuses a header with a line break, a control or non-ASCII
character, or a blank at either end, and the whole request with it. The payload
was lost before it left the scanner and its class looked clean. These tests use
a real socket: a mocked transport does not check header values.
"""

from __future__ import annotations

import asyncio
import re
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock
from urllib.parse import unquote_plus

import httpx
import pytest

import dast.agents  # noqa: F401 — production registry
import dast.scanners.active_checks as ac
from dast.agents.xxe_agent import XxeAgent
from dast.ai.agent_base import VulnAgent
from dast.ai.coordinator import Coordinator, _should_record_miss
from dast.coverage import ledger
from dast.payloads.loader import get_all_payloads
from dast.scanners.active_checks import CheckTarget

PASSWD = "root:x:0:0:root:/root:/bin/bash"


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.setattr(ac, "_get_probe_delay", AsyncMock(return_value=0))
    ac.reset_host_reachability()
    ledger.reset()
    yield
    ac.reset_host_reachability()
    ledger.reset()


@asynccontextmanager
async def _server(answer=lambda body: "ok"):
    """A loopback HTTP server; yields its URL and the (head, body) pairs it received."""
    received: list[tuple[str, bytes]] = []

    async def handle(reader, writer):
        try:
            while True:
                head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1")
                length = re.search(r"content-length: (\d+)", head, re.I)
                body = await reader.readexactly(int(length.group(1))) if length else b""
                received.append((head, body))
                text = answer(body).encode()
                writer.write(b"HTTP/1.1 200 OK\r\ncontent-length: %d\r\n\r\n%s" % (len(text), text))
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    try:
        yield f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}/item", received
    finally:
        server.close()


def _tag(head: str) -> str:
    return re.search(r"^x-dast-payload: (.*?)\r$", head, re.I | re.M).group(1)


# ── the probe leaves the scanner, unchanged ───────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("payload,shown", [
    ("a\nb", r"a\nb"),
    ("a\r\nX-Evil: 1", r"a\r\nX-Evil: 1"),
    ("a\0b", r"a\x00b"),
    ("é", r"\xe9"),
    ("\u202eadmin", r"\u202eadmin"),
    ("😀", r"\U0001f600"),
    (" OR 1=1-- ", r"\x20OR 1=1--\x20"),
    (" ", r"\x20"),
    (r"' OR '1'='1\ %27", r"' OR '1'='1\ %27"),  # already safe: shown as it is
])
async def test_payload_is_sent_as_is_and_shown_readable(payload, shown):
    async with _server() as (url, received), httpx.AsyncClient() as client:
        in_body = await ac._send(client, "POST", url, {}, payload, payload=payload)
        in_query = await ac._send(client, "GET", ac._inject_query(url, "q", payload), {}, None,
                                  payload=payload)
    assert in_body is not None and in_query is not None
    (body_head, body), (query_head, _) = received
    assert body == payload.encode()
    query = query_head.split(" ")[1].partition("q=")[2]
    assert unquote_plus(query) == payload
    assert _tag(body_head) == _tag(query_head) == shown
    assert "x-evil:" not in [line.lower()[:7] for line in body_head.split("\r\n")]


def test_tag_stays_short_and_valid_wherever_it_is_cut():
    assert ac._payload_tag("a" * 500) == "a" * 200
    assert len(ac._payload_tag("😀" * 500)) == 200
    assert ac._payload_tag("a" * 199 + " b") == "a" * 199 + r"\x20"


@pytest.mark.asyncio
@pytest.mark.parametrize("category", ["xxe", "llm_injection", "nosql", "cmdi", "ssti", "lfi",
                                      "graphql", "prototype_pollution"])
async def test_every_shipped_payload_can_be_sent(category):
    payloads = [str(p) for p in get_all_payloads(category)]
    assert payloads
    async with _server() as (url, received), httpx.AsyncClient() as client:
        for payload in payloads:
            assert await ac._send(client, "POST", url, {}, payload, payload=payload) is not None
    assert [body for _, body in received] == [p.encode() for p in payloads]


@pytest.mark.asyncio
async def test_xxe_agent_finds_a_file_read():
    """A parser that expands external entities, reached by the shipped payloads."""
    def parse(body: bytes) -> str:
        entity = re.search(rb'<!ENTITY\s+(\w+)\s+SYSTEM\s+"file:///etc/passwd"', body)
        return PASSWD if entity and b"&" + entity.group(1) + b";" in body else "<ok/>"

    async with _server(parse) as (url, _), httpx.AsyncClient() as client:
        target = CheckTarget(method="POST", url=url, body="<a>1</a>", params=[],
                             headers={"content-type": "application/xml"})
        agent = XxeAgent()
        findings = await agent.run_safe(target, client)
    assert [f.title for f in findings] == ["XML External Entity (XXE) — Arbitrary File Read"]
    assert agent.unsent_count == 0


# ── a probe that cannot be sent is not a clean result ─────────────────────

class _HeaderAgent(VulnAgent):
    """Sends one probe per value, in a header under test."""

    name = "Header"
    attack_type = "header_test"
    description = ""
    values = ("fine", "é")

    async def run(self, target, client, collaborator=None):
        for value in self.values:
            await ac._send(client, "GET", target.url, {"X-Test": value}, None, payload=value)
        return []


class _AllUnsentAgent(_HeaderAgent):
    values = ("é", "ü")


class _HeaderBreakAgent(_HeaderAgent):
    values = ("fine", "line\nbreak", "nul\0", "trailing ")


async def _scan(agent_cls, monkeypatch):
    events: list[tuple[str, str]] = []
    monkeypatch.setattr("dast.proxy.plugin_manager.log_event",
                        lambda _plugin, level, message, **_kw: events.append((level, message)))
    monkeypatch.setattr(Coordinator, "_registry", {})
    Coordinator.register(agent_cls)
    async with _server() as (url, received), httpx.AsyncClient() as client:
        target = CheckTarget(method="GET", url=url, headers={}, body=None, params=[],
                             only_attack_types=["header_test"])
        outcome = await Coordinator.run(target, client, use_llm_planner=False,
                                        budget_seconds=10.0, return_outcome=True)
    run = next(r for r in outcome.agent_runs if r.attack_type == "header_test")
    row = next(r for r in ledger.current_rows() if r.risk_area == "header_test")
    return target, run, row, events, [h for h, _ in received if "x-test:" in h.lower()]


@pytest.mark.asyncio
async def test_partly_unsent_run_is_reported_as_incomplete(monkeypatch):
    target, run, row, events, received = await _scan(_HeaderAgent, monkeypatch)
    assert len(received) == 1
    assert run.probes == 1
    assert "1 of 2 probes could not be sent" in run.error
    assert row.outcome == "needs_follow_up" and "could not be sent" in row.reason
    assert any(level == "warn" and "1 of 2 probes" in message for level, message in events)
    assert "header_test" in target.attempted_attack_types


@pytest.mark.asyncio
async def test_fully_unsent_run_did_not_test_the_class(monkeypatch):
    target, run, row, _, received = await _scan(_AllUnsentAgent, monkeypatch)
    assert received == []
    assert run.probes == 0
    assert "2 of 2 probes could not be sent" in run.error
    assert row.outcome == "needs_follow_up"
    assert "header_test" not in target.attempted_attack_types


@pytest.mark.asyncio
async def test_payload_no_header_can_carry_is_skipped_not_a_gap(monkeypatch):
    """Else every host with a header under test would stay open for the class."""
    _, run, row, events, received = await _scan(_HeaderBreakAgent, monkeypatch)
    assert len(received) == 1
    assert run.probes == 1 and run.error == ""
    assert row.outcome == "no_issue_found"
    assert any("3 payload(s) skipped" in message for _, message in events)


@pytest.mark.asyncio
@pytest.mark.parametrize("value", ["é", "a\nb"])
async def test_unsent_probe_says_nothing_about_the_host(monkeypatch, value):
    """It is neither a sign of load nor proof that the host answers."""
    released = []
    reachable = AsyncMock()
    monkeypatch.setattr(ac, "_record_host_reachable", reachable)
    limiter = await ac._get_host_limiter("127.0.0.1")
    release = limiter.release

    async def spy(rtt_s, congested=False):
        released.append(congested)
        await release(rtt_s, congested)

    monkeypatch.setattr(limiter, "release", spy)
    async with _server() as (url, _), httpx.AsyncClient() as client:
        assert await ac._send(client, "GET", url, {"X-Test": value}, None) is None
    assert released == [False]
    reachable.assert_not_awaited()


@pytest.mark.asyncio
async def test_refused_header_value_is_not_logged(monkeypatch):
    logged = []
    monkeypatch.setattr(ac.logger, "info", lambda *a, **kw: logged.append((a, kw)))
    monkeypatch.setattr(ac.logger, "warning", lambda *a, **kw: logged.append((a, kw)))
    async with _server() as (url, _), httpx.AsyncClient() as client:
        for value in ("sid=s3cret; q=a\nb", "sid=s3cret\x01"):  # one skipped, one unsent
            await ac._send(client, "GET", url, {"Cookie": value}, None)
    assert "Illegal header value" in str(logged)
    assert "s3cret" not in str(logged)


def test_an_incomplete_run_is_not_evidence_that_the_class_is_ineffective():
    agent = _HeaderAgent()
    agent.probe_count, agent.unsent_count = 5, 1
    assert _should_record_miss(agent) is False
    agent.unsent_count = 0
    assert _should_record_miss(agent) is True
