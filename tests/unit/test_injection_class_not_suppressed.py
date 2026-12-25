"""An injection class is not given up on a host because other endpoints were clean.

Observed on the local lab: /open/directory?uid= and /fixed/orders?id= have no SQL
injection, so ``sqli`` counted as ineffective for the host and was never sent to
/open/orders?id=, the one route that has it. That route was reported as safe.
"""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch
from urllib.parse import parse_qsl, urlsplit

import httpx
import pytest

import dast.agents  # noqa: F401 — production registry
from dast.ai.agent_base import AgentFinding, VulnAgent
from dast.ai.coordinator import (
    Coordinator, ScanOutcome, SelectionNotes, _select_attack_types_for_params, _shorter_target)
from dast.ai.session_intelligence import ENDPOINT_LOCAL_CLASSES, HostIntel, SessionIntelligence
from dast.proxy.scan_queue_state import ScanQueueState
from dast.proxy.session_store import SessionStore
from dast.proxy.workers.scan_worker import not_tested_note, run_scan_worker
from dast.scanners.active_checks import CheckTarget, _send

LAB = "http://lab.test"
ROUTES = (
    "/open/preview?url=http://lab.test/files/report.txt",
    "/open/directory?uid=alice",
    "/fixed/orders?id=1",
    "/open/orders?id=1",
)


def _target(path: str, location: str = "query", **kw) -> CheckTarget:
    params = [{"name": n, "value": v, "location": location} for n, v in parse_qsl(urlsplit(path).query)]
    return CheckTarget(method="GET", url=LAB + path, headers={}, body=None, params=params, **kw)


def _missed(attack_type: str, params=("id", "q", "file", "name")) -> HostIntel:
    intel = HostIntel(host="lab.test")
    for path in ("/a", "/b"):
        intel.record_scan_result(attack_type, found=False, path=path, params=params)
    assert attack_type in intel.consistently_ineffective_types()
    return intel


class _Agent(VulnAgent):
    """Sends one quote and reports the route that breaks on it."""

    description = ""

    async def run(self, target, client, collaborator=None):
        answer = await _send(client, "GET", target.url + "'", {}, None)
        if answer.status_code != 500:
            return []
        return [AgentFinding(title="SQL injection", severity="high", cwe="CWE-89", attack_type=self.attack_type,
                             url=target.url, request_method="GET", parameter="id", payload="'", evidence="500",
                             confidence=1.0, bypass_validation=True)]


class _Sqli(_Agent):
    name, attack_type = "sqli", "sqli"


class _Cors(_Agent):
    name, attack_type = "cors", "cors"

    async def run(self, target, client, collaborator=None):
        await _send(client, "GET", target.url, {}, None)
        return []


@pytest.fixture
def registry():
    original = dict(Coordinator._registry)
    Coordinator._registry.clear()
    for agent in (_Sqli, _Cors):
        Coordinator.register(agent)
    yield
    Coordinator._registry.clear()
    Coordinator._registry.update(original)


def _lab(request: httpx.Request) -> httpx.Response:
    broken = request.url.path == "/open/orders" and "'" in str(request.url)
    return httpx.Response(500 if broken else 200, text="Teapot")


async def _scan(path: str, intel: SessionIntelligence, client: httpx.AsyncClient, **kw):
    return await Coordinator.run(_target(path, **kw), client, use_llm_planner=False, use_llm_validator=False,
                                 budget_seconds=10.0, session_intelligence=intel, return_outcome=True)


@pytest.mark.asyncio
async def test_flaw_is_found_after_two_clean_routes(registry, monkeypatch):
    monkeypatch.setattr("dast.scanners.active_checks._get_probe_delay", _no_delay)
    intel = SessionIntelligence()
    async with httpx.AsyncClient(transport=httpx.MockTransport(_lab)) as client:
        outcomes = [await _scan(path, intel, client) for path in ROUTES]
    assert [[f.attack_type for f in o.findings] for o in outcomes] == [[], [], [], ["sqli"]]


@pytest.mark.asyncio
async def test_a_class_left_out_is_named_in_the_outcome(registry, monkeypatch):
    monkeypatch.setattr("dast.scanners.active_checks._get_probe_delay", _no_delay)
    intel = SessionIntelligence()
    async with httpx.AsyncClient(transport=httpx.MockTransport(_lab)) as client:
        outcomes = [await _scan(path, intel, client) for path in ROUTES]
        asked = await _scan("/open/orders?id=2", intel, client, only_attack_types=["cors"])
    assert [sorted(o.not_tested) for o in outcomes] == [[], [], [], ["cors"]]
    assert "3 other paths" in outcomes[-1].not_tested["cors"]
    assert asked.not_tested == {}  # the caller chose the classes


async def _no_delay(*_args, **_kwargs):
    return 0


# ── the rule ──────────────────────────────────────────────────────────────

@pytest.mark.parametrize("attack_type, query", [
    ("sqli", "/x?id=1"), ("xpath", "/x?id=1"), ("ldap", "/x?q=a"), ("cmdi", "/x?host=x"),
    ("lfi", "/x?file=a.txt"), ("ssti", "/x?greeting=hey"),
])
def test_kept_and_put_behind_when_a_parameter_fits(attack_type, query):
    intel = _missed(attack_type, params=("id", "q", "host", "file", "greeting"))
    notes = SelectionNotes()
    assert attack_type in _select_attack_types_for_params(_target(query), intel, notes)
    assert notes.behind == {attack_type}
    assert notes.not_tested == {}


def test_the_shorter_run_leaves_out_only_headers_already_tried():
    target = _target("/x?id=1")
    target.params += [{"name": "User-Agent", "value": "x", "location": "header"},
                      {"name": "cart", "value": "7", "location": "cookie"}]
    shorter = _shorter_target(target, _missed("sqli", params=("id", "User-Agent")), "sqli")
    assert [p["name"] for p in shorter.params] == ["id", "cart"]
    assert len(target.params) == 3


def test_nosql_is_kept_for_a_body_parameter():
    intel = _missed("nosql")
    assert "nosql" in _select_attack_types_for_params(_target("/x?id=1", location="body"), intel)


def test_headers_and_cookies_do_not_count_as_a_fitting_parameter():
    """Every request has them, so they would switch the learning off."""
    intel = _missed("sqli")
    notes = SelectionNotes()
    for location in ("header", "cookie"):
        assert "sqli" not in _select_attack_types_for_params(_target("/x?id=1", location=location), intel, notes)
    assert "sqli" in notes.not_tested


def test_other_classes_are_still_left_out():
    intel = _missed("xss")
    notes = SelectionNotes()
    assert "xss" not in ENDPOINT_LOCAL_CLASSES
    assert "xss" not in _select_attack_types_for_params(_target("/x?q=a"), intel, notes)
    assert "xss" in notes.not_tested


@pytest.mark.parametrize("intel", [HostIntel(host="lab.test"), _missed("sqli")])
def test_a_class_the_waf_blocks_is_named(intel):
    for i in range(5):
        intel.record_scan_result("sqli", found=False, path="", waf_signal=(f"p{i}", "403"))
    notes = SelectionNotes()
    assert "sqli" not in _select_attack_types_for_params(_target("/x?id=1"), intel, notes)
    assert "firewall" in notes.not_tested["sqli"]


def test_planner_hint_does_not_write_off_an_injection_class():
    intel = _missed("ssti")
    intel.record_scan_result("cors", found=False, path="/a")
    hint = intel.to_planner_hint("/x", [])
    assert "no signal so far: cors" in hint
    assert "ssti" not in hint


def test_the_note_groups_the_classes_by_reason():
    assert not_tested_note({}) == ""
    assert not_tested_note({"xss": "a", "cors": "a", "sqli": "b"}) == "Not tested: cors, xss (a); Not tested: sqli (b)"


@pytest.mark.asyncio
async def test_the_scan_result_says_what_was_not_tested():
    store = SessionStore()
    store.complete_entry(store.new_entry("GET", LAB + "/x?id=1", {}, None), 200, {"content-type": "text/html"}, b"ok", 1.0)
    entry = store.all_entries()[0]
    entry.ai_queued = True
    runner = MagicMock()
    runner._store, runner._scan_queue, runner._scan_queue_state = store, asyncio.Queue(), ScanQueueState()
    runner._workers, runner._proxy_port, runner._ai_model_id = 1, 8080, None
    runner._engine_config = {"active_enabled": True}
    runner._settings.is_in_scope = MagicMock(return_value=True)
    runner._plugin_manager.dispatch_active = AsyncMock()
    outcome = ScanOutcome(not_tested={"cors": "no signal on 3 other paths of this host"})
    with patch("dast.proxy.plugin_manager.log_event"), \
         patch("dast.scanners.active_checks.run_active_checks", new=AsyncMock(return_value=outcome)):
        done = runner._scan_queue_state.completion_event(entry.id)
        runner._scan_queue_state.enqueue(entry.id, entry.method, entry.url, entry.host)
        worker = asyncio.create_task(run_scan_worker(runner, MagicMock(), MagicMock()))
        await runner._scan_queue.put(entry.id)
        await asyncio.wait_for(done.wait(), 5)
        worker.cancel()
        await asyncio.gather(worker, return_exceptions=True)
    item = runner._scan_queue_state.completed[0]
    assert item["status"] == "safe"
    assert item["reason"] == "Not tested: cors (no signal on 3 other paths of this host)"
    assert entry.scan_outcome["not_tested"] == outcome.not_tested
