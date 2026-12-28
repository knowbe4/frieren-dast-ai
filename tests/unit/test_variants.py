"""Variant search: which siblings of a proven finding get scanned, and how they are
queued (dast/triage/variants.py, scan worker hook)."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from dast.coverage import ledger
from dast.proxy.scan_queue_state import ScanQueueState
from dast.proxy.session_store import SessionStore
from dast.triage import variants

_FOUND = {"attack_type": "sqli", "parameter": "id"}


def _store(*urls, status=200):
    store = SessionStore()
    for url in urls:
        eid = store.new_entry("GET", url, {}, None)
        store.complete_entry(eid, status, {"content-type": "text/html"}, b"ok", 1.0)
    return store, store.all_entries()


def _urls(found):
    return [v.entry.url for v in found]


def test_same_parameter_first_then_same_route_group():
    store, entries = _store("http://a.test/shop/item?id=1", "http://a.test/shop/list?cat=books",
                            "http://a.test/blog/post?id=7", "http://a.test/blog/about?lang=en",
                            "http://b.test/shop/item2?id=1")
    found = variants.find_variants(store, entries[0], _FOUND)
    assert _urls(found) == ["http://a.test/blog/post?id=7", "http://a.test/shop/list?cat=books"]
    assert found[0].why == "same parameter 'id'" and "route group" in found[1].why


def test_the_same_endpoint_with_another_id_is_not_a_variant():
    store, entries = _store("http://a.test/users/1001?id=1", "http://a.test/users/2002?id=1")
    assert variants.find_variants(store, entries[0], _FOUND) == []


def test_examined_waived_missing_and_out_of_scope_are_skipped():
    store, entries = _store("http://a.test/x?id=1", "http://a.test/y?id=1")
    assert len(variants.find_variants(store, entries[0], _FOUND)) == 1
    assert variants.find_variants(store, entries[0], _FOUND, is_in_scope=lambda u: "/x" in u) == []
    ledger.record_scan_outcome("GET", "a.test", "/y", "y", "sqli", probe_count=3)
    assert variants.find_variants(store, entries[0], _FOUND) == []
    ledger.waive("GET", "a.test", "/y", "y", "sqli", "agreed")
    assert variants.find_variants(store, entries[0], _FOUND) == []
    # a stopped test is still open, so it is worth another look
    ledger.record_scan_outcome("GET", "a.test", "/y", "y", "sqli", blockers=["waf"])
    assert len(variants.find_variants(store, entries[0], _FOUND)) == 1
    gone, gone_entries = _store("http://c.test/x?id=1", "http://c.test/y?id=1", status=404)
    assert variants.find_variants(gone, gone_entries[0], _FOUND) == []


def _hunter(store):
    queue: asyncio.Queue = asyncio.Queue()
    return variants.VariantHunter(store, queue, ScanQueueState()), queue


@pytest.mark.asyncio
async def test_unscanned_sibling_keeps_its_full_scan_and_scanned_one_runs_only_the_class():
    store, (origin, fresh, done) = _store("http://a.test/x?id=1", "http://a.test/y?id=1", "http://a.test/z?id=1")
    done.scan_result = "safe"
    hunter, queue = _hunter(store)
    assert len(await hunter.hunt(origin, _FOUND)) == 2
    assert fresh.focus_attack_types == ["sqli"] and not getattr(fresh, "only_attack_types", None)
    assert done.only_attack_types == ["sqli"]
    assert {queue.get_nowait(), queue.get_nowait()} == {fresh.id, done.id}
    assert fresh.ai_queued and done.ai_queued


@pytest.mark.asyncio
async def test_sibling_already_waiting_is_not_queued_twice():
    store, (origin, waiting) = _store("http://a.test/x?id=1", "http://a.test/y?id=1")
    waiting.queued_for_scan = True
    hunter, queue = _hunter(store)
    assert len(await hunter.hunt(origin, _FOUND)) == 1
    assert queue.empty() and waiting.focus_attack_types == ["sqli"]


@pytest.mark.asyncio
async def test_each_sibling_once_and_bounded_per_host(monkeypatch):
    monkeypatch.setattr(variants, "PER_HOST", 4)
    store, entries = _store(*[f"http://a.test/p{c}?id=1" for c in "abcdefgh"])
    hunter, queue = _hunter(store)
    assert len(await hunter.hunt(entries[0], _FOUND)) == variants.PER_FINDING
    assert await hunter.hunt(entries[0], _FOUND) == []
    assert len(await hunter.hunt(entries[1], {**_FOUND, "attack_type": "xss"})) == 1
    assert queue.qsize() == variants.PER_FINDING  # one endpoint got a second class, not a second scan


@pytest.mark.asyncio
async def test_failure_or_full_queue_never_breaks_the_scan(monkeypatch):
    store, (origin, _sibling) = _store("http://a.test/x?id=1", "http://a.test/y?id=1")
    full: asyncio.Queue = asyncio.Queue(maxsize=1)
    full.put_nowait("other")
    assert await variants.VariantHunter(store, full, ScanQueueState()).hunt(origin, _FOUND) == []
    monkeypatch.setattr(variants, "find_variants", MagicMock(side_effect=RuntimeError("boom")))
    assert await _hunter(store)[0].hunt(origin, _FOUND) == []


async def _scan(engine_config, held=False):
    """Run the real worker on one entry whose scan returns a proven SQLi."""
    from dast.proxy.workers.scan_worker import run_scan_worker

    store, (origin, sibling) = _store("http://a.test/x?id=1", "http://a.test/y?id=1")
    origin.ai_queued = True
    origin.only_attack_types = ["sqli"]
    seen, targets = [], []

    async def _checks(target, *a, **k):
        targets.append(target.only_attack_types)
        finding = SimpleNamespace(title="SQLi", severity="high", cwe="CWE-89", attack_type="sqli",
                                  evidence="e", payload="'", parameter="id", needs_review=held, confidence=1.0)
        return SimpleNamespace(findings=[finding] if len(targets) == 1 else [], observations=[], agents_ran=[],
                               suggested_followups=[], blockers=[], needs=[], agent_runs=[],
                               not_tested={})

    runner = MagicMock()
    runner._store, runner._scan_queue, runner._scan_queue_state = store, asyncio.Queue(), ScanQueueState()
    runner._workers, runner._proxy_port, runner._ai_model_id = 1, 8080, None
    runner._engine_config = {"active_enabled": True, **engine_config}
    runner._settings.is_in_scope = MagicMock(return_value=True)
    runner._plugin_manager.dispatch_active = AsyncMock()
    finish = runner._scan_queue_state.finish
    runner._scan_queue_state.finish = lambda *a, **k: (seen.append(a[0]), finish(*a, **k))
    with patch("dast.proxy.plugin_manager.log_event"), \
         patch("dast.scanners.active_checks.run_active_checks", new=_checks):
        task = asyncio.create_task(run_scan_worker(runner, MagicMock(), MagicMock()))
        await runner._scan_queue.put(origin.id)
        for _ in range(100):
            await asyncio.sleep(0.03)
            if seen and runner._scan_queue.empty() and len(seen) == len(targets):
                break
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    return origin, sibling, seen, targets


@pytest.mark.asyncio
async def test_worker_scans_the_sibling_only_when_enabled_and_proven():
    origin, sibling, seen, targets = await _scan({"variant_hunt": True})
    assert seen == [origin.id, sibling.id]
    # a restriction to one class lasts for one scan
    assert targets[0] == ["sqli"] and not origin.only_attack_types
    for config, held in (({}, False), ({"variant_hunt": True}, True)):
        origin, _s, seen, _t = await _scan(config, held)
        assert seen == [origin.id]
