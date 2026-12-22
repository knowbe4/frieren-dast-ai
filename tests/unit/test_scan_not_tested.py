"""A scan that did not run is reported as not tested, never as safe."""

import asyncio

import pytest

from dast.proxy.scan_queue_state import ScanQueueState
from dast.proxy.session_store import SessionStore
from dast.tools.scan_tools import _enqueue_and_wait


@pytest.mark.parametrize("status,earlier,ok", [("skipped", None, False), ("error", None, False),
                                               ("safe", "safe", True), ("skipped", "safe", True)])
def test_status(status, earlier, ok) -> None:
    async def go() -> dict:
        store, state = SessionStore(), ScanQueueState()
        entry = store.get_entry(store.new_entry("GET", "http://shop.test/a?id=1", {}, None))
        entry.scan_result = earlier

        class Queue:
            async def put(self, entry_id: str) -> None:
                state.finish(entry_id, 0, status, "Active scanning is disabled")
        return await _enqueue_and_wait(store, Queue(), state, entry, True)

    result = asyncio.run(go())
    assert result["ok"] is ok
    if not ok:
        assert "not tested" in result["status"] and result["error"] == "Active scanning is disabled"
