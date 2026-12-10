"""Hidden-extension JS bundles still feed the JS route extractor.

`.js` is in the default hidden-extension list, so the proxy never records a
bundle as a history entry — which used to starve the passive route extractor of
every SPA bundle (Juice Shop main.js: 0 routes discovered). The proxy now hands
the bundle, as a transient entry, to that one plugin.
"""

import asyncio
import threading

from dast.plugins.js_route_extractor import JsRouteExtractorPlugin
from dast.proxy.plugin_manager import PluginManager
from dast.proxy.session_store import SessionStore

_BUNDLE = b'const a=fetch("/rest/user/whoami");const b="/api/Challenges";'


def _store_with_extractor():
    loop = asyncio.new_event_loop()
    threading.Thread(target=loop.run_forever, daemon=True).start()
    store = SessionStore()
    store.set_event_loop(loop)
    pm = PluginManager()
    pm._plugins = [JsRouteExtractorPlugin()]
    store.set_plugin_manager(pm)
    return store, loop


def _wait_for(pred, loop) -> None:
    for _ in range(100):
        fut = asyncio.run_coroutine_threadsafe(asyncio.sleep(0.01), loop)
        fut.result(timeout=1)
        if pred():
            return


def test_hidden_bundle_routes_become_discovery_entries() -> None:
    store, loop = _store_with_extractor()
    try:
        store.observe_hidden_script("http://127.0.0.1:3000/main.js", {}, 200,
                                    "application/javascript", _BUNDLE)
        _wait_for(lambda: len(store.all_entries()) >= 2, loop)
        entries = {(e.host, e.path, e.source) for e in store.all_entries()}
        assert ("127.0.0.1:3000", "/rest/user/whoami", "discovery") in entries
        assert ("127.0.0.1:3000", "/api/Challenges", "discovery") in entries
        # The bundle itself stays out of history (the operator hid .js).
        assert not any(e.path == "/main.js" for e in store.all_entries())
    finally:
        loop.call_soon_threadsafe(loop.stop)


def test_only_the_route_extractor_sees_hidden_bundles() -> None:
    seen = []

    class Spy(JsRouteExtractorPlugin):
        name = "other-plugin"

        async def on_entry(self, entry, store) -> None:
            seen.append(entry.url)

    store, loop = _store_with_extractor()
    try:
        store._plugin_manager._plugins.append(Spy())
        store.observe_hidden_script("http://127.0.0.1:3000/main.js", {}, 200,
                                    "application/javascript", _BUNDLE)
        _wait_for(lambda: len(store.all_entries()) >= 2, loop)
        assert seen == []
    finally:
        loop.call_soon_threadsafe(loop.stop)


def test_no_loop_or_body_is_a_noop() -> None:
    store = SessionStore()
    store.observe_hidden_script("http://h/main.js", {}, 200, "application/javascript", _BUNDLE)
    store.observe_hidden_script("http://h/main.js", {}, 200, "application/javascript", b"")
    assert store.all_entries() == []
