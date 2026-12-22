"""The login cookie must be found again when the app runs on a port, and when only the
operator's own requests ever show it."""

from __future__ import annotations

import pytest

from dast.proxy.auth_headers import freshest_cookie_header_for_host
from dast.proxy.session_store import SessionStore

APP = "http://127.0.0.1:3300"


def _names(store, host="127.0.0.1"):
    return {c["name"]: c["value"] for c in store.get_cookies_for_host(host)}


@pytest.mark.parametrize("url,host", [(f"{APP}/", "127.0.0.1"), ("http://[::1]:3300/", "::1"),
                                      ("https://shop.test/", "shop.test")])
def test_cookie_that_a_response_sets_is_found_with_and_without_the_port(url, host):
    store = SessionStore()
    entry_id = store.new_entry("GET", url, {}, None)
    store.complete_entry(entry_id, 200, {"set-cookie": "sid=one; Path=/; HttpOnly"}, b"", 1.0)
    assert _names(store, host) == _names(store, store.get_entry(entry_id).host) == {"sid": "one"}
    assert store.get_crawl_cookies()[0]["domain"] == host  # a browser rejects a port here


def test_cookie_seen_only_in_the_operators_requests_is_learned_and_followed():
    store = SessionStore()
    store.new_entry("GET", f"{APP}/", {"Cookie": "auth=alice; theme=dark"}, None)
    assert _names(store) == {"auth": "alice", "theme": "dark"}
    store.new_entry("GET", f"{APP}/", {"Cookie": "auth=renewed"}, None)
    assert _names(store)["auth"] == "renewed"
    assert freshest_cookie_header_for_host(store, "127.0.0.1") == "auth=renewed"


@pytest.mark.parametrize("source", ["agent", "passive", "crawler", "copilot", "out-of-scope"])
def test_cookie_of_a_tools_probe_is_never_learned(source):
    store = SessionStore()
    store.active_browse_session_id = "open"  # a probe sent while a browser is open is still a probe
    store.new_entry("GET", f"{APP}/", {"Cookie": "auth=' OR 1=1--"}, None, source=source)
    assert _names(store) == {}


def _answer(store, cookie, set_cookie):
    entry_id = store.new_entry("GET", f"{APP}/", {"Cookie": cookie}, None)
    store.complete_entry(entry_id, 200, {"set-cookie": set_cookie} if set_cookie else {}, b"", 1.0)


def test_an_old_tab_does_not_undo_a_renewed_session():
    store = SessionStore()
    _answer(store, "sid=old", "sid=new; HttpOnly; SameSite=Lax")
    _answer(store, "sid=old", "")
    assert _names(store) == {"sid": "new"}


def test_an_old_tab_does_not_undo_a_login_made_by_the_tool():
    store = SessionStore()
    _answer(store, "sid=expired", "")
    store.import_playwright_cookies([{"name": "sid", "value": "fresh", "domain": "127.0.0.1"}])
    _answer(store, "sid=expired", "")
    assert _names(store) == {"sid": "fresh"}


def test_changing_account_in_the_browser_changes_the_session():
    store = SessionStore()
    _answer(store, "auth=bob", "auth=bob-renewed; HttpOnly; SameSite=Lax")
    _answer(store, "auth=alice", "")
    assert _names(store) == {"auth": "alice"}
    assert store.get_cookies_for_host("127.0.0.1")[0]["sameSite"] == "Lax"
    _answer(store, "auth=bob-renewed", "")
    assert _names(store) == {"auth": "bob-renewed"}


def test_a_value_that_the_server_gives_back_counts_again():
    store = SessionStore()
    _answer(store, "sid=a", "sid=b")
    _answer(store, "sid=b", "sid=a")
    _answer(store, "sid=c", "")
    _answer(store, "sid=a", "")
    assert _names(store) == {"sid": "a"}


def test_cookie_does_not_reach_another_host():
    store = SessionStore()
    store.new_entry("GET", f"{APP}/", {"Cookie": "auth=alice"}, None)
    assert _names(store, "127.0.0.2") == _names(store, "shop.test") == {}
