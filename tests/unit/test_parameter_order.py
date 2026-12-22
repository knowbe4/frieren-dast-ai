"""Agents test parameters in order and can run out of time, so a form's button goes last."""

from __future__ import annotations

import pytest

from dast.proxy.check_target_adapter import _entry_to_check_target
from dast.proxy.session_store import SessionStore


def _names(url, body=None, method="POST"):
    store = SessionStore()
    headers = {"Content-Type": "application/x-www-form-urlencoded", "Cookie": "sid=1"}
    entry = store.get_entry(store.new_entry(method, url, headers, body))
    params = _entry_to_check_target(entry, store=store).params
    return [p["name"] for p in params if p["location"] in ("query", "body")]


@pytest.mark.parametrize("button", ["Submit=Submit", "submit=Send+it", "btnLogin=Enter", "Search=Search"])
def test_button_is_tested_after_the_fields(button):
    names = _names("https://app.test/tool", f"{button}&host=a&note=b".encode())
    assert names == ["host", "note", button.split("=")[0]]


def test_button_in_the_query_string_goes_last_too():
    assert _names("https://app.test/tool?Submit=Submit&id=1", method="GET") == ["id", "Submit"]


def test_other_fields_keep_their_order():
    assert _names("https://app.test/tool", b"zeta=1&alpha=2&submitted_by=ana") == [
        "zeta", "alpha", "submitted_by"]
