"""Which request values name the server the application talks to, and which only look like it."""

from __future__ import annotations

import pytest

from dast.discovery.backend_selector import (
    HOST_AFTER_AT,
    HOST_VALUE,
    NAME_ONLY,
    STRONG,
    URL_VALUE,
    WEAK,
    find_backend_selectors,
)

GUID = "6f9619ff-8b86-d011-b42d-00cf4fc964ff"
BASE = "https://portal.acme-corp.com"


def _query(name: str, value: str) -> list:
    return [{"name": name, "location": "query", "value": value}]


@pytest.mark.parametrize("path,kind,confidence,rendered", [
    (f"/r/{GUID}@keys.acme-corp.com", HOST_AFTER_AT, STRONG, f"{GUID}@10.0.0.9:81"),
    (f"/r/{GUID}%40keys.acme-corp.com:8443", HOST_AFTER_AT, STRONG, f"{GUID}@10.0.0.9:81"),
    ("/proxy/keys.acme-corp.com/status", HOST_VALUE, STRONG, "10.0.0.9:81"),
    ("/v1/keys.acme-corp.com/status", HOST_VALUE, WEAK, "10.0.0.9:81"),
    ("/fetch/https%3A%2F%2Fcdn.acme-corp.com%2Fa", URL_VALUE, STRONG, "http://10.0.0.9:81/x"),
])
def test_a_server_in_the_path(path, kind, confidence, rendered):
    (selector,) = find_backend_selectors(BASE + path)
    assert (selector.kind, selector.confidence, selector.location) == (kind, confidence, "path")
    assert selector.render("http://10.0.0.9:81/x") == rendered


def test_the_at_sign_and_port_reach_the_application_unescaped():
    (selector,) = find_backend_selectors(f"{BASE}/r/{GUID}@keys.acme-corp.com/open?x=1")
    placed = selector.place_in_path(f"{BASE}/r/{GUID}@keys.acme-corp.com/open?x=1", selector.render("http://10.0.0.9:81/"))
    assert placed == f"{BASE}/r/{GUID}@10.0.0.9:81/open?x=1"


@pytest.mark.parametrize("name,value,kind,confidence", [
    ("source", "https://files.acme-corp.com/a.pdf", URL_VALUE, STRONG),
    ("package", f"{GUID}@keys.acme-corp.com", HOST_AFTER_AT, STRONG),
    ("keyServer", "keys.acme-corp.com", HOST_VALUE, STRONG),
    ("smtp_host", "10.1.2.3:25", HOST_VALUE, STRONG),
    ("config.idpEndpoint", "", NAME_ONLY, WEAK),
    ("callback", "https://acme-corp.com/hook", URL_VALUE, STRONG),
])
def test_a_server_in_a_parameter(name, value, kind, confidence):
    (selector,) = find_backend_selectors(BASE, _query(name, value))
    assert (selector.param, selector.kind, selector.confidence) == (name, kind, confidence)


@pytest.mark.parametrize("url,params", [
    (f"{BASE}/users/john.smith@acme-corp.com", []),                         # an e-mail address
    (BASE, _query("email", f"{GUID}@acme-corp.com")),
    (BASE, _query("q", "jane@acme-corp.com")),
    (f"{BASE}/static/app.min.js", []),                                       # files
    (f"{BASE}/docs/report.2026.pdf", []),
    (f"{BASE}/api/v1.2.3/items", []),                                        # a version
    (f"{BASE}/orders/42/items", []),
    (BASE, _query("callback", "jQuery123_456")),                             # JSONP
    (BASE, _query("ghost", "")),                                             # not "host"
    (BASE, _query("redirect_uri", "https://acme-corp.com/done")),           # the browser goes there
    (BASE, _query("returnUrl", "https://acme-corp.com/done")),
    (BASE, [{"name": "Referer", "location": "header", "value": "https://acme-corp.com/"}]),
    (BASE, [{"name": "X-Forwarded-Host", "location": "header", "value": "acme-corp.com"}]),
    (BASE, _query("name", "acme-corp.com")),                                 # a host, but nothing says server
])
def test_values_that_only_look_like_a_server(url, params):
    assert find_backend_selectors(url, params) == []


def test_the_most_certain_selector_comes_first():
    found = find_backend_selectors(BASE, _query("endpoint", "") + _query("package", f"{GUID}@keys.acme-corp.com"))
    assert [selector.confidence for selector in found] == [STRONG, WEAK]


def test_the_scan_target_and_the_planner_see_a_server_in_the_path():
    from dast.ai.coordinator import _select_attack_types_for_params
    from dast.proxy.check_target_adapter import _entry_to_check_target
    from dast.proxy.session_store import ProxyEntry

    import inspect
    fields = inspect.signature(ProxyEntry).parameters
    base = {"id": "1", "method": "GET", "url": f"{BASE}/r/{GUID}@keys.acme-corp.com", "host": "portal.acme-corp.com",
            "path": f"/r/{GUID}@keys.acme-corp.com", "request_headers": {}, "request_body": b""}
    entry = ProxyEntry(**{name: value for name, value in base.items() if name in fields})
    target = _entry_to_check_target(entry)
    assert [(p["location"], p["path_index"]) for p in target.params] == [("path", 1)]
    assert "ssrf" in _select_attack_types_for_params(target, None)
