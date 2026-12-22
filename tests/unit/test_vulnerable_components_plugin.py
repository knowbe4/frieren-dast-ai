"""Vulnerable components plugin: reading versions, asking the database, reporting."""

import asyncio
import json

import httpx
import pytest

from dast.plugins import vulnerable_components as vc
from tests.unit.test_dom_xss_sources_plugin import _entry, _Store

# Shape of a real answer of api.osv.dev, shortened.
JQUERY_1_12_4 = {"vulns": [
    {"id": "GHSA-6c3j-c64m-qhgq", "summary": "XSS in jQuery", "aliases": ["DRUPAL-CORE-2019-006", "CVE-2019-11358"],
     "affected": [{"package": {"name": "jquery", "ecosystem": "npm"},
                   "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.1.4"}, {"fixed": "3.4.0"}]}]},
                  {"package": {"name": "jquery-rails", "ecosystem": "RubyGems"},
                   "ranges": [{"events": [{"fixed": "4.3.4"}]}]}],
     "database_specific": {"severity": "MODERATE"}},
    {"id": "GHSA-withdrawn", "withdrawn": "2020-01-01T00:00:00Z", "summary": "gone"},
]}


@pytest.fixture
def database(monkeypatch):
    """A stand-in for osv.dev that fixes jQuery from 3.5.0 on."""
    box = {"asked": [], "down": False}

    def answer(request: httpx.Request) -> httpx.Response:
        box["asked"].append(json.loads(request.content))
        if box["down"]:
            return httpx.Response(503)
        listed = box["asked"][-1]["package"]["name"] == "jquery" and box["asked"][-1]["version"].startswith("1.")
        return httpx.Response(200, json=JQUERY_1_12_4 if listed else {})
    real = httpx.AsyncClient
    monkeypatch.setattr(vc.httpx, "AsyncClient",
                        lambda **kw: real(transport=httpx.MockTransport(answer), **kw))
    return box


@pytest.mark.parametrize("address,expected", [
    ("/js/jquery-1.12.4.min.js", ("jquery", "1.12.4")),
    ("/js/jquery-1.12.4.slim.min.js?v=3", ("jquery", "1.12.4")),
    ("https://cdn.test/npm/lodash@4.17.11/lodash.min.js", ("lodash", "4.17.11")),
    ("https://cdn.test/npm/vue@2.6.10", ("vue", "2.6.10")),
    ("https://cdn.test/ajax/libs/moment.js/2.18.1/moment.min.js", ("moment", "2.18.1")),
    ("/bootstrap/3.3.7/js/bootstrap.min.js", ("bootstrap", "3.3.7")),
    ("/jquery-ui-1.12.1.min.js", ("jquery-ui", "1.12.1")),
    ("/js/jquery-3.0.0-beta1.js", ("jquery", "3.0.0-beta1")),
    ("/js/app-1.2.3.js", None), ("/jquery.js", None), ("/js/myjquery-1.12.4.js", None),
])
def test_version_in_an_address(address, expected) -> None:
    assert vc.components_in_address(address) == ({expected} if expected else set())


@pytest.mark.parametrize("banner,expected", [
    ("/*! jQuery v1.12.4 | (c) jQuery Foundation */", ("jquery", "1.12.4")),
    ("/*!\n * Bootstrap v3.3.7 (http://getbootstrap.com)\n */", ("bootstrap", "3.3.7")),
    ("/*! jQuery UI - v1.12.1 - 2016-09-14 */", ("jquery-ui", "1.12.1")),
    ("/**\n * @license\n * Lodash 4.17.11 \n */", ("lodash", "4.17.11")),
    ("/*! @license DOMPurify 2.0.7 | (c) Cure53 */", ("dompurify", "2.0.7")),
    ("/*!\n * Vue.js v2.6.10\n */", ("vue", "2.6.10")),
    ("/*\n AngularJS v1.5.0\n*/", ("angular", "1.5.0")),
    ("/*! my-plugin v1.0 needs jQuery 1.7.0 */", None),
    ("var x = 'jQuery v1.12.4'", None),
])
def test_version_in_a_banner(banner, expected) -> None:
    found = vc.components_in("https://app.test/a.js", "application/javascript", banner)
    assert found == ({expected} if expected else set())


def run(plugin, *entries):
    store = _Store()

    async def go():
        for entry in entries:
            entry.host = "app.test"
            await plugin.on_entry(entry, store)
    asyncio.run(go())
    return store.findings


def test_listed_version_is_reported_once_and_not_as_proven(database) -> None:
    page = _entry('<script src="/js/jquery-1.12.4.min.js"></script><script src="/js/vue-3.4.0.js"></script>')
    script = _entry("/*! jQuery v1.12.4 */", "text/javascript", "/js/jquery-1.12.4.min.js")
    findings = run(vc.VulnerableComponentsPlugin(), page, script, page)
    assert len(findings) == 1
    finding = findings[0][1]
    assert finding["title"] == "jquery 1.12.4 Has Published Vulnerabilities (1)"
    assert finding["confirmed"] is False and finding["severity"] == "low"
    assert "CVE-2019-11358: XSS in jQuery (fixed in: 3.4.0)" in finding["evidence"]
    assert "was not tested" in finding["evidence"]
    assert len(database["asked"]) == 2


def test_only_name_and_version_leave_the_machine(database) -> None:
    run(vc.VulnerableComponentsPlugin(), _entry('<script src="https://app.test/secret/jquery-1.12.4.js?u=bob"></script>'))
    assert database["asked"] == [{"package": {"name": "jquery", "ecosystem": "npm"}, "version": "1.12.4"}]


def test_fixed_version_and_scanner_traffic_are_silent(database) -> None:
    plugin = vc.VulnerableComponentsPlugin()
    assert run(plugin, _entry('<script src="/jquery-3.7.1.min.js"></script>')) == []
    assert run(plugin, _entry('<script src="/jquery-1.12.4.js"></script>', source="agent")) == []
    assert run(plugin, _entry('{"src": "/jquery-1.12.4.js"}', "application/json", "/api")) == []


def test_database_that_is_down_is_not_a_clean_result(database, monkeypatch) -> None:
    plugin, page = vc.VulnerableComponentsPlugin(), _entry('<script src="/jquery-1.12.4.js"></script>')
    database["down"] = True
    assert run(plugin, page, page) == [] and len(database["asked"]) == 1   # not once per page
    database["down"] = False
    monkeypatch.setattr(vc.time, "monotonic", lambda: 1e9)
    assert len(run(plugin, page)) == 1


def test_off_until_the_operator_turns_it_on() -> None:
    assert vc.VulnerableComponentsPlugin.enabled is False
    assert "osv.dev" in vc.VulnerableComponentsPlugin.description
