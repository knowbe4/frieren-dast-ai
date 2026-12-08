"""
Baseline attribution for DETERMINISTIC confirmations (``bypass_validation=True``).

A finding that skips the red-team validator is confirmed by code alone, so its
evidence must be attributable to OUR payload. A marker the UNMODIFIED request
already returns (a database error caused by another parameter, a page that
legitimately shows ``/etc/passwd`` content, the word "os" inside "posts") says
nothing about the payload — confirming on it is a false positive no validator
will ever review.

Three detectors had this hole; each one is proven here against a transport that
returns the same body for the clean value and for every payload:

* ``SqliAgent._probe_error_based``  — SQL error signature present on the baseline
* ``FileReadAgent._probe_param``    — file-content marker present on the baseline
* ``SstiAgent._introspection_probe`` — broad detector regex matching ordinary pages

Every fix must keep the true positives: a NEW marker, a baseline that is itself
an exploiting request, and a baseline that could not be fetched (where the
detector is specific enough that the historical behaviour is kept).
"""

from __future__ import annotations

import re
from datetime import timedelta
from typing import List, Optional
from unittest.mock import MagicMock
from urllib.parse import parse_qs, unquote, urlparse

import pytest

from dast.agents import ssti_agent as ssti_mod
from dast.agents.file_read_agent import FileReadAgent
from dast.agents.sqli_agent import SqliAgent
from dast.agents.ssti_agent import SstiAgent
from dast.scanners.active_checks import CheckTarget


def _resp(status=200, text=""):
    m = MagicMock()
    m.status_code = status
    m.text = text
    m.content = text.encode()
    m.headers = {"content-type": "text/html"}
    m.elapsed = timedelta(seconds=0.0)
    return m


def _target(url, params, method="GET", body=None):
    return CheckTarget(
        method=method, url=url, headers={"content-type": "text/html"}, body=body, params=params,
    )


@pytest.fixture(autouse=True)
def _no_mutation(monkeypatch):
    async def _none(*a, **k):
        return None

    for module in ("dast.agents.sqli_agent", "dast.agents.file_read_agent"):
        monkeypatch.setattr(module + ".next_payload", _none)


class _Transport:
    """Scripted transport for a query-string parameter. A request that still carries
    the ORIGINAL value is the baseline; anything else is a payload probe. The
    decision is made on the decoded URL, never on the transport's ``payload``
    kwarg — some callers forward it, some do not, and the baseline is sent with
    the clean value through the very same injector."""

    def __init__(self, param: str, original_value: str, baseline: Optional[str], probe, status: int = 200):
        self.param = param
        self.original_value = original_value
        self.baseline = baseline
        self.probe = probe
        self.status = status
        self.urls: List[str] = []

    def _injected_value(self, url: str) -> Optional[str]:
        values = parse_qs(urlparse(url).query, keep_blank_values=True).get(self.param)
        return values[0] if values else None

    async def __call__(self, client, method, url, headers, body, payload=None, **kwargs):
        self.urls.append(url)
        value = self._injected_value(url)
        if value == self.original_value:
            if self.baseline is None:
                return None
            return _resp(self.status, self.baseline)
        text = self.probe(value, url, body) if callable(self.probe) else self.probe
        if text is None:
            return None
        return _resp(self.status, text)

    def clean_value_sends(self) -> List[str]:
        return [u for u in self.urls if self._injected_value(u) == self.original_value]


# ═══════════════════════════════════════════════════════════ SQLi error-based ══

_SQLI_URL = "https://app.test/list?sort=bogus_col&id=1"
_ID_PARAM = [{"name": "id", "location": "query", "value": "1"}]
_FOREIGN_ERROR_HEAD = (
    "You have an error in your SQL syntax; check the manual that corresponds to "
    "your MySQL server version for the right syntax to use near "
)
# Error produced by ANOTHER parameter (sort=bogus_col) — identical for every `id`.
_FOREIGN_SQL_ERROR = _FOREIGN_ERROR_HEAD + "'bogus_col' at line 1"
_CLEAN = '{"ok": true}'


def _foreign_only(value: str, url=None, body=None) -> str:
    """`id` is NOT injectable; the query fails on another parameter for every value."""
    return _FOREIGN_SQL_ERROR


def _syntax_only(value: str, url=None, body=None) -> Optional[str]:
    """`id` IS injectable (string context): an unbalanced quote breaks the syntax and
    the database quotes the statement tail; a balanced value is a clean page."""
    if value.count("'") % 2 == 1:
        return _FOREIGN_ERROR_HEAD + f"'{value}' at line 1"
    return _CLEAN


def _foreign_plus_syntax(value: str, url=None, body=None) -> str:
    """Injectable, but the query ALSO fails on another parameter for every value."""
    if value.count("'") % 2 == 1:
        return _FOREIGN_ERROR_HEAD + f"'{value}' at line 1"
    return _FOREIGN_SQL_ERROR


@pytest.mark.asyncio
async def test_sqli_error_already_on_baseline_is_not_attributed_to_param(monkeypatch):
    """REGRESSION (false positive): the baseline already carries a SQL error caused by
    a different parameter. `id` is not injectable, yet every payload response shows
    the error — that must not confirm `id`."""
    transport = _Transport("id", "1", _FOREIGN_SQL_ERROR, _foreign_only, status=500)
    monkeypatch.setattr("dast.agents.sqli_agent._send", transport)

    findings = await SqliAgent().run(_target(_SQLI_URL, _ID_PARAM), MagicMock())

    assert findings == [], [f.title for f in findings]


@pytest.mark.asyncio
async def test_sqli_error_new_on_probe_is_confirmed(monkeypatch):
    """Baseline is clean, the payload raises a database error — the historical
    confirmation must be unchanged (deterministic, bypass_validation)."""
    transport = _Transport("id", "1", _CLEAN, _syntax_only, status=500)
    monkeypatch.setattr("dast.agents.sqli_agent._send", transport)

    findings = await SqliAgent().run(_target("https://app.test/item?id=1", _ID_PARAM), MagicMock())

    assert len(findings) == 1
    assert findings[0].attack_type == "sqli"
    assert findings[0].title == "SQL Injection (Error-Based)"
    assert findings[0].bypass_validation is True


@pytest.mark.asyncio
async def test_sqli_captured_exploiting_request_confirmed_by_escape_control(monkeypatch):
    """A request captured from history may ALREADY break the query (someone typed a
    quote in the browser). The baseline then errors too, so a lone error proves
    nothing — but the ESCAPED twin of the payload repairs the syntax: the error
    depends on the payload's quoting, which is the injection proof."""
    params = [{"name": "id", "location": "query", "value": "1'"}]
    transport = _Transport("id", "1'", _syntax_only("1'"), _syntax_only, status=500)
    monkeypatch.setattr("dast.agents.sqli_agent._send", transport)

    findings = await SqliAgent().run(_target("https://app.test/item?id=1%27", params), MagicMock())

    assert len(findings) == 1
    assert findings[0].title == "SQL Injection (Error-Based)"
    # The control was actually sent: the escaped twin (balanced quotes) was clean.
    escaped_sends = [u for u in transport.urls if unquote(unquote(urlparse(u).query).replace("id=", "")) == "''"]
    assert escaped_sends, transport.urls


@pytest.mark.asyncio
async def test_sqli_persistent_foreign_error_masks_error_based_only(monkeypatch):
    """Documented trade-off: when the baseline errors for a foreign reason, an
    injectable parameter is NOT confirmed by error-based (the error is not
    attributable), but the blind detectors — differential by construction — still
    run for the parameter."""
    probed = {"boolean": 0, "time": 0}

    async def _bool(self, target, client, param):
        probed["boolean"] += 1
        return None

    async def _time(self, target, client, param, threshold, tech_context=None):
        probed["time"] += 1
        return None

    transport = _Transport("id", "1", _FOREIGN_SQL_ERROR, _foreign_plus_syntax, status=500)
    monkeypatch.setattr("dast.agents.sqli_agent._send", transport)
    monkeypatch.setattr(SqliAgent, "_probe_boolean_based", _bool)
    monkeypatch.setattr(SqliAgent, "_probe_time_based", _time)

    findings = await SqliAgent().run(_target(_SQLI_URL, _ID_PARAM), MagicMock())

    assert findings == [], [f.title for f in findings]
    assert probed == {"boolean": 1, "time": 1}


@pytest.mark.asyncio
async def test_sqli_baseline_unavailable_keeps_specific_detector_behaviour(monkeypatch):
    """The SQL signatures are specific; when the baseline cannot be fetched there is no
    evidence of a pre-existing error, so the historical confirmation is kept."""
    transport = _Transport("id", "1", None, _syntax_only, status=500)
    monkeypatch.setattr("dast.agents.sqli_agent._send", transport)

    findings = await SqliAgent().run(_target("https://app.test/item?id=1", _ID_PARAM), MagicMock())

    assert len(findings) == 1
    assert findings[0].title == "SQL Injection (Error-Based)"


@pytest.mark.asyncio
async def test_sqli_baseline_request_is_sent_once_per_parameter(monkeypatch):
    transport = _Transport("id", "1", _FOREIGN_SQL_ERROR, _foreign_only, status=500)
    monkeypatch.setattr("dast.agents.sqli_agent._send", transport)

    await SqliAgent().run(_target(_SQLI_URL, _ID_PARAM), MagicMock())

    # The original request is replayed for the error-based AND the boolean probe
    # (two detectors, each with its own anchor) — never once per payload.
    assert 1 <= len(transport.clean_value_sends()) <= 2, transport.urls


# ════════════════════════════════════════════════════════ LFI file-content ══

_LFI_URL = "https://app.test/view?file=report.pdf"
_FILE_PARAM = [{"name": "file", "location": "query", "value": "report.pdf"}]
_PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/bin/sh"


@pytest.mark.asyncio
async def test_lfi_marker_already_on_baseline_is_not_confirmed(monkeypatch):
    """REGRESSION (false positive): the page shows passwd content for ANY value (an
    admin file viewer, a docs page). No traversal is needed to see the marker."""
    transport = _Transport("file", "report.pdf", _PASSWD, _PASSWD)
    monkeypatch.setattr("dast.agents.file_read_agent._send", transport)

    findings = await FileReadAgent().run(_target(_LFI_URL, _FILE_PARAM), MagicMock())

    assert findings == [], [f.title for f in findings]


@pytest.mark.asyncio
async def test_lfi_baseline_is_only_requested_when_a_probe_matches(monkeypatch):
    """Clean parameters must not pay for the baseline: it is fetched lazily, once,
    only after a payload response actually contains a file marker."""
    transport = _Transport("file", "report.pdf", "normal file content", _PASSWD)
    monkeypatch.setattr(
        "dast.agents.file_read_agent.get_filtered_payloads",
        lambda *a, **k: ["../../../../etc/passwd", "/etc/passwd"],
    )
    monkeypatch.setattr("dast.agents.file_read_agent._send", transport)

    findings = await FileReadAgent().run(_target(_LFI_URL, _FILE_PARAM), MagicMock())

    assert len(findings) == 1
    assert len(transport.clean_value_sends()) == 1, transport.urls


@pytest.mark.asyncio
async def test_lfi_new_marker_family_on_probe_is_confirmed(monkeypatch):
    """The baseline shows one INI-style marker, the payload returns passwd content: a
    marker the baseline does NOT contain is attributable to the payload."""
    transport = _Transport("file", "report.pdf", "[fonts]\nArial.ttf", _PASSWD)
    monkeypatch.setattr("dast.agents.file_read_agent._send", transport)

    findings = await FileReadAgent().run(_target(_LFI_URL, _FILE_PARAM), MagicMock())

    assert len(findings) == 1
    assert findings[0].attack_type == "lfi"
    assert "root:x:0:0" in findings[0].raw_response_snippet


@pytest.mark.asyncio
async def test_lfi_captured_traversal_request_is_confirmed_from_baseline(monkeypatch):
    """A request captured from history may ALREADY be an exploiting request. The clean
    value is itself a traversal and its response shows file content: that is a local
    file read proven by the baseline, not a false positive."""
    url = "https://app.test/view?file=..%2F..%2F..%2Fetc%2Fpasswd"
    params = [{"name": "file", "location": "query", "value": "../../../etc/passwd"}]
    transport = _Transport("file", "../../../etc/passwd", _PASSWD, _PASSWD)
    monkeypatch.setattr("dast.agents.file_read_agent._send", transport)

    findings = await FileReadAgent().run(_target(url, params), MagicMock())

    assert len(findings) == 1
    assert findings[0].attack_type == "lfi"


@pytest.mark.asyncio
async def test_lfi_clean_baseline_still_confirmed(monkeypatch):
    """Historical true positive: clean baseline, traversal payload returns the file."""
    transport = _Transport("file", "report.pdf", "normal file content", _PASSWD)
    monkeypatch.setattr("dast.agents.file_read_agent._send", transport)

    findings = await FileReadAgent().run(_target(_LFI_URL, _FILE_PARAM), MagicMock())

    assert len(findings) == 1
    assert findings[0].bypass_validation is True


# ═══════════════════════════════════════ SSTI introspection detectors ══

_SSTI_URL = "https://app.test/render?name=alice"
_NAME_PARAM = [{"name": "name", "location": "query", "value": "alice"}]
# An ordinary page. Contains "os" (th-OS-e, p-OS-ts), "Windows", "Linux" and a
# version string — nothing a template evaluated, yet it matches three detectors.
_ORDINARY_PAGE = (
    "<html><body>Welcome to those posts. Works on Windows and Linux. "
    "<script src=\"/app.js?v=2.1.0\"></script></body></html>"
)

_JINJA2_GLOBALS_PROBE = {
    "payload": "{{cycler.__init__.__globals__.keys()|list}}",
    "engine": "jinja2",
    "detect": re.compile(r"\b(os|sys|builtins|subprocess|_thread)\b", re.I),
}


@pytest.fixture
def _only_globals_probe(monkeypatch):
    """Limit the introspection phase to the jinja2 globals probe so each test is
    about attribution, not about which of the seven probes fires first."""
    monkeypatch.setattr(ssti_mod, "get_payloads", lambda category, group: [])
    monkeypatch.setattr(ssti_mod, "_INTROSPECTION_PROBES", [_JINJA2_GLOBALS_PROBE])


@pytest.mark.asyncio
async def test_ssti_introspection_marker_already_on_baseline_is_not_confirmed(monkeypatch, _only_globals_probe):
    """REGRESSION (critical false positive): the application does not evaluate anything
    and does not even echo the value — the page merely contains ordinary words."""
    transport = _Transport("name", "alice", _ORDINARY_PAGE, _ORDINARY_PAGE)
    monkeypatch.setattr(ssti_mod, "_send", transport)

    findings = await SstiAgent().run(_target(_SSTI_URL, _NAME_PARAM), MagicMock())

    assert findings == [], [f.title for f in findings]


@pytest.mark.asyncio
async def test_ssti_introspection_marker_new_on_probe_is_confirmed(monkeypatch, _only_globals_probe):
    """The clean page has none of it; the payload makes the template list its globals —
    a marker ABSENT from the baseline is the introspection proof."""
    real_output = "<html><body>['app', 'builtins', 'os', 'sys', '_thread']</body></html>"
    transport = _Transport("name", "alice", "<html><body>Hello alice</body></html>", real_output)
    monkeypatch.setattr(ssti_mod, "_send", transport)

    findings = await SstiAgent().run(_target(_SSTI_URL, _NAME_PARAM), MagicMock())

    assert len(findings) == 1
    assert findings[0].title == "Server-Side Template Injection — jinja2 introspection"
    assert findings[0].bypass_validation is True


@pytest.mark.asyncio
async def test_ssti_introspection_baseline_unavailable_is_not_confirmed(monkeypatch, _only_globals_probe):
    """The introspection regexes are deliberately broad, so the differential IS the
    evidence: without a baseline there is nothing to compare and no critical finding."""
    transport = _Transport("name", "alice", None, _ORDINARY_PAGE)
    monkeypatch.setattr(ssti_mod, "_send", transport)

    findings = await SstiAgent().run(_target(_SSTI_URL, _NAME_PARAM), MagicMock())

    assert findings == [], [f.title for f in findings]


@pytest.mark.asyncio
async def test_ssti_introspection_baseline_fetched_once_per_parameter(monkeypatch, _only_globals_probe):
    transport = _Transport("name", "alice", "<html><body>Hello alice</body></html>", _ORDINARY_PAGE)
    monkeypatch.setattr(ssti_mod, "_send", transport)

    await SstiAgent().run(_target(_SSTI_URL, _NAME_PARAM), MagicMock())

    assert len(transport.clean_value_sends()) == 1, transport.urls


def test_introspection_detectors_need_whole_words_and_bounded_versions():
    """Defence in depth behind the differential: no detector may match inside an
    ordinary word or a longer number, so a dynamic page cannot manufacture it."""
    text = "those posts close system composed runtime 12.2.1 2.1.0.5 windows11"
    for probe in ssti_mod._INTROSPECTION_PROBES:
        assert probe["detect"].search(text) is None, (probe["engine"], probe["detect"].pattern, text)

    # …while every detector still matches a real introspection output.
    real_outputs = [
        "['app', 'builtins', 'os', 'sys', '_thread']",
        "<class 'str'>",
        # The resolved object rendered (PHP's string-conversion error) — the bare
        # class name is in the payload itself, so an echo must not count.
        "Object of class Twig_Extension_Core could not be converted to string",
        "2.3.32",
        "class java.lang.Runtime",
        "Linux",
        "java.lang.Runtime",
    ]
    for probe, output in zip(ssti_mod._INTROSPECTION_PROBES, real_outputs):
        assert probe["detect"].search(output), (probe["engine"], probe["detect"].pattern, output)
