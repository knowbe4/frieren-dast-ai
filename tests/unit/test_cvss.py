"""CVSS 3.1 base score and where it appears (dast/report/cvss.py)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from dast.report.cvss import _CLASS_METRICS, base_score, cvss_for, rating
from dast.report.pentest_report import build_pentest_report
from dast.report.sarif import build_sarif
from dast.tools.findings_tools import flatten_findings


@pytest.mark.parametrize("cve,metrics,score", [
    # FIRST, "CVSS v3.1 Examples"
    ("CVE-2013-1937", "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVE-2013-0375", "AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4),
    ("CVE-2014-3566", "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1),
    ("CVE-2012-1516", "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9),
    ("CVE-2009-0783", "AV:L/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:L", 4.2),
    ("CVE-2012-0384", "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8),
    ("CVE-2015-1098", "AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.8),
    ("CVE-2014-0160", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ("CVE-2014-6271", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVE-2008-1447", "AV:N/AC:H/PR:N/UI:N/S:C/C:N/I:H/A:N", 6.8),
    ("CVE-2014-2005", "AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 6.8),
    ("CVE-2010-0467", "AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N", 5.8),
    ("CVE-2014-9253", "AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4),
    ("CVE-2011-1265", "AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.8),
    ("CVE-2013-6014", "AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:H", 9.3),
    ("no impact", "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
])
def test_published_scores(cve, metrics, score):
    assert base_score("CVSS:3.1/" + metrics) == score


@pytest.mark.parametrize("text", ["", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "AV:N", None])
def test_anything_but_a_full_vector_is_refused(text):
    with pytest.raises(ValueError):
        base_score(text)


def test_rating_bounds():
    assert [rating(s) for s in (0.0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10.0)] == \
        ["none", "low", "low", "medium", "medium", "high", "high", "critical", "critical"]


def test_every_class_has_a_valid_vector_and_a_known_name():
    import dast.agents  # noqa: F401
    from dast.ai.coordinator import Coordinator
    assert set(_CLASS_METRICS) - set(Coordinator._registry) <= {"crlf"}
    for attack_type in _CLASS_METRICS:
        assert cvss_for(_finding(attack_type=attack_type))["score"] > 0


def _finding(**kw):
    return {"title": "T", "attack_type": "sqli", "severity": "high", "evidence": "e", "confirmed": True,
            "validated_by": ["error_pattern"], **kw}


@pytest.mark.parametrize("change", [
    {"validated_by": "copilot", "source": "copilot"},  # anchored, not proven
    {"confirmed": False, "needs_review": True},
    {"attack_type": "business_logic"},                 # impact depends on the feature
    {"attack_type": "passive"},
])
def test_no_score_without_proof_or_a_defined_class(change):
    assert cvss_for(_finding()) is not None
    assert cvss_for(_finding(**change)) is None


def test_privileges_follow_the_request():
    assert "/PR:N/" in cvss_for(_finding(raw_request="GET /?id=1 HTTP/1.1\r\nHost: a\r\n\r\nCookie: in-body"))["vector"]
    assert "/PR:L/" in cvss_for(_finding(raw_request="GET / HTTP/1.1\r\nCookie: sid=1\r\n\r\n"))["vector"]
    assert "/PR:L/" in cvss_for(_finding(), {"Authorization": "Bearer x"})["vector"]
    # the flaw itself is that a login is not needed
    assert "/PR:N/" in cvss_for(_finding(attack_type="auth_bypass"), {"Cookie": "sid=1"})["vector"]


def _entry(*findings):
    return SimpleNamespace(url="http://a.test/x", method="GET", request_headers={}, findings=list(findings))


def test_sarif_uses_the_score_and_keeps_the_table_without_one():
    weak = _finding(confirmed=False, needs_review=True, severity="low")
    run = build_sarif([_entry(weak), _entry(_finding())])["runs"][0]
    (rule,) = run["tool"]["driver"]["rules"]
    assert rule["properties"]["security-severity"] == "7.5"  # highest of its results
    assert [r["properties"].get("cvss_score") for r in run["results"]] == [None, 7.5]
    (rule,) = build_sarif([_entry(weak)])["runs"][0]["tool"]["driver"]["rules"]
    assert rule["properties"]["security-severity"] == "2.5"


def test_report_shows_the_score_only_when_there_is_one():
    entry = {"id": "1", "url": "http://a.test/x", "method": "GET", "host": "a.test", "request_headers": {},
             "findings": [_finding(), _finding(title="U", validated_by="copilot", source="copilot")]}
    rows = flatten_findings([entry], include_poc=True)
    assert [bool(r.get("cvss")) for r in rows] == [True, False]
    text = build_pentest_report(rows)
    assert text.count("**CVSS 3.1:**") == 1
    assert "7.5 (high) `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`" in text
