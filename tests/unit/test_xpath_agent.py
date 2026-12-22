"""XPath injection agent against applications that evaluate the query they build."""

import asyncio
import html
import shutil
import sqlite3
import subprocess
from unittest.mock import patch

import pytest

from dast.agents.xpath_agent import XpathAgent
from dast.scanners.active_checks import CheckTarget
from tests.unit.query_injection_lab import PEOPLE_XML, XpathError, sender, xpath_people

QUERIES = {
    "single quotes": "//person[name='{}']/full",
    "double quotes": '//person[name="{}"]/full',
    "contains": "//person[contains(name,'{}')]/full",
    "contains double": '//person[contains(name,"{}")]/full',
    "sign-in": "//person[name='{}' and pin='0']/full",
}


def people(query: str, *, show_error=True, allow=None, answer="page"):
    def app(fields):
        value = fields.get("who", "")
        if allow and not value.isalnum():
            return 200, "<p>Invalid name</p>"
        try:
            found = xpath_people(query.format(value))
        except XpathError:
            if show_error:
                return 200, "Warning: SimpleXMLElement::xpath(): Invalid expression"
            found = []
        if answer == "sign-in":
            return (302, "") if found else (200, "Wrong user or password")
        return 200, f"<h1>{html.escape(value)}</h1>" + ("".join(f"<li>{n}</li>" for n in found) or "No results")
    return app


def scan(app, value="alice", method="GET", others=(), log=None):
    pairs = [("who", value), *others]
    encoded = "&".join(f"{k}={v}" for k, v in pairs)
    get = method == "GET"
    target = CheckTarget(
        method=method, url="http://t.example/people" + (f"?{encoded}" if get else ""),
        headers={"content-type": "application/x-www-form-urlencoded"}, body=None if get else encoded,
        params=[{"name": k, "location": "query" if get else "body", "value": v} for k, v in pairs])
    with patch("dast.agents.logic_oracle._send", new=sender(app, log)):
        return asyncio.run(XpathAgent().run(target, None))


@pytest.mark.parametrize("place", QUERIES)
def test_syntax_error_is_proof(place) -> None:
    found = scan(people(QUERIES[place]))
    assert len(found) == 1 and found[0].proof_step == "syntax error"
    assert (found[0].attack_type, found[0].cwe, found[0].proof_level) == ("xpath", "CWE-643", 3)


@pytest.mark.parametrize("place", QUERIES)
@pytest.mark.parametrize("value", ["alice", "nosuchuser"])
def test_silent_query_is_proven_by_its_logic(place, value) -> None:
    """A hidden error looks like 'no results', so only the two likely places are tried
    (single quotes, alone and inside a function): the known limit of the cheap path."""
    found = scan(people(QUERIES[place], show_error=False), value=value)
    if '"' in QUERIES[place]:
        assert found == []
        return
    assert len(found) == 1 and found[0].proof_step == "query logic"
    assert "Bob Stone" in found[0].probe_response


def test_other_places_are_tried_when_a_syntax_error_changes_the_page() -> None:
    def app(fields):
        try:
            return 200, " ".join(xpath_people(QUERIES["double quotes"].format(fields["who"]))) or "No results"
        except XpathError:
            return 200, "Something went wrong"
    assert len(scan(app)) == 1


def test_sign_in_form_and_numeric_value() -> None:
    form = people(QUERIES["sign-in"], show_error=False, answer="sign-in")
    found = scan(form, method="POST", others=[("password", "x")])
    assert len(found) == 1 and "HTTP status 302" in found[0].evidence

    def by_id(fields):
        try:
            return 200, "".join(xpath_people(f"//person[@id={fields['who']}]/full")) or "No results"
        except XpathError:
            return 200, "Something went wrong"
    assert len(scan(by_id, value="1")) == 1


def test_write_request_uses_conditions_that_narrow_only() -> None:
    log: list = []
    app = people(QUERIES["single quotes"], show_error=False)
    found = scan(app, method="POST", others=[("title", "chief")], log=log)
    assert len(found) == 1 and " and count" in found[0].payload
    assert not any("+or+" in line or "%20or%20" in line for line in log)


def _sql(fields):
    db = sqlite3.connect(":memory:")
    db.execute("create table people (name, full)")
    db.executemany("insert into people values (?, ?)", [("alice", "Alice Moore"), ("bob", "Bob Stone")])
    try:
        rows = db.execute(f"select full from people where name='{fields['who']}'").fetchall()
    except sqlite3.Error:
        return 200, "Something went wrong"
    return 200, " ".join(r[0] for r in rows) or "No results"


@pytest.mark.parametrize("app", [
    people(QUERIES["single quotes"], allow=True),
    _sql,
    lambda f: (200, f"You searched {f['who']}"),
    lambda f: (200, "yes" if "count(/*)=1" in f["who"] else "no"),
    lambda f: (200, "yes" if "not(" in f["who"] else "no"),
    lambda f: (403, "blocked") if "'" in f["who"] else (200, "ok"),
], ids=["allow-list", "sql", "echo", "keyword", "not", "waf"])
@pytest.mark.parametrize("value", ["alice", "7", ""])
def test_fixed_and_look_alike_applications_are_clean(app, value) -> None:
    assert scan(app, value=value) == []


def test_cost_when_the_value_is_handled_as_text() -> None:
    log: list = []
    scan(lambda f: (200, "No results"), log=log)
    assert len(log) == 6


@pytest.mark.skipif(not shutil.which("xmllint"), reason="xmllint is not installed")
@pytest.mark.parametrize("place", QUERIES)
@pytest.mark.parametrize("broad", [True, False])
def test_probes_mean_the_same_to_a_real_xpath_engine(place, broad, tmp_path) -> None:
    """libxml2 as referee: one probe set must sort into two true and two false answers."""
    document = tmp_path / "people.xml"
    document.write_text(PEOPLE_XML)

    def matches(payload: str) -> "bool | None":
        query = QUERIES[place].format(payload).removesuffix("/full")
        done = subprocess.run(["xmllint", "--xpath", f"count({query})", str(document)],
                              capture_output=True, text=True, timeout=20)
        return None if done.returncode else float(done.stdout) > 0
    answers = [[matches(p) for p in (probe.true_a, probe.false_a, probe.true_b, probe.false_b)]
               for probe in XpathAgent().probes("alice", broad)]
    # "and" cannot be true in the sign-in query without the right pin.
    assert ([True, False, True, False] in answers) is (broad or place != "sign-in")
