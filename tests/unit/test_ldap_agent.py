"""LDAP injection agent against directories that evaluate the filter they receive."""

import asyncio
import html
import itertools
from unittest.mock import patch

import pytest

from dast.agents.ldap_agent import LdapAgent
from dast.scanners.active_checks import CheckTarget
from tests.unit.query_injection_lab import PEOPLE, FilterError, ldap_escape, ldap_match, sender

FILTERS = {"and": "(&(objectClass=person)(uid={}))", "nested": "(&(|(uid={})(cn=nobody))(mail=*))",
           "single": "(uid={})"}


def directory(filter_text: str, *, escape=False, show_error=True, prefix=lambda: ""):
    def app(fields):
        value = fields.get("user", "")
        try:
            found = [e for e in PEOPLE if ldap_match(
                filter_text.format(ldap_escape(value) if escape else value), e)]
        except FilterError as exc:
            return (500, f"javax.naming.directory.InvalidSearchFilterException: {exc}") if show_error \
                else (200, "<p>Something went wrong</p>")
        rows = "".join(f"<li>{e['cn'][0]}</li>" for e in found) or "<p>No results</p>"
        return 200, f"{prefix()}<h1>Results for {html.escape(value)}</h1>{rows}"
    return app


def scan(app, value="alice", method="GET", name="user", others=(), log=None):
    url = f"http://t.example/people?{name}={value}" if method == "GET" else "http://t.example/people"
    body = None if method == "GET" else "&".join([f"{name}={value}", *others])
    location = "query" if method == "GET" else "body"
    params = [{"name": name, "location": location, "value": value}]
    params += [{"name": o.split("=")[0], "location": location, "value": o.split("=")[1]} for o in others]
    headers = {"content-type": "application/x-www-form-urlencoded"}
    target = CheckTarget(method=method, url=url, headers=headers, body=body, params=params)
    with patch("dast.agents.logic_oracle._send", new=sender(app, log)):
        return asyncio.run(LdapAgent().run(target, None))


@pytest.mark.parametrize("shape", FILTERS)
def test_filter_error_is_proof(shape) -> None:
    found = scan(directory(FILTERS[shape]))
    assert len(found) == 1
    assert (found[0].attack_type, found[0].cwe, found[0].proof_level) == ("ldap", "CWE-90", 3)
    assert found[0].proof_step == "syntax error" and "InvalidSearchFilter" in found[0].probe_response


@pytest.mark.parametrize("shape", ["and", "nested"])
@pytest.mark.parametrize("value", ["alice", "nosuchuser"])
def test_silent_directory_is_proven_by_filter_logic(shape, value) -> None:
    found = scan(directory(FILTERS[shape], show_error=False), value=value)
    assert len(found) == 1 and found[0].proof_step == "query logic"
    assert "Alice" in found[0].probe_response and "only in the" in found[0].evidence


@pytest.mark.parametrize("shape", FILTERS)
@pytest.mark.parametrize("value", ["alice", "nosuchuser", ""])
def test_escaped_value_is_clean(shape, value) -> None:
    assert scan(directory(FILTERS[shape], escape=True), value=value) == []


def test_changing_page_does_not_confuse_the_proof() -> None:
    counter = itertools.count()
    noise = lambda: f"<!-- req{next(counter)}x --><input value='tok{next(counter)}en'>"  # noqa: E731
    assert scan(directory(FILTERS["and"], escape=True, prefix=noise)) == []
    assert len(scan(directory(FILTERS["and"], show_error=False, prefix=noise))) == 1


@pytest.mark.parametrize("app", [
    lambda f: (200, f"You searched {f['user']}"),                                    # echo
    lambda f: (403, "blocked") if "*" in f["user"] else (200, "none"),               # filter on *
    lambda f: (200, "blocked" if "*" in f["user"] else "none"),
    lambda f: (200, "bad" if "!" in f["user"] else "none"),
    lambda f: (200, "long" if len(f["user"]) > 24 else "short"),                     # length limit
    lambda f: (200, "x" if "objectClass" in f["user"] else "y"),
    lambda f: (200, "manual: Bad search filter is an error of ldap_search()"),       # words on the page
    lambda f: (500, "boom") if "(" in f["user"] else (200, "ok"),
    lambda f: (200, f"Bad search filter {f['user']}"),
], ids=["echo", "waf", "soft-star", "soft-not", "length", "keyword", "article", "crash", "article-echo"])
def test_look_alikes_are_clean(app) -> None:
    assert scan(app) == []


def test_alternating_backend_is_clean() -> None:
    turn = itertools.count()
    assert scan(lambda f: (200, "alpha" if next(turn) % 2 else "bravo")) == []


def test_write_request_never_gets_a_value_that_matches_everyone() -> None:
    log: list = []
    app = directory(FILTERS["and"], escape=True)
    scan(app, method="POST", others=["title=chief"], log=log)
    assert log and not any("user=%2A" in line or "user=*" in line for line in log)
    log.clear()
    scan(app, method="POST", others=["password=x"], log=log)
    assert any("user=%2A" in line or "user=*" in line for line in log)


def test_cost_on_a_clean_parameter_and_unrelated_parameters_are_left_alone() -> None:
    log: list = []
    scan(directory(FILTERS["and"], escape=True), log=log)
    assert len(log) == 6
    log.clear()
    scan(lambda f: (200, "ok"), name="color", log=log)
    assert log == []


@pytest.mark.parametrize("name,value,chosen", [
    ("uid", "alice", True), ("user_id", "alice", True), ("uid", "", True), ("id", "17", False), ("uid", "17", False)])
def test_chosen_for_a_directory_name_that_looks_like_an_id(name, value, chosen) -> None:
    from dast.ai.coordinator import _select_attack_types_for_params
    target = CheckTarget(method="GET", url="http://t.example/people", headers={}, body=None,
                         params=[{"name": name, "location": "query", "value": value}])
    assert ("ldap" in _select_attack_types_for_params(target, None)) is chosen
