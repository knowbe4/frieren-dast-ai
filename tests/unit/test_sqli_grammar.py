"""Blind SQL injection that shows no true/false difference, only valid/invalid SQL.

The fake app runs a real SQLite query, so valid and invalid SQL are decided by a real engine."""

from __future__ import annotations

import re
import sqlite3
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlparse

import pytest

from dast.agents.sqli_agent import SqliAgent
from dast.scanners.active_checks import CheckTarget

URL = "https://shop.test/download?album=2"
PARAM = {"name": "album", "location": "query", "value": "2"}


def _target(method="GET"):
    return CheckTarget(method=method, url=URL, headers={}, body=None, params=[PARAM])


def _app(answer, sent=None):
    async def send(_client, method, url, headers, body, payload=None, timeout=None):
        value = parse_qs(urlparse(url).query, keep_blank_values=True)["album"][0]
        if sent is not None:
            sent.append(value)
        status, text = answer(value)
        return SimpleNamespace(
            status_code=status, text=text, content=text.encode(), headers={}, elapsed=timedelta(0),
            request=SimpleNamespace(method=method, url=url, headers={}, content=b""))
    return patch("dast.agents.sqli_agent._send", side_effect=send)


def _sqlite(where):
    db = sqlite3.connect(":memory:")
    db.executescript("create table albums(id integer, name text); insert into albums values (1,'a'),(2,'b');")

    def answer(value):
        try:
            db.execute("select * from albums where " + where.replace("$", value)).fetchall()
        except (sqlite3.Error, sqlite3.Warning):
            return 404, "404"
        return 403, "unauthorized"  # the row found or not, the access check answers the same
    return answer


async def _probe(answer, method="GET", sent=None):
    with _app(answer, sent):
        return await SqliAgent()._probe_grammar(_target(method), MagicMock(), PARAM)


@pytest.mark.asyncio
@pytest.mark.parametrize("where", ["$", "id = $", "name = '$'", "id in ($)"])
async def test_valid_and_invalid_sql_prove_the_injection(where):
    finding = await _probe(_sqlite(where))
    assert finding is not None and finding.confirmed and finding.cwe == "CWE-89"
    assert "HTTP 403 on valid vs HTTP 404 on invalid" in finding.evidence


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [
    lambda v: (403, "unauthorized"),                                             # parameterised query
    lambda v: (200, "ok") if v.isdigit() else (404, "404"),                      # integer route
    lambda v: (403, "denied") if "coalesce(" in v else (200, "ok"),              # filter on the name
    lambda v: (200, "ok") if v.count("(") == v.count(")") else (400, "bad"),     # counts parentheses
    lambda v: (200, "ok") if re.fullmatch(r"[\w ()=,']+", v) else (400, "bad"),  # allowed characters
], ids=["parameterised", "integer", "name-filter", "balance", "charset"])
async def test_other_reasons_for_a_difference_are_not_reported(answer):
    assert await _probe(answer) is None


@pytest.mark.asyncio
async def test_unstable_answers_are_not_reported():
    turn = iter(range(1000))
    assert await _probe(lambda _v: (403, "unauthorized") if next(turn) % 2 == 0 else (404, "404")) is None


@pytest.mark.asyncio
async def test_a_write_never_replaces_the_record_id():
    sent = []
    await _probe(lambda _v: (403, "unauthorized"), method="DELETE", sent=sent)
    assert sent and all(v.startswith("2") for v in sent)
