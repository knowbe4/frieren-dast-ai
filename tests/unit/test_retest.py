"""Retest verdicts: proven again, proven fixed, or honestly inconclusive.

The first half drives the REAL sqli agent against a local server that has a vulnerable
and a patched version of the same route. The second half pins the decision table with
a scripted oracle.
"""

import asyncio
import html
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from dast.ai.agent_base import AgentFinding, AgentObservation
from dast.ai.coordinator import AgentRun, ScanOutcome
from dast.proxy.api.findings_routes import make_router
from dast.proxy.session_store import ProxyEntry
from dast.scanners import active_checks
from dast.triage import retest as retest_mod

_MYSQL_ERROR = ("You have an error in your SQL syntax; check the manual that corresponds to "
                "your MySQL server version for the right syntax to use near '%s' at line 1")


class _App(BaseHTTPRequestHandler):
    """One search route; ``server.mode`` selects how it behaves."""

    def log_message(self, *_args):
        pass

    def do_GET(self):
        term = parse_qs(urlparse(self.path).query).get("q", [""])[0]
        self.server.hits += 1
        mode = self.server.mode
        status, body = 200, f"<p>Results for {html.escape(term)}</p>"
        if mode == "vulnerable" and term.count("'") % 2:
            status, body = 500, _MYSQL_ERROR % html.escape(term)
        elif mode == "expired":
            status, body = 401, "login required"
        elif mode == "login_page":
            body = "<h1>Welcome back</h1><form><input name=user><input type=password></form>"
        elif mode == "gone":
            status, body = 404, "not found"
        elif mode == "expires_midway" and self.server.hits > 3:
            status, body = 401, "login required"
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def app_server(monkeypatch):
    async def _no_delay(_hostname):
        return 0.0

    # Politeness pacing between probes; irrelevant against a local fixture.
    monkeypatch.setattr(active_checks, "_get_probe_delay", _no_delay)
    server = ThreadingHTTPServer(("127.0.0.1", 0), _App)
    server.mode, server.hits = "vulnerable", 0
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


def _entry(port=1, **finding):
    entry = ProxyEntry(id="e1", method="GET", url=f"http://127.0.0.1:{port}/search?q=shoes",
                       host=f"127.0.0.1:{port}", path="/search",
                       request_headers={"cookie": "sid=x"}, request_body=None)
    entry.response_status = 200
    entry.response_body = b"<p>Results for shoes</p>"
    entry.findings = [{
        "title": "SQL Injection", "severity": "high", "attack_type": "sqli", "parameter": "q",
        "payload": "'", "evidence": "SQL syntax error", "confirmed": True,
        "validated_by": ["error_pattern"], **finding,
    }]
    return entry


def _run(entry):
    return asyncio.run(retest_mod.retest_finding(entry, entry.findings[0], use_llm_validator=False))


# ── the real oracle against a real endpoint ─────────────────────────────────

def test_vulnerable_endpoint_is_still_reproducible(app_server):
    result = _run(_entry(app_server.server_port))
    assert result.verdict == "still_reproducible", result.reason
    assert result.proof["payload"]


def test_patched_endpoint_that_echoes_the_term_is_fixed(app_server):
    """The old check called this reproducible: same status, similar length, payload echoed."""
    app_server.mode = "patched"
    result = _run(_entry(app_server.server_port))
    assert result.verdict == "fixed", result.reason
    assert result.rounds == 2 and result.probes > 0


@pytest.mark.parametrize("mode, expected", [
    ("expired", "session"), ("gone", "not comparable"), ("expires_midway", "")])
def test_lost_access_is_never_fixed(app_server, mode, expected):
    app_server.mode = mode
    result = _run(_entry(app_server.server_port))
    assert result.verdict == "cannot_confirm"
    assert expected in result.reason and result.reason


@pytest.mark.parametrize("captured", [
    b"<p>Results for shoes</p>",
    # Looks like a login wall itself (nav link + form), so the wall check cannot tell.
    b"<a>Login</a><form><input name=q></form><p>Results for shoes</p>",
])
def test_login_page_served_with_200_is_never_fixed(app_server, captured):
    app_server.mode = "login_page"
    entry = _entry(app_server.server_port)
    entry.response_body = captured
    result = _run(entry)
    assert result.verdict == "cannot_confirm"
    assert result.probes == 0


def test_unreachable_target_is_inconclusive(app_server):
    port = app_server.server_port
    app_server.shutdown()
    app_server.server_close()
    result = _run(_entry(port))
    assert result.verdict == "cannot_confirm"


# ── decision table ──────────────────────────────────────────────────────────

def _found(**kw):
    values = dict(title="SQL Injection", severity="high", cwe="CWE-89", attack_type="sqli",
                  evidence="proof", payload="'", parameter="q", url="http://t.test/search",
                  request_method="GET")
    return AgentFinding(**{**values, **kw})


def _outcome(findings=(), raw=None, probes=5, error="", ran=True, **kw):
    runs = [AgentRun("sqli", probes, list(findings if raw is None else raw), error)] if ran else []
    return ScanOutcome(findings=list(findings), agent_runs=runs, **kw)


@pytest.fixture
def oracle(monkeypatch):
    """Script the oracle rounds and keep the control request healthy."""
    box = SimpleNamespace(rounds=[], targets=[])

    async def _send(_client, *_a, **_k):
        return SimpleNamespace(status_code=200, text="<p>Results for shoes</p>", headers={})

    async def _checks(target, **_kw):
        box.targets.append(target)
        return box.rounds.pop(0)

    monkeypatch.setattr(active_checks, "_send", _send)
    monkeypatch.setattr(active_checks, "run_active_checks", _checks)
    return box


def test_only_the_finding_class_and_parameter_are_probed(oracle):
    oracle.rounds = [_outcome([_found()])]
    entry = _entry()
    entry.url += "&page=2"
    assert _run(entry).verdict == "still_reproducible"
    assert oracle.targets[0].only_attack_types == ["sqli"]
    assert [p["name"] for p in oracle.targets[0].params] == ["q"]


def test_technique_labels_do_not_narrow_the_retest(oracle):
    """A Host-header finding names the header that worked; any header still working on
    the endpoint means the flaw is still there, and no request field may be dropped."""
    outcome = ScanOutcome(findings=[_found(attack_type="host_header", parameter="X-Host")],
                          agent_runs=[AgentRun("host_header", 3)])
    oracle.rounds = [outcome]
    entry = _entry(attack_type="host_header", parameter="X-Forwarded-Host")
    entry.url += "&page=2"
    assert _run(entry).verdict == "still_reproducible"
    assert {p["name"] for p in oracle.targets[0].params} >= {"q", "page"}


def test_second_round_can_overturn_a_clean_first_one(oracle):
    oracle.rounds = [_outcome(), _outcome([_found()])]
    result = _run(_entry())
    assert result.verdict == "still_reproducible" and result.rounds == 2


@pytest.mark.parametrize("round_one, reason", [
    (_outcome([_found(needs_review=True)]), "review by hand"),
    (_outcome([], raw=[_found()]), "review by hand"),
    (_outcome([_found(parameter="page")]), "another parameter"),
    (_outcome(blockers=["budget_timeout"]), "budget_timeout"),
    (_outcome(observations=[AgentObservation("sqli", "waf_block", "", "")]), "WAF"),
    (_outcome(observations=[AgentObservation("sqli", "rate_limit", "", "")]), "rate-limited"),
    (_outcome(error="boom"), "boom"),
    (_outcome(probes=0), "no probes"),
    (_outcome(ran=False), "no probes"),
])
def test_doubtful_rounds_are_inconclusive(oracle, round_one, reason):
    oracle.rounds = [round_one]
    result = _run(_entry())
    assert result.verdict == "cannot_confirm"
    assert reason in result.reason


@pytest.mark.parametrize("finding", [
    {"source": "copilot", "validated_by": ["copilot"]},
    {"validated_by": ["sqli_probe"], "source": "copilot"},
    {"validated_by": ["imported"]},
    {"validated_by": ["ai"]},
    {"validated_by": []},
    {"confirmed": False, "needs_review": True, "validated_by": ["unvalidated"]},
    {"validated_by": ["oob_callback"]},
])
def test_clean_run_is_not_a_fix_when_this_oracle_never_proved_it(oracle, finding):
    oracle.rounds = [_outcome(), _outcome()]
    result = _run(_entry(**finding))
    assert result.verdict == "cannot_confirm" and result.reason


def test_class_without_an_oracle_is_inconclusive(oracle):
    result = _run(_entry(attack_type="clickjacking"))
    assert result.verdict == "cannot_confirm"
    assert "no automatic oracle" in result.reason
    assert not oracle.targets


def test_host_slot_is_released_when_the_oracle_fails(monkeypatch):
    async def _boom(*_a, **_k):
        raise RuntimeError("transport down")

    monkeypatch.setattr(active_checks, "_send", _boom)
    for _ in range(3):  # a leaked slot would deadlock the second call
        assert _run(_entry()).verdict == "cannot_confirm"


# ── route ───────────────────────────────────────────────────────────────────

@pytest.fixture
def route(monkeypatch):
    box = SimpleNamespace(result=retest_mod.RetestResult("fixed", "why", status=200, rounds=2),
                          entry=_entry(), in_scope=True)

    async def _fake(_entry_arg, _finding, **_kw):
        return box.result

    monkeypatch.setattr(retest_mod, "retest_finding", _fake)
    store = SimpleNamespace(get_entry=lambda eid: box.entry if eid == "e1" else None,
                            _notify=lambda _e: None)
    ctx = SimpleNamespace(store=store, runner=None, scan_queue=None, scan_queue_state=None,
                          settings=SimpleNamespace(is_in_scope=lambda _u: box.in_scope),
                          import_findings_jobs={})
    app = FastAPI()
    app.include_router(make_router(ctx))
    box.client = TestClient(app)
    return box


def test_route_appends_history_and_preserves_evidence(route):
    finding = route.entry.findings[0]
    original = dict(finding)
    first = route.client.post("/api/findings/e1/0/retest").json()
    route.result = retest_mod.RetestResult("still_reproducible", "again")
    route.client.post("/api/findings/e1/0/retest")

    assert first["verdict"] == "fixed" and first["reason"] == "why"
    assert {k: finding[k] for k in original} == original
    assert [s["verdict"] for s in finding["retest_history"]] == ["fixed", "still_reproducible"]
    assert finding["retest_state"]["verdict"] == "still_reproducible"


def test_history_keeps_a_verdict_recorded_before_it_existed():
    finding = {"retest_state": {"verdict": "fixed", "at": "2026-12-01"}}
    retest_mod.record_retest(finding, {"verdict": "cannot_confirm"})
    assert [s["verdict"] for s in finding["retest_history"]] == ["fixed", "cannot_confirm"]


def test_route_refuses_out_of_scope_and_unknown(route):
    assert route.client.post("/api/findings/e1/7/retest").status_code == 404
    assert route.client.post("/api/findings/nope/0/retest").status_code == 404
    route.in_scope = False
    assert route.client.post("/api/findings/e1/0/retest").status_code == 400
    assert "retest_state" not in route.entry.findings[0]
