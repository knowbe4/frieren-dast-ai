"""
Unit tests for SqliAgent — error-based and time-based blind SQL injection.

HTTP layer mocked via active_checks._send, following test_idor.py's pattern.
The mutator is patched to return None immediately so tests stay deterministic
and never touch the LLM gateway.
"""

from __future__ import annotations

import re
from datetime import timedelta
from unittest.mock import MagicMock, patch
from urllib.parse import unquote

import pytest

from dast.agents.sqli_agent import SqliAgent, _build_error_re
from dast.scanners.active_checks import CheckTarget


def _target(url="https://api.example.com/search?id=1", method="GET", params=None, body=None):
    return CheckTarget(
        method=method,
        url=url,
        headers={"content-type": "application/json"},
        body=body,
        params=params or [{"name": "id", "location": "query", "value": "1"}],
    )


def _resp(status=200, text="", elapsed=None):
    m = MagicMock()
    m.status_code = status
    m.text = text
    # Time-based detection reads server round-trip via resp.elapsed.total_seconds()
    # (see active_checks.response_elapsed_ms), not wall-clock. Model it as a real
    # timedelta so a slow SLEEP response can be simulated deterministically.
    m.elapsed = timedelta(seconds=elapsed if elapsed is not None else 0.0)
    return m


@pytest.fixture(autouse=True)
def _no_mutation(monkeypatch):
    async def _none(*a, **k):
        return None
    monkeypatch.setattr("dast.agents.sqli_agent.next_payload", _none)


# ── positive: error-based ───────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_error_based_detection():
    target = _target()

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        if "'" in unquote(url):
            return _resp(500, "You have an error in your SQL syntax near ''1'='1'")
        return _resp(200, '{"ok": true}')

    with patch("dast.agents.sqli_agent._send", side_effect=fake_send):
        findings = await SqliAgent().run(target, MagicMock())

    assert len(findings) == 1
    assert findings[0].attack_type == "sqli"
    assert findings[0].cwe == "CWE-89"
    assert findings[0].severity == "critical"
    assert "SQL error" in findings[0].evidence


# ── an error-based hit skips slow time-based probing of other params ────────

@pytest.mark.asyncio
async def test_error_based_hit_skips_time_based_on_other_params(monkeypatch):
    """Once error-based confirms injection on any parameter, the (slow) blind
    time-based probes must not run — a single confirmed injection proves the
    endpoint vulnerable, and leaving time-based sleeps running risks blowing the
    per-endpoint budget and forfeiting the finding already in hand. Regression
    for DVWA sqli timing out (kept_findings=0) despite an instant error-based
    hit on 'id'."""
    target = _target(params=[
        {"name": "id", "location": "query", "value": "1"},
        {"name": "Submit", "location": "query", "value": "Submit"},
    ])

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        # 'id' injection triggers a SQL error; everything else is clean.
        if "id=1'" in unquote(url) or "id='" in unquote(url):
            return _resp(500, "You have an error in your SQL syntax near ''1'")
        return _resp(200, '{"ok": true}')

    time_based = MagicMock()
    with patch("dast.agents.sqli_agent._send", side_effect=fake_send), \
         patch.object(SqliAgent, "_probe_time_based", new=time_based):
        findings = await SqliAgent().run(target, MagicMock())

    assert len(findings) >= 1
    assert all(f.attack_type == "sqli" for f in findings)
    time_based.assert_not_called()


@pytest.mark.asyncio
async def test_error_based_short_circuits_after_first_param_confirms():
    """Once error-based confirms on the first parameter, the agent must RETURN
    immediately and NOT probe the remaining parameters. Probing a non-injectable
    param exhausts its seeds and drives the (slow) LLM mutator, delaying the
    agent's return past the coordinator's per-endpoint budget and forfeiting the
    finding it already has. Regression for DVWA sqli timing out to "safe" despite
    an instant error-based hit on the first param."""
    target = _target(params=[
        {"name": "id", "location": "query", "value": "1"},
        {"name": "Submit", "location": "query", "value": "Submit"},
    ])

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        if "id=1'" in unquote(url) or "id='" in unquote(url):
            return _resp(500, "You have an error in your SQL syntax near ''1'")
        return _resp(200, '{"ok": true}')

    agent = SqliAgent()
    probed_params: list = []
    real_probe = SqliAgent._probe_error_based

    async def counting_error_probe(target, client, param, error_re, tech_context=None):
        probed_params.append(param["name"])
        return await real_probe(agent, target, client, param, error_re, tech_context)

    with patch("dast.agents.sqli_agent._send", side_effect=fake_send), \
         patch.object(agent, "_probe_error_based", side_effect=counting_error_probe):
        findings = await agent.run(target, MagicMock())

    assert len(findings) == 1
    assert findings[0].parameter == "id"
    # Only the first parameter must have been probed — no grind on 'Submit'.
    assert probed_params == ["id"]


# ── error-based mutator must NOT grind without a WAF block ──────────────────

@pytest.mark.asyncio
async def test_error_based_does_not_mutate_without_block(monkeypatch):
    """On an endpoint with no WAF block, the error-based phase must exhaust its
    seed payloads and STOP without ever calling the LLM mutator. The mutator is a
    WAF-bypass tool; invoking it when nothing was blocked burns the per-endpoint
    budget and starves the time-based blind probe that follows. Regression for
    DVWA sqli_blind timing out to "safe": the error-based mutator ground on 'id'
    (a 404 differential is NOT a block) and the SLEEP probes never ran."""
    target = _target(params=[{"name": "id", "location": "query", "value": "1"}])

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        # Injecting into 'id' returns a 404 (a differential, but NOT a WAF block);
        # baseline is a clean 200. No SQL error signature anywhere.
        if "id=1" not in unquote(url):
            return _resp(404, "Not Found")
        return _resp(200, '{"ok": true}')

    mutator_calls = {"n": 0}
    async def counting_next_payload(*a, **k):
        mutator_calls["n"] += 1
        return None
    monkeypatch.setattr("dast.agents.sqli_agent.next_payload", counting_next_payload)

    agent = SqliAgent()
    # Time-based must still get to run (it is the only detector for blind SQLi).
    async def fake_time_based(*a, **k):
        return None
    with patch("dast.agents.sqli_agent._send", side_effect=fake_send), \
         patch.object(agent, "_probe_time_based", side_effect=fake_time_based) as tb:
        findings = await agent.run(target, MagicMock())

    assert findings == []
    # The mutator must never have been called — no block was observed.
    assert mutator_calls["n"] == 0
    # And control must have reached the time-based blind fallback.
    assert tb.called


# ── negative: clean response ────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_clean_response_no_finding():
    target = _target()

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        return _resp(200, '{"results": []}')

    with patch("dast.agents.sqli_agent._send", side_effect=fake_send):
        findings = await SqliAgent().run(target, MagicMock())

    assert findings == []


# ── time-based blind ────────────────────────────────────────────────────────
# Detection compares each SLEEP probe against an adjacent CLEAN control using the
# server round-trip (resp.elapsed), not wall-clock — so contention while waiting
# for the probe semaphore cannot mask the signal. Simulate by giving SLEEP
# responses a large .elapsed and control responses a small one.

@pytest.mark.asyncio
async def test_time_based_blind_detected_when_delay_exceeds_baseline_plus_threshold():
    target = _target()

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        decoded = unquote(url)
        # Injectable endpoint: the response time TRACKS the requested SLEEP duration
        # (delay scaling). SLEEP(0) control is fast, SLEEP(2) confirm ~2s, SLEEP(5)
        # probe ~5s — so both the candidate and the sqlmap-style scaling confirmation
        # succeed. A tiny ambient baseline is added to every response.
        m = re.search(r"SLEEP\((\d+)\)|pg_sleep\((\d+)\)|0:0:(\d+)", decoded, re.IGNORECASE)
        requested_s = 0.0
        if m:
            requested_s = float(next(g for g in m.groups() if g is not None))
        return _resp(200, "ok", elapsed=0.05 + requested_s)

    with patch("dast.agents.sqli_agent._send", side_effect=fake_send):
        finding = await SqliAgent()._probe_time_based(
            target, MagicMock(), target.params[0], threshold_ms=4500,
        )

    assert finding is not None
    assert finding.title == "SQL Injection (Time-Based Blind)"
    assert finding.attack_type == "sqli"


@pytest.mark.asyncio
async def test_time_based_blind_not_detected_within_baseline():
    target = _target()

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        # Every request is uniformly slow (loaded endpoint), but the SLEEP adds
        # nothing over the control — the delta stays below threshold, no finding.
        return _resp(200, "ok", elapsed=3.0)

    with patch("dast.agents.sqli_agent._send", side_effect=fake_send):
        finding = await SqliAgent()._probe_time_based(
            target, MagicMock(), target.params[0], threshold_ms=4500,
        )

    assert finding is None


# ── WAF block then bypass via mutator ───────────────────────────────────────

@pytest.mark.asyncio
async def test_waf_block_then_bypass_records_waf_bypass(monkeypatch):
    from dast.ai.mutator import MutationResult

    target = _target(params=[{"name": "id", "location": "query", "value": "1"}])
    responses = iter([
        _resp(200, "ok"),                      # baseline
        _resp(403, "Request blocked by WAF"),  # last seed payload -> triggers mutation
        _resp(500, "SQL syntax error near 'bypass'"),  # mutated payload succeeds
    ])

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        return next(responses)

    call_state = {"n": 0}
    async def fake_next_payload(*a, **k):
        call_state["n"] += 1
        if call_state["n"] == 1:
            return MutationResult(action="mutate", payload="bypass", rationale="WAF blocked quote")
        return None

    monkeypatch.setattr("dast.agents.sqli_agent.next_payload", fake_next_payload)
    monkeypatch.setattr("dast.agents.sqli_agent.get_filtered_payloads", lambda *a, **k: ["'"])

    agent = SqliAgent()
    observed = []
    agent.observe = lambda *a, **kw: observed.append((a, kw))

    with patch("dast.agents.sqli_agent._send", side_effect=fake_send):
        finding = await agent._probe_error_based(
            target, MagicMock(), target.params[0], _build_error_re(),
        )

    assert finding is not None
    assert any(a and a[0] == "waf_bypass" for a, _ in observed)


@pytest.mark.asyncio
async def test_silent_waf_stub_recorded_via_baseline_size_collapse(monkeypatch):
    """A 200 stub replacing a rich baseline is recorded as waf_block.

    Regression: the agent captures a baseline but never fed its length to
    detect_block, so the size-collapse heuristic was dead — a silent WAF that
    answers 200 with a tiny stub (no known block-page signature) slipped past.
    """
    target = _target(params=[{"name": "id", "location": "query", "value": "1"}])
    responses = iter([
        _resp(200, "A" * 3000),  # baseline: rich response
        _resp(200, "blocked"),   # probe: collapses to a tiny 200 stub, no signature
    ])

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        return next(responses)

    monkeypatch.setattr("dast.agents.sqli_agent.get_filtered_payloads", lambda *a, **k: ["'"])

    agent = SqliAgent()
    observed = []
    agent.observe = lambda *a, **kw: observed.append((a, kw))

    with patch("dast.agents.sqli_agent._send", side_effect=fake_send):
        finding = await agent._probe_error_based(
            target, MagicMock(), target.params[0], _build_error_re(),
        )

    assert finding is None
    waf_blocks = [kw for a, kw in observed if a and a[0] == "waf_block"]
    assert waf_blocks, "silent 200 stub should be recorded as a waf_block"
    assert "collapsed" in waf_blocks[0]["signal"]


# ── body location injection ─────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_body_location_injection_detects_error():
    import json
    target = _target(
        url="https://api.example.com/account",
        method="POST",
        body=json.dumps({"accountId": "1"}),
        params=[{"name": "accountId", "location": "body", "value": "1"}],
    )

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        if body and "'" in body:
            return _resp(500, "SQL syntax error near 'accountId'")
        return _resp(200, '{"ok": true}')

    with patch("dast.agents.sqli_agent._send", side_effect=fake_send):
        findings = await SqliAgent().run(target, MagicMock())

    assert len(findings) == 1
    assert findings[0].parameter == "accountId"


# ── boolean differential oracle ──────────────────────────────────────────────

def _boolean_fake(pages, calls):
    """Fake transport scripted per injected value: `pages` maps payload ->
    (status, text). The injected value is read from the URL query string (sqli
    probes historically do NOT forward the x-dast-payload kwarg — the payload
    travels in the target parameter); every call is recorded so the reproduction
    check sees fresh sends."""

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        from urllib.parse import parse_qs, urlparse
        injected = (parse_qs(urlparse(url).query).get("id") or [""])[0]
        calls.append(injected)
        status, text = pages.get(injected, pages.get("__clean__", (200, "static page content here")))
        m = MagicMock()
        m.status_code = status
        m.text = text
        m.content = text.encode()
        m.elapsed = timedelta(seconds=0.01)
        return m

    return fake_send


@pytest.mark.asyncio
async def test_boolean_blind_detected_when_false_differs_and_true_anchors():
    pages = {
        "__clean__": (200, "item list: A" + "x" * 100),
        "' AND 1=1-- -": (200, "item list: A" + "x" * 100),     # anchored to baseline
        "' AND 1=2-- -": (200, "no results"),                    # differential
        "' AND 2=2-- -": (200, "item list: A" + "x" * 100),     # independent tautology
        "' AND 2=3-- -": (200, "no results"),                    # independent contradiction
        "1 AND 1=1-- -": (200, "item list: A" + "x" * 100),
        "1 AND 1=2-- -": (200, "no results"),
    }
    calls = []
    target = _target()
    with patch("dast.agents.sqli_agent._send",
               side_effect=_boolean_fake(pages, calls)):
        findings = await SqliAgent().run(target, MagicMock())

    assert len(findings) == 1
    assert findings[0].title == "SQL Injection — Boolean-Based Blind"
    assert findings[0].confirmed is True
    assert findings[0].bypass_validation is True
    assert findings[0].parameter == "id"
    # The relation must have been reproduced (both pairs sent twice) plus independent condition.
    assert calls.count("' AND 1=2-- -") == 2
    assert calls.count("' AND 2=3-- -") == 1


@pytest.mark.asyncio
async def test_boolean_blind_ignores_unstable_pages():
    """If the TRUE page doesn't reproduce (dynamic content), there is no anchor
    and no finding — a non-deterministic page cannot manufacture the signal.
    The quote-pair's true page renders differently on every send; the numeric
    pair never diverges at all."""
    pages = {
        "__clean__": (200, "item list: A" + "x" * 100),
        "' AND 1=1-- -": (200, "item list: A" + "x" * 100),
        "' AND 1=2-- -": (200, "no results"),
        "1 AND 1=1-- -": (200, "no results"),  # true == false: no differential
        "1 AND 1=2-- -": (200, "no results"),
    }
    calls = []
    true_sends = {"n": 0}

    base_fake = _boolean_fake(pages, calls)

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        from urllib.parse import parse_qs, urlparse
        injected = (parse_qs(urlparse(url).query).get("id") or [""])[0]
        if injected == "' AND 1=1-- -":
            true_sends["n"] += 1
            m = MagicMock()
            m.status_code = 200
            m.text = f"render {true_sends['n']}: " + "y" * (60 * true_sends["n"])
            m.content = m.text.encode()
            m.elapsed = timedelta(seconds=0.01)
            return m
        return await base_fake(client, method, url, headers, body, payload, timeout)

    target = _target()
    with patch("dast.agents.sqli_agent._send", side_effect=fake_send):
        findings = await SqliAgent().run(target, MagicMock())

    assert findings == []


@pytest.mark.asyncio
async def test_boolean_blind_unanchored_context_breakout_confirms():
    """Juice Shop-style ``LIKE '%q%'`` context: the tautology does NOT render the
    clean page (it returns all rows), so the old anchor rejected it. The proof is
    now a stable differential plus an independent tautology in the same context."""
    all_rows = "ALL products " + "x" * 200
    pages = {
        "__clean__": (200, "apple results " + "a" * 60),
        "')) AND 2=2-- -": (200, all_rows),
        "')) AND 2=3-- -": (200, "no results"),
        "')) AND 3=3-- -": (200, all_rows),
        "')) AND 3=4-- -": (200, "no results"),
    }
    calls = []
    with patch("dast.agents.sqli_agent._send",
               side_effect=_boolean_fake(pages, calls)):
        findings = await SqliAgent().run(_target(), MagicMock())

    assert len(findings) == 1
    assert findings[0].title == "SQL Injection — Boolean-Based Blind"
    assert findings[0].bypass_validation is True
    # Primary pair + reproduction + alternate pair all sent.
    assert calls.count("')) AND 2=2-- -") == 2
    assert calls.count("')) AND 3=3-- -") == 1


@pytest.mark.asyncio
async def test_boolean_blind_unanchored_rejects_unrelated_second_differential():
    """A second condition that does not render the same page class proves the
    first differential was payload-text noise, not a boolean oracle."""
    pages = {
        "__clean__": (200, "apple results " + "a" * 60),
        "')) AND 2=2-- -": (200, "ALL products " + "x" * 200),
        "')) AND 2=3-- -": (200, "no results"),
        "')) AND 3=3-- -": (200, "a completely different page " + "y" * 260),
        "')) AND 3=4-- -": (200, "no results"),
    }
    calls = []
    with patch("dast.agents.sqli_agent._send",
               side_effect=_boolean_fake(pages, calls)):
        findings = await SqliAgent().run(_target(), MagicMock())

    assert findings == []


@pytest.mark.asyncio
async def test_boolean_blind_unanchored_rejects_waf_block_branch():
    """The false branch being a WAF block page is a block differential, not SQL
    injection — it must never be confirmed as boolean-blind SQLi."""
    all_rows = "ALL products " + "x" * 200
    pages = {
        "__clean__": (200, "apple results " + "a" * 60),
        "')) AND 2=2-- -": (200, all_rows),
        "')) AND 2=3-- -": (403, "Access Denied"),
        "')) AND 3=3-- -": (200, all_rows),
        "')) AND 3=4-- -": (403, "Access Denied"),
    }
    calls = []
    with patch("dast.agents.sqli_agent._send",
               side_effect=_boolean_fake(pages, calls)):
        findings = await SqliAgent().run(_target(), MagicMock())

    assert findings == []


@pytest.mark.asyncio
async def test_boolean_blind_ignores_reflection_only_pages():
    """A page that merely echoes input (payloads differ in their echoes) but is
    structurally identical for true/false must NOT be a finding."""
    pages = {
        "__clean__": (200, "you searched: VALUE"),
        "' AND 1=1-- -": (200, "you searched: ' AND 1=1-- -"),
        "' AND 1=2-- -": (200, "you searched: ' AND 1=2-- -"),
    }
    calls = []
    target = _target()
    with patch("dast.agents.sqli_agent._send",
               side_effect=_boolean_fake(pages, calls)):
        findings = await SqliAgent().run(target, MagicMock())

    assert findings == []


@pytest.mark.asyncio
async def test_boolean_blind_preserves_clean_value_prefix_for_quoted_id_queries():
    """DVWA sqli_blind shape: WHERE user_id = '$id' returns 200 for
    `1' AND 1=1-- -` and 404 for `1' AND 1=2-- -`, while bare `' AND 1=1-- -`
    returns 404 on both branches because user_id='' matches no row."""
    pages = {
        "__clean__": (200, "<html><body>User ID exists in the database.</body></html>"),
        "1' AND 1=1-- -": (200, "<html><body>User ID exists in the database.</body></html>"),
        "1' AND 1=2-- -": (404, "<html><body>User ID is MISSING from the database.</body></html>"),
        "1' AND 2=2-- -": (200, "<html><body>User ID exists in the database.</body></html>"),
        "1' AND 2=3-- -": (404, "<html><body>User ID is MISSING from the database.</body></html>"),
        "' AND 1=1-- -": (404, "<html><body>User ID is MISSING from the database.</body></html>"),
        "' AND 1=2-- -": (404, "<html><body>User ID is MISSING from the database.</body></html>"),
    }
    calls = []
    target = _target()  # id=1
    with patch("dast.agents.sqli_agent._send",
               side_effect=_boolean_fake(pages, calls)):
        findings = await SqliAgent().run(target, MagicMock())

    assert len(findings) == 1
    assert findings[0].attack_type == "sqli"
    assert findings[0].bypass_validation is True
    assert "1' AND 1=2-- -" in findings[0].payload


@pytest.mark.asyncio
async def test_boolean_blind_anchored_rejects_session_flash_via_order_inversion():
    """Regression for DVWA /vulnerabilities/xss_r/ FP: a concurrent probe can
    push a one-shot flash banner into the shared PHP session that lands on
    every second response (false_1 and a same-order false_2). Inverting the
    reproduction order (false_2 immediately after false_1) breaks the phase
    coincidence and prevents a false positive."""
    clean_html = "<html><body><p>Hello</p></body></html>"
    flash_html = (
        "<html><body><p>Hello</p>"
        "<div class='body_padded'><div class='message'>CSRF token is incorrect</div></div>"
        "</body></html>"
    )
    seq = {"n": 0}

    async def flaky_flash_send(client, method, url, headers, body, payload=None, timeout=None):
        from urllib.parse import parse_qs, urlparse
        injected = (parse_qs(urlparse(url).query).get("id") or [""])[0]
        m = MagicMock()
        m.status_code = 200
        # Only on the prefixed boolean pair, simulate a periodic flash banner
        # that lands on call #2 and #4 (which would align with false_1 and a
        # naive same-order false_2, but NOT with an inverted false_2 on call #3).
        if injected in ("1' AND 1=1-- -", "1' AND 1=2-- -"):
            seq["n"] += 1
            text = flash_html if seq["n"] in (2, 4) else clean_html
        else:
            text = clean_html
        m.text = text
        m.content = text.encode()
        m.elapsed = timedelta(seconds=0.01)
        return m

    with patch("dast.agents.sqli_agent._send", side_effect=flaky_flash_send):
        findings = await SqliAgent().run(_target(), MagicMock())

    assert findings == []


@pytest.mark.asyncio
async def test_boolean_blind_anchored_rejects_coincidental_diff_without_independent_condition():
    """Even if both sends of the first pair (1=1 / 1=2) exhibit a coincidental
    differential, failing to reproduce on an independent tautology/contradiction
    (2=2 / 2=3) proves the endpoint is not evaluating SQL boolean expressions."""
    clean_html = "<html><body><p>Hello</p></body></html>"
    flash_html = (
        "<html><body><p>Hello</p>"
        "<div class='body_padded'><div class='message'>Session alert banner here</div></div>"
        "</body></html>"
    )
    pages = {
        "__clean__": (200, clean_html),
        "1' AND 1=1-- -": (200, clean_html),
        "1' AND 1=2-- -": (200, flash_html),
        # Independent condition renders identically -> not a real boolean oracle.
        "1' AND 2=2-- -": (200, clean_html),
        "1' AND 2=3-- -": (200, clean_html),
    }
    calls = []
    with patch("dast.agents.sqli_agent._send",
               side_effect=_boolean_fake(pages, calls)):
        findings = await SqliAgent().run(_target(), MagicMock())

    assert findings == []


@pytest.mark.asyncio
async def test_boolean_blind_status_oracle_tolerates_transient_body_banner():
    """A reproducible 200 vs 404 status split across primary, inverted, and
    independent passes must still confirm even if a transient session flash
    banner adds ~80 bytes to one of the 200/404 responses."""
    ok_clean = "<html><body>User exists.</body></html>"
    ok_banner = (
        "<html><body>User exists."
        "<div class='message'>Transient session notice banner text</div>"
        "</body></html>"
    )
    missing_clean = "<html><body>User missing.</body></html>"
    missing_banner = (
        "<html><body>User missing."
        "<div class='message'>Transient session notice banner text</div>"
        "</body></html>"
    )
    pages = {
        "__clean__": (200, ok_clean),
        "1' AND 1=1-- -": (200, ok_clean),
        "1' AND 1=2-- -": (404, missing_clean),
        "1' AND 2=2-- -": (200, ok_banner),
        "1' AND 2=3-- -": (404, missing_banner),
        "' AND 1=1-- -": (404, missing_clean),
        "' AND 1=2-- -": (404, missing_clean),
    }
    calls = []
    with patch("dast.agents.sqli_agent._send",
               side_effect=_boolean_fake(pages, calls)):
        findings = await SqliAgent().run(_target(), MagicMock())

    assert len(findings) == 1
    assert findings[0].bypass_validation is True


@pytest.mark.asyncio
async def test_boolean_blind_status_oracle_tolerates_flash_banner_in_baseline():
    """A session flash banner already present in the BASELINE body must not
    discard a reproducible 200 vs 404 status oracle.

    Observed on DVWA /vulnerabilities/sqli_blind/ during a full multi-agent
    scan: concurrent cookie fuzzing pushes a one-shot "CSRF token is incorrect"
    flash into the session, so the baseline page carries a message div that the
    tautology page does not. The status split (200 vs 404) is unchanged and is
    the actual oracle; body/structure equality with the baseline is not.
    """
    ok_clean = "<html><body>User exists.</body></html>"
    ok_banner = (
        "<html><body>User exists."
        "<div class='message'>CSRF token is incorrect</div>"
        "</body></html>"
    )
    missing = "<html><body>User missing.</body></html>"
    pages = {
        "__clean__": (200, ok_banner),          # baseline polluted by a flash
        "1' AND 1=1-- -": (200, ok_clean),      # true branch is the clean page
        "1' AND 1=2-- -": (404, missing),
        "1' AND 2=2-- -": (200, ok_clean),      # independent tautology
        "1' AND 2=3-- -": (404, missing),
        "' AND 1=1-- -": (404, missing),
        "' AND 1=2-- -": (404, missing),
    }
    calls = []
    with patch("dast.agents.sqli_agent._send",
               side_effect=_boolean_fake(pages, calls)):
        findings = await SqliAgent().run(_target(), MagicMock())

    assert len(findings) == 1
    assert findings[0].bypass_validation is True
    assert "status" in findings[0].evidence.lower() or findings[0].title


@pytest.mark.asyncio
async def test_boolean_blind_status_oracle_still_requires_true_status_to_match_baseline():
    """The relaxation is only for a true branch that returns the BASELINE status.
    If the tautology itself changes the status (baseline 200, true 500, false
    404), the true branch is not the clean branch and must not confirm."""
    pages = {
        "__clean__": (200, "<html><body>User exists.</body></html>"),
        "1' AND 1=1-- -": (500, "<html><body>Server error</body></html>"),
        "1' AND 1=2-- -": (404, "<html><body>User missing.</body></html>"),
        "1' AND 2=2-- -": (500, "<html><body>Server error</body></html>"),
        "1' AND 2=3-- -": (404, "<html><body>User missing.</body></html>"),
        "' AND 1=1-- -": (404, "<html><body>User missing.</body></html>"),
        "' AND 1=2-- -": (404, "<html><body>User missing.</body></html>"),
    }
    calls = []
    with patch("dast.agents.sqli_agent._send",
               side_effect=_boolean_fake(pages, calls)):
        findings = await SqliAgent().run(_target(), MagicMock())

    assert findings == []


# ── boolean oracle vs. the block detector's size-collapse rule ──────────────

_RICH_JSON = '{"data":[' + ",".join(
    '{"id":%d,"name":"product %d","description":"%s"}' % (i, i, "d" * 60)
    for i in range(50)
) + "]}"


@pytest.mark.asyncio
async def test_boolean_blind_detects_empty_json_false_branch_against_large_baseline():
    """The classic oracle: a ~5 KB result set on the true branch, ``{"data":[]}``
    on the false branch. A short false branch is the signal, not a WAF stub."""
    assert len(_RICH_JSON) > 4096
    empty = '{"data":[]}'
    pages = {
        "__clean__": (200, _RICH_JSON),
        "' AND 1=1-- -": (200, _RICH_JSON),
        "' AND 1=2-- -": (200, empty),
        "' AND 2=2-- -": (200, _RICH_JSON),
        "' AND 2=3-- -": (200, empty),
        "1 AND 1=1-- -": (200, _RICH_JSON),
        "1 AND 1=2-- -": (200, empty),
    }
    calls = []
    with patch("dast.agents.sqli_agent._send",
               side_effect=_boolean_fake(pages, calls)):
        findings = await SqliAgent().run(_target(), MagicMock())

    assert len(findings) == 1
    assert findings[0].title == "SQL Injection — Boolean-Based Blind"
    assert findings[0].bypass_validation is True


@pytest.mark.asyncio
async def test_boolean_blind_detects_status_oracle_with_short_404_against_large_baseline():
    """200 with a rich page vs a short ``404 Not Found`` is a status oracle."""
    page = "<html><body>" + "<p>row</p>" * 500 + "</body></html>"
    not_found = (404, "404 Not Found")
    pages = {
        "__clean__": (200, page),
        "' AND 1=1-- -": (200, page),
        "' AND 1=2-- -": not_found,
        "' AND 2=2-- -": (200, page),
        "' AND 2=3-- -": not_found,
        "1 AND 1=1-- -": (200, page),
        "1 AND 1=2-- -": not_found,
    }
    calls = []
    with patch("dast.agents.sqli_agent._send",
               side_effect=_boolean_fake(pages, calls)):
        findings = await SqliAgent().run(_target(), MagicMock())

    assert len(findings) == 1
    assert findings[0].title == "SQL Injection — Boolean-Based Blind"


@pytest.mark.asyncio
@pytest.mark.parametrize("waf_resp", [
    (403, "Request blocked. Incident ID: 123"),
    (200, "<html>Your request has been blocked by the web application firewall</html>"),
])
async def test_boolean_blind_still_rejects_waf_stub_false_branch_against_large_baseline(waf_resp):
    """Dropping the size-collapse rule must keep status/content block signatures:
    a WAF stub on the false branch is a block differential, not SQLi."""
    pages = {
        "__clean__": (200, _RICH_JSON),
        "' AND 1=1-- -": (200, _RICH_JSON),
        "' AND 1=2-- -": waf_resp,
        "' AND 2=2-- -": (200, _RICH_JSON),
        "' AND 2=3-- -": waf_resp,
        "1 AND 1=1-- -": (200, _RICH_JSON),
        "1 AND 1=2-- -": waf_resp,
    }
    for prefix in ("'", "')", "'))", '"', ")", "))"):
        pages[f"{prefix} AND 2=2-- -"] = (200, _RICH_JSON)
        pages[f"{prefix} AND 2=3-- -"] = waf_resp
        pages[f"{prefix} AND 3=3-- -"] = (200, _RICH_JSON)
        pages[f"{prefix} AND 3=4-- -"] = waf_resp
    calls = []
    with patch("dast.agents.sqli_agent._send",
               side_effect=_boolean_fake(pages, calls)):
        findings = await SqliAgent().run(_target(), MagicMock())

    assert not [f for f in findings if f.title == "SQL Injection — Boolean-Based Blind"]
