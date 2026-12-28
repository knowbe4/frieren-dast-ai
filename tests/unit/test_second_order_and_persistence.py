"""Unit tests for Etapa 5: second-order taint/traffic-graph probes and Read-After-Write persistence."""

from __future__ import annotations

import html
import json
from unittest.mock import AsyncMock, MagicMock, patch
from urllib.parse import parse_qsl

import pytest

from dast.agents.business_logic_agent import BusinessLogicAgent
from dast.agents.idor_agent import IdorAgent
from dast.agents.sqli_agent import SqliAgent
from dast.agents.ssti_agent import SstiAgent
from dast.agents.xss_agent import XssAgent
from dast.discovery.models import CallEdge, DiscoveryContext
from dast.discovery.traffic_graph import TrafficGraph
from dast.plugins.taint_correlator import TaintCorrelatorPlugin
from dast.proxy.check_target_adapter import _entry_to_check_target
from dast.proxy.session_store import SessionStore
from dast.scanners.active_checks import CheckTarget
from dast.scanners.taint import TaintStore, second_order_sink_urls


def _mock_resp(status: int = 200, text: str = "", content_type: str = "text/html", headers: dict | None = None):
    m = MagicMock()
    m.status_code = status
    m.text = text
    hdrs = {"content-type": content_type}
    if headers:
        hdrs.update(headers)
    m.headers = hdrs
    req = MagicMock()
    req.method = "POST"
    req.url = "http://app.test/"
    req.headers = {}
    req.content = b""
    m.request = req
    return m


# ── 1. TaintStore, TrafficGraph & TaintCorrelatorPlugin scheduling ───────────

@pytest.mark.asyncio
async def test_taint_correlator_schedules_one_time_second_order_rescan_without_looping():
    store = SessionStore()
    store.ai_mode = True
    enqueued: list[str] = []
    store.enqueue_for_scan = lambda eid: enqueued.append(eid)  # type: ignore[method-assign]

    src_id = store.new_entry(
        "POST",
        "http://app.test/workflow/comment",
        {"content-type": "application/x-www-form-urlencoded"},
        b"text=hello",
        source="proxy",
    )
    assert src_id is not None
    store.complete_entry(src_id, 200, {"content-type": "text/html"}, b"<p>Saved</p>", 5.0)
    src_entry = store.get_entry(src_id)
    assert src_entry is not None
    src_entry.scan_result = "safe"  # already scanned before /feed was visited

    tok1 = store.taint_store.mint("http://app.test/workflow/comment", "text", "body", "POST")
    sink_id = store.new_entry("GET", "http://app.test/workflow/feed", {}, None, source="proxy")
    assert sink_id is not None
    store.complete_entry(
        sink_id, 200, {"content-type": "text/html"}, f"<div>{tok1}</div>".encode(), 4.0
    )
    sink_entry = store.get_entry(sink_id)
    assert sink_entry is not None

    plugin = TaintCorrelatorPlugin()
    await plugin.on_entry(sink_entry, store)

    assert enqueued == [src_id]
    assert src_entry.only_attack_types == ["xss", "ssti", "sqli"]
    assert src_entry.skip_dedup is True

    # Even when a follow-up scan mints a NEW marker on the same (source, param -> sink),
    # claim_second_order_probe prevents a re-scan loop!
    tok2 = store.taint_store.mint("http://app.test/workflow/comment", "text", "body", "POST")
    sink_id2 = store.new_entry("GET", "http://app.test/workflow/feed", {}, None, source="proxy")
    assert sink_id2 is not None
    store.complete_entry(
        sink_id2, 200, {"content-type": "text/html"}, f"<div>{tok2}</div>".encode(), 4.0
    )
    await plugin.on_entry(store.get_entry(sink_id2), store)
    assert enqueued == [src_id]


@pytest.mark.asyncio
async def test_taint_correlator_respects_ai_disabled_by_default():
    store = SessionStore()
    store.ai_mode = False
    enqueued: list[str] = []
    store.enqueue_for_scan = lambda eid: enqueued.append(eid)  # type: ignore[method-assign]

    src_id = store.new_entry(
        "POST",
        "http://app.test/workflow/comment",
        {"content-type": "application/x-www-form-urlencoded"},
        b"text=hello",
        source="proxy",
    )
    assert src_id is not None
    store.complete_entry(src_id, 200, {"content-type": "text/html"}, b"<p>Saved</p>", 5.0)

    tok = store.taint_store.mint("http://app.test/workflow/comment", "text", "body", "POST")
    sink_id = store.new_entry("GET", "http://app.test/workflow/feed", {}, None, source="proxy")
    assert sink_id is not None
    store.complete_entry(
        sink_id, 200, {"content-type": "text/html"}, f"<div>{tok}</div>".encode(), 4.0
    )
    await TaintCorrelatorPlugin().on_entry(store.get_entry(sink_id), store)
    assert enqueued == []


def test_traffic_graph_outbound_edges_and_second_order_sink_urls():
    tg = TrafficGraph()
    tg.observe_response("app.test", "http://app.test/api/drafts", b'{"draft_token": "drf_998877"}')
    tg.observe_request(
        "app.test",
        "http://app.test/api/preview?ref=drf_998877",
        [{"name": "ref", "location": "query", "value": "drf_998877"}],
    )
    outbound = tg.edges_from_url("http://app.test/api/drafts")
    assert len(outbound) == 1
    assert outbound[0].target_url == "http://app.test/api/preview?ref=drf_998877"

    taint_store = TaintStore()
    tok = taint_store.mint("http://app.test/api/drafts", "body", "body", "POST")
    for hit in taint_store.find_hits("http://app.test/feed", f"<p>{tok}</p>"):
        taint_store.record_correlation(hit)

    target = CheckTarget(
        method="POST",
        url="http://app.test/api/drafts",
        headers={"content-type": "application/json"},
        body='{"body": "hi"}',
        params=[{"name": "body", "location": "body", "value": "hi"}],
        discovery_context=DiscoveryContext(host="app.test", call_edges=outbound),
        taint_store=taint_store,
    )
    sinks = second_order_sink_urls(target, "body")
    assert sinks == [
        "http://app.test/feed",
        "http://app.test/api/preview?ref=drf_998877",
    ]


# ── 2. Stored XSS via TaintStore (TP on unescaped sink, 0 FP on escaped sink) ─

@pytest.mark.asyncio
async def test_xss_agent_confirms_stored_xss_on_taint_sink_and_ignores_escaped_twin(monkeypatch):
    monkeypatch.setattr(
        "dast.agents.xss_agent.get_filtered_payloads",
        lambda *a, **k: ["<img src=x onerror=alert(1)>"],
    )
    async def _no_mut(*a, **k):
        return None
    monkeypatch.setattr("dast.agents.xss_agent.next_payload", _no_mut)

    taint_store = TaintStore()
    tok_open = taint_store.mint("http://app.test/workflow/open/comment", "text", "body", "POST")
    for hit in taint_store.find_hits("http://app.test/workflow/open/feed", tok_open):
        taint_store.record_correlation(hit)

    tok_fixed = taint_store.mint("http://app.test/workflow/fixed/comment", "text", "body", "POST")
    for hit in taint_store.find_hits("http://app.test/workflow/fixed/feed", tok_fixed):
        taint_store.record_correlation(hit)

    stored_state = {"open": "init", "fixed": "init"}

    async def fake_send(client, method, url, headers, body):
        if method == "POST" and url.endswith("/open/comment"):
            params = dict(parse_qsl(body or ""))
            stored_state["open"] = params.get("text", "")
            return _mock_resp(200, "<html><body>Comment saved!</body></html>")
        if method == "GET" and url.endswith("/open/feed"):
            return _mock_resp(
                200,
                f"<html><head><script src='/app.js'></script></head><body><div>{stored_state['open']}</div></body></html>",
            )
        if method == "POST" and url.endswith("/fixed/comment"):
            params = dict(parse_qsl(body or ""))
            stored_state["fixed"] = params.get("text", "")
            return _mock_resp(200, "<html><body>Comment saved!</body></html>")
        if method == "GET" and url.endswith("/fixed/feed"):
            escaped = html.escape(stored_state["fixed"], quote=True)
            # Notice the page itself has <script src='/app.js'> in <head>!
            return _mock_resp(
                200,
                f"<html><head><script src='/app.js'></script></head><body><div>{escaped}</div></body></html>",
            )
        return _mock_resp(404, "not found")

    open_target = CheckTarget(
        method="POST",
        url="http://app.test/workflow/open/comment",
        headers={"content-type": "application/x-www-form-urlencoded"},
        body="text=hello",
        params=[{"name": "text", "location": "body", "value": "hello"}],
        taint_store=taint_store,
    )
    fixed_target = CheckTarget(
        method="POST",
        url="http://app.test/workflow/fixed/comment",
        headers={"content-type": "application/x-www-form-urlencoded"},
        body="text=hello",
        params=[{"name": "text", "location": "body", "value": "hello"}],
        taint_store=taint_store,
    )

    with patch("dast.agents.xss_agent._send", side_effect=fake_send):
        open_findings = await XssAgent().run(open_target, MagicMock())
        fixed_findings = await XssAgent().run(fixed_target, MagicMock())

    assert len(open_findings) == 1
    assert open_findings[0].confirmed is True
    assert open_findings[0].bypass_validation is True
    assert "Stored Cross-Site Scripting" in open_findings[0].title
    assert "/workflow/open/feed" in open_findings[0].evidence
    # Fixed twin escapes '<' -> '&lt;' even though page has <script src='/app.js'> -> MUST be 0 FP!
    assert fixed_findings == []


# ── 3. Second-Order SSTI via TaintStore (two-expression proof) ───────────────

@pytest.mark.asyncio
async def test_ssti_agent_confirms_second_order_evaluation_and_rejects_static_number(monkeypatch):
    monkeypatch.setattr(
        "dast.agents.ssti_agent.get_payloads",
        lambda category, group: (["{{8887*8893}}"] if group == "detection" else []),
    )
    taint_store = TaintStore()
    for kind in ("open", "static"):
        tok = taint_store.mint(f"http://app.test/{kind}/save", "tpl", "body", "POST")
        for hit in taint_store.find_hits(f"http://app.test/{kind}/render", tok):
            taint_store.record_correlation(hit)

    saved = {"open": "hello", "static": "hello"}

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        if method == "POST" and url.endswith("/open/save"):
            saved["open"] = dict(parse_qsl(body or "")).get("tpl", "")
            return _mock_resp(200, '{"saved": true}', content_type="application/json")
        if method == "GET" and url.endswith("/open/render"):
            val = saved["open"]
            if val == "{{8887*8893}}":
                rendered = "79032091"
            elif val == "{{9109*9127}}":
                rendered = "83137843"
            else:
                rendered = val
            return _mock_resp(200, f"<p>Rendered: {rendered}</p>")
        if method == "POST" and url.endswith("/static/save"):
            saved["static"] = dict(parse_qsl(body or "")).get("tpl", "")
            return _mock_resp(200, '{"saved": true}', content_type="application/json")
        if method == "GET" and url.endswith("/static/render"):
            # Coincidentally displays 79032091 statically, never evaluates second expression.
            return _mock_resp(200, "<p>Order #79032091</p>")
        return _mock_resp(404, "")

    open_target = CheckTarget(
        method="POST",
        url="http://app.test/open/save",
        headers={"content-type": "application/x-www-form-urlencoded"},
        body="tpl=hello",
        params=[{"name": "tpl", "location": "body", "value": "hello"}],
        taint_store=taint_store,
    )
    static_target = CheckTarget(
        method="POST",
        url="http://app.test/static/save",
        headers={"content-type": "application/x-www-form-urlencoded"},
        body="tpl=hello",
        params=[{"name": "tpl", "location": "body", "value": "hello"}],
        taint_store=taint_store,
    )

    with patch("dast.agents.ssti_agent._send", side_effect=fake_send):
        open_findings = await SstiAgent().run(open_target, MagicMock())
        static_findings = await SstiAgent().run(static_target, MagicMock())

    assert len(open_findings) == 1
    assert open_findings[0].confirmed is True
    assert open_findings[0].bypass_validation is True
    assert "Second-Order Server-Side Template Injection" in open_findings[0].title
    assert static_findings == []


# ── 4. Second-Order SQLi (Break/Repair across A -> B) ────────────────────────

@pytest.mark.asyncio
async def test_sqli_agent_confirms_second_order_break_repair_and_rejects_persistent_error(monkeypatch):
    monkeypatch.setattr("dast.agents.sqli_agent.get_filtered_payloads", lambda *a, **k: ["'"])
    monkeypatch.setattr("dast.agents.sqli_agent.get_payloads", lambda *a, **k: [])

    taint_store = TaintStore()
    for kind in ("open", "broken"):
        tok = taint_store.mint(f"http://app.test/{kind}/profile", "nick", "body", "POST")
        for hit in taint_store.find_hits(f"http://app.test/{kind}/dashboard", tok):
            taint_store.record_correlation(hit)

    nick_db = {"open": "alice", "broken": "alice"}

    async def fake_send(client, method, url, headers, body, **kw):
        if method == "POST" and url.endswith("/profile"):
            kind = "open" if "/open/" in url else "broken"
            nick_db[kind] = dict(parse_qsl(body or "")).get("nick", "")
            return _mock_resp(200, '{"updated": true}', content_type="application/json")
        if method == "GET" and url.endswith("/open/dashboard"):
            val = nick_db["open"]
            # Odd single-quote count breaks raw SQL concatenation; doubled '' repairs it!
            if val.count("'") % 2 == 1:
                return _mock_resp(500, "SQLite3::SQLException: unrecognized token near \"'\"")
            return _mock_resp(200, f"<h1>Welcome {val}</h1>")
        if method == "GET" and url.endswith("/broken/dashboard"):
            # Always broken regardless of repair -> must NOT be attributed to SQLi.
            return _mock_resp(500, "SQLite3::SQLException: database is locked")
        return _mock_resp(200, "ok")

    open_target = CheckTarget(
        method="POST",
        url="http://app.test/open/profile",
        headers={"content-type": "application/x-www-form-urlencoded"},
        body="nick=alice",
        params=[{"name": "nick", "location": "body", "value": "alice"}],
        taint_store=taint_store,
    )
    broken_target = CheckTarget(
        method="POST",
        url="http://app.test/broken/profile",
        headers={"content-type": "application/x-www-form-urlencoded"},
        body="nick=alice",
        params=[{"name": "nick", "location": "body", "value": "alice"}],
        taint_store=taint_store,
    )

    with patch("dast.agents.sqli_agent._send", side_effect=fake_send), \
         patch("dast.scanners.active_checks._send", side_effect=fake_send):
        open_findings = await SqliAgent().run(open_target, MagicMock())
        broken_findings = await SqliAgent().run(broken_target, MagicMock())

    assert len(open_findings) == 1
    assert open_findings[0].confirmed is True
    assert open_findings[0].bypass_validation is True
    assert "Second-Order SQL Injection" in open_findings[0].title
    assert broken_findings == []


# ── 5. TrafficGraph CallEdge unlocks non-*_id IDOR parameter probing ─────────

@pytest.mark.asyncio
async def test_idor_agent_probes_traffic_graph_call_edge_param():
    edge = CallEdge(
        source_url="http://app.test/api/bootstrap",
        source_field="currentRef",
        target_url="http://app.test/api/documents?doc=100",
        target_param="doc",  # Note: 'doc' does NOT match _IDOR_ID_RE on its own!
        sample_value="100",
        confidence=0.9,
    )
    target = CheckTarget(
        method="GET",
        url="http://app.test/api/documents?doc=100",
        headers={},
        body=None,
        params=[{"name": "doc", "location": "query", "value": "100"}],
        discovery_context=DiscoveryContext(host="app.test", call_edges=[edge]),
    )

    async def fake_send(client, method, url, headers, body=None, **kw):
        if "doc=100" in url:
            return _mock_resp(
                200,
                json.dumps({"owner": "alice@app.test", "ssn": "000-11-2222", "title": "Alice Tax"}),
                content_type="application/json",
            )
        return _mock_resp(
            200,
            json.dumps({"owner": "bob@app.test", "ssn": "999-88-7777", "title": "Bob Tax Secret"}),
            content_type="application/json",
        )

    with patch("dast.scanners.active_checks._send", side_effect=fake_send), \
         patch("dast.agents.idor_agent._llm_evaluate", new=AsyncMock(return_value=(True, "Foreign user record exposed"))):
        findings = await IdorAgent().run(target, MagicMock())

    assert len(findings) == 1
    assert findings[0].parameter == "doc"
    assert findings[0].cwe == "CWE-639"


# ── 6. BusinessLogicAgent Read-After-Write on POST singletons (persisted vs echo_trap) ─

@pytest.mark.asyncio
async def test_business_logic_post_singleton_persisted_confirmed_vs_echo_trap_downgraded():
    store = SessionStore()
    for kind in ("open", "echo_trap"):
        get_id = store.new_entry("GET", f"http://app.test/workflow/{kind}/account-prefs", {}, None)
        assert get_id is not None
        store.complete_entry(
            get_id,
            200,
            {"content-type": "application/json"},
            b'{"user":"alice","theme":"light","role":"member"}',
            3.0,
        )
        post_id = store.new_entry(
            "POST",
            f"http://app.test/workflow/{kind}/account-prefs",
            {"content-type": "application/json"},
            b'{"theme":"dark"}',
        )
        assert post_id is not None
        store.complete_entry(
            post_id,
            200,
            {"content-type": "application/json"},
            b'{"user":"alice","theme":"dark","role":"member"}',
            4.0,
        )

    entries = {e.url + "|" + e.method: e for e in store.all_entries()}
    open_target = _entry_to_check_target(entries["http://app.test/workflow/open/account-prefs|POST"], store=store)
    trap_target = _entry_to_check_target(entries["http://app.test/workflow/echo_trap/account-prefs|POST"], store=store)
    assert open_target.known_read_urls == ["http://app.test/workflow/open/account-prefs"]
    assert trap_target.known_read_urls == ["http://app.test/workflow/echo_trap/account-prefs"]

    persisted_role = {"open": "member"}

    async def fake_send(client, method, url, headers, body=None, **kw):
        is_open = "/open/" in url
        if method == "POST":
            payload = json.loads(body or "{}")
            # Both open and echo_trap use a typed DTO serializer (unknown dastmaecho* keys are dropped!)
            role = payload.get("role", persisted_role["open"] if is_open else "member")
            if is_open and "role" in payload:
                persisted_role["open"] = payload["role"]
            return _mock_resp(
                200,
                json.dumps({"user": "alice", "theme": payload.get("theme", "dark"), "role": role}),
                content_type="application/json",
            )
        # GET re-read: open persisted 'admin', whereas echo_trap still returns 'member'!
        current_role = persisted_role["open"] if is_open else "member"
        return _mock_resp(
            200,
            json.dumps({"user": "alice", "theme": "dark", "role": current_role}),
            content_type="application/json",
        )

    single_probe = [{
        "param_name": "role",
        "param_location": "body",
        "probe_value": "admin",
        "test_type": "mass_assignment",
        "description": "escalate role",
        "_deterministic": True,
    }]

    with patch("dast.agents.business_logic_agent._send", side_effect=fake_send), \
         patch("dast.agents.business_logic_agent._deterministic_probes", return_value=single_probe), \
         patch("dast.agents.business_logic_agent._response_informed_probes", return_value=[]), \
         patch("dast.agents.business_logic_agent._llm_hint_probes", new=AsyncMock(return_value=[])):
        open_findings = await BusinessLogicAgent().run(open_target, MagicMock())
        trap_findings = await BusinessLogicAgent().run(trap_target, MagicMock())

    assert len(open_findings) == 1
    assert open_findings[0].confirmed is True
    assert open_findings[0].bypass_validation is True
    assert "Persisted: re-read http://app.test/workflow/open/account-prefs" in open_findings[0].evidence

    assert len(trap_findings) == 1
    assert trap_findings[0].confirmed is False
    assert trap_findings[0].bypass_validation is False
    assert trap_findings[0].needs_review is True
    assert "echoed, not persisted" in trap_findings[0].evidence
