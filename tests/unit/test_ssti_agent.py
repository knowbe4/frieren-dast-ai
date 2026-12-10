"""
Unit tests for SstiAgent — server-side template injection with engine
fingerprinting. HTTP layer mocked via dast.agents.ssti_agent._send.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from dast.agents.ssti_agent import SstiAgent, _derive_confirmation
from dast.scanners.active_checks import CheckTarget


def _target(url="https://example.com/render?name=alice", method="GET", params=None, discovery_context=None):
    return CheckTarget(
        method=method,
        url=url,
        headers={"content-type": "text/html"},
        body=None,
        params=params or [{"name": "name", "location": "query", "value": "alice"}],
        discovery_context=discovery_context,
    )


def _resp(status=200, text=""):
    m = MagicMock()
    m.status_code = status
    m.text = text
    return m


@pytest.fixture(autouse=True)
def _detection_payloads(monkeypatch):
    monkeypatch.setattr(
        "dast.agents.ssti_agent.get_payloads",
        lambda category, group: (["{{8887*8893}}"] if group == "detection" else []),
    )


# ── positive: arithmetic canary evaluated ───────────────────────────────────

_CONFIRM_PAYLOAD = "{{9109*9127}}"
_CONFIRM_RESULT = "83137843"


def _scripted_send(responses, baseline="<p>Hello alice</p>", default="<p>Hello alice</p>", calls=None):
    """Transport keyed on the forwarded ``payload`` kwarg. The clean baseline is
    sent WITHOUT a payload kwarg, so ``payload is None`` identifies it."""

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        if calls is not None:
            calls.append(payload)
        if payload is None:
            return None if baseline is None else _resp(200, baseline)
        return _resp(200, responses.get(payload, default))

    return fake_send


@pytest.mark.asyncio
async def test_arithmetic_canary_evaluated_detected():
    """Both the canary and the derived second expression evaluate, neither result
    is on the clean baseline -> deterministic confirmation."""
    target = _target()
    calls = []
    fake_send = _scripted_send({
        "{{8887*8893}}": "<p>Result: 79032091</p>",
        _CONFIRM_PAYLOAD: f"<p>Result: {_CONFIRM_RESULT}</p>",
    }, calls=calls)

    with patch("dast.agents.ssti_agent._send", side_effect=fake_send):
        findings = await SstiAgent().run(target, MagicMock())

    assert len(findings) == 1
    assert findings[0].attack_type == "ssti"
    assert findings[0].cwe == "CWE-1336"
    assert findings[0].confirmed is True
    assert findings[0].bypass_validation is True
    assert _CONFIRM_PAYLOAD in findings[0].evidence
    # Exactly: canary + one baseline + one confirmation request.
    assert calls == ["{{8887*8893}}", None, _CONFIRM_PAYLOAD]


@pytest.mark.asyncio
async def test_expected_value_already_on_baseline_not_confirmed():
    """The page already shows 79032091 (an order number, a counter) — the probe
    'matching' it proves nothing."""
    target = _target()
    page = "<p>Order 79032091 for alice</p>"
    fake_send = _scripted_send({
        "{{8887*8893}}": page,
        _CONFIRM_PAYLOAD: f"<p>{_CONFIRM_RESULT}</p>",
    }, baseline=page, default=page)

    with patch("dast.agents.ssti_agent._send", side_effect=fake_send):
        findings = await SstiAgent().run(target, MagicMock())

    assert findings == []


@pytest.mark.asyncio
async def test_second_expression_not_evaluated_not_confirmed():
    """The first result appears (coincidence / stale stored value) but the fresh
    second expression does not evaluate -> no confirmed finding."""
    target = _target()
    calls = []
    fake_send = _scripted_send({"{{8887*8893}}": "<p>Result: 79032091</p>"}, calls=calls)

    with patch("dast.agents.ssti_agent._send", side_effect=fake_send):
        findings = await SstiAgent().run(target, MagicMock())

    assert findings == []
    assert _CONFIRM_PAYLOAD in calls
    assert calls.count(None) == 1  # baseline still fetched only once per param


@pytest.mark.asyncio
async def test_second_expression_echoed_literally_not_confirmed():
    """The second expression comes back verbatim next to its 'result' — the page
    stores/echoes input rather than evaluating it."""
    target = _target()
    fake_send = _scripted_send({
        "{{8887*8893}}": "<p>Result: 79032091</p>",
        _CONFIRM_PAYLOAD: f"<p>You sent {_CONFIRM_PAYLOAD} = {_CONFIRM_RESULT}</p>",
    })

    with patch("dast.agents.ssti_agent._send", side_effect=fake_send):
        findings = await SstiAgent().run(target, MagicMock())

    assert findings == []


@pytest.mark.asyncio
async def test_baseline_unavailable_not_confirmed():
    target = _target()
    fake_send = _scripted_send({
        "{{8887*8893}}": "<p>Result: 79032091</p>",
        _CONFIRM_PAYLOAD: f"<p>Result: {_CONFIRM_RESULT}</p>",
    }, baseline=None)

    with patch("dast.agents.ssti_agent._send", side_effect=fake_send):
        findings = await SstiAgent().run(target, MagicMock())

    assert findings == []


@pytest.mark.asyncio
async def test_expected_value_inside_longer_number_not_detected():
    """79032091 embedded in a longer number is not an evaluation result."""
    target = _target()
    calls = []
    fake_send = _scripted_send({"{{8887*8893}}": "<p>Tracking 1790320915</p>"}, calls=calls)

    with patch("dast.agents.ssti_agent._send", side_effect=fake_send):
        findings = await SstiAgent().run(target, MagicMock())

    assert findings == []
    assert _CONFIRM_PAYLOAD not in calls  # no hit -> no confirmation request


def test_derive_confirmation_keeps_delimiter_syntax():
    assert _derive_confirmation("{{8887*8893}}", "79032091") == ("{{9109*9127}}", "83137843")
    assert _derive_confirmation("${8887*8893}", "79032091") == ("${9109*9127}", "83137843")
    assert _derive_confirmation("{{8887*'8893'}}", "79032091") == ("{{9109*'9127'}}", "83137843")
    assert _derive_confirmation("%7B%7B8887*8893%7D%7D", "79032091") == (
        "%7B%7B9109*9127%7D%7D", "83137843")
    assert _derive_confirmation("{% raw %}{{8887*8893}}{% endraw %} and {{8887*8893}}", "79032091") == (
        "{% raw %}{{9109*9127}}{% endraw %} and {{9109*9127}}", "83137843")
    assert _derive_confirmation("{{9173*9181}}", "84217313") == ("{{9109*9127}}", "83137843")
    assert _derive_confirmation("{{'dast'~'ssti'}}", "dastssti") == ("{{'frnq'~'zvtx'}}", "frnqzvtx")


def test_derive_confirmation_avoids_reusing_operands_and_rejects_mismatch():
    # A payload already using the first confirmation pair falls back to the second.
    assert _derive_confirmation("{{9109*9127}}", "83137843") == ("{{9137*9151}}", "83612687")
    # Operands that do not produce the expected result -> cannot reproduce faithfully.
    assert _derive_confirmation("{{8887*8893}}", "12345") is None
    assert _derive_confirmation("{{request|attr('x')}}", "") is None


# ── negative: payload echoed, not evaluated ─────────────────────────────────

@pytest.mark.asyncio
async def test_payload_echoed_not_evaluated_no_finding():
    target = _target()

    async def fake_send(client, method, url, headers, body, payload=None):
        return _resp(200, "<p>Hello {{8887*8893}}</p>")

    with patch("dast.agents.ssti_agent._send", side_effect=fake_send):
        findings = await SstiAgent().run(target, MagicMock())

    assert findings == []


# ── negative: clean response ────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_clean_response_no_finding():
    target = _target()

    async def fake_send(client, method, url, headers, body, payload=None):
        return _resp(200, "<p>Hello alice</p>")

    with patch("dast.agents.ssti_agent._send", side_effect=fake_send):
        findings = await SstiAgent().run(target, MagicMock())

    assert findings == []


# ── positive: template engine error disclosure ──────────────────────────────

_ENGINE_ERROR_PAGE = "jinja2.exceptions.UndefinedError: 'x' is undefined"


@pytest.mark.asyncio
async def test_engine_error_disclosure_detected():
    """The error appears only when the payload is sent — attributable."""
    target = _target()
    fake_send = _scripted_send({}, baseline="<p>Hello alice</p>", default=_ENGINE_ERROR_PAGE)

    with patch("dast.agents.ssti_agent._send", side_effect=fake_send):
        findings = await SstiAgent().run(target, MagicMock())

    assert len(findings) == 1
    assert "Error Disclosure" in findings[0].title
    assert findings[0].severity == "medium"
    assert findings[0].bypass_validation is False


@pytest.mark.asyncio
async def test_engine_error_already_on_baseline_suppressed():
    """The clean page already shows the template error — not caused by the payload."""
    target = _target()
    calls = []
    fake_send = _scripted_send({}, baseline=_ENGINE_ERROR_PAGE, default=_ENGINE_ERROR_PAGE, calls=calls)

    with patch("dast.agents.ssti_agent._send", side_effect=fake_send):
        findings = await SstiAgent().run(target, MagicMock())

    assert findings == []
    assert calls.count(None) == 1  # baseline fetched once, reused across probes


# ── engine fingerprint from tech stack restricts probes ─────────────────────

@pytest.mark.asyncio
async def test_known_jinja2_engine_skips_non_matching_evasive_canaries(monkeypatch):
    class _FakeDiscoveryContext:
        technologies = ["Flask", "Jinja2"]

    target = _target(discovery_context=_FakeDiscoveryContext())
    seen_payloads = []

    async def fake_send(client, method, url, headers, body, payload=None):
        seen_payloads.append(payload)
        return _resp(200, "<p>Hello alice</p>")

    with patch("dast.agents.ssti_agent._send", side_effect=fake_send):
        await SstiAgent().run(target, MagicMock())

    # Freemarker-only evasive canary must never be sent once jinja2 is known.
    assert "${8887?c?number * 8893}" not in seen_payloads


# ── no injectable params ────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_no_injectable_params_no_op():
    target = _target(params=[{"name": "confirm", "location": "query", "value": "true", "type": "boolean"}])

    findings = await SstiAgent().run(target, MagicMock())

    assert findings == []


# ── body/JSON param injection (the multi-location fix) ───────────────────────

@pytest.mark.asyncio
async def test_body_param_injection_reaches_body_not_query(monkeypatch):
    """The agent hardcoded _inject_query — a body/JSON param's SSTI surface was
    never tested. The shared dispatch must inject into the body instead."""
    seen = []

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        seen.append((url, body))
        if "8887*8893" in (body or ""):
            return _resp(200, "79032091")
        if "9109*9127" in (body or ""):
            return _resp(200, "83137843")
        return _resp(200, "greeting")

    monkeypatch.setattr("dast.agents.ssti_agent._send", fake_send)

    target = CheckTarget(
        method="POST", url="https://app.test/api/report",
        headers={"content-type": "application/json"},
        body='{"template": "greeting"}',
        params=[{"name": "template", "location": "body", "value": "greeting"}],
    )
    findings = await SstiAgent().run(target, MagicMock())

    assert findings, "body-param SSTI must be detected"
    url, body = seen[0]
    assert url == "https://app.test/api/report"          # URL untouched
    assert "8887*8893" in (body or "")                    # payload went into the body
    assert "8887*8893" not in url
    assert any("9109*9127" in (sent_body or "") for _, sent_body in seen)  # confirmation also in body


# ── discovery context: structured TechStack, not a flat technologies list ────

@pytest.mark.asyncio
async def test_structured_discovery_context_does_not_crash(monkeypatch):
    """Regression: SstiAgent read ``DiscoveryContext.technologies``, which does
    not exist (the model carries a TechStack). The resulting AttributeError was
    swallowed by run_safe, so SSTI silently never ran on any discovered host."""
    from dast.discovery.models import DiscoveryContext, TechStack

    async def fake_send(client, method, url, headers, body, payload=None):
        return _resp(200, "<p>Hello alice</p>")

    monkeypatch.setattr("dast.agents.ssti_agent._send", fake_send)
    target = _target(discovery_context=DiscoveryContext(
        host="example.com",
        tech_stack=TechStack(framework="Flask", language="Python", template_engine="Jinja2"),
    ))

    findings = await SstiAgent().run(target, MagicMock())
    assert findings == []


# ── partial payload reflection is not evaluation ───────────────────────────

_FM_CLASSLOADER = "<#assign classloader=object.class.forName('java.lang.Runtime')>${classloader}"


def _sql_error_echo(payload: str) -> str:
    """MySQL quotes the input from its first ``'`` on — a FRAGMENT of the payload,
    so the verbatim ``payload in body`` guard does not fire."""
    tail = payload[payload.index("'"):] if "'" in payload else payload
    return ("<pre>You have an error in your SQL syntax; check the manual that "
            f"corresponds to your MariaDB server version for the right syntax to use "
            f"near '{tail}'' at line 1</pre>")


@pytest.mark.asyncio
async def test_introspection_marker_reflected_from_payload_fragment_not_confirmed():
    """Live FP on DVWA /sqli/ (PHP): the SQL error echoed
    ``java.lang.Runtime')>${classloader}`` and the FreeMarker probe reported
    critical SSTI. A detector token that is part of the payload proves nothing."""
    from dast.agents.ssti_agent import _INTROSPECTION_PROBES
    responses = {p["payload"]: _sql_error_echo(p["payload"]) for p in _INTROSPECTION_PROBES}
    fake_send = _scripted_send(responses)

    with patch("dast.agents.ssti_agent._send", side_effect=fake_send):
        findings = await SstiAgent().run(_target(), MagicMock())

    assert findings == []


@pytest.mark.asyncio
async def test_freemarker_class_render_still_confirmed():
    """The real FreeMarker output of ``${classloader}`` is ``class java.lang.Runtime``,
    which is not text from the payload — still a confirmed finding."""
    fake_send = _scripted_send({_FM_CLASSLOADER: "<p>Hello class java.lang.Runtime</p>"})

    with patch("dast.agents.ssti_agent._send", side_effect=fake_send):
        findings = await SstiAgent().run(_target(), MagicMock())

    assert len(findings) == 1
    assert findings[0].payload == _FM_CLASSLOADER
    assert findings[0].bypass_validation is True


@pytest.mark.asyncio
async def test_engine_error_name_reflected_from_payload_not_reported(monkeypatch):
    """``freemarker.template`` echoed back from the payload is not an engine error."""
    payload = '${"freemarker.template.utility.Execute"?new()(\'id\')}'
    monkeypatch.setattr("dast.agents.ssti_agent.get_payloads",
                        lambda category, group: [payload] if group == "detection" else [])
    fake_send = _scripted_send({payload: _sql_error_echo('"freemarker.template.utility.Execute"?new()')})

    with patch("dast.agents.ssti_agent._send", side_effect=fake_send):
        findings = await SstiAgent().run(_target(), MagicMock())

    assert findings == []


@pytest.mark.asyncio
async def test_javascript_tech_does_not_pin_java_engines():
    """"javascript" contains "java": the substring check pinned every web stack to
    jinja2/freemarker/el and skipped twig probes on PHP apps."""
    class _Ctx:
        technologies = ["PHP", "Apache", "JavaScript"]

    seen = []

    async def fake_send(client, method, url, headers, body, payload=None):
        seen.append(payload)
        return _resp(200, "<p>Hello alice</p>")

    with patch("dast.agents.ssti_agent._send", side_effect=fake_send):
        await SstiAgent().run(_target(discovery_context=_Ctx()), MagicMock())

    assert any(p and "_self.env" in p for p in seen)  # twig introspection probed


@pytest.mark.asyncio
async def test_introspection_payload_json_echo_not_confirmed():
    """Live FP on Juice Shop /rest/products/reviews: the API echoed the payload in
    JSON, doubling its backslashes, so neither the verbatim echo guard nor a raw
    substring check recognised ``Twig\\\\Extension\\\\CoreExtension`` as reflection."""
    import json
    from dast.agents.ssti_agent import _INTROSPECTION_PROBES
    responses = {p["payload"]: json.dumps({"status": "success", "data": {"message": p["payload"]}})
                 for p in _INTROSPECTION_PROBES}
    fake_send = _scripted_send(responses, baseline='{"status":"success","data":{"message":"ok"}}',
                               default='{"status":"success","data":{"message":"ok"}}')

    with patch("dast.agents.ssti_agent._send", side_effect=fake_send):
        findings = await SstiAgent().run(_target(), MagicMock())

    assert findings == []


@pytest.mark.asyncio
async def test_twig_resolved_extension_render_confirmed():
    from dast.agents.ssti_agent import _INTROSPECTION_PROBES
    twig = next(p["payload"] for p in _INTROSPECTION_PROBES if p["engine"] == "twig")
    fake_send = _scripted_send({twig: "Object of class Twig\\Extension\\CoreExtension "
                                      "could not be converted to string"})

    with patch("dast.agents.ssti_agent._send", side_effect=fake_send):
        findings = await SstiAgent().run(_target(), MagicMock())

    assert len(findings) == 1 and findings[0].payload == twig


# ── stored-and-rendered SSTI: baseline taken before the first payload ───────

def _stored_render_send(calls):
    """Stateful target: every request stores the submitted value (a comment)
    and the response renders the whole list, evaluating ``{{a*b}}``. After the
    first payload every later response, including a clean one, carries the
    product — so only a baseline taken BEFORE any payload is really clean."""
    import re as _re
    from urllib.parse import parse_qs, urlparse

    stored = []
    expr = _re.compile(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}")

    async def fake_send(client, method, url, headers, body, payload=None, timeout=None):
        calls.append(payload)
        value = (parse_qs(urlparse(url).query).get("name") or [""])[0]
        stored.append(value)
        rendered = "".join(
            f"<li>{expr.sub(lambda m: str(int(m.group(1)) * int(m.group(2))), v)}</li>"
            for v in stored
        )
        return _resp(200, f"<ul>{rendered}</ul>")

    return fake_send


@pytest.mark.asyncio
async def test_stored_ssti_confirmed_when_lazy_baseline_already_has_product():
    """The lazy baseline is taken after the first payload was stored, so it
    already lists 79032091. The fresh second expression still proves it."""
    target = _target()
    calls = []
    with patch("dast.agents.ssti_agent._send", side_effect=_stored_render_send(calls)):
        findings = await SstiAgent().run(target, MagicMock())

    assert len(findings) == 1
    assert findings[0].title == "Server-Side Template Injection (SSTI)"
    assert findings[0].confirmed is True
    # canary, lazy baseline, second expression, then one stored-result check.
    assert calls == ["{{8887*8893}}", None, _CONFIRM_PAYLOAD, None]


@pytest.mark.asyncio
async def test_clean_param_defers_baseline_until_introspection():
    """No baseline up front: on slow, budget-bound endpoints a request spent
    before the first payload starves later probes and agents."""
    calls = []
    with patch("dast.agents.ssti_agent._send", side_effect=_scripted_send({}, calls=calls)):
        findings = await SstiAgent().run(_target(), MagicMock())

    assert findings == []
    assert calls[0] is not None
    assert calls.count(None) == 1  # memoised: only phase 3 needs it, once


# ── jinja2 globals probe: match the rendered list item, not the bare word ───

def _only_jinja2_globals(monkeypatch):
    import dast.agents.ssti_agent as ssti_mod
    probe = next(p for p in ssti_mod._INTROSPECTION_PROBES if "__globals__" in p["payload"])
    monkeypatch.setattr(ssti_mod, "get_payloads", lambda category, group: [])
    monkeypatch.setattr(ssti_mod, "_INTROSPECTION_PROBES", [probe])
    return probe


@pytest.mark.asyncio
async def test_jinja2_globals_confirmed_when_clean_page_has_bare_word_os(monkeypatch):
    """A clean page with the bare word "os" (a Portuguese article, "Mac OS")
    must not mask the rendered globals list."""
    probe = _only_jinja2_globals(monkeypatch)
    page = "<p>Veja os detalhes do pedido para alice</p>"
    fake_send = _scripted_send(
        {probe["payload"]: page + "<p>[&#39;app&#39;, &#39;os&#39;, &#39;sys&#39;]</p>"},
        baseline=page, default=page,
    )
    with patch("dast.agents.ssti_agent._send", side_effect=fake_send):
        findings = await SstiAgent().run(_target(), MagicMock())

    assert len(findings) == 1
    assert findings[0].title == "Server-Side Template Injection — jinja2 introspection"


@pytest.mark.asyncio
async def test_jinja2_globals_bare_words_on_probe_only_not_confirmed(monkeypatch):
    """Prose that merely gains the words "os"/"sys" is not a rendered globals list."""
    probe = _only_jinja2_globals(monkeypatch)
    fake_send = _scripted_send(
        {probe["payload"]: "<p>Mac OS and sys admins welcome</p>"},
    )
    with patch("dast.agents.ssti_agent._send", side_effect=fake_send):
        findings = await SstiAgent().run(_target(), MagicMock())

    assert findings == []
