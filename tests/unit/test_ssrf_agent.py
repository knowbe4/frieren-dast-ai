"""
Unit tests for SsrfAgent — OOB callback + inline internal-response detection.

HTTP layer mocked via dast.agents.ssrf_agent._send. The collaborator (OOB
listener) is a lightweight fake exposing issue_token/was_hit/host/port, since
the real one binds a real socket. The mutator is patched to return None by
default (bypass scenario overrides this per-test).
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from dast.agents.ssrf_agent import SsrfAgent
from dast.scanners.active_checks import CheckTarget


# ── regression: url_param_keywords must be SEPARATE list entries ──────────────
# A YAML indentation bug folded "import/avatar/feed/attachment/document" into
# one mangled string under the previous "- location" item, so none of them were
# usable as keywords. Loading the YAML must yield each as its own entry.

def test_url_param_keywords_are_separate_entries():
    from dast.payloads.loader import get_value

    kws = get_value("ssrf", "url_param_keywords") or []
    for expected in ("location", "import", "avatar", "feed", "attachment", "document"):
        assert expected in kws, f"{expected!r} must be a separate keyword, got {kws!r}"
    # the old mangled fold must never reappear
    assert not any(" " in k for k in kws)


def _target(url="https://example.com/fetch?url=http://example.com", method="GET", params=None, body=None):
    return CheckTarget(
        method=method,
        url=url,
        headers={"content-type": "application/json"},
        body=body,
        params=params or [{"name": "url", "location": "query", "value": "http://example.com"}],
    )


def _resp(status=200, text=""):
    m = MagicMock()
    m.status_code = status
    m.text = text
    return m


class _FakeCollaborator:
    """Fake OOB listener — no real socket. Tracks hit tokens explicitly."""

    def __init__(self, hit_tokens=None):
        self._hit_tokens = set(hit_tokens or [])
        self._issued = 0
        self.host = "127.0.0.1"
        self.port = 9999

    def issue_token(self):
        self._issued += 1
        return f"tok{self._issued}"

    def was_hit(self, token):
        return token in self._hit_tokens


@pytest.fixture(autouse=True)
def _no_mutation(monkeypatch):
    async def _none(*a, **k):
        return None
    monkeypatch.setattr("dast.agents.ssrf_agent.next_payload", _none)


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    async def _fast_sleep(*a, **k):
        return None
    monkeypatch.setattr("dast.agents.ssrf_agent.asyncio.sleep", _fast_sleep)


@pytest.fixture(autouse=True)
def _url_param_keywords(monkeypatch):
    monkeypatch.setattr("dast.agents.ssrf_agent.get_value", lambda category, key, *a, **k: (
        ["url", "callback", "webhook"] if key == "url_param_keywords" else None
    ))


# ── no collaborator: agent no-ops ───────────────────────────────────────────

@pytest.mark.asyncio
async def test_no_collaborator_returns_no_findings():
    target = _target()
    findings = await SsrfAgent().run(target, MagicMock(), collaborator=None)
    assert findings == []


# ── no url-like params: agent no-ops ────────────────────────────────────────

@pytest.mark.asyncio
async def test_no_url_like_params_returns_no_findings():
    target = _target(
        url="https://example.com/search?q=hello",
        params=[{"name": "q", "location": "query", "value": "hello"}],
    )
    collaborator = _FakeCollaborator()

    findings = await SsrfAgent().run(target, MagicMock(), collaborator=collaborator)

    assert findings == []


# ── positive: OOB callback received ─────────────────────────────────────────

@pytest.mark.asyncio
async def test_oob_callback_confirms_ssrf(monkeypatch):
    target = _target()
    # First issued token ("tok1") is the one that gets "hit".
    collaborator = _FakeCollaborator(hit_tokens={"tok1"})
    monkeypatch.setattr(
        "dast.agents.ssrf_agent.get_filtered_payloads",
        lambda *a, **k: ["http://{{COLLAB_HOST}}:{{COLLAB_PORT}}/{{TOKEN}}"],
    )

    async def fake_send(client, method, url, headers, body):
        return _resp(200, "ok")

    with patch("dast.agents.ssrf_agent._send", side_effect=fake_send):
        findings = await SsrfAgent().run(target, MagicMock(), collaborator=collaborator)

    assert len(findings) == 1
    assert findings[0].attack_type == "ssrf"
    assert findings[0].cwe == "CWE-918"
    assert "OOB callback" in findings[0].evidence


# ── positive: inline internal response signature ────────────────────────────

@pytest.mark.asyncio
async def test_internal_response_signature_detected(monkeypatch):
    target = _target()
    collaborator = _FakeCollaborator(hit_tokens=set())  # never hit — force inline path
    monkeypatch.setattr(
        "dast.agents.ssrf_agent.get_filtered_payloads",
        lambda *a, **k: ["http://169.254.169.254/latest/meta-data/"],
    )
    monkeypatch.setattr(
        "dast.agents.ssrf_agent.get_value",
        lambda category, key, *a, **k: (
            ["url", "callback", "webhook"] if key == "url_param_keywords"
            else (["ami-id", "instance-id"] if key == "internal_response_signatures" else None)
        ),
    )

    async def fake_send(client, method, url, headers, body):
        return _resp(200, '{"data": "ami-id: ami-0abcd1234"}')

    with patch("dast.agents.ssrf_agent._send", side_effect=fake_send):
        findings = await SsrfAgent().run(target, MagicMock(), collaborator=collaborator)

    assert len(findings) == 1
    assert "Internal Response Detected" in findings[0].title
    assert findings[0].bypass_validation is False


# ── negative: clean response, no callback ───────────────────────────────────

@pytest.mark.asyncio
async def test_clean_response_no_finding(monkeypatch):
    target = _target()
    collaborator = _FakeCollaborator(hit_tokens=set())
    monkeypatch.setattr(
        "dast.agents.ssrf_agent.get_filtered_payloads",
        lambda *a, **k: ["http://{{COLLAB_HOST}}:{{COLLAB_PORT}}/{{TOKEN}}"],
    )

    async def fake_send(client, method, url, headers, body):
        return _resp(200, "ok")

    with patch("dast.agents.ssrf_agent._send", side_effect=fake_send):
        findings = await SsrfAgent().run(target, MagicMock(), collaborator=collaborator)

    assert findings == []


# ── WAF block then bypass via mutator ───────────────────────────────────────

@pytest.mark.asyncio
async def test_waf_block_then_bypass_records_waf_bypass(monkeypatch):
    from dast.ai.mutator import MutationResult

    target = _target()
    collaborator = _FakeCollaborator(hit_tokens={"tok2"})  # 2nd issued token (mutated payload) hits
    monkeypatch.setattr(
        "dast.agents.ssrf_agent.get_filtered_payloads",
        lambda *a, **k: ["http://{{COLLAB_HOST}}:{{COLLAB_PORT}}/{{TOKEN}}"],
    )
    # Isolate the original scenario: no redirect_chain group appended (5-B-2),
    # so the issued-token sequence stays template → mutation.
    monkeypatch.setattr(
        "dast.agents.ssrf_agent.get_payloads",
        lambda category, group: [],
    )

    async def fake_send(client, method, url, headers, body):
        return _resp(403, "Request blocked by WAF")

    monkeypatch.setattr(
        "dast.agents.ssrf_agent.next_payload",
        lambda *a, **k: _mutation_coro(),
    )

    async def _mutation_coro():
        return MutationResult(action="mutate", payload="http://{{COLLAB_HOST}}:{{COLLAB_PORT}}/{{TOKEN}}", rationale="decimal-encode IP")

    agent = SsrfAgent()
    observed = []
    agent.observe = lambda *a, **kw: observed.append((a, kw))

    with patch("dast.agents.ssrf_agent._send", side_effect=fake_send):
        findings = await agent.run(target, MagicMock(), collaborator=collaborator)

    assert len(findings) == 1
    assert any(a and a[0] == "waf_bypass" for a, _ in observed)


# ── body location injection ─────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_body_location_injection_oob_callback(monkeypatch):
    import json
    target = _target(
        url="https://example.com/api/webhook",
        method="POST",
        body=json.dumps({"webhook": "http://example.com"}),
        params=[{"name": "webhook", "location": "body", "value": "http://example.com"}],
    )
    collaborator = _FakeCollaborator(hit_tokens={"tok1"})
    monkeypatch.setattr(
        "dast.agents.ssrf_agent.get_filtered_payloads",
        lambda *a, **k: ["http://{{COLLAB_HOST}}:{{COLLAB_PORT}}/{{TOKEN}}"],
    )

    async def fake_send(client, method, url, headers, body):
        return _resp(200, "ok")

    with patch("dast.agents.ssrf_agent._send", side_effect=fake_send):
        findings = await SsrfAgent().run(target, MagicMock(), collaborator=collaborator)

    assert len(findings) == 1
    assert findings[0].parameter == "webhook"


# ── redirect-chain bypass + metadata impact (5-B-2) ──────────────────────────

@pytest.mark.asyncio
async def test_redirect_chain_follow_confirms_critical(monkeypatch):
    """The 302 was FOLLOWED: the second-stage /follow/<token> request landed on
    the collaborator → critical allowlist-bypass finding, bypass_validation."""
    target = _target()
    collaborator = _FakeCollaborator(hit_tokens=set())
    monkeypatch.setattr(
        "dast.agents.ssrf_agent.get_filtered_payloads",
        lambda *a, **k: [],
    )
    # Only the follow-proving redirect template ({{TOKEN}} appears twice: the
    # initial /redirect/<token> and the followed /follow/<token>).
    monkeypatch.setattr(
        "dast.agents.ssrf_agent.get_payloads",
        lambda category, group: (
            ["http://{{COLLAB_HOST}}:{{COLLAB_PORT}}/redirect/{{TOKEN}}"
             "?to=http%3A%2F%2F{{COLLAB_HOST}}%3A{{COLLAB_PORT}}%2Ffollow%2F{{TOKEN}}"]
            if group == "redirect_chain" else []
        ),
    )

    issued: list = []

    def fake_issue():
        issued.append(f"tok{len(issued) + 1}")
        return issued[-1]

    collaborator.issue_token = fake_issue  # type: ignore[method-assign]
    collaborator._hit_tokens.add("follow/tok1")  # the fetch followed the 302

    async def fake_send(client, method, url, headers, body):
        return _resp(200, "fetched fine")

    with patch("dast.agents.ssrf_agent._send", side_effect=fake_send):
        findings = await SsrfAgent().run(target, MagicMock(), collaborator=collaborator)

    assert len(findings) == 1
    f = findings[0]
    assert f.title == "SSRF via Redirect-Chain Allowlist Bypass"
    assert f.severity == "critical" and f.confirmed is not False
    assert f.bypass_validation is True
    assert "follow/tok1" in f.evidence


@pytest.mark.asyncio
async def test_metadata_hit_attaches_redacted_impact(monkeypatch):
    """In-band metadata signature → finding carries extracted_data with the
    body capped and credential-shaped values redacted."""
    target = _target()
    collaborator = _FakeCollaborator(hit_tokens=set())
    monkeypatch.setattr(
        "dast.agents.ssrf_agent.get_filtered_payloads",
        lambda *a, **k: ["http://169.254.169.254/latest/meta-data/iam/security-credentials/"],
    )
    monkeypatch.setattr(
        "dast.agents.ssrf_agent.get_payloads",
        lambda category, group: [],
    )
    monkeypatch.setattr(
        "dast.agents.ssrf_agent.get_value",
        lambda category, key, *a, **k: (
            ["url"] if key == "url_param_keywords"
            else (["AccessKeyId"] if key == "internal_response_signatures" else None)
        ),
    )
    leak = (
        '{"Code": "Success", "AccessKeyId": "AKIAIOSFODNN7EXAMPLE"}\n'
        '"SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}'
    )

    async def fake_send(client, method, url, headers, body):
        return _resp(200, leak)

    with patch("dast.agents.ssrf_agent._send", side_effect=fake_send):
        findings = await SsrfAgent().run(target, MagicMock(), collaborator=collaborator)

    assert len(findings) == 1
    f = findings[0]
    assert f.extracted_data and "metadata_body" in f.extracted_data
    body = f.extracted_data["metadata_body"]
    assert len(body) <= 800
    assert "wJalrXUtnFEMI/K7MDENG" not in body      # full secret gone
    assert "[redacted]" in body                      # shape-preserved redaction
    assert "AccessKeyId" in body                     # structure still readable


def _metadata_setup(monkeypatch):
    monkeypatch.setattr(
        "dast.agents.ssrf_agent.get_filtered_payloads",
        lambda *a, **k: ["http://169.254.169.254/latest/meta-data/iam/security-credentials/web"],
    )
    monkeypatch.setattr("dast.agents.ssrf_agent.get_payloads", lambda category, group: [])
    monkeypatch.setattr(
        "dast.agents.ssrf_agent.get_value",
        lambda category, key, *a, **k: (
            ["url"] if key == "url_param_keywords"
            else (["AccessKeyId"] if key == "internal_response_signatures" else None)
        ),
    )


_IMDS_CREDS = (
    '{"Code": "Success", "Type": "AWS-HMAC", "AccessKeyId": "ASIAIOSFODNN7EXAMPLE",'
    ' "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",'
    ' "Token": "IQoJb3JpZ2luX2VjEXAMPLETOKENVALUE", "Expiration": "2026-12-10T00:00:00Z"}'
)


@pytest.mark.asyncio
async def test_structural_metadata_absent_from_baseline_is_deterministic(monkeypatch):
    """A full IMDS credentials document that the original request does
    not return proves the fetch — bypass_validation, structure recorded, redacted."""
    _metadata_setup(monkeypatch)

    async def fake_send(client, method, url, headers, body):
        return _resp(200, _IMDS_CREDS if "169.254.169.254" in url else '{"ok": true}')

    with patch("dast.agents.ssrf_agent._send", side_effect=fake_send):
        findings = await SsrfAgent().run(_target(), MagicMock(),
                                         collaborator=_FakeCollaborator(hit_tokens=set()))
    (f,) = findings
    assert f.bypass_validation is True
    assert f.extracted_data["structure"] == "aws_iam_credentials"
    assert "wJalrXUtnFEMI/K7MDENG" not in f.extracted_data["metadata_body"]
    assert "aws_iam_credentials" in f.evidence


@pytest.mark.asyncio
async def test_structure_already_in_baseline_is_not_proof(monkeypatch):
    _metadata_setup(monkeypatch)

    async def fake_send(client, method, url, headers, body):
        return _resp(200, _IMDS_CREDS)  # a page that always shows this document

    with patch("dast.agents.ssrf_agent._send", side_effect=fake_send):
        findings = await SsrfAgent().run(_target(), MagicMock(),
                                         collaborator=_FakeCollaborator(hit_tokens=set()))
    (f,) = findings
    assert f.bypass_validation is False
    assert "structure" not in f.extracted_data


def test_metadata_structure_shapes() -> None:
    from dast.agents.ssrf_sinks import metadata_structure as _metadata_structure
    assert _metadata_structure(_IMDS_CREDS) == "aws_iam_credentials"
    assert _metadata_structure("ami-id\nhostname\ninstance-id\nlocal-ipv4\n") == "aws_metadata_index"
    assert _metadata_structure("instance/\nproject/\n") == "gcp_metadata_index"
    assert _metadata_structure(
        '{"compute": {"azEnvironment": "AzurePublicCloud", "vmId": "v", "subscriptionId": "s"}}'
    ) == "azure_instance_metadata"
    # A lone signature or an echoed URL is not a document.
    assert _metadata_structure('{"AccessKeyId": "x"}') is None
    assert _metadata_structure("could not fetch http://169.254.169.254/latest/meta-data/") is None


@pytest.mark.asyncio
async def test_batch_oob_polling_sleeps_once_and_skips_mutator_on_200(monkeypatch):
    """Multiple OOB templates must use ONE consolidated settle sleep per param
    (not one sleep per payload), still detect delayed callbacks arriving during
    that settle window, and never call next_payload on clean 200 OK responses."""
    target = _target()
    collaborator = _FakeCollaborator(hit_tokens=set())
    sleep_calls: list = []
    mutator_calls: list = []

    async def fake_sleep(seconds):
        sleep_calls.append(seconds)
        # Simulate a delayed OOB callback arriving during the single settle wait.
        collaborator._hit_tokens.add("tok2")

    async def fake_mutator(*args, **kwargs):
        mutator_calls.append(args)
        return None

    monkeypatch.setattr("dast.agents.ssrf_agent.asyncio.sleep", fake_sleep)
    monkeypatch.setattr("dast.agents.ssrf_agent.next_payload", fake_mutator)
    monkeypatch.setattr(
        "dast.agents.ssrf_agent.get_filtered_payloads",
        lambda *a, **k: [
            "http://{{COLLAB_HOST}}:{{COLLAB_PORT}}/{{TOKEN}}",
            "http://{{COLLAB_HOST}}:{{COLLAB_PORT}}/alt/{{TOKEN}}",
            "http://{{COLLAB_HOST}}:{{COLLAB_PORT}}/third/{{TOKEN}}",
        ],
    )
    monkeypatch.setattr("dast.agents.ssrf_agent.get_payloads", lambda category, group: [])

    async def fake_send(client, method, url, headers, body):
        return _resp(200, "ok")

    with patch("dast.agents.ssrf_agent._send", side_effect=fake_send):
        findings = await SsrfAgent().run(target, MagicMock(), collaborator=collaborator)

    assert len(findings) == 1
    assert findings[0].bypass_validation is True
    assert len(sleep_calls) == 1
    assert mutator_calls == []
