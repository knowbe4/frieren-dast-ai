"""Unit tests for BusinessLogicAgent helpers."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from dast.agents.business_logic_agent import (
    BusinessLogicAgent,
    _coerce_probe_value,
    _deterministic_mass_assignment_proof,
    _echo_control_reflected,
    _inject_into_body,
    _inject_into_graphql_variables,
)
from dast.scanners.active_checks import CheckTarget


class TestCoerceProbeValue:
    def test_negative_int(self):
        assert _coerce_probe_value("-1") == -1

    def test_zero(self):
        assert _coerce_probe_value("0") == 0

    def test_float(self):
        assert _coerce_probe_value("-0.01") == pytest.approx(-0.01)

    def test_true(self):
        assert _coerce_probe_value("true") is True

    def test_false(self):
        assert _coerce_probe_value("false") is False

    def test_null(self):
        assert _coerce_probe_value("null") is None

    def test_string_passthrough(self):
        assert _coerce_probe_value("admin") == "admin"

    def test_large_number(self):
        assert _coerce_probe_value("99999999") == 99999999


class TestInjectIntoBody:
    def test_json_existing_field(self):
        body = json.dumps({"amount": 100, "currency": "USD"})
        result = _inject_into_body(body, "amount", "-1", "application/json")
        data = json.loads(result)
        assert data["amount"] == -1
        assert data["currency"] == "USD"

    def test_json_new_field_mass_assignment(self):
        body = json.dumps({"name": "test"})
        result = _inject_into_body(body, "isAdmin", "true", "application/json")
        data = json.loads(result)
        assert data["isAdmin"] is True

    def test_json_numeric_string(self):
        body = json.dumps({"quantity": 5})
        result = _inject_into_body(body, "quantity", "99999999", "application/json")
        data = json.loads(result)
        assert data["quantity"] == 99999999

    def test_form_existing_field(self):
        body = "price=50&item=widget"
        result = _inject_into_body(body, "price", "-1", "application/x-www-form-urlencoded")
        assert "price=-1" in result
        assert "item=widget" in result

    def test_form_new_field(self):
        body = "action=purchase"
        result = _inject_into_body(body, "role", "admin", "application/x-www-form-urlencoded")
        assert "role=admin" in result

    def test_unknown_content_type_with_json_body(self):
        body = json.dumps({"status": "pending"})
        result = _inject_into_body(body, "status", "approved", "")
        data = json.loads(result)
        assert data["status"] == "approved"

    def test_non_json_non_form_returns_none(self):
        result = _inject_into_body("binary_content", "field", "value", "image/png")
        assert result is None

    def test_empty_body_json(self):
        result = _inject_into_body("", "role", "admin", "application/json")
        data = json.loads(result)
        assert data["role"] == "admin"


class TestInjectIntoGraphqlVariables:
    def test_simple_variable(self):
        body = json.dumps({
            "query": "mutation { updateOrder($input: OrderInput!) }",
            "variables": {"orderId": 1, "amount": 100}
        })
        result = _inject_into_graphql_variables(body, "amount", "-50")
        data = json.loads(result)
        assert data["variables"]["amount"] == -50

    def test_dotted_path(self):
        body = json.dumps({
            "query": "mutation { createOrder($input: OrderInput!) }",
            "variables": {"input": {"price": 99, "qty": 1}}
        })
        result = _inject_into_graphql_variables(body, "input.price", "-1")
        data = json.loads(result)
        assert data["variables"]["input"]["price"] == -1

    def test_new_field_mass_assignment(self):
        body = json.dumps({
            "query": "mutation { updateProfile($input: ProfileInput!) }",
            "variables": {"name": "Alice"}
        })
        result = _inject_into_graphql_variables(body, "isAdmin", "true")
        data = json.loads(result)
        assert data["variables"]["isAdmin"] is True

    def test_non_graphql_body_returns_none(self):
        body = json.dumps({"amount": 100})
        result = _inject_into_graphql_variables(body, "amount", "-1")
        assert result is None

    def test_invalid_json_returns_none(self):
        result = _inject_into_graphql_variables("not-json", "field", "value")
        assert result is None


class TestAgentRegistration:
    def test_agent_registered_with_coordinator(self):
        import dast.agents  # noqa: F401 — triggers registration
        from dast.ai.coordinator import Coordinator
        assert "business_logic" in Coordinator.registered_types()


# ── Deterministic mass-assignment proof ──────────────────────────────────────

_PROFILE_BODY = json.dumps({"name": "alice"})
_BASELINE_PROFILE = json.dumps({"id": 7, "email": "alice@example.com", "name": "alice", "role": "user"})
_ESCALATED_PROFILE = json.dumps({"id": 7, "email": "alice@example.com", "name": "alice", "role": "admin"})


def _ma_target(method: str = "PATCH", body: str = _PROFILE_BODY) -> CheckTarget:
    return CheckTarget(
        method=method,
        url="https://app.test/api/profile",
        headers={"content-type": "application/json"},
        body=body,
        params=[{"name": "name", "location": "body", "value": "alice"}],
    )


def _ma_probe(param: str = "role", value: str = "admin", test_type: str = "mass_assignment") -> dict:
    return {
        "param_name": param,
        "param_location": "body",
        "probe_value": value,
        "test_type": test_type,
        "description": f"inject {param}={value}",
        "_deterministic": True,
    }


def _http_resp(status: int, body: str) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status
    resp.text = body
    resp.content = body.encode()
    resp.headers = {"content-type": "application/json"}
    return resp


class TestDeterministicMassAssignmentProof:
    def test_value_change_is_proven(self):
        proof = _deterministic_mass_assignment_proof(
            _ma_probe(), _ma_target(), 200, _BASELINE_PROFILE, 200, _ESCALATED_PROFILE,
        )
        assert proof is not None
        assert proof.evidence == 'role: "user" -> "admin"'
        assert proof.baseline_absent is False
        assert "id" in proof.server_keys

    def test_wrapped_bool_normalized_string_true(self):
        baseline = json.dumps({"data": {"id": 3, "email": "a@x.io", "is_admin": False}})
        probe_text = json.dumps({"data": {"id": 3, "email": "a@x.io", "is_admin": "true"}})
        proof = _deterministic_mass_assignment_proof(
            _ma_probe("is_admin", "true"), _ma_target(), 200, baseline, 200, probe_text,
        )
        assert proof is not None
        assert proof.field_path == "data.is_admin"
        assert proof.evidence == 'data.is_admin: false -> "true"'

    def test_workflow_status_change_is_proven(self):
        baseline = json.dumps({"id": 1, "total": 10, "status": "pending"})
        probe_text = json.dumps({"id": 1, "total": 10, "status": "approved"})
        proof = _deterministic_mass_assignment_proof(
            _ma_probe("status", "approved", "workflow_bypass"),
            _ma_target(method="POST", body=json.dumps({"total": 10})),
            201, baseline, 201, probe_text,
        )
        assert proof is not None
        assert proof.evidence == 'status: "pending" -> "approved"'

    def test_absent_privilege_field_flagged_baseline_absent(self):
        baseline = json.dumps({"id": 7, "email": "alice@example.com", "name": "alice"})
        proof = _deterministic_mass_assignment_proof(
            _ma_probe(), _ma_target(), 200, baseline, 200, _ESCALATED_PROFILE,
        )
        assert proof is not None
        assert proof.baseline_absent is True
        assert proof.old_value == "<absent>"

    @pytest.mark.parametrize("probe_status", [400, 403, 422])
    def test_rejected_on_4xx(self, probe_status):
        assert _deterministic_mass_assignment_proof(
            _ma_probe(), _ma_target(), 200, _BASELINE_PROFILE, probe_status, _ESCALATED_PROFILE,
        ) is None

    def test_rejected_on_non_2xx_baseline(self):
        assert _deterministic_mass_assignment_proof(
            _ma_probe(), _ma_target(), 401, _BASELINE_PROFILE, 200, _ESCALATED_PROFILE,
        ) is None

    def test_rejected_on_validation_errors(self):
        probe_text = json.dumps({
            "id": 7, "email": "alice@example.com", "role": "admin",
            "errors": [{"field": "role", "msg": "not allowed"}],
        })
        assert _deterministic_mass_assignment_proof(
            _ma_probe(), _ma_target(), 200, _BASELINE_PROFILE, 200, probe_text,
        ) is None

    def test_rejected_when_value_did_not_change(self):
        # Baseline already admin -> injection proves nothing
        assert _deterministic_mass_assignment_proof(
            _ma_probe(), _ma_target(), 200, _ESCALATED_PROFILE, 200, _ESCALATED_PROFILE,
        ) is None

    def test_rejected_when_server_kept_its_own_value(self):
        assert _deterministic_mass_assignment_proof(
            _ma_probe(), _ma_target(), 200, _BASELINE_PROFILE, 200, _BASELINE_PROFILE,
        ) is None

    def test_rejected_on_get(self):
        assert _deterministic_mass_assignment_proof(
            _ma_probe(), _ma_target(method="GET"), 200, _BASELINE_PROFILE, 200, _ESCALATED_PROFILE,
        ) is None

    def test_rejected_for_numeric_boundary_type(self):
        assert _deterministic_mass_assignment_proof(
            _ma_probe(test_type="numeric_boundary"), _ma_target(),
            200, _BASELINE_PROFILE, 200, _ESCALATED_PROFILE,
        ) is None

    def test_rejected_on_pure_echo_identical_body(self):
        echo = json.dumps({"name": "alice", "role": "admin"})
        assert _deterministic_mass_assignment_proof(
            _ma_probe(), _ma_target(), 200, _PROFILE_BODY, 200, echo,
        ) is None

    def test_rejected_on_echo_with_only_sent_keys_and_noise(self):
        # Response = sent keys + per-request noise: no entity structure
        baseline = json.dumps({"name": "alice", "timestamp": 1, "success": True})
        probe_text = json.dumps({"name": "alice", "role": "admin", "timestamp": 2, "success": True})
        assert _deterministic_mass_assignment_proof(
            _ma_probe(), _ma_target(), 200, baseline, 200, probe_text,
        ) is None

    def test_rejected_when_field_already_in_original_request(self):
        # Client legitimately controls the field -> only the LLM can judge
        body = json.dumps({"name": "alice", "role": "user"})
        assert _deterministic_mass_assignment_proof(
            _ma_probe(), _ma_target(body=body), 200, _BASELINE_PROFILE, 200, _ESCALATED_PROFILE,
        ) is None

    def test_absent_non_privilege_field_is_ambiguous(self):
        baseline = json.dumps({"id": 7, "email": "alice@example.com", "name": "alice"})
        probe_text = json.dumps({"id": 7, "email": "alice@example.com", "name": "alice", "nickname": "x"})
        assert _deterministic_mass_assignment_proof(
            _ma_probe("nickname", "x"), _ma_target(), 200, baseline, 200, probe_text,
        ) is None


class TestEchoControlReflected:
    def test_marker_reflected(self):
        assert _echo_control_reflected(200, '{"dastmaecho1": "dastmaecho1"}', "dastmaecho1") is True

    def test_marker_dropped(self):
        assert _echo_control_reflected(200, '{"id": 1}', "dastmaecho1") is False

    def test_strict_schema_rejection_is_not_echo(self):
        assert _echo_control_reflected(422, '{"error": "unknown field"}', "dastmaecho1x") is False

    def test_server_error_or_no_response_is_unproven(self):
        assert _echo_control_reflected(500, "", "dastmaecho1") is True
        assert _echo_control_reflected(None, "", "dastmaecho1") is True


async def _run_agent_with_single_probe(probe: dict, target: CheckTarget, fake_send, llm_eval: AsyncMock):
    with patch("dast.agents.business_logic_agent._send", side_effect=fake_send), \
         patch("dast.agents.business_logic_agent._deterministic_probes", return_value=[]), \
         patch("dast.agents.business_logic_agent._response_informed_probes", return_value=[probe]), \
         patch("dast.agents.business_logic_agent._llm_hint_probes", new=AsyncMock(return_value=[])), \
         patch("dast.agents.business_logic_agent._llm_evaluate", new=llm_eval):
        return await BusinessLogicAgent().run(target, MagicMock())


class TestBusinessLogicAgentMassAssignment:
    async def test_confirmed_without_llm(self):
        llm_spy = AsyncMock(side_effect=AssertionError("LLM must not run when the proof holds"))
        state = {"profile": _BASELINE_PROFILE}

        async def fake_send(client, method, url, headers, body=None, **kw):
            if body and '"role"' in body:
                state["profile"] = _ESCALATED_PROFILE  # a real, persisting write
                return _http_resp(200, _ESCALATED_PROFILE)
            if method == "GET":
                return _http_resp(200, state["profile"])
            return _http_resp(200, _BASELINE_PROFILE)

        findings = await _run_agent_with_single_probe(_ma_probe(), _ma_target(), fake_send, llm_spy)

        assert len(findings) == 1
        finding = findings[0]
        assert finding.confirmed is True
        assert finding.bypass_validation is True
        assert finding.cwe == "CWE-915"
        assert finding.severity == "high"
        assert finding.attack_type == "business_logic"
        assert 'role: "user" -> "admin"' in finding.evidence
        assert "Persisted: re-read https://app.test/api/profile" in finding.evidence
        llm_spy.assert_not_awaited()

    async def test_echo_without_persistence_held_for_review(self):
        llm_spy = AsyncMock(side_effect=AssertionError("LLM must not run when the proof holds"))
        gets: list = []

        async def fake_send(client, method, url, headers, body=None, **kw):
            if body and '"role"' in body:
                return _http_resp(200, _ESCALATED_PROFILE)  # response claims admin...
            if method == "GET":
                gets.append((url, headers))
                return _http_resp(200, _BASELINE_PROFILE)    # ...but the resource is unchanged
            return _http_resp(200, _BASELINE_PROFILE)

        findings = await _run_agent_with_single_probe(_ma_probe(), _ma_target(), fake_send, llm_spy)

        (finding,) = findings
        assert finding.bypass_validation is False and finding.confirmed is False
        assert finding.needs_review is True
        assert "echoed, not persisted" in finding.evidence
        assert gets and "content-type" not in {k.lower() for k in gets[0][1]}

    async def test_unreadable_resource_keeps_proof_and_says_so(self):
        llm_spy = AsyncMock(side_effect=AssertionError("LLM must not run when the proof holds"))

        async def fake_send(client, method, url, headers, body=None, **kw):
            if body and '"role"' in body:
                return _http_resp(200, _ESCALATED_PROFILE)
            if method == "GET":
                return _http_resp(405, "")
            return _http_resp(200, _BASELINE_PROFILE)

        findings = await _run_agent_with_single_probe(_ma_probe(), _ma_target(), fake_send, llm_spy)
        (finding,) = findings
        assert finding.bypass_validation is True
        assert "Persistence not verified" in finding.evidence


class TestPersistenceReadUrls:
    def test_patch_rereads_same_url_and_location_first(self):
        resp = _http_resp(200, _ESCALATED_PROFILE)
        resp.headers = {"location": "/api/profile/7"}
        from dast.agents.business_logic_agent import _persistence_read_urls
        assert _persistence_read_urls(_ma_target(), resp, "role") == [
            "https://app.test/api/profile/7", "https://app.test/api/profile"]

    def test_post_uses_created_id_and_never_leaves_host(self):
        from dast.agents.business_logic_agent import _persistence_read_urls
        resp = _http_resp(201, json.dumps({"id": 42, "role": "admin"}))
        resp.headers = {"location": "https://evil.test/x"}
        assert _persistence_read_urls(_ma_target(method="POST"), resp, "role") == [
            "https://app.test/api/profile/42"]

    def test_post_without_id_has_no_read_url(self):
        from dast.agents.business_logic_agent import _persistence_read_urls
        resp = _http_resp(200, json.dumps({"ok": True, "role": "admin"}))
        assert _persistence_read_urls(_ma_target(method="POST"), resp, "role") == []

    async def test_absent_field_confirmed_when_echo_control_not_reflected(self):
        llm_spy = AsyncMock(side_effect=AssertionError("LLM must not run when the proof holds"))
        sent_bodies: list = []
        baseline = json.dumps({"id": 7, "email": "alice@example.com", "name": "alice"})

        async def fake_send(client, method, url, headers, body=None, **kw):
            sent_bodies.append(body)
            if body and '"role"' in body:
                return _http_resp(200, _ESCALATED_PROFILE)
            return _http_resp(200, baseline)  # control marker silently dropped

        findings = await _run_agent_with_single_probe(_ma_probe(), _ma_target(), fake_send, llm_spy)

        assert len(findings) == 1
        assert findings[0].bypass_validation is True
        assert "<absent>" in findings[0].evidence
        assert any(b and "dastmaecho" in b for b in sent_bodies), "echo control must be sent"
        llm_spy.assert_not_awaited()

    async def test_echo_endpoint_with_generated_id_falls_back_to_llm(self):
        """Echo services (reflect body + generated id) must not auto-confirm."""
        llm_eval = AsyncMock(return_value=(False, "", "medium", "echo"))
        counter = {"n": 0}

        async def fake_send(client, method, url, headers, body=None, **kw):
            counter["n"] += 1
            echoed = json.loads(body)
            echoed.update({"id": counter["n"], "email": "alice@example.com"})
            return _http_resp(201, json.dumps(echoed))

        findings = await _run_agent_with_single_probe(
            _ma_probe(), _ma_target(method="POST"), fake_send, llm_eval,
        )

        assert findings == []
        llm_eval.assert_awaited_once()

    async def test_falls_back_to_llm_when_ambiguous(self):
        llm_eval = AsyncMock(return_value=(True, "Nickname override", "low", "llm says yes"))
        baseline = json.dumps({"id": 7, "email": "alice@example.com", "name": "alice"})
        probe_text = json.dumps({"id": 7, "email": "alice@example.com", "name": "alice", "nickname": "x"})

        async def fake_send(client, method, url, headers, body=None, **kw):
            if body and '"nickname"' in body:
                return _http_resp(200, probe_text)
            return _http_resp(200, baseline)

        findings = await _run_agent_with_single_probe(
            _ma_probe("nickname", "x"), _ma_target(), fake_send, llm_eval,
        )

        llm_eval.assert_awaited_once()
        assert len(findings) == 1
        assert findings[0].bypass_validation is False
        assert findings[0].title == "Nickname override"

    async def test_422_probe_goes_to_llm_not_deterministic(self):
        llm_eval = AsyncMock(return_value=(False, "", "medium", "rejected"))

        async def fake_send(client, method, url, headers, body=None, **kw):
            if body and '"role"' in body:
                return _http_resp(422, json.dumps({"errors": {"role": ["not permitted"]}}))
            return _http_resp(200, _BASELINE_PROFILE)

        findings = await _run_agent_with_single_probe(_ma_probe(), _ma_target(), fake_send, llm_eval)

        assert findings == []
        llm_eval.assert_awaited_once()


# ── privilege-name gate on the deterministic path (review regressions) ──────

_ENTITY = {"id": 7, "email": "alice@example.com", "name": "alice"}


def _with(**fields) -> str:
    return json.dumps({**_ENTITY, **fields})


class TestDeterministicPrivilegeFieldGate:
    @pytest.mark.parametrize("field", [
        # Substring hits of the old unanchored regex (access, level, owner, plan, role).
        "last_access", "loglevel", "owner_name", "explanation", "parole",
        # Never matched; kept as a guard.
        "control",
    ])
    def test_absent_non_privilege_field_is_not_deterministic(self, field):
        assert _deterministic_mass_assignment_proof(
            _ma_probe(field, "x"), _ma_target(), 200, _with(), 200, _with(**{field: "x"}),
        ) is None

    @pytest.mark.parametrize("field,old,new", [
        ("language", "en", "fr"),
        ("notifications_enabled", False, "true"),
        ("is_public", False, "true"),
    ])
    def test_present_legit_field_change_is_not_deterministic(self, field, old, new):
        """The frontend just did not send it: a server-held, non-privilege field
        changing is not deterministic CWE-915 (the LLM judges it)."""
        assert _deterministic_mass_assignment_proof(
            _ma_probe(field, new), _ma_target(), 200, _with(**{field: old}),
            200, _with(**{field: new}),
        ) is None

    @pytest.mark.parametrize("field", [
        "role", "roles", "is_admin", "isAdmin", "user_role", "permissions",
        "is_superuser", "is_staff", "is_owner", "owner", "is_verified",
        "accessLevel", "plan", "account_balance",
    ])
    def test_privilege_token_fields_stay_deterministic(self, field):
        assert _deterministic_mass_assignment_proof(
            _ma_probe(field, "x"), _ma_target(), 200, _with(), 200, _with(**{field: "x"}),
        ) is not None

    def test_tokenizer_splits_snake_kebab_and_camel_case(self):
        from dast.agents.business_logic_agent import _field_name_tokens

        assert _field_name_tokens("isAdmin") == ["is", "admin"]
        assert _field_name_tokens("user-role") == ["user", "role"]
        assert _field_name_tokens("HTTPAccessLevel") == ["http", "access", "level"]
        assert _field_name_tokens("loglevel") == ["loglevel"]


class TestBusinessLogicAgentLegitFieldGoesToLlm:
    async def test_server_held_legit_field_is_llm_judged(self):
        llm_eval = AsyncMock(return_value=(False, "", "low", "user preference"))
        baseline = _with(notifications_enabled=False)
        probe_text = _with(notifications_enabled="true")

        async def fake_send(client, method, url, headers, body=None, **kw):
            if body and '"notifications_enabled"' in body:
                return _http_resp(200, probe_text)
            return _http_resp(200, baseline)

        findings = await _run_agent_with_single_probe(
            _ma_probe("notifications_enabled", "true"), _ma_target(), fake_send, llm_eval,
        )

        llm_eval.assert_awaited_once()
        assert findings == []
