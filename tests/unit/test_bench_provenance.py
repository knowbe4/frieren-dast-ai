"""Bench: fixed twins of the targets, provenance of a result, comparison of two runs."""

import copy
import json
import re
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import MagicMock, patch

import httpx
import pytest
import yaml

from dast.ai.coordinator import Coordinator
from tests.live import lab_app, vuln_bench

LIVE = Path("tests/live")
SPECS = {p.stem: yaml.safe_load(p.read_text()) for p in sorted((LIVE / "ground_truth").glob("*.yaml"))}
LAB_ROUTES = [*lab_app.ROUTES, *lab_app.HEADER_ROUTES]


def _agents(classes) -> set:
    """The agents that report these classes: the name is the same, except for CRLF."""
    return {"discovery" if c == "crlf" else c for c in classes}


def test_images_are_pinned_and_containers_exist() -> None:
    services = yaml.safe_load((LIVE / "docker-compose.yml").read_text())["services"]
    for service in services.values():
        assert re.fullmatch(r"[\w./-]+@sha256:[0-9a-f]{64}", service["image"])
        assert all(port.startswith("127.0.0.1:") for port in service["ports"])
    names = {service["container_name"] for service in services.values()}
    assert {s["target"]["container"] for s in SPECS.values() if s["target"]["name"] != "lab"} <= names


@pytest.mark.parametrize("name", SPECS)
def test_expected_classes_exist(name) -> None:
    import dast.agents  # noqa: F401 - registers the agents
    expected = {c for e in SPECS[name]["endpoints"] for c in e["expect"]}
    assert _agents(expected) <= set(Coordinator._registry)


@pytest.mark.parametrize("fixed,vulnerable", [("dvwa_fixed", "dvwa"), ("vampi_fixed", "vampi")])
def test_fixed_spec_drives_the_same_routes(fixed, vulnerable) -> None:
    assert [e["path"] for e in SPECS[fixed]["endpoints"]] == [e["path"] for e in SPECS[vulnerable]["endpoints"]]
    assert all(e["expect"] == [] for e in SPECS[fixed]["endpoints"])


def test_lab_has_a_fixed_twin_for_every_flaw() -> None:
    by_path = {e["path"]: e for e in SPECS["lab"]["endpoints"]}
    assert set(by_path) == {f"/{v}/{name}" for v in ("open", "fixed") for name in LAB_ROUTES}
    for name in LAB_ROUTES:
        opened, fixed = by_path[f"/open/{name}"], by_path[f"/fixed/{name}"]
        assert opened["expect"] and fixed["expect"] == []
        fields = opened.get("query") or opened["json"]
        assert fields == (fixed.get("query") or fixed["json"])
        assert lab_app.answer(f"/open/{name}", fields)[0] == lab_app.answer(f"/fixed/{name}", fields)[0] == 200


@pytest.mark.parametrize("name,attack,shown", [
    ("directory", {"uid": "alice)(uid=*"}, "Alice"),
    ("register", {"name": "x' or 'a'='a"}, "Bob"),
    ("orders", {"id": "1 or 1=1"}, "Kettle"),
    ("sign-in", {"user": "alice", "password": True}, "Welcome"),
])
def test_lab_flaws_are_real_and_the_twins_are_fixed(name, attack, shown) -> None:
    assert shown in lab_app.answer(f"/open/{name}", attack)[2]
    assert shown not in lab_app.answer(f"/fixed/{name}", attack)[2]


@pytest.mark.parametrize("name,attack", [
    ("language", {"lang": "x\r\nSet-Cookie:a=b"}),
    ("region", {"region": "x%0D%0ASet-Cookie:a=b"}),
])
def test_lab_header_flaws_are_real_and_the_twins_are_fixed(name, attack) -> None:
    assert "\r\n" in lab_app.copied_header(f"/open/{name}", attack)[1]
    assert "\n" not in lab_app.copied_header(f"/fixed/{name}", attack)[1]


def test_every_lab_flaw_is_chosen_from_its_own_request() -> None:
    from dast.ai.coordinator import _select_attack_types_for_params
    from dast.scanners.active_checks import CheckTarget
    for ep in SPECS["lab"]["endpoints"]:
        where, fields = ("query", ep["query"]) if "query" in ep else ("body", ep["json"])
        target = CheckTarget(
            method=ep.get("method", "GET"), url=f"http://t.example{ep['path']}", headers=ep.get("headers", {}),
            body=json.dumps(fields) if where == "body" else None,
            params=[{"name": k, "value": str(v), "location": where} for k, v in fields.items()])
        assert _agents(ep["expect"]) <= set(_select_attack_types_for_params(target, None)), ep["path"]


RESULT = {"target": "t", "deterministic": True, "duration_seconds": 10.0, "false_positives": [],
          "held_for_review": [], "missing_routes": [], "provenance": {"commit": "a"},
          "endpoints": [{"path": "/x", "expected": ["sqli"], "found": ["sqli"], "poe": {"sqli": 3}}]}


def test_two_runs_are_compared_by_outcome_not_by_time() -> None:
    other = {
        **copy.deepcopy(RESULT),
        "duration_seconds": 99.0,
        "provenance": {"commit": "b"},
        "telemetry": {"probe_requests_total": 42},
    }
    assert vuln_bench.differences(RESULT, other) == []
    other["endpoints"][0].update(found=[], poe={})
    other["false_positives"] = [{"path": "/y", "attack_type": "xss"}]
    assert len(vuln_bench.differences(RESULT, other)) == 2


def test_telemetry_counts_agent_probes_and_computes_delta() -> None:
    spec = {
        "target": {"base_url": "http://t:1"},
        "scope": {"host": "t", "port": "1"},
        "endpoints": [{"path": "/open/orders", "query": {"id": "1"}, "expect": ["sqli"]}],
    }
    bench = vuln_bench.ProxyBench(spec, 1, 2, 3.0)
    entries = [
        {"id": "old-1", "method": "GET", "path": "/open/orders", "source": "agent", "host": "t:1"},
        {
            "id": "driven-1",
            "method": "GET",
            "path": "/open/orders",
            "source": "proxy",
            "host": "t:1",
            "scan_outcome": {"agents_ran": ["sqli", "xss"]},
            "coverage_ledger": [{"risk_area": "sqli", "outcome": "reported"}, {"risk_area": "xss", "outcome": "no_issue_found"}],
        },
        {"id": "p-1", "method": "GET", "path": "/open/orders", "source": "agent", "host": "t:1"},
        {"id": "p-2", "method": "GET", "path": "/open/orders", "source": "agent", "host": "t:1"},
        {"id": "p-3", "method": "GET", "path": "/open/orders/mutated", "source": "agent", "host": "t:1"},
    ]
    with patch.object(bench, "_scoped_entries", return_value=entries):
        telemetry = bench._collect_telemetry(pre_existing_ids={"old-1"}, scanned_ids=["driven-1"])
    assert telemetry["probe_requests_total"] == 3
    assert telemetry["driven_requests_total"] == 1
    assert telemetry["path_mutated_probes"] == 1
    assert telemetry["by_endpoint"] == [{
        "method": "GET",
        "path": "/open/orders",
        "wire_probes": 2,
        "ledger_entries": 2,
        "agents_ran_count": 2,
        "agents_ran": ["sqli", "xss"],
    }]
    before = {"telemetry": {"probe_requests_total": 10}}
    after = {"telemetry": telemetry}
    assert vuln_bench.telemetry_delta(before, after) == "probe_requests_total: 10 -> 3 (-7, -70.0%)"


def test_workflow_lab_spec_pairs_every_open_endpoint_with_a_fixed_twin() -> None:
    wf_endpoints = SPECS["lab_workflows"]["endpoints"]
    by_path = {e["path"]: e for e in wf_endpoints}
    open_paths = [p for p in by_path if p.startswith("/workflow/open/")]
    fixed_paths = [p for p in by_path if p.startswith("/workflow/fixed/")]
    assert len(open_paths) == len(fixed_paths) >= 5
    for open_path in open_paths:
        fixed_path = open_path.replace("/workflow/open/", "/workflow/fixed/", 1)
        assert fixed_path in by_path
        assert by_path[fixed_path]["expect"] == []


def test_workflow_lab_flaws_are_real_and_fixed_twins_block_them() -> None:
    lab_app.reset_workflow_state()

    # 1. SPA modal + required file upload
    assert lab_app.answer("/workflow/open/modal-import", {"title": "<b>pwn</b>"})[0] == 422
    assert "<b>pwn</b>" in lab_app.answer(
        "/workflow/open/modal-import", {"title": "<b>pwn</b>", "attachment": "f.txt"}, method="POST"
    )[2]
    assert "<b>pwn</b>" not in lab_app.answer(
        "/workflow/fixed/modal-import", {"title": "<b>pwn</b>", "attachment": "f.txt"}, method="POST"
    )[2]

    # 2. Single-use CSRF + double-URL-encoded form body + LFI traversal
    tok_open = lab_app.mint_workflow_csrf(fixed=False)
    double_encoded_open = (
        f"__RequestVerificationToken%3D{tok_open}%26uploader-0-tmpname%3D..%252f..%252fetc%252fpasswd"
    )
    status_open, _, body_open = lab_app.answer(
        "/workflow/open/ticket-submit", {"_raw_body": double_encoded_open}, method="POST"
    )
    assert status_open == 200 and "root:x:0:0:" in body_open
    # Reusing the same single-use token is rejected with 403
    assert lab_app.answer(
        "/workflow/open/ticket-submit", {"_raw_body": double_encoded_open}, method="POST"
    )[0] == 403
    tok_fixed = lab_app.mint_workflow_csrf(fixed=True)
    double_encoded_fixed = (
        f"__RequestVerificationToken%3D{tok_fixed}%26uploader-0-tmpname%3D..%252f..%252fetc%252fpasswd"
    )
    assert lab_app.answer(
        "/workflow/fixed/ticket-submit", {"_raw_body": double_encoded_fixed}, method="POST"
    )[0] == 400

    # 3. 400 slash validation filter vs backslash traversal bypass
    assert lab_app.answer("/workflow/open/template-load", {"file": "../../etc/passwd"})[0] == 400
    assert "root:x:0:0:" in lab_app.answer(
        "/workflow/open/template-load", {"file": r"..\..\etc\passwd"}
    )[2]
    assert lab_app.answer("/workflow/fixed/template-load", {"file": r"..\..\etc\passwd"})[0] == 400

    # 4. Second-order stored flow (no reflection on POST, surfaces on GET)
    _, _, post_body = lab_app.answer(
        "/workflow/open/profile-note", {"bio": "<svg/onload=alert(1)>"}, method="POST"
    )
    assert "<svg" not in post_body
    assert "<svg/onload=alert(1)>" in lab_app.answer("/workflow/open/team-directory", {})[2]
    lab_app.answer("/workflow/fixed/profile-note", {"bio": "<svg/onload=alert(1)>"}, method="POST")
    assert "<svg/onload=alert(1)>" not in lab_app.answer("/workflow/fixed/team-directory", {})[2]

    # 5. Persisted mass assignment vs fixed vs transient echo trap (Read-After-Write)
    lab_app.answer("/workflow/open/account-prefs", {"theme": "light", "role": "admin"}, method="POST")
    assert json.loads(lab_app.answer("/workflow/open/account-prefs", {}, method="GET")[2])["role"] == "admin"
    lab_app.answer("/workflow/fixed/account-prefs", {"theme": "light", "role": "admin"}, method="POST")
    assert json.loads(lab_app.answer("/workflow/fixed/account-prefs", {}, method="GET")[2])["role"] == "viewer"
    echo_post = json.loads(
        lab_app.answer("/workflow/echo_trap/account-prefs", {"theme": "light", "role": "admin"}, method="POST")[2]
    )
    echo_get = json.loads(lab_app.answer("/workflow/echo_trap/account-prefs", {}, method="GET")[2])
    assert echo_post["role"] == "admin" and echo_get["role"] == "viewer"
    lab_app.reset_workflow_state()


def test_lab_server_answers_header_and_workflow_routes() -> None:
    lab_app.reset_workflow_state()
    server = ThreadingHTTPServer(("127.0.0.1", 0), lab_app._Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with httpx.Client(base_url=f"http://127.0.0.1:{server.server_address[1]}", trust_env=False, timeout=5) as client:
            # Both routes refuse a line break. This one is still encoded, and only the open route decodes it again.
            attack = {"region": "x%0D%0AX-Injected: yes"}
            opened, fixed = (client.get(f"/{v}/region", params=attack) for v in ("open", "fixed"))
            assert opened.status_code == fixed.status_code == 200
            assert opened.headers.get("x-injected") == "yes"
            assert "x-injected" not in fixed.headers and fixed.headers["x-region"] == attack["region"]

            for version, role in (("open", "admin"), ("fixed", "viewer")):
                saved = client.post(f"/workflow/{version}/account-prefs", json={"theme": "light", "role": "admin"})
                assert saved.status_code == 200
                assert client.get(f"/workflow/{version}/account-prefs").json()["role"] == role
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        lab_app.reset_workflow_state()


def test_provenance_records_code_image_model_and_cost() -> None:
    answers = {"rev-parse": "abc123", "status": " M dast/x.py", "{{.Image}}": "sha256:1", "{{join": "app@sha256:2"}
    with patch.object(vuln_bench, "_output_of",
                      side_effect=lambda *c: next(v for k, v in answers.items() if any(k in part for part in c))):
        found = vuln_bench.provenance({"target": {"container": "c"}}, {
            "totals": {"calls": 3, "cost_usd": 0.12}, "by_model": {"m": 3}})
    assert found == {"commit": "abc123", "uncommitted_changes": True, "target_image": "app@sha256:2",
                     "llm_models": {"m": 3}, "llm_calls": 3, "llm_cost_usd": 0.12}


def test_provenance_without_docker_or_git() -> None:
    with patch.object(vuln_bench.subprocess, "run", side_effect=OSError):
        found = vuln_bench.provenance({"target": {"container": "c"}}, {})
    assert (found["commit"], found["target_image"], found["llm_calls"]) == ("", "", 0)


@pytest.mark.parametrize("applied", [True, False])
def test_dvwa_level_is_really_applied(applied) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login.php":
            return httpx.Response(200, headers=[("set-cookie", "PHPSESSID=1; path=/"), ("set-cookie", "security=low")])
        sent = re.findall(r"security=(\w+)", request.headers.get("cookie", ""))
        return httpx.Response(200, text=f"<b>Security Level:</b> {sent[0] if applied else 'low'}")
    bench = vuln_bench.ProxyBench(SPECS["dvwa_fixed"], 1, 2, 3.0)
    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        if applied:
            bench._authenticate_dvwa(client, SPECS["dvwa_fixed"]["target"]["auth"])
        else:
            with pytest.raises(RuntimeError, match="not at level"):
                bench._authenticate_dvwa(client, SPECS["dvwa_fixed"]["target"]["auth"])


def test_the_driven_request_is_scanned_and_not_the_page_that_gave_its_token() -> None:
    spec = {"target": {"base_url": "http://t:1"}, "scope": {"host": "t", "port": "1"},
            "endpoints": [{"path": "/a", "query": {"id": "1", "user_token": "$user_token"}}]}
    bench = vuln_bench.ProxyBench(spec, 1, 2, 3.0)
    entries = [{"id": "helper", "method": "GET", "path": "/a", "url": "http://t:1/a", "host": "t:1"},
               {"id": "real", "method": "GET", "path": "/a", "url": "http://t:1/a?id=1&user_token=x", "host": "t:1"}]
    with patch.object(bench, "_scoped_entries", return_value=entries), patch.object(vuln_bench.httpx, "post") as post:
        assert bench._scan_driven_endpoints(set()) == ["real"]
        post.assert_called_once()
    with patch.object(bench, "_scoped_entries", return_value=entries[:1]), pytest.raises(RuntimeError, match="GET /a"):
        bench._scan_driven_endpoints(set())


def test_page_token_is_read_from_the_page_itself() -> None:
    client = MagicMock()
    client.get.return_value.text = "<input type='hidden' name='user_token' value='0af1' />"
    bench = vuln_bench.ProxyBench(SPECS["dvwa_fixed"], 1, 2, 3.0)
    assert bench._resolve_body(client, {"id": "1", "user_token": "$user_token"}, "http://t/p") == \
        {"id": "1", "user_token": "0af1"}
    client.get.assert_called_once_with("http://t/p")
