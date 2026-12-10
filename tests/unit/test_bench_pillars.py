"""Bench harness: secondary_auth / passive_assets / expect_discovered_routes."""

from unittest.mock import MagicMock, patch

import yaml


def _bench(spec):
    from tests.live.vuln_bench import ProxyBench
    return ProxyBench(spec, 18080, 18088, 10.0)


SPEC = yaml.safe_load(open("tests/live/ground_truth/juiceshop_pillars.yaml"))


def test_spec_shape() -> None:
    assert SPEC["target"]["secondary_auth"]["email"] != SPEC["target"]["auth"]["email"]
    assert SPEC["endpoints"][0]["expect"] == ["cross_session_idor", "authz_ladder"]
    assert "/main.js" in SPEC["passive_assets"]


def test_secondary_auth_registers_both_identities() -> None:
    bench = _bench(SPEC)
    bench._auth_headers = {"authorization": "Bearer A"}
    client = MagicMock()
    client.post.return_value.json.return_value = {"authentication": {"token": "B"}}
    posted = []
    with patch("tests.live.vuln_bench.httpx.post",
               side_effect=lambda url, json, timeout: posted.append((url, json)) or MagicMock()):
        bench._register_secondary_auth(client)
    assert [j["name"] for _, j in posted] == ["admin", "jim"]
    assert posted[1][1]["auth_headers"] == {"authorization": "Bearer B"}
    assert all(u.endswith("/api/named-sessions") and j["replace"] for u, j in posted)


def test_missing_routes_reported() -> None:
    bench = _bench(SPEC)
    with patch.object(bench, "_scoped_entries",
                      return_value=[{"path": "/rest/user/whoami"}, {"path": "/api/Challenges"}]):
        assert bench._missing_discovered_routes() == ["/rest/country-mapping"]
