"""Proof ladder: agent-declared PoE level + bench min_poe gate."""

from unittest.mock import patch

from dast.report.poc import derive_poe


def test_ladder_level_overrides_generic_inference() -> None:
    # Confirmed alone would be 3; a URLDNS callback only proves deserialization.
    assert derive_poe({"confirmed": True, "proof_level": 2}) == 2
    assert derive_poe({"confirmed": True, "proof_level": 4}) == 4
    # Demonstrated impact still wins.
    assert derive_poe({"proof_level": 2, "extracted_data": {"x": "y"}}) == 4
    # Garbage levels are ignored.
    assert derive_poe({"confirmed": True, "proof_level": 9}) == 3
    assert derive_poe({"confirmed": True, "proof_level": True}) == 3
    assert derive_poe({"confirmed": True}) == 3


def _bench(spec, findings):
    from tests.live.vuln_bench import ProxyBench
    bench = ProxyBench.__new__(ProxyBench)
    bench.spec = spec
    bench.base_url = "http://h"

    class _R:
        def json(self):
            return findings
    with patch("tests.live.vuln_bench.httpx.get", return_value=_R()):
        bench.dashboard = "http://d"
        return bench.score()


SPEC = {"target": {"name": "t"}, "scope": {"host": "127.0.0.1", "port": 1},
        "endpoints": [{"path": "/a", "expect": ["cmdi"], "min_poe": 3},
                      {"path": "/b", "expect": ["lfi"]}]}


def _f(path, attack, **kw):
    return {"host": "127.0.0.1:1", "path": path, "attack_type": attack, "confirmed": True, **kw}


def test_bench_reports_poe_and_flags_shortfall() -> None:
    report = _bench(SPEC, [_f("/a", "cmdi", proof_level=2), _f("/b", "lfi", proof_level=3)])
    a, b = report.endpoints
    assert a.poe == {"cmdi": 2} and a.poe_shortfalls == {"cmdi"}
    assert b.poe == {"lfi": 3} and b.poe_shortfalls == set()
    assert report.total_poe_shortfall == 1 and report.total_tp == 2


def test_best_level_across_duplicate_findings_counts() -> None:
    report = _bench(SPEC, [_f("/a", "cmdi", proof_level=2), _f("/a", "cmdi", proof_level=4)])
    assert report.endpoints[0].poe_shortfalls == set()


def test_flattened_findings_carry_the_declared_level() -> None:
    """/api/findings rows drop proof_level; their server-side ``poe`` must
    still honour it (the bench reads that field)."""
    from dast.tools.findings_tools import flatten_findings
    rows = flatten_findings([{"id": "e1", "url": "http://h/x", "host": "h", "path": "/x",
                              "findings": [{"title": "cmdi", "attack_type": "cmdi",
                                            "confirmed": True, "proof_level": 4}]}])
    assert rows[0]["poe"] == 4
