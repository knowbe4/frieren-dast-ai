"""Periodic re-test of a host-wide suppressed attack type.

A suppressed type is never dispatched again, so it can never collect the
evidence that would clear the suppression. allow_suppressed_retest() grants one
re-test every _SUPPRESSED_RETEST_EVERY distinct skipped endpoints, capped at
_SUPPRESSED_RETEST_MAX per type.
"""

from dast.ai.coordinator import _select_attack_types_for_params
from dast.ai.session_intelligence import (
    _SUPPRESSED_RETEST_EVERY,
    _SUPPRESSED_RETEST_MAX,
    HostIntel,
    SessionIntelligence,
)
from dast.scanners.active_checks import CheckTarget


def _suppressed(attack_type: str = "sqli") -> HostIntel:
    intel = HostIntel(host="app.test")
    intel.record_scan_result(attack_type, found=False, path="/a")
    intel.record_scan_result(attack_type, found=False, path="/b")
    assert attack_type in intel.consistently_ineffective_types()
    return intel


def _grants(intel: HostIntel, paths) -> list:
    return [p for p in paths if intel.allow_suppressed_retest("sqli", p)]


class TestAllowSuppressedRetest:
    def test_no_retest_before_threshold(self) -> None:
        intel = _suppressed()
        paths = [f"/p{i}" for i in range(_SUPPRESSED_RETEST_EVERY - 1)]
        assert _grants(intel, paths) == []

    def test_retest_granted_on_nth_distinct_skip(self) -> None:
        intel = _suppressed()
        paths = [f"/p{i}" for i in range(_SUPPRESSED_RETEST_EVERY)]
        assert _grants(intel, paths) == [paths[-1]]

    def test_same_path_counts_once(self) -> None:
        intel = _suppressed()
        assert _grants(intel, ["/same"] * (_SUPPRESSED_RETEST_EVERY * 3)) == []

    def test_retests_are_capped(self) -> None:
        intel = _suppressed()
        paths = [f"/p{i}" for i in range(_SUPPRESSED_RETEST_EVERY * (_SUPPRESSED_RETEST_MAX + 3))]
        granted = _grants(intel, paths)
        assert len(granted) == _SUPPRESSED_RETEST_MAX
        # Spaced one per window, not bunched.
        assert granted == [paths[_SUPPRESSED_RETEST_EVERY * (k + 1) - 1]
                           for k in range(_SUPPRESSED_RETEST_MAX)]

    def test_confirmation_resets_retest_state(self) -> None:
        intel = _suppressed()
        _grants(intel, [f"/p{i}" for i in range(_SUPPRESSED_RETEST_EVERY)])
        intel.record_confirmed_vuln("/p3", "id", "sqli")
        assert "sqli" not in intel.suppressed_skip_paths
        assert "sqli" not in intel.suppressed_retests

    def test_types_are_independent(self) -> None:
        intel = _suppressed("sqli")
        for i in range(_SUPPRESSED_RETEST_EVERY - 1):
            intel.allow_suppressed_retest("sqli", f"/p{i}")
        assert not intel.allow_suppressed_retest("xss", "/x")

    def test_uses_owning_lock_without_deadlock(self) -> None:
        si = SessionIntelligence()
        intel = si.get("app.test")
        assert intel._shared_lock is not None
        intel.allow_suppressed_retest("sqli", "/p")  # must not hang
        assert not intel._shared_lock.locked()


def _target(path: str) -> CheckTarget:
    return CheckTarget(
        method="GET", url=f"http://app.test{path}", headers={},
        body=None, params=[{"name": "q", "value": "abc", "location": "query"}],
        named_sessions=[],
    )


class TestSelectorReTest:
    def test_suppressed_type_skipped_then_retested(self) -> None:
        intel = _suppressed("sqli")
        picks = [
            "sqli" in _select_attack_types_for_params(_target(f"/item{i}"), intel)
            for i in range(_SUPPRESSED_RETEST_EVERY)
        ]
        assert picks == [False] * (_SUPPRESSED_RETEST_EVERY - 1) + [True]

    def test_unsuppressed_type_unaffected(self) -> None:
        intel = HostIntel(host="app.test")
        assert "sqli" in _select_attack_types_for_params(_target("/item"), intel)
        assert intel.suppressed_skip_paths.get("sqli") is None
