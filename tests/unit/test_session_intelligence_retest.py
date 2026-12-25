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
        intel = _suppressed("cors")  # a class of the whole host: a flaw of one handler is not skipped
        picks = [
            "cors" in _select_attack_types_for_params(_target(f"/item{i}"), intel)
            for i in range(_SUPPRESSED_RETEST_EVERY)
        ]
        assert picks == [False] * (_SUPPRESSED_RETEST_EVERY - 1) + [True]

    def test_unsuppressed_type_unaffected(self) -> None:
        intel = HostIntel(host="app.test")
        assert "sqli" in _select_attack_types_for_params(_target("/item"), intel)
        assert intel.suppressed_skip_paths.get("sqli") is None


class TestParamScopedSuppression:
    """A type suppressed after failing on `id`/`name` is still tested on an
    endpoint offering a param it never saw (DVWA /exec/ `ip`, /fi/ `page`)."""

    def _intel(self) -> HostIntel:
        intel = HostIntel(host="app.test")
        intel.record_scan_result("cmdi", found=False, path="/sqli/", params=["id", "Submit"])
        intel.record_scan_result("cmdi", found=False, path="/xss_r/", params=["name"])
        assert "cmdi" in intel.consistently_ineffective_types()
        return intel

    def _target(self, url, *names):
        return CheckTarget(method="GET", url=url, headers={}, body=None,
                           params=[{"name": n, "location": "query", "value": "x"} for n in names])

    def test_new_param_is_tested(self) -> None:
        intel = self._intel()
        assert intel.has_untested_params("cmdi", ["ip", "Submit"])
        assert "cmdi" in _select_attack_types_for_params(
            self._target("https://app.test/exec/", "ip"), intel)

    def test_same_params_stay_suppressed(self) -> None:
        intel = self._intel()
        assert not intel.has_untested_params("cmdi", ["ID", "submit"])
        assert "cmdi" not in _select_attack_types_for_params(
            self._target("https://app.test/sqli2/", "id"), intel)

    def test_legacy_misses_without_params_stay_host_wide(self) -> None:
        intel = _suppressed("cmdi")
        assert not intel.has_untested_params("cmdi", ["brand_new"])

    def test_confirmation_clears_param_record(self) -> None:
        intel = self._intel()
        intel.record_confirmed_vuln("/exec/", "ip", "cmdi")
        assert "cmdi" not in intel.ineffective_params
