"""/proc/self/status canary for LFI when "passwd" is filtered."""

from dast.agents.file_read_agent import _attributable_match, _build_match_patterns
from dast.agents.payload_filter import _lfi_groups
from dast.payloads.loader import get_payloads

_STATUS = "Name:\tapache2\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t31\nTracerPid:\t0\nUid:\t33\t33\n"


def test_canary_group_is_selected_and_loaded() -> None:
    from dast.scanners.active_checks import CheckTarget
    target = CheckTarget(method="GET", url="http://app.test/?page=x", headers={}, body=None, params=[])
    assert "canaries" in _lfi_groups(target, "")
    assert any("proc/self/status" in p for p in get_payloads("lfi", "canaries"))


def test_status_file_attributes_against_a_clean_baseline() -> None:
    m = _attributable_match(f"<pre>{_STATUS}</pre>", "<html>welcome</html>", _build_match_patterns())
    assert m is not None and m.group(0).startswith("TracerPid")


def test_status_text_already_in_baseline_is_not_attributed() -> None:
    assert _attributable_match(_STATUS, _STATUS, _build_match_patterns()) is None
