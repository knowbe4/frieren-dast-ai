"""Planner parameter listing.

The planner prompt used to list only params[:10], so with the LLM in the loop
the 11th parameter onward was invisible to agent selection. The listing is now
budgeted by characters: detailed (name=value), then bare names, then a count.
"""

from dast.ai.coordinator import (
    _PLANNER_PARAMS_TOTAL_CHARS,
    _planner_param_listing,
)


def _params(n, value="v"):
    return [{"name": f"p{i}", "value": value} for i in range(n)]


def test_no_params() -> None:
    assert _planner_param_listing([]) == "(none)"


def test_eleventh_param_is_visible() -> None:
    listing = _planner_param_listing(_params(15))
    for i in range(15):
        assert f"p{i}=" in listing
    assert "more params not shown" not in listing


def test_value_truncated_and_empty_value_is_bare_name() -> None:
    listing = _planner_param_listing([{"name": "a", "value": "x" * 500}, {"name": "b", "value": ""}])
    assert "a='" + "x" * 60 + "'" in listing
    assert "x" * 61 not in listing
    assert listing.endswith(", b")


def test_degrades_to_names_then_count() -> None:
    params = _params(400, value="y" * 60)
    listing = _planner_param_listing(params)
    assert "p0='" in listing                       # early params keep values
    assert ", p100," in listing or ", p100" in listing  # later ones as bare names
    assert "p100=" not in listing
    assert listing.endswith("more params not shown)")
    assert len(listing) <= _PLANNER_PARAMS_TOTAL_CHARS + 40


def test_omitted_count_is_exact() -> None:
    params = _params(400, value="y" * 60)
    listing = _planner_param_listing(params)
    shown = listing.rsplit(", (+", 1)[0].split(", ")
    omitted = int(listing.rsplit("(+", 1)[1].split(" ", 1)[0])
    assert len(shown) + omitted == 400
