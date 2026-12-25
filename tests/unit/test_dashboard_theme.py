"""The dashboard's colours live in one token table, complete and readable in both themes."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

_UI = Path(__file__).resolve().parents[2] / "dast" / "proxy" / "ui"
_CSS = (_UI / "styles.css").read_text(encoding="utf-8")

_TEXT_PAIRS = [
    *[(fg, bg) for fg in ("txt", "txt2", "txt3") for bg in ("bg", "bg2", "bg3")],
    *[(fg, "bg4") for fg in ("txt", "txt2")],
    ("txt", "sel"), ("txt", "hov"), ("on-acc", "acc"), ("on-acc", "acc-hov"),
    ("acc2", "bg"), ("acc2", "bg2"), ("code-fg", "code-bg"), ("code-fg", "bg2"), ("sev-crit", "bg2"),
    *[(f"{kind}-fg", bg) for kind in ("ok", "warn", "bad", "info", "alt") for bg in (f"{kind}-bg", "bg", "bg2")],
    *[(f"sev-{sev}-fg", f"sev-{sev}-bg") for sev in ("crit", "high", "med", "low", "info")],
]


def _tokens(selector: str) -> dict[str, str]:
    block = _CSS.split(selector + " {", 1)[1].split("}", 1)[0]
    return dict(re.findall(r"--([a-z0-9-]+):\s*([^;]+);", block))


def _luminance(colour: str) -> float:
    channels = [int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    linear = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def _contrast(first: str, second: str) -> float:
    light, dark = sorted((_luminance(first), _luminance(second)), reverse=True)
    return (light + 0.05) / (dark + 0.05)


def test_both_themes_define_the_same_colours():
    assert _tokens(":root").keys() == _tokens(':root[data-theme="light"]').keys()


@pytest.mark.parametrize("selector", [":root", ':root[data-theme="light"]'])
def test_text_colours_meet_aa_contrast(selector):
    tokens = _tokens(selector)
    weak = {f"{fg} on {bg}": round(_contrast(tokens[fg], tokens[bg]), 2)
            for fg, bg in _TEXT_PAIRS if _contrast(tokens[fg], tokens[bg]) < 4.5}
    assert not weak


def test_every_colour_used_is_a_defined_token():
    defined = set(re.findall(r"--([a-z0-9-]+):", _CSS))
    used: set[str] = set()
    for path in [_UI / "index.html", _UI / "styles.css", *(_UI / "js").glob("*.js")]:
        used |= set(re.findall(r"var\(--([a-z0-9-]+)", path.read_text(encoding="utf-8")))
    assert not used - defined


def test_scripts_and_page_have_no_fixed_colours():
    """A fixed colour is right in one theme only."""
    found = []
    for path in [_UI / "index.html", *(_UI / "js").glob("*.js")]:
        text = path.read_text(encoding="utf-8")
        found += [f"{path.name}: {match}" for match in
                  re.findall(r"(?:background|color|border[a-z-]*|shadow)[^;\"'`\n]{0,30}#[0-9a-fA-F]{3,8}\b", text)]
    allowed = {"96-mode-intercept-mr.js: color:#ff6b6b", "96-mode-intercept-mr.js: border-color:#7a2020"}
    assert not set(found) - allowed
