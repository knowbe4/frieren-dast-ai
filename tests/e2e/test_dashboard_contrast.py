"""Text is readable on every view, measured on what the browser really paints."""

from __future__ import annotations

import pytest

_WEAK = r"""() => {
  const lum = c => { const [r, g, b] = c.map(v => { v /= 255; return v <= .03928 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4; });
    return .2126 * r + .7152 * g + .0722 * b; };
  const parse = s => s.match(/[\d.]+/g).map(Number);
  const weak = new Set();
  for (const el of document.querySelectorAll('body *')) {
    if (!el.offsetParent || el.closest('svg') || el.matches(':disabled')) continue;
    if (![...el.childNodes].some(n => n.nodeType === 3 && n.textContent.trim())) continue;
    let back = el, colour = null;
    while (back && !colour) { const c = parse(getComputedStyle(back).backgroundColor); if ((c[3] ?? 1) > .99) colour = c.slice(0, 3); back = back.parentElement; }
    const [light, dark] = [lum(parse(getComputedStyle(el).color).slice(0, 3)), lum(colour || [255, 255, 255])].sort((a, b) => b - a);
    const ratio = (light + .05) / (dark + .05);
    if (ratio < 4.5) weak.add(`${ratio.toFixed(2)} ${el.tagName}.${el.className || el.id} ${el.textContent.trim().slice(0, 30)}`);
  }
  return [...weak];
}"""


@pytest.mark.parametrize("theme", ["dark", "light"])
def test_text_is_readable_on_every_view(ui, theme):
    ui.evaluate(f"document.documentElement.dataset.theme = '{theme}'")
    weak = {}
    for area, view in ui.evaluate("NAV.flatMap(a => a.views.filter(v => !v.hidden).map(v => [a.id, v.id]))"):
        ui.evaluate(f"navigate('{area}', '{view}')")
        ui.wait_for_timeout(120)
        weak.update({text: f"{area}/{view}" for text in ui.evaluate(_WEAK)})
    assert weak == {}


@pytest.mark.parametrize("theme", ["dark", "light"])
@pytest.mark.parametrize("severity", ["C", "H", "M", "L", "I"])
def test_findings_count_is_readable_for_every_severity(ui, theme, severity):
    ui.evaluate(f"""(() => {{ document.documentElement.dataset.theme = '{theme}';
        document.getElementById('findings-tab-badge').className = 'findings-tab-badge s{severity}'; }})()""")
    assert ui.locator("#findings-tab-badge").is_visible()
    assert [text for text in ui.evaluate(_WEAK) if "findings-tab-badge" in text] == []
