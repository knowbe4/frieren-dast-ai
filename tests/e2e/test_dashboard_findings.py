"""Findings list and detail, and the comparison of the original and the changed request."""

from __future__ import annotations

import json

from tests.e2e.conftest import raw_request, raw_response


def _open(page, title: str, tab: str = "requests") -> None:
    page.evaluate("navigate('findings', 'list')")
    page.click(f".fl-item:has-text(\"{title}\")")
    page.click(f".fd-tabs button:has-text('{tab.capitalize()}')")
    if tab == "requests":
        page.wait_for_selector("#finding-compare.rc")


def _changed(page) -> list[list[str]]:
    """Text of the two cells of each changed request row."""
    return page.evaluate("""[...document.querySelectorAll('#finding-compare .rc-row:is(.changed,.added,.removed)')]
        .map(r => [...r.children].map(c => c.textContent))""")


def _heads(page) -> list[str]:
    return page.locator("#finding-compare .rc-head b").all_inner_texts()


def test_original_and_changed_request_side_by_side(ui):
    _open(ui, "SQL injection in id")
    assert _heads(ui) == ["Original", "Modified"]
    assert _changed(ui)[0] == ["id1", "id1' OR '1'='1"]
    # Only what differs is marked, not the whole value.
    assert ui.locator("#finding-compare .rc-add").first.text_content() == "' OR '1'='1"
    assert ui.locator("#finding-compare summary", has_text="1 unchanged parameter").count() == 1
    assert "13 B" in ui.locator("#finding-compare .rc-size").first.inner_text()


def test_missing_original_comes_from_the_history(ui):
    _open(ui, "SSRF in url")
    assert _heads(ui) == ["Original", "Modified"]
    assert ["  \"url\": \"https://cdn.example.test/a.png\"", "  \"url\": \"file:///etc/passwd\""] in _changed(ui)


def test_another_captured_request_is_named_as_proof_not_as_modified(ui):
    _open(ui, "Another user's order is readable")
    assert _heads(ui) == ["Original", "Proof"]
    assert _changed(ui)[0] == ["GET /v1/orders/1001", "GET /v1/orders/1002"]


def test_a_single_request_is_never_given_an_invented_pair(ui):
    _open(ui, "Missing security header")
    assert _heads(ui) == ["Request"]
    assert "nothing to compare" in ui.locator(".rc-bar-note").inner_text()
    assert ui.locator("#finding-compare .segmented button").all_inner_texts() == ["Pretty", "Raw"]


def test_payload_without_its_request_says_so(ui, sample_dashboard):
    sample_dashboard.store.add_finding(sample_dashboard.ids.home, {
        "title": "Payload only", "severity": "high", "attack_type": "x", "confirmed": True, "payload": "abc"}, "vulnerable")
    ui.wait_for_selector("#nav-findings")
    ui.wait_for_function("Object.values(entries).some(e => e.findings.some(f => f.title === 'Payload only'))")
    _open(ui, "Payload only")
    assert _heads(ui) == ["Request"]
    assert "The changed one was not" in ui.locator(".rc-bar-note").inner_text()


def test_summary_shows_the_change_and_leads_to_the_requests(ui):
    _open(ui, "SQL injection in id", "summary")
    ui.wait_for_selector("#finding-changes:not([hidden])")
    assert ui.locator(".fd-change code").all_inner_texts() == ["id", "1", "1' OR '1'='1"]
    ui.click("text=Compare the requests")
    ui.wait_for_selector("#finding-compare.pair")


def test_steps_open_each_request(ui):
    _open(ui, "Another user's order is readable", "steps")
    ui.wait_for_selector("#finding-step.rc")
    ui.locator(".fd-steps button").nth(1).click()
    ui.wait_for_function("document.querySelector('#finding-step .rc-head b')?.textContent === 'Step 2'")
    assert "bob" in ui.locator("#finding-step").inner_text()


def test_changed_request_goes_to_the_repeater(ui):
    _open(ui, "SQL injection in id")
    ui.locator("#finding-compare .rc-head button", has_text="Repeater").nth(1).click()
    url = ui.evaluate("document.getElementById('rep-url-' + _repActiveId).value")
    assert url == "https://shop.example.test/api/items?id=1%27%20OR%20%271%27%3D%271&sort=name"
    ui.evaluate("navigate('findings')")
    ui.locator("#finding-compare .rc-row.changed .rc-cell").nth(1).click(button="right")
    assert ui.locator("#ctx-menu .ctx-item").all_inner_texts()[:2] == ["Send to Repeater", "Copy URL"]


def test_keyboard_moves_through_the_list(ui):
    ui.evaluate("navigate('findings', 'list')")
    titles = ui.locator(".fl-title").all_inner_texts()
    assert titles[0] == "SQL injection in id" and titles[-1] == "Missing security header"
    ui.focus(".fl-item.on")
    ui.keyboard.press("ArrowDown")
    assert ui.locator(".fd h2").inner_text() == titles[1]
    ui.keyboard.press("End")
    assert ui.locator(".fd h2").inner_text() == titles[-1]


def test_selection_and_scroll_survive_new_findings(ui, sample_dashboard):
    _open(ui, "Another user's order is readable", "summary")
    ui.evaluate("document.querySelector('.fd').dataset.probe = 'kept'")
    sample_dashboard.store.add_finding(sample_dashboard.ids.home, {
        "title": "Worse finding", "severity": "critical", "attack_type": "rce", "confirmed": True}, "vulnerable")
    ui.wait_for_selector(".fl-item:has-text('Worse finding')")
    assert ui.locator(".fl-item.on .fl-title").inner_text() == "Another user's order is readable"
    assert ui.evaluate("document.querySelector('.fd').dataset.probe") == "kept"  # not drawn again


def test_states_filter_and_restore(ui, sample_dashboard):
    _open(ui, "SQL injection in id", "summary")
    ui.click(".fd-actions >> text=False positive")
    ui.wait_for_function("!document.querySelector('#issues-wrap').textContent.includes('SQL injection')")
    ui.select_option("#issues-state-filter", "fp")
    assert ui.locator(".fl-item").count() == 1
    ui.click(".fd-actions >> text=Restore")
    ui.wait_for_selector("text=No findings here")
    ui.click("text=Clear filters")
    assert ui.locator(".fl-item").count() == 5
    ui.select_option("#issues-state-filter", "review")
    assert ui.locator(".fl-title").all_inner_texts() == ["Possible race condition"]
    ui.evaluate(f"goToFinding('{sample_dashboard.ids.sqli}', 'SQL injection in id')")
    assert ui.locator(".fd h2").inner_text() == "SQL injection in id"


def test_retest_shows_progress_and_result(ui, sample_dashboard):
    ui.route("**/retest", lambda route: route.fulfill(json={"verdict": "fixed", "reason": "The value is now escaped"}))
    _open(ui, "SQL injection in id", "summary")
    ui.click(".fd-actions >> text=Retest")
    ui.wait_for_selector("#toast:has-text('Retest: fixed')")
    assert ui.locator(".fd-actions >> text=Retest").is_enabled()


def _compare(page, left: dict, right: dict) -> dict:
    return page.evaluate("""([l, r]) => { const c = rcCompare(rcSideFromText('a', '', l.req, l.resp || ''), rcSideFromText('b', '', r.req, r.resp || ''));
        return { changes: c.changes, resp: c.respBody.filter(x => x.left !== x.right) }; }""", [left, right])


def test_every_part_of_the_request_is_compared(ui):
    left = "POST /a?x=1 HTTP/1.1\r\nHost: h.test\r\nX-Role: user\r\nCookie: s=1; t=2\r\nContent-Type: application/json\r\n\r\n" + json.dumps(
        {"user": {"role": "member"}, "tags": [1, 2]})
    right = "PUT /b?x=2&y=3 HTTP/1.1\r\nHost: h.test\r\nx-role: admin\r\nCookie: s=1; t=9\r\nContent-Type: application/json\r\n\r\n" + json.dumps(
        {"user": {"role": "admin"}, "tags": [1]})
    changes = {(c["where"], c["name"]): (c["from"], c["to"]) for c in _compare(ui, {"req": left}, {"req": right})["changes"]}
    assert changes == {
        ("Method", ""): ("POST", "PUT"), ("Path", ""): ("/a", "/b"), ("Query", "x"): ("1", "2"), ("Query", "y"): (None, "3"),
        ("Cookie", "t"): ("2", "9"), ("Header", "X-Role"): ("user", "admin"),
        ("Body", "user.role"): ("member", "admin"), ("Body", "tags[1]"): ("2", None),
    }


def test_text_cut_by_the_backend_is_not_reported_as_removed(ui):
    body = "line\n" * 2000
    req = raw_request("GET", "/", "h.test")
    result = _compare(ui, {"req": req, "resp": raw_response(200, body)[:6000]}, {"req": req, "resp": raw_response(200, body[:9000])[:6000]})
    assert result["resp"] == []


def test_truncated_text_warns(ui, sample_dashboard):
    sample_dashboard.store.add_finding(sample_dashboard.ids.home, {
        "title": "Long answer", "severity": "high", "attack_type": "x", "confirmed": True,
        "raw_request": raw_request("GET", "/?a=1", "shop.example.test"), "probe_request": raw_request("GET", "/?a=2", "shop.example.test"),
        "probe_response": raw_response(200, "x" * 9000)[:6000]}, "vulnerable")
    ui.wait_for_function("Object.values(entries).some(e => e.findings.some(f => f.title === 'Long answer'))")
    _open(ui, "Long answer")
    assert "stops early" in ui.locator(".rc-note.warn").inner_text()


def test_large_bodies_do_not_freeze_the_page(ui):
    ms = ui.evaluate("""() => {
        const body = n => Array.from({length: 40000}, (_, i) => 'row ' + (i * n)).join('\\n');
        const side = n => ({ label: 'x', source: '', entryId: null, text: '', cut: {req: false, resp: false},
            d: { method: 'GET', url: 'https://h.test/', request_headers: {}, request_body: '', status: 200, response_headers: {}, response_body: body(n) } });
        const box = document.createElement('div'); box.id = 'big'; document.body.append(box);
        const t = performance.now(); rcShow('big', [side(1), side(3)]); return performance.now() - t; }""")
    assert ms < 3000
    assert "Only the first" in ui.locator("#big").text_content()


def test_a_description_instead_of_a_request_is_shown_as_text(ui, sample_dashboard):
    sample_dashboard.store.add_finding(sample_dashboard.ids.home, {
        "title": "Weak code check", "severity": "high", "attack_type": "mfa", "confirmed": True,
        "probe_request": "POST https://shop.example.test/otp with otp=000000"}, "vulnerable")
    ui.wait_for_function("Object.values(entries).some(e => e.findings.some(f => f.title === 'Weak code check'))")
    _open(ui, "Weak code check")
    assert "not as an HTTP message" in ui.locator("#finding-compare").inner_text()


def test_hostile_content_never_runs(ui, sample_dashboard):
    img = "<img src=x onerror=\"window.__pwned='{}'\">"
    brk = "');window.__pwned='js';('"
    everything = {name: img.format(name) + brk for name in (
        "title", "evidence", "payload", "parameter", "reasoning", "cwe", "attack_type", "snippet", "line_no", "browser_confirm_reason", "evidence_note")}
    evil = f"{img.format('m')}{brk}"
    sample_dashboard.store.add_finding(sample_dashboard.ids.home, {
        **everything, "severity": evil, "confirmed": True, "browser_confirmed": False, "validated_by": [evil, "constructor"], "poe": 3,
        "retest_state": {"verdict": evil, "reason": evil, "status": evil, "at": evil},
        "steps": [{"method": evil, "url": evil, "status": evil, "label": evil, "note": evil, "entry_id": sample_dashboard.ids.home}],
        "raw_request": f"GET /?{evil.replace(' ', '%20')}=1 HTTP/1.1\r\nHost: {evil}\r\n{evil}: {evil}\r\nCookie: {evil}\r\n\r\n{evil}",
        "raw_response": raw_response(200, evil),
        "probe_request": f"GET /{evil}?x={evil} HTTP/1.1\r\nHost: b\r\n__proto__: {evil}\r\n\r\n{json.dumps({evil: evil})}",
        "probe_response": raw_response(500, evil * 3)}, "vulnerable")
    ui.wait_for_function("Object.values(entries).some(e => e.findings.some(f => String(f.title).includes('window.__pwned')))")
    ui.evaluate("navigate('findings', 'list')")
    ui.locator(".fl-item", has_text="onerror").click()
    for tab in ("Summary", "Requests", "Steps"):
        ui.click(f".fd-tabs button:has-text('{tab}')")
        ui.wait_for_timeout(200)
        for mode in ui.locator("#finding-detail .segmented button").all():
            mode.click()
            ui.wait_for_timeout(50)
    ui.locator("#finding-detail h2").click(button="right")
    broken = ui.evaluate("""[...document.querySelectorAll('*')].flatMap(el => [...el.attributes]).filter(a => a.name.startsWith('on'))
        .filter(a => { try { new Function(a.value); return a.name === 'onerror'; } catch (_) { return true; } }).map(a => a.value)""")
    assert broken == []
    assert ui.evaluate("window.__pwned") is None


def test_summary_leaves_out_headers_the_scanner_client_adds(ui, sample_dashboard):
    """They stay in the Requests tab; the Summary names the change that matters."""
    ui.evaluate("""id => {
        const finding = entries[id].findings.find(f => f.probe_request);
        finding.probe_request = finding.probe_request.replace('\\r\\n', '\\r\\nX-Dast-Source: agent\\r\\nAccept-Encoding: gzip\\r\\n');
        goToFinding(id, finding.title);
        showFindingTab('summary');
    }""", sample_dashboard.ids.sqli)
    ui.wait_for_selector("#finding-changes:not([hidden])")
    assert ui.locator(".fd-change code").all_inner_texts() == ["id", "1", "1' OR '1'='1"]
    ui.click("#finding-changes >> text=See all 3 changes")
    ui.wait_for_function("document.getElementById('finding-compare').innerText.toLowerCase().includes('x-dast-source')")
