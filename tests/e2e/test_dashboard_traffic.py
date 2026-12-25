"""History filters, Site map, Intercept changes, Repeater comparison and Intruder results."""

from __future__ import annotations

import json


def _visible(page) -> int:
    return page.evaluate("[...document.querySelectorAll('#tbody tr')].filter(tr => tr.style.display !== 'none').length")


def test_history_shows_the_path_and_keeps_filters_in_a_menu(ui):
    ui.evaluate("navigate('traffic', 'history')")
    ui.wait_for_function("document.querySelectorAll('#tbody tr').length >= 5")
    path = ui.locator("#tbody td.cp").first.bounding_box()
    assert path["width"] > 120
    assert not ui.locator("#chk-src-scan").is_visible()

    total = _visible(ui)
    ui.click("#history-filters-btn")
    ui.locator("#chk-src-proxy").uncheck()
    assert ui.locator("#history-filters").is_visible()  # stays open to choose more than one
    assert ui.locator("#history-filters-btn").inner_text() == "Filters (1) ▾"
    ui.wait_for_function("!document.getElementById('history-empty').hidden || document.querySelectorAll('#tbody tr').length")
    assert _visible(ui) < total
    ui.click("text=Reset filters")
    assert _visible(ui) == total
    assert ui.locator("#history-filters-btn").inner_text() == "Filters ▾"


def test_history_says_why_it_is_empty(ui):
    ui.evaluate("navigate('traffic', 'history')")
    total = _visible(ui)
    ui.fill("#filter", "nothing has this text")
    ui.wait_for_selector("#history-empty:has-text('No request matches')")
    ui.click("#history-empty >> text=Clear filters")
    ui.wait_for_selector("#history-empty", state="hidden")
    assert _visible(ui) == total


def test_choosing_a_host_hides_its_repeated_column(ui):
    ui.evaluate("navigate('traffic', 'history')")
    assert ui.locator("#th-host").is_visible()
    ui.click("#hosts-list .host-item:has-text('api.example.test')")
    assert not ui.locator("#th-host").is_visible()
    ui.click("#host-all")
    assert ui.locator("#th-host").is_visible()


def test_columns_can_be_shown_and_are_remembered(ui):
    ui.evaluate("navigate('traffic', 'history')")
    ui.click("[data-menu='history-more']")
    ui.check("#col-menu [data-col='cb']")
    assert ui.locator("#th-body").is_visible()
    ui.evaluate("navigate('traffic', 'sitemap')")
    assert ui.locator("#smth-ms").is_visible()  # History's hidden columns do not reach other tables
    ui.wait_for_load_state("networkidle")
    ui.reload(wait_until="networkidle")
    ui.evaluate("navigate('traffic', 'history')")
    assert ui.locator("#th-body").is_visible()


def test_site_map_opens_on_a_host(ui):
    ui.evaluate("navigate('traffic', 'sitemap')")
    ui.wait_for_selector("#sm-tbody tr")
    assert ui.locator("#sm-hosts-list .host-item.on").count() == 1


def _pause(page, **changes) -> None:
    item = {"id": "p1", "phase": "request", "method": "POST", "host": "api.example.test", "path": "/v1/orders",
            "url": "https://api.example.test/v1/orders", "headers": {"content-type": "application/json", "x-role": "user"},
            "body": '{"qty": 1}'}
    item |= {"orig_" + k: item[k] for k in ("method", "url", "headers", "body")} | changes
    page.evaluate("item => { navigate('traffic', 'intercept'); _interceptQueue = [item]; _interceptSelectReq(item.id); }", item)


def test_intercept_explains_itself_when_off(ui):
    ui.evaluate("navigate('traffic', 'intercept')")
    assert "Turn it on" in ui.locator("#intercept-queue-list").inner_text()
    assert ui.locator("#intercept-toggle-btn").inner_text() == "Intercept is off"


def test_intercept_compares_what_arrived_with_the_edited_text(ui):
    _pause(ui)
    ui.click("#ie-diff-btn")
    assert "The two requests are the same" in ui.locator("#intercept-diff").inner_text()
    ui.click("#ie-diff-btn")
    ui.fill("#intercept-raw", ui.locator("#intercept-raw").input_value().replace("x-role: user", "x-role: admin").replace("1}", "-1}"))
    ui.click("#ie-diff-btn")
    assert not ui.locator("#intercept-raw").is_visible()
    rows = ui.locator("#intercept-diff .rc-row.changed").all_text_contents()
    assert rows == ["x-roleuserx-roleadmin", '  "qty": 1  "qty": -1']
    ui.click("#ie-diff-btn")
    assert "x-role: admin" in ui.locator("#intercept-raw").input_value()  # the edit is still there


def test_intercept_compares_responses(ui):
    _pause(ui, phase="response", resp_status=200, resp_headers={"x-a": "2"}, resp_body="new",
           orig_resp_status=403, orig_resp_headers={"x-a": "1"}, orig_resp_body="old")
    ui.click("#ie-diff-btn")
    text = ui.locator("#intercept-diff").inner_text()
    assert "403" in text and "200" in text
    assert ui.locator("#intercept-diff .rc-row.changed").all_text_contents() == ["x-a1x-a2", "oldnew"]


def _answer(page, *answers: dict) -> None:
    queue = list(answers)
    page.route("**/api/repeater/send", lambda route: route.fulfill(json=queue.pop(0)))


def _reply(status: int, body: str, **extra) -> dict:
    return {"status": status, "elapsed_ms": 12, "headers": {"content-type": "application/json"}, "body": body,
            "redirect_chain": [], "final_url": "", **extra}


def test_repeater_compares_with_the_request_sent_before(ui):
    _answer(ui, _reply(200, '{"role": "user"}'), _reply(500, '{"role": "admin"}'))
    tab = ui.evaluate("(() => { navigate('test', 'repeater'); return repNewTab({ method: 'POST', url: 'https://api.example.test/me', body: 'a=1' }) })()")
    response, compare = ui.locator(f"#rep-response-{tab}"), ui.locator(f"#rep-compare-{tab}")
    ui.locator("#panel-repeater .tbtn.pri:visible").click()
    ui.wait_for_function(f"document.getElementById('rep-status-{tab}').textContent.startsWith('HTTP 200')")
    assert compare.is_disabled()
    ui.fill(f"#rep-body-{tab}", "a=2")
    ui.locator("#panel-repeater .tbtn.pri:visible").click()
    ui.wait_for_function(f"document.getElementById('rep-status-{tab}').textContent.startsWith('HTTP 500')")
    compare.click()
    assert response.locator(".rc-head b").all_inner_texts() == ["Previous", "This one"]
    assert response.locator(".rc-row.changed").all_text_contents() == ["a=1a=2", '  "role": "user"  "role": "admin"']

    ui.click(f"#rep-back-{tab}")
    assert ui.locator(f"#rep-body-{tab}").input_value() == "a=1"
    assert response.locator(".rc-head").count() == 1 and "user" in response.inner_text()
    response.locator(".rc-cell").first.click(button="right")
    assert "Send" in ui.locator("#ctx-menu .ctx-item").all_inner_texts()[0]


def test_repeater_shows_redirects_and_errors(ui):
    _answer(ui, _reply(200, "ok", redirect_chain=["https://a.test/1"], final_url="https://a.test/2"), {"error": "<img src=x onerror=window.__pwned=1>"})
    tab = ui.evaluate("(() => { navigate('test', 'repeater'); return repNewTab({ url: 'https://a.test/1' }) })()")
    ui.evaluate(f"_repSendTab({tab})")
    assert "Redirected: https://a.test/1 → https://a.test/2" in ui.locator(f"#rep-response-{tab}").inner_text()
    ui.evaluate(f"_repSendTab({tab})")
    assert "No response" in ui.locator(f"#rep-response-{tab}").inner_text()
    assert ui.evaluate("window.__pwned") is None


def test_repeater_keeps_an_unusual_method(ui):
    tab = ui.evaluate("(() => { navigate('test', 'repeater'); return repNewTab({ method: 'PROPFIND', url: 'https://a.test/' }) })()")
    assert ui.locator(f"#rep-method-{tab}").input_value() == "PROPFIND"


def test_intruder_result_opens_with_its_payload(ui):
    payload = "$&'\"><img src=x onerror=window.__pwned=1>"
    ui.route("**/api/intruder/run", lambda route: route.fulfill(json={"job_id": "j"}))
    ui.route("**/api/intruder/results/j", lambda route: route.fulfill(json={"status": "done", "progress": {"done": 1, "total": 1},
        "results": [{"n": 1, "payload": payload, "status_code": 500, "duration_ms": 3, "length_bytes": 9, "hit": True, "finding_title": payload}]}))
    ui.evaluate("navigate('test', 'intruder')")
    ui.fill("#itr-url", "https://a.test/x")
    ui.fill("#itr-body", json.dumps({"id": "§1§", "z": 2}, ensure_ascii=False))
    ui.click("#itr-start-btn")
    ui.wait_for_selector("[data-itr-row]")
    ui.fill("#itr-body", "changed after the attack")
    ui.locator("[data-itr-row]").click(button="right")
    assert ui.locator("#ctx-menu .ctx-item").all_inner_texts()[:2] == ["Open in Repeater", "Copy payload"]
    ui.keyboard.press("Escape")
    ui.click("[data-itr-row] button")
    body = ui.evaluate("document.getElementById('rep-body-' + _repActiveId).value")
    assert body == '{"id": "' + payload + '", "z": 2}'
    assert ui.evaluate("window.__pwned") is None


def test_every_field_of_the_changed_screens_has_a_name(ui):
    ui.evaluate("navigate('test', 'repeater'); repNewTab()")
    nameless = ui.evaluate("""[...document.querySelectorAll('#panel-repeater, #panel-intruder, #proxy-history, #proxy-intercept, #panel-findings')]
        .flatMap(p => [...p.querySelectorAll('input:not([type=file]):not([style*="display:none"]), select, textarea')])
        .filter(el => !el.labels?.length && !el.ariaLabel && !el.title && !el.classList.contains('rchk')).map(el => el.id || el.outerHTML.slice(0, 80))""")
    assert nameless == []
