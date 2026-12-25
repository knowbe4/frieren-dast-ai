// ── Repeater tabs ───────────────────────────────────────────────────────────
// Each tab: { id, label, method, url, headers, body, result, comparing }
// result and the history entries are what was sent and what came back.
const _repTabs = [];
let _repActiveId = null;
let _repTabSeq = 0;

function _repTabPaneId(id) { return 'rep-pane-' + id; }
function _repTabBtnId(id)  { return 'rep-tab-' + id; }

function repNewTab(data) {
  const id    = ++_repTabSeq;
  const label = data?.label || ('Request ' + id);
  _repTabs.push({ id, label,
    method:   data?.method   || 'GET',
    url:      data?.url      || '',
    headers:  data?.headers  || '',
    body:     data?.body     || '',
    result:   null,
    comparing: false,
    followRedirects: false,
    // Per-tab request/response history (browser-style back/forward). Each entry
    // snapshots the request AND its response so navigating restores both.
    history:  [],
    histIdx:  -1,
  });
  _repRenderStrip();
  _repActivate(id);
  return id;
}

function _repRenderStrip() {
  const strip = document.getElementById('rep-tab-strip');
  if (!strip) return;
  // Remove old tab buttons (keep the "+ New" button at the end)
  strip.querySelectorAll('.rep-tab-btn').forEach(el => el.remove());
  const newBtn = strip.querySelector('button');
  _repTabs.forEach(tab => {
    const btn = document.createElement('div');
    btn.className = 'rep-tab-btn' + (tab.id === _repActiveId ? ' rep-tab-active' : '');
    btn.id = _repTabBtnId(tab.id);
    btn.innerHTML = `<span class="rep-tab-label" title="${esc(tab.label)}">${esc(tab.label)}</span>`
      + `<span class="rep-tab-close" data-id="${tab.id}" title="Close">✕</span>`;
    btn.onclick = e => {
      if (e.target.classList.contains('rep-tab-close')) return;
      _repActivate(tab.id);
    };
    btn.querySelector('.rep-tab-close').onclick = e => {
      e.stopPropagation();
      _repCloseTab(tab.id);
    };
    strip.insertBefore(btn, newBtn);
  });
}

function _repBuildPane(tab) {
  const pane = document.createElement('div');
  pane.id = _repTabPaneId(tab.id);
  pane.className = 'stack';
  pane.style.display = 'none';
  const id = tab.id;
  pane.innerHTML = `<div class="toolbar">
      <button id="rep-back-${id}" class="tbtn" onclick="_repHistNav(${id},-1)" title="Previous request" aria-label="Previous request" disabled>‹</button>
      <button id="rep-fwd-${id}" class="tbtn" onclick="_repHistNav(${id},1)" title="Next request" aria-label="Next request" disabled>›</button>
      <select id="rep-method-${id}" aria-label="Method">${[...new Set(['GET','POST','PUT','PATCH','DELETE','OPTIONS','HEAD', tab.method])].map(m =>
        `<option${m === tab.method ? ' selected' : ''}>${esc(m)}</option>`).join('')}</select>
      <input id="rep-url-${id}" class="grow" aria-label="URL" value="${esc(tab.url)}" placeholder="https://example.com/path">
      <label class="check" title="Follow 3xx redirects"><input type="checkbox" id="rep-follow-${id}"${tab.followRedirects ? ' checked' : ''}> Follow redirects</label>
      <button class="tbtn" onclick="_repClearTab(${id})">Clear</button>
      <button class="tbtn pri" onclick="_repSendTab(${id})">Send</button>
    </div>
    <div class="rep-split">
      <div class="rep-side" id="rep-left-${id}">
        <label class="ed-lbl" for="rep-headers-${id}">Headers, one per line</label>
        <textarea id="rep-headers-${id}" class="editor grow" spellcheck="false" placeholder="Content-Type: application/json&#10;Authorization: Bearer token"></textarea>
        <div class="rep-hdrag" title="Drag to resize"></div>
        <label class="ed-lbl" for="rep-body-${id}">Body</label>
        <textarea id="rep-body-${id}" class="editor grow" spellcheck="false" placeholder='{"query": "...", "variables": {}}'></textarea>
      </div>
      <div class="rep-vdrag" title="Drag to resize"></div>
      <div class="rep-side" id="rep-right-${id}">
        <div class="ed-lbl"><span>Response</span> <span id="rep-status-${id}" class="bar-note" role="status"></span>
          <button class="tbtn" id="rep-compare-${id}" onclick="_repToggleCompare(${id})" aria-pressed="false" title="Compare this request and its response with the one sent before it" disabled>Compare with previous</button></div>
        <div class="rc-host"><div id="rep-response-${id}"></div></div>
      </div>
    </div>`;
  const headers = pane.querySelector(`#rep-headers-${id}`), body = pane.querySelector(`#rep-body-${id}`);
  headers.value = tab.headers;
  body.value = tab.body;
  _repWireHDrag(pane.querySelector('.rep-hdrag'), headers, body);
  _repWireVDrag(pane.querySelector('.rep-vdrag'), pane.querySelector(`#rep-left-${id}`), pane.querySelector(`#rep-right-${id}`));
  return pane;
}

// Draws the response of the open request or, while comparing, that request and
// the one sent before it.
function _repShowResult(tab) {
  const box = document.getElementById(`rep-response-${tab.id}`);
  const status = document.getElementById(`rep-status-${tab.id}`);
  if (!box) return;
  const at = tab.histIdx, result = tab.result;
  if (at < 1) tab.comparing = false;
  const button = document.getElementById(`rep-compare-${tab.id}`);
  button.disabled = at < 1;
  button.setAttribute('aria-pressed', String(tab.comparing));
  button.textContent = tab.comparing ? 'Show only the response' : 'Compare with previous';
  if (!result) {
    box.className = 'blank';
    box.textContent = 'Send the request to see the response here';
    status.textContent = '';
    return;
  }
  status.textContent = result.summary + (tab.history.length > 1 ? ` · ${at + 1} of ${tab.history.length}` : '');
  const side = (snap, label) => ({ label, source: snap.summary, entryId: null, d: snap.d, text: '', cut: { req: false, resp: false } });
  if (tab.comparing) rcShow(box.id, [side(tab.history[at - 1], 'Previous'), side(result, 'This one')], { actions: false });
  else rcShow(box.id, [side(result, 'Response')], { part: 'resp', actions: false, note: result.note });
}

function _repToggleCompare(id) {
  const tab = _repTabs.find(t => t.id === id);
  if (!tab) return;
  tab.comparing = !tab.comparing;
  if (tab.comparing) _rcMode = 'diff';
  _repShowResult(tab);
}

function _repWireHDrag(handle, topEl, botEl) {
  handle.addEventListener('mousedown', e => {
    e.preventDefault();
    const startY   = e.clientY;
    const startTop = topEl.getBoundingClientRect().height;
    function onMove(ev) {
      const delta = ev.clientY - startY;
      const newH  = Math.max(40, startTop + delta);
      topEl.style.flex = 'none';
      topEl.style.height = newH + 'px';
    }
    function onUp() {
      document.removeEventListener('mousemove', onMove);
      document.removeEventListener('mouseup', onUp);
    }
    document.addEventListener('mousemove', onMove);
    document.addEventListener('mouseup', onUp);
  });
}

function _repWireVDrag(handle, leftEl, rightEl) {
  handle.addEventListener('mousedown', e => {
    e.preventDefault();
    const container = handle.parentElement;
    const totalW    = container.getBoundingClientRect().width;
    const startX    = e.clientX;
    const startLeft = leftEl.getBoundingClientRect().width;
    function onMove(ev) {
      const delta   = ev.clientX - startX;
      const newLeft = Math.max(120, Math.min(totalW - 120 - 6, startLeft + delta));
      leftEl.style.flex  = 'none';
      leftEl.style.width = newLeft + 'px';
      rightEl.style.flex = '1';
    }
    function onUp() {
      document.removeEventListener('mousemove', onMove);
      document.removeEventListener('mouseup', onUp);
    }
    document.addEventListener('mousemove', onMove);
    document.addEventListener('mouseup', onUp);
  });
}

function _repActivate(id) {
  const content = document.getElementById('rep-tab-content');
  if (!content) return;
  _repActiveId = id;

  // Save state from previously active pane before switching
  _repTabs.forEach(tab => {
    const pane = document.getElementById(_repTabPaneId(tab.id));
    if (!pane) {
      // Pane not yet created — create it now (lazy)
      const newPane = _repBuildPane(tab);
      content.appendChild(newPane);
    }
  });

  // Show/hide panes and update strip
  _repTabs.forEach(tab => {
    const pane = document.getElementById(_repTabPaneId(tab.id));
    if (pane) pane.style.display = tab.id === id ? 'flex' : 'none';
    const btn = document.getElementById(_repTabBtnId(tab.id));
    if (btn) btn.className = 'rep-tab-btn' + (tab.id === id ? ' rep-tab-active' : '');
  });
  // Sync back/forward enabled state for the now-visible pane.
  _repUpdateHistButtons(id);
  _repShowResult(_repTabs.find(t => t.id === id));
}

function _repCloseTab(id) {
  const idx = _repTabs.findIndex(t => t.id === id);
  if (idx === -1) return;
  _repTabs.splice(idx, 1);
  const pane = document.getElementById(_repTabPaneId(id));
  if (pane) pane.remove();
  _repRenderStrip();
  if (_repTabs.length === 0) {
    _repActiveId = null;
  } else {
    const next = _repTabs[Math.min(idx, _repTabs.length - 1)];
    _repActivate(next.id);
  }
}

async function _repSendTab(id) {
  const tab = _repTabs.find(t => t.id === id);
  if (!tab) return;
  const method  = document.getElementById(`rep-method-${id}`)?.value || tab.method;
  const url     = (document.getElementById(`rep-url-${id}`)?.value || '').trim();
  const hdrsRaw = document.getElementById(`rep-headers-${id}`)?.value || '';
  const body    = (document.getElementById(`rep-body-${id}`)?.value || '').trim();
  const followRedirects = !!document.getElementById(`rep-follow-${id}`)?.checked;
  const respEl  = document.getElementById(`rep-response-${id}`);
  const stEl    = document.getElementById(`rep-status-${id}`);
  if (!url) { stEl.textContent = 'Enter a URL first'; document.getElementById(`rep-url-${id}`).focus(); return; }
  tab.followRedirects = followRedirects;

  const headers = Object.create(null);  // header names are free text: "__proto__" must be an ordinary key
  for (const line of hdrsRaw.split('\n')) {
    const idx2 = line.indexOf(':');
    if (idx2 > 0) headers[line.slice(0,idx2).trim()] = line.slice(idx2+1).trim();
  }

  // Auto-label tab with host after first send
  try {
    const u = new URL(url);
    tab.label = u.hostname + u.pathname.replace(/\/$/, '');
    if (tab.label.length > 28) tab.label = tab.label.slice(0, 26) + '…';
    _repRenderStrip();
  } catch(_) {}

  stEl.textContent = 'Sending…';
  respEl.className = 'blank';
  respEl.textContent = 'Waiting for the response…';

  try {
    const r = await fetch('/api/repeater/send', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ method, url, headers, body: body || null, follow_redirects: followRedirects }),
    });
    const data = await r.json();
    if (!r.ok || !data.status) throw new Error(data.error || `The dashboard answered ${r.status}`);
    const hops = data.redirect_chain || [];
    _repHistPush(tab, {
      method, url, headers: hdrsRaw, body, followRedirects,
      summary: `HTTP ${data.status} · ${data.elapsed_ms} ms`,
      note: hops.length ? `Redirected: ${[...hops, data.final_url].join(' → ')}` : '',
      d: { method, url, request_headers: headers, request_body: body,
           status: data.status, response_headers: data.headers || {}, response_body: data.body || '' },
    });
    _repShowResult(tab);
  } catch (e) {
    stEl.textContent = '';
    respEl.className = 'blank';
    respEl.innerHTML = `<b>No response</b><p>${esc(e.message || e)}</p>`;
  }
}

// ── per-tab request history (browser-style back/forward) ────────────────────
const _REP_HIST_MAX = 50;

function _repHistPush(tab, snapshot) {
  // If the user navigated back and then sent a new request, drop the forward
  // entries — the new request becomes the new head (matches browser history).
  if (tab.histIdx < tab.history.length - 1) {
    tab.history = tab.history.slice(0, tab.histIdx + 1);
  }
  tab.history.push(snapshot);
  if (tab.history.length > _REP_HIST_MAX) tab.history.shift();
  tab.histIdx = tab.history.length - 1;
  tab.result = snapshot;
  _repUpdateHistButtons(tab.id);
}

function _repHistNav(id, dir) {
  const tab = _repTabs.find(t => t.id === id);
  if (!tab) return;
  const nextIdx = tab.histIdx + dir;
  if (nextIdx < 0 || nextIdx >= tab.history.length) return;
  tab.histIdx = nextIdx;
  const snap = tab.history[nextIdx];

  // Restore request fields + response from the snapshot.
  const methodEl = document.getElementById(`rep-method-${id}`);
  const urlEl    = document.getElementById(`rep-url-${id}`);
  const hdrEl    = document.getElementById(`rep-headers-${id}`);
  const bodyEl   = document.getElementById(`rep-body-${id}`);
  const followEl = document.getElementById(`rep-follow-${id}`);
  if (methodEl) methodEl.value = snap.method;
  if (urlEl)    urlEl.value    = snap.url;
  if (hdrEl)    hdrEl.value    = snap.headers;
  if (bodyEl)   bodyEl.value   = snap.body;
  if (followEl) followEl.checked = !!snap.followRedirects;
  // Keep tab state in sync so switching tabs doesn't lose the restored view.
  tab.method = snap.method; tab.url = snap.url; tab.headers = snap.headers;
  tab.body = snap.body; tab.followRedirects = !!snap.followRedirects;
  tab.result = snap;
  _repUpdateHistButtons(id);
  _repShowResult(tab);
}

function _repUpdateHistButtons(id) {
  const tab = _repTabs.find(t => t.id === id);
  if (!tab) return;
  const back = document.getElementById(`rep-back-${id}`);
  const fwd  = document.getElementById(`rep-fwd-${id}`);
  if (back) back.disabled = tab.histIdx <= 0;
  if (fwd)  fwd.disabled  = tab.histIdx >= tab.history.length - 1;
}

function _repClearTab(id) {
  const tab = _repTabs.find(t => t.id === id);
  if (!tab) return;
  for (const field of ['url', 'headers', 'body']) document.getElementById(`rep-${field}-${id}`).value = '';
  tab.result = null;
  tab.comparing = false;
  _repShowResult(tab);
}

// ── Send to AI ──────────────────────────────────────────────────────────────
let _sendToAiId = null;

function openSendToAI(entryId) {
  _sendToAiId = entryId;
  const entry = entries[entryId];
  document.getElementById('send-ai-target').textContent = entry ? `${entry.method} ${entry.url}` : '';
  document.getElementById('send-ai-note').value = '';
  document.getElementById('send-ai-popover').style.display = 'flex';
  document.getElementById('send-ai-note').focus();
}
function closeSendToAI() {
  document.getElementById('send-ai-popover').style.display = 'none';
}
async function confirmSendToAI() {
  const note = document.getElementById('send-ai-note').value.trim();
  closeSendToAI();
  const resp = await fetch('/api/manual/send-to-ai', {
    method: 'POST',
    headers: {'Content-Type':'application/json'},
    body: JSON.stringify({ entry_id: _sendToAiId, note })
  });
  if (resp.ok) {
    showToast('Queued for AI analysis');
  } else {
    showToast('Failed to queue', 'error');
  }
}
// Close popover on outside click (btn-send-ai removed — triggered via context menu only).
// Ignore clicks originating inside the context menu: the same click that picks
// "Scan with AI" opens this popover, and without this guard it would bubble to
// document and immediately close the popover it just opened.
document.addEventListener('click', e => {
  const pop = document.getElementById('send-ai-popover');
  if (pop && !pop.contains(e.target) && !e.target.closest('#ctx-menu')) {
    pop.style.display = 'none';
  }
});

function repLoadEntry(entryId) {
  fetch('/api/entry/' + entryId).then(r => r.json()).then(d => {
    const hdrs = Object.entries(d.request_headers || {})
      .filter(([k]) => !['host','content-length','transfer-encoding','connection'].includes(k.toLowerCase()))
      .map(([k,v]) => `${k}: ${v}`).join('\n');
    let label = (d.method || 'GET') + ' ' + (d.url || '');
    try { const u = new URL(d.url); label = (d.method||'GET') + ' ' + u.hostname + u.pathname; } catch(_) {}
    if (label.length > 32) label = label.slice(0, 30) + '…';
    repNewTab({ method: d.method || 'GET', url: d.url || '', headers: hdrs, body: d.request_body || '', label });
    switchMain('repeater');
  });
}

function repLoadRaw(rawHttp) {
  // Parse a raw HTTP request string (e.g. from agent probe_request) into Repeater.
  // Format: "METHOD url HTTP/1.1\r\nHeader: value\r\n...\r\n\r\nbody"
  if (!rawHttp) return;
  try {
    const [headPart, ...bodyParts] = rawHttp.split(/\r?\n\r?\n/);
    const body = bodyParts.join('\n\n');
    const lines = headPart.split(/\r?\n/);
    const firstLine = lines[0] || '';
    const parts = firstLine.split(' ');
    const method = parts[0] || 'GET';
    let url = parts[1] || '';

    // Parse headers to get Host
    const headerLines = lines.slice(1);
    let host = '';
    const filteredHeaders = [];
    for (const line of headerLines) {
      const idx = line.indexOf(':');
      if (idx < 0) continue;
      const k = line.slice(0, idx).trim().toLowerCase();
      const v = line.slice(idx + 1).trim();
      if (k === 'host') { host = v; continue; }
      if (['content-length','transfer-encoding','connection'].includes(k)) continue;
      filteredHeaders.push(`${line.slice(0, idx).trim()}: ${v}`);
    }

    // Build full URL if it's a path only
    if (url.startsWith('/') && host) {
      const scheme = host.includes(':443') || !host.includes(':') ? 'https' : 'http';
      url = `${scheme}://${host}${url}`;
    }

    let label = method + ' ' + url;
    try { const u = new URL(url); label = method + ' ' + u.hostname + u.pathname; } catch(_) {}
    if (label.length > 32) label = label.slice(0, 30) + '…';

    repNewTab({ method, url, headers: filteredHeaders.join('\n'), body, label });
    switchMain('repeater');
  } catch(_) {}
}

// ── intruder ───────────────────────────────────────────────────────────
let _itrJobId = null;
let _itrPollTimer = null;
let _itrResultCount = 0;
let _itrSent = null;      // the request of the running attack, markers included
let _itrResults = [];

// Show/hide the custom-payloads textarea based on payload source selection
document.querySelectorAll('input[name="itr-payload-src"]').forEach(el => {
  el.addEventListener('change', () => {
    const isCustom = document.querySelector('input[name="itr-payload-src"]:checked')?.value === 'custom';
    document.getElementById('itr-custom-payloads').style.display = isCustom ? 'block' : 'none';
  });
});

function itrMarkSelection() {
  const ta = document.getElementById('itr-body');
  const start = ta.selectionStart;
  const end   = ta.selectionEnd;
  if (start === end) { showToast('Select text in the Body field first, then click Mark selection.', true); return; }
  const before  = ta.value.slice(0, start);
  const sel     = ta.value.slice(start, end);
  const after   = ta.value.slice(end);
  ta.value = before + '§' + sel + '§' + after;
  ta.selectionStart = start;
  ta.selectionEnd   = end + 2;
  ta.focus();
}

function itrClear() {
  document.getElementById('itr-url').value = '';
  document.getElementById('itr-headers').value = '';
  document.getElementById('itr-body').value = '';
  _itrResetResults();
  document.getElementById('itr-status').textContent = 'status: idle';
}

function itrLoadFromRepeater() {
  const id = _repActiveId;
  if (!id) return;
  document.getElementById('itr-method').value  = document.getElementById(`rep-method-${id}`)?.value || 'GET';
  document.getElementById('itr-url').value     = document.getElementById(`rep-url-${id}`)?.value || '';
  document.getElementById('itr-headers').value = document.getElementById(`rep-headers-${id}`)?.value || '';
  document.getElementById('itr-body').value    = document.getElementById(`rep-body-${id}`)?.value || '';
}

function itrLoadEntry(entryId) {
  fetch('/api/entry/' + entryId).then(r => r.json()).then(d => {
    document.getElementById('itr-method').value = d.method || 'GET';
    document.getElementById('itr-url').value = d.url || '';
    const hdrs = Object.entries(d.request_headers || {})
      .filter(([k]) => !['host','content-length','transfer-encoding','connection'].includes(k.toLowerCase()))
      .map(([k,v]) => `${k}: ${v}`).join('\n');
    document.getElementById('itr-headers').value = hdrs;
    document.getElementById('itr-body').value = d.request_body || '';
    switchMain('intruder');
  });
}

function _itrResetResults() {
  _itrResultCount = 0;
  document.getElementById('itr-result-count').textContent = '0';
  document.getElementById('itr-results-tbody').innerHTML =
    '<tr><td colspan="7" class="none">No results yet. Set up the request and start the attack.</td></tr>';
}

async function itrStartAttack() {
  const method  = document.getElementById('itr-method').value;
  const url     = document.getElementById('itr-url').value.trim();
  if (!url) { showToast('Enter a target URL first.', true); return; }

  const headersRaw = document.getElementById('itr-headers').value;
  const body       = document.getElementById('itr-body').value;
  const attackTypes = Array.from(document.querySelectorAll('.itr-type-cb:checked')).map(cb => cb.value);
  if (attackTypes.length === 0) { showToast('Select at least one attack type.', true); return; }

  const aiMode       = document.querySelector('input[name="itr-ai-mode"]:checked')?.value || 'full';
  const payloadSrc   = document.querySelector('input[name="itr-payload-src"]:checked')?.value || 'yaml';
  const customPayloads = document.getElementById('itr-custom-payloads').value;

  // Reset UI
  _itrResetResults();
  _itrSent = { method, url, headers: headersRaw, body };
  document.getElementById('itr-status').textContent = 'status: starting...';
  document.getElementById('itr-start-btn').disabled = true;
  document.getElementById('itr-stop-btn').disabled  = false;
  const bar = document.getElementById('itr-progress-bar');
  const fill = document.getElementById('itr-progress-fill');
  bar.style.display = 'block';
  fill.style.width = '0%';

  try {
    const resp = await fetch('/api/intruder/run', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({
        method, url, headers_raw: headersRaw, body,
        attack_types: attackTypes, ai_mode: aiMode,
        payload_source: payloadSrc, custom_payloads: customPayloads,
      }),
    });
    const data = await resp.json();
    if (data.error) { _itrDone('error: ' + data.error); return; }
    _itrJobId = data.job_id;
    _itrPoll();
  } catch (e) {
    _itrDone('request failed: ' + e.message);
  }
}

function _itrPoll() {
  if (!_itrJobId) return;
  clearTimeout(_itrPollTimer);
  _itrPollTimer = setTimeout(async () => {
    try {
      const r = await fetch('/api/intruder/results/' + _itrJobId);
      const data = await r.json();
      _itrRenderResults(data.results || []);
      const prog = data.progress || {};
      const done  = prog.done  || 0;
      const total = prog.total || 0;
      const pct   = total > 0 ? Math.round((done / total) * 100) : 0;
      document.getElementById('itr-progress-fill').style.width = pct + '%';
      if (data.status === 'running') {
        document.getElementById('itr-status').textContent =
          `status: running — ${done} / ${total} requests...`;
        _itrPoll();
      } else {
        _itrDone(`status: ${data.status} — ${done} requests sent`);
      }
    } catch (e) {
      _itrDone('poll error: ' + e.message);
    }
  }, 600);
}

function _itrDone(msg) {
  document.getElementById('itr-status').textContent = msg;
  document.getElementById('itr-start-btn').disabled = false;
  document.getElementById('itr-stop-btn').disabled  = true;
  clearTimeout(_itrPollTimer);
}

async function itrStopAttack() {
  if (!_itrJobId) return;
  try {
    await fetch('/api/intruder/stop/' + _itrJobId, { method: 'POST' });
    document.getElementById('itr-status').textContent = 'status: stopping...';
    document.getElementById('itr-stop-btn').disabled = true;
  } catch (e) { /* ignore */ }
}

function _itrRenderResults(results) {
  if (!results || results.length === 0) return;
  _itrResultCount = results.length;
  _itrResults = results;
  document.getElementById('itr-result-count').textContent = String(results.length);
  // Payloads are attack strings by design (built-in, custom or AI lists):
  // esc() covers the quotes too, so "  onmouseover=..." cannot leave title="".
  document.getElementById('itr-results-tbody').innerHTML = results.map((r, i) => {
    const payload = esc(String(r.payload ?? '').slice(0, 400));
    const result = r.finding_title ? `<span class="tag bad">${esc(r.finding_title)}</span>`
      : r.hit ? '<span class="tag warn" title="Server error, error text or a slow answer">Unusual answer</span>' : '';
    return `<tr data-itr-row="${i}"><td>${esc(r.n)}</td><td class="mono" title="${payload}">${payload}</td>
      <td class="${_entryStatusClass(r.status_code)}">${esc(r.status_code || 'none')}</td><td>${esc(r.duration_ms ?? '')}</td><td>${esc(r.length_bytes ?? '')}</td>
      <td>${result}</td><td><button class="link" onclick="itrResultToRepeater(${i})" title="Open this request, with the payload in it, in a new Repeater tab">Repeater</button></td></tr>`;
  }).join('');
}

// Opens the attack's request with one payload in it. The Intruder keeps only the
// status, time and size of each answer, so the Repeater is where to read one.
function itrResultToRepeater(index) {
  const row = _itrResults[index];
  if (!row || !_itrSent) return;
  const payload = String(row.payload ?? ''), marker = /§[^§]*§/;
  const sub = s => (typeof s === 'string' && marker.test(s)) ? s.replace(marker, () => payload) : s;
  // The injection point may sit in the URL, a header or the body. Substitute wherever
  // the marker is; only fall back to using the payload AS the body when none carries one.
  const anyMarker = [_itrSent.url, _itrSent.headers, _itrSent.body].some(s => typeof s === 'string' && marker.test(s));
  const body = anyMarker ? sub(_itrSent.body) : (_itrSent.body || payload);
  repNewTab({ ..._itrSent, url: sub(_itrSent.url), headers: sub(_itrSent.headers), body, label: `Payload ${row.n}` });
  navigate('test', 'repeater');
}
