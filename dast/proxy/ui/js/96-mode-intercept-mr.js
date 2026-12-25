// ── Mode switcher ──────────────────────────────────────────────────────────
let _aiMode = false;
let _autoScanEnabled = false;      // current server-side auto-scan state
let _autoScanBeforeAiMode = false; // remember state before AI mode

// Enable/disable auto-scanning of in-scope traffic. AI mode turns this on for
// the duration and restores the prior state on exit.
async function setAutoScan(enabled) {
  _autoScanEnabled = enabled;
  try {
    await fetch('/api/ai/auto-scan', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ enabled }),
    });
  } catch (_) {}
}

async function setMode(mode) {
  _aiMode = mode === 'ai';
  await fetch('/api/mode', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ ai_mode: _aiMode }),
  });

  const manual = document.getElementById('pill-manual');
  const ai     = document.getElementById('pill-ai');

  if (_aiMode) {
    manual.classList.remove('on'); ai.classList.add('on');
    ai.style.background = 'var(--green)';
    // Save current auto-scan state and enable it in AI mode.
    _autoScanBeforeAiMode = _autoScanEnabled;
    await setAutoScan(true);
    showToast('AI mode — auto-scanning all in-scope traffic');
  } else {
    ai.classList.remove('on'); ai.style.background = '';
    manual.classList.add('on');
    // Restore auto-scan to what it was before AI mode.
    await setAutoScan(_autoScanBeforeAiMode);
    showToast('Manual mode');
  }
}

// Restore mode state on connect
async function loadMode() {
  try {
    const r = await fetch('/api/mode');
    const d = await r.json();
    if (d.ai_mode) setMode('ai'); else setMode('manual');
  } catch(_) {}
}

// ── Intercept mode ──────────────────────────────────────────────────────────

let _interceptEnabled     = false;
let _interceptRespEnabled = false;
let _interceptQueue       = [];
let _interceptSelId       = null;
let _interceptActiveTab   = 'request';   // 'request' | 'response'
let _interceptDiffMode    = false;       // show original-vs-modified diff instead of the editor

async function interceptLoadStatus() {
  try {
    const r = await fetch('/api/intercept/status');
    const d = await r.json();
    _interceptEnabled     = d.enabled;
    _interceptRespEnabled = d.intercept_response || false;
    _interceptUpdateBtn();
    if (d.queue_size > 0) {
      const qr = await fetch('/api/intercept/queue');
      _interceptQueue = await qr.json();
      _interceptRenderQueue();
      _interceptUpdateBadge(d.queue_size);
      if (!_interceptSelId && _interceptQueue.length > 0) {
        _interceptSelectReq(_interceptQueue[0].id);
      }
    }
  } catch(_) {}
}

async function interceptToggle() {
  const r = await fetch('/api/intercept/toggle', {
    method: 'POST', headers: {'content-type':'application/json'}, body: '{}'
  });
  const d = await r.json();
  _interceptEnabled = d.enabled;
  _interceptUpdateBtn();
  showToast(_interceptEnabled ? 'Intercept ON — requests will pause for review' : 'Intercept OFF — pending requests forwarded');
  if (_interceptEnabled) switchProxySub('intercept');
}

async function interceptToggleResponse(checked) {
  const body = checked !== undefined ? JSON.stringify({enabled: checked}) : '{}';
  const r = await fetch('/api/intercept/toggle-response', {
    method: 'POST', headers: {'content-type':'application/json'}, body,
  });
  const d = await r.json();
  _interceptRespEnabled = d.intercept_response;
  _interceptUpdateBtn();
}

function _interceptUpdateBtn() {
  const btn = document.getElementById('intercept-toggle-btn');
  if (btn) {
    btn.classList.toggle('on', _interceptEnabled);
    btn.textContent = _interceptEnabled ? 'Intercept ON' : 'Intercept';
  }
  const chk = document.getElementById('intercept-resp-chk');
  if (chk) chk.checked = _interceptRespEnabled;
}

function _interceptUpdateBadge(count) {
  const badge = document.getElementById('intercept-badge');
  if (!badge) return;
  badge.textContent = count > 0 ? String(count) : '';
  badge.classList.toggle('on', count > 0);
}

function _interceptSwitchTab(tab) {
  _interceptActiveTab = tab;
  document.getElementById('ie-tab-req').classList.toggle('on', tab === 'request');
  document.getElementById('ie-tab-resp').classList.toggle('on', tab === 'response');
  const req = _interceptQueue.find(r => r.id === _interceptSelId);
  if (req) _interceptPopulateEditor(req);
}

function _interceptRenderQueue() {
  const list  = document.getElementById('intercept-queue-list');
  const count = document.getElementById('iq-count');
  if (!list) return;
  if (count) count.textContent = `${_interceptQueue.length} pending`;
  if (!_interceptQueue.length) {
    list.innerHTML = `<div style="padding:20px;color:var(--txt2);font-size:11px;text-align:center">${
      _interceptEnabled ? 'No requests intercepted yet.' : 'Intercept is OFF.'
    }</div>`;
    _interceptSelId = null;
    _interceptClearEditor();
    return;
  }
  list.innerHTML = _interceptQueue.map(req => {
    const on    = req.id === _interceptSelId ? ' on' : '';
    const phase = req.phase === 'response' ? '<span style="font-size:9px;color:var(--orange);margin-left:3px">[resp]</span>' : '';
    return `<div class="iq-item${on}" onclick="_interceptSelectReq(${jsArg(req.id)})">
      <span class="cm ${esc(req.method)} iq-method">${esc(req.method)}</span>
      <span class="iq-url" title="${esc(req.url)}">${esc(req.host)}${esc(req.path)}</span>${phase}
    </div>`;
  }).join('');
}

function _interceptSelectReq(id) {
  _interceptSelId = id;
  _interceptRenderQueue();
  const req = _interceptQueue.find(r => r.id === id);
  if (!req) { _interceptClearEditor(); return; }
  // For response-phase items, default to response tab
  if (req.phase === 'response' && _interceptActiveTab === 'request') {
    _interceptSwitchTab('response');
    return;  // _interceptSwitchTab calls _interceptPopulateEditor
  }
  _interceptPopulateEditor(req);
}

// Build the raw HTTP text for a request/response, from either the current
// (possibly operator-edited / match-replaced) fields or the original snapshot.
// `which` is 'cur' or 'orig'. Shared by the editor and the diff view.
function _interceptBuildRaw(req, which) {
  const pick = (cur, orig) => which === 'orig' ? orig : cur;
  const dropHdr = (k) => ['host','content-length','transfer-encoding','connection'].includes(k.toLowerCase());
  if (_interceptActiveTab === 'response' && req.resp_status != null) {
    const status  = pick(req.resp_status, req.orig_resp_status);
    const headers = pick(req.resp_headers, req.orig_resp_headers) || {};
    const body    = pick(req.resp_body, req.orig_resp_body);
    const hdrs = Object.entries(headers)
      .filter(([k]) => !['content-length','transfer-encoding','connection'].includes(k.toLowerCase()))
      .map(([k,v]) => `${k}: ${v}`).join('\r\n');
    return `HTTP/1.1 ${status} OK\r\n${hdrs}${body ? `\r\n\r\n${body}` : ''}`;
  }
  const method  = pick(req.method, req.orig_method);
  const url     = pick(req.url, req.orig_url);
  const headers = pick(req.headers, req.orig_headers) || {};
  const body    = pick(req.body, req.orig_body);
  const hdrs = Object.entries(headers)
    .filter(([k]) => !dropHdr(k))
    .map(([k,v]) => `${k}: ${v}`).join('\r\n');
  return `${method} ${url}\r\nhost: ${req.host}\r\n${hdrs}${body ? `\r\n\r\n${body}` : ''}`;
}

// Is the current (match-replaced) request different from what was first
// intercepted? Drives whether the Diff toggle is meaningful.
function _interceptHasChanges(req) {
  return _interceptBuildRaw(req, 'cur') !== _interceptBuildRaw(req, 'orig');
}

function _interceptPopulateEditor(req) {
  const titleEl   = document.getElementById('ie-title');
  const dropBtn   = document.getElementById('ie-drop-btn');
  const fwdBtn    = document.getElementById('ie-fwd-btn');
  const diffBtn   = document.getElementById('ie-diff-btn');
  const textarea  = document.getElementById('intercept-raw');
  if (!textarea) return;

  if (titleEl) titleEl.textContent = `${req.method} ${req.host}${req.path}`;
  if (dropBtn) dropBtn.disabled = false;
  if (fwdBtn)  fwdBtn.disabled  = false;
  if (diffBtn) {
    diffBtn.disabled = false;
    // Hint when the proxy already changed the request (e.g. match & replace).
    diffBtn.classList.toggle('on', _interceptDiffMode);
    diffBtn.title = _interceptHasChanges(req)
      ? 'Toggle diff — this request was modified before you saw it'
      : 'Toggle original-vs-modified diff';
  }

  textarea.value = _interceptBuildRaw(req, 'cur');
  if (_interceptDiffMode) _interceptRenderDiff(req);
}

// Toggle between the raw editor and the original-vs-modified diff view. The
// "original" is the backend snapshot (as first intercepted); the "modified" is
// the operator's live edits in the textarea.
function _interceptToggleDiff() {
  const req = _interceptQueue.find(r => r.id === _interceptSelId);
  if (!req) return;
  _interceptDiffMode = !_interceptDiffMode;
  const diffBtn = document.getElementById('ie-diff-btn');
  if (diffBtn) diffBtn.classList.toggle('on', _interceptDiffMode);
  if (_interceptDiffMode) {
    _interceptRenderDiff(req);
  } else {
    const textarea = document.getElementById('intercept-raw');
    const diffEl   = document.getElementById('intercept-diff');
    if (textarea) textarea.style.display = '';
    if (diffEl)   diffEl.style.display = 'none';
  }
}

// Line-by-line diff of the original snapshot vs the current editor content.
function _interceptRenderDiff(req) {
  const textarea = document.getElementById('intercept-raw');
  const diffEl   = document.getElementById('intercept-diff');
  if (!diffEl || !textarea) return;
  const origLines = _interceptBuildRaw(req, 'orig').split(/\r?\n/);
  const curLines  = (textarea.value || '').split(/\r?\n/);
  const origSet = new Set(origLines);
  const curSet  = new Set(curLines);
  const row = (sign, text, color, bg) =>
    `<div style="padding:0 14px;white-space:pre-wrap;word-break:break-all;color:${color};background:${bg}">`
    + `${sign} ${esc(text)}</div>`;
  const parts = [];
  // Removed lines (in original, not in current), then added (in current, not original).
  origLines.forEach(l => { if (!curSet.has(l)) parts.push(row('-', l, '#ff8f8f', '#2a1414')); });
  curLines.forEach(l  => { if (!origSet.has(l)) parts.push(row('+', l, '#9fe09f', '#14240f')); });
  if (!parts.length) parts.push(`<div style="padding:8px 14px;color:var(--txt2)">No changes from the originally intercepted request.</div>`);
  diffEl.innerHTML = parts.join('');
  textarea.style.display = 'none';
  diffEl.style.display = 'block';
}

function _interceptClearEditor() {
  const el = document.getElementById('intercept-raw');
  if (el) { el.value = ''; el.style.display = ''; }
  const t = document.getElementById('ie-title');
  if (t) t.textContent = '';
  const d = document.getElementById('ie-drop-btn');
  if (d) d.disabled = true;
  const f = document.getElementById('ie-fwd-btn');
  if (f) f.disabled = true;
  const diffBtn = document.getElementById('ie-diff-btn');
  if (diffBtn) { diffBtn.disabled = true; diffBtn.classList.remove('on'); }
  const diffEl = document.getElementById('intercept-diff');
  if (diffEl) diffEl.style.display = 'none';
  _interceptDiffMode = false;
}

function _interceptParseRaw(raw) {
  const lines = raw.split(/\r?\n/);
  const [method, url] = (lines[0] || '').split(' ');
  const headers = Object.create(null);  // header names are free text: "__proto__" must be an ordinary key
  let bodyStart = -1;
  for (let i = 1; i < lines.length; i++) {
    if (!lines[i].trim()) { bodyStart = i + 1; break; }
    const colon = lines[i].indexOf(':');
    if (colon > 0) headers[lines[i].slice(0,colon).trim().toLowerCase()] = lines[i].slice(colon+1).trim();
  }
  const body = bodyStart >= 0 ? lines.slice(bodyStart).join('\n').trim() || null : null;
  return { method: method || 'GET', url: url || '', headers, body };
}

function _interceptParseRawResponse(raw) {
  const lines = raw.split(/\r?\n/);
  const statusMatch = (lines[0] || '').match(/HTTP\/\S+\s+(\d+)/);
  const status = statusMatch ? parseInt(statusMatch[1]) : 200;
  const headers = Object.create(null);  // header names are free text: "__proto__" must be an ordinary key
  let bodyStart = -1;
  for (let i = 1; i < lines.length; i++) {
    if (!lines[i].trim()) { bodyStart = i + 1; break; }
    const colon = lines[i].indexOf(':');
    if (colon > 0) headers[lines[i].slice(0,colon).trim().toLowerCase()] = lines[i].slice(colon+1).trim();
  }
  const body = bodyStart >= 0 ? lines.slice(bodyStart).join('\n').trim() || null : null;
  return { status, headers, body };
}

async function interceptForward() {
  if (!_interceptSelId) return;
  const raw = document.getElementById('intercept-raw').value;
  const req = _interceptQueue.find(r => r.id === _interceptSelId);
  const id  = _interceptSelId;
  _interceptSelId = null;

  if (_interceptActiveTab === 'response' && req?.phase === 'response') {
    const modified = _interceptParseRawResponse(raw);
    await fetch(`/api/intercept/${id}/forward-response`, {
      method: 'POST', headers: {'content-type':'application/json'},
      body: JSON.stringify(modified),
    });
  } else {
    const modified = _interceptParseRaw(raw);
    await fetch(`/api/intercept/${id}/forward`, {
      method: 'POST', headers: {'content-type':'application/json'},
      body: JSON.stringify(modified),
    });
  }
}

async function interceptDrop() {
  if (!_interceptSelId) return;
  const id = _interceptSelId;
  _interceptSelId = null;
  await fetch(`/api/intercept/${id}/drop`, { method: 'POST' });
}

async function interceptForwardAll() {
  const r = await fetch('/api/intercept/forward-all', { method: 'POST' });
  const d = await r.json();
  showToast(`Forwarded ${d.forwarded} request(s)`);
}

// ── Match & Replace ──────────────────────────────────────────────────────────

let _mrRules = [];

async function loadMatchReplace() {
  try {
    const r = await fetch('/api/settings/match-replace');
    _mrRules = await r.json();
    _renderMrTable();
  } catch(_) {}
}

function showAddMrForm() {
  const f = document.getElementById('add-mr-form');
  if (!f) return;
  f.style.display = f.style.display === 'none' ? 'block' : 'none';
  if (f.style.display === 'block') {
    document.getElementById('mr-match').value   = '';
    document.getElementById('mr-replace').value = '';
    document.getElementById('mr-comment').value = '';
    const h = document.getElementById('mr-host');   if (h) h.value = '';
    const u = document.getElementById('mr-url-regex'); if (u) u.value = '';
    const enc = document.getElementById('mr-encoding'); if (enc) enc.value = 'raw';
    const ts = document.getElementById('mr-test-sample'); if (ts) ts.value = '';
    const res = document.getElementById('mr-test-result'); if (res) res.style.display = 'none';
    onMrTypeChange();
  }
}

function onMrTypeChange() {
  const hmac = document.getElementById('mr-type').value === 'hmac';
  const box = document.getElementById('mr-hmac-fields');
  if (box) box.style.display = hmac ? 'grid' : 'none';
  const m = document.getElementById('mr-match');
  const r = document.getElementById('mr-replace');
  if (m) m.placeholder = hmac ? 'Signature header, e.g. X-Signature' : 'e.g. Authorization: .*';
  if (r) r.placeholder = hmac ? 'Message: {method} {path} {query} {body} {header:X-Ts}' : 'e.g. Authorization: Bearer token123';
  if (hmac) document.getElementById('mr-scope').value = 'request';
  const t = document.getElementById('mr-type').value;
  const encWrap = document.getElementById('mr-encoding-wrap');
  if (encWrap) encWrap.style.display = (t === 'body' || t === 'url') ? '' : 'none';
}

// Build a rule object from the add-form fields. `includeSecrets` pulls the HMAC
// key (consumed on save; left out of the validate/test call).
function _mrRuleFromForm(includeSecrets) {
  const rule = {
    enabled: true,
    scope:   document.getElementById('mr-scope').value,
    type:    document.getElementById('mr-type').value,
    match:   document.getElementById('mr-match').value.trim(),
    replace: document.getElementById('mr-replace').value,
    comment: document.getElementById('mr-comment').value.trim(),
  };
  const enc = document.getElementById('mr-encoding');
  if (enc && enc.value && enc.value !== 'raw' && (rule.type === 'body' || rule.type === 'url')) {
    rule.encoding = enc.value;
  }
  const h = document.getElementById('mr-host');
  const u = document.getElementById('mr-url-regex');
  if (h && h.value.trim()) rule.host = h.value.trim();
  if (u && u.value.trim()) rule.url_regex = u.value.trim();
  if (rule.type === 'hmac') {
    if (includeSecrets) rule.hmac_key = document.getElementById('mr-hmac-key').value;
    rule.hmac_alg = document.getElementById('mr-hmac-alg').value;
    rule.hmac_encoding = document.getElementById('mr-hmac-enc').value;
    rule.hmac_prefix = document.getElementById('mr-hmac-prefix').value;
  }
  return rule;
}

async function testMrRule() {
  const rule = _mrRuleFromForm(false);
  const box = document.getElementById('mr-test-result');
  const sampleRaw = (document.getElementById('mr-test-sample') || {}).value || '';
  const payload = { ...rule };
  const s = sampleRaw.trim();
  if (s) {
    // A short token is treated as a history entry id; anything else as a raw body.
    if (/^[A-Za-z0-9_-]{1,40}$/.test(s)) payload.entry_id = s;
    else payload.sample = { method: 'POST', url: 'http://sample/', body: sampleRaw };
  }
  const r = await fetch('/api/settings/match-replace/validate', {
    method: 'POST', headers: {'content-type':'application/json'}, body: JSON.stringify(payload)
  });
  const d = await r.json().catch(() => ({}));
  if (box) box.style.display = 'block';
  if (!r.ok) { if (box) box.textContent = `error: ${d.error || r.status}`; return; }
  if (!d.valid) { if (box) box.textContent = `invalid: ${d.error}`; return; }
  let out = 'valid ✓';
  const p = d.preview;
  if (p) {
    out += `\nmatched: ${p.matched}   changed: ${p.fired}`;
    if (p.fired && p.before && p.after) {
      if (p.before.body !== p.after.body) {
        out += `\n\n- body (before): ${p.before.body}\n+ body (after):  ${p.after.body}`;
      }
      if (p.before.url !== p.after.url) {
        out += `\n\n- url (before): ${p.before.url}\n+ url (after):  ${p.after.url}`;
      }
      if (JSON.stringify(p.before.headers) !== JSON.stringify(p.after.headers)) {
        out += `\n\nheaders changed (before→after):\n- ${JSON.stringify(p.before.headers)}\n+ ${JSON.stringify(p.after.headers)}`;
      }
    } else if (!p.fired) {
      out += p.matched ? '\n(rule matched scope but changed nothing — check the pattern/encoding)'
                       : '\n(rule did not match this sample — check host/url/method/status matchers)';
    }
  } else if (s) {
    out += '\n(no preview — sample could not be loaded)';
  }
  if (box) box.textContent = out;
}

async function saveMrRule() {
  const rule = _mrRuleFromForm(true);
  if (!rule.match && rule.type !== 'header') {
    showToast('Match regex is required for body/url rules'); return;
  }
  const r = await fetch('/api/settings/match-replace', {
    method: 'POST', headers: {'content-type':'application/json'}, body: JSON.stringify(rule)
  });
  if (!r.ok) {
    const err = await r.json().catch(() => ({}));
    showToast(`Rule rejected: ${err.error || r.status}`);
    return;
  }
  const keyEl = document.getElementById('mr-hmac-key'); if (keyEl) keyEl.value = '';
  const res = document.getElementById('mr-test-result'); if (res) res.style.display = 'none';
  document.getElementById('add-mr-form').style.display = 'none';
  await loadMatchReplace();
  showToast('Match & Replace rule added');
}

async function deleteMrRule(id) {
  await fetch('/api/settings/match-replace', {
    method: 'DELETE', headers: {'content-type':'application/json'},
    body: JSON.stringify({id})
  });
  await loadMatchReplace();
}

async function toggleMrRule(id, enabled) {
  await fetch('/api/settings/match-replace/toggle', {
    method: 'POST', headers: {'content-type':'application/json'},
    body: JSON.stringify({id, enabled})
  });
  await loadMatchReplace();
}

// Scroll a Proxy Settings section into view from the sticky jump-nav.
function settingsJump(id) {
  const el = document.getElementById(id);
  if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function _mrMatchers(r) {
  const parts = [];
  if (r.host) parts.push(esc(r.host));
  if (r.methods && r.methods.length) parts.push(esc(r.methods.join(',')));
  if (r.url_regex) parts.push('~' + esc(r.url_regex));
  if (r.status) parts.push(esc(r.status));
  return parts.length ? parts.join(' · ') : '<em style="color:var(--txt3)">all traffic</em>';
}

function _renderMrTable() {
  const tbody = document.getElementById('tbody-mr');
  const empty = document.getElementById('empty-mr');
  // Reflect active-rule count on the jump-nav badge so an operator sees at a
  // glance that match & replace is live even when the section is scrolled away.
  const badge = document.getElementById('mr-active-badge');
  if (badge) {
    const active = _mrRules.filter(r => r.enabled).length;
    badge.textContent = String(active);
    badge.style.display = active > 0 ? '' : 'none';
  }
  if (!tbody) return;
  if (!_mrRules.length) {
    tbody.innerHTML = '';
    if (empty) empty.style.display = '';
    return;
  }
  if (empty) empty.style.display = 'none';
  tbody.innerHTML = _mrRules.map((r) => `
    <tr style="border-bottom:1px solid var(--bdr);opacity:${r.enabled ? 1 : 0.45}">
      <td style="padding:3px 6px;text-align:center">
        <input type="checkbox" ${r.enabled ? 'checked' : ''} style="accent-color:var(--acc)"
               onchange="toggleMrRule(${jsArg(r.id)}, this.checked)">
      </td>
      <td style="padding:3px 8px;white-space:nowrap;font-size:11px">${esc(r.scope)}</td>
      <td style="padding:3px 8px;white-space:nowrap;font-size:11px">${esc(r.type)}${(r.encoding && r.encoding !== 'raw') ? `<span style="font-size:9px;color:var(--acc);display:block" title="matches the ${esc(r.encoding)} body">${esc(r.encoding)}</span>` : ''}</td>
      <td style="padding:3px 8px;font-size:11px;font-family:monospace;max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(r.match)}">${esc(r.match) || '<em style="color:var(--txt2)">any</em>'}</td>
      <td style="padding:3px 8px;font-size:11px;font-family:monospace;max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(r.replace)}">${esc(r.replace)}</td>
      <td style="padding:3px 8px;font-size:10px;color:var(--txt2);max-width:150px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${_mrMatchers(r)}</td>
      <td style="padding:3px 8px;text-align:right;font-size:10px;color:var(--txt2)" title="${esc(r.last_applied_at || 'never fired')}">${r.hits || 0}</td>
      <td style="padding:3px 8px;font-size:11px;color:var(--txt2);max-width:140px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(r.comment)}</td>
      <td style="padding:3px 4px;text-align:center">
        <button class="tbtn" style="font-size:9px;padding:1px 5px;color:#ff6b6b;border-color:#7a2020" onclick="deleteMrRule(${jsArg(r.id)})">x</button>
      </td>
    </tr>`).join('');
}

