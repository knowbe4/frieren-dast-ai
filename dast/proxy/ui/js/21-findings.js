// ── Findings: list and detail ───────────────────────────────────────────────
// Left, the findings grouped by severity. Right, the selected one: what was
// found, how it was proven, and the requests behind it (62-request-compare.js).
// Findings carry data from the target, from the AI and from imported files:
// text goes through esc(), handler arguments through jsArg().

const _SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
const _SEV_COLOR = { critical: 'var(--red)', high: 'var(--warn-fg)', medium: 'var(--yellow)', low: 'var(--green)', info: 'var(--txt2)' };
const _SEV_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
const _SEV_CLASS = { critical: 'C', high: 'H', medium: 'M', low: 'L', info: 'I' };

const _STATE_LABEL = { confirmed: 'Confirmed', review: 'Needs review', fixed: 'Fixed', fp: 'False positive' };
const _STATE_CLASS = { confirmed: 'ok', review: 'warn', fixed: 'info', fp: 'muted' };

let _findingsAll = [];                 // every finding: { key, host, entryId, index, f, sev, state }
const _findingsFilter = { text: '', sev: '', state: 'open', entryId: null };
const _findingsCollapsed = {};         // severity -> true
let _findingSelected = null;           // key of the selected finding
let _findingDrawn = '';                // what the detail was drawn from, to redraw only on a change
let _findingTab = 'summary';           // kept while moving between findings
const _findingBusy = new Map();        // key -> 'retest' | 'validate'

function _findingSeverity(f) {
  const sev = String(f.severity || 'info').toLowerCase();
  return _SEV_ORDER.includes(sev) ? sev : 'info';
}

function _findingState(f) {
  if (f.dismissed) return 'fp';
  if (f.retest_state?.verdict === 'fixed') return 'fixed';
  return f.confirmed ? 'confirmed' : 'review';
}

function _buildIssuesList() {
  _findingsAll = [];
  for (const host of Object.keys(hosts)) {
    const seen = new Set();
    for (const id of (hosts[host].ids || [])) {
      const e = entries[id];
      if (!e?.findings?.length || e.source === 'out-of-scope') continue;
      e.findings.forEach((f, index) => {
        if (!f.title) return;
        // An imported finding is a hypothesis until the replay confirms it.
        if (f.import_status && f.import_status !== 'confirmed' && !f.confirmed) return;
        const key = [host, f.title, e.path || '', f.parameter || ''].join('\n');
        if (seen.has(key)) return;
        seen.add(key);
        _findingsAll.push({ key, host, entryId: id, index, f, sev: _findingSeverity(f), state: _findingState(f) });
      });
    }
  }
  _findingsAll.sort((a, b) => _SEV_ORDER.indexOf(a.sev) - _SEV_ORDER.indexOf(b.sev));
}

// ── Filters ─────────────────────────────────────────────────────────────────

function filterIssues() {
  _findingsFilter.text = document.getElementById('issues-filter').value.trim().toLowerCase();
  _findingsFilter.sev = document.getElementById('issues-sev-filter').value;
  _findingsFilter.state = document.getElementById('issues-state-filter').value;
  _renderIssuesPage();
}

// 'all' shows the open findings, 'fp' the false positives.
function switchIssuesTab(tab) {
  _findingsFilter.state = tab === 'fp' ? 'fp' : 'open';
  document.getElementById('issues-state-filter').value = _findingsFilter.state;
  _renderIssuesPage();
}

function _findingInState(item, state) {
  return state === 'open' ? item.state === 'confirmed' || item.state === 'review' : item.state === state;
}

function _findingsVisible() {
  const { text, sev, state, entryId } = _findingsFilter;
  // The list keeps one of several equal findings, so the request asked for can
  // be listed under another one with the same host and path.
  const entry = entryId ? entries[entryId] : null;
  return _findingsAll.filter(item => {
    if (!_findingInState(item, state) || (sev && item.sev !== sev)) return false;
    const path = entries[item.entryId]?.path;
    if (entryId && item.entryId !== entryId && !(entry && item.host === entry.host && path === entry.path)) return false;
    return !text || [item.f.title, item.host, path, item.f.parameter].filter(Boolean).join(' ').toLowerCase().includes(text);
  });
}

function clearIssuesEntryFilter() {
  _findingsFilter.entryId = null;
  _renderIssuesPage();
}

function clearFindingFilters() {
  Object.assign(_findingsFilter, { text: '', sev: '', state: 'open', entryId: null });
  document.getElementById('issues-filter').value = '';
  document.getElementById('issues-sev-filter').value = '';
  document.getElementById('issues-state-filter').value = 'open';
  _renderIssuesPage();
}

// Opens the list on one state and severity (used by the Overview).
function openFindings(state, sev) {
  clearFindingFilters();
  document.getElementById('issues-state-filter').value = state || 'open';
  document.getElementById('issues-sev-filter').value = sev || '';
  filterIssues();
  navigate('findings', 'list');
}

function _renderIssuesEntryChip() {
  const chip = document.getElementById('issues-entry-chip');
  const entry = _findingsFilter.entryId ? entries[_findingsFilter.entryId] : null;
  chip.style.display = entry ? '' : 'none';
  chip.innerHTML = !entry ? '' : `<span title="${esc(entry.url || '')}">Request: ${esc(entry.method || '')} ${esc(entry.path || '')}</span>
    <button onclick="clearIssuesEntryFilter()" title="Show findings for all requests" aria-label="Clear request filter">&times;</button>`;
}

// ── List ────────────────────────────────────────────────────────────────────

function _renderIssuesPage() {
  const wrap = document.getElementById('issues-wrap');
  const list = _findingsVisible();
  _renderIssuesEntryChip();
  for (const option of document.getElementById('issues-state-filter').options) {
    const count = _findingsAll.filter(item => _findingInState(item, option.value)).length;
    option.textContent = `${option.dataset.label} (${count})`;
  }

  if (!list.some(item => item.key === _findingSelected)) _findingSelected = list[0]?.key ?? null;
  const total = _findingsAll.length;
  const scroll = wrap.scrollTop;
  if (!list.length) {
    const { text, sev, state, entryId } = _findingsFilter;
    const narrowed = text || sev || entryId || state !== 'open';
    wrap.innerHTML = total && (narrowed || state === 'open')
      ? `<div class="blank"><b>No findings here</b><p>${total} finding${total > 1 ? 's are' : ' is'} outside the current filters.</p>${
          narrowed ? '<button class="tbtn" onclick="clearFindingFilters()">Clear filters</button>' : ''}</div>`
      : `<div class="blank"><b>No findings yet</b><p>Browse the target through the proxy, then scan its requests.</p>
          <button class="tbtn pri" onclick="navigate('traffic','history')">Open History</button></div>`;
  } else {
    wrap.innerHTML = _SEV_ORDER.map(sev => {
      const items = list.filter(item => item.sev === sev);
      if (!items.length) return '';
      const closed = !!_findingsCollapsed[sev];
      return `<div class="fl-group">
        <button type="button" class="fl-sev" aria-expanded="${!closed}" onclick="toggleIssueGroup(${jsArg(sev)})">
          <span class="fl-dot s${_SEV_CLASS[sev]}"></span>${_SEV_LABEL[sev]}<span class="fl-count">${items.length}</span>
          <span class="caret${closed ? ' shut' : ''}" aria-hidden="true"></span></button>
        ${closed ? '' : items.map(_findingRow).join('')}</div>`;
    }).join('');
  }
  wrap.scrollTop = scroll;
  _renderFinding();
}

function _findingRow(item) {
  const { f, entryId, index, key, state } = item;
  const on = key === _findingSelected;
  const where = [f.parameter && f.parameter !== 'response_body' ? f.parameter : '', item.host + (entries[entryId]?.path || '')].filter(Boolean);
  return `<div class="fl-item${on ? ' on' : ''}" role="option" aria-selected="${on}" tabindex="${on ? 0 : -1}"
      data-entry-id="${esc(entryId)}" data-finding-idx="${index}" onclick="selectFinding(${_findingsAll.indexOf(item)})">
    <div class="fl-title">${esc(f.title)}</div>
    <div class="fl-meta"><span class="fl-where">${where.map(esc).join(' · ')}</span>${
      state === 'confirmed' ? '' : `<span class="tag ${_STATE_CLASS[state]}">${_STATE_LABEL[state]}</span>`}</div>
  </div>`;
}

function toggleIssueGroup(sev) {
  _findingsCollapsed[sev] = !_findingsCollapsed[sev];
  _renderIssuesPage();
}

function selectFinding(position, focus) {
  const item = _findingsAll[position];
  if (!item) return;
  _findingSelected = item.key;
  document.querySelectorAll('#issues-wrap .fl-item').forEach(el => {
    const on = el.dataset.entryId === item.entryId && Number(el.dataset.findingIdx) === item.index;
    el.classList.toggle('on', on);
    el.setAttribute('aria-selected', String(on));
    el.tabIndex = on ? 0 : -1;
    if (on) { el.scrollIntoView({ block: 'nearest' }); if (focus) el.focus({ preventScroll: true }); }
  });
  _renderFinding();
}

document.getElementById('issues-wrap').addEventListener('keydown', e => {
  if (!e.target.classList.contains('fl-item')) return;
  const rows = [...document.querySelectorAll('#issues-wrap .fl-item')];
  const at = rows.indexOf(e.target);
  const to = { ArrowDown: at + 1, ArrowUp: at - 1, Home: 0, End: rows.length - 1 }[e.key];
  if (to === undefined) return;
  e.preventDefault();
  const row = rows[Math.max(0, Math.min(to, rows.length - 1))];
  selectFinding(_findingsAll.findIndex(i => i.entryId === row.dataset.entryId && i.index === Number(row.dataset.findingIdx)), true);
});

// ── Detail ──────────────────────────────────────────────────────────────────

const _METHOD_LABEL = {
  ai: 'Reviewed by AI', passive: 'Seen in normal traffic', imported: 'Imported', browser: 'Ran in a browser', time_based: 'Response time',
  oob_callback: 'Callback received', error_pattern: 'Error message', file_match: 'File content', secret_pattern: 'Secret pattern',
  response_diff: 'Different responses', pattern: 'Pattern match', unvalidated: 'Not verified', copilot: 'Reported by the copilot',
  'passive+ai': 'Normal traffic, reviewed by AI',
};

function _findingProof(f) {
  const proof = [];
  const add = (label, detail) => proof.push([label, detail || '']);
  for (const method of [].concat(f.validated_by || 'passive')) {
    if (method === 'browser' && f.browser_confirmed === true) continue;  // said below
    if (method === 'ai' && f.dismissed) add('Rejected by AI');
    else add(Object.hasOwn(_METHOD_LABEL, method) ? _METHOD_LABEL[method] : String(method),
      method === 'ai' && f.validated_at ? String(f.validated_at).replace('T', ' ').slice(0, 16) : '');
  }
  if (f.browser_confirmed === true) add('Ran in a browser');
  else if (f.browser_confirmed === false) {
    const reason = String(f.browser_confirm_reason || '');
    add('Did not run in a browser', { csp_or_sink: 'blocked by CSP, another sink, or a suppressed alert', timeout: 'the page timed out' }[reason]
      || (reason.startsWith('error:') ? reason.slice(6) : ''));
  }
  if (f.poe >= 2) add(`Proof level ${f.poe} of 4`, { 2: 'evidence linked, not verified on its own', 3: 'verified', 4: 'impact shown' }[f.poe]);
  if (f.import_status === 'confirmed') add('Confirmed by replaying the imported report');
  const retest = f.retest_state;
  if (retest?.verdict) {
    add('Retest: ' + ({ still_reproducible: 'still there', fixed: 'fixed', cannot_confirm: 'could not confirm' }[retest.verdict] || String(retest.verdict)),
      [retest.reason, retest.status ? 'HTTP ' + retest.status : '', retest.at].filter(Boolean).join(' · '));
  }
  return proof;
}

function _currentFinding() { return _findingsAll.find(item => item.key === _findingSelected) || null; }

function _findingHasRequest(f) { return !f.evidence_synthetic || !!f.evidence_entry_ids?.length; }

function _renderFinding() {
  const pane = document.getElementById('finding-detail');
  const item = _currentFinding();
  const drawnFrom = item ? JSON.stringify([item.key, item.entryId, item.f, _findingTab, _findingBusy.get(item.key)]) : '';
  if (drawnFrom && drawnFrom === _findingDrawn) return;  // nothing changed: keep scroll and open sections
  const sameFinding = pane.dataset.key === (item?.key ?? '');
  const scroll = sameFinding ? pane.querySelector('.fd-body')?.scrollTop : 0;
  _findingDrawn = drawnFrom;
  pane.dataset.key = item?.key ?? '';
  if (!item) { pane.innerHTML = ''; pane.hidden = true; return; }
  pane.hidden = false;

  const { f, entryId, index, sev, state } = item;
  const entry = entries[entryId] || {};
  const busy = _findingBusy.get(item.key);
  const args = `${jsArg(entryId)},${index}`;
  const actions = [];
  if (!f.dismissed && _findingHasRequest(f)) {
    actions.push(`<button class="tbtn" ${busy ? 'disabled' : ''} onclick="retestFinding(${args})"
      title="Run this attack again on the live target. Can take a few minutes. The first evidence is kept.">${busy === 'retest' ? 'Retesting…' : 'Retest'}</button>`);
  }
  if (state === 'review' && ![].concat(f.validated_by || []).includes('ai')) {
    actions.push(`<button class="tbtn" ${busy ? 'disabled' : ''} onclick="validateFindingWithAI(${args})"
      title="Ask the AI to confirm or reject this finding">${busy === 'validate' ? 'Validating…' : 'Validate with AI'}</button>`);
  }
  actions.push(f.dismissed
    ? `<button class="tbtn" onclick="restoreFinding(${args})">Restore</button>`
    : `<button class="tbtn" onclick="dismissFinding(${args})">False positive</button>`);
  if (_findingHasRequest(f)) actions.push(`<button class="tbtn" onclick="goToEntry(${jsArg(entryId)})">Open in History</button>`);

  const steps = Array.isArray(f.steps) ? f.steps : [];
  const tab = _findingTab === 'steps' && !steps.length ? 'summary' : _findingTab;
  const tabButton = (id, label) => `<button type="button" role="tab" aria-selected="${tab === id}" class="${tab === id ? 'on' : ''}" onclick="showFindingTab('${id}')">${label}</button>`;
  pane.innerHTML = `<div class="fd" data-entry-id="${esc(entryId)}" data-finding-idx="${index}">
    <header class="fd-head">
      <div class="fd-tags"><span class="tag s${_SEV_CLASS[sev]}">${_SEV_LABEL[sev]}</span><span class="tag ${_STATE_CLASS[state]}">${_STATE_LABEL[state]}</span></div>
      <h2>${esc(f.title)}</h2>
      <div class="fd-url" title="${esc(entry.url || '')}"><b>${esc(entry.method || '')}</b> ${esc(entry.url || '')}</div>
      <div class="fd-actions">${actions.join('')}</div>
    </header>
    <div class="fd-tabs" role="tablist">${tabButton('summary', 'Summary')}${tabButton('requests', 'Requests')}${
      steps.length ? tabButton('steps', `Steps <span class="fl-count">${steps.length}</span>`) : ''}</div>
    <div class="fd-body" role="tabpanel">${
      tab === 'summary' ? _findingSummary(f) : tab === 'steps' ? _findingSteps(steps) : '<div id="finding-compare"><p class="rc-note">Loading the requests…</p></div>'}</div>
  </div>`;
  pane.querySelector('.fd-body').scrollTop = scroll || 0;
  if (tab === 'steps') { const first = steps.findIndex(s => s.entry_id); if (first >= 0) showFindingStep(first); }
  else _loadFindingRequests(item, tab);
}

function showFindingTab(tab) {
  _findingTab = tab;
  _renderFinding();
}

function _findingSummary(f) {
  const section = (title, html) => html ? `<section><h4>${title}</h4>${html}</section>` : '';
  const facts = [
    ['Parameter', f.parameter && f.parameter !== 'response_body' ? `<code>${esc(f.parameter)}</code>` : ''],
    ['Payload', f.payload ? `<code>${esc(f.payload)}</code>` : ''],
    ['Attack', f.attack_type ? esc(f.attack_type) : ''],
    ['Weakness', f.cwe ? esc(f.cwe) : ''],
  ].filter(([, value]) => value);
  return section('Evidence', f.evidence ? `<pre class="fd-evidence">${esc(f.evidence)}</pre>` : '')
    + '<section id="finding-changes" hidden></section>'
    + section('Details', facts.length ? `<dl>${facts.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join('')}</dl>` : '')
    + section(f.dismissed ? 'Why it was rejected' : 'Reasoning', f.reasoning ? `<p>${esc(f.reasoning)}</p>` : '')
    + section(f.line_no ? `Source, line ${esc(f.line_no)}` : 'Where it shows', f.snippet ? `<pre class="fd-evidence">${esc(f.snippet)}</pre>` : '')
    + section('How it was proven', `<ul class="fd-proof">${_findingProof(f).map(([label, detail]) =>
        `<li><b>${esc(label)}</b>${detail ? `<span>${esc(detail)}</span>` : ''}</li>`).join('')}</ul>`);
}

function _findingSteps(steps) {
  return `<p class="rc-note">The requests that prove the finding, in order.${steps.some(s => s.entry_id) ? ' Choose one to see it.' : ''}</p>
    <ol class="fd-steps">${steps.map((s, i) => `<li><button type="button" ${s.entry_id ? `data-entry-id="${esc(s.entry_id)}" onclick="showFindingStep(${i})"` : 'disabled title="This request was not captured"'}>
      <span class="fd-step-n">${i + 1}</span><b>${esc(String(s.method || '').toUpperCase())}</b>
      <span class="fd-step-url">${esc(s.url || '')}${s.label || s.note ? `<small>${esc([s.label, s.note].filter(Boolean).join(' · '))}</small>` : ''}</span>
      <span class="dp-status ${_dpStatusClass(s.status)}">${esc(s.status ?? '')}</span></button></li>`).join('')}</ol>
    <div id="finding-step"></div>`;
}

async function showFindingStep(index) {
  const step = _currentFinding()?.f.steps?.[index];
  if (!step?.entry_id) return;
  document.querySelectorAll('.fd-steps button').forEach((b, i) => b.classList.toggle('on', i === index));
  const entry = await _fetchEntry(step.entry_id);
  const box = document.getElementById('finding-step');
  if (!box || !document.querySelectorAll('.fd-steps button')[index]?.classList.contains('on')) return;
  if (!entry) { box.innerHTML = '<p class="rc-note">This request is no longer in the history.</p>'; return; }
  rcShow('finding-step', [rcSideFromEntry(`Step ${index + 1}`, 'From the history', entry)]);
}

async function _fetchEntry(id) {
  if (!id) return null;
  try {
    const r = await fetch('/api/entry/' + encodeURIComponent(id));
    const entry = await r.json();
    return r.ok && entry && !entry.error ? entry : null;
  } catch (_) { return null; }
}

// The requests behind a finding: [original, changed], or one when only one was recorded.
async function _findingSides(item) {
  const { f, entryId } = item;
  const entry = await _fetchEntry(entryId);
  const base = entry?.url || entries[entryId]?.url || '';
  if (f.probe_request || f.probe_response) {
    const changed = rcSideFromText('Modified', 'Sent by the scanner', f.probe_request, f.probe_response, base);
    if (!f.raw_request && !entry) return { sides: [changed], note: 'The original request was not recorded.' };
    const original = f.raw_request ? rcSideFromText('Original', 'Before the change', f.raw_request, f.raw_response, base)
      : rcSideFromEntry('Original', 'From the history', entry);
    return { sides: [original, changed] };
  }
  const original = entry && rcSideFromEntry('Original', 'From the history', entry);
  const proofId = (f.evidence_entry_ids || []).map(String).find(id => id !== entryId);
  const proof = await _fetchEntry(proofId);
  if (original && proof) return { sides: [original, rcSideFromEntry('Proof', 'The request that showed the problem', proof)] };
  const recorded = f.raw_request ? rcSideFromText('Modified', 'Sent by the scanner', f.raw_request, f.raw_response, base) : null;
  if (original && recorded && (recorded.text || rcCompare(original, recorded).changes.length)) return { sides: [original, recorded] };
  const only = proof ? rcSideFromEntry('Request', 'From the history', proof) : original || (recorded && { ...recorded, label: 'Request' });
  if (!only) return { sides: [], note: f.evidence_note || 'No request was recorded for this finding.' };
  only.label = 'Request';
  return { sides: [only], note: f.payload
    ? 'Only this request was recorded. The changed one was not, so there is nothing to compare.'
    : 'Seen in this request as it was, so there is nothing to compare.' };
}

const _CLIENT_HEADERS = new Set(['accept-encoding', 'connection', 'content-length', 'x-dast-source']);

async function _loadFindingRequests(item, tab) {
  const { sides, note } = await _findingSides(item);
  if (_findingSelected !== item.key) return;  // another finding was opened meanwhile
  if (tab === 'requests') {
    const box = document.getElementById('finding-compare');
    if (!box) return;
    if (!sides.length) box.innerHTML = `<p class="rc-note">${esc(note)}</p>`;
    else rcShow('finding-compare', sides, { note, highlight: [item.f.payload, item.f.evidence] });
    return;
  }
  const box = document.getElementById('finding-changes');
  if (!box || sides.length < 2 || sides.some(s => s.text)) return;
  // What the scanner's own client adds is not part of the attack. The Requests tab shows it.
  const all = rcCompare(...sides).changes;
  const attack = all.filter(c => !(c.where === 'Header' && c.from === null && _CLIENT_HEADERS.has(String(c.name).toLowerCase())));
  const changes = attack.length ? attack : all;
  if (!changes.length) return;
  const short = v => v === null ? '<i>absent</i>' : v === '' ? '<i>empty</i>' : esc(String(v).length > 160 ? String(v).slice(0, 160) + '…' : v);
  box.hidden = false;
  box.innerHTML = `<h4>What changed in the request</h4>
    <div class="fd-changes">${changes.slice(0, 6).map(c => `<div class="fd-change"><span>${c.where}${c.name ? ` <code>${esc(c.name)}</code>` : ''}</span>
      <code class="rc-del">${short(c.from)}</code><code class="rc-add">${short(c.to)}</code></div>`).join('')}</div>
    <button class="link" onclick="showFindingTab('requests')">${all.length > Math.min(changes.length, 6) ? `See all ${all.length} changes` : 'Compare the requests'}</button>`;
}

// ── Actions ─────────────────────────────────────────────────────────────────

async function _findingPost(entryId, index, action) {
  const r = await fetch(`/api/findings/${encodeURIComponent(entryId)}/${index}/${action}`, { method: 'POST' });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
  return d;
}

// Keeps the button of the finding busy, also when the list is drawn again meanwhile.
async function _whileBusy(entryId, index, action, work) {
  const key = _findingsAll.find(i => i.entryId === entryId && i.index === index)?.key;
  if (key && _findingBusy.has(key)) return;
  if (key) _findingBusy.set(key, action);
  _renderFinding();
  try { await work(); } catch (e) {
    showToast(`${action === 'retest' ? 'Retest' : 'Validation'} failed: ${e.message}`, true);
  } finally {
    _findingBusy.delete(key);
    renderAllIssues();
  }
}

async function dismissFinding(entryId, index) {
  const finding = entries[entryId]?.findings?.[index];
  if (!finding) return;
  try { await _findingPost(entryId, index, 'dismiss'); } catch (_) { showToast('Could not dismiss finding', true); return; }
  finding.dismissed = true;
  renderAllIssues();
  updateFindingsBadge();
  showToast('Moved to false positives');
}

async function restoreFinding(entryId, index) {
  try { await _findingPost(entryId, index, 'restore'); } catch (_) { showToast('Could not restore finding', true); return; }
  const finding = entries[entryId]?.findings?.[index];
  if (finding) finding.dismissed = false;
  renderAllIssues();
  updateFindingsBadge();
  showToast('Finding restored');
}

function validateFindingWithAI(entryId, index) {
  return _whileBusy(entryId, index, 'validate', async () => {
    const r = await fetch('/api/findings/validate', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ entry_id: entryId, finding_index: index }),
    });
    const d = await r.json();
    if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
    if (d.confirmed) { showToast('Confirmed by the AI'); return; }
    await _findingPost(entryId, index, 'dismiss');
    const finding = entries[entryId]?.findings?.[index];
    if (finding) finding.dismissed = true;
    showToast('Rejected by the AI, moved to false positives');
  });
}

function retestFinding(entryId, index) {
  return _whileBusy(entryId, index, 'retest', async () => {
    const d = await _findingPost(entryId, index, 'retest');
    const label = { still_reproducible: 'still there', fixed: 'fixed', cannot_confirm: 'could not confirm' }[d.verdict] || d.verdict;
    showToast(`Retest: ${label}${d.reason ? '. ' + d.reason : ''}`);
  });
}

function renderAllIssues() {
  _buildIssuesList();
  if (isView('findings', 'list')) _renderIssuesPage();
}

// New findings appear while the list is open. Many can arrive at once in a scan.
let _findingsRefresh = null;
function _scheduleFindingsRefresh() {
  if (_findingsRefresh || !isView('findings', 'list')) return;
  _findingsRefresh = setTimeout(() => {
    _findingsRefresh = null;
    const before = JSON.stringify(_findingsAll);
    _buildIssuesList();
    if (isView('findings', 'list') && JSON.stringify(_findingsAll) !== before) _renderIssuesPage();
  }, 400);
}

// Count on the Findings area, in the colour of the worst one. Runs on every entry update.
function updateFindingsBadge() {
  const badge = document.getElementById('findings-tab-badge');
  let count = 0, top = _SEV_ORDER.length - 1;
  for (const id in entries) {
    const e = entries[id];
    if (!e || e.source === 'out-of-scope') continue;
    for (const f of (e.findings || [])) {
      if (f.dismissed) continue;
      count++;
      top = Math.min(top, _SEV_ORDER.indexOf(_findingSeverity(f)));
    }
  }
  badge.style.display = count ? '' : 'none';
  badge.textContent = count > 99 ? '99+' : String(count);
  badge.className = 'findings-tab-badge s' + _SEV_CLASS[_SEV_ORDER[top]];
  _scheduleFindingsRefresh();
}

// ── Jumps from other screens ────────────────────────────────────────────────

// Findings of one request. Opens the false positives when it has nothing else.
function showEntryFindings(entryId) {
  const active = (entries[entryId]?.findings || []).some(f => f.title && !f.dismissed);
  clearFindingFilters();
  _findingsFilter.entryId = entryId;
  switchMain('findings');
  switchIssuesTab(active ? 'all' : 'fp');
}

function goToFinding(entryId, title) {
  clearFindingFilters();
  switchMain('findings');
  const own = _findingsAll.filter(i => i.entryId === entryId);
  const item = own.find(i => i.f.title === title) || own[0]
    || _findingsAll.find(i => i.f.title === title && i.host === entries[entryId]?.host);
  if (!item) return;
  if (item.state === 'fp' || item.state === 'fixed') {
    _findingsFilter.state = item.state;
    document.getElementById('issues-state-filter').value = item.state;
  }
  _findingsCollapsed[item.sev] = false;
  _findingSelected = item.key;
  _renderIssuesPage();
  document.querySelector('#issues-wrap .fl-item.on')?.scrollIntoView({ block: 'nearest' });
}

function goToEntry(id) {
  switchMain('proxy');
  switchProxySub('history');
  selectRow(id);
  setTimeout(() => document.getElementById('row-' + id)?.scrollIntoView({ block: 'nearest' }), 50);
}
