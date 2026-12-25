// ── Exploration Copilot (conversational agent) ──────────────────────────────
// Chat surface for dast/ai/copilot: the operator sends a message, the copilot
// drives the shared tool layer and replies, and the thread continues. It streams
// its live tool activity over /ws/copilot and renders the same two human-in-the-
// loop pauses as the vuln validator (approve an out-of-scope host / hand off a
// login), plus a "blocked" badge when it hands the turn back needing help.

let _cpActive = null;      // active session_id
let _cpProfiles = [];      // cached login profiles (for starter-prompt slug substitution)
let _cpPollTimer = null;
let _cpBannerTimer = null;  // periodic reconcile of the pause banner vs server state
let _cpWs = null;
let _cpPauseSig = null;     // last-rendered pause identity; guards live DOM (see cpRender)
// session_id -> { kind, payload } for every copilot run currently waiting on the
// operator. Drives the persistent top-level pause banner (visible on every tab).
const _cpPaused = {};
// session_ids whose pause banner the operator has dismissed. A dismissal lasts
// only for THIS pause: the id is cleared the moment the run resumes (see the WS
// 'resumed' handler + cpReconcilePausedBanner), so a fresh pause shows again.
const _cpBannerDismissed = new Set();

// Stable keys of the <details> the operator has expanded in the session panel
// (Tool activity, per-observation). The panel rebuilds its innerHTML on every
// poll/WS tick while a turn runs, which recreates those native <details> closed;
// we re-apply the `open` attribute from this set so an opened log stays open.
const cpOpenDetails = new Set();

// Called from the inline ontoggle handler on each <details>. Records whether the
// operator has it open so the next re-render preserves that state.
function cpToggleDetails(key, isOpen) {
  if (isOpen) cpOpenDetails.add(key);
  else cpOpenDetails.delete(key);
}

// Friendly label per pause kind for the banner.
const _CP_PAUSE_LABEL = {
  approve: 'approval needed',
  auth: 'login needed',
  guidance: 'guidance needed',
};

const _CP_INPROGRESS = ['running', 'starting', 'paused', 'paused_approve',
  'paused_auth', 'paused_guidance'];

function cpOnOpen() {
  _cpPauseSig = null;  // force a pause re-render — the tab DOM may be fresh
  cpConnectWs();
  cpLoadSessions();
  cpLoadHypotheses();
  cpLoadProfiles();
  if (_cpActive) cpRefresh(_cpActive);
  else cpRender(null);
}

// ── Autonomous orchestrator run ──────────────────────────────────────────────
// Populate the login-profile dropdown so an autonomous run can preseed auth.
async function cpLoadProfiles() {
  const sel = document.getElementById('cp-auto-profile');
  if (!sel) return;
  try {
    const data = await (await fetch('/api/profiles')).json();
    const profiles = (data && data.profiles) || [];
    _cpProfiles = profiles;
    const current = sel.value;
    sel.innerHTML = '<option value="">none</option>' +
      profiles.map(p =>
        `<option value="${esc(p.slug)}">${esc(p.name || p.slug)}${p.session_set ? '' : ' (no session)'}</option>`
      ).join('');
    if (current) sel.value = current;
    // If the starter cards are currently showing (empty/new conversation),
    // re-render so a real slug can replace the <profile-slug> placeholder.
    if (!_cpActive && document.getElementById('cp-starters')) cpRender(null);
  } catch (e) { /* profiles are best-effort */ }
}

async function cpStartAutonomous() {
  const objective = (document.getElementById('cp-auto-objective') || {}).value || '';
  const msgEl = document.getElementById('cp-auto-msg');
  if (!objective.trim()) { if (msgEl) msgEl.textContent = 'Objective is required'; return; }

  const hostsRaw = (document.getElementById('cp-auto-hosts') || {}).value || '';
  const focus_hosts = hostsRaw.split(',').map(h => h.trim()).filter(Boolean);
  const profile_slug = (document.getElementById('cp-auto-profile') || {}).value || '';
  const num = (id, fallback) => {
    const v = parseInt(((document.getElementById(id) || {}).value || '').trim(), 10);
    return Number.isFinite(v) ? v : fallback;
  };
  const budget = {
    max_tool_calls: num('cp-auto-tools', 150),
    max_wall_clock_seconds: num('cp-auto-mins', 30) * 60,
    max_stuck_turns: num('cp-auto-stuck', 3),
    allow_scope_escalation: !!(document.getElementById('cp-auto-escalate') || {}).checked,
  };

  const btn = document.getElementById('cp-auto-start');
  if (btn) btn.disabled = true;
  if (msgEl) msgEl.textContent = 'Starting...';
  try {
    const r = await fetch('/api/copilot/autonomous', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        objective: objective.trim(), focus_hosts,
        profile_slug: profile_slug || undefined, budget,
        session_safe: !!(document.getElementById('cp-auto-session-safe') || {}).checked,
        read_only: !!(document.getElementById('cp-auto-read-only') || {}).checked,
        mode: (document.getElementById('cp-auto-complete') || {}).checked ? 'complete' : 'bounded',
        submit_forms: !!(document.getElementById('cp-auto-submit-forms') || {}).checked,
      }),
    });
    const d = await r.json();
    if (!r.ok || d.error) { if (msgEl) msgEl.textContent = d.error || 'Failed to start'; return; }
    if (msgEl) msgEl.textContent = '';
    await cpSelectSession(d.session_id);
    cpStartPoll(d.session_id);
  } catch (e) {
    if (msgEl) msgEl.textContent = 'Request failed';
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function cpAutoControl(sid, action) {
  try {
    const r = await fetch(`/api/copilot/autonomous/${sid}/${action}`, { method: 'POST' });
    const d = await r.json();
    if (!r.ok || d.error) { showToast(d.error || `Could not ${action} the run`, true); return; }
    cpRefresh(sid);
  } catch (e) { showToast(`Could not ${action} the run`, true); }
}

async function cpAnswerGuidance(sid, action) {
  const box = document.getElementById('cp-guidance-answer');
  const answer = box ? box.value.trim() : '';
  await cpResume(sid, 'guidance', { answer, action });
}

// ── App-context hypotheses (fold-in) ─────────────────────────────────────────
// The app-context analyser raises vulnerability hypotheses per host. Rather than
// firing a blind scan, each one opens a conversation so the copilot understands
// the endpoint first, then attempts a proof or reports why it does not hold.
const _CP_PRIO_RANK = { high: 0, medium: 1, low: 2 };

async function cpLoadHypotheses() {
  const el = document.getElementById('cp-hypotheses');
  if (!el) return;
  try {
    const ctx = await (await fetch('/api/ai/app-context')).json();
    const rows = [];
    for (const host of Object.keys(ctx || {})) {
      for (const h of (ctx[host].vuln_hypotheses || [])) rows.push({ host, ...h });
    }
    rows.sort((a, b) => (_CP_PRIO_RANK[a.priority] ?? 3) - (_CP_PRIO_RANK[b.priority] ?? 3));
    if (!rows.length) { el.style.display = 'none'; el.innerHTML = ''; return; }
    const prioColor = { high: 'var(--red)', medium: 'var(--orange)', low: 'var(--txt2)' };
    el.style.display = '';
    el.innerHTML =
      `<div style="font-size:var(--fs-xs);font-weight:600;color:var(--txt2);text-transform:uppercase;letter-spacing:.3px;margin-bottom:6px">Hypotheses to explore (${rows.length})</div>` +
      rows.slice(0, 12).map(h => `
        <div style="display:flex;align-items:baseline;gap:8px;padding:3px 0;border-top:1px solid var(--bdr)">
          <span style="color:${prioColor[h.priority] || 'var(--txt2)'};font-size:var(--fs-xs);text-transform:uppercase;width:40px;flex-shrink:0">${esc(h.priority || '')}</span>
          <span style="color:var(--orange);font-family:monospace;font-size:var(--fs-xs);width:84px;flex-shrink:0">${esc(h.attack_type || '')}</span>
          <span style="color:var(--txt);font-family:monospace;font-size:var(--fs-xs);white-space:nowrap">${esc(h.endpoint || '')}</span>
          ${h.parameter && h.parameter !== '*' ? `<span style="color:var(--blue);font-size:var(--fs-xs)">[${esc(h.parameter)}]</span>` : ''}
          <span style="color:var(--txt2);font-size:var(--fs-xs);flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(h.rationale || '')}</span>
          <button onclick="exploreHypothesis(${jsArg(h.host)},${jsArg(h.attack_type)},${jsArg(h.endpoint)},${jsArg(h.parameter)},${jsArg(h.rationale)})"
                  style="font-size:var(--fs-xs);padding:1px 7px;background:var(--acc);color:var(--on-acc);border:none;border-radius:3px;cursor:pointer;flex-shrink:0">Explore</button>
        </div>`).join('');
  } catch (e) { /* ignore — hypotheses are best-effort */ }
}

async function exploreHypothesis(host, attackType, endpoint, parameter, rationale) {
  try {
    const r = await fetch('/api/copilot/explore-hypothesis', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        host, attack_type: attackType, endpoint,
        parameter: parameter || '', rationale: rationale || '',
      }),
    });
    const d = await r.json();
    if (!r.ok || d.error) { showToast(d.error || 'Could not start exploration'); return; }
    switchMain('copilot');
    await cpSelectSession(d.session_id);
  } catch (e) { showToast('Could not start exploration'); }
}

function cpNewChat() {
  _cpActive = null;
  if (_cpPollTimer) { clearInterval(_cpPollTimer); _cpPollTimer = null; }
  const input = document.getElementById('cp-input');
  if (input) { input.value = ''; input.focus(); }
  cpRender(null);
  cpLoadSessions();
}

async function cpSend() {
  const input = document.getElementById('cp-input');
  const msgEl = document.getElementById('cp-send-msg');
  const text = input ? input.value.trim() : '';
  if (!text) return;

  const body = { message: text };
  if (_cpActive) body.session_id = _cpActive;

  cpSetComposerBusy(true);
  if (msgEl) msgEl.textContent = 'Sending...';
  try {
    const r = await fetch('/api/copilot/message', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    const d = await r.json();
    if (!r.ok || d.error) {
      if (msgEl) msgEl.textContent = d.error || 'Request failed';
      cpSetComposerBusy(false);
      return;
    }
    if (msgEl) msgEl.textContent = '';
    if (input) input.value = '';
    _cpActive = d.session_id;
    cpConnectWs();
    cpStartPoll(d.session_id);
    cpRefresh(d.session_id);
    cpLoadSessions();
  } catch (e) {
    if (msgEl) msgEl.textContent = 'Request failed';
    cpSetComposerBusy(false);
  }
}

function cpSetComposerBusy(busy) {
  const btn = document.getElementById('cp-send-btn');
  const cancel = document.getElementById('cp-cancel-btn');
  if (btn) btn.disabled = busy;
  if (cancel) cancel.style.display = busy ? '' : 'none';
}

function cpStartPoll(sid) {
  if (_cpPollTimer) clearInterval(_cpPollTimer);
  _cpPollTimer = setInterval(() => cpRefresh(sid), 1500);
}

async function cpRefresh(sid) {
  if (!sid || sid !== _cpActive) return;
  try {
    const r = await fetch(`/api/copilot/session/${sid}`);
    if (!r.ok) return;
    const session = await r.json();
    cpRender(session);
    if (!_CP_INPROGRESS.includes(session.status)) {
      if (_cpPollTimer) { clearInterval(_cpPollTimer); _cpPollTimer = null; }
      cpSetComposerBusy(false);
      cpLoadSessions();
    } else {
      cpSetComposerBusy(true);
    }
  } catch (e) { /* ignore transient poll errors */ }
}

// Live WebSocket — nudges a refresh of the active session so the trace feels live
// between poll ticks. The server session is the source of truth.
function cpConnectWs() {
  if (_cpWs && (_cpWs.readyState === 0 || _cpWs.readyState === 1)) return;
  try {
    const proto = location.protocol === 'https:' ? 'wss' : 'ws';
    _cpWs = new WebSocket(`${proto}://${location.host}/ws/copilot`);
    _cpWs.onmessage = (ev) => {
      let m; try { m = JSON.parse(ev.data); } catch (e) { return; }
      if (!m || !m.session_id) return;
      // Keep the global pause banner in sync regardless of the active tab.
      if (m.type === 'pause') {
        _cpPaused[m.session_id] = { kind: m.kind, payload: m.payload };
        cpRenderPauseBanner();
      } else if (m.type === 'resumed'
                 || (m.type === 'autonomous' && (m.event === 'stopped' || m.event === 'complete'))) {
        delete _cpPaused[m.session_id];
        _cpBannerDismissed.delete(m.session_id); // a fresh pause should show again
        cpRenderPauseBanner();
      }
      if (m.session_id === _cpActive) cpRefresh(m.session_id);
    };
    _cpWs.onclose = () => { _cpWs = null; };
    _cpWs.onerror = () => { /* onclose clears it */ };
  } catch (e) { _cpWs = null; }
}

// Render (or hide) the persistent top-level banner that tells the operator a
// copilot run is paused waiting for input, no matter which tab they are on.
function cpRenderPauseBanner() {
  const el = document.getElementById('cp-pause-banner');
  if (!el) return;
  // Only runs the operator has NOT dismissed drive the banner.
  const ids = Object.keys(_cpPaused).filter(id => !_cpBannerDismissed.has(id));
  if (!ids.length) { el.style.display = 'none'; return; }
  let text;
  if (ids.length === 1) {
    const kind = _cpPaused[ids[0]].kind;
    text = `Copilot paused — ${_CP_PAUSE_LABEL[kind] || kind || 'needs you'}`;
  } else {
    text = `${ids.length} copilot runs paused — need you`;
  }
  el.innerHTML = `<span class="cp-banner-dot"></span><span>${esc(text)}</span>`
    + `<span class="cp-banner-hint">click to open Copilot</span>`
    + `<span class="cp-banner-x" role="button" tabindex="0" title="dismiss"`
    + ` onclick="event.stopPropagation();cpDismissBanner()">×</span>`;
  el.style.display = 'flex';
}

// Dismiss the banner for every run currently paused. Stays hidden until one of
// them resumes and pauses afresh (the dismissed id is cleared on resume).
function cpDismissBanner() {
  Object.keys(_cpPaused).forEach(id => _cpBannerDismissed.add(id));
  cpRenderPauseBanner();
}

// Jump to the Copilot tab and focus the first paused (not-dismissed) run.
function cpBannerGoto() {
  const ids = Object.keys(_cpPaused).filter(id => !_cpBannerDismissed.has(id));
  switchMain('copilot');
  if (ids.length) cpSelectSession(ids[0]);
}

// Called once at startup (not on Copilot-tab open) so the pause banner works
// even if the operator never visits the Copilot tab. Connects the WS and seeds
// the paused set from any run already waiting (e.g. a pause before page load).
async function cpInitBanner() {
  cpConnectWs();
  await cpReconcilePausedBanner();
  // Periodic reconcile so a missed WS 'resumed' event or a dropped socket still
  // clears (or restores) the banner on its own, without a full page refresh.
  if (_cpBannerTimer) clearInterval(_cpBannerTimer);
  _cpBannerTimer = setInterval(cpReconcilePausedBanner, 4000);
}

// Reconcile the paused-run set against the server (the source of truth) and
// re-render the banner. Clears entries the server no longer reports as paused and
// seeds any newly-paused run; preserves a richer WS-supplied payload when present.
async function cpReconcilePausedBanner() {
  try {
    const sessions = await (await fetch('/api/copilot/sessions')).json();
    const serverPaused = {};
    (sessions || []).forEach(s => {
      const st = s.status || '';
      if (st.indexOf('paused_') === 0) serverPaused[s.session_id] = st.slice('paused_'.length);
    });
    Object.keys(_cpPaused).forEach(id => {
      if (!(id in serverPaused)) {
        delete _cpPaused[id];
        _cpBannerDismissed.delete(id); // run resumed → allow a future pause to show
      }
    });
    Object.keys(serverPaused).forEach(id => {
      if (!_cpPaused[id]) _cpPaused[id] = { kind: serverPaused[id], payload: {} };
    });
    cpRenderPauseBanner();
  } catch (e) { /* banner is best-effort */ }
}

async function cpLoadSessions() {
  const el = document.getElementById('cp-session-list');
  if (!el) return;
  try {
    const r = await fetch('/api/copilot/sessions');
    const sessions = await r.json();
    if (!sessions.length) {
      el.innerHTML = '<div style="padding:12px 14px;color:var(--txt2);font-size:var(--fs-sm)">No conversations yet</div>';
      return;
    }
    el.innerHTML = sessions.map(s => {
      const active = _cpActive === s.session_id ? 'background:var(--sel);' : '';
      const dot = cpStatusColor(s.status);
      return `<div onclick="cpSelectSession(${jsArg(s.session_id)})"
                   style="padding:8px 12px;cursor:pointer;border-bottom:1px solid var(--bdr);${active}">
        <div style="display:flex;gap:6px;align-items:center">
          <span style="width:7px;height:7px;border-radius:50%;background:${dot};flex-shrink:0"></span>
          <span style="font-size:var(--fs-sm);color:var(--txt);overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(s.session_id)}</span>
          <span style="font-size:var(--fs-xs);color:var(--txt2);margin-left:auto">${s.message_count || 0} msg</span>
          <span onclick="event.stopPropagation();cpDeleteSession(${jsArg(s.session_id)})"
                title="Remove this conversation" role="button"
                style="flex-shrink:0;cursor:pointer;color:var(--txt2);font-size:var(--fs-sm);line-height:1;padding:0 2px">&times;</span>
        </div>
        <div style="font-size:var(--fs-xs);color:var(--txt2);margin-top:2px;text-transform:uppercase;letter-spacing:.3px">${esc(s.status || 'idle')}</div>
      </div>`;
    }).join('');
  } catch (e) { /* ignore */ }
}

async function cpDeleteSession(sid) {
  if (!sid) return;
  try {
    await fetch(`/api/copilot/session/${encodeURIComponent(sid)}`, { method: 'DELETE' });
  } catch (e) { /* best-effort; refresh reflects the real state */ }
  if (_cpActive === sid) { _cpActive = null; cpNewChat(); }
  cpLoadSessions();
}

async function cpClearSessions() {
  if (!confirm('Remove every conversation and its saved snapshot? This cannot be undone.')) return;
  try {
    await fetch('/api/copilot/sessions', { method: 'DELETE' });
  } catch (e) { /* best-effort */ }
  _cpActive = null;
  cpNewChat();
  cpLoadSessions();
}

async function cpSelectSession(sid) {
  _cpActive = sid;
  cpConnectWs();
  await cpRefresh(sid);
  cpLoadSessions();
  try {
    const session = await (await fetch(`/api/copilot/session/${sid}`)).json();
    if (_CP_INPROGRESS.includes(session.status)) cpStartPoll(sid);
  } catch (e) { /* ignore */ }
}

function cpStatusColor(st) {
  return st === 'blocked' ? 'var(--yellow)' :
         st === 'error' ? 'var(--orange)' :
         (st || '').indexOf('paused') === 0 ? 'var(--yellow)' :
         st === 'running' ? 'var(--acc2)' : 'var(--green)';
}

// ── Starter prompts (new-conversation examples) ──────────────────────────────
// Shown only on the empty/new-conversation state. Clicking a card PREFILLS the
// composer (#cp-input) — it never auto-sends — so the operator fills in the
// <profile-slug>/<target-url>/<scope> placeholders before sending. Copy reflects
// the house rules: log in only via activate_login_profile (never paste
// Cookie/Authorization/X-CSRF-Token), work in scope through the proxy, and
// confirm with the deterministic probes.
const CP_STARTER_PROMPTS = [
  {
    group: 'Login / authenticate',
    icon: '<svg viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.4"><rect x="3" y="7" width="10" height="7" rx="1"/><path d="M5 7V5a3 3 0 016 0v2"/></svg>',
    cards: [
      { title: 'Activate a saved login profile',
        body: 'Authenticate using the saved login profile "<profile-slug>" via activate_login_profile. Do not ask me for credentials and do not paste any Cookie, Authorization or X-CSRF-Token header — the profile holds the encrypted creds and auth is injected automatically. Confirm you are logged in by fetching an authenticated page through the proxy and telling me which identity you are acting as.' },
      { title: 'Log in, then confirm session is live',
        body: 'Activate login profile "<profile-slug>", then verify the session is valid by requesting <target-url> through the proxy. If you get a 401/403 or a login redirect, re-prime the session and try once more before telling me what is blocking you.' },
      { title: 'List what I can log in as',
        body: 'List the saved login profiles available and tell me which ones have a live session. Do not activate anything yet — just show me the slugs so I can pick one.' },
    ],
  },
  {
    group: 'Run a pentest',
    icon: '<svg viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.4"><circle cx="8" cy="8" r="5"/><path d="M8 1v3M8 12v3M1 8h3M12 8h3"/></svg>',
    cards: [
      { title: 'Probe a target for SQL injection',
        body: 'Log in with profile "<profile-slug>", then test <target-url> for SQL injection within scope <scope>. Find the injectable parameter yourself, then confirm it deterministically with sqli_probe (extract the DB version/user as proof). Stay in scope, work through the proxy, and report each finding with its evidence. Pause and ask me if you hit a WAF or a value only I have.' },
      { title: 'Hunt broken access control / IDOR',
        body: 'Authenticate as "<profile-slug>" and look for broken access control on <target-url> within scope <scope>. Establish an authorized baseline first, then use idor_probe / authz_differential_probe to prove any object or function a user of my role should not reach. Confirm every hit through the proxy and report it with the request/response evidence.' },
      { title: 'Reflected/stored XSS sweep on a feature',
        body: 'Log in with profile "<profile-slug>" and test <target-url> for XSS in scope <scope>. Identify reflected or stored sinks, confirm with xss_probe, and only report what actually executes. Do not change anything destructive — pause and check with me before any write that is not needed to prove the bug.' },
    ],
  },
  {
    group: 'Test a specific feature',
    icon: '<svg viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.4"><path d="M6 1h4M6.5 1v4.5L3 12a1.5 1.5 0 001.3 2.3h7.4A1.5 1.5 0 0013 12L9.5 5.5V1"/></svg>',
    cards: [
      { title: 'Exercise one GraphQL operation end to end',
        body: 'Authenticate as "<profile-slug>", then exercise the GraphQL operation <operation-name> at <target-url> end to end. Introspect the schema if the op is not already visible, build the query/mutation yourself, send it through the proxy, and check it for injection and authorization flaws. Report what you confirm with evidence.' },
      { title: 'Walk one endpoint through the proxy',
        body: 'Log in with profile "<profile-slug>" and drive the "<feature-name>" feature at <target-url> end to end in the browser. Capture the key requests through the proxy, then probe the parameters that feed the backend. Tell me which requests carry state I should care about.' },
      { title: 'Confirm a specific suspected finding',
        body: 'Authenticate as "<profile-slug>" and confirm whether <target-url> parameter "<param>" is vulnerable to <vuln-class>. Reproduce it through the proxy with the matching deterministic probe, and if it holds, record the finding with evidence. If it does not reproduce, tell me why.' },
    ],
  },
  {
    group: 'Full pentest',
    icon: '<svg viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.4"><path d="M8 1L1 5l7 4 7-4-7-4z"/><path d="M1 8l7 4 7-4"/><path d="M1 11l7 4 7-4"/></svg>',
    cards: [
      { title: 'Full pentest on a target',
        body: 'Log in with profile "<profile-slug>" and run a full penetration test on <target-url> within scope <scope>. Start by mapping the attack surface: crawl the authenticated app, identify endpoints, parameters, and state-changing operations. Then test systematically for the OWASP Top 10 — injection (SQLi, XSS, command injection), broken access control (IDOR, privilege escalation, BFLA), authentication/session flaws, SSRF, and business-logic issues. Use the deterministic probes (sqli_probe, xss_probe, idor_probe, authz_differential_probe) to confirm every finding. Record each confirmed vulnerability with request/response evidence. Pause and ask me before any destructive action or if you hit a blocker.' },
      { title: 'Full pentest on a GraphQL API',
        body: 'Authenticate as "<profile-slug>" and run a full penetration test on the GraphQL API at <target-url>. Start by introspecting the schema to map all queries, mutations, and types. Then test systematically: injection in every string/ID argument (sqli_probe), broken access control across operations (idor_probe, authz_differential_probe), scope bypass via enum arguments (graphql_scope_probe on operations with permissionScope or similar enums), excessive data exposure in responses, batching/DoS vectors, and business-logic flaws in state-changing mutations. Confirm every finding with the deterministic probes and record it with evidence. Pause before any destructive mutation.' },
      { title: 'Confirm a list of SAST findings',
        body: 'Log in with profile "<profile-slug>" and confirm the following SAST/code-review findings on <target-url> through the proxy. For each finding, reproduce the vulnerable condition end to end: build the request, send it through the proxy, and use the matching deterministic probe to confirm or rule it out. Record confirmed findings with evidence and tell me which ones could not be reproduced and why. Findings to confirm:\n• <finding-1>\n• <finding-2>\n• <finding-3>' },
    ],
  },
];

// Substitute a real slug for the <profile-slug> placeholder only when exactly
// one profile has a live session — otherwise keep the placeholder so the
// operator chooses the identity (never guess the wrong one).
function cpStarterSlug() {
  const live = (_cpProfiles || []).filter(p => p && p.session_set);
  return live.length === 1 ? live[0].slug : null;
}

function cpStarterPromptsHtml() {
  const slug = cpStarterSlug();
  const groups = CP_STARTER_PROMPTS.map((g, gi) => {
    const cards = g.cards.map((c, ci) =>
      `<div class="cp-starter-card" onclick="cpUsePrompt(${gi},${ci})" role="button" tabindex="0"
            onkeydown="if(event.key==='Enter'||event.key===' '){event.preventDefault();cpUsePrompt(${gi},${ci});}">
         <div class="cp-starter-card-title">${esc(c.title)}</div>
         <div class="cp-starter-card-body">${esc(c.body)}</div>
       </div>`).join('');
    return `<div class="cp-starter-group-hdr"><span class="cp-starter-group-icon">${g.icon}</span>${esc(g.group)}</div>
            <div class="cp-starter-grid">${cards}</div>`;
  }).join('');
  const slugNote = slug
    ? `Using your live profile <code>${esc(slug)}</code>. Fill in <code>&lt;target-url&gt;</code> and <code>&lt;scope&gt;</code>, then Send.`
    : `Fill in <code>&lt;profile-slug&gt;</code>, <code>&lt;target-url&gt;</code> and <code>&lt;scope&gt;</code>, then Send.`;
  return `<div id="cp-starters" class="cp-starters">
      <div class="cp-starters-intro">Start a new exploration, or pick an example to prefill the box below. ${slugNote}</div>
      ${groups}
    </div>`;
}

// Prefill the composer with the chosen starter (edited, never auto-sent). Reads
// from the constant (not the DOM) so a mid-edit re-render never clobbers typed
// text, and substitutes a live slug when there is exactly one.
function cpUsePrompt(groupIdx, cardIdx) {
  const card = (CP_STARTER_PROMPTS[groupIdx] || {}).cards?.[cardIdx];
  if (!card) return;
  const slug = cpStarterSlug();
  const body = slug ? card.body.replaceAll('<profile-slug>', slug) : card.body;
  const input = document.getElementById('cp-input');
  if (!input) return;
  input.value = body;
  input.focus();
  try { input.setSelectionRange(input.value.length, input.value.length); } catch (_) {}
  input.scrollIntoView({ block: 'nearest' });
}

// ── Conversation rendering ───────────────────────────────────────────────────
function cpRender(session) {
  const el = document.getElementById('cp-messages');
  const statusEl = document.getElementById('cp-status');
  const pauseEl = document.getElementById('cp-pause');
  if (!el) return;

  if (!session || !session.session_id) {
    el.innerHTML = cpStarterPromptsHtml();
    if (statusEl) statusEl.textContent = '';
    if (pauseEl) pauseEl.innerHTML = '';
    return;
  }

  const st = session.status || 'idle';
  const inProgress = _CP_INPROGRESS.includes(st);
  if (statusEl) {
    const label = { running: 'working...', paused_approve: 'paused — approval needed',
      paused_auth: 'paused — login needed', blocked: 'blocked — needs you',
      error: 'error', idle: 'ready' }[st] || st;
    statusEl.textContent = label;
    statusEl.style.color = cpStatusColor(st);
  }

  cpRenderAutonomous(session);

  const bubbles = (session.messages || []).map(m => cpBubble(m)).join('');
  const blocked = session.last_reply && session.last_reply.blocked_reason && !inProgress
    ? cpBlockedBadge(session.last_reply.blocked_reason) : '';
  const activity = cpRenderActivity(session, inProgress);

  // Sticky auto-scroll: only pin to the bottom when the operator is already there.
  // Otherwise a paused run's poll/WS re-renders would yank the view down on every
  // tick and they could never scroll up to read the earlier trace.
  const nearBottom = (el.scrollHeight - el.scrollTop - el.clientHeight) < 40;
  el.innerHTML = bubbles + blocked + activity;
  cpEnsurePulse();
  if (nearBottom) el.scrollTop = el.scrollHeight;

  // Only rewrite the pause panel when the pause identity actually changes. The
  // poll loop and WS nudges re-render on every tick during a paused_* status; if
  // we rebuilt the panel each time we'd clobber live DOM state the operator set
  // mid-pause (e.g. the "Login done" button enabled by Open Browser, and the
  // auth status message) — which is exactly what left the button greyed out.
  if (pauseEl) {
    const activePause = session.pause && _CP_INPROGRESS.includes(session.status);
    const sig = activePause
      ? `${session.session_id}:${session.pause.kind}:${JSON.stringify(session.pause.payload || {})}`
      : null;
    if (sig !== _cpPauseSig) {
      pauseEl.innerHTML = activePause ? cpRenderPause(session) : '';
      _cpPauseSig = sig;
    }
  }
}

// Render the live autonomous-run status + controls into the run panel. Only shows
// for sessions started as an autonomous run (session.autonomous present).
function cpRenderAutonomous(session) {
  const el = document.getElementById('cp-auto-status');
  if (!el) return;
  const auto = session && session.autonomous;
  if (!auto) { el.innerHTML = ''; return; }
  const st = auto.status || '';
  const running = ['starting', 'running', 'paused'].includes(st);
  const paused = st === 'paused';
  const sid = esc(session.session_id);
  const color = cpStatusColor(st);
  const controls = running
    ? `<div style="display:flex;gap:6px;margin-top:6px;flex-wrap:wrap">
         ${paused
           ? `<button class="tbtn" onclick="cpAutoControl(${jsArg(sid)},'resume')">Resume</button>`
           : `<button class="tbtn" onclick="cpAutoControl(${jsArg(sid)},'pause')">Pause</button>`}
         <button class="tbtn del" onclick="cpAutoControl(${jsArg(sid)},'stop')">Stop</button>
         <button class="tbtn" onclick="cpRefreshSession(${jsArg(sid)}, this)">Refresh Session</button>
       </div>`
    : `<div style="display:flex;gap:6px;margin-top:6px">
         <button class="tbtn" onclick="cpRefreshSession(${jsArg(sid)}, this)">Refresh Session</button>
       </div>`;
  el.innerHTML = `
    <div style="background:var(--bg2);border:1px solid var(--bdr);border-radius:4px;padding:8px 10px;margin-top:4px">
      <div style="display:flex;gap:8px;align-items:center;font-size:var(--fs-xs)">
        <span style="width:7px;height:7px;border-radius:50%;background:${color};flex-shrink:0"></span>
        <span style="font-weight:600;text-transform:uppercase;letter-spacing:.3px;color:${color}">${esc(st || 'idle')}</span>
        ${auto.detail ? `<span style="color:var(--txt2)">— ${esc(auto.detail)}</span>` : ''}
      </div>
      <div style="font-size:var(--fs-xs);color:var(--txt2);margin-top:4px">
        ${auto.turns || 0} turns · ${auto.tool_calls || 0}/${(auto.config || {}).max_tool_calls || '?'} tool calls · ${auto.seconds_remaining || 0}s left
      </div>
      <div id="cp-ui-routes" style="font-size:var(--fs-xs);color:var(--txt2);margin-top:4px"></div>
      ${controls}
    </div>`;
  // SPA exploration map (complete-mode frontier). Fire-and-forget refresh.
  cpRefreshUiRoutes();
}

// Populate the SPA-map readout: how many UI routes have been explored vs. still
// queued in the frontier. Shows the operator a complete run mapping the app.
async function cpRefreshUiRoutes() {
  const el = document.getElementById('cp-ui-routes');
  if (!el) return;
  try {
    const r = await fetch('/api/ui-routes');
    const data = await r.json();
    const s = data.stats || {};
    if (!s.total) { el.innerHTML = ''; return; }
    const forms = s.forms_submitted ? ` · ${s.forms_submitted} forms submitted` : '';
    el.innerHTML = `SPA map: <b>${s.visited || 0}</b> explored · `
      + `<b>${s.frontier || 0}</b> queued${s.failed ? ` · ${s.failed} failed` : ''}${forms}`;
  } catch (_) {
    el.innerHTML = '';
  }
}

function cpBubble(m) {
  const isOp = m.role === 'operator';
  const align = isOp ? 'flex-end' : 'flex-start';
  const bg = isOp ? 'var(--acc)' : 'var(--bg2)';
  const border = isOp ? 'var(--acc)' : 'var(--bdr)';
  const who = isOp ? 'you' : 'copilot';
  return `<div style="display:flex;justify-content:${align}">
      <div style="max-width:78%;background:${bg};border:1px solid ${border};border-radius:8px;padding:8px 12px">
        <div style="font-size:var(--fs-xs);color:var(--txt2);text-transform:uppercase;letter-spacing:.4px;margin-bottom:3px">${who}</div>
        <div style="font-size:var(--fs-base);color:var(--txt);line-height:1.55;white-space:pre-wrap;word-break:break-word">${esc(m.content || '')}</div>
      </div>
    </div>`;
}

async function cpRefreshSession(sid, btnEl) {
  if (btnEl) { btnEl.disabled = true; btnEl.textContent = 'Refreshing...'; }
  try {
    const r = await fetch(`/api/copilot/refresh-session/${encodeURIComponent(sid)}`, { method: 'POST' });
    const d = await r.json();
    if (!r.ok || !d.ok) {
      if (btnEl) { btnEl.disabled = false; btnEl.textContent = 'Refresh Session'; }
      showToast(d.error || 'Session refresh failed', true);
      return;
    }
    const msg = d.cookies_refreshed > 0
      ? `Session refreshed — ${d.cookies_refreshed} cookie(s) updated for: ${(d.hosts_updated || []).join(', ')}`
      : 'No cookies found in proxy jar yet. Log in through the browser first, then try again.';
    if (btnEl) { btnEl.disabled = false; btnEl.textContent = 'Refresh Session'; }
    showToast(msg, d.cookies_refreshed === 0);
  } catch (e) {
    if (btnEl) { btnEl.disabled = false; btnEl.textContent = 'Refresh Session'; }
    showToast('Session refresh failed: ' + e.message, true);
  }
}

function cpBlockedBadge(reason) {
  const sid = _cpActive ? esc(_cpActive) : '';
  const refreshBtn = sid
    ? `<button class="tbtn" style="font-size:var(--fs-xs);padding:2px 8px"
         onclick="cpRefreshSession(${jsArg(sid)}, this)">Refresh Session</button>`
    : '';
  return `<div style="align-self:flex-start;display:flex;align-items:center;gap:6px;margin-left:2px">
      <span style="font-size:var(--fs-xs);font-weight:600;text-transform:uppercase;letter-spacing:.4px;color:var(--yellow);
                   border:1px solid var(--warn-bdr);background:var(--warn-bg);border-radius:3px;padding:2px 7px">blocked: ${esc(reason)}</span>
      ${refreshBtn}
    </div>`;
}

// The live tool activity for the session: a pulsing indicator while a turn runs,
// plus a collapsible log of the tool steps and observations.
function cpRenderActivity(session, inProgress) {
  const trace = session.trace || [];
  const steps = trace.filter(ev => ev.type === 'step');
  const latest = steps.length ? steps[steps.length - 1] : null;

  const live = inProgress
    ? `<div style="display:flex;align-items:center;gap:8px;color:var(--acc2);font-size:var(--fs-sm);padding:2px">
         <div style="width:8px;height:8px;border-radius:50%;background:var(--acc2);animation:cp-pulse 1s infinite"></div>
         <span>${esc((latest && latest.thought) || 'working...')}</span>
       </div>`
    : '';

  const sid = session.session_id;
  const items = trace.map(ev => cpTraceEvent(ev, sid)).filter(Boolean).join('');
  const actKey = `activity:${sid}`;
  const actOpen = cpOpenDetails.has(actKey) ? ' open' : '';
  const log = items
    ? `<details${actOpen} ontoggle="cpToggleDetails(${jsArg(actKey)}, this.open)" style="font-size:var(--fs-xs);color:var(--txt2)">
         <summary style="cursor:pointer;padding:2px 0">Tool activity (${steps.length} step${steps.length === 1 ? '' : 's'})</summary>
         <div style="display:flex;flex-direction:column;gap:5px;margin-top:6px">${items}</div>
       </details>`
    : '';

  return (live || log) ? `<div style="display:flex;flex-direction:column;gap:6px;margin-top:2px">${live}${log}</div>` : '';
}

function cpTraceEvent(ev, sid) {
  if (ev.type === 'step') {
    return `<div style="border-left:2px solid var(--orange);padding:3px 9px;background:var(--bg2);border-radius:0 3px 3px 0">
        <div style="display:flex;gap:6px;align-items:center">
          <span style="font-size:var(--fs-xs);color:var(--txt2)">step ${ev.step}</span>
          <span style="font-size:var(--fs-xs);font-weight:600;text-transform:uppercase;color:var(--orange)">${esc(ev.action || '')}</span>
        </div>
        ${ev.thought ? `<div style="font-size:var(--fs-xs);color:var(--txt);margin-top:2px">${esc(ev.thought)}</div>` : ''}
      </div>`;
  }
  if (ev.type === 'observation') {
    const obsKey = `obs:${sid}:${ev.step}`;
    const obsOpen = cpOpenDetails.has(obsKey) ? ' open' : '';
    return `<details${obsOpen} ontoggle="cpToggleDetails(${jsArg(obsKey)}, this.open)" style="margin-left:9px">
        <summary style="cursor:pointer;font-size:var(--fs-xs);color:var(--txt2)">observation (step ${ev.step})</summary>
        <pre style="margin-top:4px;padding:7px;background:var(--code-bg);border:1px solid var(--bdr);border-radius:3px;
             font-size:var(--fs-xs);overflow:auto;white-space:pre-wrap;color:var(--ok-fg);max-height:160px">${esc(ev.observation || '')}</pre>
      </details>`;
  }
  return '';
}

// ── Pause rendering + resolution (approve / auth) ────────────────────────────
function cpRenderPause(session) {
  const kind = session.pause.kind;
  const payload = session.pause.payload || {};
  const sid = esc(session.session_id);

  if (kind === 'approve') {
    return `<div style="background:var(--warn-bg);border:1px solid var(--warn-bdr);border-radius:4px;padding:12px 14px;margin:8px 0">
        <div style="font-size:var(--fs-sm);color:var(--yellow);font-weight:600;margin-bottom:6px">Out-of-scope host — authorize?</div>
        <div style="font-size:var(--fs-xs);color:var(--txt2);margin-bottom:4px">
          The copilot wants to send a <code style="color:var(--orange)">${esc(payload.method || 'GET')}</code>
          via <code style="color:var(--orange)">${esc(payload.tool || 'tool')}</code> to a host that is not in scope:
        </div>
        <code style="display:block;font-size:var(--fs-xs);background:var(--bg2);padding:6px 8px;border-radius:3px;
              word-break:break-all;margin-bottom:10px">${esc(payload.url || payload.host || '')}</code>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <button class="tbtn del" onclick="cpResume(${jsArg(sid)},'approve',{decision:'deny'})">Deny</button>
          <button class="tbtn" onclick="cpResume(${jsArg(sid)},'approve',{decision:'allow_once'})">Allow once</button>
          <button class="tbtn pri" onclick="cpResume(${jsArg(sid)},'approve',{decision:'always_host'})">Always allow host</button>
        </div>
      </div>`;
  }

  if (kind === 'guidance') {
    return `<div style="background:var(--warn-bg);border:1px solid var(--warn-bdr);border-radius:4px;padding:12px 14px;margin:8px 0">
        <div style="font-size:var(--fs-sm);color:var(--yellow);font-weight:600;margin-bottom:6px">The copilot needs your help to continue</div>
        <div style="font-size:var(--fs-sm);color:var(--txt);line-height:1.5;margin-bottom:8px;white-space:pre-wrap;word-break:break-word">${esc(payload.message || 'It is blocked and asked for guidance.')}</div>
        <textarea id="cp-guidance-answer" rows="2" placeholder="Answer (e.g. a value it needs, or how to proceed)..."
          style="width:100%;box-sizing:border-box;background:var(--bg);border:1px solid var(--bdr);color:var(--txt);padding:7px 9px;border-radius:4px;font-size:var(--fs-base);font-family:inherit;resize:vertical;margin-bottom:8px"></textarea>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <button class="tbtn pri" onclick="cpAnswerGuidance(${jsArg(sid)},'continue')">Answer &amp; continue</button>
          <button class="tbtn" onclick="cpAnswerGuidance(${jsArg(sid)},'pause')">Answer &amp; pause</button>
          <button class="tbtn del" onclick="cpAnswerGuidance(${jsArg(sid)},'abort')">Abort run</button>
        </div>
      </div>`;
  }

  if (kind === 'auth') {
    return `<div style="background:var(--warn-bg);border:1px solid var(--warn-bdr);border-radius:4px;padding:12px 14px;margin:8px 0">
        <div style="font-size:var(--fs-sm);color:var(--yellow);font-weight:600;margin-bottom:6px">Login required</div>
        <div style="font-size:var(--fs-xs);color:var(--txt2);margin-bottom:10px">
          The target returned an auth wall (HTTP ${esc(String(payload.status || ''))}). Open a browser, log in,
          then click "Login done" — the captured session cookies are handed to the copilot to retry.
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <button class="tbtn pri" onclick="cpOpenBrowser(${jsArg(sid)})">Open Browser</button>
          <button class="tbtn" id="cp-login-done-btn" onclick="cpLoginDone(${jsArg(sid)})" disabled>Login done — retry</button>
          <button class="tbtn del" onclick="cpResume(${jsArg(sid)},'auth',{cookies:{}})">Skip (no session)</button>
          <span id="cp-auth-msg" style="font-size:var(--fs-xs);color:var(--txt2);align-self:center"></span>
        </div>
      </div>`;
  }

  return '';
}

async function cpResume(sid, kind, value) {
  try {
    const r = await fetch(`/api/copilot/resume/${sid}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ kind, value }),
    });
    const d = await r.json();
    if (d.error) { showToast(d.error, true); return; }
    cpRefresh(sid);
  } catch (e) {
    showToast('Resume failed', true);
  }
}

async function cpOpenBrowser(sid) {
  const msgEl = document.getElementById('cp-auth-msg');
  const doneBtn = document.getElementById('cp-login-done-btn');
  if (msgEl) msgEl.textContent = 'Opening browser...';
  try {
    const r = await fetch(`/api/copilot/open-browser/${sid}`, { method: 'POST' });
    const d = await r.json();
    if (d.ok) {
      if (msgEl) msgEl.textContent = `Browser open at ${d.target_url || ''}. Log in, then click "Login done".`;
      if (doneBtn) doneBtn.disabled = false;
    } else {
      if (msgEl) msgEl.textContent = d.error || 'Failed to open browser';
    }
  } catch (e) {
    if (msgEl) msgEl.textContent = 'Request failed';
  }
}

// Hand the browser session to the copilot. The Set-Cookie responses from the
// login you did in the opened browser were ingested into the proxy's cookie jar
// (not into the header-less UI entry list), so the SERVER collects them for the
// paused host — we just ask it to. Mirrors the vuln-validator handoff.
async function cpLoginDone(sid) {
  const msgEl = document.getElementById('cp-auth-msg');
  const doneBtn = document.getElementById('cp-login-done-btn');
  if (doneBtn) doneBtn.disabled = true;
  if (msgEl) msgEl.textContent = 'Handing session to the copilot...';
  await cpResume(sid, 'auth', { from_jar: true, cookies: {} });
}

async function cpCancel() {
  if (!_cpActive) return;
  try {
    await fetch(`/api/copilot/cancel/${_cpActive}`, { method: 'POST' });
  } catch (e) { /* ignore */ }
  if (_cpPollTimer) { clearInterval(_cpPollTimer); _cpPollTimer = null; }
  cpSetComposerBusy(false);
  cpRefresh(_cpActive);
  cpLoadSessions();
}

function cpEnsurePulse() {
  if (document.getElementById('cp-pulse-style')) return;
  const s = document.createElement('style');
  s.id = 'cp-pulse-style';
  s.textContent = '@keyframes cp-pulse { 0%,100%{opacity:1} 50%{opacity:.3} }';
  document.head.appendChild(s);
}
