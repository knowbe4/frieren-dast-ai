// ── Navigation ──────────────────────────────────────────────────────────────
// The only list of areas and views. The sidebar, the view tabs and every jump
// between screens come from it.
//
// `pane` is the element that holds the view. It is a .tpanel, or a .vpane inside
// one. `load` runs each time the view opens. Icons are inline SVG paths, so
// they take the theme's colour and nothing is fetched.

const NAV = [
  { id: 'overview', label: 'Overview', icon: 'M2.5 2.5h4.5v6H2.5zM9 2.5h4.5v3.5H9zM9 8.5h4.5v5H9zM2.5 11h4.5v2.5H2.5z', views: [
    { id: 'summary', label: 'Summary', pane: 'panel-overview', load: () => loadOverview() },
    { id: 'scan', label: 'Scan queue', pane: 'panel-scan', load: () => loadScanQueue() },
    { id: 'logs', label: 'Logs', pane: 'panel-logs', load: () => loadLogs() },
  ] },
  { id: 'findings', label: 'Findings', icon: 'M8 1.8l5 1.9v4c0 3.2-2.1 5.4-5 6.5-2.9-1.1-5-3.3-5-6.5v-4zM8 5v3.4M8 10.6v.2', badge: 'findings-tab-badge', views: [
    { id: 'list', label: 'Findings', pane: 'panel-findings', load: () => renderAllIssues() },
    { id: 'reports', label: 'Reports', pane: 'panel-reports', load: () => fedrampLoad() },
  ] },
  { id: 'traffic', label: 'Traffic', icon: 'M2 5.2h11M10 2.2l3 3-3 3M14 10.8H3M6 7.8l-3 3 3 3', actions: 'traffic-actions', views: [
    { id: 'history', label: 'History', pane: 'proxy-history' },
    { id: 'sitemap', label: 'Site map', pane: 'proxy-sitemap', load: () => renderSmHostList() },
    { id: 'intercept', label: 'Intercept', pane: 'proxy-intercept', badge: 'intercept-badge', load: () => interceptLoadStatus() },
    { id: 'websockets', label: 'WebSockets', pane: 'proxy-websockets', load: () => wsLoadConnections() },
  ] },
  { id: 'discover', label: 'Discover', icon: 'M8 1.8a6.2 6.2 0 100 12.4A6.2 6.2 0 008 1.8zM10.8 5.2L9.2 9.2l-4 1.6 1.6-4z', views: [
    { id: 'browse', label: 'Browse', pane: 'browse-sub-manual', load: () => { loadNamedSessions(); loadNamedBrowsers(); } },
    { id: 'crawl', label: 'Crawl', pane: 'browse-sub-crawl', load: () => updateCrawlCookieStatus() },
    { id: 'content', label: 'Content', pane: 'browse-sub-discovery' },
    { id: 'logins', label: 'Logins', pane: 'browse-sub-logins', load: () => loadLoginProfiles() },
    { id: 'code', label: 'Source code', pane: 'extras-sub-code',
      load: () => { codeRenderJobList(); if (_codeCurrentId) codeLoadResults(_codeCurrentId); } },
  ] },
  { id: 'test', label: 'Test', icon: 'M6 1.8h4M6.8 1.8v4.4L3 12.6c-.4.8.1 1.6 1 1.6h8c.9 0 1.4-.8 1-1.6L9.2 6.2V1.8M5 10h6', views: [
    { id: 'repeater', label: 'Repeater', pane: 'panel-repeater' },
    { id: 'intruder', label: 'Intruder', pane: 'panel-intruder' },
    { id: 'graphql', label: 'GraphQL', pane: 'panel-graphql', load: () => gqlLoadEndpoints() },
    { id: 'decoder', label: 'Decoder', pane: 'extras-sub-decoder', load: () => switchDecoderMode() },
    { id: 'interactions', label: 'Interactions', pane: 'extras-sub-interactions', badge: 'interactions-tab-badge',
      load: () => { interactionsLoadSessions(); _interactionsBadgeClear(); } },
  ] },
  { id: 'copilot', label: 'Copilot', icon: 'M2.5 3h11v8H8l-3 2.8V11H2.5zM5.5 7h.1M8 7h.1M10.5 7h.1', views: [
    { id: 'chat', label: 'Copilot', pane: 'panel-copilot', load: () => cpOnOpen() },
  ] },
  { id: 'settings', label: 'Settings', icon: 'M2 4.5h6M11.5 4.5H14M2 11.5h2.5M8 11.5h6M8 4.5a1.75 1.75 0 103.5 0 1.75 1.75 0 10-3.5 0M4.5 11.5a1.75 1.75 0 103.5 0 1.75 1.75 0 10-3.5 0', views: [
    { id: 'ai', label: 'AI & models', pane: 'ai-sub-settings', load: () => { loadAiPanel(); loadScanConfig(); } },
    { id: 'scope', label: 'Scope & rules', pane: 'proxy-settings',
      load: () => { loadSettings(); loadScanConfig(); loadMatchReplace(); } },
    { id: 'plugins', label: 'Plugins', pane: 'panel-plugins', load: () => loadPlugins() },
    { id: 'setup', label: 'Proxy setup', pane: 'settings-sub-setup', load: () => { updateSetupPort(); updateSetupAiStatus(); } },
  ] },
];

const _nav = { area: 'overview', views: { overview: 'summary' } };  // where the user is, and the last view of each area

function _navArea(id) { return NAV.find(a => a.id === id); }
function _navViews(area) { return area.views.filter(v => !v.hidden); }

// Whether a view (or any view of an area) is on screen.
function isView(areaId, viewId) {
  return _nav.area === areaId && (!viewId || _nav.views[areaId] === viewId);
}

// Open a view. Without a view, the last one used in that area opens.
function navigate(areaId, viewId) {
  const area = _navArea(areaId);
  if (!area) return;
  const views = _navViews(area);
  const view = views.find(v => v.id === (viewId || _nav.views[areaId])) || views[0];
  _nav.area = areaId;
  _nav.views[areaId] = view.id;

  const pane = document.getElementById(view.pane);
  const panel = pane.closest('.tpanel');
  document.querySelectorAll('.tpanel').forEach(el => el.classList.toggle('on', el === panel));
  panel.querySelectorAll('.vpane').forEach(el => el.classList.toggle('on', el === pane));

  for (const other of NAV) {
    const button = document.getElementById('nav-' + other.id);
    button.classList.toggle('on', other === area);
    if (other === area) button.setAttribute('aria-current', 'page');
    else button.removeAttribute('aria-current');
    document.getElementById('views-' + other.id).hidden = other !== area || views.length < 2;
    for (const v of other.views) {
      document.getElementById(`view-${other.id}-${v.id}`).classList.toggle('on', v.id === _nav.views[other.id]);
    }
  }
  document.title = `${view.label} · Frieren DAST-AI`;
  if (view.load) view.load();
}

// Plugins can take a view away (GraphQL).
function setViewHidden(areaId, viewId, hidden) {
  const view = _navArea(areaId).views.find(v => v.id === viewId);
  view.hidden = hidden;
  document.getElementById(`view-${areaId}-${viewId}`).hidden = hidden;
  if (hidden && isView(areaId, viewId)) navigate(areaId);
}

// ── Names used by the jumps between screens ─────────────────────────────────

const _MAIN_VIEWS = {
  overview: ['overview', 'summary'], scan: ['overview', 'scan'], logs: ['overview', 'logs'],
  findings: ['findings', 'list'], proxy: ['traffic'], browse: ['discover'],
  repeater: ['test', 'repeater'], intruder: ['test', 'intruder'], graphql: ['test', 'graphql'], extras: ['test', 'decoder'],
  copilot: ['copilot'], settings: ['settings'], ai: ['settings', 'ai'], plugins: ['settings', 'plugins'],
};
function switchMain(tab) { if (_MAIN_VIEWS[tab]) navigate(..._MAIN_VIEWS[tab]); }
function switchProxySub(sub) { navigate('traffic', sub); }
function switchBrowseSub(sub) { navigate('discover', { manual: 'browse', discovery: 'content' }[sub] || sub); }
function switchSettingsSub(sub) { navigate('settings', sub === 'proxy' ? 'scope' : sub); }
function switchExtrasSub(sub) {
  if (sub === 'jwt' || sub === 'decoder') { _decoderMode = sub; navigate('test', 'decoder'); }
  else if (sub === 'code') navigate('discover', 'code');
  else if (sub === 'fedramp') navigate('findings', 'reports');
  else navigate('test', sub);
}

// ── Decoder: text and JWT ───────────────────────────────────────────────────

let _decoderMode = 'decoder';
function switchDecoderMode(mode) {
  if (mode) _decoderMode = mode;
  for (const m of ['decoder', 'jwt']) {
    document.getElementById('decoder-mode-' + m).classList.toggle('on', m === _decoderMode);
    document.getElementById(m + '-mode-pane').style.display = m === _decoderMode ? 'flex' : 'none';
  }
  if (_decoderMode === 'jwt') jwtToggleSecret(); else decoderInit();
}

// ── Sidebar and view tabs ───────────────────────────────────────────────────

(function buildNavigation() {
  const list = document.getElementById('nav-list');
  const bars = document.getElementById('viewbars');
  for (const area of NAV) {
    const badge = item => item.badge ? `<span id="${item.badge}"${item.badge === 'intercept-badge' ? '' : ' style="display:none"'}></span>` : '';
    list.insertAdjacentHTML('beforeend', `
      <button type="button" class="nav-item" id="nav-${area.id}" title="${area.label}" onclick="navigate('${area.id}')">
        <svg viewBox="0 0 16 16" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.3"
             stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${area.icon}"/></svg>
        <span class="nav-label">${area.label}</span>${badge(area)}
      </button>`);
    bars.insertAdjacentHTML('beforeend', `
      <div class="viewbar" id="views-${area.id}" hidden>
        <div class="subtab-bar" aria-label="${area.label}">${area.views.map(v => `
          <div class="stab" id="view-${area.id}-${v.id}" onclick="navigate('${area.id}','${v.id}')">${v.label}${badge(v)}</div>`).join('')}
        </div>
      </div>`);
    if (area.actions) document.getElementById('views-' + area.id).append(document.getElementById(area.actions));
  }

  // Icons only when the window is narrow, unless the user chose otherwise.
  const narrow = window.matchMedia('(max-width: 1100px)');
  const stored = () => { try { return localStorage.getItem('dast-sidebar'); } catch (_) { return null; } };
  const apply = () => {
    const collapsed = stored() ? stored() === 'collapsed' : narrow.matches;
    document.body.classList.toggle('nav-collapsed', collapsed);
    const toggle = document.getElementById('nav-toggle');
    toggle.setAttribute('aria-expanded', String(!collapsed));
    toggle.title = collapsed ? 'Expand the sidebar' : 'Collapse the sidebar';
  };
  narrow.addEventListener('change', apply);
  window.toggleSidebar = () => {
    try { localStorage.setItem('dast-sidebar', document.body.classList.contains('nav-collapsed') ? 'open' : 'collapsed'); } catch (_) {}
    apply();
  };
  apply();
})();

// ── Small menus of the top bar ──────────────────────────────────────────────
// <button data-menu="id"> opens #id next to it. A click outside, Escape or a
// choice inside (unless marked data-keep-open) closes it.

function closeTopMenus(focusButton) {
  document.querySelectorAll('.top-menu.on').forEach(menu => {
    menu.classList.remove('on');
    const button = document.querySelector(`[data-menu="${menu.id}"]`);
    button.setAttribute('aria-expanded', 'false');
    if (focusButton) button.focus();
  });
}
document.addEventListener('click', e => {
  const button = e.target.closest('[data-menu]');
  const inside = e.target.closest('.top-menu');
  if (inside && (e.target.closest('[data-keep-open]') || !e.target.closest('button'))) return;
  const menu = button && document.getElementById(button.dataset.menu);
  const open = menu && !menu.classList.contains('on');
  closeTopMenus();
  if (!open) return;
  menu.classList.add('on');
  button.setAttribute('aria-expanded', 'true');
  const box = button.getBoundingClientRect();
  const below = box.bottom + 5;
  menu.style.top = (below + menu.offsetHeight < window.innerHeight ? below : box.top - menu.offsetHeight - 5) + 'px';
  menu.style.left = Math.max(8, Math.min(box.left, window.innerWidth - menu.offsetWidth - 8)) + 'px';
});
document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && document.querySelector('.top-menu.on')) { e.stopPropagation(); closeTopMenus(true); }
}, true);

// ── Connection indicator ────────────────────────────────────────────────────
// One light for the live connection, the AI and MCP. It names the first problem;
// the menu under it has the three in full. MCP is optional: off is not a problem.

const _connection = { live: null, ai: null, aiText: '', local: false };
function updateConnection(change) {
  Object.assign(_connection, change);
  const { live, ai, aiText, local } = _connection;
  const problem = live === false ? 'Disconnected' : ai === false ? 'AI not connected' : '';
  const waiting = live === null || ai === null;
  document.getElementById('conn-dot').className = 'status-dot ' + (problem ? 'bad' : waiting ? '' : 'ok');
  document.getElementById('conn-lbl').textContent = problem || (waiting ? 'Connecting…' : aiText);
  document.getElementById('conn-local').hidden = !!problem || !local;
}
