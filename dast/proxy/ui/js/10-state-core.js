// ── state ──────────────────────────────────────────────────────────────
// entries/hosts are keyed by strings the target or an imported file controls
// (entry ids, host names such as "__proto__" or "constructor"), so they have no
// prototype: every key is an ordinary own property.
const entries = Object.create(null);
const order   = [];
const hosts   = Object.create(null);
let seq       = 0;
let selId     = null;
let selHost   = null;
let detail    = null;
let selSmHost = null;
let selSmId   = null;
let smDetail  = null;
let smSortCol = null;   // null = insertion order; else 'method'|'path'|'status'|'ms'
let smSortDir = 'asc';
let sortCol   = null;   // null = newest-first (insertion order)
let sortDir   = 'desc'; // 'asc' | 'desc'

// ── column visibility ─────────────────────────────────────────────────
const _COL_VIS_KEY = 'dast-col-vis';

function _colVisDefaults() {
  // Body, payload and time start hidden: with them the host and path had no room.
  return { c1: true, csrc: true, cm: true, cs: true, ch: true, cp: true, cb: false, cpl: false, cz: false };
}

function _loadColVis() {
  try {
    const saved = JSON.parse(localStorage.getItem(_COL_VIS_KEY) || 'null');
    return saved ? Object.assign(_colVisDefaults(), saved) : _colVisDefaults();
  } catch { return _colVisDefaults(); }
}

function _saveColVis(vis) {
  try { localStorage.setItem(_COL_VIS_KEY, JSON.stringify(vis)); } catch {}
}

function applyColVis() {
  const vis = {};
  document.querySelectorAll('#col-menu input[data-col]').forEach(chk => {
    vis[chk.dataset.col] = chk.checked;
  });
  _saveColVis(vis);
  _applyColVisToDOM(vis);
}

function _applyColVisToDOM(vis) {
  // Build a CSS rule hiding each column class that is off.
  // We use a <style> tag so both <th> and every <td> in that column hide together.
  let css = '';
  for (const [cls, on] of Object.entries(vis)) {
    if (!on) css += `.tbl-wrap th.${cls}, .tbl-wrap td.${cls} { display: none; } `;
  }
  let el = document.getElementById('col-vis-style');
  if (!el) {
    el = document.createElement('style');
    el.id = 'col-vis-style';
    document.head.appendChild(el);
  }
  el.textContent = css;
}

// Initialise on load
(function initColVis() {
  const vis = _loadColVis();
  // Sync checkboxes to saved state
  document.querySelectorAll('#col-menu input[data-col]').forEach(chk => {
    chk.checked = vis[chk.dataset.col] !== false;
  });
  _applyColVisToDOM(vis);
})();

// ── HTTP-history column layout: resize + reorder + persist ──────────────
// Three persisted facets of the history table, all keyed by the stable column
// CSS class (c1, csrc, cm, …): visibility (above), WIDTH (drag a .col-resizer),
// and ORDER (drag a header). c0 (the row checkbox) is fixed and never moves.
const _COL_WIDTH_KEY = 'dast-col-width';
const _COL_ORDER_KEY = 'dast-col-order';
// Canonical left-to-right order, matching the <th>s in index.html. Also the
// whitelist of known column classes (c0 excluded — it is pinned first).
const _COL_ORDER_DEFAULT = ['c1', 'csrc', 'cm', 'cs', 'ch', 'cp', 'cb', 'cpl', 'cz'];
let _colOrder = _loadColOrder();

function _colClassOf(el) {
  // The known column class carried by a <th> or <td> (ignores sortable/status
  // helper classes like "sortable" or the status "s2" tint).
  if (!el || !el.classList) return null;
  for (const c of el.classList) {
    if (_COL_ORDER_DEFAULT.includes(c) || c === 'c0') return c;
  }
  return null;
}

function _loadColOrder() {
  try {
    const saved = JSON.parse(localStorage.getItem(_COL_ORDER_KEY) || 'null');
    if (!Array.isArray(saved)) return [..._COL_ORDER_DEFAULT];
    // Keep only known columns, then append any default column the saved list is
    // missing (e.g. a column added in a newer build) so none silently vanish.
    const known = saved.filter(c => _COL_ORDER_DEFAULT.includes(c));
    for (const c of _COL_ORDER_DEFAULT) if (!known.includes(c)) known.push(c);
    return known;
  } catch { return [..._COL_ORDER_DEFAULT]; }
}

function _saveColOrder() {
  try { localStorage.setItem(_COL_ORDER_KEY, JSON.stringify(_colOrder)); } catch {}
}

function _loadColWidths() {
  try { return JSON.parse(localStorage.getItem(_COL_WIDTH_KEY) || '{}') || {}; }
  catch { return {}; }
}

function _saveColWidth(cls, w) {
  const widths = _loadColWidths();
  widths[cls] = w;
  try { localStorage.setItem(_COL_WIDTH_KEY, JSON.stringify(widths)); } catch {}
}

// Reorder the <th>s in the history header to match _colOrder (c0 stays first).
function applyColOrderToHeader() {
  const tr = document.querySelector('.tbl-wrap thead tr');
  if (!tr) return;
  const byCls = {};
  tr.querySelectorAll('th').forEach(th => {
    const c = _colClassOf(th);
    if (c) byCls[c] = th;
  });
  for (const cls of _colOrder) {
    if (byCls[cls]) tr.appendChild(byCls[cls]); // appendChild moves the node
  }
}

// Reorder one body row's <td>s to match _colOrder. Called after each renderRow
// (which rewrites innerHTML in the source order) so rows track the header.
function applyColOrderToRow(tr) {
  if (!tr) return;
  const byCls = {};
  tr.querySelectorAll('td').forEach(td => {
    const c = _colClassOf(td);
    if (c) byCls[c] = td;
  });
  for (const cls of _colOrder) {
    if (byCls[cls]) tr.appendChild(byCls[cls]);
  }
}

function applyColOrder() {
  applyColOrderToHeader();
  document.querySelectorAll('#tbody tr').forEach(applyColOrderToRow);
}

// Restore persisted widths onto the header <th>s (td widths follow via
// table-layout:fixed). Safe to call repeatedly.
function applyColWidths() {
  const widths = _loadColWidths();
  document.querySelectorAll('.tbl-wrap thead th').forEach(th => {
    const c = _colClassOf(th);
    if (c && widths[c] != null) th.style.width = widths[c] + 'px';
  });
}

(function initColLayout() {
  // ── resize: drag a .col-resizer handle, persist the resulting width ──
  let rz = null; // { th, cls, startX, startW, handle }
  document.addEventListener('mousedown', e => {
    if (!e.target.classList.contains('col-resizer')) return;
    const th = e.target.closest('th');
    if (!th || !th.closest('.tbl-wrap')) return; // history table only
    rz = { th, cls: _colClassOf(th), startX: e.clientX, startW: th.offsetWidth, handle: e.target };
    e.target.classList.add('dragging');
    document.body.style.cursor = 'col-resize';
    document.body.style.userSelect = 'none';
    e.preventDefault();
    e.stopPropagation(); // never let a resize start a header reorder-drag
  });
  document.addEventListener('mousemove', e => {
    if (!rz) return;
    const w = Math.max(40, rz.startW + e.clientX - rz.startX);
    rz.th.style.width = w + 'px';
  });
  document.addEventListener('mouseup', () => {
    if (!rz) return;
    rz.handle.classList.remove('dragging');
    document.body.style.cursor = '';
    document.body.style.userSelect = '';
    if (rz.cls) _saveColWidth(rz.cls, rz.th.offsetWidth);
    rz = null;
  });

  // ── reorder: drag a header onto another to move the column ──
  // A small pixel threshold separates a reorder-drag from a sort-click; a plain
  // click never crosses it, so setSort still fires normally. When a drag DID
  // happen we swallow the trailing click (capture phase) so it does not sort.
  const DRAG_THRESHOLD = 5;
  let drag = null; // { th, cls, startX, moved }
  let _suppressNextHeaderClick = false;

  document.addEventListener('mousedown', e => {
    if (e.target.classList.contains('col-resizer')) return; // resize owns this
    const th = e.target.closest('th');
    if (!th || !th.closest('.tbl-wrap')) return;
    const cls = _colClassOf(th);
    if (!cls || cls === 'c0') return; // the checkbox column is pinned
    drag = { th, cls, startX: e.clientX, moved: false };
  });
  document.addEventListener('mousemove', e => {
    if (!drag) return;
    if (!drag.moved) {
      if (Math.abs(e.clientX - drag.startX) < DRAG_THRESHOLD) return;
      drag.moved = true;
      drag.th.classList.add('col-dragging');
      document.body.style.cursor = 'grabbing';
      document.body.style.userSelect = 'none';
    }
    // Highlight the header currently under the cursor as the drop target.
    const over = document.elementFromPoint(e.clientX, e.clientY);
    const overTh = over && over.closest ? over.closest('.tbl-wrap thead th') : null;
    document.querySelectorAll('.tbl-wrap thead th.col-drop-target')
      .forEach(t => t.classList.remove('col-drop-target'));
    if (overTh && overTh !== drag.th) {
      const oc = _colClassOf(overTh);
      if (oc && oc !== 'c0') overTh.classList.add('col-drop-target');
    }
  });
  document.addEventListener('mouseup', e => {
    if (!drag) return;
    const d = drag;
    drag = null;
    d.th.classList.remove('col-dragging');
    document.querySelectorAll('.tbl-wrap thead th.col-drop-target')
      .forEach(t => t.classList.remove('col-drop-target'));
    if (!d.moved) return; // was a click → leave it for setSort
    document.body.style.cursor = '';
    document.body.style.userSelect = '';
    const over = document.elementFromPoint(e.clientX, e.clientY);
    const overTh = over && over.closest ? over.closest('.tbl-wrap thead th') : null;
    const targetCls = overTh ? _colClassOf(overTh) : null;
    if (targetCls && targetCls !== 'c0' && targetCls !== d.cls) {
      const from = _colOrder.indexOf(d.cls);
      let to = _colOrder.indexOf(targetCls);
      if (from !== -1 && to !== -1) {
        _colOrder.splice(from, 1);
        to = _colOrder.indexOf(targetCls);
        // Dropping onto a column to the right lands AFTER it, else before.
        _colOrder.splice(e.clientX > overTh.getBoundingClientRect().left
          + overTh.offsetWidth / 2 ? to + 1 : to, 0, d.cls);
        _saveColOrder();
        applyColOrder();
      }
    }
    // Swallow the click this drag produced so it does not trigger setSort.
    _suppressNextHeaderClick = true;
  }, true);

  // Capture-phase click guard: cancels the sort-click that follows a reorder.
  document.addEventListener('click', e => {
    if (!_suppressNextHeaderClick) return;
    _suppressNextHeaderClick = false;
    if (e.target.closest && e.target.closest('.tbl-wrap thead th')) {
      e.stopPropagation();
      e.preventDefault();
    }
  }, true);

  // Restore persisted order + widths once the header exists.
  applyColOrder();
  applyColWidths();
})();

// ── panel resize (hosts | list | detail columns) ──────────────────────
(function initPanelResize() {
  function makeResizer(resizerId, getLeft, getRight, minLeft, minRight, storageKey) {
    const handle = document.getElementById(resizerId);
    if (!handle) return;
    let dragging = false, startX = 0, startLeftW = 0, startRightW = 0;

    // Restore persisted width for the RIGHT panel
    if (storageKey) {
      const saved = localStorage.getItem('dast-col-' + storageKey);
      if (saved) {
        const right = getRight();
        if (right) { right.style.width = saved + 'px'; right.style.flex = 'none'; }
      }
    }

    handle.addEventListener('mousedown', e => {
      const left  = getLeft();
      const right = getRight();
      if (!left || !right) return;
      dragging   = true;
      startX     = e.clientX;
      startLeftW = left.offsetWidth;
      startRightW = right.offsetWidth;
      handle.classList.add('dragging');
      document.body.style.cursor    = 'col-resize';
      document.body.style.userSelect = 'none';
      e.preventDefault();
    });

    document.addEventListener('mousemove', e => {
      if (!dragging) return;
      const left  = getLeft();
      const right = getRight();
      if (!left || !right) return;
      const delta = e.clientX - startX;
      const newLeftW  = Math.max(minLeft,  startLeftW  + delta);
      const newRightW = Math.max(minRight, startRightW - delta);
      left.style.width  = newLeftW  + 'px';
      left.style.flex   = 'none';
      right.style.width = newRightW + 'px';
      right.style.flex  = 'none';
    });

    document.addEventListener('mouseup', () => {
      if (!dragging) return;
      dragging = false;
      handle.classList.remove('dragging');
      document.body.style.cursor    = '';
      document.body.style.userSelect = '';
      if (storageKey) {
        const right = getRight();
        if (right) localStorage.setItem('dast-col-' + storageKey, right.offsetWidth);
      }
    });
  }

  // proxy: left resizer (hosts ↔ list)
  makeResizer('proxy-resizer-left',
    () => document.getElementById('proxy-hosts-col'),
    () => document.getElementById('list-col'),
    80, 200
  );

  // proxy: right resizer (list ↔ detail) — width persisted in localStorage
  makeResizer('proxy-resizer-right',
    () => document.getElementById('list-col'),
    () => document.getElementById('proxy-detail-col'),
    200, 280,
    'proxy-detail'
  );

  // target: left resizer (hosts ↔ right content)
  makeResizer('target-resizer-left',
    () => document.getElementById('target-hosts-col'),
    () => document.getElementById('target-right-col'),
    80, 200
  );
})();

// ── auto sidebar resize (single fixed-width sidebar + flex:1 content) ──────
// Any element marked `data-rz="<key>"` gets a drag handle injected right after
// it. Dragging adjusts ONLY that sidebar's width; the flex:1 sibling absorbs
// the rest. Width persists to localStorage under 'dast-rz-<key>'. Unlike
// makeResizer (proxy's dual-panel layout, pre-placed handles), this scans the
// DOM and works for the single-sidebar layouts in GraphQL / Extras / Interactions.
(function initSidebarResize() {
  function attach(sidebar) {
    const key = sidebar.getAttribute('data-rz');
    if (!key || sidebar._rzWired) return;
    sidebar._rzWired = true;

    // Minimum width: honour the sidebar's own min-width, floor at 120px.
    const cssMin = parseInt(getComputedStyle(sidebar).minWidth, 10);
    const minWidth = Number.isFinite(cssMin) && cssMin > 0 ? cssMin : 120;

    // Restore persisted width (overrides any %/px width from the style attr).
    const saved = localStorage.getItem('dast-rz-' + key);
    if (saved) {
      sidebar.style.width = saved + 'px';
      sidebar.style.flex = 'none';
    }

    const handle = document.createElement('div');
    handle.className = 'panel-resizer';
    sidebar.insertAdjacentElement('afterend', handle);

    let dragging = false, startX = 0, startW = 0;
    handle.addEventListener('mousedown', e => {
      dragging = true;
      startX = e.clientX;
      startW = sidebar.offsetWidth;
      handle.classList.add('dragging');
      document.body.style.cursor = 'col-resize';
      document.body.style.userSelect = 'none';
      e.preventDefault();
    });
    document.addEventListener('mousemove', e => {
      if (!dragging) return;
      const w = Math.max(minWidth, startW + e.clientX - startX);
      sidebar.style.width = w + 'px';
      sidebar.style.flex = 'none';
    });
    document.addEventListener('mouseup', () => {
      if (!dragging) return;
      dragging = false;
      handle.classList.remove('dragging');
      document.body.style.cursor = '';
      document.body.style.userSelect = '';
      localStorage.setItem('dast-rz-' + key, sidebar.offsetWidth);
    });
  }

  document.querySelectorAll('[data-rz]').forEach(attach);
})();

// ── WebSocket ──────────────────────────────────────────────────────────
let _lastKnownEntryCount = 0;
let _wsHeartbeatTimer = null;
let _wsReconnectDelay = 2000;

// Identity of the proxy process we are talking to. A persisted session id is
// only resumed when it was stamped with this same boot id (see
// reconcileSessionBoot). Shared across the concatenated UI scripts.
let _bootId = null;
let _bootReconcilePromise = null;

// Drop any persisted session id that does NOT belong to the running proxy
// process. localStorage is keyed by origin (127.0.0.1:<port>), so a restart or
// a second project on the same port would otherwise silently resume a stale
// session and overwrite its file with the new run's traffic. A session id is
// only ever stamped with a boot id after an explicit save or load, so a fresh
// launch always starts on a clean untitled session.
async function reconcileSessionBoot() {
  try {
    const r = await fetch('/api/boot-id');
    if (!r.ok) return;
    const d = await r.json();
    _bootId = d.boot_id || null;
    if (_bootId && localStorage.getItem('dast-session-boot') !== _bootId) {
      localStorage.removeItem('dast-session-id');
      localStorage.removeItem('dast-session-name');
      localStorage.removeItem('dast-session-boot');
    }
  } catch (_) {}
}

async function loadAllEntries() {
  try {
    const r = await fetch('/api/entries');
    if (!r.ok) return;
    const list = await r.json();
    if (!list.length) return;
    let added = 0;
    list.forEach(e => {
      if (entries[e.id]) {
        e._seq = entries[e.id]._seq;
        entries[e.id] = e;
      } else {
        seq++;
        e._seq = seq;
        entries[e.id] = e;
        order.push(e.id);
        added++;
      }
      updateHostIndex(e, false);
    });
    _lastKnownEntryCount = list.length;
    if (added > 0) {
      rebuildTable();
      rebuildHosts();
      rebuildSitemap();
      updateStats();
    }

    // Only restore a session that belongs to the running proxy process.
    try { await (_bootReconcilePromise || Promise.resolve()); } catch (_) {}
    const savedId   = localStorage.getItem('dast-session-id');
    const savedName = localStorage.getItem('dast-session-name');
    if (savedId && !_currentSessionId) {
      _currentSessionId = savedId;
      _showAutoSaveLabel(true);
      _maybeStartAutoSave();
      if (savedName) {
        const nameEl = document.getElementById('session-name');
        if (nameEl && nameEl.value === 'Untitled session') nameEl.value = savedName;
      }
    }
  } catch(_) {}
}

function connect() {
  const ws = new WebSocket(`ws://${location.host}/ws`);

  // Client-side heartbeat — send a ping every 25s to keep the connection alive
  // through proxies, firewalls, and browser idle throttling.
  function _startHeartbeat() {
    _stopHeartbeat();
    _wsHeartbeatTimer = setInterval(() => {
      if (ws.readyState === WebSocket.OPEN) {
        try { ws.send('ping'); } catch(_) {}
      }
    }, 25000);
  }
  function _stopHeartbeat() {
    if (_wsHeartbeatTimer) { clearInterval(_wsHeartbeatTimer); _wsHeartbeatTimer = null; }
  }

  ws.onopen = () => {
    dot(true);
    _wsReconnectDelay = 2000;  // reset backoff on successful connect
    _startHeartbeat();
    loadAiStatus();
    startMcpStatusPolling();
    loadAppVersion();
    loadMode();
    interceptLoadStatus();
    // Eager plugin fetch so plugin-gated tabs (e.g. GraphQL) hide/show
    // correctly even before the user ever opens the Plugins tab.
    loadPlugins();
    // Resolve the proxy's boot id before restoring any persisted session, so a
    // stale session from another run/project is never silently resumed.
    _bootReconcilePromise = reconcileSessionBoot();
    // Always reload entries on reconnect — we may have missed updates while disconnected
    loadAllEntries();
  };

  ws.onclose = () => {
    dot(false);
    _stopHeartbeat();
    // Exponential backoff: 2s → 4s → 8s → cap at 30s
    setTimeout(connect, _wsReconnectDelay);
    _wsReconnectDelay = Math.min(_wsReconnectDelay * 2, 30000);
  };

  ws.onerror = () => {
    // onerror is always followed by onclose — let onclose handle reconnect
    dot(false);
    _stopHeartbeat();
  };
  ws.onmessage = e => {
    // "pong" is a keepalive reply — no processing needed
    if (e.data === 'pong') return;
    const msg = JSON.parse(e.data);
    // Server-side keepalive ping — ignore
    if (msg.type === 'keepalive') return;
    if (msg.type === 'intercept_status') {
      _interceptEnabled = msg.enabled;
      if (msg.intercept_response !== undefined) _interceptRespEnabled = msg.intercept_response;
      _interceptUpdateBtn();
      return;
    }
    if (msg.type === 'intercept_queue') {
      _interceptQueue = msg.queue || [];
      _interceptRenderQueue();
      _interceptUpdateBadge(msg.queue_size || 0);
      // Auto-select first item if none selected
      if (!_interceptSelId && _interceptQueue.length > 0) {
        _interceptSelectReq(_interceptQueue[0].id);
      }
      // Auto-switch to intercept tab when a request arrives and intercept is on
      if (_interceptEnabled && msg.queue_size > 0) {
        const proxyOpen = document.getElementById('panel-proxy')?.classList.contains('on');
        const interceptOpen = document.getElementById('proxy-intercept')?.style.display === 'flex';
        if (proxyOpen && !interceptOpen) switchProxySub('intercept');
      }
      return;
    }
    if (msg.type === 'interaction') {
      _interactionsOnWsEvent(msg);
      return;
    }
    const entry = msg;
    const prev  = entries[entry.id];
    const isNew = !prev;
    if (!isNew) entry._seq = prev._seq; // preserve sequence number on update
    entries[entry.id] = entry;
    if (isNew) { seq++; entry._seq = seq; order.unshift(entry.id); }
    updateHostIndex(entry, isNew);
    renderRow(entry, isNew);
    if (isNew && sortCol) rebuildTbody();
    renderHostItem(entry.host);
    updateStats();
    if (selId   === entry.id)   refreshDetail(entry.id);
    if (selSmId === entry.id)   refreshSmDetail(entry.id);
    if (selSmHost === entry.host) renderSmContents(entry.host);
    // In AI mode: when a passive or pattern finding arrives on an unscanned entry, queue for active scan
    if (_aiMode && !entry.queued_for_scan && !entry.scan_result && entry.source !== 'out-of-scope') {
      const _vbyHas = (f, ...vals) => { const v = f.validated_by; return Array.isArray(v) ? vals.some(x => v.includes(x)) : vals.includes(v); };
      const hasNewUnvalidated = (entry.findings || []).some(f =>
        _vbyHas(f, 'passive', 'pattern') &&
        !f.confirmed &&
        !(prev?.findings || []).some(pf => pf.title === f.title && pf.attack_type === f.attack_type)
      );
      if (hasNewUnvalidated) {
        fetch('/api/manual/send-to-ai', {
          method: 'POST',
          headers: {'content-type': 'application/json'},
          body: JSON.stringify({ entry_id: entry.id, note: 'auto-queued: unvalidated finding needs active confirmation' }),
        }).catch(() => {});
      }
    }
    // Notify when a manually-queued (Send to AI) scan finishes. Without prev the entry is
    // being loaded with the page, and its scan finished long ago.
    if (entry.ai_queued && entry.scan_result && prev && !prev.scan_result) {
      const method = entry.method || '';
      const path   = (entry.path || entry.url || '').slice(0, 60);
      if (entry.scan_result === 'vulnerable') {
        const n = (entry.findings || []).length;
        showToast(`AI scan: ${n} finding${n !== 1 ? 's' : ''} — ${method} ${path}`, false);
      } else if (entry.scan_result === 'safe') {
        const left = Object.keys(entry.scan_outcome?.not_tested || {}).length;
        showToast(`AI scan: no findings${left ? `, ${left} class${left !== 1 ? 'es' : ''} not tested` : ''} — ${method} ${path}`, false);
      }
    }
  };
}
function dot(on) {
  document.getElementById('ws-dot').className = 'status-dot ' + (on ? 'ok' : 'bad');
  document.getElementById('ws-lbl').textContent = on ? 'connected' : 'disconnected';
  updateConnection({ live: !!on });
}

// Path shown in the history table: path + query string when one exists.
// Prefer an explicit e.query field; otherwise parse it from e.url (substring
// after the first '?'). Falls back to the path parsed from e.url when e.path
// is empty. Never throws.
function pathWithQuery(e) {
  if (!e) return '';
  let path = e.path || '';
  let query = e.query || '';
  try {
    if (!query && e.url) {
      const qi = e.url.indexOf('?');
      if (qi !== -1) query = e.url.slice(qi + 1);
    }
    if (!path && e.url) {
      const noFrag = e.url.split('#')[0];
      const qi = noFrag.indexOf('?');
      const beforeQuery = qi !== -1 ? noFrag.slice(0, qi) : noFrag;
      const schemeEnd = beforeQuery.indexOf('://');
      if (schemeEnd !== -1) {
        const afterScheme = beforeQuery.slice(schemeEnd + 3);
        const slash = afterScheme.indexOf('/');
        path = slash !== -1 ? afterScheme.slice(slash) : '/';
      } else {
        path = beforeQuery;
      }
    }
  } catch (_) { /* fall through to best-effort values */ }
  return query ? path + '?' + query : path;
}

// ── column sort ────────────────────────────────────────────────────────
const _SORT_KEY = {
  seq:    e => e._seq ?? 0,
  method: e => e.method || '',
  status: e => e.status || 0,
  host:   e => e.host || '',
  path:   e => pathWithQuery(e),
  ms:     e => e.duration_ms ?? 0,
};

function setSort(col) {
  if (sortCol === col) {
    if (sortDir === 'asc') {
      sortDir = 'desc';
    } else {
      // third click resets to no sort (newest first)
      sortCol = null;
      sortDir = 'desc';
      updateSortHeaders();
      rebuildTbody();
      return;
    }
  } else {
    sortCol = col;
    sortDir = 'asc'; // first click always asc (1→N, a→z, 0→999)
  }
  updateSortHeaders();
  rebuildTbody();
}

function updateSortHeaders() {
  ['seq','method','status','host','path','ms'].forEach(c => {
    const th = document.getElementById('th-' + c);
    if (!th) return;
    th.classList.toggle('sort-on', sortCol === c);
    const existing = th.querySelector('.sort-arrow');
    if (existing) existing.remove();
    if (sortCol === c) {
      const arrow = document.createElement('span');
      arrow.className = 'sort-arrow';
      arrow.textContent = sortDir === 'asc' ? '▲' : '▼';
      th.appendChild(arrow);
    }
  });
}

function getSortedOrder() {
  // order[0] = newest (unshift on arrival). Default: newest first = order as-is.
  if (!sortCol) return [...order];
  const fn = _SORT_KEY[sortCol];
  return [...order].sort((a, b) => {
    const va = fn(entries[a] || {});
    const vb = fn(entries[b] || {});
    if (va < vb) return sortDir === 'asc' ? -1 : 1;
    if (va > vb) return sortDir === 'asc' ? 1 : -1;
    return 0;
  });
}

function rebuildTbody() {
  const tbody = document.getElementById('tbody');
  const sorted = getSortedOrder();
  // Reorder existing rows without re-rendering (preserves event listeners)
  for (const id of sorted) {
    const tr = document.getElementById('row-' + id);
    if (tr) tbody.appendChild(tr); // appendChild moves existing nodes
  }
  applyFilter();
}

function rebuildTable() {
  // Full re-render after bulk load (session import/load).
  // order[0] = newest. Assign seq so #1 = oldest, #N = newest.
  seq = order.length;
  order.forEach((id, i) => { if (entries[id]) entries[id]._seq = order.length - i; });
  document.getElementById('tbody').innerHTML = '';
  Object.keys(hosts).forEach(k => delete hosts[k]);
  document.getElementById('hosts-list').innerHTML =
    '<div class="host-all on" id="host-all" onclick="selectHost(null)">All hosts</div>';
  // Iterate oldest-first so prepend() produces newest-at-top when sortCol is null.
  for (const id of [...order].reverse()) {
    const e = entries[id];
    if (!e) continue;
    updateHostIndex(e, true);
    renderRow(e, true);
    renderHostItem(e.host);
  }
  if (sortCol) rebuildTbody(); // reorder by active sort column
  applyFilter();
  updateStats();
}

function rebuildHosts() { /* host sidebar already rebuilt inside rebuildTable */ }
function rebuildSitemap() { /* sitemap is rebuilt lazily when the tab opens */ }

// ── host index ─────────────────────────────────────────────────────────
function updateHostIndex(entry, isNew) {
  if (!hosts[entry.host]) hosts[entry.host] = { ids: [], vulnCount: 0 };
  const h = hosts[entry.host];
  if (isNew) h.ids.push(entry.id);
  h.vulnCount = h.ids.filter(id => entries[id]?.scan_result === 'vulnerable').length;
  // Track if this host is exclusively OOS
  h.allOos = h.ids.every(id => entries[id]?.source === 'out-of-scope');
}

// ── proxy hosts sidebar ────────────────────────────────────────────────
function renderHostItem(host) {
  const h = hosts[host];
  let el = document.getElementById('hi-' + CSS.escape(host));
  if (!el) {
    el = document.createElement('div');
    el.className = 'host-item';
    el.id = 'hi-' + CSS.escape(host);
    el.onclick = () => selectHost(host);
    document.getElementById('hosts-list').appendChild(el);
  }
  el.className = 'host-item' + (selHost === host ? ' on' : '');
  // Show host only if it has at least one entry that would be visible given current filter
  // Default to false (hide OOS) if checkbox not yet in DOM
  const oosOn = document.getElementById('chk-src-oos')?.checked ?? false;
  // A host is visible only if it has at least one real (non-imported, non-OOS) entry,
  // or OOS is toggled on. Hosts that only exist because of import-findings synthetic
  // entries are hidden — they don't represent real observed traffic.
  const hasRealEntry = h.ids.some(id => {
    const e = entries[id];
    if (!e) return false;
    if (e.source === 'out-of-scope') return oosOn;
    if (e.source === 'imported') return false;
    return true;
  });
  el.style.display = hasRealEntry ? '' : 'none';
  const visibleIds = h.ids.filter(id => {
    const e = entries[id];
    if (!e) return false;
    if (e.source === 'out-of-scope') return oosOn;
    if (e.source === 'imported') return false;
    return true;
  });
  const crawlerIds = visibleIds.filter(id => entries[id]?.source === 'crawler');
  const crawlBadge = crawlerIds.length ? `<span class="host-cnt" style="color:var(--blue)" title="Found by the crawler">${crawlerIds.length} crawled</span>` : '';
  el.innerHTML = `<div class="host-name" title="${esc(host)}">${esc(host)}</div>
    <div class="host-meta">
      <span class="host-cnt">${visibleIds.length} req</span>
      ${crawlBadge}
    </div>
    <div class="host-actions" style="display:none;gap:4px;margin-top:3px">
      <button class="tbtn" style="font-size:var(--fs-xs);padding:1px 6px"
        onclick="event.stopPropagation();crawlHost(${jsArg(host)})">Crawl</button>
      <button class="tbtn" style="font-size:var(--fs-xs);padding:1px 6px"
        onclick="event.stopPropagation();scanHost(${jsArg(host)})">Scan all</button>
    </div>`;
  el.onmouseenter = () => el.querySelector('.host-actions').style.display = 'flex';
  el.onmouseleave = () => el.querySelector('.host-actions').style.display = 'none';
}

function selectHost(host) {
  selHost = host;
  document.getElementById('list-col').classList.toggle('one-host', host !== null);  // its column would repeat one name
  document.getElementById('host-all').className = 'host-all' + (host === null ? ' on' : '');
  Object.keys(hosts).forEach(h => {
    const el = document.getElementById('hi-' + CSS.escape(h));
    if (el) el.className = 'host-item' + (h === host ? ' on' : '');
  });
  applyFilter();
}

// ── proxy request table ────────────────────────────────────────────────
const _SRC_TAG = Object.assign(Object.create(null), {
  proxy:          '<span class="src-tag src-proxy"    title="Manual browser via proxy">proxy</span>',
  browse:         '<span class="src-tag src-browse"   title="Headless browse session">browse</span>',
  crawler:        '<span class="src-tag src-crawler"  title="SPA crawler">crawl</span>',
  agent:          '<span class="src-tag src-agent"    title="AI agent probe (LLM-driven)">agent</span>',
  scan:           '<span class="src-tag src-scan"     title="Deterministic scan probe (code-driven)">scan</span>',
  copilot:        '<span class="src-tag src-copilot"  title="Autonomous copilot request">copilot</span>',
  imported:       '<span class="src-tag src-imported" title="Imported finding replay">import</span>',
  replay:         '<span class="src-tag src-proxy"    title="Operator replay through the proxy (mini-Repeater)">replay</span>',
  discovery:      '<span class="src-tag src-scan"     title="Content discovery (forced browsing)">disc</span>',
  'param-mining': '<span class="src-tag src-scan"     title="Hidden parameter mining">params</span>',
  'probe-diff':   '<span class="src-tag src-scan"     title="Probe-diff pair (break vs repaired input)">diff</span>',
  'out-of-scope': '<span class="src-tag src-oos"      title="Outside configured scope">oos</span>',
});

// History source filter: labels without a checkbox of their own follow the
// closest one, and any other label follows "proxy" (as its tag does), so an
// entry is never hidden just because its tool has no checkbox.
const _SRC_FILTER_GROUP = Object.assign(Object.create(null), {
  imported: 'proxy', replay: 'proxy',
  discovery: 'scan', 'param-mining': 'scan', 'probe-diff': 'scan',
});

// Entry fields can come from an imported session file (untrusted JSON), so the
// status class and the duration are derived from real numbers only; the cell
// text itself always goes through esc().
function _entryStatusClass(status) {
  const n = Number(status);
  return Number.isInteger(n) && n > 0 ? 's' + String(n)[0] : '';
}

function _entryMs(e) {
  return typeof e.duration_ms === 'number' && Number.isFinite(e.duration_ms) ? e.duration_ms : null;
}

function renderRow(entry, isNew) {
  let tr = document.getElementById('row-' + entry.id);
  const sc  = _entryStatusClass(entry.status);
  const ms  = _entryMs(entry);
  const probePayload = entry.probe_payload == null ? '' : String(entry.probe_payload);
  const rc  = entry.scan_result === 'vulnerable' ? 'r-v'
            : entry.scan_result === 'safe'       ? 'r-s'
            : entry.queued_for_scan              ? 'r-q'
            : entry.source === 'crawler'         ? 'r-c'
            : entry.source === 'out-of-scope'    ? 'r-oos' : '';
  // Dual-label an out-of-scope entry with the tool that originated it (origin), so a
  // copilot/agent request to an out-of-scope host reads as "oos · copilot" instead of
  // looking like stray proxy traffic. Scope tag (source) is unchanged.
  let srcTag = _SRC_TAG[entry.source] || _SRC_TAG.proxy;
  if (entry.source === 'out-of-scope' && entry.origin && entry.origin !== 'out-of-scope') {
    const originTag = _SRC_TAG[entry.origin]
      || `<span class="src-tag" title="Originating tool">${esc(entry.origin)}</span>`;
    srcTag = srcTag + ' ' + originTag;
  }
  const scanBdg = entry.queued_for_scan && !entry.scan_result ? '<span class="sbdg q">queued</span>' : '';
  // Probe legend: a scanner request injects a test value to observe how the
  // endpoint reacts. Detection is based on the RESPONSE (reflected value,
  // redirect Location, error signature, timing), never on the probe reaching a
  // real destination — reserved test hosts like *.invalid never resolve, so
  // nothing is actually visited. This tooltip stops probe rows (e.g. a
  // redirect_url=//dast-redirect-canary.invalid open-redirect probe) from
  // looking like the tool trying to fetch a nonsense URL.
  const _isProbe = (entry.source === 'agent' || entry.source === 'scan') && !!entry.probe_payload;
  const _probeTip = 'Security probe: this value was injected to test how the endpoint reacts. '
    + 'Detection is based on the server\'s RESPONSE, not on reaching this address. '
    + 'Reserved test hosts (.invalid) never resolve, so nothing is actually visited.';
  const probeBdg = _isProbe
    ? `<span class="sbdg" style="background:var(--info-bg);color:var(--info-fg);margin-right:4px" title="${esc(_probeTip)}">probe</span>`
    : '';
  const bodyCell = entry.body_preview
    ? `<span title="${esc(entry.body_preview)}">${esc(entry.body_preview.slice(0,80))}${entry.body_preview.length > 80 ? '…' : ''}</span>`
    : '';
  if (isNew) {
    _scheduleHistoryResearch();  // pick up header/body matches in new traffic
    tr = document.createElement('tr');
    tr.id = 'row-' + entry.id;
    tr.onclick = () => selectRow(entry.id);
    const tbody = document.getElementById('tbody');
    if (sortCol) {
      tbody.appendChild(tr); // rebuildTbody will reorder
    } else {
      tbody.prepend(tr);     // no sort: newest at top
    }
  }
  tr.className = rc + (selId === entry.id ? ' on' : '');
  tr.innerHTML = `
    <td class="c0"><input type="checkbox" class="rchk" data-id="${esc(entry.id)}"
      onclick="event.stopPropagation();updateSelBtn()"></td>
    <td class="c1">${esc(entry._seq ?? '')}</td>
    <td class="csrc">${srcTag}</td>
    <td class="cm ${esc(entry.method)}">${esc(entry.method)}</td>
    <td class="cs ${sc}">${esc(entry.status || '')}</td>
    <td class="ch" title="${esc(entry.host)}">${esc(entry.host)}</td>
    <td class="cp" title="${esc(pathWithQuery(entry))}">${esc(pathWithQuery(entry))}${scanBdg}</td>
    <td class="cb">${bodyCell}</td>
    <td class="cpl">${entry.ai_queued ? '<span class="sbdg" style="background:var(--warn-bg);color:var(--warn-fg);margin-right:4px" title="Manually queued for AI scan">AI</span>' : ''}${probeBdg}${probePayload ? `<span title="${esc(_isProbe ? _probeTip : probePayload)}">${esc(probePayload.slice(0,40))}${probePayload.length > 40 ? '…' : ''}</span>` : ''}</td>
    <td class="cz" style="${ms > 2000 ? 'color:var(--red)' : ms > 500 ? 'color:var(--yellow)' : ''}">${ms != null ? ms.toFixed(0) : ''}</td>`;
  applyColOrderToRow(tr);  // keep cell order in sync with the (persisted) header order
  applyFilterRow(tr, entry);
  _scheduleHistoryEmpty();
  if (selId === entry.id) tr.classList.add('on');
}

// ── filter ─────────────────────────────────────────────────────────────
function toggleOos() {
  const hiddenChk = document.getElementById('chk-src-oos');
  const labelChk  = document.getElementById('chk-oos-label');
  // Sync both checkboxes
  const newState = labelChk ? labelChk.checked : !hiddenChk.checked;
  hiddenChk.checked = newState;
  if (labelChk) labelChk.checked = newState;
  applyFilter();
  _renderOosHosts();
}

function _renderOosHosts() {
  // Re-render all host items so visibility reflects current OOS checkbox state
  Object.keys(hosts).forEach(host => renderHostItem(host));
}

function applyFilter() {
  document.querySelectorAll('#tbody tr').forEach(tr => {
    const id = tr.id.replace('row-', '');
    if (entries[id]) applyFilterRow(tr, entries[id]);
  });
  const changed = _historyFilterBoxes().filter(box => box.checked !== box.defaultChecked).length;
  document.getElementById('history-filters-btn').textContent = changed ? `Filters (${changed}) ▾` : 'Filters ▾';
  _scheduleHistoryEmpty();
}

function _historyFilterBoxes() {
  return [...document.querySelectorAll('#history-filters .menu-check input')];
}

function resetHistoryFilters() {
  _historyFilterBoxes().forEach(box => { box.checked = box.defaultChecked; });
  toggleOos();
}

function clearHistoryFilters() {
  document.getElementById('filter').value = '';
  document.getElementById('chk-vuln').checked = false;
  selectHost(null);
  resetHistoryFilters();
  runHistorySearch();
}

// Says why the table is empty: nothing captured yet, or everything filtered out.
let _historyEmptyTimer = null;
function _scheduleHistoryEmpty() {
  _historyEmptyTimer ??= setTimeout(() => {
    _historyEmptyTimer = null;
    const rows = document.getElementById('tbody').children;
    const el = document.getElementById('history-empty');
    el.hidden = [...rows].some(tr => tr.style.display !== 'none');
    if (el.hidden) return;
    el.innerHTML = rows.length
      ? '<b>No request matches</b><p>The search or the filters hide all of them.</p><button class="tbtn" onclick="clearHistoryFilters()">Clear filters</button>'
      : '<b>No traffic yet</b><p>Browse the target through the proxy, or let Frieren open it for you.</p>'
        + `<button class="tbtn pri" onclick="navigate('discover','browse')">Open Browse</button> `
        + `<button class="tbtn" onclick="navigate('settings','setup')">Proxy setup</button>`;
  }, 80);
}
// ── global history search ──────────────────────────────────────────────
// The table only holds a body preview, so the search runs server-side over
// full headers and bodies and returns matching IDs. Until the reply lands (and
// for rows that arrive after it) rows fall back to a local URL/preview match.
let _historySearchIds   = null;  // Set of matching entry IDs, null = no server result
let _historySearchTimer = null;
let _historySearchSeq   = 0;

function onHistorySearchInput() {
  clearTimeout(_historySearchTimer);
  _historySearchTimer = setTimeout(runHistorySearch, 250);
  applyFilter();
}

// Throttled (not debounced): steady scan traffic must not postpone it forever.
let _historyResearchTimer = null;
function _scheduleHistoryResearch() {
  if (_historyResearchTimer || !document.getElementById('filter').value.trim()) return;
  _historyResearchTimer = setTimeout(() => {
    _historyResearchTimer = null;
    runHistorySearch();
  }, 1500);
}

async function runHistorySearch() {
  const query   = document.getElementById('filter').value.trim();
  const countEl = document.getElementById('filter-count');
  const requestSeq = ++_historySearchSeq;
  if (!query) {
    _historySearchIds = null;
    if (countEl) countEl.textContent = '';
    applyFilter();
    return;
  }
  try {
    const r = await fetch('/api/history/search?q=' + encodeURIComponent(query));
    const data = await r.json();
    if (requestSeq !== _historySearchSeq) return;  // a newer search superseded this one
    _historySearchIds = new Set(data.ids || []);
    if (countEl) countEl.textContent = `${_historySearchIds.size} match${_historySearchIds.size === 1 ? '' : 'es'}`;
  } catch (err) {
    console.warn('history search failed', err);
    _historySearchIds = null;
    if (countEl) countEl.textContent = '';
  }
  applyFilter();
}

// ── durable archive search: every past run, not just this process ──
function openArchiveSearch() {
  const m = document.getElementById('archive-search-modal');
  if (!m) return;
  m.style.display = 'flex';
  const q = document.getElementById('archive-q');
  if (q && !q.value) q.value = document.getElementById('filter').value.trim();
  runArchiveSearch();
}

function closeArchiveSearch() {
  const m = document.getElementById('archive-search-modal');
  if (m) m.style.display = 'none';
}

async function runArchiveSearch() {
  const q = (document.getElementById('archive-q')?.value || '').trim();
  const list = document.getElementById('archive-results');
  const stats = document.getElementById('archive-stats');
  if (!list) return;
  list.innerHTML = '<div style="padding:8px;color:var(--txt2)">Searching…</div>';
  try {
    const r = await fetch('/api/history/archive/search?limit=300&q=' + encodeURIComponent(q));
    const data = await r.json();
    if (!r.ok) { list.innerHTML = `<div style="padding:8px;color:var(--txt2)">${esc(data.error || 'archive unavailable')}</div>`; return; }
    const st = data.stats || {};
    if (stats) stats.textContent = `${data.results.length} hit(s) · dropped ${st.dropped || 0}`;
    list.innerHTML = data.results.map(h => `<div class="archive-hit" data-id="${esc(h.archive_id)}"
        style="padding:3px 8px;cursor:pointer;border-bottom:1px solid var(--bdr);font-family:monospace"
        onclick="showArchiveEntry(${Number(h.archive_id)})">
        <span style="color:var(--txt3)">${esc(h.run_id)}</span>
        <b>${esc(h.method)}</b> ${esc(h.status ?? '')} ${esc(h.url)}</div>`).join('')
      || '<div style="padding:8px;color:var(--txt2)">No matches.</div>';
  } catch (err) {
    list.innerHTML = `<div style="padding:8px;color:var(--red)">${esc(String(err))}</div>`;
  }
}

async function showArchiveEntry(id) {
  const pre = document.getElementById('archive-detail');
  if (!pre) return;
  const r = await fetch('/api/history/archive/' + id);
  const e = await r.json();
  if (!r.ok) { pre.textContent = e.error || 'not found'; return; }
  const hdrs = h => Object.entries(h || {}).map(([k, v]) => `${k}: ${v}`).join('\n');
  pre.textContent = `${e.method} ${e.url}\n${hdrs(e.request_headers)}\n\n${e.request_body || ''}`
    + `\n\n──── ${e.status} (${e.run_id}) ────\n${hdrs(e.response_headers)}\n\n${e.response_body || ''}`;
}

function _matchesHistorySearch(e, q) {
  if (!q) return true;
  if (_historySearchIds && _historySearchIds.has(e.id)) return true;
  return (e.url || '').toLowerCase().includes(q)
      || (e.body_preview || '').toLowerCase().includes(q)
      || (e.probe_payload || '').toLowerCase().includes(q);
}

function applyFilterRow(tr, e) {
  const q       = document.getElementById('filter').value.trim().toLowerCase();
  const hConn   = document.getElementById('chk-conn').checked;
  const hVuln   = document.getElementById('chk-vuln').checked;
  const showProxy   = document.getElementById('chk-src-proxy').checked;
  const showBrowse  = document.getElementById('chk-src-browse').checked;
  const showCrawler = document.getElementById('chk-src-crawler').checked;
  const showAgent   = document.getElementById('chk-src-agent').checked;
  const showScan    = document.getElementById('chk-src-scan').checked;
  const showCopilot = document.getElementById('chk-src-copilot')?.checked ?? true;
  const showOos     = document.getElementById('chk-src-oos').checked;
  const src = e.source || 'proxy';
  const group = _SRC_FILTER_GROUP[src] || src;
  const srcOk = group === 'browse'       ? showBrowse
              : group === 'crawler'      ? showCrawler
              : group === 'agent'        ? showAgent
              : group === 'scan'         ? showScan
              : group === 'copilot'      ? showCopilot
              : group === 'out-of-scope' ? showOos
              : showProxy;
  const show = srcOk
             && _matchesHistorySearch(e, q)
             && (selHost === null || e.host === selHost)
             && !(hConn && e.method === 'CONNECT')
             && !(hVuln && e.scan_result !== 'vulnerable');
  tr.style.display = show ? '' : 'none';
}

// ── proxy row selection ────────────────────────────────────────────────
function selectRow(id) {
  if (selId) document.getElementById('row-' + selId)?.classList.remove('on');
  selId = id;
  document.getElementById('row-' + id)?.classList.add('on');
  document.getElementById('empty-msg')?.remove();
  refreshDetail(id);
}

async function refreshDetail(id) {
  const r = await fetch('/api/entry/' + id);
  const data = await r.json();
  // A 404 means the row is stale — e.g. the backend was restarted and this
  // entry no longer exists. Say so instead of rendering a misleading "pending".
  if (!r.ok || (data && data.error)) {
    detail = null;
    const body = document.getElementById('dbody');
    if (body) body.innerHTML = '<div class="dp-none" style="padding:16px">'
      + 'This request is no longer in history (the proxy may have been restarted or history cleared). '
      + 'Reload the dashboard to resync.</div>';
    return;
  }
  detail = data;
  _paneViewMode.gql  = false;  // req/resp Pretty|Raw stay sticky across selections
  renderDetail();
}

// Findings live in the Findings view; the detail pane only shows a badge
// that links there (see 61-detail-pane.js).
function renderDetail() {
  if (!detail) return;
  document.getElementById('dbody').innerHTML = buildRRHtml(detail);
}

// ── target site map ────────────────────────────────────────────────────
function renderSmHostList() {
  const list = document.getElementById('sm-hosts-list');
  const showOos = document.getElementById('sm-chk-oos')?.checked ?? false;
  list.innerHTML = '';
  for (const host of Object.keys(hosts).sort()) {
    const h = hosts[host];
    // Filter OOS-only hosts unless checkbox is on
    const visibleIds = h.ids.filter(id => {
      const e = entries[id];
      if (!e) return false;
      return e.source !== 'out-of-scope' || showOos;
    });
    if (!visibleIds.length) continue;
    const el = document.createElement('div');
    el.className = 'host-item' + (selSmHost === host ? ' on' : '');
    el.id = 'smh-' + CSS.escape(host);
    el.onclick = () => selectSmHost(host);
    const crawlerCnt = visibleIds.filter(id => entries[id]?.source === 'crawler').length;
    el.innerHTML = `<div class="host-name" title="${esc(host)}">${esc(host)}</div>
      <div class="host-meta">
        <span class="host-cnt">${visibleIds.length} req</span>
        ${crawlerCnt ? `<span class="host-cnt" style="color:var(--blue)" title="Found by the crawler">${crawlerCnt} crawled</span>` : ''}
      </div>
      <div class="host-actions" style="display:none;gap:4px;margin-top:3px">
        <button class="tbtn" style="font-size:var(--fs-xs);padding:1px 6px"
          onclick="event.stopPropagation();crawlHost(${jsArg(host)})">Crawl</button>
        <button class="tbtn" style="font-size:var(--fs-xs);padding:1px 6px"
          onclick="event.stopPropagation();scanHost(${jsArg(host)})">Scan all</button>
      </div>`;
    el.onmouseenter = () => el.querySelector('.host-actions').style.display = 'flex';
    el.onmouseleave = () => el.querySelector('.host-actions').style.display = 'none';
    list.appendChild(el);
  }
  if (!list.firstElementChild) {
    list.innerHTML = '<div class="host-none">No hosts yet</div>';
  } else if (!selSmHost) {
    list.firstElementChild.click();  // open on something instead of an empty table
  }
}

function selectSmHost(host) {
  selSmHost = host;
  document.querySelectorAll('[id^="smh-"]').forEach(el => {
    el.className = 'host-item' + (el.id === 'smh-' + CSS.escape(host) ? ' on' : '');
  });
  renderSmContents(host);
}

function renderSmContents(host) {
  const tbody = document.getElementById('sm-tbody');
  const h = hosts[host];
  if (!h) return;
  const showOos = document.getElementById('sm-chk-oos')?.checked ?? false;
  // Remove rows that don't belong to this host, then rebuild
  const existing = new Set([...tbody.querySelectorAll('tr')].map(r => r.id.replace('smrow-', '')));
  const current  = new Set(h.ids.filter(id => showOos || entries[id]?.source !== 'out-of-scope'));
  for (const id of existing) {
    if (!current.has(id)) {
      document.getElementById('smrow-' + id)?.remove();
    }
  }
  // add new rows
  for (const id of h.ids) {
    const e = entries[id];
    if (!e) continue;
    if (!showOos && e.source === 'out-of-scope') continue;
    const sc = _entryStatusClass(e.status);
    const ms = _entryMs(e);
    let tr = document.getElementById('smrow-' + id);
    if (!tr) {
      tr = document.createElement('tr');
      tr.id = 'smrow-' + id;
      tr.onclick = () => selectSmRow(id);
      tbody.appendChild(tr);
    }
    tr.className = selSmId === id ? 'on' : '';
    tr.innerHTML = `
      <td class="cm ${esc(e.method)}">${esc(e.method)}</td>
      <td title="${esc(e.path)}">${esc(e.path)}</td>
      <td class="cs ${sc}">${esc(e.status || '')}</td>
      <td class="cz">${ms != null ? ms.toFixed(0) : ''}</td>`;
  }
  // Reorder the DOM rows (appendChild moves existing nodes, so listeners and
  // selection state are preserved). With no active sort we fall back to the
  // host's insertion order, matching the HTTP-history table's "sort off" state.
  const rows = [...tbody.querySelectorAll('tr')];
  if (smSortCol) {
    rows.sort((ra, rb) => {
      const va = _smSortValue(entries[ra.id.replace('smrow-', '')], smSortCol);
      const vb = _smSortValue(entries[rb.id.replace('smrow-', '')], smSortCol);
      if (va < vb) return smSortDir === 'asc' ? -1 : 1;
      if (va > vb) return smSortDir === 'asc' ? 1 : -1;
      return 0;
    });
  } else {
    const seq = new Map(h.ids.map((id, i) => [id, i]));
    rows.sort((ra, rb) =>
      (seq.get(ra.id.replace('smrow-', '')) ?? 0) - (seq.get(rb.id.replace('smrow-', '')) ?? 0));
  }
  rows.forEach(r => tbody.appendChild(r));
}

function _smSortValue(e, col) {
  if (!e) return col === 'status' || col === 'ms' ? -1 : '';
  switch (col) {
    case 'method': return (e.method || '').toLowerCase();
    case 'path':   return (e.path || '').toLowerCase();
    case 'status': return e.status || 0;
    case 'ms':     return e.duration_ms != null ? e.duration_ms : -1;
  }
  return '';
}

// Header click: asc -> desc -> off, mirroring the HTTP-history table.
function setSmSort(col) {
  if (smSortCol === col) {
    if (smSortDir === 'asc') { smSortDir = 'desc'; }
    else { smSortCol = null; smSortDir = 'asc'; }
  } else {
    smSortCol = col; smSortDir = 'asc';
  }
  ['method', 'path', 'status', 'ms'].forEach(c => {
    const th = document.getElementById('smth-' + c);
    if (!th) return;
    th.classList.toggle('sort-on', smSortCol === c);
    const existing = th.querySelector('.sort-arrow');
    if (existing) existing.remove();
    if (smSortCol === c) {
      const arrow = document.createElement('span');
      arrow.className = 'sort-arrow';
      arrow.textContent = smSortDir === 'asc' ? '▲' : '▼';
      th.appendChild(arrow);
    }
  });
  if (selSmHost) renderSmContents(selSmHost);
}

function selectSmRow(id) {
  if (selSmId) document.getElementById('smrow-' + selSmId)?.classList.remove('on');
  selSmId = id;
  document.getElementById('smrow-' + id)?.classList.add('on');
  refreshSmDetail(id);
}

async function refreshSmDetail(id) {
  const r = await fetch('/api/entry/' + id);
  smDetail = await r.json();
  renderSmDetail();
}

function renderSmDetail() {
  if (!smDetail) return;
  document.getElementById('sm-detail-body').innerHTML = buildRRHtml(smDetail);
}


// ── HAR export (3-I): download the in-scope history as a HAR 1.2 file ──
function exportHistoryHar() {
  // Plain navigation — the route answers with Content-Disposition attachment.
  window.location.href = '/api/history/export/har';
}


// ── HAR import (4-C) ──────────────────────────────────────────────────────────
async function importHistoryHarFile(input) {
  const file = input && input.files && input.files[0];
  if (!file) return;
  try {
    const text = await file.text();
    // Paged import (4-C): files >2000 entries import in repeated calls using
    // the next_offset the route reports (capped at 50 pages defensively).
    let imported = 0, failed = 0, page = 0, offset = 0, last = null;
    while (page < 50) {
      const r = await fetch('/api/history/import/har?offset=' + offset, {
        method: 'POST', headers: {'content-type': 'application/json'}, body: text,
      });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) { showToast(`HAR import failed: ${d.error || r.status}`, true); return; }
      imported += d.imported || 0;
      failed += d.failed || 0;
      last = d;
      if (d.next_offset == null) break;
      offset = d.next_offset;
      page += 1;
    }
    showToast(`HAR imported: ${imported} entries (${failed} failed)`);
    if (typeof loadAllEntries === 'function') await loadAllEntries();
  } catch (e) {
    showToast('HAR import failed', true);
  } finally {
    input.value = '';
  }
}
