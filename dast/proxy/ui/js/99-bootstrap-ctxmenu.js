// ── Context menu ────────────────────────────────────────────────────────────
// One right-click menu for the whole app. It is built for whatever was clicked:
// selected text, an editable field, a request, a finding, a tool. Shift +
// right-click still opens the browser's own menu.
//
// An element takes part by carrying the id of what it shows:
//   data-entry-id="<id>"      a captured request
//   data-finding-idx="<n>"    with data-entry-id: a finding of that request
//   data-ctx-url="<url>"      only a URL is known
// Labels and values are set with textContent, never as HTML: they can hold data
// from the target.

(function() {
  let _returnFocus = null;

  const menu = () => document.getElementById('ctx-menu');
  const isOpen = () => !!menu()?.classList.contains('visible');

  function hideMenu(restoreFocus) {
    menu()?.classList.remove('visible');
    if (restoreFocus && _returnFocus?.isConnected) _returnFocus.focus();
    _returnFocus = null;
  }

  async function copyText(text, done) {
    try {
      await navigator.clipboard.writeText(text);
      showToast(done || 'Copied');
    } catch (_) {
      showToast('The browser blocked access to the clipboard', true);
    }
  }

  // Single-quote a shell argument, escaping embedded single quotes the
  // POSIX way: close the quote, emit an escaped quote, reopen the quote.
  function _shQuote(s) {
    return `'${String(s ?? '').replace(/'/g, `'\\''`)}'`;
  }

  function _buildCurlCommand(d) {
    const parts = ['curl', '-i', '-s', '-k'];
    const method = (d.method || 'GET').toUpperCase();
    if (method !== 'GET') parts.push('-X', _shQuote(method));
    for (const [k, v] of Object.entries(d.request_headers || {})) {
      if (['content-length', 'transfer-encoding', 'connection'].includes(k.toLowerCase())) continue;
      parts.push('-H', _shQuote(`${k}: ${v}`));
    }
    if (d.request_body) parts.push('--data-raw', _shQuote(d.request_body));
    parts.push(_shQuote(d.url || ''));
    return parts.join(' ');
  }

  async function copyCurl(id) {
    let entry;
    try {
      const r = await fetch('/api/entry/' + encodeURIComponent(id));
      entry = await r.json();
      if (!r.ok || entry.error) throw new Error('not found');
    } catch (_) {
      showToast('This request is no longer in the history', true);
      return;
    }
    copyText(_buildCurlCommand(entry), 'cURL command copied');
  }

  // Replay: re-send the captured request THROUGH the MITM
  // proxy so it is recorded in history (source 'replay') and match&replace
  // applies, then jump to the fresh entry in the history list.
  window._replayEntry = async function(id) {
    if (!id) return;
    showToast('Replaying through proxy…');
    try {
      const r = await fetch('/api/replay/' + id, {
        method: 'POST', headers: {'content-type': 'application/json'}, body: '{}',
      });
      const d = await r.json().catch(() => ({}));
      if (!r.ok || !d.ok) {
        showToast(`Replay failed: ${d.error || r.status}`, true);
        return;
      }
      showToast(`Replayed → ${d.status} (${Math.round(d.duration_ms)} ms)`);
      if (typeof loadAllEntries === 'function') await loadAllEntries();
      if (d.entry_id && typeof selectRow === 'function') selectRow(d.entry_id);
    } catch(_) {
      showToast('Replay failed', true);
    }
  };

  window._formReplayEntry = async function(id) {
    if (!id) return;
    showToast('Replaying form workflow (CSRF + upload)…');
    try {
      const r = await fetch('/api/form-replay/' + encodeURIComponent(id), {
        method: 'POST', headers: {'content-type': 'application/json'}, body: '{}',
      });
      const d = await r.json().catch(() => ({}));
      if (!r.ok || !d.ok) {
        showToast(`Form replay failed: ${d.error || r.status}`, true);
        return;
      }
      const notes = [d.encoding_used || d.encoding];
      if (Array.isArray(d.csrf_refreshed) ? d.csrf_refreshed.length : d.csrf_refreshed) notes.push('CSRF refreshed');
      if (Array.isArray(d.upload_refreshed) ? d.upload_refreshed.length : d.upload_refreshed) notes.push('upload refreshed');
      showToast(`Form workflow → ${d.status} (${notes.filter(Boolean).join(', ')})`);
      if (typeof loadAllEntries === 'function') await loadAllEntries();
      if (d.entry_id && typeof selectRow === 'function') selectRow(d.entry_id);
    } catch (_) {
      showToast('Form workflow replay failed', true);
    }
  };
  // ── What each target offers ───────────────────────────────────────────────

  function requestItems(id) {
    const entry = entries[id];
    const method = String(entry?.method || '').toUpperCase();
    const items = [
      { label: 'Send to Repeater', run: () => repLoadEntry(id) },
      { label: 'Send to Intruder', run: () => itrLoadEntry(id) },
      { label: 'Replay through proxy', run: () => window._replayEntry(id) },
    ];
    if (['POST', 'PUT', 'PATCH'].includes(method)) {
      items.push({ label: 'Replay form workflow (CSRF + upload)', run: () => window._formReplayEntry(id) });
    }
    items.push({ label: 'Scan with AI…', run: () => openSendToAI(id) });
    if (entry) items.push({ label: 'Copy URL', sep: true, run: () => copyText(entry.url, 'URL copied') });
    items.push(
      { label: 'Copy as cURL', sep: !entry, run: () => copyCurl(id) },
      { label: 'Copy Reproduce Link', title: 'A link that repeats this request in a browser, with the cookies of that browser',
        run: () => copyText(`${location.origin}/api/reproduce/${id}`, 'Reproduce link copied') },
    );
    return items;
  }

  function findingItems(entryId, idx) {
    const f = entries[entryId]?.findings?.[idx];
    if (!f) return [];
    const details = [
      f.title, `Severity: ${f.severity || 'info'}`, `URL: ${entries[entryId].url}`,
      f.parameter && `Parameter: ${f.parameter}`, f.payload && `Payload: ${f.payload}`,
      f.evidence && `Evidence: ${f.evidence}`, f.cwe,
    ].filter(Boolean).join('\n');
    const items = [{ label: 'Retest', run: () => retestFinding(entryId, idx) }];
    if (!f.dismissed && !f.confirmed) items.push({ label: 'Validate with AI', run: () => validateFindingWithAI(entryId, idx) });
    items.push(f.dismissed
      ? { label: 'Restore finding', run: () => restoreFinding(entryId, idx) }
      : { label: 'Mark as false positive', run: () => dismissFinding(entryId, idx) });
    items.push({ label: 'Copy details', run: () => copyText(details, 'Finding details copied') });
    return items;
  }

  function repeaterItems() {
    const id = _repActiveId;
    if (!id) return [{ label: 'New Repeater tab', run: () => repNewTab() }];
    const field = name => document.getElementById(`rep-${name}-${id}`)?.value || '';
    const headers = () => Object.fromEntries(field('headers').split('\n')
      .map(line => [line.slice(0, line.indexOf(':')).trim(), line.slice(line.indexOf(':') + 1).trim()])
      .filter(([name]) => name));
    return [
      { label: 'Send request', run: () => _repSendTab(id) },
      { label: 'Send to Intruder', run: () => { itrLoadFromRepeater(); switchMain('intruder'); } },
      { label: 'Copy URL', sep: true, run: () => copyText(field('url'), 'URL copied') },
      { label: 'Copy as cURL', run: () => copyText(_buildCurlCommand({
        method: field('method'), url: field('url'), request_headers: headers(), request_body: field('body'),
      }), 'cURL command copied') },
    ];
  }

  // One side of a comparison that the scanner sent and the history does not have.
  function recordedItems(id, index) {
    const { d, text } = rcSide(id, index);
    const items = text ? [] : [
      { label: 'Send to Repeater', run: () => rcSendToRepeater(id, index) },
      { label: 'Copy URL', sep: true, run: () => copyText(d.url, 'URL copied') },
      { label: 'Copy as cURL', run: () => copyText(_buildCurlCommand(d), 'cURL command copied') },
    ];
    return [...items, { label: 'Copy request and response', run: () => rcCopy(id, index) }];
  }

  function websocketItems(row) {
    const message = _wsMessages.find(m => m.index === Number(row.dataset.wsIndex));
    if (!message) return [];
    const items = [];
    if (message.direction === 'client' && message.opcode === 'text') {
      items.push({ label: 'Edit and replay', run: () => {
        wsSelectMessage(message.index);
        document.getElementById('ws-replay-input').focus();
      } });
    }
    items.push({ label: 'Copy message', run: () => copyText(message.data, 'Message copied') });
    return items;
  }

  function editableItems(field) {
    const secret = field.type === 'password';
    const start = field.selectionStart, end = field.selectionEnd;
    const selected = start !== null && end > start;
    const locked = field.readOnly || field.disabled;
    const back = () => { field.focus(); if (start !== null) field.setSelectionRange(start, end); };
    // execCommand keeps the field's undo history and fires its input event.
    const insert = text => { back(); document.execCommand(text ? 'insertText' : 'delete', false, text); };
    const items = [];
    if (selected && !secret) {
      const text = field.value.slice(start, end);
      if (!locked) items.push({ label: 'Cut', run: async () => { await copyText(text, 'Cut'); insert(''); } });
      items.push({ label: 'Copy', run: () => copyText(text) });
      items.push({ label: 'Send to Decoder', run: () => sendToDecoder(text) });
    }
    if (!locked) items.push({ label: 'Paste', run: async () => {
      let text;
      try { text = await navigator.clipboard.readText(); }
      catch (_) { back(); showToast('The browser blocked access to the clipboard. Use the paste shortcut instead.', true); return; }
      if (text) insert(text);
    } });
    if (field.value) items.push({ label: 'Select all', run: () => { field.focus(); field.select(); } });
    if (field.id === 'itr-body' && selected) items.push({ label: 'Mark as injection point', run: () => { back(); itrMarkSelection(); } });
    return items;
  }

  function sendToDecoder(text) {
    switchMain('extras');
    switchExtrasSub('decoder');
    document.getElementById('dec-input').value = text;
    decoderRun();
  }

  function selectionItems(text) {
    const items = [
      { label: 'Copy', run: () => copyText(text) },
      { label: 'Send to Decoder', run: () => sendToDecoder(text) },
    ];
    const line = text.trim();
    if (line && line.length <= 200 && !line.includes('\n')) {
      items.push({ label: 'Search in history', run: () => {
        switchMain('proxy');
        switchProxySub('history');
        document.getElementById('filter').value = line;
        onHistorySearchInput();
      } });
    }
    return items;
  }

  function navigationItems() {
    return [
      { label: 'Go to Findings', run: () => switchMain('findings') },
      { label: 'Go to HTTP history', run: () => { switchMain('proxy'); switchProxySub('history'); } },
      { label: 'Go to Copilot', run: () => switchMain('copilot') },
      { label: 'Reload', sep: true, run: () => location.reload() },
    ];
  }

  const EDITABLE = 'textarea, input:not([type=checkbox]):not([type=radio]):not([type=button]):not([type=file]):not([type=range])';

  function entryIdAt(target) {
    const tagged = target.closest('[data-entry-id]');
    if (tagged?.dataset.entryId) return tagged.dataset.entryId;
    const row = target.closest('tr[id^="row-"], tr[id^="smrow-"]');
    if (row) return row.id.replace(/^(row|smrow)-/, '');
    if (target.closest('#dbody')) return selId;
    if (target.closest('#sm-detail-body')) {
      return document.querySelector('#sm-tbody tr.on')?.id.replace('smrow-', '') || null;
    }
    return null;
  }

  // Groups of commands for `target`, most specific first.
  function groupsFor(target) {
    const groups = [];
    const field = target.closest(EDITABLE);
    if (field) {
      groups.push(editableItems(field));
    } else {
      const text = String(window.getSelection?.() || '');
      if (text.trim()) groups.push(selectionItems(text));
    }
    const cell = target.closest('[data-rc-side]');
    const box = cell?.closest('.rc').id;
    const side = cell && !cell.closest('#panel-repeater') && rcSide(box, Number(cell.dataset.rcSide));
    if (side) groups.push(side.entryId ? requestItems(side.entryId) : recordedItems(box, Number(cell.dataset.rcSide)));
    const finding = target.closest('[data-finding-idx]');
    if (finding) groups.push(findingItems(finding.dataset.entryId, Number(finding.dataset.findingIdx)));
    const id = side ? null : entryIdAt(target);
    const wsRow = target.closest('#ws-msg-tbody tr[data-ws-index]');
    const url = target.closest('[data-ctx-url]')?.dataset.ctxUrl;
    const result = target.closest('[data-itr-row]');
    if (result) groups.push([
      { label: 'Open in Repeater', run: () => itrResultToRepeater(Number(result.dataset.itrRow)) },
      { label: 'Copy payload', run: () => copyText(String(_itrResults[result.dataset.itrRow]?.payload ?? ''), 'Payload copied') },
    ]);
    if (id) groups.push(requestItems(id));
    else if (wsRow) groups.push(websocketItems(wsRow));
    else if (!side && target.closest('#panel-repeater')) groups.push(repeaterItems());
    else if (url) groups.push([{ label: 'Copy URL', run: () => copyText(url, 'URL copied') }]);
    const filled = groups.filter(group => group.length);
    return filled.length ? filled : [navigationItems()];
  }

  // ── Menu ──────────────────────────────────────────────────────────────────

  let _anchor = null;  // what was clicked, and where it was

  function openMenu(target, x, y, fromKeyboard) {
    const m = menu();
    if (!m) return;
    const row = target.closest('tr[id^="row-"]');
    if (row) selectRow(row.id.replace('row-', ''));
    _returnFocus = document.activeElement;
    _anchor = { el: target, top: target.getBoundingClientRect().top, left: target.getBoundingClientRect().left };
    m.replaceChildren();
    groupsFor(target).forEach((group, groupIndex) => group.forEach((item, index) => {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'ctx-item' + (item.sep || (groupIndex && !index) ? ' ctx-sep' : '');
      button.setAttribute('role', 'menuitem');
      button.tabIndex = -1;
      button.textContent = item.label;
      if (item.title) button.title = item.title;
      // Keep the page's selection and the focused field while the menu is used.
      button.addEventListener('mousedown', e => e.preventDefault());
      button.addEventListener('click', () => { hideMenu(); item.run(); });
      m.appendChild(button);
    }));
    m.classList.add('visible');
    m.style.left = Math.max(4, Math.min(x, window.innerWidth - m.offsetWidth - 8)) + 'px';
    m.style.top  = Math.max(4, Math.min(y, window.innerHeight - m.offsetHeight - 8)) + 'px';
    if (fromKeyboard) m.firstElementChild?.focus();
  }

  document.addEventListener('contextmenu', e => {
    if (e.shiftKey || !(e.target instanceof Element)) return;
    e.preventDefault();
    if (!e.target.closest('#ctx-menu')) openMenu(e.target, e.clientX, e.clientY);
  });

  document.addEventListener('mousedown', e => {
    if (isOpen() && !menu().contains(e.target)) hideMenu();
  }, true);
  window.addEventListener('blur', () => hideMenu());
  window.addEventListener('resize', () => hideMenu());
  // Close when what was clicked scrolls away. A list redrawn by live updates also
  // fires scroll events, and those must not take the menu from under the pointer.
  document.addEventListener('scroll', e => {
    if (!isOpen() || e.target === menu() || !_anchor.el.isConnected) return;
    const box = _anchor.el.getBoundingClientRect();
    if (Math.abs(box.top - _anchor.top) > 4 || Math.abs(box.left - _anchor.left) > 4) hideMenu();
  }, true);

  document.addEventListener('keydown', e => {
    if (e.key === 'ContextMenu' || (e.shiftKey && e.key === 'F10')) {
      const target = document.activeElement || document.body;
      const box = target.getBoundingClientRect();
      e.preventDefault();
      openMenu(target, box.left + 24, Math.min(box.bottom, box.top + 24), true);
      return;
    }
    if (!isOpen()) return;
    const items = [...menu().children];
    const at = items.indexOf(document.activeElement);
    const move = { ArrowDown: at + 1, ArrowUp: at < 0 ? items.length - 1 : at - 1, Home: 0, End: items.length - 1 }[e.key];
    if (move !== undefined) {
      e.preventDefault();
      e.stopPropagation();
      items[(move + items.length) % items.length].focus();
    } else if (e.key === 'Escape' || e.key === 'Tab') {
      e.preventDefault();
      e.stopPropagation();
      hideMenu(true);
    }
  }, true);

  // Connect the copilot WS and seed the pause banner at startup so a paused
  // run is surfaced on every tab, even before the Copilot tab is opened.
  document.addEventListener('DOMContentLoaded', () => {
    if (typeof cpInitBanner === 'function') cpInitBanner();
  });
})();

// Open the WebSocket only after every script above has loaded: ws.onopen calls
// functions defined in later modules (loadMode, interceptLoadStatus, ...), and
// connecting from an earlier file raced with their parsing.
navigate('overview');
connect();
