// ── Request comparison ──────────────────────────────────────────────────────
// Shows one request, or two side by side with what changed marked. Findings use
// it for the original request against the one that proved the problem, and
// Intercept for what arrived against what will be sent.
//
// A side is what was really captured or sent, never a reconstruction:
//   { label, source, entryId, d, cut, text }
//     d     request and response in the shape of /api/entry
//     cut   { req, resp }: the recorded text stops before the message ends
//     text  set when the record is a description, not an HTTP message
// Everything here can come from the target. Values are split first and each
// piece goes through esc() on its own, so a mark never lands inside markup.

const _RC_MAX_CHARS = 300000;     // body compared, per side
const _RC_MAX_CELLS = 4000000;    // lines x lines for the full line comparison
const _RC_MAX_ROWS = 1500;        // lines drawn per section
const _RAW_LIMIT = 6000;          // the backend keeps this much of a raw message
const _RAW_BODY_LIMIT = 4000;     // and this much of a response body inside it

const _rc = Object.create(null);  // container id -> { sides, highlight }
let _rcMode = 'diff';             // 'diff' | 'pretty' | 'raw', kept between findings

// ── Reading recorded messages ───────────────────────────────────────────────

function _rcSplitMessage(text) {
  const at = text.search(/\r?\n\r?\n/);
  const head = at < 0 ? text : text.slice(0, at);
  const body = at < 0 ? '' : text.slice(at).replace(/^\r?\n\r?\n/, '');
  const [first, ...lines] = head.split(/\r?\n/);
  const headers = Object.create(null);
  for (const line of lines) {
    const colon = line.indexOf(':');
    if (colon <= 0) continue;
    const name = line.slice(0, colon).trim(), value = line.slice(colon + 1).trim();
    if (name in headers) headers[name] = [].concat(headers[name], value);
    else headers[name] = value;
  }
  return { first: first || '', headers, body };
}

// A side from recorded text. `baseUrl` gives the scheme, which the text lacks.
function rcSideFromText(label, source, reqText, respText, baseUrl) {
  reqText = String(reqText || ''); respText = String(respText || '');
  const side = { label, source, entryId: null, text: '',
    cut: { req: reqText.length >= _RAW_LIMIT, resp: respText.length >= _RAW_LIMIT } };
  const req = _rcSplitMessage(reqText);
  const line = req.first.match(/^([A-Za-z]{2,20}) (.+?)( HTTP\/[\d.]+)?$/);
  const isMessage = line && (line[3] || !/\s/.test(line[2]));
  side.d = { method: '', url: '', request_headers: {}, request_body: '', status: '', response_headers: {}, response_body: '' };
  if (isMessage) {
    let url = line[2];
    const host = _dpHeaderValue(req.headers, 'host');
    if (url.startsWith('/') && host) url = `${/^http:/i.test(baseUrl || '') ? 'http' : 'https'}://${host}${url}`;
    Object.assign(side.d, { method: line[1].toUpperCase(), url, request_headers: req.headers, request_body: req.body });
  } else {
    side.text = reqText;
  }
  if (respText) {
    const resp = _rcSplitMessage(respText);
    const status = resp.first.match(/^HTTP\/[\d.]+ (\d{3})/);
    if (status) Object.assign(side.d, { status: status[1], response_headers: resp.headers, response_body: resp.body });
    else side.d.response_body = respText;
    if (resp.body.length === _RAW_BODY_LIMIT) side.cut.resp = true;
  }
  return side;
}

function rcSideFromEntry(label, source, entry) {
  return { label, source, entryId: entry.id, d: entry, text: '', cut: { req: false, resp: false } };
}

// ── Comparing ───────────────────────────────────────────────────────────────

function _rcTarget(url) {
  const m = String(url || '').match(/^([a-z][a-z0-9+.-]*:\/\/[^/?#]*)?([^?#]*)(?:\?([^#]*))?/i);
  return { origin: m[1] || '', path: m[2] || '/', query: m[3] || '' };
}

function _rcDecode(text) {
  try { return decodeURIComponent(text.replace(/\+/g, ' ')); } catch (_) { return text; }
}

function _rcPairs(encoded) {
  return String(encoded || '').split('&').filter(Boolean).map(part => {
    const eq = part.indexOf('=');
    return eq < 0 ? [_rcDecode(part), ''] : [_rcDecode(part.slice(0, eq)), _rcDecode(part.slice(eq + 1))];
  });
}

// Pairs of the two sides, matched by name (and by turn when a name repeats).
function _rcAlignPairs(left, right, sameCase) {
  const key = (name, seen) => {
    const base = sameCase ? name : name.toLowerCase();
    seen.set(base, (seen.get(base) || 0) + 1);
    return `${base}\n${seen.get(base)}`;
  };
  const rows = new Map();
  const seenLeft = new Map(), seenRight = new Map();
  left.forEach(([name, value]) => rows.set(key(name, seenLeft), { name, left: value, right: null }));
  right.forEach(([name, value]) => {
    const k = key(name, seenRight);
    if (rows.has(k)) rows.get(k).right = value;
    else rows.set(k, { name, left: null, right: value });
  });
  return [...rows.values()].map(row => ({ ...row, changed: row.left !== row.right }));
}

function _rcIsForm(d) {
  return /x-www-form-urlencoded/i.test(_dpHeaderValue(d.request_headers, 'content-type'));
}

function _rcPrettyBody(body) {
  if (!_isJsonBody(body)) return body;
  try { return JSON.stringify(JSON.parse(body), null, 2); } catch (_) { return body; }
}

// Lines of the two texts, matched. Returns [{ left, right }] with null where a side has no line.
function _rcAlignLines(leftText, rightText) {
  const a = leftText ? leftText.split(/\r?\n/) : [], b = rightText ? rightText.split(/\r?\n/) : [];
  let start = 0, endA = a.length, endB = b.length;
  while (start < endA && start < endB && a[start] === b[start]) start++;
  while (endA > start && endB > start && a[endA - 1] === b[endB - 1]) { endA--; endB--; }
  const rows = [];
  for (let i = 0; i < start; i++) rows.push({ left: a[i], right: a[i] });

  const n = endA - start, m = endB - start;
  let gone = [], come = [];
  const flush = () => {
    for (let i = 0; i < Math.max(gone.length, come.length); i++) {
      rows.push({ left: gone[i] ?? null, right: come[i] ?? null });
    }
    gone = []; come = [];
  };
  if (n * m <= _RC_MAX_CELLS) {
    // Longest common subsequence.
    const width = m + 1, table = new Uint32Array((n + 1) * width);
    for (let i = n - 1; i >= 0; i--) {
      for (let j = m - 1; j >= 0; j--) {
        table[i * width + j] = a[start + i] === b[start + j]
          ? table[(i + 1) * width + j + 1] + 1
          : Math.max(table[(i + 1) * width + j], table[i * width + j + 1]);
      }
    }
    let i = 0, j = 0;
    while (i < n && j < m) {
      if (a[start + i] === b[start + j]) { flush(); rows.push({ left: a[start + i], right: b[start + j] }); i++; j++; }
      else if (table[(i + 1) * width + j] >= table[i * width + j + 1]) gone.push(a[start + i++]);
      else come.push(b[start + j++]);
    }
    while (i < n) gone.push(a[start + i++]);
    while (j < m) come.push(b[start + j++]);
  } else {
    gone = a.slice(start, endA); come = b.slice(start, endB);
  }
  flush();
  for (let i = endA; i < a.length; i++) rows.push({ left: a[i], right: a[i] });
  return rows;
}

// Everything the comparison shows, plus a flat list of the changes.
function rcCompare(left, right) {
  const a = left.d, b = right.d;
  const ta = _rcTarget(a.url), tb = _rcTarget(b.url);
  const headers = d => _dpHeaderPairs(d.request_headers).filter(([n]) => !/^(host|cookie)$/i.test(n));
  const cookies = d => _dpHeaderPairs(d.request_headers).filter(([n]) => /^cookie$/i.test(n)).flatMap(([, v]) => _dpParseCookieHeader(v));
  const respHeaders = d => _dpHeaderPairs(d.response_headers);
  // Where the record stops early, compare only up to there: the rest is unknown, not removed.
  const bodies = (field, cutKey) => {
    let x = String(a[field] || ''), y = String(b[field] || ''), limit = _RC_MAX_CHARS;
    if (left.cut[cutKey]) limit = Math.min(limit, x.length);
    if (right.cut[cutKey]) limit = Math.min(limit, y.length);
    const shortened = x.length > limit || y.length > limit;
    x = x.slice(0, limit); y = y.slice(0, limit);
    return shortened ? [x, y] : [_rcPrettyBody(x), _rcPrettyBody(y)];
  };
  const form = _rcIsForm(a) && _rcIsForm(b) && !left.cut.req && !right.cut.req;
  const [bodyA, bodyB] = bodies('request_body', 'req');
  const [respA, respB] = bodies('response_body', 'resp');
  const result = {
    method: [a.method, b.method], origin: [ta.origin, tb.origin], path: [ta.path, tb.path],
    query: _rcAlignPairs(_rcPairs(ta.query), _rcPairs(tb.query), true),
    headers: _rcAlignPairs(headers(a), headers(b)),
    cookies: _rcAlignPairs(cookies(a), cookies(b), true),
    form: form ? _rcAlignPairs(_rcPairs(a.request_body), _rcPairs(b.request_body), true) : null,
    body: form ? [] : _rcAlignLines(bodyA, bodyB),
    status: [a.status, b.status],
    respHeaders: _rcAlignPairs(respHeaders(a), respHeaders(b)),
    respBody: _rcAlignLines(respA, respB),
  };
  const changes = [];
  const add = (where, name, from, to) => { if (from !== to) changes.push({ where, name, from, to }); };
  add('Method', '', a.method, b.method);
  add('Host', '', ta.origin, tb.origin);
  add('Path', '', ta.path, tb.path);
  for (const [where, rows] of [['Query', result.query], ['Cookie', result.cookies], ['Header', result.headers], ['Body', result.form || []]]) {
    rows.forEach(r => add(where, r.name, r.left, r.right));
  }
  if (!form && bodyA !== bodyB) {
    const fields = _rcJsonChanges(a.request_body, b.request_body);
    if (fields) fields.forEach(c => changes.push({ where: 'Body', ...c }));
    else changes.push({ where: 'Body', name: '', from: bodyA, to: bodyB });
  }
  result.changes = changes;
  return result;
}

// Changed fields of two JSON bodies ("user.role"), or null when they are not both JSON.
function _rcJsonChanges(left, right) {
  const leaves = text => {
    const out = new Map();
    const walk = (value, path) => {
      if (value && typeof value === 'object') {
        for (const key of Object.keys(value)) walk(value[key], Array.isArray(value) ? `${path}[${key}]` : path ? `${path}.${key}` : key);
        if (!Object.keys(value).length) out.set(path, Array.isArray(value) ? '[]' : '{}');
      } else out.set(path, typeof value === 'string' ? value : JSON.stringify(value));
    };
    walk(JSON.parse(text), '');
    return out;
  };
  try {
    const a = leaves(left), b = leaves(right), changes = [];
    for (const name of new Set([...a.keys(), ...b.keys()])) {
      if (a.get(name) !== b.get(name)) changes.push({ name, from: a.get(name) ?? null, to: b.get(name) ?? null });
    }
    return changes;
  } catch (_) { return null; }
}

// ── Drawing ─────────────────────────────────────────────────────────────────

// Text with each occurrence of `terms` marked.
function rcMarkTerms(text, terms) {
  text = String(text ?? '');
  const wanted = (terms || []).map(t => String(t || '')).filter(t => t.length >= 4);
  let html = '', at = 0;
  while (wanted.length && at < text.length) {
    let next = -1, term = '';
    for (const t of wanted) {
      const i = text.indexOf(t, at);
      if (i >= 0 && (next < 0 || i < next)) { next = i; term = t; }
    }
    if (next < 0) break;
    html += esc(text.slice(at, next)) + `<mark class="rc-hit">${esc(term)}</mark>`;
    at = next + term.length;
  }
  return html + esc(text.slice(at));
}

// Two values with the part that differs marked in each.
function _rcMarkPair(left, right) {
  if (left === null || right === null || left === right) return [left, right].map(v => v === null ? '' : esc(v));
  let start = 0, endA = left.length, endB = right.length;
  while (start < endA && start < endB && left[start] === right[start]) start++;
  while (endA > start && endB > start && left[endA - 1] === right[endB - 1]) { endA--; endB--; }
  const draw = (text, end, cls) => esc(text.slice(0, start))
    + (end > start ? `<span class="${cls}">${esc(text.slice(start, end))}</span>` : '') + esc(text.slice(end));
  return [draw(left, endA, 'rc-del'), draw(right, endB, 'rc-add')];
}

function _rcRow(left, right, leftHtml, rightHtml, prefix) {
  const same = left === right;
  const kind = same ? 'same' : left === null ? 'added' : right === null ? 'removed' : 'changed';
  const cell = (value, html, i) => `<div class="rc-cell${value === null ? ' none' : ''}" data-rc-side="${i}">${value === null ? '' : (prefix || '') + html}</div>`;
  return `<div class="rc-row ${kind}">${cell(left, leftHtml, 0)}${cell(right, rightHtml, 1)}</div>`;
}

function _rcPairRow(row) {
  const [left, right] = _rcMarkPair(row.left, row.right);
  return _rcRow(row.left, row.right, left, right, `<span class="rc-name">${esc(row.name)}</span>`);
}

function _rcLineRows(lines) {
  let html = '', drawn = 0;
  for (let i = 0; i < lines.length;) {
    let j = i;
    while (j < lines.length && lines[j].left === lines[j].right) j++;
    const draw = (from, to) => {
      let out = '';
      for (let k = from; k < to && drawn < _RC_MAX_ROWS; k++, drawn++) {
        const [left, right] = _rcMarkPair(lines[k].left, lines[k].right);
        out += _rcRow(lines[k].left, lines[k].right, left, right);
      }
      return out;
    };
    if (j > i) {
      // A long unchanged stretch folds, keeping three lines next to each change.
      const from = i === 0 ? i : i + 3, to = j === lines.length ? j : j - 3;
      if (to - from > 3 && !(i === 0 && j === lines.length && j <= 40)) {
        html += draw(i, from);
        html += `<details class="rc-fold"><summary>${to - from} unchanged lines</summary>${draw(from, to)}</details>`;
        html += draw(to, j);
      } else html += draw(i, j);
      i = j;
    } else {
      html += draw(i, i + 1);
      i++;
    }
    if (drawn >= _RC_MAX_ROWS) {
      return html + `<p class="rc-note">Only the first ${_RC_MAX_ROWS} lines are shown. Raw has the whole text.</p>`;
    }
  }
  return html;
}

function _rcSection(title, rows, unchangedWord) {
  if (!rows.length) return '';
  const changed = rows.filter(r => r.changed), same = rows.filter(r => !r.changed);
  return `<div class="rc-sec"><h5>${title}</h5>${changed.map(_rcPairRow).join('')}${same.length
    ? `<details class="rc-fold"><summary>${same.length} unchanged ${unchangedWord}${same.length > 1 ? 's' : ''}</summary>${same.map(_rcPairRow).join('')}</details>` : ''}</div>`;
}

function _rcDiffHtml(left, right, part) {
  const c = rcCompare(left, right);
  const line = i => `${c.method[i]} ${c.origin[0] === c.origin[1] ? '' : c.origin[i]}${c.path[i]}`;
  const [la, lb] = _rcMarkPair(line(0), line(1));
  let request = `<div class="rc-sec">${_rcRow(line(0), line(1), la, lb)}</div>`
    + _rcSection('Query parameters', c.query, 'parameter')
    + _rcSection('Cookies', c.cookies, 'cookie')
    + _rcSection('Headers', c.headers, 'header');
  if (c.form) request += _rcSection('Form fields', c.form, 'field');
  else if (c.body.length) request += `<div class="rc-sec"><h5>Body</h5>${_rcLineRows(c.body)}</div>`;
  if (!c.changes.length) request += '<p class="rc-note">The two requests are the same.</p>';
  if (part === 'req') return request;

  const has = [left, right].map(s => _dpHasResponse(s.d));
  let response;
  if (!has[0] && !has[1]) response = '<p class="rc-note">No response was recorded.</p>';
  else {
    const size = side => String(side.d.response_body || '').length;
    const chip = (side, i) => !has[i] ? '<span class="rc-size">No response recorded</span>'
      : `<span class="dp-status ${_dpStatusClass(side.d.status)}">${esc(side.d.status || 'no status')}</span> `
        + `<span class="rc-size${size(left) === size(right) ? '' : ' changed'}">${side.cut.resp ? 'more than ' : ''}${_dpFormatSize(size(side))}</span>`;
    response = `<div class="rc-row"><div class="rc-cell" data-rc-side="0">${chip(left, 0)}</div><div class="rc-cell" data-rc-side="1">${chip(right, 1)}</div></div>`;
    if (has[0] && has[1]) {
      response += _rcSection('Headers', c.respHeaders, 'header');
      response += c.respBody.length ? `<div class="rc-sec"><h5>Body</h5>${_rcLineRows(c.respBody)}</div>` : '';
    } else {
      const only = has[0] ? left : right, blank = '<div class="rc-cell none"></div>';
      const text = `<div class="rc-cell" data-rc-side="${has[0] ? 0 : 1}"><pre class="rc-raw">${esc(only.d.response_body)}</pre></div>`;
      response += `<div class="rc-row">${has[0] ? text + blank : blank + text}</div>`;
    }
  }
  if (part === 'resp' && [...c.respHeaders, ...c.respBody].every(row => !row.changed && row.left === row.right) && c.status[0] === c.status[1]) {
    response += '<p class="rc-note">The two responses are the same.</p>';
  }
  return part === 'resp' ? response
    : `<section class="rc-block"><h4 class="rc-block-h rc-block-req">Request</h4>${request}</section>`
    + `<section class="rc-block"><h4 class="rc-block-h rc-block-resp">Response</h4>${response}</section>`;
}

// The message as text, from the same fields the other modes show.
function _rcText(side, part) {
  const d = side.d;
  if (part === 'req') {
    if (side.text) return side.text;
    const target = _rcTarget(d.url);
    const headers = _dpHeaderPairs(d.request_headers);
    if (target.origin && !headers.some(([n]) => /^host$/i.test(n))) headers.unshift(['Host', target.origin.replace(/^.*:\/\//, '')]);
    return `${d.method} ${target.path}${target.query ? '?' + target.query : ''} HTTP/1.1\n`
      + headers.map(([n, v]) => `${n}: ${v}`).join('\n') + '\n\n' + (d.request_body || '');
  }
  if (!_dpHasResponse(d)) return '';
  return (d.status ? `HTTP/1.1 ${d.status}\n` : '') + _dpHeaderPairs(d.response_headers).map(([n, v]) => `${n}: ${v}`).join('\n')
    + '\n\n' + (d.response_body || '');
}

function _rcPartHtml(side, part, mode, highlight) {
  if (part === 'req') {
    if (side.text) return `<p class="rc-note">Recorded as a description, not as an HTTP message.</p><pre class="rc-raw">${esc(side.text)}</pre>`;
    if (mode === 'raw') return `<pre class="rc-raw">${rcMarkTerms(_rcText(side, 'req'), highlight)}</pre>`;
    const target = _rcTarget(side.d.url);
    return `<div class="rc-line">${esc(side.d.method)} <span class="dp-host">${esc(target.origin)}</span>${esc(target.path)}</div>${_dpRequestSections(side.d)}`;
  }
  if (!_dpHasResponse(side.d)) return '<p class="rc-note">No response was recorded.</p>';
  if (mode === 'raw') return `<pre class="rc-raw">${rcMarkTerms(_rcText(side, 'resp'), highlight)}</pre>`;
  return `<div class="rc-line"><span class="dp-status ${_dpStatusClass(side.d.status)}">${esc(side.d.status || 'no status')}</span></div>${_dpResponseSections(side.d)}`;
}

function rcRender(containerId) {
  const el = document.getElementById(containerId), state = _rc[containerId];
  if (!el || !state) return;
  const { sides, highlight, note, part, actions } = state;
  const pair = sides.length === 2;
  const canDiff = pair && !sides.some(s => s.text);
  const mode = _rcMode === 'diff' && !canDiff ? (sides.some(s => s.text) ? 'raw' : 'pretty') : _rcMode;
  const head = sides.map((s, i) => `<div class="rc-head" data-rc-side="${i}">
      <div><b>${esc(s.label)}</b><span>${esc(s.source)}</span></div>
      ${s.text || !actions ? '' : `<button class="tbtn" onclick="rcSendToRepeater(${jsArg(containerId)},${i})">Send to Repeater</button>`}
      <button class="tbtn" onclick="rcCopy(${jsArg(containerId)},${i})">Copy</button></div>`).join('');
  const cut = sides.filter(s => s.cut.req || s.cut.resp);
  const cutNote = cut.length
    ? `<p class="rc-note warn">The recorded ${cut.map(s => s.label.toLowerCase()).join(' and ')} text stops early, so ${pair ? 'the comparison covers only what was kept' : 'the end is missing'}.</p>` : '';
  const columns = part => `<div class="rc-row">${sides.map((s, i) =>
    `<div class="rc-cell" data-rc-side="${i}">${_rcPartHtml(s, part, mode, highlight)}</div>`).join('')}</div>`;
  const button = (m, label) => `<button type="button" class="${mode === m ? 'on' : ''}" onclick="rcSetMode(${jsArg(containerId)},'${m}')">${label}</button>`;
  // One request alone puts its response beside it instead of below.
  const body = pair && mode === 'diff' ? _rcDiffHtml(sides[0], sides[1], part)
    : part ? columns(part)
    : pair ? `<h4>Request</h4>${columns('req')}<h4>Response</h4>${columns('resp')}`
    : `<div class="rc-row"><div class="rc-cell" data-rc-side="0"><h4>Request</h4>${_rcPartHtml(sides[0], 'req', mode, highlight)}</div>
       <div class="rc-cell" data-rc-side="0"><h4>Response</h4>${_rcPartHtml(sides[0], 'resp', mode, highlight)}</div></div>`;
  el.className = 'rc' + (pair ? ' pair' : part ? ' single one' : ' single');
  el.innerHTML = `<div class="rc-bar">${note ? `<span class="rc-bar-note">${esc(note)}</span>` : ''}
      <div class="segmented" role="group" aria-label="How to show the requests">${canDiff ? button('diff', 'Diff') : ''}${button('pretty', 'Pretty')}${button('raw', 'Raw')}</div></div>
    <div class="rc-heads">${head}</div>${cutNote}${body}`;
}

// options: highlight (terms to mark), note, part ('req' or 'resp' to show only
// that half) and actions (false hides "Send to Repeater").
function rcShow(containerId, sides, options) {
  _rc[containerId] = { sides, highlight: options?.highlight || [], note: options?.note || '',
    part: options?.part || null, actions: options?.actions !== false };
  rcRender(containerId);
}

function rcSetMode(containerId, mode) {
  _rcMode = mode;
  rcRender(containerId);
}

function rcSide(containerId, index) { return _rc[containerId]?.sides[index]; }

function rcSendToRepeater(containerId, index) {
  const side = rcSide(containerId, index);
  if (!side) return;
  if (side.entryId) { repLoadEntry(side.entryId); return; }
  const skip = /^(host|content-length|transfer-encoding|connection)$/i;
  repNewTab({
    method: side.d.method, url: side.d.url, body: side.d.request_body || '',
    headers: _dpHeaderPairs(side.d.request_headers).filter(([n]) => !skip.test(n)).map(([n, v]) => `${n}: ${v}`).join('\n'),
    label: `${side.d.method} ${_rcTarget(side.d.url).path}`.slice(0, 32),
  });
  switchMain('repeater');
}

async function rcCopy(containerId, index) {
  const side = rcSide(containerId, index);
  if (!side) return;
  const part = _rc[containerId].part;
  const text = (part ? [part] : ['req', 'resp']).map(p => _rcText(side, p)).filter(Boolean).join('\n\n');
  try {
    await navigator.clipboard.writeText(text);
    showToast(`${side.label} copied`);
  } catch (_) { showToast('The browser blocked access to the clipboard', true); }
}
