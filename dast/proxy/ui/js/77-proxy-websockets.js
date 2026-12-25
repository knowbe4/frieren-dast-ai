// Proxy > WebSockets sub-tab: captured WS connections relayed by the proxy,
// their messages, and a replay/tamper box that reopens the socket with the
// captured handshake headers (POST /api/websocket/replay). The backend refuses
// out-of-scope targets before sending anything; the refusal is shown here.

let _wsSelectedConn = null;   // connection id
let _wsSelectedMsg = null;    // message index (client messages only)
let _wsMessages = [];

function _wsTime(ts) {
  try { return new Date(ts * 1000).toLocaleTimeString(); } catch (e) { return ''; }
}

async function wsLoadConnections() {
  const list = document.getElementById('ws-conn-list');
  if (!list) return;
  let data;
  try {
    const r = await fetch('/api/websocket/connections');
    data = await r.json();
  } catch (e) {
    list.innerHTML = '<div class="empty">Could not load WebSocket connections.</div>';
    return;
  }
  const conns = data.connections || [];
  if (!conns.length) {
    list.innerHTML = '<div class="empty">No WebSocket traffic captured yet.\nBrowse an app that opens a WebSocket through the proxy.</div>';
    return;
  }
  list.innerHTML = conns.map(c => `
    <div class="host-item${c.id === _wsSelectedConn ? ' on' : ''}" onclick="wsSelectConnection(${jsArg(c.id)})"
         title="${esc(c.ws_url)}">
      <span style="font-size:var(--fs-sm);overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(c.host)}${esc(c.path)}</span>
      <span style="font-size:var(--fs-xs);color:var(--txt2)">
        ${esc(c.source)} · ${c.message_count} msgs${c.dropped ? ' (+' + c.dropped + ' dropped)' : ''}
        · ${c.closed_at ? 'closed' : 'open'} · ${_wsTime(c.opened_at)}
      </span>
    </div>`).join('');
}

async function wsSelectConnection(id) {
  _wsSelectedConn = id;
  _wsSelectedMsg = null;
  document.getElementById('ws-replay-btn').disabled = true;
  document.getElementById('ws-replay-output').textContent = '';
  let d;
  try {
    const r = await fetch('/api/websocket/connections/' + encodeURIComponent(id));
    d = await r.json();
    if (!r.ok) throw new Error(d.error || ('HTTP ' + r.status));
  } catch (e) {
    document.getElementById('ws-conn-meta').textContent = 'Could not load connection: ' + e.message;
    return;
  }
  _wsMessages = d.messages || [];
  const hdrs = Object.entries(d.handshake_headers || {})
    .map(([k, v]) => `${esc(k)}: ${esc(v)}`).join(' · ');
  document.getElementById('ws-conn-meta').innerHTML =
    `<strong>${esc(d.ws_url)}</strong> — ${esc(d.source)}, ${d.client_messages} client / ${d.server_messages} server messages` +
    `<div style="margin-top:3px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis" title="${esc(hdrs)}">${hdrs}</div>`;
  document.getElementById('ws-msg-tbody').innerHTML = _wsMessages.map(m => `
    <tr onclick="wsSelectMessage(${m.index})" data-ws-index="${m.index}" style="cursor:pointer">
      <td>${m.index}</td>
      <td style="color:${m.direction === 'client' ? 'var(--acc)' : 'var(--txt2)'}">${m.direction === 'client' ? '→ out' : '← in'}</td>
      <td>${esc(m.opcode)}</td>
      <td>${m.length}${m.truncated ? '*' : ''}</td>
      <td style="font-family:monospace;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:0">${esc(m.data.slice(0, 400))}</td>
    </tr>`).join('') || '<tr><td colspan="5" class="empty">No messages captured.</td></tr>';
  wsLoadConnections();
}

function wsSelectMessage(index) {
  const m = _wsMessages.find(x => x.index === index);
  if (!m) return;
  document.querySelectorAll('#ws-msg-tbody tr').forEach(tr =>
    tr.classList.toggle('on', Number(tr.dataset.wsIndex) === index));
  const input = document.getElementById('ws-replay-input');
  input.value = m.data;
  _wsSelectedMsg = m.direction === 'client' && m.opcode === 'text' ? index : null;
  // Server messages can be inspected but only text client messages are replayable.
  document.getElementById('ws-replay-btn').disabled = _wsSelectedMsg === null;
}

async function wsReplay() {
  if (!_wsSelectedConn || _wsSelectedMsg === null) return;
  const out = document.getElementById('ws-replay-output');
  const btn = document.getElementById('ws-replay-btn');
  btn.disabled = true;
  out.textContent = 'Sending…';
  try {
    const r = await fetch('/api/websocket/replay', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        connection_id: _wsSelectedConn,
        message: document.getElementById('ws-replay-input').value,
        message_index: _wsSelectedMsg,
        include_preamble: document.getElementById('ws-replay-preamble').checked,
      }),
    });
    const d = await r.json();
    if (d.blocked) {
      out.textContent = 'Refused: ' + d.blocked.replace('_', ' ') + ' — nothing was sent.';
      return;
    }
    if (!r.ok && !d.error) throw new Error('HTTP ' + r.status);
    const lines = [];
    if (d.error) lines.push('Error: ' + d.error);
    (d.sent || []).forEach((s, i) => lines.push(
      (i === d.sent.length - 1 ? '→ ' : '→ (preamble) ') + s));
    (d.responses || []).forEach(x => lines.push('← ' + (x.opcode === 'binary' ? '[binary, base64] ' : '') + x.data));
    if (d.ok && !(d.responses || []).length) lines.push('(no server message within the timeout)');
    lines.push(`\n${Math.round(d.duration_ms || 0)} ms`);
    out.textContent = lines.join('\n');
    wsLoadConnections();
  } catch (e) {
    out.textContent = 'Replay failed: ' + e.message;
  } finally {
    btn.disabled = false;
  }
}

async function wsClearConnections() {
  try {
    await fetch('/api/websocket/clear', {method: 'POST'});
  } catch (e) { /* the refresh below shows the real state */ }
  _wsSelectedConn = null;
  _wsSelectedMsg = null;
  _wsMessages = [];
  document.getElementById('ws-msg-tbody').innerHTML = '';
  document.getElementById('ws-conn-meta').textContent = '';
  document.getElementById('ws-replay-output').textContent = '';
  wsLoadConnections();
}
