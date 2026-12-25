// MCP request approval (Burp-style). When the MCP server tries to send to an
// out-of-scope target, the dashboard raises a modal so a human can Allow Once /
// Always Allow Host / Deny. Mirrors the login needs-human human-in-loop pattern.

function _mcpApprovalEsc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, c =>
    ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
}

function _mcpApprovalEnsureModal() {
  let overlay = document.getElementById('mcp-approval-overlay');
  if (overlay) return overlay;
  overlay = document.createElement('div');
  overlay.id = 'mcp-approval-overlay';
  overlay.className = 'modal-overlay';
  overlay.style.cssText = 'display:none;z-index:9999';
  overlay.innerHTML = `<div class="modal" role="alertdialog" aria-modal="true" aria-labelledby="mcp-approval-title" style="width:min(520px,92vw)">
    <div class="modal-hdr" id="mcp-approval-title">Allow a request outside the scope?</div>
    <div class="modal-body"><p>An MCP client wants to send a request to a target that is <b>out of scope</b>:</p>
      <div id="mcp-approval-target" class="cblk"></div></div>
    <div class="modal-foot">
      <button class="tbtn" id="mcp-approval-host">Always allow this host</button>
      <button class="tbtn" id="mcp-approval-once">Allow once</button>
      <button class="tbtn pri" id="mcp-approval-deny">Deny</button>
    </div></div>`;
  document.body.appendChild(overlay);

  const send = (decision) => {
    fetch('/api/mcp/approval-resume', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({decision}),
    }).catch((err) => {
      // A silent failure here would leave the user thinking their decision
      // registered when the backend never received it — surface it.
      showToast('Failed to send MCP approval decision: ' + (err && err.message || err), true);
    }).finally(() => { overlay.style.display = 'none'; });
  };
  overlay.querySelector('#mcp-approval-deny').onclick = () => send('deny');
  overlay.querySelector('#mcp-approval-once').onclick = () => send('allow_once');
  overlay.querySelector('#mcp-approval-host').onclick = () => send('always_host');
  return overlay;
}

function _mcpApprovalShow(msg) {
  const overlay = _mcpApprovalEnsureModal();
  const target = overlay.querySelector('#mcp-approval-target');
  const hostPort = msg.host + (msg.port ? ':' + msg.port : '');
  target.innerHTML = '<b>' + _mcpApprovalEsc(msg.method || 'GET') + '</b> ' +
    _mcpApprovalEsc(hostPort) + '<br><span style="color:var(--txt2);">' +
    _mcpApprovalEsc(msg.url || '') + '</span>';
  overlay.style.display = 'flex';
}

function _mcpApprovalConnectWs() {
  try {
    const proto = location.protocol === 'https:' ? 'wss' : 'ws';
    const ws = new WebSocket(`${proto}://${location.host}/ws/mcp-approval`);
    ws.onmessage = (ev) => {
      let msg; try { msg = JSON.parse(ev.data); } catch (e) { return; }
      if (msg.type === 'approval_needed') {
        _mcpApprovalShow(msg);
      } else if (msg.type === 'approval_resolved') {
        const overlay = document.getElementById('mcp-approval-overlay');
        if (overlay) overlay.style.display = 'none';
      }
    };
    ws.onclose = () => setTimeout(_mcpApprovalConnectWs, 3000);
  } catch (e) { /* best-effort */ }
}
_mcpApprovalConnectWs();
