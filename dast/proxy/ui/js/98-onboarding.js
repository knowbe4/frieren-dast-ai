// ── First-run onboarding ─────────────────────────────────────────────────────
// New users landed on an empty dashboard with no idea that Frieren is a proxy
// they must route their browser through, nor what manual/AI mode means. This
// shows a short welcome the first time (remembered in localStorage) and can be
// reopened anytime from the "?" button in the top bar. Self-contained: it builds
// its own overlay and handles Escape, so it needs no markup in index.html.

(function () {
  'use strict';

  const SEEN_KEY = 'dast-onboarded';

  // "host:port" a local browser should use. The listener can run on another
  // port (--proxy-port, a free port picked at launch) or host (bind-host
  // setting), so the real values come from /api/status, the same source as the
  // Settings tab; 8080 is only the placeholder until that answers.
  function proxyAddress(host, port) {
    const p = parseInt(port, 10);
    const portText = (String(port).trim() === String(p) && p >= 1 && p <= 65535) ? String(p) : '8080';
    let h = String(host || '').trim();
    if (!/^[A-Za-z0-9.:\-\[\]]{1,255}$/.test(h) || h === '0.0.0.0' || h === '::' || h === '[::]') {
      h = '127.0.0.1';  // listening on every interface: a local browser uses loopback
    }
    if (h.includes(':') && !h.startsWith('[')) h = `[${h}]`;
    return `${h}:${portText}`;
  }

  function knownProxyAddress() {
    // Already read by the Settings tab when it was opened.
    const port = (typeof _currentBindPort !== 'undefined') ? _currentBindPort : null;
    const host = (typeof _currentBindHost !== 'undefined') ? _currentBindHost : null;
    return proxyAddress(host, port);
  }

  async function refreshProxyAddress() {
    try {
      const s = await (await fetch('/api/status')).json();
      const el = _overlay && _overlay.querySelector('#_ob_proxy_addr');
      if (el && s && s.proxy_port) el.textContent = proxyAddress(s.proxy_host, s.proxy_port);
    } catch (_) { /* keep the placeholder */ }
  }

  function openProxySetup() {
    dismiss();
    if (typeof switchMain === 'function') switchMain('settings');
    if (typeof switchSettingsSub === 'function') switchSettingsSub('proxy');
  }

  let _overlay = null;
  function dismiss() {
    try { localStorage.setItem(SEEN_KEY, '1'); } catch (_) {}
    if (_overlay) { document.removeEventListener('keydown', onKey, true); _overlay.remove(); _overlay = null; }
  }
  function onKey(e) { if (e.key === 'Escape') { e.preventDefault(); dismiss(); } }

  function showOnboarding() {
    if (_overlay) return;
    const addr = knownProxyAddress();
    _overlay = document.createElement('div');
    _overlay.className = 'modal-overlay';
    _overlay.setAttribute('role', 'dialog');
    _overlay.setAttribute('aria-modal', 'true');
    _overlay.setAttribute('aria-label', 'Getting started');
    _overlay.innerHTML = `
      <div class="modal" style="width:560px;max-width:94vw">
        <div class="modal-hdr">
          <span style="flex:1">Welcome to Frieren DAST-AI</span>
          <button class="tbtn" id="_ob_close" aria-label="Close">✕</button>
        </div>
        <div class="modal-body" style="font-size:var(--fs-base);line-height:1.7;color:var(--txt)">
          <p style="margin-bottom:14px;color:var(--txt2)">
            Frieren is a proxy-driven scanner: it sits between your browser and the
            target, then hunts for real, exploitable vulnerabilities in what you browse.
            Three steps to start:
          </p>
          <ol style="margin:0 0 16px 18px;padding:0;display:flex;flex-direction:column;gap:10px">
            <li><strong>Point your browser at the proxy</strong> —
              <code id="_ob_proxy_addr" style="color:var(--orange)">${esc(addr)}</code>.</li>
            <li><strong>Install the CA certificate</strong> once, so intercepted HTTPS is trusted.
              Both live under <strong>Proxy &rarr; Settings</strong>.</li>
            <li><strong>Browse the target.</strong> Requests stream into
              <strong>Proxy &rarr; HTTP history</strong>; confirmed findings land in
              <strong>Proxy &rarr; Issues</strong>.</li>
          </ol>
          <div class="card" style="padding:10px 12px;margin-bottom:14px">
            <div style="display:flex;gap:8px;align-items:baseline">
              <span class="mode-pill on" style="pointer-events:none">manual</span>
              <span style="color:var(--txt2)">scan only what you pick.</span>
            </div>
            <div style="display:flex;gap:8px;align-items:baseline;margin-top:6px">
              <span class="mode-pill on" style="pointer-events:none">ai</span>
              <span style="color:var(--txt2)">auto-scan every in-scope request as it arrives.</span>
            </div>
          </div>
          <p style="color:var(--txt3);font-size:var(--fs-sm);margin-bottom:16px">
            Tabs are grouped: <strong>Triage</strong>, <strong>Capture</strong>,
            <strong>Analyze</strong>, <strong>Tools</strong>. Reopen this guide anytime
            from the <strong>?</strong> in the top bar.
          </p>
          <div style="display:flex;gap:8px;justify-content:flex-end">
            <button class="tbtn" id="_ob_setup">Open proxy setup</button>
            <button class="tbtn pri" id="_ob_done">Get started</button>
          </div>
        </div>
      </div>`;
    document.body.appendChild(_overlay);
    _overlay.addEventListener('click', function (e) { if (e.target === _overlay) dismiss(); });
    _overlay.querySelector('#_ob_close').onclick = dismiss;
    _overlay.querySelector('#_ob_done').onclick = dismiss;
    _overlay.querySelector('#_ob_setup').onclick = openProxySetup;
    document.addEventListener('keydown', onKey, true);
    _overlay.querySelector('#_ob_done').focus();
    refreshProxyAddress();
  }

  // Public entry points.
  window.showOnboarding = showOnboarding;

  document.addEventListener('DOMContentLoaded', function () {
    const helpBtn = document.getElementById('help-btn');
    if (helpBtn) helpBtn.addEventListener('click', showOnboarding);
    let seen = false;
    try { seen = !!localStorage.getItem(SEEN_KEY); } catch (_) {}
    if (!seen) setTimeout(showOnboarding, 400);
  });
})();
