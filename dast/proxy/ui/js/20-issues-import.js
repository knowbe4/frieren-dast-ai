// ── import findings modal ──────────────────────────────────────────────
async function openImportFindingsModal() {
  document.getElementById('import-findings-modal').style.display = 'flex';
  document.getElementById('import-status').textContent = '';
  const btn = document.getElementById('import-submit-btn');
  btn.disabled = false;
  btn.textContent = 'Import & Scan';
  // Restore the submit handler in case a prior run repointed it to close.
  btn.onclick = submitImportFindings;
  await _loadImportHosts();
}

async function _loadImportHosts() {
  const wrap = document.getElementById('import-hosts-list');
  try {
    const resp = await fetch('/api/hosts');
    const hosts = await resp.json();
    if (!hosts.length) {
      wrap.innerHTML = '<span style="font-size:var(--fs-xs);color:var(--txt3);font-style:italic">No hosts in proxy yet — browse the target first</span>';
      return;
    }
    wrap.innerHTML = hosts.map(h =>
      `<label style="display:flex;align-items:center;gap:5px;font-size:var(--fs-sm);cursor:pointer;
               background:var(--bg3);border:1px solid var(--bdr);border-radius:3px;padding:3px 8px;
               white-space:nowrap">
        <input type="checkbox" class="import-host-chk" value="${esc(h.base_url)}" checked>
        <span style="color:var(--txt)">${esc(h.base_url)}</span>
        <span style="color:var(--txt3);font-size:var(--fs-xs)">${h.count} req</span>
       </label>`
    ).join('');
  } catch(e) {
    wrap.innerHTML = '<span style="font-size:var(--fs-xs);color:var(--red)">Failed to load hosts</span>';
  }
}

function closeImportFindingsModal() {
  _stopImportPoll();
  document.getElementById('import-findings-modal').style.display = 'none';
  document.getElementById('import-manual-host-list').innerHTML = '';
  document.getElementById('import-manual-host').value = '';
  document.getElementById('import-content').value = '';
  document.getElementById('import-status').textContent = '';
}

function importFileSelected(input) {
  const file = input.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = e => {
    document.getElementById('import-content').value = e.target.result;
  };
  reader.readAsText(file);
}

function importAddManualHost() {
  const input = document.getElementById('import-manual-host');
  const val = input.value.trim().replace(/\/$/, '');
  if (!val) return;
  // Prepend https:// if no scheme given
  const host = val.startsWith('http') ? val : 'https://' + val;
  const listEl = document.getElementById('import-manual-host-list');
  // Avoid duplicates
  if ([...listEl.querySelectorAll('.import-manual-host-tag')].some(el => el.dataset.host === host)) {
    input.value = '';
    return;
  }
  const tag = document.createElement('span');
  tag.className = 'import-manual-host-tag';
  tag.dataset.host = host;
  tag.style.cssText = 'display:flex;align-items:center;gap:4px;background:var(--bg3);border:1px solid var(--acc2);border-radius:3px;padding:2px 7px;font-size:var(--fs-sm);color:var(--acc2)';
  tag.innerHTML = `<span style="font-family:monospace">${esc(host)}</span><span style="cursor:pointer;color:var(--txt3);margin-left:2px" onclick="this.parentElement.remove()">✕</span>`;
  listEl.appendChild(tag);
  input.value = '';
}

let _importPollTimer = null;

function _stopImportPoll() {
  if (_importPollTimer) { clearTimeout(_importPollTimer); _importPollTimer = null; }
}

async function submitImportFindings() {
  const content = document.getElementById('import-content').value.trim();
  const selectedHosts = [...document.querySelectorAll('.import-host-chk:checked')].map(c => c.value);
  const manualHosts  = [...document.querySelectorAll('.import-manual-host-tag')].map(el => el.dataset.host);
  const allHosts = [...selectedHosts, ...manualHosts];
  const statusEl = document.getElementById('import-status');
  const btn = document.getElementById('import-submit-btn');

  if (!content) {
    statusEl.textContent = 'Paste or upload a report first.';
    statusEl.style.color = 'var(--red)';
    return;
  }

  btn.disabled = true;
  btn.textContent = 'Parsing...';
  statusEl.style.color = 'var(--txt2)';
  statusEl.textContent = 'Sending to AI for parsing and endpoint inference — this can take a minute for long reports...';

  try {
    const resp = await fetch('/api/findings/import', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        content,
        target_hosts: allHosts,
        base_url: manualHosts.length === 1 ? manualHosts[0] : '',
      }),
    });
    const data = await resp.json();

    if (!resp.ok || data.error) {
      statusEl.textContent = 'Error: ' + (data.error || resp.statusText);
      statusEl.style.color = 'var(--red)';
      btn.disabled = false;
      btn.textContent = 'Import & Scan';
      return;
    }

    _pollImportJob(data.job_id, statusEl, btn);
  } catch (e) {
    statusEl.textContent = 'Request failed: ' + e.message;
    statusEl.style.color = 'var(--red)';
    btn.disabled = false;
    btn.textContent = 'Import & Scan';
  }
}

async function _pollImportJob(jobId, statusEl, btn) {
  _stopImportPoll();

  const poll = async () => {
    let resp, data;
    try {
      resp = await fetch(`/api/findings/import/${jobId}`);
      data = await resp.json();
    } catch (e) {
      statusEl.textContent = 'Lost connection while checking import status: ' + e.message;
      statusEl.style.color = 'var(--red)';
      btn.disabled = false;
      btn.textContent = 'Import & Scan';
      return;
    }

    if (!resp.ok || data.error) {
      statusEl.textContent = 'Error: ' + (data.error || resp.statusText);
      statusEl.style.color = 'var(--red)';
      btn.disabled = false;
      btn.textContent = 'Import & Scan';
      return;
    }

    if (data.status === 'parsing' || data.status === 'storing') {
      const label = data.status === 'parsing' ? 'AI is parsing the report' : 'Storing findings';
      const p = data.progress;
      statusEl.textContent = p ? `${label}... (${p.done}/${p.total})` : `${label}...`;
      btn.textContent = data.status === 'parsing' ? 'Parsing...' : 'Storing...';
      _importPollTimer = setTimeout(poll, 1500);
      return;
    }

    // status === 'done' — the full result payload is returned directly
    if (data.parsed === 0) {
      statusEl.textContent = data.message || 'No findings found in the provided content.';
      statusEl.style.color = 'var(--yellow)';
      btn.disabled = false;
      btn.textContent = 'Import & Scan';
      return;
    }

    const scanned = data.scan_queued ?? 0;
    const pending = data.scan_pending ?? 0;
    let msg = `Parsed ${data.parsed} finding${data.parsed !== 1 ? 's' : ''}.`;
    if (scanned > 0) msg += ` ${scanned} queued for scan.`;
    if (pending > 0) msg += ` ${pending} parked — will test automatically as matching URLs appear in proxy.`;
    if (scanned === 0 && pending === 0 && data.parsed > 0) msg += ' No matching host in proxy yet — browse the target and they will be tested automatically.';
    statusEl.textContent = msg;
    statusEl.style.color = 'var(--ok-fg)';

    renderAllIssues();

    // Parsing is done and the scan is now queued on the server — it runs in the
    // background whether or not this modal stays open. Auto-close and surface the
    // summary as a toast so the operator keeps working while the scan proceeds.
    // (The button previously read "Done" but still bound submitImportFindings,
    // so a click re-imported — repoint it to close instead.)
    const scanning = scanned > 0 || pending > 0;
    btn.textContent = 'Close';
    btn.disabled = false;
    btn.onclick = closeImportFindingsModal;
    showToast(scanning ? msg + ' Scanning in the background.' : msg);
    setTimeout(closeImportFindingsModal, 1200);
  };

  poll();
}

