// ── Extras sub-tabs (Code / FedRAMP / Interactions / Decoder / JWT) ──
function switchExtrasSub(sub) {
  ['code', 'fedramp', 'interactions', 'decoder', 'jwt'].forEach(s => {
    const pane = document.getElementById('extras-sub-' + s);
    const tab  = document.getElementById('st-extras-' + s);
    if (pane) pane.style.display = s === sub ? 'flex' : 'none';
    if (tab)  tab.classList.toggle('on', s === sub);
  });
  if (sub === 'code')         { codeRenderJobList(); if (_codeCurrentId) codeLoadResults(_codeCurrentId); }
  if (sub === 'fedramp')      fedrampLoad();
  if (sub === 'interactions') { interactionsLoadSessions(); _interactionsBadgeClear(); }
  if (sub === 'decoder')      decoderInit();
  if (sub === 'jwt')          jwtToggleSecret();
}

// ── Browse sub-tabs (Manual / Crawl) ─────────────────────────────────────
function switchBrowseSub(sub) {
  const panes = { manual: 'browse-sub-manual', crawl: 'browse-sub-crawl', discovery: 'browse-sub-discovery', logins: 'browse-sub-logins' };
  const tabs  = { manual: 'st-browse-manual', crawl: 'st-browse-crawl', discovery: 'st-browse-discovery', logins: 'st-browse-logins' };
  for (const [key, paneId] of Object.entries(panes)) {
    document.getElementById(paneId).style.display = (key === sub) ? 'block' : 'none';
    document.getElementById(tabs[key]).classList.toggle('on', key === sub);
  }
  if (sub === 'manual')      { loadNamedSessions(); loadNamedBrowsers(); }
  else if (sub === 'crawl')  updateCrawlCookieStatus();
  else if (sub === 'logins') loadLoginProfiles();
}

// ── AI panel (settings) ────────────────────────────────────────────────
async function loadAiPanel() {
  try {
    const [agentsR, graphR, ctxR, tmR, usageR, covR, teleR] = await Promise.all([
      fetch('/api/ai/agents'),
      fetch('/api/service-graph'),
      fetch('/api/ai/app-context'),
      fetch('/api/ai/threat-models'),
      fetch('/api/ai/usage'),
      fetch('/api/coverage'),
      fetch('/api/ai/context'),
    ]);
    const agentsData = await agentsR.json();
    const graphData = await graphR.json();
    const ctxData   = ctxR.ok ? await ctxR.json() : {};
    const tmData    = tmR.ok  ? await tmR.json()  : {};
    const usageData = usageR.ok ? await usageR.json() : {};
    const covData   = covR.ok ? await covR.json() : {};
    const teleData  = teleR.ok ? await teleR.json() : {};

    // App context
    const ctxEl = document.getElementById('ai-app-context');
    if (ctxEl) {
      const hosts = Object.keys(ctxData);
      if (!hosts.length) {
        ctxEl.innerHTML = '<div style="color:var(--txt2);font-size:var(--fs-sm)">No app context yet — requires 15+ requests through proxy.</div>';
      } else {
        const _prioColor = {high:'var(--red)',medium:'var(--orange)',low:'var(--txt2)'};
        ctxEl.innerHTML = hosts.map(host => {
          const p = ctxData[host];
          const hyps = (p.vuln_hypotheses || []);
          const ts = p.last_analysed_at ? new Date(p.last_analysed_at * 1000).toLocaleTimeString() : '—';
          return `<div style="background:var(--bg2);border:1px solid var(--bdr);border-radius:4px;
                              padding:12px 14px;margin-bottom:12px;font-size:var(--fs-sm)">
            <div style="display:flex;align-items:center;gap:10px;margin-bottom:8px;flex-wrap:wrap">
              <span style="font-weight:700;color:var(--blue)">${esc(host)}</span>
              ${p.app_type ? `<span style="color:var(--txt2)">${esc(p.app_type)}</span>` : ''}
              ${p.auth_model ? `<span style="background:var(--bg3);border:1px solid var(--bdr);border-radius:3px;padding:1px 7px;color:var(--green)">${esc(p.auth_model)}</span>` : ''}
              <span style="color:var(--txt3);font-size:var(--fs-xs);margin-left:auto">analysed ${esc(ts)} · ${p.analysis_count||0}x · ${p.entry_count_at_analysis||0} reqs</span>
            </div>
            ${p.resource_types?.length ? `<div style="margin-bottom:6px"><span style="color:var(--txt2)">Resources: </span>${p.resource_types.map(r=>`<span style="background:var(--bg3);border-radius:3px;padding:1px 6px;margin-right:4px">${esc(r)}</span>`).join('')}</div>` : ''}
            ${p.privilege_levels?.length ? `<div style="margin-bottom:6px"><span style="color:var(--txt2)">Roles: </span>${p.privilege_levels.map(r=>`<span style="background:var(--bg3);border-radius:3px;padding:1px 6px;margin-right:4px">${esc(r)}</span>`).join('')}</div>` : ''}
            ${p.interesting_flows?.length ? `<div style="margin-bottom:8px;color:var(--txt2)">Flows: ${p.interesting_flows.slice(0,4).map(f=>`<em>${esc(f)}</em>`).join(' · ')}</div>` : ''}
            ${hyps.length ? `
              <div style="font-weight:600;margin-bottom:4px;color:var(--txt2)">Vulnerability hypotheses (${hyps.length})</div>
              ${hyps.map(h => {
                const statusBadge = `<button onclick="exploreHypothesis(${jsArg(host)},${jsArg(h.attack_type)},${jsArg(h.endpoint)},${jsArg(h.parameter)},${jsArg(h.rationale)})"
                                style="font-size:var(--fs-xs);padding:1px 6px;background:var(--acc);color:var(--on-acc);border:none;border-radius:3px;cursor:pointer">Explore in Copilot</button>`;
                return `
                <div style="display:flex;align-items:baseline;gap:8px;padding:3px 0;border-top:1px solid var(--line)">
                  <span style="color:${_prioColor[h.priority]||'var(--txt2)'};font-size:var(--fs-xs);text-transform:uppercase;width:44px;flex-shrink:0">${esc(h.priority)}</span>
                  <span style="color:var(--orange);width:90px;flex-shrink:0;font-family:monospace">${esc(h.attack_type)}</span>
                  <span style="color:var(--txt);font-family:monospace;white-space:nowrap">${esc(h.endpoint)}</span>
                  ${h.parameter !== '*' ? `<span style="color:var(--blue)">[${esc(h.parameter)}]</span>` : ''}
                  <span style="color:var(--txt2);font-size:var(--fs-xs);flex:1">${esc(h.rationale)}</span>
                  ${statusBadge}
                </div>`;
              }).join('')}` : '<div style="color:var(--txt3);font-size:var(--fs-xs)">No hypotheses yet.</div>'}
          </div>`;
        }).join('');
      }
    }

    // Threat models
    const tmEl = document.getElementById('ai-threat-models');
    if (tmEl) {
      const tmHosts = Object.keys(tmData);
      if (!tmHosts.length) {
        tmEl.innerHTML = '<div style="color:var(--txt2);font-size:var(--fs-sm)">No threat model yet — requires 15+ requests through proxy.</div>';
      } else {
        tmEl.innerHTML = tmHosts.map(host => {
          const m = tmData[host];
          const ts = m.last_analysed_at ? new Date(m.last_analysed_at * 1000).toLocaleTimeString() : '—';
          const _section = (label, items, color) => items?.length
            ? `<div style="margin-bottom:6px">
                <span style="color:var(--txt2);font-weight:600">${label}: </span>
                <ul style="margin:4px 0 0 0;padding-left:18px">
                  ${items.map(i => `<li style="color:${color};padding:1px 0">${esc(i)}</li>`).join('')}
                </ul>
               </div>`
            : '';
          return `<div style="background:var(--bg2);border:1px solid var(--bdr);border-radius:4px;
                              padding:12px 14px;margin-bottom:12px;font-size:var(--fs-sm)">
            <div style="display:flex;align-items:center;gap:10px;margin-bottom:8px;flex-wrap:wrap">
              <span style="font-weight:700;color:var(--blue)">${esc(host)}</span>
              <span style="color:var(--txt3);font-size:var(--fs-xs);margin-left:auto">analysed ${esc(ts)} · ${m.analysis_count||0}x</span>
            </div>
            ${_section('Security invariants', m.security_invariants, 'var(--green)')}
            ${_section('Not vulnerabilities', m.not_vulnerabilities, 'var(--txt2)')}
            ${_section('High-risk surfaces', m.high_risk_surfaces, 'var(--orange)')}
            ${_section('Trust boundaries', m.trust_boundaries, 'var(--txt)')}
          </div>`;
        }).join('');
      }
    }

    // Service graph
    const graphEl = document.getElementById('ai-service-graph');
    if (graphEl && graphData.groups) {
      const multiGroups = graphData.groups.filter(g => g.hosts.length > 1);
      if (!multiGroups.length) {
        graphEl.innerHTML = `<div style="color:var(--txt2);font-size:var(--fs-sm)">
          No multi-host groups detected yet. Browse the application to accumulate traffic.
        </div>`;
      } else {
        graphEl.innerHTML = multiGroups.map(g => `
          <div style="background:var(--bg2);border:1px solid var(--bdr);border-radius:4px;
                      padding:10px 14px;margin-bottom:10px;font-size:var(--fs-sm)">
            <div style="display:flex;align-items:center;gap:8px;margin-bottom:6px">
              <span style="color:var(--txt2)">Group</span>
              <code style="color:var(--orange)">${esc(g.id)}</code>
              ${g.manually_managed ? '<span style="color:var(--blue);font-size:var(--fs-xs)">[manual]</span>' : ''}
            </div>
            <div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:6px">
              ${g.hosts.map(h => `
                <span style="background:var(--bg3);border:1px solid var(--bdr);border-radius:3px;
                             padding:2px 8px;color:var(--txt)">
                  ${esc(h)}
                  <button onclick="splitHost(${jsArg(h)})" style="background:none;border:none;
                    color:var(--txt3);cursor:pointer;font-size:var(--fs-xs);padding:0 0 0 4px"
                    title="Split out of group">✕</button>
                </span>`).join('')}
            </div>
            <div style="color:var(--txt3);font-size:var(--fs-xs)">${esc(g.detection_signals.slice(-3).join(' · '))}</div>
          </div>`).join('') +
          `<div style="margin-top:8px;display:flex;gap:8px;align-items:center">
            <input id="merge-host-a" placeholder="host-a.example.com"
              style="flex:1;background:var(--bg2);border:1px solid var(--bdr);color:var(--txt);
                     padding:4px 8px;border-radius:3px;font-size:var(--fs-sm)">
            <input id="merge-host-b" placeholder="host-b.example.com"
              style="flex:1;background:var(--bg2);border:1px solid var(--bdr);color:var(--txt);
                     padding:4px 8px;border-radius:3px;font-size:var(--fs-sm)">
            <button class="tbtn" onclick="mergeHosts()">Merge</button>
          </div>`;
      }
    }

    // Payload sources
    const payloadEl = document.getElementById('ai-payload-sources');
    if (payloadEl && agentsData.payload_files) {
      payloadEl.innerHTML = `
        <table style="width:100%;border-collapse:collapse;font-size:var(--fs-sm)">
          <thead>
            <tr style="color:var(--txt2);border-bottom:1px solid var(--bdr)">
              <th style="text-align:left;padding:4px 8px;font-weight:500">File</th>
              <th style="text-align:left;padding:4px 8px;font-weight:500">Categories</th>
              <th style="text-align:right;padding:4px 8px;font-weight:500">Total payloads</th>
            </tr>
          </thead>
          <tbody>
            ${agentsData.payload_files.map(f => `
              <tr style="border-bottom:1px solid var(--line)">
                <td style="padding:5px 8px;font-family:monospace;color:var(--orange)">${esc(f.file)}</td>
                <td style="padding:5px 8px;color:var(--txt2)">${esc(f.groups.join(', '))}</td>
                <td style="padding:5px 8px;text-align:right;color:var(--txt)">${f.count}</td>
              </tr>`).join('')}
          </tbody>
        </table>`;
    }

    // LLM usage (round 3-F recorder)
    const usageEl = document.getElementById('ai-usage');
    if (usageEl && usageData && usageData.totals) {
      const t = usageData.totals;
      if (!t.calls) {
        usageEl.innerHTML = '<div style="color:var(--txt2);font-size:var(--fs-sm)">No LLM calls recorded yet.</div>';
      } else {
        const _card = (label, value, color) => `
          <div style="background:var(--bg2);border:1px solid var(--bdr);border-radius:4px;padding:8px 12px;min-width:96px">
            <div style="font-size:var(--fs-xs);text-transform:uppercase;letter-spacing:.4px;color:var(--txt2)">${label}</div>
            <div style="font-size:var(--fs-lg);font-weight:700;color:${color}">${value}</div>
          </div>`;
        const errors = (t.throttled||0)+(t.provider_error||0)+(t.unavailable||0)+(t.caller_error||0);
        const _oc = {ok:'var(--green)', cache_hit:'var(--blue)', safety_block:'var(--orange)',
                     throttled:'var(--orange)', provider_error:'var(--red)',
                     unavailable:'var(--red)', caller_error:'var(--red)'};
        const _miniTable = (title, obj) => Object.keys(obj||{}).length ? `
          <div style="flex:1;min-width:220px">
            <div style="font-weight:600;color:var(--txt2);margin-bottom:4px">${title}</div>
            ${Object.entries(obj).sort((a,b)=>b[1]-a[1]).map(([k,v])=>`
              <div style="display:flex;justify-content:space-between;padding:1px 0;font-size:var(--fs-xs)">
                <span style="color:var(--txt);font-family:monospace">${esc(k)}</span>
                <span style="color:var(--txt2)">${v}</span>
              </div>`).join('')}
          </div>` : '';
        const recent = (usageData.recent||[]).slice(-20).reverse();
        usageEl.innerHTML = `
          <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px">
            ${_card('Calls', t.calls, 'var(--txt)')}
            ${_card('OK', t.ok||0, 'var(--green)')}
            ${_card('Cache hits', t.cache_hit||0, 'var(--blue)')}
            ${_card('Safety blocks', t.safety_block||0, 'var(--orange)')}
            ${_card('Errors', errors, 'var(--red)')}
            ${_card('Tokens in/out', `${t.input_tokens||0} / ${t.output_tokens||0}`, 'var(--txt)')}
            ${_card('Avg latency', `${t.latency_ms_avg||0} ms`, 'var(--txt)')}
          </div>
          <div style="display:flex;gap:24px;flex-wrap:wrap;margin-bottom:10px">
            ${_miniTable('By purpose', usageData.by_purpose)}
            ${_miniTable('By model', usageData.by_model)}
          </div>
          ${recent.length ? `
          <table style="width:100%;border-collapse:collapse;font-size:var(--fs-xs)">
            <thead><tr style="color:var(--txt2);border-bottom:1px solid var(--bdr)">
              <th style="text-align:left;padding:3px 6px;font-weight:500">Time</th>
              <th style="text-align:left;padding:3px 6px;font-weight:500">Purpose</th>
              <th style="text-align:left;padding:3px 6px;font-weight:500">Model</th>
              <th style="text-align:left;padding:3px 6px;font-weight:500">Outcome</th>
              <th style="text-align:right;padding:3px 6px;font-weight:500">Tokens</th>
              <th style="text-align:right;padding:3px 6px;font-weight:500">ms</th>
              <th style="text-align:left;padding:3px 6px;font-weight:500">Error</th>
            </tr></thead>
            <tbody>${recent.map(e=>`
              <tr style="border-bottom:1px solid var(--line)">
                <td style="padding:3px 6px;color:var(--txt3)">${esc(e.ts||'')}</td>
                <td style="padding:3px 6px;color:var(--txt);font-family:monospace">${esc(e.purpose||'')}</td>
                <td style="padding:3px 6px;color:var(--txt2);font-family:monospace">${esc(e.model||'')}</td>
                <td style="padding:3px 6px;color:${_oc[e.outcome]||'var(--txt2)'}">${esc(e.outcome||'')}</td>
                <td style="padding:3px 6px;text-align:right;color:var(--txt2)">${(e.input_tokens||0)+(e.output_tokens||0)}</td>
                <td style="padding:3px 6px;text-align:right;color:var(--txt2)">${Math.round(e.latency_ms||0)}</td>
                <td style="padding:3px 6px;color:var(--txt3);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:220px" title="${esc(e.error_excerpt||'')}">${esc(e.error_excerpt||'')}</td>
              </tr>`).join('')}</tbody>
          </table>` : ''}
          ${usageData.response_cache ? `<div style="margin-top:8px;color:var(--txt3);font-size:var(--fs-xs)">Response cache: ${usageData.response_cache.enabled?'on':'off'} · ${usageData.response_cache.entries} entries · ${usageData.response_cache.hits} hits / ${usageData.response_cache.misses} misses</div>` : ''}
          ${teleData.purposes && Object.keys(teleData.purposes).length ? `
          <div style="margin-top:10px;font-weight:600;color:var(--txt2);margin-bottom:4px">Prompt context by purpose (request bytes)</div>
          <table style="width:100%;border-collapse:collapse;font-size:var(--fs-xs)">
            <thead><tr style="color:var(--txt2);border-bottom:1px solid var(--bdr)">
              <th style="text-align:left;padding:3px 6px;font-weight:500">Purpose</th>
              <th style="text-align:right;padding:3px 6px;font-weight:500">Calls</th>
              <th style="text-align:right;padding:3px 6px;font-weight:500">Avg bytes</th>
              <th style="text-align:right;padding:3px 6px;font-weight:500">p50</th>
              <th style="text-align:right;padding:3px 6px;font-weight:500">p90</th>
            </tr></thead>
            <tbody>${Object.entries(teleData.purposes).map(([k,v])=>`
              <tr style="border-bottom:1px solid var(--line)">
                <td style="padding:3px 6px;color:var(--txt);font-family:monospace">${esc(k)}</td>
                <td style="padding:3px 6px;text-align:right;color:var(--txt2)">${v.calls}</td>
                <td style="padding:3px 6px;text-align:right;color:var(--txt2)">${v.prompt_bytes_avg}</td>
                <td style="padding:3px 6px;text-align:right;color:var(--txt2)">${v.prompt_bytes_p50}</td>
                <td style="padding:3px 6px;text-align:right;color:var(--txt2)">${v.prompt_bytes_p90}</td>
              </tr>`).join('')}</tbody>
          </table>` : ''}
        `;
      }
    }
    renderCoverage(covData);
    renderValidatorVerdicts();

  } catch(e) {
    console.error('loadAiPanel:', e);
  }
}

async function clearAiUsage() {
  const r = await fetch('/api/ai/usage/clear', {method: 'POST'});
  if (r.ok) { showToast('LLM usage counters cleared'); loadAiPanel(); }
  else showToast('Clear failed');
}

// ── Coverage ledger (3-H) ─────────────────────────────────────────────────────
async function renderValidatorVerdicts() {
  const el = document.getElementById('ai-validator-verdicts');
  if (!el) return;
  let data = {};
  try {
    const r = await fetch('/api/ai/validator-verdicts?limit=50');
    data = r.ok ? await r.json() : {};
  } catch (_) { return; }
  const rows = data.verdicts || [];
  if (!rows.length) {
    el.innerHTML = '<div style="color:var(--txt2);font-size:var(--fs-sm)">No rejected or held candidates yet.</div>';
    return;
  }
  const _vc = {rejected:'var(--txt2)', held_for_review:'var(--orange)', error:'var(--red)'};
  const chips = Object.entries(data.counts || {}).map(([k, v]) =>
    `<span style="background:var(--bg3);border:1px solid var(--bdr);border-radius:3px;padding:1px 6px;margin-right:4px">${esc(k)}: ${v}</span>`).join('');
  const body = rows.map(v => `<tr>
      <td style="padding:2px 6px;color:var(--txt3)">${esc(new Date(v.ts * 1000).toLocaleTimeString())}</td>
      <td style="padding:2px 6px;color:${_vc[v.verdict] || 'var(--txt)'}">${esc(v.verdict)}</td>
      <td style="padding:2px 6px">${esc(v.attack_type)}</td>
      <td style="padding:2px 6px">${esc(v.category)}</td>
      <td style="padding:2px 6px">${Number(v.confidence).toFixed(2)}</td>
      <td style="padding:2px 6px;font-family:monospace">${esc(v.method)} ${esc(v.url)}</td>
      <td style="padding:2px 6px;color:var(--txt2)" title="${esc(v.reason)}">${esc(v.title)}</td>
    </tr>`).join('');
  el.innerHTML = `<div style="margin-bottom:6px;font-size:var(--fs-sm)">${chips}</div>
    <table style="width:100%;font-size:var(--fs-sm);border-collapse:collapse">
      <thead><tr style="color:var(--txt2);text-align:left">
        <th style="padding:2px 6px">time</th><th style="padding:2px 6px">verdict</th>
        <th style="padding:2px 6px">class</th><th style="padding:2px 6px">reason</th>
        <th style="padding:2px 6px">conf</th><th style="padding:2px 6px">endpoint</th>
        <th style="padding:2px 6px">title</th></tr></thead>
      <tbody>${body}</tbody></table>`;
}

async function clearValidatorVerdicts() {
  await fetch('/api/ai/validator-verdicts/clear', {method: 'POST'});
  renderValidatorVerdicts();
}

async function renderCoverage(covData) {
  const covEl = document.getElementById('ai-coverage');
  if (!covEl || !covData || !covData.hosts) return;
  const hosts = Object.keys(covData.hosts);
  if (!hosts.length) {
    covEl.innerHTML = '<div style="color:var(--txt2);font-size:var(--fs-sm)">No coverage recorded yet — run a scan.</div>';
    return;
  }
  const _oc = {reported:'var(--green)', no_issue_found:'var(--blue)', ruled_out:'var(--txt)', waived:'var(--txt3)',
               not_applicable:'var(--txt3)', needs_follow_up:'var(--orange)'};
  covEl.innerHTML = hosts.map(h => {
    const d = covData.hosts[h];
    const chips = Object.entries(d.outcomes).map(([k, v]) =>
      `<span style="background:var(--bg3);border:1px solid var(--bdr);border-radius:3px;padding:1px 6px;margin-right:4px;color:${_oc[k]||'var(--txt)'}">${esc(k)}: ${v}</span>`).join('');
    const gaps = (d.needs_follow_up || []).map(g =>
      `<div style="color:var(--orange);font-size:var(--fs-xs);padding:1px 0;font-family:monospace">${esc(g)}</div>`).join('');
    return `<div style="background:var(--bg2);border:1px solid var(--bdr);border-radius:4px;
                        padding:12px 14px;margin-bottom:12px;font-size:var(--fs-sm)">
      <div style="display:flex;align-items:center;gap:10px;margin-bottom:8px;flex-wrap:wrap">
        <span style="font-weight:700;color:var(--blue)">${esc(h)}</span>
        <span style="color:var(--txt2)">${d.entries} covered class${d.entries === 1 ? '' : 'es'}</span>
        <span style="color:var(--green)">${d.findings} finding${d.findings === 1 ? '' : 's'}</span>
        <span style="color:var(--txt3);font-size:var(--fs-xs);margin-left:auto">updated ${esc(d.last_updated_at)}</span>
      </div>
      <div style="margin-bottom:6px">${chips}</div>
      ${gaps ? `<div style="font-weight:600;color:var(--txt2);margin-bottom:2px">Open follow-ups (covered, but not settled)</div>${gaps}` : ''}
    </div>`;
  }).join('');
}

// Endpoint × class list: what applies to each captured endpoint and is still
// missing. Rows come from captured traffic, so buttons carry an index into
// _covPlan and the text is always escaped.
let _covPlan = [];
async function loadCoveragePlan() {
  const el = document.getElementById('ai-coverage-plan');
  if (!el) return;
  const r = await fetch('/api/coverage/plan');
  if (!r.ok) { showToast('Could not load the coverage plan', true); return; }
  const plan = await r.json();
  _covPlan = plan.surfaces || [];
  const t = plan.totals || {};
  if (!_covPlan.length) {
    el.innerHTML = '<div style="color:var(--txt2);font-size:var(--fs-sm)">No in-scope endpoint captured yet.</div>';
    return;
  }
  const color = {untested:'var(--txt2)', open:'var(--orange)', waived:'var(--txt3)'};
  const rows = _covPlan.map((s, i) => {
    const items = s.classes.map((c, j) => c.state === 'tested' ? '' :
      `<button type="button" onclick="waiveCoverage(${i},${j})" title="${esc(c.state + (c.why ? ': ' + c.why : ''))}"
         style="font-size:var(--fs-xs);background:var(--bg3);border:1px solid var(--bdr);border-radius:3px;padding:1px 6px;margin:0 4px 3px 0;color:${color[c.state] || 'var(--txt)'};${c.state === 'waived' ? 'text-decoration:line-through' : ''}">${esc(c.risk_area)}</button>`).join('');
    return items ? `<div style="padding:5px 0;border-top:1px solid var(--bdr)">
      <div style="font-family:monospace;font-size:var(--fs-sm)">${esc(s.method)} ${esc(s.host)}${esc(s.path)}</div>
      <div style="margin-top:3px">${items}</div></div>` : '';
  }).join('');
  el.innerHTML = `<div style="font-size:var(--fs-sm);color:var(--txt2);margin-bottom:4px">${Number(t.untested) || 0} untested, ${Number(t.open) || 0} open, ${Number(t.tested) || 0} tested, ${Number(t.waived) || 0} waived${plan.truncated ? ' (newest endpoints only)' : ''}. Click a class to waive it with a reason, or to undo a waiver.</div>${rows}`;
}

async function waiveCoverage(i, j) {
  const s = _covPlan[i];
  const c = s && s.classes[j];
  if (!c) return;
  const undo = c.state === 'waived';
  let reason = '';
  if (!undo) {
    reason = (prompt('Why will ' + c.risk_area + ' not be tested on ' + s.method + ' ' + s.path + '?') || '').trim();
    if (!reason) return;
  }
  const r = await fetch('/api/coverage/waive', {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify({method: s.method, host: s.host, path: s.path, op: s.op, risk_area: c.risk_area, reason, undo}),
  });
  if (!r.ok) { showToast('Could not save the waiver', true); return; }
  await loadCoveragePlan();
}

async function mergeHosts() {
  const a = document.getElementById('merge-host-a')?.value.trim();
  const b = document.getElementById('merge-host-b')?.value.trim();
  if (!a || !b) { showToast('Enter both hosts'); return; }
  const r = await fetch('/api/service-graph/merge', {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify({host_a: a, host_b: b}),
  });
  if (r.ok) { showToast(`Merged ${a} and ${b}`); loadAiPanel(); }
  else showToast('Merge failed');
}

async function splitHost(host) {
  const r = await fetch('/api/service-graph/split', {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify({host}),
  });
  if (r.ok) { showToast(`Split ${host} into its own group`); loadAiPanel(); }
  else showToast('Split failed');
}

