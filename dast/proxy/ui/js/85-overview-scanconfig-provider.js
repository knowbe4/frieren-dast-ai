// ── overview dashboard ─────────────────────────────────────────────────

// Starts with what waits for the user, then the worst findings. Findings are
// counted the way the Findings view does, so both screens show the same numbers.
async function loadOverview() {
  const get = url => fetch(url).then(r => { if (!r.ok) throw new Error(`${url} answered ${r.status}`); return r.json(); });
  let status, agents, totals, queue;
  try {
    [status, agents, totals, queue] = await Promise.all(['/api/status', '/api/ai/agents', '/api/overview', '/api/scan-queue'].map(get));
  } catch (e) {
    _ovSet('ov-todo', `<div class="ov-row"><span class="tag warn">Not updated</span><span class="grow">The dashboard did not answer.</span>
      <button class="tbtn" onclick="loadOverview()">Try again</button></div>`);
    // Do not leave the other panels showing stale numbers next to the "Not updated" row.
    ['ov-findings', 'ov-severity', 'ov-activity', 'ov-agents'].forEach(id => _ovSet(id, '<p class="ov-calm">Not updated.</p>'));
    _ovSet('ov-agents-count', '—');
    return;
  }
  _buildIssuesList();
  const open = _findingsAll.filter(item => _findingInState(item, 'open'));
  const count = (sev, state) => open.filter(i => (!sev || i.sev === sev) && (!state || i.state === state)).length;
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many || one + 's'}`;

  const todo = [];
  const add = (tag, label, text, button, action) => todo.push(`<div class="ov-row"><span class="tag ${tag}">${label}</span>
    <span class="grow">${esc(text)}</span><button class="tbtn" onclick="${action}">${button}</button></div>`);
  const waiting = Object.keys(_cpPaused).length;
  if (waiting) add('warn', 'Copilot', `${plural(waiting, 'conversation is', 'conversations are')} waiting for your answer`, 'Open Copilot', 'cpBannerGoto()');
  for (const sev of ['critical', 'high']) {
    const n = count(sev, 'confirmed');
    if (n) add('bad', _SEV_LABEL[sev], plural(n, 'confirmed finding'), 'See', `openFindings('confirmed','${sev}')`);
  }
  if (count('', 'review')) add('warn', 'Review', `${plural(count('', 'review'), 'finding', 'findings')} not confirmed yet. Check the evidence`, 'Review', "openFindings('review')");
  if (queue.paused) add('warn', 'Scan', 'The scan queue is paused', 'Open queue', "navigate('overview','scan')");
  else if (queue.window && !queue.window.open) add('info', 'Scan', 'Scans wait for the testing hours', 'Testing hours', "navigate('settings','scope')");
  if (!status.ai_enabled) add('info', 'AI', 'Not connected. Scans run without AI until it is', 'Connect', "navigate('settings','ai')");
  if (totals.pending_imports) add('info', 'Import', `${plural(totals.pending_imports, 'imported finding waits', 'imported findings wait')} for traffic to its address`, 'Browse', "navigate('discover','browse')");
  if (!totals.total_requests) add('info', 'Start', 'No traffic yet. Browse the target so Frieren has requests to test', 'Browse', "navigate('discover','browse')");
  _ovSet('ov-todo', todo.join('') || '<p class="ov-calm">Nothing is waiting for you.</p>');

  const top = open.slice(0, 8);
  _ovSet('ov-findings', top.length ? top.map(item => {
    const where = item.host + (entries[item.entryId]?.path || '');
    return `<button type="button" class="ov-row" data-entry-id="${esc(item.entryId)}" data-finding-idx="${item.index}"
      onclick="goToFinding(${jsArg(item.entryId)},${jsArg(item.f.title)})">
      <span class="fl-dot s${_SEV_CLASS[item.sev]}"></span><span class="ov-sev">${_SEV_LABEL[item.sev]}</span>
      <span class="grow ov-title">${esc(item.f.title)}</span><span class="ov-host" title="${esc(where)}">${esc(where)}</span>
      ${item.state === 'review' ? '<span class="tag warn">Needs review</span>' : ''}</button>`;
    }).join('')
      + (open.length > top.length ? `<button type="button" class="link" onclick="openFindings('open')">See all ${open.length}</button>` : '')
    : '<p class="ov-calm">No findings yet.</p>');

  const most = Math.max(1, ..._SEV_ORDER.map(sev => count(sev)));
  _ovSet('ov-severity', _SEV_ORDER.map(sev => {
    const n = count(sev);
    return `<button type="button" class="ov-bar" ${n ? '' : 'disabled'} onclick="openFindings('open','${sev}')" title="${plural(n, 'open finding')}">
      <span>${_SEV_LABEL[sev]}</span><span class="ov-track"><i class="s${_SEV_CLASS[sev]}" style="width:${n / most * 100}%"></i></span><b>${n}</b></button>`;
  }).join(''));

  _ovSet('ov-activity', [
    ['Requests recorded', totals.total_requests], ['Hosts', totals.unique_hosts], ['Endpoints scanned', totals.ai_scanned],
    ['No problem found', totals.ai_rejected], ['Scans running', queue.running_count], ['Scans waiting', queue.pending_count],
  ].map(([name, value]) => `<div><dt>${name}</dt><dd>${esc(Number(value || 0).toLocaleString('en-US'))}</dd></div>`).join(''));

  const list = agents.agents || [];
  _ovSet('ov-agents-count', String(list.length));
  _ovSet('ov-agents', list.map(a => `<span class="tag muted">${esc(a.name)}</span>`).join(' '));
}

// Redraws only on a change, so a refresh does not take the focus away.
const _ovDrawn = Object.create(null);
function _ovSet(id, html) {
  if (_ovDrawn[id] === html) return;
  _ovDrawn[id] = html;
  document.getElementById(id).innerHTML = html;
}

// ── scan config (engine settings) ─────────────────────────────────────
// Fill the primary/fast/validation model dropdowns from the backend's named
// presets (dast.config.settings.model_presets) — never hardcode a model
// ARN/name in the UI.
function populateModelPresets(presets) {
  const opts = presets.map(p => `<option value="${p.id}">${p.label}</option>`).join('');
  const setSelect = (elId, prefix) => {
    const el = document.getElementById(elId);
    if (!el) return;
    const prev = el.value;                       // preserve selection across repopulation
    el.innerHTML = (prefix || '') + opts;
    // Restore the prior value if it still exists among the new options.
    if (prev && [...el.options].some(o => o.value === prev)) el.value = prev;
  };
  setSelect('sc-model-id', '');
  setSelect('sc-fast-model-id', '<option value="">(use primary model)</option>');
  setSelect('sc-validation-model-id', '<option value="">(use primary model)</option>');
  // The free-text primary field (Anthropic/OpenAI/gateway) offers the same list
  // as autocomplete suggestions via a <datalist>, while staying free-text.
  const dl = document.getElementById('sc-model-list');
  if (dl) dl.innerHTML = opts;
}

// Fetch the model catalogue for the ACTIVE provider and repopulate the dropdowns.
// The backend returns provider-appropriate models (Anthropic/OpenAI/gateway live
// APIs; Bedrock static presets), so the Fast/Validation dropdowns no longer show
// Claude tiers when, e.g., OpenAI is selected. Falls back silently to whatever
// presets loadScanConfig already placed if the endpoint is unreachable.
async function loadProviderModels() {
  try {
    const r = await fetch('/api/ai/models');
    if (!r.ok) return;
    const data = await r.json();
    const isLocal = (document.getElementById('sc-ai-provider') || {}).value === 'local';
    const isGlm = (document.getElementById('sc-ai-provider') || {}).value === 'glm';
    let models = Array.isArray(data.models) ? data.models : [];
    if (!isLocal) _localModelsLive = false;
    if (isLocal) {
      // Embedding models (nomic-embed-text, ...) cannot drive the scanner.
      models = models.filter(m => !/embed/i.test(m.id));
      _localModelsLive = data.source === 'live' && models.length > 0;
      updateLocalStatus(data, models);
    }
    if (isGlm) {
      // GLM's catalogue lists non-chat entries (embedding-3, cogview-*,
      // cogvideo-*) that cannot drive the scanner.
      models = models.filter(m => !/embedding|cogview|cogvideo/i.test(m.id));
    }
    if (models.length) {
      populateModelPresets(models);
      // Re-apply saved primary + tiered selections now that provider-specific
      // options exist (repopulating the <select> can otherwise drop them).
      const cfg = await fetch('/api/scan-config').then(x => x.json()).catch(() => ({}));
      const primary = document.getElementById('sc-model-id');
      const fast = document.getElementById('sc-fast-model-id');
      const val  = document.getElementById('sc-validation-model-id');
      if (primary && cfg.model_id && [...primary.options].some(o => o.value === cfg.model_id)) primary.value = cfg.model_id;
      if (fast && cfg.fast_model_id && [...fast.options].some(o => o.value === cfg.fast_model_id)) fast.value = cfg.fast_model_id;
      if (val && cfg.validation_model_id && [...val.options].some(o => o.value === cfg.validation_model_id)) val.value = cfg.validation_model_id;
      if (isLocal && primary && cfg.model_id && ![...primary.options].some(o => o.value === cfg.model_id)) {
        // Keep the configured model visible even if the server no longer lists it.
        const missing = document.createElement('option');
        missing.value = cfg.model_id;
        missing.textContent = `${cfg.model_id} (not installed on the server)`;
        primary.prepend(missing);
        primary.value = cfg.model_id;
      }
    }
    // The installed-model list is known now: switch Local to the dropdown.
    if (isLocal) onProviderChange();
  } catch (e) { console.error('loadProviderModels:', e); }
}

// True once the local server answered with at least one chat model; until then
// (or if it is down) the Local model field stays free-text.
let _localModelsLive = false;

function updateLocalStatus(data, chatModels) {
  const el = document.getElementById('sc-local-status');
  if (!el) return;
  if (data.source === 'live') {
    const count = chatModels.length;
    el.textContent = count
      ? `● Server reachable · ${count} chat model${count === 1 ? '' : 's'} installed`
      : '● Server reachable · no chat model installed (pull one, e.g. qwen2.5-coder:14b)';
    el.style.color = count ? 'var(--green)' : 'var(--orange)';
  } else {
    el.textContent = '● Server not reachable — start it, or check the URL and Apply Provider';
    el.style.color = 'var(--red)';
    el.title = data.error || '';
  }
}

async function loadScanConfig() {
  try {
    const r = await fetch('/api/scan-config');
    if (!r.ok) return;
    const c = await r.json();
    const s = v => document.getElementById(v);
    if (s('sc-workers'))           s('sc-workers').value           = c.workers            ?? 2;
    if (s('sc-probe-concurrency')) s('sc-probe-concurrency').value = c.probe_concurrency  ?? 4;
    if (s('sc-passive-enabled'))   s('sc-passive-enabled').checked = c.passive_enabled    ?? true;
    if (s('sc-passive-ai'))        s('sc-passive-ai').checked      = c.passive_ai         ?? true;
    if (s('sc-passive-aggressive')) s('sc-passive-aggressive').checked = c.passive_aggressive_rules ?? false;
    if (s('sc-active-enabled'))    s('sc-active-enabled').checked  = c.active_enabled     ?? true;
    if (s('sc-llm-planner'))       s('sc-llm-planner').checked     = c.llm_planner        ?? true;
    if (s('sc-llm-validator'))     s('sc-llm-validator').checked   = c.llm_validator      ?? true;
    if (s('sc-discovery-llm-classify')) s('sc-discovery-llm-classify').checked = c.discovery_llm_classify ?? false;
    if (s('sc-probe-diff'))        s('sc-probe-diff').checked      = c.probe_diff          ?? false;
    if (s('sc-variant-hunt'))      s('sc-variant-hunt').checked    = c.variant_hunt        ?? false;
    if (s('sc-test-sign-in'))      s('sc-test-sign-in').checked    = c.test_sign_in        ?? false;
    if (s('sc-ai-response-cache')) s('sc-ai-response-cache').checked = c.ai_response_cache ?? false;
    if (s('sc-noise-profile'))     s('sc-noise-profile').value     = c.noise_profile      ?? 'off';
    if (s('sc-noise-ua'))          s('sc-noise-ua').value          = c.noise_user_agent   ?? '';
    if (s('sc-oob-backend'))       s('sc-oob-backend').value       = c.oob_backend        ?? 'local';
    if (s('sc-interactsh-url'))    s('sc-interactsh-url').value    = c.interactsh_server_url ?? '';
    if (s('sc-interactsh-token-set')) s('sc-interactsh-token-set').style.display = c.interactsh_token_set ? 'inline' : 'none';
    if (s('sc-oob-status')) {
      const st = c.oob_status || {};
      s('sc-oob-status').textContent = st.backend === 'interactsh'
        ? (st.registered ? `Registered — callbacks to *.${st.interaction_host}`
                         : 'Not registered yet — registers on the first active scan (falls back to local on failure)')
        : '';
    }
    if (s('sc-llm-call-budget'))   s('sc-llm-call-budget').value   = c.llm_call_budget || '';
    if (s('sc-llm-cost-budget'))   s('sc-llm-cost-budget').value   = c.llm_cost_budget_usd || '';
    if (s('sc-llm-prices'))        s('sc-llm-prices').value        = llmPricesText(c.llm_prices);
    refreshLlmBudgetStatus();
    // Populate the model presets from the backend (dast.config.settings) —
    // the UI never hardcodes a model ARN/name.
    populateModelPresets(c.model_presets ?? []);
    if (s('sc-model-id') && c.model_id) s('sc-model-id').value = c.model_id;
    if (s('sc-model-freeform') && c.model_id) s('sc-model-freeform').value = c.model_id;
    if (s('sc-fast-model-id'))       s('sc-fast-model-id').value       = c.fast_model_id       ?? '';
    if (s('sc-validation-model-id')) s('sc-validation-model-id').value = c.validation_model_id ?? '';
    // Provider fields (API keys are never returned — only *_set booleans).
    const uiProvider = uiProviderFor(c);
    if (s('sc-ai-provider'))    s('sc-ai-provider').value    = uiProvider;
    if (s('sc-anthropic-url'))  s('sc-anthropic-url').value  = c.anthropic_base_url ?? '';
    // The OpenAI and Local blocks share the backend base URL; show it in the
    // block that matches what is configured so the other one stays clean.
    if (s('sc-openai-url'))     s('sc-openai-url').value     = uiProvider === 'openai' ? (c.openai_base_url ?? '') : '';
    if (s('sc-local-url') && uiProvider === 'local') {
      s('sc-local-url').value = c.openai_base_url || DEFAULT_LOCAL_URL;
      syncLocalServerPreset(s('sc-local-url').value);
    }
    if (s('sc-glm-url') && uiProvider === 'glm') {
      s('sc-glm-url').value = c.glm_base_url || DEFAULT_GLM_URL;
      syncGlmEndpointPreset(s('sc-glm-url').value);
    }
    if (s('sc-gateway-url'))    s('sc-gateway-url').value    = c.gateway_base_url ?? '';
    if (s('sc-anthropic-key-set')) s('sc-anthropic-key-set').style.display = c.anthropic_api_key_set ? 'block' : 'none';
    if (s('sc-openai-key-set'))    s('sc-openai-key-set').style.display    = c.openai_api_key_set ? 'block' : 'none';
    if (s('sc-glm-key-set'))       s('sc-glm-key-set').style.display       = c.glm_api_key_set ? 'block' : 'none';
    if (typeof onProviderChange === 'function') onProviderChange();
    // Replace the static Claude presets with the active provider's real catalogue.
    loadProviderModels();
    if (s('sc-confidence')) {
      const v = c.confidence_threshold ?? 0.5;
      s('sc-confidence').value = v;
      const lbl = document.getElementById('sc-confidence-val');
      if (lbl) lbl.textContent = parseFloat(v).toFixed(2);
    }
    if (s('sc-budget')) s('sc-budget').value = c.scan_budget_seconds ?? 120;
  } catch(e) {}
}

async function saveScanConfig() {
  const g = id => document.getElementById(id);
  const v = (id, fallback) => { const el = g(id); return el ? el.value : fallback; };
  const chk = (id, fallback) => { const el = g(id); return el ? el.checked : fallback; };
  // NOTE: the primary model is intentionally NOT sent here. It has its own
  // dedicated "Apply" button (saveAiModel); folding it into the Scan Engine save
  // meant applying engine/tier settings silently overwrote the primary model up
  // top with a possibly-stale value. Keep the two concerns decoupled.
  const body = {
    workers:              parseInt(v('sc-workers', 2))           || 2,
    probe_concurrency:    parseInt(v('sc-probe-concurrency', 4)) || 4,
    passive_enabled:      chk('sc-passive-enabled', true),
    passive_ai:           chk('sc-passive-ai', true),
    passive_aggressive_rules: chk('sc-passive-aggressive', false),
    active_enabled:       chk('sc-active-enabled', true),
    llm_planner:          chk('sc-llm-planner', true),
    llm_validator:        chk('sc-llm-validator', true),
    discovery_llm_classify: chk('sc-discovery-llm-classify', false),
    probe_diff:            chk('sc-probe-diff', false),
    variant_hunt:          chk('sc-variant-hunt', false),
    test_sign_in:          chk('sc-test-sign-in', false),
    ai_response_cache:     chk('sc-ai-response-cache', false),
    noise_profile:         v('sc-noise-profile', 'off'),
    noise_user_agent:      v('sc-noise-ua', '').trim(),
    oob_backend:           v('sc-oob-backend', 'local'),
    interactsh_server_url: v('sc-interactsh-url', '').trim(),
    llm_call_budget:       Math.max(0, parseInt(v('sc-llm-call-budget', 0)) || 0),
    llm_cost_budget_usd:   Math.max(0, parseFloat(v('sc-llm-cost-budget', 0)) || 0),
    llm_prices:            v('sc-llm-prices', '').trim(),
    confidence_threshold:  parseFloat(v('sc-confidence', 0.5)),
    fast_model_id:         v('sc-fast-model-id', ''),
    validation_model_id:   v('sc-validation-model-id', ''),
    scan_budget_seconds:   parseInt(v('sc-budget', 300)) || 300,
  };
  // The interactsh token is write-only: sent only when typed (absent = keep).
  const interactshToken = v('sc-interactsh-token', '').trim();
  if (interactshToken) body.interactsh_token = interactshToken;
  try {
    const r = await fetch('/api/scan-config', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify(body),
    });
    const msg = document.getElementById('scan-config-msg');
    if (msg) {
      msg.textContent = r.ok ? 'Applied.' : 'Failed.';
      msg.style.color = r.ok ? 'var(--green)' : 'var(--red)';
      msg.style.display = 'inline';
      setTimeout(() => { msg.style.display = 'none'; }, 2500);
    }
    // Refresh the badge so an updated model/tier shows without a manual reload.
    if (r.ok && typeof loadAiStatus === 'function') loadAiStatus();
    if (r.ok) refreshLlmBudgetStatus();  // the line under the caps still showed the old ones
  } catch(e) {
    console.error('saveScanConfig:', e);
  }
}

// Providers with a fixed, reliable live catalogue use the model dropdown (a
// name picked from the list). Bedrock lists its ARN presets; the internal
// gateway lists its live model NAMES. Anthropic/OpenAI target arbitrary
// (possibly self-hosted) endpoints, so they keep a free-text field for a model
// name the catalogue may not know.
function providerUsesModelDropdown(provider) {
  if (provider === 'local') return _localModelsLive;  // installed models, once listed
  return provider === 'bedrock' || provider === 'gateway';
}

// The active model id comes from the dropdown for Bedrock/gateway, or the
// free-form model-name field for Anthropic/OpenAI.
function currentModelId() {
  const g = id => document.getElementById(id);
  const provider = g('sc-ai-provider') ? g('sc-ai-provider').value : 'bedrock';
  if (providerUsesModelDropdown(provider)) return g('sc-model-id') ? g('sc-model-id').value : '';
  return g('sc-model-freeform') ? g('sc-model-freeform').value.trim() : '';
}

async function saveAiModel() {
  const modelId = currentModelId();
  if (!modelId) return;
  const r = await fetch('/api/scan-config', {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify({ model_id: modelId }),
  });
  const msg = document.getElementById('ai-model-msg');
  if (r.ok) {
    msg.textContent = 'Applied.';
    msg.style.color = 'var(--green)';
  } else {
    msg.textContent = 'Failed.';
    msg.style.color = 'var(--red)';
  }
  msg.style.display = 'inline';
  setTimeout(() => { msg.style.display = 'none'; }, 2500);
  // Refresh the badge so the new model label shows without a manual reload.
  if (r.ok && typeof loadAiStatus === 'function') loadAiStatus();
}

// ── Local model provider ──────────────────────────────────────────────
// "Local model" is saved as the "ollama" provider (the same as
// AI_PROVIDER=ollama): the backend runs it as the "openai" provider with a
// non-public base URL, which is exactly what it treats as local
// (bedrock_client.is_local_provider), and never sends the OpenAI key to it.
// An older config saved as "openai" + a local URL still shows as Local.
// Mirrors providers.is_public_openai.
const DEFAULT_LOCAL_URL = 'http://localhost:11434/v1';

// ── GLM provider ──────────────────────────────────────────────────────
// GLM (Zhipu AI) is a first-class backend provider ("glm") reusing the
// OpenAI translator; only the credentials and endpoint differ. Both official
// endpoints are OpenAI-compatible — international Z.ai and mainland BigModel.
const DEFAULT_GLM_URL = 'https://api.z.ai/api/paas/v4';

// Endpoint preset -> URL field (Custom leaves the URL for the user to type).
function onGlmEndpointChange() {
  const preset = document.getElementById('sc-glm-endpoint');
  const url = document.getElementById('sc-glm-url');
  if (preset && url && preset.value) url.value = preset.value;
}

// Select the preset matching a saved URL, or Custom.
function syncGlmEndpointPreset(url) {
  const preset = document.getElementById('sc-glm-endpoint');
  if (!preset) return;
  const match = [...preset.options].find(o => o.value && o.value === url);
  preset.value = match ? match.value : '';
}

function isPublicOpenAiUrl(url) {
  if (!url) return true;  // empty means the backend default, api.openai.com
  try {
    const host = new URL(url).hostname.toLowerCase();
    return host === 'api.openai.com' || host.endsWith('.openai.com');
  } catch (e) {
    return false;
  }
}

// Which dropdown entry represents a saved backend config.
function uiProviderFor(config) {
  const provider = config.ai_provider || 'bedrock';
  if (provider === 'ollama') return 'local';
  if (provider === 'openai' && !isPublicOpenAiUrl(config.openai_base_url || '')) return 'local';
  return provider;
}

// Server preset -> URL field (Custom leaves the URL for the user to type).
function onLocalServerChange() {
  const preset = document.getElementById('sc-local-server');
  const url = document.getElementById('sc-local-url');
  if (preset && url && preset.value) url.value = preset.value;
}

// Select the preset matching a saved URL, or Custom.
function syncLocalServerPreset(url) {
  const preset = document.getElementById('sc-local-server');
  if (!preset) return;
  const match = [...preset.options].find(o => o.value && o.value === url);
  preset.value = match ? match.value : '';
}

const MODEL_HINTS = {
  bedrock: 'Model used for the LLM planner, validator, and adaptive mutator. Pick from the Bedrock catalogue. Takes effect on the next scan.',
  gateway: 'Model used for the LLM planner, validator, and adaptive mutator. Pick from the gateway catalogue. Takes effect on the next scan.',
  anthropic: 'Model used for the LLM planner, validator, and adaptive mutator. Type the model name (e.g. claude-opus-4-8). Takes effect on the next scan.',
  openai: 'Model used for the LLM planner, validator, and adaptive mutator. Type the model name (e.g. gpt-4o). Takes effect on the next scan.',
  glm: 'Model used for the LLM planner, validator, and adaptive mutator. Pick a GLM model from the catalogue (e.g. glm-4.6) or type a newer name. Takes effect on the next scan.',
  local: 'A model installed on your local server — the suggestions list what it serves (e.g. qwen2.5-coder:14b). Prefer a 14B+ instruct model with tool support. On 16 GB, use one model for every tier. Takes effect on the next scan.',
};

// ── AI provider selection ─────────────────────────────────────────────
// Toggle credential rows + the model input style to match the chosen provider.
// Bedrock uses the ARN preset dropdown; Anthropic/OpenAI use a free-form model
// name field (an ARN is meaningless there).
function onProviderChange() {
  const g = id => document.getElementById(id);
  const provider = g('sc-ai-provider') ? g('sc-ai-provider').value : 'bedrock';
  if (g('provider-anthropic')) g('provider-anthropic').style.display = provider === 'anthropic' ? 'block' : 'none';
  if (g('provider-openai'))    g('provider-openai').style.display    = provider === 'openai'    ? 'block' : 'none';
  if (g('provider-glm'))       g('provider-glm').style.display       = provider === 'glm'       ? 'block' : 'none';
  if (g('provider-gateway'))   g('provider-gateway').style.display   = provider === 'gateway'   ? 'block' : 'none';
  if (g('provider-local'))     g('provider-local').style.display     = provider === 'local'     ? 'block' : 'none';
  if (provider === 'local' && g('sc-local-url') && !g('sc-local-url').value.trim()) {
    g('sc-local-url').value = DEFAULT_LOCAL_URL;
    syncLocalServerPreset(DEFAULT_LOCAL_URL);
  }
  if (provider === 'glm' && g('sc-glm-url') && !g('sc-glm-url').value.trim()) {
    g('sc-glm-url').value = DEFAULT_GLM_URL;
    syncGlmEndpointPreset(DEFAULT_GLM_URL);
  }
  if (g('sc-model-hint')) g('sc-model-hint').textContent = MODEL_HINTS[provider] || MODEL_HINTS.bedrock;
  if (g('sc-model-freeform')) {
    if (provider === 'local') g('sc-model-freeform').placeholder = 'e.g. qwen2.5-coder:14b';
    else if (provider === 'glm') g('sc-model-freeform').placeholder = 'e.g. glm-4.6';
    else g('sc-model-freeform').placeholder = 'e.g. claude-opus-4-8 or gpt-4o';
  }
  const usesDropdown = providerUsesModelDropdown(provider);
  if (g('sc-model-id'))       g('sc-model-id').style.display       = usesDropdown ? '' : 'none';
  if (g('sc-model-freeform')) g('sc-model-freeform').style.display = usesDropdown ? 'none' : '';
  // NOTE: do NOT refresh the model catalogue here — on a mere dropdown change the
  // backend is still on the OLD provider (and may lack the new key), so listing
  // would show stale models. The catalogue refreshes after "Apply Provider".
}

async function saveProvider() {
  const g = id => document.getElementById(id);
  const provider = g('sc-ai-provider').value;
  const msg = g('ai-provider-msg');
  const isLocal = provider === 'local';
  const localUrl = g('sc-local-url') ? (g('sc-local-url').value.trim() || DEFAULT_LOCAL_URL) : DEFAULT_LOCAL_URL;
  if (isLocal && isPublicOpenAiUrl(localUrl)) {
    if (msg) {
      msg.textContent = 'That URL is the public OpenAI API — pick "OpenAI API" instead.';
      msg.style.color = 'var(--red)';
      msg.style.display = 'inline';
    }
    return;
  }
  const body = {
    // Local is the ollama provider: openai pointed at a non-public URL (see uiProviderFor).
    ai_provider: isLocal ? 'ollama' : provider,
    anthropic_base_url: g('sc-anthropic-url') ? g('sc-anthropic-url').value.trim() : '',
    openai_base_url:    isLocal ? localUrl : (g('sc-openai-url') ? g('sc-openai-url').value.trim() : ''),
    glm_base_url:       g('sc-glm-url')       ? g('sc-glm-url').value.trim()      : '',
    gateway_base_url:   g('sc-gateway-url')   ? g('sc-gateway-url').value.trim()   : '',
  };
  // Only send a key when the user typed one — an empty field keeps the existing
  // key server-side (the field is absent from the body, not blank).
  const antKey = g('sc-anthropic-key') ? g('sc-anthropic-key').value : '';
  const oaiKey = g('sc-openai-key')    ? g('sc-openai-key').value    : '';
  const localKey = g('sc-local-key')   ? g('sc-local-key').value     : '';
  const glmKey = g('sc-glm-key')       ? g('sc-glm-key').value       : '';
  if (antKey) body.anthropic_api_key = antKey;
  if (glmKey) body.glm_api_key = glmKey;
  if (isLocal) {
    // Never forward a stored cloud OpenAI key to a local/self-hosted server: send
    // the local key if one was typed, otherwise clear it (empty string = clear).
    body.openai_api_key = localKey;
  } else if (oaiKey) {
    body.openai_api_key = oaiKey;
  }
  try {
    const r = await fetch('/api/scan-config', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify(body),
    });
    if (msg) {
      msg.textContent = r.ok ? 'Applied.' : 'Failed.';
      msg.style.color = r.ok ? 'var(--green)' : 'var(--red)';
      msg.style.display = 'inline';
      setTimeout(() => { msg.style.display = 'none'; }, 2500);
    }
    if (r.ok) {
      // Clear the password fields and refresh the "configured" hints.
      if (g('sc-anthropic-key')) g('sc-anthropic-key').value = '';
      if (g('sc-openai-key'))    g('sc-openai-key').value = '';
      if (g('sc-local-key'))     g('sc-local-key').value = '';
      if (g('sc-glm-key'))       g('sc-glm-key').value = '';
      loadScanConfig();
      // Re-poll the connection badge right away: the backend cleared its AI-status
      // cache on the provider switch, so a fresh poll flips the badge to the new
      // provider immediately instead of waiting for the next interval. This is the
      // "auto-refresh on save" — no manual F5 needed (important in the desktop app).
      if (typeof loadAiStatus === 'function') loadAiStatus();
      if (typeof loadMcpStatus === 'function') loadMcpStatus();
      // loadScanConfig() above already calls loadProviderModels(), so the now-active
      // provider's catalogue (not the previous provider's) fills the dropdowns.
    }
  } catch(e) {
    console.error('saveProvider:', e);
  }
}

// ── Test connection ───────────────────────────────────────────────────
// POST /api/ai/test sends one tiny request to the APPLIED provider/model and
// returns a classified result (never the provider's error text).
const AI_TEST_HINTS = {
  auth: 'credentials rejected: check the API key, AWS login or CLI login',
  not_found: 'model or endpoint not found: check the model name and base URL',
  rate_limited: 'rate limited by the provider: wait and try again',
  unreachable: 'server unreachable: check the base URL, network or VPN, and that a local server is running',
  timeout: 'no answer in time: a local server may still be loading the model, try again',
  refused: 'the provider declined the request content',
  bad_request: 'request rejected: check the model name for this provider',
  server_error: 'the provider returned a server error: try again later',
  bad_response: 'unexpected reply: check that the base URL points at a compatible API',
  not_configured: 'no usable credentials or model for this provider: set them and click Apply Provider',
  failed_over: 'calls are being served by a fallback provider: fix the configured one and click Apply Provider',
  busy: 'a test is already running',
  error: 'the test failed: see the server log',
};

async function testAiConnection() {
  const msg = document.getElementById('ai-test-msg');
  const btn = document.getElementById('ai-test-btn');
  if (!msg) return;
  msg.textContent = 'Testing…';
  msg.style.color = 'var(--txt2)';
  msg.style.display = 'inline';
  if (btn) btn.disabled = true;
  try {
    const r = await fetch('/api/ai/test', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ tier: 'active' }),
    });
    const d = await r.json();
    if (d.ok) {
      msg.textContent = `OK · ${d.model} · ${d.latency_ms} ms`;
      msg.style.color = 'var(--green)';
    } else {
      const kind = d.error_kind || 'error';
      const where = [d.provider, d.model].filter(Boolean).join(' · ');
      msg.textContent = `${kind}${d.status ? ` (HTTP ${d.status})` : ''}${where ? ` · ${where}` : ''}: ${AI_TEST_HINTS[kind] || AI_TEST_HINTS.error}`;
      msg.style.color = 'var(--red)';
    }
  } catch (e) {
    msg.textContent = 'Test failed: the dashboard did not answer';
    msg.style.color = 'var(--red)';
  } finally {
    if (btn) btn.disabled = false;
  }
}

window.onerror = function(msg, src, line, col, err) {
  fetch('/api/client-error', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({message: String(msg), source: src, line, col, stack: err?.stack || ''}),
  }).catch(() => {});
};
window.addEventListener('unhandledrejection', function(ev) {
  fetch('/api/client-error', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({message: String(ev.reason), source: 'promise', line: 0, col: 0, stack: ev.reason?.stack || ''}),
  }).catch(() => {});
});

setInterval(() => { if (isView('overview', 'summary') && !document.hidden) loadOverview(); }, 5000);

// ── Noise governor status (3-G) ───────────────────────────────────────────────
// Per-host pacing counters next to the profile selector; poll only refreshes
// when the governor is on (the off state is rendered once and stays cheap).
async function loadNoiseStatus() {
  const el = document.getElementById('noise-status');
  if (!el) return;
  try {
    const r = await fetch('/api/noise-status');
    if (!r.ok) return;
    const n = await r.json();
    if (n.profile === 'off') {
      el.innerHTML = '<span style="color:var(--txt3);font-size:var(--fs-xs)">Governor off — probes run at full speed.</span>';
      return;
    }
    const rows = (n.hosts || []).map(h => `
      <tr style="border-bottom:1px solid var(--line)">
        <td style="padding:3px 6px;font-family:monospace;color:var(--txt)">${esc(h.host)}</td>
        <td style="padding:3px 6px;text-align:right;color:var(--txt2)">${h.sent}</td>
        <td style="padding:3px 6px;text-align:right;color:var(--txt2)">${h.inflight}${h.peak_inflight > h.inflight ? ` (peak ${h.peak_inflight})` : ''}</td>
        <td style="padding:3px 6px;text-align:right;color:${h.backoff_remaining_s > 0 ? 'var(--orange)' : 'var(--txt3)'}">${h.backoff_remaining_s > 0 ? h.backoff_remaining_s + 's' : '—'}</td>
      </tr>`).join('');
    el.innerHTML = `
      <div style="font-size:var(--fs-xs);color:var(--txt2);margin-bottom:4px">Profile <b style="color:var(--orange)">${esc(n.profile)}</b>
        · ${n.total_sent} paced request${n.total_sent === 1 ? '' : 's'}${n.user_agent_set ? ' · UA override set' : ''}</div>
      ${rows ? `<table style="width:100%;border-collapse:collapse;font-size:var(--fs-xs)">
        <thead><tr style="color:var(--txt2);border-bottom:1px solid var(--bdr)">
          <th style="text-align:left;padding:3px 6px;font-weight:500">Host</th>
          <th style="text-align:right;padding:3px 6px;font-weight:500">Sent</th>
          <th style="text-align:right;padding:3px 6px;font-weight:500">In flight</th>
          <th style="text-align:right;padding:3px 6px;font-weight:500">Backoff</th>
        </tr></thead><tbody>${rows}</tbody></table>`
      : '<div style="color:var(--txt3);font-size:var(--fs-xs)">No paced requests yet.</div>'}`;
  } catch (e) {}
}
loadNoiseStatus();
setInterval(loadNoiseStatus, 10000);



// Prices set through the API may be an object; the field edits the text form.
function llmPricesText(prices) {
  if (!prices || typeof prices === 'string') return prices || '';
  return Object.entries(prices).map(([model, p]) => {
    const n = Array.isArray(p) ? p : [p.input, p.output, p.cache_read];
    return `${model}=${n.filter(x => x !== undefined && x !== null).join('/')}`;
  }).join(', ');
}

function showLlmCostStatus(c) {
  const el = document.getElementById('llm-cost-status');
  if (!el || !c) return;
  const spent = c.limit_usd && c.spent_usd >= c.limit_usd;
  const unpriced = c.unpriced_models || [];
  el.textContent = `About US$ ${c.spent_usd.toFixed(2)}` +
    (c.limit_usd ? ` of ${c.limit_usd.toFixed(2)} spent` : ' spent, no cap') +
    (c.refused ? ` · ${c.refused} calls refused (ran deterministic)` : '') +
    (unpriced.length ? ` · no price known for ${unpriced.join(', ')}: counted at the highest list price` : '');
  el.style.color = spent || unpriced.length ? 'var(--red)' : 'var(--txt3)';
}

// Show how much of the run's LLM call budget is spent.
async function refreshLlmBudgetStatus() {
  const el = document.getElementById('llm-budget-status');
  if (!el) return;
  try {
    const r = await fetch('/api/ai/usage');
    if (!r.ok) return;
    const usage = await r.json();
    showLlmCostStatus(usage.cost_budget);
    const b = usage.call_budget;
    if (!b || !b.limit) {
      el.textContent = 'Unlimited. Cache hits are free; when spent, every step falls back to its deterministic path.';
      el.style.color = 'var(--txt3)';
      return;
    }
    const spent = b.used >= b.limit;
    el.textContent = `${b.used} / ${b.limit} calls used` +
      (b.refused ? ` · ${b.refused} refused (ran deterministic)` : '') +
      (spent ? ' · budget spent' : '');
    el.style.color = spent ? 'var(--red)' : 'var(--txt2)';
  } catch (_) {}
}
