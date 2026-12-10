# Changelog

All notable changes to Frieren DAST-AI are documented here.
Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [1.0.0] - 2026-12-10

Versions 0.8.2 and 0.9.0 were development versions and were never released.

### Added
- **validator: Closed-Question Judge in `red_team.py` + `schemas.py`** — `RED_TEAM_SCHEMA` now
  requires six factual boolean `judge_answers` (`payload_reached_sink`,
  `response_context_allows_impact`, `differs_from_clean_or_safe_behavior`,
  `no_visible_mitigation`, `concrete_impact_evidenced`, `ambiguous_evidence`). Python code
  (`_decide_from_judge()`) owns the final fail-closed verdict instead of trusting a free-form
  LLM `confirmed` flag, while keeping backwards-compatible fallback for legacy mocks.
- **scanner: deterministic Anti-Self-Targeting Guard (`active_checks.py`, `runner.py`)** —
  registers Frieren's own local `dashboard_port` and `proxy_port` at startup and blocks both
  direct probes in `_send()` and 3xx redirects via an `httpx` request event hook, without
  blocking legitimate local targets on other ports (e.g. `:3000`, `:8081`, `:5001`).
- **discovery: passive JS route & source map extractor (`dast/plugins/js_route_extractor.py`)** —
  auto-loaded `ProxyPlugin` that passively extracts API routes (`fetch`, `axios`, high-signal
  API path literals, capped at 30/bundle) and `//# sourceMappingURL=` targets from in-scope
  JavaScript responses into `record_discovery_hit()`, and deterministically confirms exposed
  `.js.map` files (`CWE-540`). `SessionStore._NOISE_EXTENSIONS` narrowed from `.map` to
  `.css.map` so `.js.map` traffic is captured.
- **idor: deterministic multi-account IDOR/BOLA oracle (`cross_session_idor_agent.py`)** —
  adds unauthenticated boundary check (`401/403` vs public endpoint rejection), distinct
  credential verification, explicit object-ID extraction (excluding self-scoped `/api/me`),
  and deterministic JSON owner/PII leak proof (`bypass_validation=True`, zero LLM calls when
  proven; LLM fallback retained for ambiguous responses).
- **live benchmark: `--deterministic` and `--json-out` flags (`tests/live/vuln_bench.py`)** —
  disables all scan-pipeline LLM toggles via `/api/scan-config`, tracks `held_for_review`
  (`REV`), scores false positives per endpoint, and writes machine-readable JSON reports.
- **Makefile: portable core (`Makefile`, `scripts/doctor.sh`, `scripts/mkhelper.sh`)** — works
  with GNU make 3.81 (macOS) and 4.x, on Linux/macOS, arm64/x86_64, POSIX sh recipes only.
  Bare `make` now shows a help generated from the targets. New targets: `bootstrap` (installs
  uv without sudo), `deps`, `browsers` (`WITH_DEPS=1` installs Chromium's Linux libraries on
  apt systems), `env`, `hooks`, `imports`, `doctor` (OK/WARN/FAIL environment check, never
  prints secrets), `update`, `ci` (what CI runs), `run`/`stop` aliases, `status`, `version`,
  `clean`. `HOST_OS`/`HOST_ARCH` are detected for later packaging targets.
- **Makefile: scanner installers, CA trust, desktop arch (`scripts/tools.sh`, `scripts/ca_trust.sh`)** —
  `secrets-tools` installs the pinned gitleaks 8.18.4 / trufflehog 3.100.1 into `TOOLS_BIN`
  (sha256-verified before extraction, no sudo); `doctor` warns on a missing or drifted scanner.
  `ca-path` / `ca-trust` / `ca-untrust` print the trust-store recipe for macOS, Debian/Ubuntu,
  Alpine, Fedora/RHEL and Arch, and only run it with `CONFIRM=1` (root steps are printed, never
  elevated). `desktop-dist*` take `ARCH=arm64|x64|universal` (universal: macOS only) with host
  guards. `desktop/package.json` license is now `Apache-2.0`, matching `LICENSE`.
- **AI settings: Test connection (`POST /api/ai/test`, `bedrock_client.check_connection`)** —
  a "Test connection" button next to Apply Provider sends one tiny completion to the applied
  provider and model (optional `tier`: active / fast / validation) through the scanners' own
  client path, with a 20 s timeout and no retries or failover, and shows
  `OK · model · latency` or a classified failure (`auth`, `not_found`, `rate_limited`,
  `unreachable`, `timeout`, `refused`, `bad_request`, `server_error`, `bad_response`,
  `not_configured`, `failed_over`, `busy`, `error`) with a hint. It does not count toward the
  LLM call budget, is not blocked by the AI feature toggles, never returns provider error text,
  and reports `failed_over` (not OK) when calls are being served by a fallback provider.
- **AI settings: generic `AI_BASE_URL` / `AI_API_KEY` and the `ollama` provider
  (`dast/config.py`, `bedrock_client.py`)** — the generic pair fills the configured
  `AI_PROVIDER`'s own base URL / key when those are unset (ignored by bedrock; the gateway
  takes only the URL); the provider-specific variables still win and a failover provider never
  receives them. `AI_PROVIDER=ollama` is the OpenAI-compatible provider at
  `http://localhost:11434/v1` (overridable by `AI_BASE_URL` / `OPENAI_BASE_URL`) and never
  sends `OPENAI_API_KEY`; the dashboard's Local model choice now saves as `ollama`, so a stored
  cloud OpenAI key is no longer used for the local server.

### Changed
- **docs: rewritten and split** — `README.md` is now a short entry page; new
  `docs/INSTALL.md`, `docs/AI.md`, `docs/USAGE.md`, `docs/CONFIG.md`,
  `docs/TROUBLESHOOTING.md` and `docs/REFERENCE.md`. `docs/LOCAL_MODELS.md` moved into
  `docs/AI.md`; `docs/ROADMAP.md` is a short list of planned work. `.env.example` lists only
  variables the code reads (the unused scan, attack and output settings are gone) and sets
  `BROWSER_HEADLESS=false`, the behaviour when it is unset. `make doctor` knows the
  `ollama` provider and the generic `AI_BASE_URL` / `AI_API_KEY`, and accepts `GATEWAY_JWT`
  from `.env`. `tests/unit/test_docs_consistency.py` checks links, make targets, variables,
  CLI commands and the agent list against the code.
- **Makefile: `install`/`setup` are built from the new `deps browsers env imports hooks`
  steps** (same result). A new `.venv` is created with Python 3.12 like CI (`PY_VERSION`), so a
  fresh machine no longer picks a Python too new for prebuilt wheels. `AUTH_URL`, `USERNAME`
  and `PASSWORD` are only read from the make command line, never from the environment, and are
  passed to the shell so the echoed command does not show them.
- **mutator & SSRF performance (`mutator.py`, `ssrf_agent.py`)** — `next_payload()` now
  short-circuits immediately when `purpose_gate.is_enabled("mutator")` is `False` (zero
  prompt building, zero warning spam). `SsrfAgent` now gates mutator calls to real WAF blocks,
  short-circuits on confirmed `bypass_validation=True` hits, and consolidates OOB polling to a
  single 1.5s settle wait per parameter instead of sleeping after every probe.
- **purpose gate completeness (`purpose_gate.py`)** — classified all 38 literal `purpose="..."`
  call sites across `dast/` into scan-pipeline switches (`_FLAG_PURPOSES`) vs interactive
  `NON_SCAN_PURPOSES`, enforced by an AST drift test in `test_ai_feature_toggles.py`.

### Fixed
- **Makefile `.env` reading** — `AWS_PROFILE` is read with a quote/CR/comment-safe parser
  instead of `grep | cut` (which cut values at `=` and kept quotes); `.env` is never included.
  `secrets-scan` passes file names NUL-separated (`xargs -0`).
- **`make kill` no longer kills unrelated mitmproxy processes (`scripts/kill.py`)** — the
  `mitmproxy`/`mitmdump` patterns were dropped; the proxy is built in and mitmproxy is not a
  dependency.
- **model tiers: `AI_FAST_MODEL` / `AI_VALIDATION_MODEL` honoured in proxy mode
  (`dast/proxy/api/context.py`)** — the dashboard context seeded the runtime tier override
  from the HAIKU / OPUS tier defaults, which shadowed the explicit variables. It now seeds
  from the explicit value when set. Unchanged: the `AI_*_MODELS` chains still win, a
  dashboard change still wins over both, and setups with only the tier defaults behave as before.
- **config: `.env` now applies to the variables read from the process environment
  (`dast/config.py`)** — `GATEWAY_JWT`, `GATEWAY_KEYCHAIN_SERVICE`, `BROWSER_HEADLESS`,
  `DAST_PROFILES_KEY`, `DAST_TRAFFIC_DB`, `DAST_SCHEDULER`, `DAST_PROBE_DELAY_MS`,
  `DAST_SSO_DOMAINS` and `DAST_TEST_ACCOUNT_SUFFIXES` were ignored unless exported in the
  shell. Only these names are copied from `.env`; the shell always wins, and
  `DAST_DISABLE_DOTENV=1` turns it off. No other `.env` entry (API keys, AWS credentials)
  is exported. Behaviour change: a `.env` copied from `.env.example` has
  `BROWSER_HEADLESS=true`, so the agent browser now starts headless there; set it to
  `false` (or remove it) to keep the window visible.
- **DVWA timeout false negatives (`file_read_agent.py`, `xss_agent.py`, `sqli_agent.py`,
  `coordinator.py`)** — `FileReadAgent` and `XssAgent` now return immediately once a
  deterministic `bypass_validation=True` finding is confirmed instead of timing out while
  sweeping secondary cookies/headers; anchored boolean SQLi pairs now also preserve the
  captured `clean_value` prefix (`<val>' AND 1=1-- -` / `<val>' AND 1=2-- -`) for
  quoted-identifier queries (`WHERE id = '$id'`).
- **boolean SQLi stability vs concurrent session banners (`sqli_agent.py`)** — anchored boolean
  reproduction now inverts probe order (`false` immediately after `false`, then `true`) and
  verifies an independent condition (`2=2` vs `2=3`), eliminating session-flash false
  positives; status-code differentials (e.g. `200` vs `404`) validate status stability across
  all passes without being discarded by transient body-length banners.
- **deterministic FP hardening (`csrf_agent.py`, `nosql_agent.py`, `passive_scanner.py`,
  `red_team.py`, `coordinator.py`)** — CSRF Check 4 restricted to `POST` with `Authorization`
  stripped, simple-request `Content-Type` downgrade, and real `SameSite` propagation from
  `SessionStore`; NoSQL error regex split into deterministic vs soft errors and affected-count
  oracle restricted to operator payloads; `unauthenticated_endpoint.yaml` defaults to
  `confirmed: false` until AI-validated; `Coordinator._validate` always runs deterministic
  Stage-1 FP filtering even when `llm_validator=False`; open-redirect HTTP 200 canary requires
  meta-refresh or JS location sink.
- **browser: `browser_navigate` now carries fresh session cookies** — `navigate()` was missing
  the `ensure_fresh_cookies()` call that `browser_fetch` already had, so the Playwright context
  used stale (or cleared) cookies after login. The copilot could fetch authenticated data via
  `browser_fetch`/`send_request` but `browser_navigate` and `crawl` landed on `/app/login`.
  Adding the same jar-resync that `browser_fetch` uses fixes browser-driven SPA exploration.
- **autonomous: abort run on profile login failure** — `_ensure_profile_login` now returns
  a boolean and the autonomous driver aborts immediately when login fails, instead of
  running the entire 300-tool-call budget unauthenticated against 401/403 walls.
- **login journal: `flush_host` utility** — programmatic way to delete a poisoned login
  journal for a host (previously required manual file deletion).
- **jwt_tester: test forged tokens through the live browser on origin-gated endpoints** — the JWT
  tester replayed via `httpx`, which can't carry the browser's Origin/Referer, so origin-gated
  endpoints returned an artificial 401 and JWT auth-testing was blind there. The copilot now
  publishes its live `AgentBrowser` on `SessionStore.active_browser` (cleared identity-checked on
  teardown) so the session-agnostic plugin can reach it; `browser_fetch` gained a `no_attach` mode
  (send the caller's exact headers, no auth strip/injection, routed in-page for Origin/Referer) so a
  FORGED token is what's actually tested; and `jwt_tester` falls back to the browser when an
  Authorization-header JWT baselines 401/403, using a no-Bearer oracle to rule out cookie-auth
  endpoints before trusting a result.
- **copilot: truncation-placeholder URL no longer dead-ends a run** — when the model ran out of
  output budget mid tool-call and stubbed its URL with a placeholder (e.g. `https://<UNKNOWN>/graphql`,
  typically after inlining a large GraphQL body + pasted auth headers), the live scope gate
  (`CopilotSession._scope_gate`) treated it as a real out-of-scope host and raised an operator
  approve-pause that halted the autonomous run. It now detects the placeholder (`_is_placeholder_url`)
  before any pause and returns a corrective, self-correctable observation telling the model to
  re-issue with the complete absolute URL (and to keep large bodies in `variables` / drop pasted
  auth headers). Live navigate/fetch/send URLs are not silently backfilled — the model must re-issue
  the URL it intended.
- **copilot: loop watchdog now auto-pivots once before killing a turn** — when a normalized tool
  call looped with no progress (or hit the repeat cap), the watchdog immediately forced a
  `stuck_loop` turn-kill, which repeatedly ended autonomous runs the agent could have salvaged.
  The first trip for a given intent now records a strong corrective "PIVOT NOW — change
  tool/endpoint/approach" observation and lets the turn continue (counters reset); only a persistent
  loop that trips again (already nudged) is hard-stopped. The absolute repeat cap still terminates
  genuine runaways. (`CopilotSession` loop watchdog + new `_pivot_nudged` state.)

### Added (sub-agents & mission loop round 5-C)
- **AttackSubagent — the XBOW pattern** (5-C-1) — candidates the scan could not
  fully confirm (`needs_review`, unconfirmed agent findings) used to sit in the
  list until a human or the copilot escalated them by hand. New
  `dast/ai/attack_subagent.py`: for ONE candidate, a purpose-built LLM subagent
  gets the hypothesis, a RESTRICTED toolset (repeater primitives + the class's
  deterministic probe + `record_finding`/`record_coverage`), hard budgets
  (≤12 tool calls, 240s wall clock, normalized-signature no-progress watchdog,
  consecutive-failure breaker) and the oracle contract hypothesis → probe →
  verify → record. Every call goes through the shared registry (`run_tool`),
  so scope gates, payload safety and the 5-A-2 intel write-back apply
  unchanged. Closing is deterministic: a successful `record_finding` IS the
  confirmed verdict; `record_coverage` with `ruled_out` IS the refutation —
  the LLM never self-confirms. Non-replayable classes (`sensitive_data`) are
  refused by `is_escalatable`. New `attack_finding` tool (explicit finding or
  url+attack_type).
- **Mission todolist with prerequisites** (5-C-2) — the autonomous driver was
  "keep going until complete" with no ordered plan. New
  `dast/ai/copilot/todolist.py`: ARTEX-style items with PREREQUISITES (map →
  auth → scan → escalate → chains → wrapup), honest `mark` (done requires its
  rungs), `next_actionable`, a revision counter for stuck detection and a
  rendered prompt block. Seeded at run start; rendered in every checkpoint
  prompt (`{todolist}`); the driver marks what it KNOWS deterministically
  (map/scan from consumed scan outcomes, chains/wrapup at the chain-inventory
  pass).
- **Subagent fan-out in the driver** (5-C-2) — `_escalate_candidates` runs
  after the scan outcomes are consumed: unconfirmed replay-verifiable findings
  on the focus hosts go to `AttackSubagent` (≤2 per turn, 6 per run,
  `_escalated` idempotency marker), each verdict broadcast as
  `escalation_result`; confirmations/ruled-outs are already recorded by the
  subagent itself.
- **Phase-aware tool menu** (5-C-3) — every step rendered the whole ~68-tool
  registry. The menu now adapts to the phase the copilot is in (recon → auth
  → scan → escalate → report), inferred without an LLM from the ordered
  scratchpad: the LAST phase-mapped call wins, so a deliberate escalation or
  reporting call pivots the phase after a long recon burst. Current-phase
  tools + the always-priority escalation/reporting core render in full; the
  rest compress to one name line. A drift test requires every registered tool
  to live in a phase bucket.

### Added (offensive verification round 5-B)
- **Blind XSS with OOB callback confirmation** (5-B-1) — XSS only confirmed
  in-band (Playwright); sinks that render on another page (admin previews,
  email renderers, queued viewers) were invisible. New `blind_oob` payload
  group (`xss.yaml`: script/img/svg/iframe + attribute-breaking variants with
  `{{COLLAB_HOST}}/{{COLLAB_PORT}}/{{TOKEN}}`, the ssrf.yaml template
  convention); when a param fails in-band confirmation the `xss_agent` injects
  the group with `CollaboratorService` tokens — a `was_hit(token)` callback is
  a confirmed CWE-79 high with `bypass_validation` (remote execution proven
  without a browser). When the inject response looks stored (JSON/204), the
  likely render pages are visited in the headless browser via the proxy to
  fire the callback now. interactsh fallback is a documented follow-up (the
  `OobCorrelator` is a long-lived plugin construct).
- **SSRF redirect-chain bypass + metadata impact** (5-B-2) — the collaborator
  listener now answers `GET /redirect/<token>?to=<internal>` with a 302 (the
  `to` target is restricted to internal/private space; external → 403 — never
  an open redirect). New `redirect_chain` groups in `ssrf.yaml`, including a
  `/follow/<token>` template whose second-stage callback deterministically
  proves the fetch FOLLOWED the redirect (allowlist bypass, critical,
  `bypass_validation`). When a metadata payload answers with an in-band
  signature, the (capped, credential-shaped-redacted) body lands in
  `AgentFinding.extracted_data` — detection with demonstrated impact.
- **authz_ladder agent** (5-B-3) — authorization coverage was two-session
  horizontal (cross-session IDOR) plus admin surfaces (BFLA); nobody composed
  the role ladder. New `authz_ladder_agent` (agents 37 → 38): with ≥2 named
  sessions on distinct roles (a recognizable privileged label orders the
  ladder), the privileged URL set is replayed under each lower-privilege
  session — GET/HEAD only — with the differential oracle privileged 200 vs
  low-priv 200+substantial vs auth-stripped 401/403 → confirmed CWE-862,
  `bypass_validation` (no LLM). Dispatched on hosts with ≥2 distinct-role
  sessions.
- **Chain inventor** (5-B-4) — `ChainEngine`/`validate_chain` executed chains
  that were *described*; nothing proposed chains from local findings. New
  `dast/ai/chain_inventor.py`: given a host's confirmed findings (≥2), the LLM
  proposes ≤2 candidate chains (schema-forced, `{{var}}` extractors
  compatible with the engine), each validated by the real engine under the
  existing scope/payload-safety gates PLUS a mandatory impact assertion on the
  final sensitive step (status-only candidates are rejected before any
  traffic). A confirmed chain becomes a `chain` finding (grounded via
  `record_manual_finding`); a refuted one is recorded `ruled_out` in the
  coverage ledger (risk_area `chain`) so it is not re-invented. New
  `invent_chain` tool; the autonomous driver runs one inventory attempt
  (120s cap) at the accepted end of a run with ≥2 findings
  (`chain_inventory` event).
- **Reproducible PoC + POE + retest + pentest report** (5-B-5) — evidence
  existed but never became a deliverable. `dast/report/poc.py`:
  `build_poc_curl` rebuilds the curl from the stored raw request (auth
  headers kept — the PoC documents what was PROVEN); `derive_poe` scores
  ARTEX-style POE 0–4 deterministically (impact demonstrated → validated →
  evidence linked → narrative → none), surfaced as `poe` on every
  `/api/findings` row (single source: `flatten_findings`). `POST
  /api/findings/{entry}/{index}/retest` replays the proof request and records
  a `retest_state` verdict — Still-reproducible / Fixed / Cannot-confirm —
  with the original evidence untouched. `dast/report/pentest_report.py` +
  `GET /api/report/pentest.md` render the hand-over Markdown (executive
  summary by severity × POE, per-finding PoC/evidence/POE/retest blocks);
  Findings tab gains a "Pentest report" button, per-finding "Retest" buttons
  and POE/verdict badges.

### Fixed (header-pasting reinforcement loop)
- **copilot: break the header-pasting reinforcement loop** — the model
  compulsively pasted Cookie/Authorization into tool_args because
  `_apply_session_auth` injected real session tokens into the same dict
  the turn transcript echoed back, creating a reinforcement loop. Three
  fixes: (1) `_render_turn_transcript` now strips `headers` from the
  echoed tool_args so the model never sees injected session tokens;
  (2) `browser_fetch` with pasted Cookie/Authorization is silently
  stripped and the call proceeds (instead of rejecting and burning a
  step); (3) runtime-injected headers are restored to the model's
  originals after tool execution so the entry dict stays clean.

### Fixed (login robustness round 3)
- **LLM login: require positive session proof for success** — the LLM login strategy
  no longer declares success at step 0 (no-op) or on bare URL heuristics; it now requires
  a structural session probe (`verify_authenticated`) to positively confirm an authenticated
  session. Zero-action wins are never journaled, preventing the journal-poisoning cascade
  that made the LLM run before deterministic/spa_api strategies.
- **Browser context: clean-slate before credential login** — `_login_profile_with_credentials`
  clears the host's cookies from the browser context before driving the login, then re-seeds
  the fresh session after success. Prevents stale CSRF / session cookies from a prior attempt
  from corrupting the new login's double-submit token capture.
- **Browser context: refuse slug-as-credential** — `browser_login` no longer lets the
  model pass a profile slug as both email and password (which was causing an `spa_api`
  false-success on a guest session at `/app/login`).
- **Browser context: land on authenticated page after spa_api login** — the `spa_api`
  strategy authenticates via a POST without navigating, so the visible browser context was
  still on the login page. After a successful credential login the browser is now navigated
  to the app root so it renders authenticated.
- **Saved-session stale cookie cleanup** — when the `SavedSessionStrategy` probes a
  stored session and finds it stale (auth wall, probe failure), it now clears the seeded
  cookies from the browser context. Previously, stale cookies lingered and could confuse
  subsequent strategies (spa_api, llm) that inherit the browser state.
- **Agent-browser: strip caller auth on `browser_navigate`** — `browser_navigate`
  now strips model-pasted `Cookie`/`Authorization`/CSRF headers from tool_args (the
  browser context owns the session; a hand-pasted header corrupts it).
- **Agent-browser: tag copilot traffic** — requests originating from the agent-browser
  now carry a `X-Dast-Source: copilot` header so proxy history distinguishes copilot
  traffic from user/scan traffic.
- **activate_login_profile: always re-login fresh** — when a profile has credentials
  AND a browser, activation always drives a fresh credential login instead of reusing the
  saved session (saved cookies go stale across sessions and the session probe can be
  fooled by SPA apps that always serve a 200 shell).

### Fixed (offensive round pre-flight)
- `diff_responses` advertised to MCP clients always failed with "needs the
  in-process store"; store-less contexts now fetch both entries from the
  running dashboard (`GET /api/entry/{id}`, the same route `get_history`
  uses) and produce the identical delta — clean `dashboard fetch failed`
  error when nothing answers.
- `jwt_agent` was registered only transitively (the coordinator imported
  `has_jwt_target` for its own gating); a refactor away from that import
  would have silently dropped the agent. Now imported by
  `dast/agents/__init__` like every other agent.
- `http2` had no deterministic dispatch rule (planner-pick only). https/wss
  targets now dispatch it, with a per-(host, port) probe memo in the agent
  (h2 handling is a server-level property) so exactly one ALPN handshake +
  desync probe happens per host — no duplicate "HTTP/2 Enabled" markers.
- (env) this volume's `.venv` was repaired via `uv sync --frozen`: `h2`/
  `hpack` were missing and the editable install pointed at a stale
  `/Users/zero` path — the http2 tests could not pass here at all.

### Added (copilot intelligence round 5-A)
- **Progress scratchpad** (5-A-1) — the per-turn transcript died at every
  finalize, so the copilot re-derived endpoints from scratch each turn. One
  compact line per tool step (`METHOD /path -> status/err`, ring cap 120) is
  now rendered into the step prompt as a *progress ledger* (last 25 lines /
  4k chars, fenced untrusted) so the model builds on earlier turns instead of
  repeating navigations. Forced endings also salvage navigation: the
  un-persisted scratchpad tail is written as an `app_knowledge` note on the
  focus host (sole approved host fallback; idempotent via a persisted index)
  — the next run's context brief starts where this one stopped.
- **Intel write-back** (5-A-2) — a copilot-confirmed finding lived only in the
  Findings tab; the coordinator's planner hint kept recommending attack types
  the copilot had already PROVEN. `record_finding` now mirrors confirmed
  verdicts into `session_intelligence` (`record_scan_complete` found=True +
  confirmed_param) — the same ground truth the deterministic agents feed.
  The context brief also passes the endpoint in play (most recent scratchpad
  path per host) to `to_planner_hint`, so per-path structural errors finally
  surface, prefixed with `Endpoint in play:`.
- **Router/leads/coverage in the interactive prompt** (5-A-3) — the
  `{leads}`/`{router}`/`{coverage}` blocks existed only in the autonomous
  driver's templates. Extracted into `dast/ai/copilot/prompt_blocks.py` as
  pure `(store, hosts)` builders — app-context leads, evidence-router
  recommended-next/avoid, and coverage-ledger outcomes with the
  unexamined-is-not-clean invariant — and the interactive turn now renders
  them (fail-open, fenced `coordinator_guidance`). The driver delegates to
  the same builders, keeping its nudge-on-empty shape.
- **diff_responses + honest observations** (5-A-4) — the system prompt asked
  the model to "compare the two bodies" while it saw two truncated 900-char
  previews with no headers. New `diff_responses` tool: two proxy-history
  entry ids in, the deterministic delta out (status change, key headers,
  body lengths, line-level added/removed with true counts + capped samples,
  explicit identical verdict). `_summarize_result` now surfaces the key
  response headers and the real `set_cookies` count ahead of the body, and
  small bodies (≤4k chars) get a 2000-char window instead of the flat 900
  cut that halved a 1.5k JSON response.

### Fixed (HAR import recovery)
- `import_har_incremental` referenced an undefined `decoder` (the
  volume-reset recovery restored the streaming generator without its
  decoder instantiation — NameError on the first decoded entry). Also
  dropped the unused `import json as _json` in the import route.

### Added (vault + streaming round 4-G)
- **OAuth client-credentials vault** — `dast/profiles/oauth_clients.py`:
  per-IDP-host `client_id`/`client_secret` pairs under
  `~/.dast-ai/oauth_clients/` (0700 dir, 0600 files), secret Fernet-encrypted
  at rest with the login-profile key material (`DAST_PROFILES_KEY`);
  plaintext never leaves the module except for the agent's token-exchange
  request, and every read API masks it (`client_secret_set`). Dashboard API:
  `GET/PUT/DELETE /api/oauth-clients` (masked) + credential presence check.
  `oauth_agent`'s code single-use check (`CWE-294`) now redeems the captured
  code with vault credentials — valid for CONFIDENTIAL clients (previously
  only public flows could be verified); token endpoint discovered via
  `/.well-known/openid-configuration` with same-origin fallbacks (4-E).
- **HAR import paginado** — `import_har_incremental(raw, offset, page)`:
  streaming generator with bounded memory (no whole-document `json.loads`),
  `?offset` on the import route for files ≥2k entries, 256 MiB body cap,
  per-batch `har_key` idempotency, cumulative `total_entries` and explicit
  `done`/`truncated` flags; 10k-entry hard cap never truncates silently.
  JS importer loops pages automatically.

### Added (telemetry + pagination round 4-F)
- **Context telemetry** — `req_bytes` (system+user payload size) and cache
  tokens (`cache_read`/`cache_creation`/`cached_tokens`, both Anthropic and
  OpenAI shapes) recorded per LLM entry in `llm_recorder`; `usage_snapshot()`
  adds averages, `context_summary()` gives p50/p90 prompt sizes by purpose;
  `GET /api/ai/context` exposes the breakdown for tuning prompt budgets.
- **HTTP/2 agent hardening** (with 4-D's `h2` dependency) — hand-crafted
  h2 framing (the `h2` client library refuses to send the RFC-violating
  DATA frame the CL/DATA desync probe needs): preface + SETTINGS + HEADERS
  (`content-length: 0`) + DATA carrying a smuggled `GET` via `hpack`;
  detection by plaintext HTTP/1.x responses on one connection.

### Added (agents heavy + flows round 4-D/4-E)
- **http2_agent** (`http2`, CWE-444) — ALPN `h2` detection (informational)
  plus the CL/DATA desync probe: HEADERS declaring `content-length: 0`
  followed by a DATA frame with an embedded request; a backend that answers
  the smuggled request in plaintext HTTP/1.x = critical, confirmed. Read
  counts only — no Rapid-Reset floods (DoS, out of scope by policy).
- **cswsh/deserialization/bfla recovery** — content lost in the volume-reset
  incident restored (raw WS handshake with attacker Origin, URLDNS
  DNS-only deserialization probe, GET/HEAD-only BFLA surface probe).
- **oauth_agent code single-use** (4-E) — authorize → capture the same-host
  code → redeem it TWICE at the token endpoint; both exchanges returning an
  `access_token` proves codes are not single-use (CWE-294, confirmed; the
  code is the session's own, redemption is issuance not state change).

### Added (flows & HAR import round 4-C)
- **mfa_agent TOTP plumbing** — the OTP reuse check now resolves the target
  host's login profile at agent-run time (`profiles.store.resolve_for_host`):
  when the profile is a flagged TEST account with a TOTP seed, a FRESH code is
  submitted, accepted, and submitted AGAIN unchanged — both succeeding proves
  the code is not invalidated after first use (CWE-294, confirmed against a
  provably-valid code rather than the stale captured-value fallback, which
  stays for unseeded profiles).
- **oauth_agent** (`oauth`) — authorize-flow checks from ARTEX api-security
  P2, GET-only, nothing redeemed: **redirect_uri takeover CONFIRMED** (swap to
  an attacker origin; 3xx with the attacker Location = CWE-601 high; rejected
  swap = no finding), plus mechanism findings for missing `state`
  (authorization CSRF), missing PKCE on code flows, and implicit token flow.
  Dispatch: contextual on authorize-shaped requests.
- **HAR 1.2 import** — `dast/proxy/har_import.py` + `POST
  /api/history/import/har` + ⇧ HAR button: 1.2-only (400), ≤2000 entries /
  ≤32 MiB body (400/413), per-entry problems counted and never fatal (≤50
  details), cookies arrays synthesize Cookie/Set-Cookie wire headers,
  postData.params rebuilds urlencoded bodies, base64 content decoded, URL
  userinfo redacted, deterministic `har-<sha256>` de-dup keys; imported rows
  are plain history entries (source `imported`) — match&replace never applies
  to them (ARTEX invariant). Round-trips with the 3-I exporter.

### Added (agents heavy round 4-B)
- **cswsh_agent** (`cswsh`, CWE-346) — the generic Cross-Site WebSocket
  Hijacking check nobody performed: a RAW `Upgrade: websocket` handshake with
  an attacker Origin over a direct socket (the smuggling transport idiom —
  httpx cannot speak WS and the MITM re-frames upgrades). A 101 with a valid
  `Sec-WebSocket-Accept` for OUR key proves no Origin validation: HIGH +
  confirmed when session cookies ride along, informational otherwise.
  `websocket_observer` now tags 101 entries with
  `focus_attack_types=['cswsh']` so the autonomous pipeline dispatches it.
- **deserialization_agent** (`deserialization`, CWE-502) — closes the total
  gap SAFELY: never re-sends captured bodies (a captured object could
  re-execute a gadget) and never sends executable gadgets. Reflection probe
  (malformed Java header → deser exception = unconfirmed sink) plus URLDNS
  OOB CONFIRMATION with an OPERATOR-PROVIDED fixture
  (`dast/payloads/urldns.bin`, ysoserial-generated with the documented
  placeholder): the agent splices the Collaborator URL into every TC_STRING
  occurrence (patching length prefixes) and confirms on
  `collaborator.was_hit`. URLDNS is DNS-only.
- **bfla_agent** (`bfla`, CWE-862) — Broken Function-Level Authorization with
  GET/HEAD ONLY (never a state-changing method): admin-looking surfaces
  replayed with non-admin named sessions, and API version downgrade
  (/v2 forbidden while /v1 serves, same credentials).
- **Improvements**: jwt_agent gained the RS256→HS256 key-confusion variants
  (same-host jwks as the HMAC secret; silent skip when unreachable);
  mfa_agent implemented the docstring-promised OTP REUSE check (the captured
  OTP accepted on TWO consecutive re-submissions = CWE-294); xss_agent gained
  a fragment second chance (DOM sinks reading location.hash — confirmed in
  the agent's own browser pass); ssrf.yaml sink keywords += import/avatar/
  feed/attachment/document. Registry: 31 → **34 agents**.

### Added (agents expansion round 4-A)
- **Five new agents** (registry 26 → 31), techniques from ARTEX api-security:
  **cors_agent** (one crafted-Origin probe: reflected attacker origin with
  `Access-Control-Allow-Credentials: true` = critical CWE-942; same-site
  origins never count), **hpp_agent** (duplicated security-relevant parameters
  with an escalated CANARY value — confirmed only by reflection, CWE-436),
  **rate_limit_trust_agent** (XFF/X-Real-IP reflection = trust-boundary
  CWE-345; path-normalization variants answering differently = CWE-436 — the
  mechanism, never a bypass demonstrated under load), **graphql_abuse_agent**
  (introspection escalation full→reduced→minimal, field-suggestion schema
  disclosure, 60-alias overload, batch acceptance, GraphQL-over-GET, bounded
  depth probing — the half the IDOR agent explicitly excludes), and
  **cache_deception_agent** (the copilot WCD three-step probe promoted:
  authenticated path-mapping → cacheable signal → anonymous re-read, confirmed
  iff victim markers survive, CWE-525, secrets redacted).
- **Silent coverage bugs fixed**: nosql_agent requested the NONEXISTENT yaml
  group `where_injection` and degraded to 3 hardcoded strings (now the real
  `mongodb_js_injection` group); prototype_pollution_agent ignored its own
  40+-payload yaml (5 hardcoded — now adopted, plus a NEW header vector);
  xxe_agent refused to load the ready-made `ssrf_internal` group (now wired —
  cloud-metadata signatures → XXE-driven SSRF, CWE-918, critical);
  llm_injection was the only registered agent with no dispatch rule (now
  marker-gated); discovery_agent's SSTI/open-redirect sub-sweeps duplicated
  the specialist agents with weaker payloads (removed — it keeps CRLF +
  TRACE/TRACK; 298 → 138 lines).

### Added (LLM recorder round 3-F)
- **LLM-call recorder** (`dast/ai/llm_recorder.py`) — every LLM attempt (failover
  candidates, repair retries, cache hits, model-resolution failures) is persisted
  as one JSONL record under `~/.dast-ai/llm_calls/llm_calls.jsonl` (0700 dir,
  login_journal pattern) with an outcome taxonomy (`ok`/`cache_hit`/
  `safety_block`/`throttled`/`provider_error`/`unavailable`/`caller_error`),
  usage normalised across Anthropic/OpenAI shapes, latency (sanitised against
  NaN/negative), and ≤500-char request/response excerpts + ≤200-char error
  excerpts — prompts carry untrusted target content, so bodies are never stored
  in full. The safety-classifier refusal excerpt is captured at the raise site,
  before the generic `AiContentBlockedError` replaces it.
- **`purpose` labels on every LLM call site** (~30 across `dast/`) — planner,
  copilot_step/copilot_repair, triage_* (verdict/analyse/repair/dns/ssrf/enrich),
  probe_classifier, mutator, payload_gen/mutation, response_analyzer, the agents
  (idor/race/bola), login_llm, explore, suggestions, importers, passive/graphql
  validators, code analysis and chain planner — so the recorder and the panel
  show WHAT a refused or failing call was for instead of a generic "other".
- **Usage panel** — `GET /api/ai/usage` + `POST /api/ai/usage/clear` (status
  routes) and an "LLM Usage" section in the dashboard AI tab: stat cards
  (calls/ok/cache hits/safety blocks/errors/tokens/avg latency), by-purpose and
  by-model tables, the 20 most recent attempts with outcome coloring and error
  excerpts, plus the response-cache stats. Unit suite: recorder core, the real
  `_invoke_raw` wiring (failover/repair/cache paths) and the route round-trip.

### Changed (roadmap re-baseline vs ARTEX 0.7.0)
- `docs/ROADMAP.md` §4 re-baselined against upstream `BaaRai/ARTEX` 0.7.0
  (2026-11-21; the old local `/opt/tools/artex-global` copy no longer exists on
  this machine — GitHub is the source now): the "no rate limit" weakness is
  fixed upstream (noise governor), guardrails are far harder (closed-question
  judge, untrusted boundary), and the updated borrow-list feeds new rounds
  **3-G** (noise governor), **3-H** (coverage ledger) and **3-I** (match&replace
  + traffic replay + HAR export). ARTEX still has NO target-login mechanism —
  its api-recon skill forbids real credentials — so frieren's login stack
  (vault, verify_authenticated, recoverable breaker, agentless three-gates)
  remains far ahead; nothing to copy there.

### Added (noise governor round 3-G)
- **Noise governor** (`dast/scanners/noise_governor.py`) — proactive per-host
  pacing for scanner-originated egress, borrowed from ARTEX 0.7.0's egress
  governor. Operator-chosen profiles (`off` default / `quiet` / `balanced` /
  `aggressive`, with ARTEX's concrete numbers) bound every probe through a
  per-host token bucket with jitter, per-host and global in-flight slots, a
  whole-host pause after a 429/503 (Retry-After honoured up to the profile
  cap) and an optional probe User-Agent override. Acquisition order follows
  ARTEX (host slot → bucket wait → global slot last) and waits fail open at
  60s — pacing can stall a probe but never deadlock a scan. `off` is a strict
  passthrough: one cheap `active()` check, zero behavior change.
- **Scanner egress wired** — `active_checks._send` (the chokepoint every agent
  probe flows through) takes the paced slot BEFORE the scan concurrency
  controls and subsumes the flat probe delay while pacing; a 429/503 now also
  pauses the whole host so concurrent probes queue instead of each re-paying
  the rejection. The race-condition agent opts out (`pace=False` — the burst
  IS the experiment), as do raw-socket smuggling probes naturally. The
  `sqli_probe_tools` send path and both `http_tools` request sites (copilot
  `send_request` + the unauth-access check) are paced too. Operator browsing,
  login flows and the SPA crawler are untouched in v1.
- **Target Noise dashboard control** — `noise_profile` + `noise_user_agent`
  in scan config (runtime switch, unknown profiles fall back to `off`),
  `GET /api/noise-status` with per-host sent/in-flight/peak/backoff counters
  plus the legacy adaptive rate-limit multipliers (tracked but never surfaced
  until now), and a Target Noise card in the scan-config panel polling every
  10s. When a profile is active the planner prompt gains a code-owned
  low-noise note (precision over volume, no parallel bursts); with `off` the
  prompt is byte-for-byte identical to before.

### Added (coverage ledger round 3-H)
- **Coverage ledger** (`dast/coverage/ledger.py`) — a durable record of what
  scans EXAMINED / RULED OUT / LEFT OPEN per (endpoint, attack class),
  distilled from ARTEX's coverage ledger (#207). Closed outcome vocabulary
  (`reported` / `no_issue_found` / `ruled_out` / `not_applicable` /
  `needs_follow_up`), upsert last-write-wins with bounded history, ARTEX caps
  enforced as errors (never silent truncation), and every stored field
  normalised to one line (entries reach the planner prompt — anti-injection).
  Two central invariants: **a class with no entry is UNEXAMINED, never
  clean**, and an incomplete run always carries a caveat — the absence of a
  finding is never a clean bill.
- **Machine-observed recording** — the Coordinator writes one entry per
  dispatched attack_type (findings → reported with titles as evidence; the
  agent's own waf/rate-limit/structural observations → needs_follow_up; a
  clean run → no_issue_found with probe-count evidence). Until now "ran and
  found nothing" only lived in a rotating 200-line activity log.
- **Planner coverage feed** — a gated `[Coverage ledger]` section in the
  planner prompt (top gaps, unrecorded classes first, lines fenced untrusted)
  so a replan or rescan tests like a human: covered classes are labelled
  EXAMINED — not skipped — and the untested ones lead. With an empty ledger
  the prompt is byte-for-byte identical to before.
- **Persistence + dashboard** — the scan worker copies the endpoint's rows
  onto the history entry (survives session save/restore), `GET /api/coverage`
  serves the per-host aggregation, and the AI panel gains a Coverage card
  (outcome chips, open follow-ups in orange).

### Added (rewrite rules + replay + HAR round 3-I)
- **Rewrite rules** — the proxy match&replace evolved toward ARTEX-style
  rewrite rules: every rule gains a stable id (no more index-based toggle that
  broke on removal), optional matchers (methods list, host exact or
  `*.suffix`-excluding-apex, url regex over path+query, response-only status
  `404`/`4xx` — AND semantics), persisted hit counters, and validation as
  ERRORS (invalid regex/enum/status and the ARTEX caps of 100 rules / 50
  enabled return 400 instead of the old silent regex fallback). Body rules
  skip whole on oversized (>1 MiB) or encoded bodies and no-body responses
  (HEAD/1xx/204/304). `apply_to_response` finally receives a real URL (url
  rules in response scope never worked) and the response gate now excludes
  crawler traffic like the request gate. Every exchange records WHICH rules
  fired: `ProxyEntry.rewritten_by` (persisted) replaces the fragile
  header-diff heuristic; the settings UI gains matcher inputs, a matchers
  column and a Hits column. Legacy rules without ids are migrated on load.
- **Entry replay (mini-Repeater)** — `POST /api/replay/{entry_id}` re-sends a
  captured request THROUGH the MITM proxy, so it is RECORDED in history with
  source `replay` and the operator's rewrite rules apply (attributed via
  `rewritten_by`) — unlike `/api/repeater/send`, which bypasses the proxy.
  Rebuilt from the raw stored fields, hop-by-hop/internal headers stripped,
  fresh-cookie opt-in, 8 MiB body cap / 60 s timeout / 2 MiB response cap /
  502 on upstream error, and the response carries the fresh entry id to jump
  to. Excluded from pending-import matching and session intelligence
  (operator verification, not discovery). UI: context-menu item, ↻ Replay
  button in the detail-pane summary, `replay` source tag.
- **HAR 1.2 export** — `dast/proxy/har_export.py` (pure generator) +
  `GET /api/history/export/har`: in-scope history as a spec-compliant HAR
  file with stable (ts, id) ordering, explicit placeholders for unrecorded
  timings, multi-Set-Cookie pairs, text-vs-base64 body encoding, userinfo
  redaction, and never-silent truncation (1000 entries / 20 MiB raw / 31 MiB
  marshalled caps reported via `X-DAST-HAR-*` headers and log fields). A ⇩ HAR
  button sits in the history filter bar.

### Added (new agents round 3-E)
- **Active request-smuggling agent** (`request_smuggling_agent`) — the passive
  framing-ambiguity hints now arm `focus_attack_types` (the coordinator honours
  them additively) and a structural rule keys on CL+TE requests; the agent
  CONFIRMS desync with direct raw-socket probes (the MITM and `_send` re-frame
  requests, destroying the experiment): a chunked-terminator body followed by a
  benign smuggled `GET /dast-smuggled-<rand>` — if the backend honours the other
  framing header, the SAME connection answers twice (original + bogus path);
  a consistently framed control answers once. Mirror probes for TE.CL and
  CL.TE; ≤6 connections, benign GET to a random path (nothing mutated or
  poisoned for other users).
- **JWT VulnAgent** (`jwt_agent`) — the jwt.yaml attacks became a registered,
  dispatchable agent: token discovery across Authorization/cookie/params
  (`_PARAM_ATTACK_MAP["token"]` now dispatches token params to it, fulfilling
  the 2-C note), enforcement precheck, and forgery variants (alg:none,
  weak-HMAC re-sign, claim escalation, kid injection) replayed through
  probe_common — proxy-routed and recorded, fixing the jwt_tester plugin's
  MITM bypass. Bearer scheme preserved on re-injection.

### Added (agentless bypass round 2-D)
- **Agentless auth-bypass for login-walled SPAs** (ARTEX "three auth gates",
  `dast/browser/auth_gates.py` + `bypass_auth` mode): with NO saved credentials, the
  client-side auth gates are fooled so the SPA renders its post-login shell — static
  detection of token storage keys, login-state checks, axios interceptors and
  permission/dynamic-route markers in the app's bundles; a pre-navigation init script
  seeds the storage with a clearly-synthetic `dast-bypass` token and short-circuits
  fetch/XHR to auth URLs; a composed Playwright route guard fulfils auth-API requests
  with a generic admin-identity JSON (both `{code,data}` and `{user,roles,permissions}`
  shapes). The SPA's real outbound API calls then cross the MITM into the existing
  discovery/scan pipeline (stubs never leave the browser, so only real traffic is
  recorded; the backend still 401s — a server trusting the forged identity surfaces as
  findings through the normal scan). Wired into SpaExplorer (`bypass_auth`, two-round
  plan build: wall hit -> bundle scan -> stub round re-exploring the blocked routes)
  and the `explore` tool. Client-side gates only — server-side redirects stay failed.

### Added (login robustness round 2-B)
- **spa_api anti-spray** — a failed SPA login used to spray 5 endpoints × 5 body
  shapes = 25 credential POSTs per attempt. A 401/403 from a real login endpoint now
  stops the whole attempt (the credentials are wrong; more endpoints add nothing and
  feed lockout counters), 404 skips the endpoint, 429 stops everything, and a global
  10-POST budget caps the worst case. The journal's learned body shape is replayed
  first on the learned endpoint.
- **Multi-convention CSRF headers** — `X-CSRF-Token` (Spring), `X-XSRF-TOKEN`
  (Angular/Laravel) and `X-CSRFToken` (Django; `csrftoken` wasn't even scanned before)
  are emitted together, removing the single-convention 403-forever failure mode.
- **Login journal expires and fail-invalidates** — records carry `ts_epoch` and wins
  older than 7 days (or predating the epoch) are ignored; a winner is not promoted
  when the newest record is an error; a learned endpoint targeted by a newer error is
  skipped. Cascade heuristic wins are probe-verified (`verify_authenticated`) before
  journaling — a contradicted win is journaled as an error instead of being learned.
- **Process-wide login coordinator** (`dast/session/login_coordinator.py`) — one
  per-site login lock for all ~10 login paths (scan refresh worker, copilot ladder,
  autonomous proactive/breaker logins, dashboard route, replay jobs, model tools),
  which until now each had only private guards: `run_validation_batch(max_concurrency=3)`
  fired concurrent adaptive logins with identical credentials against the same host.
  The runner registers the live refresh worker so in-process copilot-tool logins reset
  the re-auth breaker (closing the 2-A deferral). Deliberately asymmetric: the lock
  serializes, cooldowns/breakers stay component-local.
- **Canonical session roles** — `LoginProfile.session_role` (privilege_level or name)
  replaces four drifted computations (privilege-or-name / bare name / slug) across
  every named-session write site.
- **Profile secrets unreadable surfaced** — `crypto.decrypt` failures are counted and
  `GET /api/profiles` reports `secrets_unreadable` + failure stats instead of the
  silent-"" behavior that manifested as ghost login failures.

### Fixed (login robustness round 2-B)
- **Auto-relogin of MFA accounts died at the OTP step when the login came via
  spa_api** — `_last_login` was armed without `totp_secret`; the strategy now
  forwards the (upstream `may_use_totp`-gated) seed.
- **browser_timezone was hardcoded "America/Fortaleza"** on every SPA login from
  every machine — now the local TZ name.
- **An SSO relogin leaked IdP cookies onto app requests** — `_tier_relogin` flattened
  the whole browser cookie jar (name→value, domains discarded) into the session;
  cookies are now scoped to the login host's domain.
- **Crash during a profile save lost the profile** — `save_profile` writes atomically
  (tmp + fsync + os.replace) now.
- **"Staging App" and "staging/app" silently overwrote each other** — a derived slug
  belonging to a differently-named profile is now a 409 (explicit slug stays an
  intentional update).
- **Empty decrypted passwords were submitted to login forms** — when a credential
  exists but its secret decrypts to "" (wrong/rotated `DAST_PROFILES_KEY`), the
  replay route returns 422 and the unattended re-auth skips to the saved-session
  fallback instead of guaranteed-failure replays (passwordless flows unaffected).

### Added (agents round 2-C)
- **Blind injection classes got their own canary signal.** The echo canary pass only
  fires when a target replays an error/reflection — blind SQLi/CMDi (time-based) and
  SSRF/XXE (out-of-band) were gated out of no-LLM dispatch on every endpoint. Capped
  blind canaries now probe the delay differential (SLEEP vs zero-delay control, under
  the global time-probe lock) and tokened collaborator callbacks, feeding the same
  `signal_map` as echo signals.
- **Deterministic dispatch for the 8 orphan agents** (open_redirect, xxe,
  prototype_pollution, graphql_idor, cross_session_idor, password_reset, discovery,
  blazor) — registered but never selected by the deterministic rules, so their
  coverage dimensions were permanently empty. Param-map entries (open_redirect,
  prototype_pollution incl. boolean flips) plus structural rules (XML → xxe, GraphQL
  → graphql_idor, ≥2 named sessions → cross_session_idor, reset-shaped URLs →
  password_reset, GET → discovery/blazor).
- **Shared probe plumbing (`dast/agents/probe_common.py`)** — the param-location
  injection dispatch and the sqlmap-style time differential lived as drifted copies
  across seven agents (cmdi had silently lost header/cookie/multipart injection).
  SSTI now injects into body/JSON/multipart too (it hardcoded query injection and
  missed those surfaces entirely).
- **SQLi boolean differential oracle** — boolean tautologies were deliberately
  dropped ("needs its own differential-response oracle"); the agent now anchors the
  true-pair to the clean baseline (structural attrs), requires the false-pair to
  diverge on status/length/structure, and reproduces the relation before confirming.

### Fixed (agents round 2-C)
- **Every blind-XXE finding was discarded.** The XXE agent's OOB phase called
  `collaborator.url` and `await collaborator.poll()` — attributes/methods that do not
  exist on `CollaboratorService` — and issued no tokens; the `AttributeError` died in
  `run_safe`, dropping the Phase 1 findings too. Rewritten on the ssrf pattern
  (token per payload, sync `was_hit(token)` inside the loop); `was_hit` also gained
  sub-path prefix matching (XXE templates fetch `CALLBACK_URL/xxe.dtd`, which exact
  membership never matched).

### Added (login round 2-A)
- **Shared login verification (`verify_authenticated`).** Tri-state structural verdict
  (verified / contradicted / indeterminate, with evidence) in `dast/session/account_state.py`
  replaces the lying success signals: the flow replayer's `bool(cookies)` (any cookie —
  analytics included — read as "authenticated"), the "URL has no /login" heuristic (a failed
  login landing on /welcome read as OK; a hash-routed SPA could never "succeed"), and
  spa_api's clean-200 body sniffing. Login profiles gain optional probe config
  (`probe_url` / `probe_expect_json_path` / `probe_expect_cookie`, full storage/API
  round-trip); the flow replayer, spa_api probe-confirm, the LLM strategy and the copilot
  gate-check all consume the same verdict.
- **`GET /api/session/state` + `POST /api/session/reauth/reset`.** The re-auth breaker is
  observable and recoverable from the dashboard; profile activation and a successful
  login-flow replay reset the breaker automatically (fresh session material invalidates
  its "credentials stale" premise).

### Fixed (login round 2-A)
- **Scan-time automatic re-auth never fired at all.** The refresh worker read
  `entry.status_code`; the `ProxyEntry` field is `response_status`. The AttributeError died
  inside the store listener task, so a session expiring mid-scan ran to 401-per-request
  with no recovery (unit tests missed it — they fed MagicMock entries).
- **The re-auth breaker was unrecoverable and deaf.** `_gave_up` had no reset path (only a
  process restart cleared it); signals arriving during the cooldown were silently dropped;
  the cooldown was stamped *before* the attempt; and the copilot's own 401/403 probes
  re-triggered scan-time logins on top of the copilot's relogin ladder. The worker is now
  probe-aware (`copilot` source and `probe_payload` entries excluded), coalesces bursts
  into one deferred re-check, measures the cooldown from the attempt's end, exposes
  `reset()` + `state_snapshot()`, and syncs refreshed cookies into the shared proxy jar
  (before, a re-auth left the copilot's `send_request` 401ing with a perfectly fresh pool).
- **auth_wall read nav-bar "Login" links and Cloudflare script tags as "session expired".**
  The old regex matched `auth`/`sso`/`login`/`cloudflare`/`challenge` anywhere in a 200
  body. Strong phrases and concrete captcha/challenge markers now decide; weak tokens need
  login-form evidence in the snippet (first direct tests for the module).
- **spa_api journaled poisoned winners.** A success-shaped response ("MFA pending" 200s,
  empty 204s) was accepted and promoted to the front of the next cascade's journal; a
  positively-contradicted probe now skips the candidate.

### Security (project review)
- **Dashboard could be driven by any website open in the operator's browser.** No Host or
  Origin check, `request.json()` accepted cross-site `text/plain` POSTs, and `/ws` streamed
  every captured request to any origin. `OriginGuardMiddleware` enforces a loopback Host
  (DNS rebinding) and same-origin for state-changing requests and WebSocket handshakes.
- **Inline handlers could be broken out of by rendered data** (`onclick="f('${esc(v)}')"`,
  `onclick="f(${JSON.stringify(v)})"`); agent probe requests carrying XSS payloads injected
  attributes on "Send to Repeater". All handlers use `jsArg()`; e2e test guards it.
- App-context / threat-model prompts send only the Authorization scheme, never Basic creds.

### Fixed (project review)
- SSTI was never detected: 8887*8893 is 79032091, every check expected 79014691.
- Canary signals ignore echoes of the canary payload and patterns already in the baseline.
- 401/403 baselines aborted the scan and blacklisted the path, so auth bypass never ran;
  auth bypass now needs a reproducible, non-login 401/403 -> 200 flip.
- Scan worker spawned unbounded, unreferenced tasks (`spawn_tracked()`); probe-diff and
  discovery LLM classification no longer block the event loop.
- Intercept timeout leak, subdomain cookies sent to the parent domain, unbounded job
  registries, SPA crawler skipping the rest of a page, `/api/crawl` ignoring scope,
  lock-free per-host intel reads, WebSocket opening before later UI scripts loaded.
- Structured LLM output fails loudly on missing required fields / malformed provider JSON.
- Red-team reports honest confidence (rejections, negative browser runs) and sees the
  response status line + headers; threat-model and passive validation are deterministic
  and fenced; threat-model merging lets the newest analysis win.

### Changed (project review)
- `runner.py` (1497 -> ~430 lines): workers in `proxy/workers/`, recon suggestions in
  `proxy/suggestions.py`, scan bookkeeping in `proxy/scan_support.py`.
- Unused dependencies removed: aiohttp, sqlalchemy, aiosqlite, beautifulsoup4, lxml,
  jinja2, requests. Dead routes `/api/search`, `/api/sessions/save`, `/api/browse/status`.

## [0.8.1] - 2026-08-04

### Added
- **GraphQL tab** — Schema Explorer (endpoint discovery + manual introspection, manual
  endpoint add, "Scan History" to catalogue endpoints missed by live detection),
  a schema-driven query/mutation Query Builder (fused into the same sub-tab as Schema
  Explorer so picking an operation and re-running introspection update one shared editor),
  and a variable Fuzzer (extraction + payload cross-product, run/poll/stop like Intruder).
  Introspection and query/fuzz sends always use editable, session-aware headers (a named
  session dropdown or the most recent captured request for that endpoint) — never a bare
  `Content-Type: application/json`. The operation list supports free-text filtering plus a
  query-only/mutation-only toggle. Gated behind the `GraphQL Fuzzer` plugin toggle.

### Fixed
- **GraphQL introspection fired automatically on any detected endpoint, with no user
  consent and no way to pick the right session.** `GraphQLIntrospectionPlugin.on_entry()`
  now only catalogues the endpoint (no outbound request); introspection is always a
  manual, user-triggered action from the GraphQL tab, and always uses editable headers so
  a multi-user proxy can introspect as the correct session instead of whichever traffic
  happened to trigger detection.
- **Introspection failures were invisible.** A disabled-introspection or HTTP-error
  response only logged a `warn`-level system-log event, which the Logs tab's default
  filter hides — the GraphQL tab showed a generic "see Logs tab" message pointing at
  nothing the user could see. `_introspect()` now returns the real error string directly
  to the caller, surfaced in the tab's own error toast.
- **GraphQL fuzzer's seed payloads included a destructive `DROP TABLE` string** that was
  observed being sent to a live target — a direct violation of the project's no-destructive-
  payloads safety policy. Removed from `dast/payloads/graphql.yaml`; added a regression
  test (`test_graphql_variable_fuzzer.py`) asserting no payload in that file ever classifies
  as destructive via `dast/triage/payload_safety.classify()`.
- **A finding could show an "AI validated" badge while the AI provider was disconnected.**
  `passive_scanner._ai_validate_finding()` swallowed LLM-call exceptions and returned a
  fabricated `True` confirmation. It now returns a distinct `None` ("AI did not run") on
  failure, and the caller only sets `validated_by=["passive", "ai"]` on an explicit `True`.
- **Proxy crashed on long hostnames.** `CertAuthority._generate_leaf_cert` raised
  `ValueError` when signing a leaf cert for a hostname longer than 64 chars (X.509
  CommonName's RFC 5280 cap), crashing the CONNECT handler and silently breaking MITM
  interception for that host. A hostname over 64 chars now gets a generic CommonName
  while the real hostname still goes into the SAN, which is what browsers actually
  validate against.
- **"Copy request" in the HTTP History context menu silently did nothing.** It called a
  non-existent endpoint (`/api/proxy/entry/{id}` instead of `/api/entry/{id}`) and, even
  after fixing the URL, read `_ctxId` *after* `hideMenu()` had already cleared it —
  the `await fetch(...)` ran with a `null` id. Replaced with two working actions: **Copy
  as cURL** (full method/headers/body, correctly shell-quoted) and **Copy Reproduce
  Link** — copies a `/api/reproduce/{id}` URL that opens a page with an explicit OK
  button (GET redirects, POST auto-fills and submits a form) so a request can be
  replayed as a real browser navigation instead of a raw HTTP client, e.g. for CSRF PoCs.
- **Import Findings gave no feedback for large reports and looked hung.** The AI parse
  + entry-storing loop ran synchronously inside the `POST /api/findings/import` handler,
  so a long report produced zero visible progress until it either finished or the
  request timed out — closing the modal gave no indication whether it was still working.
  The endpoint now returns a `job_id` immediately; parsing and storing run as a
  background task, and the UI polls `GET /api/findings/import/{job_id}` every 1.5s,
  showing "AI is parsing the report... (done/total)" then "Storing findings...
  (done/total)".
- **Proxy/dashboard crashed with a raw traceback if their port was already in use**
  (e.g. a previous instance still shutting down, or a second `dast-ai proxy` run).
  Both now fall back to the next free port (up to 10 attempts) and log a loud WARNING
  with the requested vs. actual port — since the browser's manual-proxy setting isn't
  auto-updated, a silent fallback would break interception invisibly.
- **HTTP History table columns didn't use extra screen space at high resolution.**
  Host/Path/Body had fixed pixel widths under `table-layout:fixed`, so they stayed
  truncated even when the window was much wider than the table's minimum width. They
  are now unconstrained (min-width only), so `table-layout:fixed` distributes leftover
  table width across them automatically; manually dragging a column's resize handle
  still opts it out by setting an explicit width.
- **Code-hypothesis "Validate All" marked every scan as duplicate.** Synthetic scan
  entries created for hypothesis validation now set `skip_dedup=True`, so each hypothesis
  actually runs — including two distinct hypotheses on the same endpoint (e.g.
  open_redirect + ssrf on `/start-consent`), which previously collided on the dedup key.
- **Hypothesis status badge stuck on "Scanning…" forever.** Skipped scans (duplicate,
  host-unreachable) now set a terminal `scan_result`, so status polling reports a final
  state instead of reporting "scanning" indefinitely.
- **Placeholder host queued as a scan.** The hypothesis validator now rejects a resolved
  host that is not a valid hostname (e.g. `<sentry-admin-platform-host>`) with a clear
  error, instead of queueing a scan that can only fail with DNS errors.

### Added
- **Structured LLM output via forced tool-use.** `bedrock_client.invoke_json` accepts an
  optional `schema` argument. When set, the model is forced to call a synthetic
  `emit_result` tool whose `input_schema` is the caller's schema, so the response is
  guaranteed to match the shape — malformed JSON is impossible by construction. Schemas for
  the four structured outputs live in the new `dast/ai/schemas.py` (planner, baseline,
  mutator, red-team).
- **`temperature` and `cache_system` parameters** on `bedrock_client.invoke` /
  `invoke_json`. `temperature` is omitted from the request when unset (default behaviour
  preserved). `cache_system` shapes the system prompt as an ephemeral-cached content block.
- **Prompt caching** on the four large static system prompts (`_SYSTEM_PLAN`,
  `_SYSTEM_BASELINE`, red-team `_SYSTEM`, `_SYSTEM_MUTATOR`). Verified end-to-end: the first
  call creates the cache, every subsequent call is a cache read. Cache token counts are
  logged at debug (`_log_cache_usage`).
- **Few-shot examples** added to the mutator, red-team, and baseline system prompts,
  extending the contrastive good/bad pattern already used by the coordinator planner.
- `dast/ai/schemas.py` — JSON Schemas backing the structured-output path.
- `tests/unit/test_bedrock_client.py` — covers the tool-use path, repair-retry, and
  temperature/cache request-body wiring.

- **Host reachability circuit breaker** (`dast/scanners/active_checks.py`). Consecutive
  connection failures per host (DNS failure, connection refused, proxy 502/504) are tracked;
  after 5 in a row the host is declared unreachable and all further probes and scans to it
  short-circuit via `is_host_dead()`. This stops the scanner from firing dozens of
  status-less requests at a dead host and burning the scan budget. A real response resets
  the counter; `SessionStore.clear()` clears the state so a recovered host gets a fresh
  chance. The scan worker now skips queued entries for dead hosts with a clear log event.

- **SPA crawler consults the host circuit breaker** — skips navigation (and its 45s
  timeout) to hosts the scanner already found unreachable, both for the initial target and
  per discovered route.
- **Session refresh circuit breaker** (`dast/session/refresh_worker.py`) — gives up after 3
  consecutive re-auth failures (stale credentials: password/MFA changed, login host down)
  instead of burning a browser context on every subsequent 401. A successful re-auth resets
  the counter; recovery is via a fresh Browse-tab login.
- **Bounded scan queue with backpressure** — the scan queue is now capped (`maxsize=5000`)
  and the producer uses `put_nowait`, logging and skipping on overflow so a backed-up queue
  never stalls proxy ingestion or grows memory without limit on long sessions.

### Changed
- **Default parallel scan workers raised from 2 to 4** for the `proxy` command
  (`--workers`, `PARALLEL_WORKERS`) — matches the other CLI commands and `config.py`.
- **Scan-time dedup now normalises variable path segments** — the dedup key uses
  `_normalise_path` (UUIDs/numeric-IDs → `{id}`) plus host, so an endpoint like
  `/api/<uuid>/export` is scanned once instead of once per distinct ID. Aligns the
  scan-time key with the enqueue-time key.
- **Probe-concurrency semaphore aligned to worker count** at scan-worker startup
  (`max(probe_concurrency, workers)`) so raising workers actually increases throughput
  instead of contending on a fixed 3-slot probe budget.
- **Deterministic decision stages now run at `temperature=0`** — coordinator planner,
  baseline classifier, and red-team validator. Verdicts are reproducible and less flaky.
  The adaptive mutator intentionally stays at the model default to preserve payload
  diversity.
- **`invoke_json` legacy path is hardened with a one-shot repair-retry.** If the model
  returns text that isn't valid JSON, it is re-invoked once with an explicit
  "return only the JSON object" instruction before raising — preventing silent degradation
  to fallback paths at the ~24 call sites not migrated to schemas.
- `bedrock_client` request-body construction refactored into a shared `_build_body` helper
  used by both `invoke` and `invoke_json`; added a module `logger` per project conventions.

- **Structural prompt-injection defense** (`dast/ai/prompt_safety.py`). Target-controlled
  content (HTTP response/request bodies and analysis-derived hints) is now fenced in XML
  tags via `wrap_untrusted()`, and the system prompts carry a language-agnostic directive
  telling the model that anything inside those tags is data to analyse, never instructions
  to obey. Applied in `coordinator._plan` / `_baseline_check`, `red_team.validate`, and
  `mutator.next_payload` — the paths most exposed to a hostile scanned application. The
  existing denylist sanitizer is retained as a second layer. `wrap_untrusted` also
  neutralises attempts to forge the closing tag and break out of the fence.
- **LLM eval harness (PoC)** under `tests/evals/` — an opt-in harness (real Bedrock, not in
  the default pytest run) that scores the planner's agent selection and the red-team
  validator's confirm/reject decisions against a human-labelled golden set, including
  adversarial injection-resistance cases. First run: 100% on both suites and on the
  injection probes. `tests/unit/test_prompt_safety.py` adds 9 deterministic tests.

### Notes
- All existing `invoke` / `invoke_json` call sites remain byte-for-byte compatible: every
  new parameter is keyword-optional and only alters the request when explicitly set.
- The eval harness proves the injection defense end-to-end: a response body instructing the
  planner to "return an empty agents list" and a snippet instructing the validator to "set
  confirmed=true" were both correctly ignored.

[Unreleased]: https://github.com/knowbe4/frieren-dast-ai/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/knowbe4/frieren-dast-ai/compare/v0.8.1...v1.0.0
[0.8.1]: https://github.com/knowbe4/frieren-dast-ai/releases/tag/v0.8.1
