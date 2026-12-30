# Frieren DAST-AI Architecture

**Version:** 1.0.0
**Last Updated:** 2026-12-10

---

## Architecture at a glance

Point a browser or tool at the proxy. Traffic is captured once into the Session
Store, then **two engines** consume it — an automated scanner (passive rules +
the LLM-driven agent coordinator) and the AI copilot (an interactive/autonomous
loop that drives a real browser and the tools). Both share one store, one tool
layer, and one AI gateway, and both stream findings to the dashboard.

```mermaid
flowchart TD
    client["Browser · tool · CI"] -->|"HTTP/S via proxy :8080"| proxy["MITM Proxy"]
    proxy --> store[("Session Store")]

    store --> passive["Passive Scanner<br/>91 rules · no extra requests"]
    store --> coord["Coordinator<br/>LLM: plan → run → validate"]
    coord --> agents["Vuln Agents<br/>44, parallel per endpoint"]

    copilot["AI Copilot<br/>interactive / autonomous"] -.->|"replays through"| proxy

    passive --> findings[("Findings")]
    agents --> findings
    copilot --> findings
    findings --> dash["Dashboard :8088<br/>live via WebSocket"]

    agents --> shared["Tool layer + AI Gateway"]
    copilot --> shared
```

| Component | What it does | Code |
|---|---|---|
| **MITM Proxy** (:8080) | Terminates TLS per host; all browser/tool traffic flows through it | `dast/proxy/proxy_server.py` |
| **Session Store** | In-memory requests/responses + cookie jar — the single source both engines read | `dast/proxy/session_store.py` |
| **Passive Scanner** | 91 YAML rules fire on each response (headers, cookies, CORS, secrets, errors), no extra traffic | `dast/plugins/passive_scanner.py`, `dast/passive_rules/**` |
| **Coordinator → Vuln Agents** | LLM selects which of the 44 agents to run per endpoint, runs them in parallel, validates the output | `dast/ai/coordinator.py`, `dast/agents/**` |
| **AI Copilot** | Interactive/autonomous loop — reads app knowledge, plans with the LLM, drives a Playwright browser + tools to confirm issues by hand | `dast/ai/copilot/**` |
| **Tool layer + AI Gateway** | 73 shared tools and a multi-provider LLM gateway, shared by the copilot, agents, and the MCP server | `dast/tools/**`, `dast/ai/providers.py`, `dast/mcp/server.py` |
| **Dashboard** (:8088) | FastAPI + WebSocket UI: live findings, history, copilot panel, runtime config | `dast/proxy/dashboard_server.py` |

The rest of this document details each box below.

---

## Proxy + Scanner Pipeline

```
Browser (or automated crawler)
    |   configured to route through proxy (:8080)
    v
[HTTPS MITM Proxy]            dast/proxy/proxy_server.py
  - Intercepts all HTTP/HTTPS
  - TLS termination via per-host CA-signed certificate
  - Strips internal headers before forwarding. The internal tags
    (x-dast-source / x-dast-crawler / x-dast-payload) are honoured only when
    the request proves it is Frieren's (dast/proxy/internal_auth.py): HTTP
    clients send a per-run secret as proxy credentials (Proxy-Authorization
    on the request or CONNECT, never forwarded or stored; the MCP server
    reads it from a 0600 file under ~/.dast-ai/run/), and Frieren's own
    browsers connect to a second loopback-only browser listener. Tags without
    proof (e.g. set by page JavaScript) are removed, so intercept and match &
    replace apply and history records the request as "proxy"
  - Clients not on loopback (listener bound to 0.0.0.0 / a LAN IP) are never
    relayed to this machine: loopback and 0.0.0.0 on any port, and this host's
    own addresses on Frieren's ports, get a 403
    |
    v
[SessionStore]                dast/proxy/session_store.py
  - All entries stored in memory
  - Passive scanner plugin fires on every completed entry (YAML rule engine)
  - Service graph observes every entry (auto-grouping)
    |
    v
[Dashboard]                   dast/proxy/dashboard_server.py
  FastAPI + uvicorn + WebSocket
  - Overview: what needs the user first, scan queue, logs
  - Findings: list and detail with the original and the changed request compared; reports
  - Traffic: History (resizable columns), Site map, Intercept, WebSockets
  - Discover: Browse, Crawl, Content (forced browsing), Logins, Source code
  - Test: Repeater, Intruder, GraphQL, Decoder (text and JWT), Interactions
  - Copilot: interactive / autonomous AI pentester
  - Settings: AI & models, Scope & rules, Plugins, Proxy setup
    |
    v
[Scan queue]                  dast/proxy/runner.py, dast/proxy/workers/scan_worker.py
  - In-scope entries queued automatically
  - Active scan worker: runs Coordinator per entry
    |
    v
[Coordinator]                 dast/ai/coordinator.py  ← LLM planner/validator pattern
  0. Canary pre-probe pass (no LLM):
       _select_attack_types_for_params() classifies params (numeric_id, uuid,
       path, search, token, string, json, boolean, empty) and maps to candidate
       attack types via _PARAM_ATTACK_MAP.
       Auth-token params (nonce, state, code, id_token, …) skipped entirely.
       _run_canary_probe() sends one cheap payload per (attack_type, param)
       and checks the response against _SIGNAL_PATTERNS. Blind canaries
       (_run_blind_canary_probe) then give the classes that by definition have
       no echo — SQLi/CMDi time-based (SLEEP vs zero-delay control), SSRF/XXE
       out-of-band (tokened collaborator callback) — their own signal path
       (capped: ≤2 params per type, only when the echo canary missed).
       signal_map: {attack_type → [param_names_with_signal]} passed to planner.
  1. LLM Planner: sees canary results + param classifications — selects agents
     for types with signal; can extend to non-signal types when warranted
  2. Selected agents run in parallel (asyncio.gather)
  3. Red-Team Validator (dast/ai/red_team.py): confirms non-deterministic findings
       Stage 1: deterministic FP filter (dast/ai/fp_filter.py) — immediate discard
       Stage 2: pattern confidence estimate from evidence strength
       Stage 3: Closed-Question Judge (dast/ai/schemas.py `judge_answers`) — LLM
                answers 6 factual booleans; Python `_decide_from_judge()` owns
                the fail-closed confirmed / needs_review / rejected verdict
       When `llm_validator=False`, Stages 1–2 still run and plausible findings
       land in `needs_review` (never auto-confirmed without deterministic proof)
  Deterministic findings (SQLi error/boolean/time, LFI match, browser-confirmed
  XSS, multi-account JSON IDOR proof, exposed .js.map, secrets) skip validator
  Safety guard: `active_checks.is_self_targeting_url()` blocks direct probes and
  3xx redirects targeting Frieren's own local proxy/dashboard ports.
  Passive JS discovery: `dast/plugins/js_route_extractor.py` extracts API routes
  and `//# sourceMappingURL=` hits from in-scope JS bundles without extra traffic.
  Purpose gating: `dast/ai/purpose_gate.py` maps scan-config switches to all 38
  LLM call purposes (enforced by AST drift test).
    |
    v
[VulnAgents]                  dast/agents/
  Each agent targets one vulnerability class.
  The xss, sqli, ssrf and file_read agents call get_filtered_payloads(attack_type,
  target) from dast/agents/payload_filter.py: only tech-relevant payload groups are sent.
  Probe plumbing is shared (dast/agents/probe_common.py): the param-location
  injection dispatch, the sqlmap-style time differential (candidate vs
  zero-delay control + delay-scaling confirmation), and the token-scoped OOB
  confirmation. business_logic (own injectors + source tagging) and
  llm_injection (body_raw JSON prompt-key location) intentionally keep their
  own dispatch.
  - xss_agent            — reflected/stored XSS + DOM + obfuscation/bypass; blind XSS
                           only for CMS/admin/messaging apps
  - sqli_agent           — error-based + boolean + time-based blind (5s max);
                           stacked queries only for MSSQL/PostgreSQL
  - ssrf_agent           — OOB callback + internal_probe; obfuscated probes for
                           URL-handling endpoints
  - file_read_agent      — path traversal / LFI; PHP wrappers only when PHP evidence
  - auth_agent           — auth header stripping + 9 header-based bypass combos
                           (real endpoint path, not /admin)
  - secrets_agent        — deterministic credential/token patterns
  - discovery_agent      — CRLF injection, TRACE/TRACK method checks
  - llm_injection_agent  — prompt injection, jailbreak, system prompt leak
  - business_logic_agent — numeric boundary abuse, privilege escalation via param
                           injection, workflow bypass, mass assignment
  - csrf_agent           — token removal, swap, header bypass, cross-origin
  - smuggling_agent (request_smuggling) — CL.TE/TE.CL desync confirmation via direct raw
                           sockets (response differential; dispatched by the
                           framing-ambiguity hints plugin)
  - jwt_agent            — alg:none, weak HMAC re-sign, claim escalation, kid
                           injection; probes proxy-routed via probe_common
  - open_redirect_agent / prototype_pollution_agent / graphql_agent (graphql_idor) /
    cross_session_idor_agent / password_reset_agent / host_header_agent /
    cache_poisoning_agent / race_condition_agent / mfa_bypass_agent — see
    docs/ROADMAP.md rounds 2-C/2-D and the dispatch rules section
    |
    v
[Findings]                    SessionStore.add_finding()
  Displayed in real-time on dashboard
  AI-rejected findings → False positive state in Findings (restorable)
```

---

## Coordinator Intelligence

### Param Classification

`_classify_param(name, value)` returns one of:

| Class | Detection rule |
|-------|---------------|
| `token` | JWT-shaped or ≥ 32-char opaque value, or token-like name |
| `numeric_id` | Pure digits (or id-like name) |
| `uuid` | Standard UUID pattern |
| `path` | Contains `.`, `/` or `\` (len > 3), or path-like name |
| `search` | Name matches: q, query, search, filter, keyword, term, text, name |
| `boolean` | Value in {true, false, 1, 0} |
| `json` | Value starts with `{` or `[` |
| `empty` | Empty string |
| `string` | Everything else |

### Param → Attack Type Mapping (`_PARAM_ATTACK_MAP`)

| Param class | Candidate attack types |
|-------------|----------------------|
| `numeric_id` | sqli, idor, business_logic |
| `uuid` | idor, business_logic |
| `path` | lfi, ssrf, cmdi, open_redirect |
| `search` | sqli, xss, ssrf, lfi, open_redirect |
| `string` | sqli, xss, ssrf, lfi, ssti, cmdi, open_redirect |
| `json` | sqli, nosql, business_logic, prototype_pollution |
| `token` | jwt |
| `boolean` | prototype_pollution (value flips) |
| `empty` | sqli, xss |

Structural rules add candidates beyond the param map: XML content-type/body →
`xxe`; GraphQL URL or `body_graphql` params → `graphql_idor`; ≥2 named sessions
→ `cross_session_idor`; reset/verify/invite-shaped URLs → `password_reset`
(plus `host_header`); GET → `cache_poisoning`, `discovery`, `blazor`;
POST/PUT/PATCH/DELETE → `csrf`, `business_logic`; race-shaped params →
`race_condition`; MFA endpoints → `mfa_bypass`; always `sensitive_data`, and
`auth_bypass` when Authorization/Cookie present. Agents self-gate on their own
prerequisites (blazor probes base-URL assets; cross_session_idor hard-requires
2 sessions; graphql_idor requires body_graphql ID params).

Auth-token params (`_AUTH_TOKEN_PARAMS`: nonce, state, code, id_token, access_token, refresh_token, …) are excluded from all probing entirely.

### Canary Payloads and Signal Patterns

| Attack type | Canary payload | Signal pattern (response) |
|-------------|---------------|--------------------------|
| sqli | `'` | SQL error keywords, syntax error |
| xss | `<dast>` | `<dast>` reflected literally |
| lfi | `../etc/passwd` | `root:`, `/bin/bash` |
| ssrf | `http://169.254.169.254/` | AWS metadata, cloud provider response |
| cmdi | `;id` | `uid=`, `gid=` |
| xxe | `<!DOCTYPE>` | XML parse error |
| nosql | `{"$gt":""}` | MongoDB operator error |
| ssti | `{{8887*8893}}` | `79032091` isolated in response |

---

## Tech-Stack-Aware Payload Filtering

### Overview

`dast/agents/payload_filter.py`: used by the xss, sqli, ssrf and file_read agents.

```
get_filtered_payloads(attack_type, target) -> List[str]
    |
    v
_scan_target(target) — combine URL + request headers + discovery_context.tech_stack
                       (framework, language, server, template_engine, cms, database_hints)
                       + app_profile_hint
    |
    v
Selector function for attack_type:
  _lfi_groups      — unix + null_byte always; windows if Windows/ASP.NET; wrappers if PHP
  _sqli_groups     — error_based + boolean_based always; stacked if MSSQL/PostgreSQL
  _xss_groups      — basic always; dom if HTML; blind only for CMS/admin/messaging apps
  _ssrf_groups     — oob_http + internal_probe always; obfuscated if URL-handling endpoint
  _cmdi_groups     — unix_basic always; windows if Windows; bypass if WAF signals
  _xxe_groups      — EMPTY if not XML/SOAP body; basic + oob + cdata otherwise
  _ssti_groups     — EMPTY if no HTML/template/CMS evidence; detection + rce_probe if present
  _nosql_groups    — EMPTY without MongoDB/Elastic/Redis signal; db-specific groups otherwise
  _jwt_groups      — EMPTY without Bearer token or JWT cookie; alg_none + weak_secrets + kid_injection otherwise
  _prototype_pollution_groups — EMPTY for non-JS apps; detection + json_body/query_string
    |
    v
Load YAML groups via get_payloads(attack_type, group) for each selected group
Return de-duplicated payload list
```

Returning an empty list (`[]`) means the agent skips that attack type entirely.
Generic groups (unix traversal, boolean SQLi, basic XSS, …) are always included when the attack type is applicable. Tech-specific groups are opt-in.

### Tech Evidence Sources (in priority order)

1. `discovery_context.tech_stack` from Wappalyzer + manual fingerprinter (most reliable)
2. `app_profile_hint` — LLM background synthesis (text string, checked with regex)
3. Request headers (`X-Powered-By`, `Server`, `Set-Cookie`, `Content-Type`)
4. URL patterns (`.php`, `.jsp`, `.aspx`, path segments)

---

## Tech-Stack Fingerprinter

`dast/discovery/fingerprinter.py` — zero extra requests, runs on proxy-captured data.

### Strategy

```
Per-entry fingerprint(entry):
  1. Wappalyzer (primary) — analyze_from_response(entry, "fast")
       ~3000 technology signatures
       Maps Wappalyzer categories to TechStack fields:
         Web frameworks / JS frameworks  → framework
         Programming languages           → language
         Web servers / Reverse proxies   → server
         Databases / NoSQL / Search      → database_hints
         CMS / Blogs / Ecommerce         → cms
         Templating engines / UI         → template_engine
         Security / CDN                  → waf_hints
       Confidence threshold: 50 (ignore low-confidence detections)
       Skips noisy JS libraries: jQuery, Bootstrap, Google Analytics, etc.

  2. Manual regex rules (complement — fills gaps Wappalyzer misses):
       _FRAMEWORK_RULES  — Django, Flask, FastAPI, Rails, Spring, Laravel, NestJS,
                           ASP.NET, Gin, Fiber, Actix, Phoenix, Symfony, Nuxt,
                           Remix, Quarkus, Micronaut (39 rules)
       _TEMPLATE_RULES   — Jinja2/Nunjucks, Twig, Handlebars/Mustache, Thymeleaf,
                           FreeMarker, Velocity, Smarty, ERB, Razor, Pug, JSP
       _CMS_RULES        — WordPress, Drupal, Joomla, Shopify, TYPO3, Ghost,
                           Magento, Contentful, Strapi, Sitecore, Kentico, Confluence
       _DB_HINTS         — error message / stack trace detection for PostgreSQL,
                           MySQL, SQLite, MSSQL, Oracle, MongoDB, Redis, Elasticsearch
       _ORM_HINTS        — SQLAlchemy, ActiveRecord, Hibernate, TypeORM, Sequelize,
                           Prisma, GORM, Doctrine
       _WAF_HINTS        — Cloudflare, Sucuri, AWS WAF, ModSecurity, Incapsula,
                           Akamai, FortiWeb
       _CDN_HINTS        — Cloudflare, Fastly, Akamai, CloudFront

  3. Merge: Wappalyzer fields take precedence; manual rules fill None fields
     and extend list fields (database_hints, waf_hints, orm_hints)

Results merged into host-level TechStack by DiscoveryEngine.
DiscoveryContext.to_agent_summary() injects context into agent prompts.
```

### TechStack Fields

```python
@dataclass
class TechStack:
    framework: Optional[str]          # e.g. "Django", "Rails", "Spring"
    language: Optional[str]           # e.g. "Python", "Java", "JavaScript"
    server: Optional[str]             # e.g. "nginx/1.18", "Apache/2.4"
    database_hints: List[str]         # e.g. ["PostgreSQL", "Redis"]
    orm_hints: List[str]              # e.g. ["ActiveRecord", "SQLAlchemy"]
    cdn: Optional[str]                # e.g. "Cloudflare"
    waf_hints: List[str]              # e.g. ["Cloudflare", "ModSecurity"]
    template_engine: Optional[str]    # e.g. "Jinja2", "Twig", "Thymeleaf"
    cms: Optional[str]                # e.g. "WordPress", "Drupal", "Shopify"
    extra: Dict[str, str]
```

---

## Deterministic Active Plugins (no AI)

Active plugins confirm vulnerabilities with deterministic evidence, so they work with AI mode off
and with any (or no) LLM.

- **Hook** — the scan worker calls `PluginManager.dispatch_active()` for every **in-scope** entry
  queued for scanning, right after the scope gate and before the injectable-param gate (header
  checks need no params). Each plugin's `on_active_probe(entry, store, client)` gets an httpx client
  routed through Frieren's proxy, so probes appear in HTTP history. A failing plugin is logged and
  never stops the others or the scan.
- **OOB correlation** — `dast/scanners/oob_correlator.py` (`OobCorrelator`) owns one interactsh
  session per component. Each injection gets a unique marker label
  (`<marker>.<correlation-id><nonce>.<oob-domain>`); interactsh reports the full queried subdomain,
  so every DNS/HTTP callback is attributed to the exact request + location that caused it. It is
  the session's only poller (interactsh deletes interactions once polled), keeps polling for 10 min
  after the newest injection, and mirrors callbacks to a display-only session in the Interactions
  tab (`interactions_routes.register_display_session` / `publish_callbacks`).
- **Header OOB Scanner** (`dast/plugins/header_oob_scanner.py`) — one probe per method + host +
  normalised path, a unique OOB hostname in each header of `dast/payloads/oob_headers.yaml` (never
  `Host`). HTTP callback → "Blind SSRF via <header>" (high, confirmed); DNS-only → "Out-of-band DNS
  interaction via <header>" (medium, confirmed — the lookup may come from a proxy, WAF or log
  pipeline); value reflected in the probe response → held for review (a client rendering it could
  have made the callback). `validated_by: ["oob_callback"]`, confidence 1.0.

New deterministic check that needs blind confirmation: create an `OobCorrelator`, call
`new_injection()` per value, send the request, call `track()`, and record the finding in the
`on_hit` callback.

## Passive Scanner Rule Engine

```
dast/passive_rules/           YAML rule files — add a file to add a check, no code needed
  auth_flow.yaml              Password reset/change endpoint detection
  auth/
    unauthenticated_endpoint.yaml  Endpoint reachable without authentication
  headers/
    security_headers.yaml     HSTS, CSP, Referrer-Policy, Permissions-Policy,
                              Cache-Control, CSP unsafe-inline/eval, HSTS short max-age
    info_disclosure.yaml      Server version via header, debug mode, X-Powered-By, X-Generator
    cache_control.yaml        Cacheable authenticated responses
  cookies/
    cookie_flags.yaml         HttpOnly, Secure, SameSite; session cookie gets higher severity
    cdn_signed_cookie_scope.yaml  CloudFront signed cookies (verify scope)
  cors/
    cors.yaml                 Wildcard+credentials (high), wildcard, reflected origin+credentials,
                              null origin
  secrets/
    sensitive_data.yaml       AWS/GitHub/Slack/Stripe/Google API keys, JWTs, private keys,
                              credit cards, generic api_key fields — AI-validated where needed
  injection/
    error_pages.yaml          Stack traces, SQL errors, PHP/ASP.NET/.NET XML error pages
  ai/
    llm_endpoints.yaml        LLM endpoint detection, prompt injection confirmation marker,
                              system prompt leakage
  discovery/
    directory_listing.yaml    Apache/nginx/IIS directory index
    open_redirect.yaml        Meta-refresh redirect, JS location.href redirect
    clickjacking.yaml         Missing X-Frame-Options AND missing CSP frame-ancestors
  forms/
    insecure_forms.yaml       Password form over HTTP, form posting to http://
  frameworks/
    blazor.yaml               Blazor detection, exposed boot manifest / appsettings.json
  http2/
    continuation_flood.yaml   HTTP/2 CONTINUATION flood candidates by server version
```

### Rule Schema (key fields)

```yaml
id: headers-hsts-missing
title: "Missing HSTS Header"
severity: medium          # critical | high | medium | low | info
cwe: "CWE-319"
description: "..."
match:
  header_absent: strict-transport-security
  # Also available:
  # header_present / header_value_regex / header_name_any
  # body_regex / body_max_scan_bytes / body_regex_case_sensitive (default false)
  # cookie_flag_absent / cookie_name_regex
  # path_regex
  # cors_check + cors_mode
  # request_header_present + header_value_not_regex
  # csp_frame_ancestors_absent
  # also_header_name / also_header_value
conditions:
  content_type: html         # html | json | any
  status_codes: [200]
  scheme: https              # https | http | any
  one_per_host: true         # suppress after first match per host
evidence_template: "Header {header} absent on {path}"
needs_ai_validation: false   # true → routes through LLM before storing
```

---

## Adaptive Mutation Loop

```
Seed payloads (from YAML, filtered by payload_filter.py)
    |
    v
Send probe → observe response
    |
    ├── Hit? → confirm (browser for XSS, pattern for LFI, delay for SQLi)
    │              → AgentFinding(bypass_validation=True if deterministic)
    │
    └── Blocked? → LLM Mutator (dast/ai/mutator.py)
                     Analyses what the server did (WAF block, encoding, stripping)
                     Generates bypass variant targeting that specific defence
                     Returns action: "mutate" | "obfuscate" | "stop"
                     LLM decides when to stop — safety ceiling: 15 rounds
                     Always passes tried_payloads to avoid repeats
                     |
                     └── new payload → loop back
```

---

## Service Graph (Layers 1 + 2)

```
Layer 1 — Service map (passive, zero scan impact)
  ServiceGraph auto-detects host groupings via:
  - Shared JWT (same `iss` claim or token prefix)
  - Common parent domain (api.x.com + app.x.com → same group)
  - Shared correlation headers (X-Trace-ID, traceparent)
  - Shared session cookie name+value
  Manual overrides (merge/split) available in Settings > AI & Models
  API: POST /api/service-graph/merge, POST /api/service-graph/split

Layer 2 — Context sharing (read-only, optional per agent)
  CheckTarget receives service_context: known sibling hosts + shared tokens
  SSRF agent uses sibling hosts as internal probe targets
  Auth agent shares tokens seen on any host in the same group
```

---

## App Context + Threat Model

```
AppContextWorker              dast/discovery/app_context.py
  Background coroutine, starts with proxy
  Synthesises AppProfile per host: app type, auth model, resource types,
  vuln hypotheses
  First analysis: 15 entries; re-analysis: every 30 new entries
  Output injected into Coordinator planner prompt via CheckTarget.app_profile_hint
  API: GET /api/ai/app-context

ThreatModelWorker             dast/discovery/threat_model.py
  Background coroutine, starts with proxy
  Synthesises ThreatModel per host: architectural constraints, security invariants,
  things that are NOT vulnerabilities
  First analysis: 15 entries; re-analysis: every 50 new entries
  Output injected into red_team.validate() via CheckTarget.threat_model_hint
  API: GET /api/ai/threat-models

Both exposed via:
  store.discovery_engine.get_app_profile(host)
  store.discovery_engine.get_threat_model(host)
```

---

## MFA Bypass Agent

```
dast/agents/mfa_agent.py — activated only for MFA/OTP verification endpoints

Routing:
  coordinator._is_mfa_endpoint(url) → True for paths matching mfa, otp, 2fa, totp,
  verify-code, confirm-code, etc.
  Added as candidate type "mfa_bypass" in _select_attack_types_for_params()

Checks (in order):
  1. Rate limiting — submit 4 invalid OTPs rapidly; no 429 or lockout → HIGH finding
  2. OTP reuse — re-submit the captured code twice; both accepted → finding
  3. TOTP validity window — an expired-window code still accepted → finding
  4. OTP parameter removal — omit the code field; 200 response → CRITICAL finding
  5. Backup code brute-force — try 5 common backup codes; any accepted → CRITICAL finding

Design:
  - Reads the OTP param name from the actual request body (regex on field names)
  - Stops after the rate-limit, OTP reuse or TOTP window check if it finds something
  - Findings go through the Red-Team Validator (bypass_validation=False), except
    OTP reuse and TOTP window findings (bypass_validation=True)
  - Pure SSO/OIDC relay endpoints are still skipped by _is_auth_endpoint()
```

---

## Session Refresh Worker

```
dast/session/refresh_worker.py — transparent re-auth on session expiry

Activation:
  Only created when --auth-url and credentials are provided to the proxy runner.
  Runs as a background coroutine in asyncio.gather alongside the proxy.

Detection signals:
  - HTTP 401 or 403 on any in-scope endpoint
  - HTTP 3xx redirect to a URL matching /login, /signin, /sign-in, etc.
  - HTTP 200 with body phrases like "session expired", "please log in again"

Throttling:
  - 30s cooldown between re-auth attempts (avoids thundering herd on concurrent 401s)
  - Signal queue: signals during the cooldown are coalesced into one deferred re-check

Re-auth flow:
  1. Runs the profile flow replay (or AuthAgent.login()) against the saved credentials
  2. On success: applies the refreshed auth state to the ContextPool and syncs it into
     the shared proxy cookie jar (copilot send_request and the scan pool share it)
  4. Logs outcome to the proxy event log (visible in Overview > Logs)

Modular: SessionRefreshWorker has no dependency on the scan pipeline.
```

---

## Red-Team Validator

```
dast/ai/red_team.py — runs after agents, before findings reach the dashboard

Stage 1: fp_filter.check()
  Deterministic, no LLM (9 rules in dast/ai/fp_filter.py)
  Immediate discard for known false-positive patterns

Stage 2: _pattern_confidence()
  Estimates confidence from evidence strength per attack type
  e.g. time-based SQLi with confirmed delay → high confidence

Stage 3: LLM Closed-Question Judge
  Asks six closed factual criteria (judge_answers: payload_reached_sink,
  response_context_allows_impact, differs_from_clean_or_safe_behavior,
  no_visible_mitigation, concrete_impact_evidenced, ambiguous_evidence)
  Returns: judge_answers, confirmed (bool), confidence (float 0-1), reasoning (str)
  Model: validation_model (Opus by default — highest stakes)
  Structured output: forced via schema (RED_TEAM_SCHEMA) at temperature 0
  Untrusted target content (response snippet, code, hints) is XML-fenced via
  prompt_safety.wrap_untrusted so injected instructions cannot flip the verdict

Aggregation:
  final_confidence = max(pattern_conf, browser_conf, llm_confidence)
  Confirmed only if the five positive criteria are True, ambiguous_evidence is
  False, llm_confirmed is True AND final_confidence >= confidence_threshold.
  Ambiguous evidence or a 5/5 judge with confirmed=false → held for review.

On LLM failure or a disabled validator: never auto-confirm; the finding is held
for review (needs_review) when pattern confidence >= threshold, else dropped
confidence_threshold: configurable at runtime in Settings > AI & Models; default 0.5
AI-rejected findings: moved to the False positive state in Findings (restorable)
```

---

## Tiered Model Architecture

| Stage | Default model | Override field | Rationale |
|-------|--------------|----------------|-----------|
| Planning (agent selection) | active model when `model_id` is set, else fast model | `fast_model_id` | Simple classification, many calls |
| Baseline check | fast model | `fast_model_id` | Structural analysis, not exploit-level |
| Adaptive mutation | active model | `model_id` | Creative, not high-stakes |
| Red-team validation | validation model | `validation_model_id` | Highest stakes — exploit-proof |

Defaults: Haiku (fast), Opus (validation). In proxy mode `DashboardContext.__post_init__`
seeds the fast tier from `AI_FAST_MODEL` (else `ANTHROPIC_DEFAULT_HAIKU_MODEL`) and the
validation tier from `AI_VALIDATION_MODEL` (else `ANTHROPIC_DEFAULT_OPUS_MODEL`).
Override at runtime in Settings > AI & Models or via `POST /api/scan-config`.

---

## Module Map

```
dast/
├── agents/                   Vulnerability agents (44 agent modules, one class each; main ones below)
│   ├── __init__.py           Imports all agents → triggers Coordinator.register()
│   ├── payload_filter.py     Tech-stack-aware payload group selector
│   │                         get_filtered_payloads(attack_type, target) → List[str]
│   ├── xss_agent.py
│   ├── sqli_agent.py
│   ├── ssrf_agent.py
│   ├── file_read_agent.py
│   ├── auth_agent.py         9 bypass combos; real endpoint path
│   ├── mfa_agent.py          MFA/OTP bypass: rate limit, OTP reuse, TOTP window, param removal, backup codes
│   ├── secrets_agent.py
│   ├── discovery_agent.py
│   ├── llm_injection_agent.py
│   ├── business_logic_agent.py
│   └── csrf_agent.py
│
├── ai/
│   ├── agent_base.py         VulnAgent ABC + AgentFinding dataclass
│   ├── coordinator.py        LLM Coordinator: canary pass + planner + validator dispatch
│   ├── red_team.py           Red-Team Validator
│   ├── fp_filter.py          Deterministic FP rules (9 rules, no LLM)
│   ├── mutator.py            Adaptive payload mutator (LLM-controlled stop)
│   ├── bedrock_client.py     Multi-provider AI gateway (schema-forced output, temperature, prompt caching, tiered models, failover)
│   ├── schemas.py            JSON Schemas for structured LLM output
│   ├── prompt_safety.py      Structural prompt-injection defense (XML fencing of untrusted content)
│   ├── providers.py          Anthropic-shaped ↔ OpenAI-compatible request/response translators
│   ├── payload_generator.py  Standalone scan mode
│   ├── response_analyzer.py  Standalone scan mode (legacy)
│   ├── chain_inventor.py     Composes attack chains from local findings (5-B-4)
│   ├── attack_subagent.py    XBOW-style per-finding escalation loop (5-C-1)
│   └── copilot/              Interactive/autonomous AI pentester
│       ├── session.py        The turn loop: plan → call tools → observe → record
│       ├── context_brief.py  Builds the per-turn brief (app knowledge, scope, leads)
│       ├── prompt_blocks.py  Reusable prompt sections (router, leads, coverage)
│       ├── todolist.py       Mission todolist with prerequisites (autonomous runs)
│       └── wrapup.py         Salvage + scratchpad persistence before a forced end
│
├── tools/                    Shared tool registry — used by the copilot AND the MCP server
│                             77 tools: send_request, browser_fetch, sqli_probe,
│                             attack_finding (XBOW subagent), invent_chain, ...
│
├── payloads/                 Seed payloads in YAML — edit without touching code
│   ├── loader.py             Cached YAML loader
│   ├── xss.yaml
│   ├── sqli.yaml
│   ├── ssrf.yaml
│   ├── lfi.yaml
│   ├── ssti.yaml
│   ├── llm_injection.yaml
│   ├── cmdi.yaml             OS command injection (unix/windows/bypass)
│   ├── xxe.yaml              XML external entity (file read, OOB, SSRF, CDATA)
│   ├── jwt.yaml              JWT attacks (alg:none, weak secrets, kid injection, jku)
│   ├── nosql.yaml            NoSQL injection (MongoDB, Elasticsearch, Redis)
│   └── prototype_pollution.yaml
│
├── passive_rules/            YAML-driven passive scanner rules (91 rules across 17 files)
│   ├── auth_flow.yaml
│   ├── auth/                 unauthenticated_endpoint.yaml
│   ├── headers/              security_headers.yaml, info_disclosure.yaml, cache_control.yaml
│   ├── cookies/              cookie_flags.yaml, cdn_signed_cookie_scope.yaml
│   ├── cors/                 cors.yaml
│   ├── secrets/              sensitive_data.yaml
│   ├── injection/            error_pages.yaml
│   ├── ai/                   llm_endpoints.yaml
│   ├── discovery/            directory_listing.yaml, open_redirect.yaml, clickjacking.yaml
│   ├── forms/                insecure_forms.yaml
│   ├── frameworks/           blazor.yaml
│   └── http2/                continuation_flood.yaml
│
├── proxy/
│   ├── proxy_server.py       HTTPS MITM TCP server
│   ├── cert_authority.py     Per-host certificate generation
│   ├── session_store.py      In-memory entry store + cookie jar
│   ├── service_graph.py      Multi-host service grouping (Layer 1+2)
│   ├── runner.py             Orchestrates proxy + dashboard + scan worker
│   ├── dashboard_server.py   FastAPI app factory + WebSocket; routes in dast/proxy/api/*_routes.py,
│   │                         UI in dast/proxy/ui/ (/api/scan-config GET/POST for runtime config)
│   ├── proxy_settings.py     Scope rules, bypass, extension filters
│   ├── plugin_base.py        ProxyPlugin ABC
│   ├── plugin_manager.py     Plugin discovery and dispatch (rolling 500-event log)
│   ├── spa_crawler.py        Playwright SPA crawler routing through proxy
│   ├── browse_session.py     Headless browse session
│   └── session_manager.py    Session save/load/export
│
├── plugins/
│   ├── passive_scanner.py    YAML rule engine — loads dast/passive_rules/**/*.yaml
│   ├── graphql_analyzer.py   Passive GraphQL analysis: introspection, batching, CSRF,
│   │                         field suggestions, debug disclosure. LLM validates ambiguous findings.
│   ├── js_host_extractor.py  Extracts hosts from JS bundles
│   └── hello_world.py        Example plugin
│
├── scanners/
│   ├── active_checks.py      run_active_checks() — Coordinator entry point
│   │                         _PROBE_SEM concurrency updated at runtime via /api/scan-config
│   └── collaborator.py       OOB TCP listener for blind SSRF/XXE
│
├── discovery/
│   ├── engine.py             DiscoveryEngine: orchestrates all discovery modules per host
│   ├── app_context.py        AppContextWorker: background LLM AppProfile synthesis
│   ├── threat_model.py       ThreatModelWorker: background per-host architectural constraints
│   ├── fingerprinter.py      Tech stack fingerprinting (Wappalyzer + manual regex)
│   ├── js_analyzer.py        API endpoint extraction from JS bundles
│   ├── traffic_graph.py      JSON response field → request param call chain detection
│   ├── openapi_probe.py      Auto-discovery of /openapi.json, /swagger.json
│   └── models.py             TechStack + DiscoveryContext dataclasses
│
├── browser/                  Playwright browser: context pool, login strategies, interceptor, manual sessions
├── session/
│   ├── auth_agent.py         Playwright-based login automation
│   ├── manager.py            Session checkpoint + rollback
│   └── refresh_worker.py     Background re-auth on 401/redirect-to-login detection
├── attack/                   Standalone scan mode (legacy attack engine)
├── report/                   JSON + Markdown + SARIF 2.1.0 export
│   ├── poc.py                Reproducible curl PoC + deterministic POE 0-4 (5-B-5)
│   └── pentest_report.py     Deliverable Markdown pentest report (5-B-5)
└── utils/
    └── logger.py             structlog structured logging
```

---

## Recon & Discovery Subsystems

### Content Discovery (forced browsing)
- `dast/wordlists/*.txt` — plain-text wordlists (SecLists-derived, MIT). Add a `<name>.txt`,
  load via `load_wordlist("<name>")` (`dast/wordlists/loader.py`). Separate from
  `dast/payloads/loader.py` (YAML-only).
- `dast/scanners/content_discovery.py::run_content_discovery()` — GET-probes wordlist paths to
  surface unlinked endpoints. Detection-only, no payloads. Reuses `active_checks._client()/
  _send()` and gates EVERY URL through `ProxySettings.is_in_scope()` BEFORE probing (hard
  safety guarantee). Soft-404 filtered via baseline probe. Driven by
  `run_discovery_worker` (`dast/proxy/workers/recon_workers.py`) off `discovery_queue`; `POST /api/discovery` re-checks scope.
  Hits → `source="discovery"` sitemap + `source="content-discovery"` suggestions. Dir/file hits
  are neutral `recon` (never infer vuln from path); GraphQL hits → `graphql_injection`. Opt-in
  LLM refinement via `discovery_llm_classify` flag (default OFF). UI: Discover →
  Content.

### Param Mining (hidden-parameter discovery)
- `dast/scanners/param_miner.py::run_param_mining()` — brute-forces unlinked param NAMES
  against ONE in-scope request (query/form/JSON auto-detected). Parameter-side companion to
  content_discovery. Wordlist `dast/wordlists/params.txt`. Detection-only (inert canary).
  Signals, lowest-FP first: (1) reflection — each candidate gets a unique canary
  (`dastpm7c1e<i>`); (2) behavior-change — status/length shift binary-searched to one name,
  re-confirmed in isolation. Anti-FP: two baselines up front; unstable body length disables
  length detection (status-only). `_BATCH_SIZE=25`, `_LENGTH_NOISE_BYTES=32`. Scope-gates every
  URL; excludes existing params; `client=` reuses coordinator's client (never closes it).
- AUTOMATIC, no UI tab. Two paths: (a) AI off — `scan_worker._attack_one` →
  `mine_params_for_entry` (inert probes only); hits → `source="param-discovery"` `recon`
  suggestions. (b) AI on — planner's `mine_params` field (`PLANNER_SCHEMA`) →
  `Coordinator._run_param_mining_pass` folds names onto `target.params` + sets
  `target.param_mining_hint`. Miner failure leaves `target.params` intact.

### Probe-Diffing (AI-native "Backslash Powered")
- `dast/agents/probe_diff.py::run_probe_pairs()` — PURE PRIMITIVE, not a per-vuln agent.
  Injects break/repair PAIRS into one param and diffs responses: `dast'`/`dast\'`,
  `dast"`/`dast\"`, `dast\`/`dast\\`, `dast${{7*7}}`/`dast${{7*'7}}`, `dast{{7*7}}`/
  `dast{{7*'7}}`. Non-destructive by construction. Returns `DiffSignature` (`has_signal`,
  `divergent_labels`, `to_classifier_summary()`); diffs status, length (`>=32` floor),
  HTML-structure hash, interpreter error, arith-eval marker (`49`), reflection. Scope-gates
  every URL; `client=` reuses coordinator's client.
- `dast/ai/probe_classifier.py::classify(signature)` → `ProbeVerdict` (injection_class,
  context, confidence, recommended_agents). No LLM call when no signal; fences summary via
  `wrap_untrusted(.., 'probe_signature')`; degrades to `_UNKNOWN` on error.
  `PROBE_CLASSIFIER_SCHEMA` in schemas.py.
- Wiring: `Coordinator.run(.., probe_diff=False)` → `_run_probe_diff_pass()` folds
  `recommended_agents` into signal_map + sets `target.probe_diff_hint`. Opt-in default OFF:
  `sc-probe-diff` checkbox → `POST /api/scan-config` → `runner._engine_config["probe_diff"]`.
- **Stage 0 Syntactic Funnel & Host-Scoped Header Sweep:** `dast/agents/probe_diff.py::run_agentless_funnel()`
  pre-screens `SYNTACTIC_FUNNEL_CLASSES` (`sqli`, `nosql`, `ldap`, `xpath`, `ssti`, `cmdi`, `xss`,
  `lfi`) using anchored break/repair pairs on a single shared baseline (`get_baseline_response()`),
  never pruning protocol/semantic/OOB classes or endpoints with rotating CSRF, path/multipart
  params, write-stored XSS/SSTI, or active cross-endpoint taint sinks. `HostIntel.tested_secondary_params`
  deduplicates secondary `header`/`cookie` fuzzing across endpoints on the same host.
- **Coordinator Directives & HTTP 400/422 Filter Evasion:** `Coordinator._plan()` supports optional
  affirmative `skip_agents` and per-agent `TargetDirective`s (`focus_params`, `encoding_hint`,
  `hypothesis`); `VulnAgent.run_safe()` moves `focus_params` to index 0 ahead of secondary params.
  `dast/agents/block_detector.py::detect_validation_filter()` and `synthesize_validation_evasions()`
  handle endpoint-local HTTP `400/422` character/pattern validation filters deterministically and
  feed observed rejection snippets to `mutator.next_payload()` without poisoning host-wide WAF memory.
- **Post-Seed Read Sweep, Second-Order Attribution & POST Browser XSS Confirmation:**
  `seed_taint_markers()` performs a bounded GET sweep across same-host `known_read_urls` and
  `host_read_urls` right after seeding mutating (`POST`/`PUT`/`PATCH`) endpoints so `TaintStore`
  discovers stored/second-order flows (`XssAgent`, `SstiAgent`, `SqliAgent`) even when the write
  response returns bare JSON without links, attributing cross-endpoint `sink_url` findings directly
  to the vulnerable sink `ProxyEntry`. For non-GET reflected XSS (`POST`/`PUT`/`PATCH`/multipart),
  `XssAgent` fulfills the initial browser document navigation with the real POST probe response
  while preserving `Content-Type` and `Content-Security-Policy` headers so Chromium verifies real
  JS execution without issuing an empty GET.
- **Stateful Form Replay & Copilot Hypothesis Ledger:** `dast/chains/form_replay.py::FormWorkflowReplayer`
  (`form_replay` tool) refreshes single-use CSRF tokens, binds pre-submission chunked file upload
  handles (`tmpname`), and reconstructs `url-encoded`, `double-url-encoded` (`%3D`/`%26`),
  `multipart`, and `json` bodies. `dast/ai/copilot/todolist.py::derive_business_hypotheses()` derives
  structured `multi_session_authz`, `form_workflow`, and `mass_assignment` hypotheses from live
  proxy traffic, paired with bounded safe-method `poll_until` polling in `send_request`.

### Cache Poisoning (unkeyed-input detection)
- `dast/agents/cache_poisoning_agent.py::CachePoisoningAgent` (`cache_poisoning`). Detects
  poisoning via UNKEYED headers (`X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Host`,
  `Forwarded`, ...) reflected into a cacheable response. GET-only; bails on non-cacheable
  baseline. Two-request proof: (1) send header with unique marker → reflected?; (2) re-request
  WITHOUT header → marker survives → unkeyed → CONFIRMED (`bypass_validation=True`, high).
  Reflected-but-not-cached → unconfirmed medium for LLM validator.
- SAFETY: every probe appends a unique cache-buster query param (`_cache_buster_url`), so both
  requests map to a key only WE request — never poisons the real shared page. Config in
  `dast/payloads/cache_poisoning.yaml`. Wiring:
  `Coordinator._select_attack_types_for_params()` adds `cache_poisoning` for every GET
  (no-canary; planner decides, agent self-gates on cacheability).

### Race Condition (TOCTOU / double-spend)
- `dast/agents/race_condition_agent.py::RaceConditionAgent` (`race_condition`). Replays the
  ORIGINAL captured request concurrently (`_BURST_SIZE`=5 identical copies via
  `asyncio.gather`) and diffs business outcomes. Pipeline: baseline replay → LLM gate
  (`RACE_CANDIDATE_SCHEMA`: worth_racing / single_use; keyword fallback when AI is off) →
  burst → confirm. Single-use op with ≥2 accepted responses = double-spend by construction
  (`bypass_validation=True`, high, CWE-362). Ambiguous divergence (same request, different
  outcomes) goes through a final LLM verdict (`RACE_VERDICT_SCHEMA`) — no verdict, no finding.
  Wiring: `_select_attack_types_for_params()` adds the candidate for state-changing methods
  with race-shaped params (`_RACE_CANDIDATE_RE`); planner rules select it from the baseline
  response.
- SAFETY: detection only — no values are changed, only the exact captured request is re-sent;
  429s become `rate_limit` observations, never findings.

### Host Header Injection (password-reset poisoning)
- `dast/agents/host_header_agent.py::HostHeaderAgent` (`host_header`). Overrides `Host` and
  `X-Forwarded-Host` with a marker host and proves impact two ways: (1) OOB callback via the
  collaborator (server dereferenced the injected host — the password-reset-poisoning
  primitive, high, `bypass_validation=True`); (2) reflection into link-generating contexts
  only (`Location` header, absolute `href/src/action/url` values — a plain error echo is NOT
  a finding). Without a collaborator only path (2) runs, using the non-routable
  `hostprobe.invalid` marker. Wiring: `_LINK_ENDPOINT_RE` candidate gate (reset/verify/
  invite/magic-link shapes); planner rules select it; static content types are skipped.

### New passive plugins (deterministic, no AI)
- `dast/plugins/oauth_flow_analyzer.py` (`oauth-flow-analyzer`): OAuth/OIDC flow weaknesses
  from observed traffic — implicit grant, missing `state`, code flow without PKCE, token
  request credentials in the query string, external `redirect_uri`. Secret values redacted
  in evidence; one finding per (host, client_id, check).
- `dast/plugins/websocket_observer.py` (`websocket-observer`): catalogues 101 WebSocket
  handshakes (informational) and flags handshakes that accepted a cross-origin `Origin`
  (CSWSH, medium, CWE-346). Observation only — fires solely on genuinely observed traffic.
- `dast/plugins/js_secret_scanner.py` (`js-secret-scanner`): named provider secrets in JS
  bundles (AWS `AKIA*`, GitHub `gh?_*`, Stripe `_live_`, Google `AIza*`, Slack, SendGrid,
  Twilio, private key blocks) plus a conservative high-entropy fallback that only fires near
  key-like assignments. Evidence carries the first 8 chars + length, never the full secret.

### Scope Presets (per organization)
- Drop a `<slug>.json` under `dast/scope_presets/` (gitignored, see `example.json.example`
  for the schema) — auto-discovered at startup and written to `~/.dast-ai/projects/<slug>.json`
  on first run if absent. No code changes and nothing organization-specific committed.
- Users can also create/edit scope rules directly from Settings > Scope & Rules without a preset file.

### Testing hours

Settings > Scope & Rules > Testing hours limits automated traffic to the hours the client
authorised (`GET`/`POST /api/settings/scan-window`, saved with the scope settings). No window
means no limit. Outside it:

- the scan queue waits; a scan cut by the closing time is stopped and queued again, so half a
  scan is never read as "nothing found";
- agent tools that can reach the target are refused, autonomous runs wait without spending
  their time budget, and the crawler, content discovery and Intruder stop;
- the proxy answers 503 to any request tagged as the scanner's own (the last net).

Your own browsing and single manual replays are not limited. A window that ends before it
starts runs past midnight and belongs to the day it opens. A saved window that cannot be read
blocks automated traffic until it is set again.

## GraphQL Subsystem

### Query Builder / Fuzzer
- `dast/plugins/graphql_introspection.py` stores an extended compact schema per endpoint in
  `store.graphql_schemas[endpoint]` (`mutations`/`queries` with arg `type`+`wrapper` and
  `return_type`, `input_types`, `object_types`, `union_types`, `enum_types`). Superset of what
  the findings importer reads — safe to extend, never remove keys. `_introspect(...)` is a
  module-level function called ONLY from `POST /api/graphql/introspect` (never automatically).
  `on_entry()` only catalogues endpoints seen on the wire; never sends an outbound
  introspection request. `POST /api/graphql/rescan-history` catalogues from captured history.
  Both introspect paths return the failure reason directly (Logs tab hides `warn` events).
- `dast/graphql/query_builder.py` — pure functions (`build_argument_value`,
  `build_selection_set`, `build_operation`), no I/O. Caps: `MAX_INPUT_DEPTH=3` (cycle
  detection), `MAX_SELECTION_DEPTH=2`, `MAX_FIELDS_PER_LEVEL=15`. Always variable-based queries.
- `dast/graphql/variable_fuzzer.py` — extracts variables from a captured request's JSON
  `variables` (inline query-literal extraction NOT implemented — documented follow-up),
  cross-products against payloads one variable at a time. No vuln classification here — that's
  `graphql_analyzer.py`'s job on every proxied response.
- GraphQL view enabled/disabled via the `GraphQL Fuzzer` plugin (see Plugin-gated view pattern).

## Mutation & WAF

### WAF Bypass
- `dast/agents/block_detector.py` — central `detect_block(status, body, baseline_len)`
  returns a `BlockVerdict`. Recognises a block from status codes AND from block-page
  content signatures EVEN on HTTP 200 (a WAF hiding behind 200 used to be missed, so the
  mutator gave up instead of attempting a bypass). Agents call it before the mutator and
  feed `verdict.signal` into `self.observe("waf_block", ...)`.
- Per-host bypass memory: when a payload succeeds after an earlier block, the agent
  emits `self.observe("waf_bypass", payload=...)`; the coordinator records it via
  `session_intelligence.record_scan_complete(bypass_payload=...)`. `HostIntel.to_mutator_hint()`
  then offers that proven payload to the mutator FIRST on later endpoints of the same host.
- All five mutator-using agents are wired to the central detector + per-host memory:
  `sqli_agent`, `xss_agent`, `file_read_agent`, `ssrf_agent`, `llm_injection_agent`. Each builds `tech_context` via `build_mutator_context()`, records
  blocks with `detect_block()` → `observe("waf_block")`, and emits `observe("waf_bypass")`
  when a payload succeeds after a prior block.

## Reliability Guards

### Host Reachability Circuit Breaker
- `dast/scanners/active_checks.py` tracks consecutive connection failures per host
  (DNS failure, connection refused, proxy 502/504) via `_HOST_FAILURE_STATE`
- After `_HOST_DEAD_THRESHOLD` (5) consecutive failures the host is marked dead; all
  further probes and scans to it short-circuit (`is_host_dead()`), so a dead host never
  floods the history with status-less requests
- A single real response resets the counter; `reset_host_reachability()` clears all state
  and is called on `SessionStore.clear()` (network may have changed)
- The scan worker skips queued entries for dead hosts with a "Host unreachable" log event
- The SPA crawler also consults `is_host_dead()` before navigating (skips the 45s timeout)

### Scan Reliability Guards
- Scan-time dedup key is `(method, host, _normalise_path(path), operation)` — path
  normalisation collapses UUIDs/numeric-IDs (`/users/{id}`), matching the enqueue-time
  dedup so an endpoint isn't re-scanned once per distinct ID
- Scan queue is bounded (`maxsize=5000`); the producer uses `put_nowait` and logs+skips on
  `QueueFull` so a backed-up queue never stalls proxy ingestion
- Probe-concurrency semaphore (`_PROBE_SEM`) is sized to `probe_concurrency × workers` at
  scan-worker startup. A request takes its host slot first: when the host is busy, the agent
  that sent the fewest requests goes next. Each page starts at one request in flight and the
  limit grows while answers stay fast
- Session refresh worker trips a breaker after `_MAX_REAUTH_FAILURES` (3) consecutive
  failures (stale credentials). The breaker is RECOVERABLE: `reset()` fires via
  `POST /api/session/reauth/reset` and automatically when a profile activation or a
  successful login-flow replay lands fresh session material; state is readable at
  `GET /api/session/state`
- The re-auth trigger is probe-aware: entries from `source="agent"`/`"copilot"` (the
  scanners run their own handling) and any entry carrying a `probe_payload` never count
  as session expiry; cooldown-window signals are coalesced into one deferred re-check,
  the cooldown is measured from the attempt's END, and a successful re-auth syncs the
  fresh cookies into the shared proxy jar too (not only the scan pool)
- Login success is VERIFIED, not inferred: `dast/session/account_state.verify_authenticated()`
  returns a tri-state structural verdict (probe origin root + the profile's probe endpoint
  + session-cookie heuristic; auth wall/guest = contradicted). The flow replayer, spa_api
  probe-confirm, the LLM strategy fallback and the copilot gate-check all consume it;
  login profiles can pin expectations via `probe_url`/`probe_expect_json_path`/
  `probe_expect_cookie`. `dast/triage/auth_wall.py` classifies 200 bodies on STRONG
  phrases or concrete captcha markers only — weak tokens ("login", "auth") need
  login-form evidence
- AGENTLESS auth-bypass (`dast/browser/auth_gates.py`): with no credentials for a
  login-walled SPA, the explorer's `bypass_auth` mode detects client-side auth gates
  in the JS bundles (storage keys / isLogin checks / interceptors / permission routes),
  seeds the storage and stubs auth-API requests client-side so the post-login shell
  renders — real outbound API traffic then flows through the proxy into discovery.
  Scope: client-side gates only; stubs never leave the browser; forged token is a
  fixed `dast-bypass` marker
- All login paths serialize on the process-wide login coordinator
  (`dast/session/login_coordinator.py`): one per-site lock acquired by the refresh
  worker, the copilot reactive ladder, autonomous logins, the dashboard route, replay
  jobs, and model tools — a validation batch can no longer fire concurrent
  same-credential logins. The runner registers the live refresh worker into it, so any
  in-process login resets the re-auth breaker after landing a fresh session. The lock
  only serializes; cooldowns/breakers stay component-local. Named-session roles are
  canonical via `LoginProfile.session_role` (privilege_level or name); relogin cookie
  sync is domain-scoped to the login host; learned journal wins expire (7-day TTL) and
  are failure-invalidated; spa_api stops spraying on credential rejection (401/403 from
  a real login endpoint), sends the three CSRF header conventions, and caps itself at
  10 POSTs per attempt

### Copilot Turn Wrap-Up (salvage before a forced kill)
- When a copilot turn is ended by the SUPERVISOR — the loop watchdog (`stuck_loop`), a
  failure breaker, or the tool-call ceiling (both `need_direction`) — anything the model
  proved but never committed via `record_finding` would be lost with the turn
- `dast/ai/copilot/wrapup.py` runs one bounded salvage exchange BEFORE the ending lands
  (`≤3` LLM steps, 20s/step, fast-tier model): the model may only call `record_finding`
  (through the same gates as the live loop — dedup, silent scope check, deterministic FP
  guard) or answer DONE
- Fail-open by contract: any wrap-up failure leaves the forced reply exactly as it would
  have been; a model-initiated reply, `error`, or `safety_blocked` ending never triggers it
  (the LLM itself is usually what's failing there). Salvaged findings and refusals are
  annotated on the operator-facing reply and appear in the turn trace
- `dast/ai/triage_agent.py` needs no equivalent: its kill path already persists a
  `needs_manual` verdict owned by the caller

### Service Graph
- `ServiceGraph` lives on `SessionStore` — access via `store.service_graph`
- `SessionStore.complete_entry()` calls `service_graph.observe()` automatically
- Layer 2: `CheckTarget` has optional `service_context` field — agents read it, never mutate it
- Manual merge/split via `/api/service-graph/merge` and `/api/service-graph/split`

## Validation Knowledge

### Vulnerability Knowledge Base
- `dast/vuln_knowledge/` — one YAML per attack_type with `positive_examples`
  (1-3 real vulns) and `negative_examples` (1-2 look-alikes that are NOT vulns),
  each with a one-line `reasoning`. Covers the top-20 web vulns.
- Auto-discovered recursively (like passive rules); `loader.py` indexes by
  `attack_type` and `aliases` (e.g. `path_traversal`→`lfi`, `llm_prompt_leak`→`llm_injection`)
- Two consumers, both degrade gracefully to no-op when a type has no coverage:
  - `red_team.validate()` — injects positive+negative via `format_examples_block()`
    to sharpen the real-vs-look-alike verdict (fewer false positives)
  - `mutator.next_payload()` — injects positive-only via `format_positive_examples()`
    so payload discovery aims at the response signal that proves exploitation
- Examples are our own trusted content — interpolated directly, NOT `wrap_untrusted()`
- Add a vuln class: drop a new `<attack_type>.yaml` — no code changes

### AI Triage Engine (pasted reports)
- `dast/triage/parser.py::parse_report(text)` — regex first, LLM enrichment second
  (SCHEMA-FORCED via `H1_PARSE_SCHEMA`, fast tier, text fenced with `wrap_untrusted(..,
  "h1_report")`). Runs on a worker thread, so `_llm_enrich` calls `invoke_json`
  SYNCHRONOUSLY — never `asyncio.get_running_loop()` (raised on the loopless thread;
  regression-tested). Extracts `http_method`, `request_headers` (Authorization/Cookie DROPPED
  — session supplies auth), `request_body`. LLM failure degrades to regex.
- `dast/triage/validator.py::_validate_http` reproduces the report's ACTUAL request
  (branches on method, sends body, merges headers with auth stripped). `payload_safety.make_safe`
  gates BOTH URL and body — destructive payload substituted with safe variant, else nothing
  sent (`needs_manual`). Verdict SCHEMA-FORCED via `H1_VERDICT_SCHEMA`; confirmed iff
  `reproduced AND confidence >= 0.95`. `ValidationResult` carries `severity`.
- `copilot (via triage_report tool)` — on `needs_auth`, `_try_profile_auth` matches a Phase-1
  login profile and authenticates via `session/profile_reauth.reauth_from_profile` (flow replay
  → saved-session fallback) before manual browser login. On `confirmed`, `_persist_finding`
  creates a synthetic `source="agent"` entry + finding → dashboard → SARIF. Both best-effort.
- Login profiles (encrypted, per-site) + flow recording/replay: `dast/profiles/` and
  `dast/session/flow_replayer.py`.

## Integration Layer

### Manual Toolbelt (Decoder/Encoder + JWT editor)
- Two modes of Test > Decoder via `switchDecoderMode('decoder'|'jwt')` (25-navigation.js); both in
  `dast/proxy/ui/js/76-extras-decoder-jwt.js`.
- **Decoder/Encoder** — CLIENT-SIDE ONLY, no backend. base64/base64url/URL/HTML/hex + JWT
  decode. Ops are a pure `_DECODER_OPS` list; add a transform by appending one entry. Errors
  render inline, never throw.
- **JWT editor** — decode/edit/re-sign a token, send to Repeater. Modes HS256/384/512 +
  `alg:none`. One backend touchpoint: `POST /api/jwt/build` (`dast/proxy/api/jwt_routes.py`)
  reuses `jwt_tester._build_token()`; FORCES `header["alg"]` from the chosen mode, rejects
  unsupported modes with 400.

### Shared Tool Layer + MCP Server
- `dast/tools/` — SINGLE source of truth for agent-callable capabilities. One definition, two
  callers (internal agentic loop + external MCP server) dispatch through the same registry, so
  capabilities never drift.
  - `base.py` — `Tool` dataclass (`name`, `description`, `input_schema`, `handler`, `tags`) +
    `_REGISTRY`; `register`/`get_tool`/`all_tools`. `run_tool(ctx, name, arguments)` NEVER
    raises — unknown tool or handler exception → `{"ok": False, "error": ...}`. Every handler
    returns `{"ok": bool, ...}`.
  - `context.py` — `ToolContext` (`proxy_port`, `dashboard_port`, `store`, `settings`).
    `is_in_scope(url)` returns False with no settings (safe default). Internal callers pass the
    in-proc `store`; the MCP process reads over the dashboard HTTP API.
  - Six built-in tools, each scope-gated via `ctx.is_in_scope()` BEFORE any request:
    `send_request` (refuses destructive URL/body, offers safe variant), `get_history`,
    `content_discovery`, `param_mining`, `triage_report`, `list_login_profiles` (read-only,
    secret-free; activation NOT exposed).
- `dast/mcp/` — exposes the tool layer over MCP (external Claude Desktop/Code drive a running
  instance). `mcp` imported LAZILY in `run_stdio`; `tool_definitions()` is PURE (unit-testable
  without runtime). Low-level `mcp.server.lowlevel.Server` with `on_list_tools`/`on_call_tool`
  (`isError` from `ok`). Start: `uv run dast-ai mcp` (stdout IS the transport, no banner). Add a
  tool: `register(Tool(...))` in a `dast/tools/*_tools.py`, import it in `__init__.py`.
- MCP liveness badge: the MCP server posts `POST /api/mcp/heartbeat` every 10s (`_heartbeat_loop`
  in `dast/mcp/server.py`); the dashboard tracks `ctx.mcp_last_heartbeat` and serves
  `GET /api/mcp/status` (connected if a heartbeat arrived within 30s). The top-bar `mcp-dot`/
  `mcp-lbl` badge polls it every 10s (`loadMcpStatus` in 80-setup-status-sessions.js). The two
  processes are otherwise decoupled — a down dashboard just makes the heartbeat retry.

### System Logs
- Rolling 500-event buffer in `dast/proxy/plugin_manager._event_log`
- Written by: `log_event(plugin, level, message, url, finding, source)` — call from anywhere
- `source` values: `"plugin"`, `"agent"`, `"browser"`, `"crawler"`, `"system"`
- Visible in Overview > Logs — 6-column table matching HTTP History layout
- API: `GET /api/logs`, `POST /api/logs/clear`

## Multi-Provider AI Gateway

- All AI calls go through `dast.ai.bedrock_client`. The gateway dispatches to AWS Bedrock
  (default), the Anthropic Messages API, an OpenAI-compatible endpoint, GLM (Zhipu AI), the
  internal Claude apps gateway, or a local server (`ollama`, an alias of the OpenAI path) based
  on the active provider. Every request is built
  Anthropic-shaped and read Anthropic-shaped; `dast/ai/providers.py` translates to/from OpenAI so
  callers and the schema-forced tool-use path are provider-agnostic. Select at runtime via
  `bedrock_client.set_provider(provider, keys...)` or `POST /api/scan-config` (`ai_provider`,
  `anthropic_api_key`, `openai_api_key`, `glm_api_key`, `*_base_url`, `gateway_base_url`).
  Defaults via `.env` (see `dast/config.py` for every setting and its default). For non-Bedrock providers
  `model_id` is a plain model name (e.g. `claude-opus-4-8`, `gpt-4o`, `glm-4.6`), not an ARN.
  API keys are never echoed back by `GET /api/scan-config` (only `*_set` booleans). Local models
  (Qwen via Ollama/vLLM, LM Studio, `llama.cpp`) run through this same OpenAI path
  (`AI_PROVIDER=ollama`, or `openai` with `openai_base_url` at the local server); see
  [AI.md](AI.md#local-models) for the walkthrough.
- GLM provider (`"glm"`): reuses the OpenAI translator with its own credentials
  (`glm_api_key`, `glm_base_url` — default `https://api.z.ai/api/paas/v4`, mainland China
  `https://open.bigmodel.cn/api/paas/v4`). `providers.is_managed_openai_cloud()` treats those
  hosts as managed cloud: a real key is required and structured output uses native function
  calling (not json_schema constrained decoding). The read timeout stays generous (GLM thinking
  models can take minutes per call). Newer models need no code change: the model field is free
  text and `_preferred_default_model` picks the highest plain `glm-x.y` id from the live
  catalogue, so a future glm-5 becomes the default automatically.
- Gateway provider (`dast/ai/gateway_auth.py`): the internal Claude apps gateway speaks the
  Anthropic Messages API over an OAuth JWT reused from the Claude Code CLI session (macOS
  Keychain, service `Claude Code-credentials`; or an explicit `GATEWAY_JWT` on Linux/CI). It
  takes NO API key. The gateway pins temperature server-side and forces extended thinking on, so
  `invoke_gateway` strips `temperature` and sends `thinking:{"type":"disabled"}`. The gateway
  hostname is INTERNAL and lives ONLY in `.env` (`GATEWAY_BASE_URL`) — never a code default
  (`config.py` ships an empty string); `scripts/check_no_internal_data.py` blocks
  concrete internal corporate hostnames, on-demand demo-infra hosts and other internal
  identifiers from tracked files.
- The `GET /api/status` AI badge probes the ACTIVE provider (STS for bedrock; API-key presence for
  anthropic/openai/glm; `gateway_auth.credentials_available()` for gateway). The status is cached
  5 min; `POST /api/scan-config` clears that cache on a provider switch so the badge re-probes.
- Provider failover (`_failover_chain` + `dast/ai/provider_health.py`): when a call fails at the
  PROVIDER level (expired AWS SSO, throttling exhaustion, auth, network), the gateway walks the
  next healthy member of `ai_failover_chain` (default auto: `bedrock,anthropic,glm`; members
  without credentials are skipped) and — on success — promotes it to active until it fails in
  turn (sticky; runtime credentials are preserved, the Bedrock-ARN model is auto-healed).
  Content-policy blocks (`AiContentBlockedError`) and caller ValueErrors NEVER trigger failover.
  Consecutive provider failures start a widening cooldown (3 failures → 60s, doubling to a 5-min
  cap) so a hard-down provider stops costing every call; one success fully restores it.
  `GET /api/ai/availability` exposes the active provider and per-provider health snapshot.

## Dashboard / UI Layout

- Plain HTML, CSS and JavaScript in `dast/proxy/ui`, with no build step. Scripts load in the order
  of their number and share one global scope.
- Navigation: the `NAV` table in `25-navigation.js` is the only list of areas and views; `navigate(area,
  view)` opens one. The older `switchMain`, `switchProxySub`, `switchBrowseSub`, `switchSettingsSub` and
  `switchExtrasSub` call it and still take the old names.
- Theme: every colour is a variable in `styles.css`, defined for dark and light
  (`tests/unit/test_dashboard_theme.py` checks both, and the contrast).
- Right-click: `99-bootstrap-ctxmenu.js` builds the menu from what is under the pointer
  (`data-entry-id`, `data-finding-idx`, `data-rc-side`, selected text, fields). Shift keeps the browser's menu.
- Comparison: `62-request-compare.js`. `rcShow(container, sides)` draws one request, or two with what
  changed marked. A side is what was captured or sent, never a reconstruction. Used by Findings,
  Intercept and Repeater.
- Data from the target or the AI goes through `esc()`, and handler arguments through `jsArg()`.
- Connection button in the top bar: live connection, AI and MCP (`updateConnection()`).
- HTTP history table supports column resize by dragging the border handle on each `<th>`
- Save notifications (sessions, project settings) show the full file path
- Scan engine settings (model, workers, concurrency, confidence threshold) live in Settings > AI & models;
  applied at runtime via `POST /api/scan-config`; `GET /api/scan-config` returns current config
- The Overview refreshes every 5 s while it is open
- Logs (Overview > Logs): filter by source, level, or text; red row tint for findings
- GraphQL (Test > GraphQL): fused Schema Explorer + Query Builder (endpoint picker + filterable operation
  list on the left; schema-driven query/variables editor + Send to Repeater/Fuzzer on the
  right; manual re-introspect + manual endpoint add in the same sidebar), plus a Fuzzer
  (variable extraction + payload cross-product, run/poll/stop like Intruder). Explorer and
  Builder were fused because picking an operation and re-running introspection both update the
  same editor pane.
- **Plugin-gated view pattern**: a view's visibility can be tied to a plugin's enabled
  state — frontend-only, no backend wiring. `loadPlugins()` calls a `_gql`-prefixed visibility
  helper after fetching `/api/plugins`; called eagerly from `ws.onopen` (not just when the
  Plugins view is opened) so the view hides/shows correctly from the first page load. See
  `_gqlTabVisibility()` for the concrete example.

---

## CI Mode (not implemented — design proposal)

**Status:** none of the flags below exist in `dast/cli.py` today. What works now:
SARIF 2.1.0 export from a running proxy via `GET /api/export/sarif`
(`dast/report/sarif.py`), and the scripted proxy-driven flow in
`tests/live/vuln_bench.py`. The section below is the target design, kept so the
CLI surface is decided once when it is built.

```
# Proposed CLI usage (does not exist yet)
uv run dast-ai scan \
  --openapi https://api.example.com/openapi.json \
  --exit-code medium \
  --format sarif \
  --output findings.sarif \
  --mode pr          # pr=fast/fuzzing only | nightly=full AI

# Exit codes
0 = no findings above threshold
1 = findings found at or above threshold
2 = scan error
```

Design:
- `dast ci scan`: no proxy, accepts OpenAPI spec or HAR file as input
- `--mode pr`: deterministic agents only (no LLM planner/validator) — fast, cheap, PR CI
- `--mode nightly`: full AI scan — all agents, full red-team validation
- `--exit-code <severity>`: exit 1 if any finding at or above this level (critical|high|medium|low)
- `--format sarif`: SARIF 2.1.0 output (already implemented in `dast/report/sarif.py`)

GitHub Actions example:
```yaml
- name: DAST Scan
  run: uv run dast-ai scan --openapi ${{ env.API_URL }}/openapi.json --exit-code high --format sarif --output dast.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: dast.sarif
```
