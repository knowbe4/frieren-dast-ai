<div align="center">

<img src="assets/logo.png" alt="Frieren DAST-AI" width="320">

# Frieren DAST-AI

AI-driven Dynamic Application Security Testing tool for security engineers.

</div>

Combines an HTTPS MITM proxy with a multi-agent scanner and a real-time web
dashboard. Route any browser or tool through the proxy — findings appear automatically.

## Maintenance

Maintained and kept up to date by the KnowBe4 InfoSec team. Contributions are welcome —
fork, modify, or extend it however you like. If you fork or redistribute this project,
please credit the official repository: https://github.com/knowbe4/frieren-dast-ai

### Secret-scan guardrails

This is a public repository. To keep internal data out of it, `make setup` installs
git hooks that scan every commit and push:

- **gitleaks** and a repo-specific internal-data guard run on each commit.
- **trufflehog** (verified secrets) runs on push.
- The same checks run server-side in CI (`.github/workflows/secret-scan.yml`).

The hooks require `gitleaks` and `trufflehog` on your PATH — install once with
`brew install gitleaks trufflehog` (gitleaks is also fetched automatically by the
pre-commit framework). Run a full-repo scan any time with `make secrets-scan`.
Never bypass the guards with `git commit --no-verify` — the push guard will still
block the leak, and CI will fail the build.

## How it works

You point a browser or tool at the proxy. Everything flowing through it is stored
once, then **two engines** work on that traffic: an automated scanner and an AI
copilot. Both read the same store, share the same tools and LLM gateway, and push
findings to the dashboard in real time.

```mermaid
flowchart TD
    client["Browser · tool · CI"] -->|"HTTP/S via proxy :8080"| proxy["MITM Proxy"]
    proxy --> store[("Session Store")]

    store --> passive["Passive Scanner<br/>91 rules · no extra requests"]
    store --> coord["Coordinator<br/>LLM: plan → run → validate"]
    coord --> agents["Vuln Agents<br/>38, parallel per endpoint"]

    copilot["AI Copilot<br/>interactive / autonomous"] -.->|"replays through"| proxy

    passive --> findings[("Findings")]
    agents --> findings
    copilot --> findings
    findings --> dash["Dashboard :8088<br/>live via WebSocket"]

    agents --> shared["Tool layer + AI Gateway"]
    copilot --> shared
```

| Component | What it does |
|---|---|
| **MITM Proxy** (:8080) | Terminates TLS per host; every browser/tool request flows through it |
| **Session Store** | In-memory requests/responses + cookie jar — the single source both engines read |
| **Passive Scanner** | 91 YAML rules fire on each response (headers, cookies, CORS, secrets, errors) + passive JS route & `.js.map` source-map extractor (`js_route_extractor.py`) with no extra traffic |
| **Coordinator → Vuln Agents** | Deterministic-first pipeline (canaries, boolean/time/OOB/browser/multi-account IDOR oracles + Anti-Self-Targeting Guard) combined with optional LLM planning and a fail-closed **Closed-Question Judge** (`purpose_gate.py` lets you disable scan LLM calls cleanly for deterministic mode) |
| **AI Copilot** | Interactive or autonomous AI loop — reads app knowledge, plans with the LLM, and drives a real (Playwright) browser plus the tools to confirm issues by hand |
| **Tool layer + AI Gateway** | 68 shared tools (send_request, sqli_probe, login profiles, …) and a multi-provider LLM gateway, shared by the copilot, the agents, and the MCP server |
| **Dashboard** (:8088) | FastAPI + WebSocket UI: live findings, request history, the copilot panel, runtime config |

## Quick start

```bash
# 1. Install deps, Playwright, and create .env from template
make setup

# 2. First time only: create the AWS SSO profile (see "AWS setup" section below)
make sso-configure

# 3. Authenticate (required once per session / when token expires)
make sso

# 4. Start proxy + dashboard
make proxy

# 5. Configure your browser: HTTP proxy → 127.0.0.1:8080
# 6. Install CA cert: http://127.0.0.1:8088/ca.crt  (one-time)
# 7. Dashboard: http://127.0.0.1:8088
```

## Desktop app (Electron)

Prefer a standalone window over a terminal + separate browser? A native Electron
launcher lives in `desktop/`. It is **only a launcher** — it spawns
`uv run dast-ai proxy` as a child process, waits for the dashboard port, and renders
the existing dashboard in a native window with a tray icon. All proxy / MITM /
scan / AI behaviour is identical to running the backend from the terminal.

```bash
# First run only — install Electron deps (~200MB)
make desktop-install

# Launch the native app (spawns the backend automatically)
make desktop

# Port overrides pass through to the backend
make desktop PROXY_PORT=9090 DASHBOARD_PORT=9099
```

Requires Node.js + npm. AWS credentials (`AWS_PROFILE` / `AWS_ACCESS_KEY_ID`) are
inherited from your shell, same as `make proxy`.

### Building a distributable

`electron-builder` produces double-click bundles (portable `.exe` / `.AppImage` need
no install). **Phase 1 caveat:** the packaged app still assumes `uv` + the checked-out
repo are present at runtime — it bundles the launcher, not the Python backend.

```bash
make desktop-dist-mac      # macOS .dmg + .zip
make desktop-dist-win      # Windows portable .exe + NSIS installer
make desktop-dist-linux    # Linux AppImage
```

See [`desktop/README.md`](desktop/README.md) for the Electron-install troubleshooting
and the Phase 2 (self-contained binary) notes.

## Dashboard tabs

| Tab | Description |
|-----|-------------|
| **Dashboard** | Overview: request count, finding counts by severity, agent status, scan engine metrics |
| **Proxy** | HTTP history, request Intercept, Site map, Issues (all findings), and Settings (scope rules, CA cert / Setup) |
| **Discovery** | Manual Browse (headless browser routed through the proxy), Crawl (SPA crawler), Content Discovery (forced browsing), Param Mining (hidden-parameter discovery) |
| **AI** | Suggestions (AI-surfaced findings/recon to review) and Settings (provider, model tiers, scan engine, app context, threat model, activity log, service graph, payload inventory) |
| **Scan** | Live scan queue — pending / running / completed, pause/cancel, replay |
| **Plugins** | Enable/disable passive scanner and other plugins |
| **GraphQL** | Schema Explorer + Query Builder (introspection, operation picker, query/variables editor) and Fuzzer (variable extraction + payload cross-product) |
| **Repeater** | Manually edit and resend captured requests, one tab per request, follow-redirects toggle |
| **Intruder** | Payload-position fuzzing across a request |
| **Logs** | Rolling 500-event system log — agent, plugin, browser, and crawler events |
| **Extras** | H1 Validator, Code (source-aware review), FedRAMP, Interactions (OOB/interactsh), Decoder/Encoder, JWT editor |

## MCP server (drive Frieren from an AI client)

Frieren exposes its whole tool layer over the [Model Context Protocol](https://modelcontextprotocol.io),
so an AI client (Claude Desktop, Claude Code, …) can send requests, drive the browser,
run probes, and read findings — all through the **already-running** proxy, with the same
scope and payload-safety gates as the dashboard.

Start the proxy first (`make proxy`), then register the MCP server in your client:

```jsonc
// Claude Desktop: claude_desktop_config.json   |   Claude Code: .mcp.json
{
  "mcpServers": {
    "frieren": {
      "command": "dast-ai",
      "args": ["mcp", "--proxy-port", "8080", "--dashboard-port", "8088"]
    }
  }
}
```

Claude Code one-liner: `claude mcp add frieren -- dast-ai mcp`. If `dast-ai` is not on
your PATH, use the venv binary (`.venv/bin/dast-ai`) or `uv run dast-ai`. The server
speaks over stdio — never point it at a port.

### Available tools

Out-of-scope targets and unsafe payloads are gated the same way as in the UI
(`send_request` to an out-of-scope host prompts the dashboard operator for approval).

| Group | Tools |
|-------|-------|
| **Requests & replay** | `send_request`, `test_unauth`, `diff_responses`, `extract_response`, `verify_reflection`, `validate_chain`, `match_replace`, `upload_to_presigned_url` |
| **Agent browser** | `browser_navigate`, `browser_snapshot`, `browser_fill`, `browser_click`, `browser_extract`, `browser_wait_for`, `browser_fetch`, `browser_login`, `browser_login_adaptive`, `crawl`, `explore` |
| **Auth & sessions** | `activate_login_profile`, `list_login_profiles`, `list_login_sessions`, `save_login_session`, `get_bearer_token`, `get_app_token`, `prime_session`, `token_inventory`, `get_transport_capability`, `record_transport_capability` |
| **Recon & discovery** | `get_history`, `content_discovery`, `param_mining` |
| **Probes (deterministic, no LLM)** | `sqli_probe`, `xss_probe`, `idor_probe`, `authz_differential_probe`, `run_multiuser_idor`, `prototype_pollution_probe`, `web_cache_deception_probe` |
| **GraphQL** | `graphql_introspect`, `graphql_type_info`, `graphql_find_sensitive`, `graphql_fuzz`, `graphql_sweep`, `graphql_scope_probe` |
| **Scans & agents** | `run_scan`, `scan_surface`, `dispatch_agents` |
| **Attack escalation (XBOW-style)** | `attack_finding` (spawn a bounded attack subagent that proves or rules out ONE candidate finding), `invent_chain` (compose + validate attack chains from a host's confirmed findings) |
| **Findings & knowledge** | `get_findings`, `record_finding`, `record_app_knowledge`, `record_coverage`, `triage_report` |
| **Code analysis** | `code_list`, `code_search`, `code_file`, `code_lookup_path` |
| **Out-of-band (blind)** | `oob_generate`, `oob_poll` |
| **Encoding** | `url_encode`, `url_decode`, `base64_encode`, `base64_decode`, `html_encode`, `html_decode` |
| **Copilot** | `copilot_ask` |

Every tool advertises its own JSON schema over MCP; run `dast-ai mcp` and your client
lists them with full descriptions.

## Proxy > Settings

- **Scope rules** — include/exclude by protocol, host, port, path (glob or regex)
- **Bypass domains** — forwarded as-is, not intercepted or recorded
- **Hidden extensions** — filtered from HTTP history (`.js`, `.css`, etc.)
- **Save / Load** — save named setting snapshots; saved path shown in notification
- **Setup** — CA cert download and install instructions, AI engine status

Scan engine settings (workers, probe concurrency, passive/active toggles, LLM
planner/validator toggles) live in the **AI > Settings** sub-tab, applied at
runtime without a restart.

## Agents

Each agent targets one vulnerability class. All run in parallel per endpoint, selected
by the LLM planner based on endpoint characteristics.

| Agent | Checks | Payload file |
|-------|--------|-------------|
| `xss_agent` | Reflected/stored XSS, DOM XSS, bypass variants; Playwright browser confirmation | `xss.yaml` |
| `sqli_agent` | Error-based, boolean-blind, time-based blind SQLi (5 s max), WAF-bypass mutations | `sqli.yaml` |
| `ssrf_agent` | OOB HTTP callbacks, internal probes, cloud metadata, sibling-host probing | `ssrf.yaml` |
| `file_read_agent` | Path traversal, LFI, PHP wrappers, adaptive encoding bypass | `lfi.yaml` |
| `auth_agent` | Auth header stripping, 9 header-based bypass combinations per endpoint | — |
| `idor_agent` | IDOR probing across query params, POST body fields, GraphQL variables, URL path segments | — |
| `cross_session_idor_agent` | Horizontal privilege escalation replaying Session A requests with Session B credentials (needs two named sessions) | — |
| `secrets_agent` | AWS keys, GitHub/Slack tokens, private keys, JWTs, credit cards, PII in responses | — |
| `discovery_agent` | SSTI, open redirect, CRLF injection, HTTP method tampering | `ssti.yaml` |
| `ssti_agent` | SSTI with engine fingerprinting and WAF evasion | — |
| `open_redirect_agent` | Unvalidated redirects to attacker-controlled hosts via URL/path params | — |
| `llm_injection_agent` | Prompt injection, jailbreak, indirect injection, system prompt leakage | `llm_injection.yaml` |
| `business_logic_agent` | Numeric boundary abuse, privilege escalation, workflow bypass, mass assignment | — |
| `blazor_agent` | Blazor WASM DLL exposure, appsettings secrets, SignalR hub enumeration, unauthenticated negotiate, circuit exhaustion | `blazor.yaml` |
| `csrf_agent` | Missing/bypassable CSRF protection via token removal, token swap, cross-origin Origin | — |
| `cmdi_agent` | OS command injection via output reflection, time-based blind, error disclosure | — |
| `xxe_agent` | XML External Entity: file read, OOB exfiltration, SSRF | — |
| `nosql_agent` | MongoDB operator injection, `$where` JavaScript injection | — |
| `graphql_agent` | GraphQL object ID manipulation in query variables (BOLA/IDOR) | — |
| `mfa_agent` | MFA/OTP rate-limit bypass, OTP reuse, backup-code brute-force, parameter removal | — |
| `host_header_agent` | Host / X-Forwarded-Host injection: password-reset poisoning (OOB), absolute-link reflection | — |
| `cache_poisoning_agent` | Unkeyed request headers reflected into cacheable responses | — |
| `race_condition_agent` | TOCTOU/double-spend races via concurrent replay + outcome diffing | — |
| `prototype_pollution_agent` | Prototype pollution via `__proto__` / `constructor.prototype` | — |
| `password_reset_agent` | Reset token validation bypass, email-token binding, parameter removal | — |
| `smuggling_agent` | Active CL.TE/TE.CL desync confirmation via direct raw-socket probes (response differential; dispatched by framing-ambiguity hints) | — |
| `jwt_agent` | JWT verification bypass: alg:none, weak HMAC secrets, claim escalation, kid injection | `jwt.yaml` |
| `authz_ladder_agent` | Role-ladder sweep: every lower-privilege named session replayed against privileged URLs | — |
| `bfla_agent` | Broken function-level authorization on admin surfaces (GET/HEAD only, never mutates state) | — |
| `cache_deception_agent` | Web cache deception: authenticated content served from a cacheable path variant | — |
| `cors_agent` | Active CORS validation: reflected arbitrary Origin with credentials, `Origin: null` | — |
| `cswsh_agent` | Cross-site WebSocket hijacking via a raw `Upgrade` handshake with an attacker Origin | — |
| `deserialization_agent` | Safe insecure-deserialization sink detection (never re-sends captured bodies, URLDNS OOB) | — |
| `graphql_abuse_agent` | GraphQL introspection ladder, alias overload, batching, GET query surface | — |
| `hpp_agent` | HTTP parameter pollution: duplicated security-relevant params with an escalated value | — |
| `http2_agent` | HTTP/2 support detection and CL/DATA desync probing (direct h2 client) | — |
| `oauth_agent` | OAuth/OIDC flow checks: redirect_uri takeover, missing state, PKCE, implicit flow | — |
| `rate_limit_trust_agent` | Rate-limit trust confusion via XFF spoofing and path-normalization variants | — |

38 agent modules are registered in `dast/agents/__init__.py`; deterministic
candidate selection plus the LLM planner (when enabled) decide which ones run
for each endpoint.

## Passive scanner rules

Rules live in `dast/passive_rules/` as YAML files. Adding a new check requires only a
new YAML file — no code changes needed. 91 rules loaded at startup.

```
dast/passive_rules/
├── headers/
│   ├── security_headers.yaml   HSTS, CSP, X-Frame-Options, Referrer-Policy, ...
│   ├── info_disclosure.yaml    Server version, debug mode, X-Powered-By
│   └── cache_control.yaml      Cacheable authenticated responses
├── cookies/
│   └── cookie_flags.yaml       HttpOnly, Secure, SameSite, session cookie severity
├── cors/
│   └── cors.yaml               Wildcard, reflected origin, null origin
├── secrets/
│   └── sensitive_data.yaml     AWS/GitHub/Slack/Stripe keys, JWTs, credit cards
├── injection/
│   └── error_pages.yaml        Stack traces, SQL errors, PHP/ASP.NET error pages
├── ai/
│   └── llm_endpoints.yaml      LLM endpoint detection, injection marker, prompt leak
├── frameworks/
│   └── blazor.yaml             Blazor-specific checks (WASM boot, SignalR, circuit management)
├── http2/
│   └── continuation_flood.yaml HTTP/2 CONTINUATION flood probe
└── discovery/
    ├── directory_listing.yaml
    ├── open_redirect.yaml
    └── clickjacking.yaml
```

## Payload files

Seed payloads are in `dast/payloads/*.yaml`. Edit without touching code. The LLM mutator
generates WAF bypass variants adaptively when probes are blocked.

| File | Coverage |
|------|----------|
| `xss.yaml` | Basic, DOM, obfuscation, bypass, blind |
| `sqli.yaml` | Error-based, boolean-blind, time-based, obfuscation, stacked |
| `ssrf.yaml` | OOB HTTP, IP obfuscation, internal probes (cloud metadata, file://) |
| `lfi.yaml` | Unix/Windows traversal, null byte, PHP wrappers |
| `ssti.yaml` | Detection + obfuscation for Jinja2, Twig, Mako, FreeMarker, Pebble |
| `llm_injection.yaml` | Direct/indirect injection, jailbreak, system prompt leak |
| `cmdi.yaml` | Unix/Windows basic, blind time-based, bypass/obfuscation |
| `xxe.yaml` | File read, OOB DTD, SSRF-via-XXE, parameter entity, CDATA |
| `jwt.yaml` | alg:none, weak secrets, kid injection, jku/jwks header injection |
| `nosql.yaml` | MongoDB operators, JS injection, Elasticsearch, Redis CRLF |
| `prototype_pollution.yaml` | Query string, JSON body, header, detection payloads |
| `blazor.yaml` | Blazor WASM boot endpoints, SignalR negotiate, debug artefacts |

## Service graph

Auto-detects that multiple hosts belong to the same microservice application via shared
JWTs, common parent domain, correlation headers (`X-Trace-ID`, `traceparent`), and
shared session cookie name+value. Agents receive sibling-host context automatically:
SSRF probes target known internal services; auth agent shares tokens across hosts.

Manual merge/split available in the AI tab and via API.

## Sessions

Save the current HTTP history + proxy settings to disk at any time. The save notification
shows the exact file path. Sessions can be loaded, exported as JSON, or deleted from the
Sessions panel.

```
~/.dast-ai/sessions/    Session JSON files
~/.dast-ai/ca.crt       CA certificate (install once in browser/OS trust store)
~/.dast-ai/ca.key       CA private key
```

## AI provider setup

Frieren DAST-AI needs an LLM backend for the coordinator, agents, and red-team validator.
Pick one of five providers via `AI_PROVIDER` in `.env` (`bedrock`, `anthropic`, `openai`, `glm`, `gateway`):

### Option 1 — AWS Bedrock (default)

```bash
# 1. Create an SSO profile — one-time per machine
make sso-configure
#   When prompted, enter your organization's SSO start URL, region, account ID, and role.

# 2. Copy .env.example to .env (make setup does this automatically), then set
#    AWS_PROFILE and the three ANTHROPIC_DEFAULT_*_MODEL ARNs to your own
#    Bedrock application-inference-profile IDs.

# 3. Authenticate — repeat each time the token expires (usually once per day)
make sso
```

### Option 2 — Anthropic API directly

```bash
AI_PROVIDER=anthropic
ANTHROPIC_API_KEY=sk-ant-...
AI_MODEL_ID=claude-opus-4-8       # or claude-sonnet-5, claude-haiku-4-5, etc.
```

### Option 3 — OpenAI / OpenAI-compatible (ChatGPT, Codex, local gateways, etc.)

```bash
AI_PROVIDER=openai
OPENAI_API_KEY=sk-...
OPENAI_BASE_URL=https://api.openai.com/v1   # point at any OpenAI-compatible endpoint
AI_MODEL_ID=gpt-4o
```

Running a **local model** (Qwen via Ollama/vLLM, LM Studio, `llama.cpp`) uses this same `openai`
provider — point `OPENAI_BASE_URL` at the local server. See
[docs/LOCAL_MODELS.md](docs/LOCAL_MODELS.md) for the full walkthrough and gotchas (forced tool
calling, the dummy API key, model-size guidance).

> **Local models are slow and much less accurate.** Each scan is dozens of LLM calls, so on
> consumer hardware one endpoint takes minutes and often times out; detection quality drops
> sharply (a 7B model scored **0% recall** on the Juice Shop bench). Use local only for running
> the pipeline without cloud credentials and for dev/CI smoke tests — use Bedrock, the gateway,
> or Opus for any run where the findings matter. Details in
> [docs/LOCAL_MODELS.md](docs/LOCAL_MODELS.md#reality-check--local-is-for-development-not-real-scans).

### Option 4 — GLM (Zhipu AI)

```bash
AI_PROVIDER=glm
GLM_API_KEY=your-zhipu-or-zai-key
GLM_BASE_URL=https://api.z.ai/api/paas/v4   # international; China mainland: https://open.bigmodel.cn/api/paas/v4
AI_MODEL_ID=glm-4.6
```

GLM's API is OpenAI-compatible; Frieren reuses the OpenAI translator with GLM's credentials,
native function calling for structured output, and a generous read timeout (thinking models are
slow — long answers are normal). Newer models work by typing the name (e.g. `glm-5`) as soon as
Zhipu ships them; the model list in the AI tab fills from the live catalogue.

### Option 5 — Internal Claude apps gateway (no API key)

```bash
AI_PROVIDER=gateway        # reuses the Claude Code CLI OAuth session (macOS Keychain)
# GATEWAY_BASE_URL=        # internal hostname; empty uses the URL the CLI stored on /login
AI_MODEL_ID=claude-sonnet-5-5   # gateway takes a plain model name, not an ARN
```

Log in once through the gateway with `claude` then `/login`; on Linux/CI supply `GATEWAY_JWT`.

All of these can also be switched at runtime from the AI tab in the dashboard (`POST /api/scan-config`).

### Troubleshooting

| Error | Cause | Fix |
|-------|-------|-----|
| `config profile (X) could not be found` | Bedrock profile not created yet | Run `make sso-configure` |
| `AWS_PROFILE is not set` | `.env` missing or `AWS_PROFILE=` empty | Run `make setup`, then edit `.env` |
| `ExpiredTokenException` | Bedrock token expired | Run `make sso` again |
| `Could not connect to Bedrock` | Wrong model ARN | Use your own ARNs, not `us.anthropic.*` cross-region IDs |

## Environment variables

```bash
# AI provider — one of: bedrock (default), anthropic, openai, glm, gateway
AI_PROVIDER=bedrock

# Required when AI_PROVIDER=bedrock
AWS_ACCESS_KEY_ID=
AWS_SECRET_ACCESS_KEY=
AWS_REGION=us-east-1
AWS_PROFILE=          # SSO profile — credentials auto-refresh on expiry

# Required when AI_PROVIDER=anthropic
ANTHROPIC_API_KEY=

# Required when AI_PROVIDER=openai
OPENAI_API_KEY=
OPENAI_BASE_URL=      # default https://api.openai.com/v1

# Optional — active model (defaults to the Sonnet tier below)
AI_MODEL_ID=

# Ports (can also be set via CLI flags)
PROXY_PORT=8080
DASHBOARD_PORT=8088
PARALLEL_WORKERS=4
```

## Common tasks

```bash
# Install everything (deps + Playwright + .env)
make setup

# AWS SSO login
make sso

# Start proxy + dashboard
make proxy

# Start the native desktop app (Electron launcher)
make desktop-install   # first run only
make desktop

# Start with pre-authenticated session
uv run dast-ai proxy \
  --auth-url https://app.example.com/login \
  --username admin@example.com \
  --password secret

# Run unit tests
make test

# Run integration tests (proxy must be running)
make test-integration

# Run LLM decision-quality evals (opt-in — uses Bedrock, costs tokens)
make evals                        # planner + red-team suites
make evals SUITE=planner          # one suite
make evals MIN_ACCURACY=0.9       # non-zero exit if below threshold

# Verify passive rule count and payload counts
make check

# JS + Python lint
make lint
```

### Legacy standalone commands

`dast-ai scan`, `browse`, `attack` and `verify` are the original standalone
pipeline (`dast/attack/engine.py`, `dast/scanners/crawler.py`). They predate the
proxy + Coordinator pipeline and are **not** kept in lockstep with it: the
deterministic oracles, the Closed-Question Judge, the coverage ledger and the
live bench all run through `dast-ai proxy`. Use the proxy for real work; the
standalone commands are deprecated and kept only for backwards compatibility.

## Known issues

**Playwright not installed**
```bash
uv run playwright install chromium
```

**CA cert not trusted** — download from `http://127.0.0.1:8088/ca.crt` and add to your
browser or OS trust store.

**AWS token expiry** — set `AWS_PROFILE`; credentials auto-refresh on `ExpiredTokenException`.
