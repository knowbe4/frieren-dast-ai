# Troubleshooting

Start with `make doctor`. Each FAIL or WARN line ends with the command that fixes it.

## Setup

| Symptom | Cause | Fix |
|---|---|---|
| `FAIL uv  not found on PATH` | uv missing | `make bootstrap`, then open a new shell if it went to `~/.local/bin` |
| `FAIL python` or `FAIL deps` | `.venv` missing or broken | `make deps` |
| `FAIL chromium` | Playwright Chromium missing | `make browsers` (Linux: `make browsers WITH_DEPS=1`) |
| `make proxy` exits with `BrowserType.launch: Executable doesn't exist` | same: the proxy starts Chromium at launch | `make browsers` |
| Chromium starts on macOS but not on Linux | system libraries missing | `make browsers WITH_DEPS=1` (apt), or your package manager |
| `WARN platform ... Rosetta` | x86_64 shell on Apple silicon | use a native arm64 terminal, then `make deps browsers` |
| `WARN hooks` | git hooks not installed | `make hooks` |
| `WARN gitleaks` / `trufflehog` | scanners missing or another version | `make secrets-tools` (only `make secrets-scan` needs them) |

## Proxy

| Symptom | Cause | Fix |
|---|---|---|
| Browser shows certificate errors on HTTPS | CA not trusted | `make ca-trust CONFIRM=1`; for Firefox or Chrome on Linux follow the extra steps it prints |
| `WARN proxy port 8080 is in use` | another process holds it | `make stop` if it is Frieren, or `make proxy PROXY_PORT=9090` |
| Traffic stops after a restart | the proxy fell back to another port | read the WARNING in the proxy output and update the browser proxy |
| A CLI tool's requests do not show up | the tool ignores the system proxy | `eval "$(uv run dast-ai proxy-env)"` in that tool's shell ([USAGE](USAGE.md#cli-tools-through-the-proxy)) |
| LLM calls hang, or Frieren's own requests show up in its history | `proxy-env` was loaded in the shell that started it | start Frieren from a clean shell |

## AI provider

Run Settings > AI & Models > Test connection, or `curl -s -X POST http://127.0.0.1:8088/api/ai/test`.

| `error_kind` | Fix |
|---|---|
| `not_configured` | set the provider's key or URL in `.env` ([AI](AI.md#providers)), restart |
| `auth` | Bedrock: `make sso`. Gateway: run `claude`, then `/login`, or refresh `GATEWAY_JWT`. Others: check the key |
| `not_found`, `bad_request` | set a model name the provider serves (`AI_MODEL_ID`); not a Bedrock ARN unless the provider is `bedrock` |
| `unreachable` | check the base URL, network and VPN; for a local model, start the server |
| `timeout` | no answer within 20 s; a local model may still be loading: retry, use a smaller model |
| `rate_limited`, `server_error` | wait and retry; set `AI_FAILOVER_CHAIN` for a fallback |
| `failed_over` | the configured provider is down and a fallback serves calls: fix it, click Apply Provider |
| `refused` | the provider declined the content; try another model or provider |
| `bad_response` | the URL does not point at a compatible API: check the base URL and `AI_PROVIDER` |
| `busy` | a test is already running (HTTP 409): wait for it |
| `error` | anything else: see the proxy log |

| Symptom | Cause | Fix |
|---|---|---|
| Scan queue paused, red Resume button | AWS credentials expired | `make sso`, then click Resume |
| `Token refresh failed` or `No 'Claude Code-credentials' entry in the Keychain` | gateway login expired or missing | run `claude`, then `/login`, then Test connection |
| `No model configured for AI provider ...` | a Bedrock ARN under another provider and no model list | set `AI_MODEL_ID` to a model name |
| Local model scans time out | one GPU, long prompts | `AI_PROVIDER=ollama`, Scan Budget per Endpoint 900 s, 1 worker ([AI](AI.md#local-models)) |

## Configuration

| Symptom | Cause | Fix |
|---|---|---|
| `.env` changes have no effect | Frieren started in another directory, or the shell sets the same variable | start from the repo root (`make proxy` does); `unset` the shell variable |
| `.env` ignored completely | `DAST_DISABLE_DOTENV` is set | `unset DAST_DISABLE_DOTENV` |
| Dashboard AI settings lost after restart | they are runtime only | put them in `.env` ([AI](AI.md#dashboard-changes-are-not-saved)) |
| Copilot browser window does not appear | `BROWSER_HEADLESS=true` | set `BROWSER_HEADLESS=false` or remove it |
| Copilot browser opens windows you do not want | default is a visible browser | `BROWSER_HEADLESS=true` |
