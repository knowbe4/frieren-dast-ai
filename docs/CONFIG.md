# Configuration

`.env` is read from the directory Frieren starts in; a variable set in the shell wins
over `.env`. Where: **env** = `.env` or the shell, **shell** = the process environment
only, **make** = the make command line or the shell. Provider setup: [AI](AI.md).

| Variable | Default | Does | Where |
|---|---|---|---|
| `AI_PROVIDER` | `bedrock` | LLM provider; see AI.md | env |
| `AI_MODEL_ID` | `ANTHROPIC_DEFAULT_SONNET_MODEL` | active model | env |
| `AI_BASE_URL` | empty | base URL for the configured provider | env |
| `AI_API_KEY` | empty | API key for the configured provider | env |
| `AI_FAST_MODEL` | empty | fast tier model | env |
| `AI_FAST_MODELS` | empty | fast tier fallback list, comma-separated | env |
| `AI_VALIDATION_MODEL` | empty | validation tier model | env |
| `AI_VALIDATION_MODELS` | empty | validation tier fallback list | env |
| `COPILOT_MODEL_TIER` | `fast` | copilot tier: `fast` or `validation` | env |
| `AI_FAILOVER_CHAIN` | empty (`bedrock,anthropic,glm`) | provider failover order | env |
| `AI_MAX_CONCURRENCY` | `0` | concurrent LLM calls; 0 = auto | env |
| `LLM_RECORD_FILE` | empty | append every LLM call to this file, secrets removed | env |
| `LLM_REPLAY_FILE` | empty | answer LLM calls from this file, without a network | env |
| `LLM_REPLAY_STRICT` | `true` | on replay an unrecorded request is an error; `false` sends it to the provider | env |
| `ANTHROPIC_DEFAULT_SONNET_MODEL` | placeholder ARN | Sonnet tier model | env |
| `ANTHROPIC_DEFAULT_HAIKU_MODEL` | placeholder ARN | Haiku tier, proxy fast default | env |
| `ANTHROPIC_DEFAULT_OPUS_MODEL` | placeholder ARN | Opus tier, proxy validation default | env |
| `AWS_PROFILE` | empty | AWS profile, e.g. SSO | env |
| `AWS_REGION` | `us-east-1` | Bedrock region | env |
| `AWS_ACCESS_KEY_ID` | empty | static AWS key | env |
| `AWS_SECRET_ACCESS_KEY` | empty | static AWS secret | env |
| `AWS_SESSION_TOKEN` | empty | temporary AWS session token | env |
| `ANTHROPIC_API_KEY` | empty | Anthropic API key | env |
| `ANTHROPIC_BASE_URL` | `https://api.anthropic.com` | Anthropic-compatible endpoint | env |
| `OPENAI_API_KEY` | empty | OpenAI key; optional for other hosts | env |
| `OPENAI_BASE_URL` | `https://api.openai.com/v1` | OpenAI-compatible endpoint | env |
| `OPENAI_STRUCTURED_OUTPUT` | `auto` | `auto`, `tools` or `json_schema` | env |
| `GLM_API_KEY` | empty | GLM key | env |
| `GLM_BASE_URL` | `https://api.z.ai/api/paas/v4` | GLM endpoint | env |
| `GATEWAY_BASE_URL` | empty (CLI login URL) | gateway endpoint | env |
| `GATEWAY_JWT` | empty | gateway token when there is no Keychain | env |
| `GATEWAY_KEYCHAIN_SERVICE` | `Claude Code-credentials` | Keychain entry of the CLI login | env |
| `BROWSER_HEADLESS` | unset (visible) | copilot browser headless when `true` | env |
| `DAST_CHROMIUM_NO_SANDBOX` | unset (sandbox on) | `1`: launch Chromium without its sandbox; only for containers that cannot run a sandboxed browser | env |
| `INTERACTSH_SERVER` | empty (public servers) | interactsh server URL | env |
| `INTERACTSH_TOKEN` | empty | interactsh auth token | env |
| `OOB_RESPONDER_HOST` | empty (loopback) | address at which the target reaches the backend Frieren impersonates | env |
| `OOB_RESPONDER_BIND` | `127.0.0.1` | address it listens on | env |
| `OOB_RESPONDER_PORT` | `0` (any free port) | port it listens on; a fixed port runs one probe at a time | env |
| `NOISE_PROFILE` | `off` | ignored by `dast-ai proxy`; use the dashboard | env |
| `NOISE_USER_AGENT` | empty | ignored by `dast-ai proxy`; use the dashboard | env |
| `DAST_PROBE_DELAY_MS` | `200` | delay between agent probes | env |
| `DAST_PROFILES_KEY` | key file in `~/.dast-ai` | login-profile encryption key | env |
| `DAST_SSO_DOMAINS` | empty | extra SSO hosts, comma-separated | env |
| `DAST_TEST_ACCOUNT_SUFFIXES` | empty | test-account username suffixes for TOTP | env |
| `DAST_SCHEDULER` | `1` | `0` stops firing schedules | env |
| `DAST_TRAFFIC_DB` | `1` | `0` disables the traffic archive | env |
| `DAST_DISABLE_DOTENV` | unset | any non-empty value: ignore `.env` | shell |
| `DAST_DESKTOP` | unset | `1`: do not open a browser tab | shell |
| `MAX_DEPTH` | `5` | read into settings, used by no code | env |
| `MAX_PAGES` | `200` | read into settings, used by no code | env |
| `PARALLEL_WORKERS` | `4` | read into settings, used by no code | env |
| `REQUEST_DELAY_MS` | `100` | read into settings, used by no code | env |
| `MAX_ATTACK_ITERATIONS` | `3` | read into settings, used by no code | env |
| `CONFIDENCE_THRESHOLD` | `0.7` | read into settings, used by no code | env |
| `OUTPUT_DIR` | `./scan-results` | read into settings, used by no code | env |
| `PROXY_PORT` | `8080` | proxy port for make, desktop, `make kill` | make |
| `DASHBOARD_PORT` | `8088` | dashboard port for make, desktop, `make kill` | make |
| `AUTHORIZED` | unset | `1`: skip the authorization prompt | make |
| `AUTH_URL`, `USERNAME`, `PASSWORD` | unset | login for `proxy`, `validate`; command line only | make |
| `PY_VERSION` | `3.12` | Python for a new `.venv` | make |
| `WITH_DEPS` | unset | `1`: Chromium system libraries (Linux, apt) | make |
| `CONFIRM` | unset | `1`: `ca-trust`/`ca-untrust` execute | make |
| `TOOLS_BIN` | `~/.local/bin` | `secrets-tools` install directory | make |
| `ARCH` | host arch | `desktop-dist*`: `arm64`, `x64`, `universal` | make |
| `VERSION` | unset | `bump-version` target version | make |
| `REPORT`, `TARGET` | unset | `validate`: report file, target URL | make |
| `COOKIE`, `BROWSE` | unset | `validate`: cookie string, or `1` for browser login | make |
| `ONLY`, `OUTPUT`, `CONFIDENCE` | unset | `validate`: attack types, JSON output, threshold | make |
| `SOURCE`, `GITLAB_TOKEN`, `LOGIN_TIMEOUT` | unset | `validate`: source context, token, login wait | make |
| `SUITE`, `MIN_ACCURACY` | unset | `evals`: suite name, failing threshold | make |

`make sso` reads `AWS_PROFILE` from `.env` when the shell does not set it. `dast-ai proxy`
takes its ports from `--proxy-port` and `--dashboard-port` only; `make proxy` passes
`PROXY_PORT` and `DASHBOARD_PORT` to them.
