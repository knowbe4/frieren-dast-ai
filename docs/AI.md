# AI setup

Every LLM call (planner, validator, copilot, triage) goes to one provider, chosen by
`AI_PROVIDER` in `.env`. Frieren reads `.env` from the directory it starts in (`make`
targets start in the repo root). Restart the proxy after editing it. All variables:
[CONFIG](CONFIG.md).

## Providers

| `AI_PROVIDER` | Needs | Optional, with default |
|---|---|---|
| `bedrock` (default) | AWS credentials: `AWS_PROFILE`, or `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY`, or the default AWS chain | `AWS_REGION=us-east-1`, `AWS_SESSION_TOKEN` |
| `anthropic` | `ANTHROPIC_API_KEY` | `ANTHROPIC_BASE_URL=https://api.anthropic.com` |
| `openai` | `OPENAI_API_KEY` for `api.openai.com`; optional for any other host | `OPENAI_BASE_URL=https://api.openai.com/v1` |
| `glm` | `GLM_API_KEY` | `GLM_BASE_URL=https://api.z.ai/api/paas/v4` (mainland China: `https://open.bigmodel.cn/api/paas/v4`) |
| `gateway` | a Claude Code CLI login (macOS Keychain: run `claude`, then `/login`), or `GATEWAY_JWT` | `GATEWAY_BASE_URL` (empty: the URL saved by the CLI login), `GATEWAY_KEYCHAIN_SERVICE` |
| `ollama` | a local OpenAI-compatible server | base URL: `OPENAI_BASE_URL`, else `AI_BASE_URL`, else `http://localhost:11434/v1` |

`AI_MODEL_ID` picks the model. Bedrock takes an ARN; every other provider takes a model
name. Empty means `ANTHROPIC_DEFAULT_SONNET_MODEL`; when that is an ARN and the provider
is not Bedrock, Frieren picks a model from the provider's live model list (a Sonnet if
listed).

Bedrock:

```bash
AI_PROVIDER=bedrock
AWS_PROFILE=my-sso-profile          # make sso-configure once, then make sso each day
ANTHROPIC_DEFAULT_SONNET_MODEL=arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/abc
ANTHROPIC_DEFAULT_HAIKU_MODEL=arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/def
ANTHROPIC_DEFAULT_OPUS_MODEL=arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/ghi
```

Use your own application inference profile ARNs. An expired SSO session pauses the scan
queue; run `make sso`, then click Resume in the dashboard.

Anthropic, OpenAI, GLM:

```bash
AI_PROVIDER=anthropic
ANTHROPIC_API_KEY=sk-ant-...
AI_MODEL_ID=                        # empty: a Sonnet from the provider's model list
```

Gateway: on Linux or CI, where there is no Keychain, set `GATEWAY_JWT` and
`GATEWAY_BASE_URL`.

## Generic `AI_BASE_URL` and `AI_API_KEY`

They fill the configured provider's own variable when that variable is unset or empty.
The provider's own variable always wins.

| `AI_PROVIDER` | `AI_BASE_URL` fills | `AI_API_KEY` fills |
|---|---|---|
| `anthropic`, `openai`, `glm` | `<PROVIDER>_BASE_URL` | `<PROVIDER>_API_KEY` |
| `gateway` | `GATEWAY_BASE_URL` | ignored |
| `ollama` | the local server URL (`OPENAI_BASE_URL` still wins) | the local server key |
| `bedrock` | ignored | ignored |

They are never sent to a failover provider, or to a provider you switch to in the dashboard.

## Any other compatible API

Use the protocol the service speaks:

```bash
AI_PROVIDER=openai                       # OpenAI chat completions
AI_BASE_URL=https://llm.example.com/v1   # Frieren appends /chat/completions and /models
AI_API_KEY=...                           # optional unless the host is api.openai.com, z.ai or bigmodel.cn
AI_MODEL_ID=my-model
```

For an Anthropic Messages API, use `AI_PROVIDER=anthropic` and set `ANTHROPIC_BASE_URL`
(Frieren appends `/v1/messages`) and `ANTHROPIC_API_KEY`.

## Model tiers

| Tier | Used for | Variables |
|---|---|---|
| active | payload generation and mutation | `AI_MODEL_ID` |
| fast | planner, recon, triage, classifiers, copilot | `AI_FAST_MODEL`, `AI_FAST_MODELS` |
| validation | red-team validation, IDOR, exploit proof | `AI_VALIDATION_MODEL`, `AI_VALIDATION_MODELS` |

`COPILOT_MODEL_TIER=validation` moves the copilot to the validation tier (default `fast`).
`AI_FAST_MODELS` and `AI_VALIDATION_MODELS` are comma-separated fallback lists, best
first. A hard failure (provider error, throttling, refusal, timeout) moves to the next
model. A wrong answer is not a failure.

Which model a tier uses, first match wins:

| Tier | `dast-ai proxy` | CLI (`make validate`, legacy commands) |
|---|---|---|
| active | dashboard Model, `AI_MODEL_ID`, `ANTHROPIC_DEFAULT_SONNET_MODEL` | `AI_MODEL_ID`, `ANTHROPIC_DEFAULT_SONNET_MODEL` |
| fast | first of `AI_FAST_MODELS`, dashboard Fast model (starts as `AI_FAST_MODEL`, else `ANTHROPIC_DEFAULT_HAIKU_MODEL`), active | first of `AI_FAST_MODELS`, `AI_FAST_MODEL`, active |
| validation | first of `AI_VALIDATION_MODELS`, dashboard Validation model (starts as `AI_VALIDATION_MODEL`, else `ANTHROPIC_DEFAULT_OPUS_MODEL`), active | first of `AI_VALIDATION_MODELS`, `AI_VALIDATION_MODEL`, active |

Under a provider other than Bedrock, a tier set to an ARN is replaced by a listed model
whose name contains `haiku` (fast) or `opus` (validation), else by the active model.

## Failover

`AI_FAILOVER_CHAIN` lists providers, best first. Empty means `bedrock,anthropic,glm`.
When the active provider fails (expired SSO, throttling, auth, network), the next member
with credentials takes the call and stays active until it fails in turn. A content-policy
refusal never fails over.

- `openai` and `ollama` are one member: the OpenAI-compatible slot as configured.
- A failover provider uses its own default model, not your tier lists.
- Switching between `openai` and `ollama` in the dashboard clears the stored key and URL.
- `GET /api/ai/availability` shows which provider serves calls now.

## LLM call budget

Settings > AI & Models > LLM call budget (`llm_call_budget` in `POST /api/scan-config`)
caps the provider calls per run. `0` is unlimited. Cache hits do not count. A run starts
when an autonomous run begins with no other run active, or when you change the limit.
Once spent, LLM steps fall back to their deterministic path; the scan queue keeps going.

## LLM cost cap

`llm_cost_budget_usd` caps the estimated cost of a run in US dollars; `0` is no cap. It covers
the same run as the call budget and stops LLM steps the same way. Calls already in flight when
the cap is reached still finish, so the final cost can pass it by those calls. Raising the cap
during a run keeps what was already spent.

The estimate uses public list prices for Claude models. For any other model, or to replace a
price, set `llm_prices` in dollars per million tokens: `my-model=0.60/2.20, local-model=0/0`
(input/output, and optionally cached input). A model with no price is counted at the highest
list price and named in the dashboard and in `GET /api/ai/usage`, never counted as free.

## Record and replay LLM calls

To turn a wrong decision into a test that is free and always gives the same result:

1. Run once with `LLM_RECORD_FILE=calls.jsonl`. Every call is appended to that file.
2. Run again with `LLM_REPLAY_FILE=calls.jsonl`. Answers come from the file: no key, no
   network, no cost.

Credentials, cookies and tokens are replaced by marks before anything is written, and the
file is readable only by you. It still holds the prompts, with what the target answered, so
treat it like a scan report. Record ids, times and local ports may differ between the two
runs. Any other difference in a request is an error that says where the text changed;
`LLM_REPLAY_STRICT=false` sends such a request to the provider instead.

## Test connection

Settings > AI & Models > Test connection sends one tiny request to the applied provider
and model, with no retries, no fallback and no budget use. Same from a shell:

```bash
curl -s -X POST http://127.0.0.1:8088/api/ai/test -H 'Content-Type: application/json' -d '{"tier": "active"}'
```

`tier` is `active`, `fast` or `validation`. The reply is
`{ok, provider, model, latency_ms, error_kind, status}`, never the provider's error text.
Each `error_kind` and its fix: [TROUBLESHOOTING](TROUBLESHOOTING.md#ai-provider).

## Dashboard changes are not saved

Settings > AI & Models changes the provider, keys, base URLs, models, tiers and budget at
runtime. They live in memory only: a restart goes back to `.env`. Put lasting choices in
`.env`. API keys are never shown back; `GET /api/scan-config` reports only `*_set` flags.

## Local models

Local models are slow and far less accurate than a frontier model. A scan is dozens of LLM
calls, and small models miss real vulnerabilities. Use them to run the pipeline without
cloud credentials or for development, not for findings that matter. Prefer an instruct
model of 14B or more with tool calling.

```bash
ollama pull qwen2.5:14b
```

```bash
AI_PROVIDER=ollama
AI_MODEL_ID=qwen2.5:14b
```

Other servers: set `OPENAI_BASE_URL` (or `AI_BASE_URL`) to their `/v1` root, not to
`/chat/completions`. vLLM listens on 8000 by default and needs
`--enable-auto-tool-choice --tool-call-parser hermes`; LM Studio on 1234. Keep servers off
8080 and 8088, which Frieren uses. The dashboard choice "Local model" is the same
`ollama` provider. `OPENAI_API_KEY` is never sent to it.

For an OpenAI-compatible host other than `api.openai.com`, z.ai or bigmodel.cn, Frieren
adapts:

| Behaviour | Override |
|---|---|
| Structured output by JSON-schema constrained decoding, falling back to a forced tool call | `OPENAI_STRUCTURED_OUTPUT=auto\|tools\|json_schema` |
| One LLM call at a time | `AI_MAX_CONCURRENCY=<n>` |
| 180 s read timeout (60 s for `api.openai.com`) | none |
| Per-endpoint scan budget x4, capped by Scan Budget per Endpoint | Settings > AI & Models |

Raise the endpoint budget to its 900 s maximum and scan serially:

```bash
curl -s http://127.0.0.1:8088/api/scan-config -H 'Content-Type: application/json' \
  -d '{"workers": 1, "scan_budget_seconds": 900}'
```

To split tiers across two local models, set `AI_FAST_MODEL` (small) and
`AI_VALIDATION_MODEL` (large) to model names your server lists.
