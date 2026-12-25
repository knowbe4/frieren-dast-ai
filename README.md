<div align="center">

<img src="assets/logo.png" alt="Frieren DAST-AI" width="320">

# Frieren DAST-AI

Dynamic application security testing with an LLM copilot.

</div>

Frieren is an HTTPS intercepting proxy with a live dashboard. Route a browser or a tool
through it: passive rules check every response, vulnerability agents probe the endpoints
you capture, and a copilot drives a real browser to confirm findings. An MCP server
exposes the same tools to AI clients.

## Requirements

| Need | Version | Notes |
|---|---|---|
| OS | macOS or Linux, arm64 or x64 | Windows is not supported by the Makefile |
| uv | any recent | `make bootstrap` installs it |
| Python | 3.12+ | uv downloads it into `.venv` |
| Chromium | Playwright build | `make browsers` (part of `make setup`) |
| git, make, curl | | preinstalled on macOS; on Linux use your package manager |
| Node.js + npm | | only for the desktop app and `make lint` |
| An LLM provider | | Bedrock, Anthropic, OpenAI, GLM, gateway or a local model. See [AI setup](docs/AI.md) |

## Quick start

```bash
git clone https://github.com/knowbe4/frieren-dast-ai.git && cd frieren-dast-ai
make bootstrap setup        # uv, Python deps, Chromium, .env, git hooks
${EDITOR:-vi} .env          # AI_PROVIDER and its credentials, see docs/AI.md
make doctor                 # every line should be OK or WARN
make proxy                  # proxy on 127.0.0.1:8080, dashboard on http://127.0.0.1:8088
```

Then point your browser at the proxy `127.0.0.1:8080` and trust the CA once
(`make ca-trust`). Details: [Usage](docs/USAGE.md).

## Documentation

| Page | Covers |
|---|---|
| [Install](docs/INSTALL.md) | Platforms, setup, CA trust, update, uninstall |
| [AI setup](docs/AI.md) | Providers, models, failover, test connection, local models |
| [Usage](docs/USAGE.md) | First run, CLI tools, desktop app, sessions, scheduler, WebSockets, OOB, match and replace |
| [Configuration](docs/CONFIG.md) | Every environment variable and its default |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | Symptom, cause, fix |
| [Reference](docs/REFERENCE.md) | Agents, MCP tools, dashboard views, CLI commands |
| [Plugins](docs/PLUGINS.md) | Write a passive plugin |
| [Architecture](docs/ARCHITECTURE.md) | How the pieces fit |
| [Changelog](docs/CHANGELOG.md) | Release notes |
| [Roadmap](docs/ROADMAP.md) | Planned work |

## Authorization

Frieren sends attack payloads to every target you route through it. Use it only on
systems you have written permission to test. `dast-ai proxy` asks you to confirm this at
start; `--authorized` (or `make proxy AUTHORIZED=1`) records the same confirmation
up front. You are responsible for the testing you run.

## Secret-scan guardrails

This repository is public. `make setup` installs git hooks that keep secrets and
internal data out of it:

| When | Check |
|---|---|
| commit | gitleaks, the internal-data guard (`scripts/check_no_internal_data.py`) |
| push | the internal-data guard, trufflehog (verified secrets) |
| CI | the same checks (`.github/workflows/secret-scan.yml`) |

`make secrets-tools` installs the pinned gitleaks and trufflehog; `make secrets-scan`
scans the full history. Do not bypass the hooks with `git commit --no-verify`: the push
hook and CI still block the leak.

## Maintenance

Maintained by the KnowBe4 InfoSec team. Forks and contributions are welcome. If you
redistribute it, credit the official repository: https://github.com/knowbe4/frieren-dast-ai

## License

Apache 2.0. See [LICENSE](LICENSE).
