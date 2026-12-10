# Install

## Platforms

| OS | arm64 | x64 | Notes |
|---|---|---|---|
| macOS | yes | yes | On Apple silicon use a native terminal, not Rosetta (`make doctor` warns) |
| Linux | yes | yes | Chromium system libraries: apt-based distros via `make browsers WITH_DEPS=1`, others by hand |
| Windows | no | no | The Makefile and scripts are POSIX sh |

## Prerequisites

macOS: git, make and curl ship with the Xcode command line tools (`xcode-select --install`).

Debian or Ubuntu:

```bash
sudo apt-get update && sudo apt-get install -y git make curl ca-certificates
```

In a container that runs as root, drop `sudo`.

## Install

```bash
git clone https://github.com/knowbe4/frieren-dast-ai.git && cd frieren-dast-ai
make bootstrap     # installs uv if missing (Homebrew on macOS, else ~/.local/bin)
make setup         # Python deps, Chromium, .env from .env.example, import check, git hooks
make doctor        # checks the setup; FAIL lines print the fix
```

| Target | Does |
|---|---|
| `make deps` | `uv sync`; a new `.venv` uses Python 3.12 (`PY_VERSION=...` to change) |
| `make browsers` | Playwright Chromium |
| `make env` | copies `.env.example` to `.env` (mode 600), never overwrites |
| `make hooks` | pre-commit and pre-push secret-scan hooks |

Linux: if Chromium fails to start, install its system libraries (apt only, Playwright
asks for `sudo` when you are not root):

```bash
make browsers WITH_DEPS=1
```

Then configure a provider in `.env`: [AI setup](AI.md).

## Trust the proxy CA

The first `make proxy` writes the CA to `~/.dast-ai/ca.crt`. Trust it once to intercept
HTTPS.

```bash
make ca-path                 # print the CA path
make ca-trust                # print the steps for this OS, change nothing
make ca-trust CONFIRM=1      # run them
make ca-untrust CONFIRM=1    # remove exactly what ca-trust added
```

Steps that need root are printed for you to run, never elevated. Chrome on Linux and
Firefox keep their own certificate stores; `make ca-trust` prints those steps too. You can
also download the CA from `http://127.0.0.1:8088/ca.crt` while the proxy runs.

## Update

```bash
make update
```

It refuses to run with uncommitted changes to tracked files, then runs `git pull --ff-only`,
`make deps browsers hooks`, `npm ci` for the desktop app when `desktop/node_modules`
exists, and `make version`. `.env` is never touched. To see variables added to the
template:

```bash
git diff ORIG_HEAD -- .env.example
```

`make update` follows the current branch. To install or pin a released version (tags
`vX.Y.Z`):

```bash
git fetch --tags
git checkout vX.Y.Z
make deps browsers
```

`make update` fails on a tag; run `git checkout main` first. See the installed version:

```bash
make version                 # version, git tag or commit, platform, tool versions
uv run dast-ai --version
```

Release notes: [CHANGELOG](CHANGELOG.md). Maintainers: [Releasing](RELEASING.md).

## Clean and uninstall

```bash
make clean                   # __pycache__, .pytest_cache, .ruff_cache, desktop/dist
make kill                    # stop a running proxy and dashboard
make ca-untrust CONFIRM=1    # untrust the CA
```

Then delete the checkout. Data outside it:

| Path | Holds |
|---|---|
| `~/.dast-ai/` | CA key and cert, saved sessions, login profiles, traffic archive, logs, schedules |
| `~/Library/Caches/ms-playwright` (macOS), `~/.cache/ms-playwright` (Linux) | Chromium |
| `~/.local/bin/uv` | uv, if `make bootstrap` installed it there |
