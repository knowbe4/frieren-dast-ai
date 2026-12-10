# Frieren DAST-AI. Run `make` (or `make help`) for the list of targets.
#
# Portable on purpose: works with the GNU make 3.81 that ships with macOS and
# with GNU make 4.x on Linux, on arm64 and x86_64. Recipes are POSIX sh and
# avoid GNU-only tool flags. Help text is generated from the "## " comments on
# the target lines and the "##@" section headers below.

.DEFAULT_GOAL := help
SHELL := /bin/sh
# Prerequisite lists (install, setup) are ordered steps; never run them in parallel.
.NOTPARALLEL:

.PHONY: help bootstrap install setup deps browsers env hooks imports doctor update \
        sso sso-configure proxy run kill stop status validate \
        ca-path ca-trust ca-untrust \
        desktop desktop-install desktop-dist desktop-dist-mac desktop-dist-win desktop-dist-linux desktop-test \
        test test-fast test-integration lint ci check evals secrets-scan secrets-tools \
        version bump-version release-notes clean

# ---- Platform -------------------------------------------------------------
# Normalised host OS / CPU, for this file and later packaging/installer targets.
#   HOST_OS:   macos | linux | <lowercased uname -s>
#   HOST_ARCH: arm64 | x64   | <uname -m>
UNAME_S := $(shell uname -s 2>/dev/null)
UNAME_M := $(shell uname -m 2>/dev/null)
HOST_OS := $(if $(filter Darwin,$(UNAME_S)),macos,$(if $(filter Linux,$(UNAME_S)),linux,$(shell echo '$(UNAME_S)' | tr '[:upper:]' '[:lower:]')))
HOST_ARCH := $(if $(filter arm64 aarch64,$(UNAME_M)),arm64,$(if $(filter x86_64 amd64,$(UNAME_M)),x64,$(UNAME_M)))

PROJECT_VERSION := $(shell awk -F'"' '/^version[ ]*=/ { print $$2; exit }' pyproject.toml 2>/dev/null)
DESKTOP_DIR := desktop

# The caller's PATH from before the append below, so scripts/tools.sh can warn
# when TOOLS_BIN is not on the PATH your shell really uses. Kept across
# recursive makes (they inherit it from the environment).
ifeq ($(origin CALLER_PATH),undefined)
CALLER_PATH := $(PATH)
endif
export CALLER_PATH

# The uv installer puts uv in ~/.local/bin; append it so `make bootstrap deps`
# works in one go. Appended, so an existing uv on PATH always wins.
ifneq ($(origin HOME),undefined)
export PATH := $(PATH):$(HOME)/.local/bin
endif

# ---- Variables ------------------------------------------------------------
# Python for a NEW .venv (`make deps` when .venv does not exist yet). Matches
# CI (.github/workflows/tests.yml). Without it uv picks the newest Python that
# satisfies requires-python, which can be too new for prebuilt wheels and then
# fails compiling them. An existing .venv is never recreated.
PY_VERSION ?= 3.12

# Optional knobs (empty = the tool's default). Declared so that
# `make --warn-undefined-variables` stays quiet.
PROXY_PORT ?=
DASHBOARD_PORT ?=
AUTHORIZED ?=
WITH_DEPS ?=
REPORT ?=
TARGET ?=
COOKIE ?=
BROWSE ?=
ONLY ?=
OUTPUT ?=
CONFIDENCE ?=
SOURCE ?=
GITLAB_TOKEN ?=
LOGIN_TIMEOUT ?=
SUITE ?=
MIN_ACCURACY ?=
VERSION ?=
# ca-trust / ca-untrust: 1 = execute the recipe (default: print it only).
CONFIRM ?=
# secrets-tools: install directory (default ~/.local/bin, chosen by scripts/tools.sh).
TOOLS_BIN ?=
# desktop-dist*: arm64 | x64 | universal (macOS only). Default: the host arch.
ARCH ?=

# AUTH_URL, USERNAME and PASSWORD are deliberately NOT declared: they are only
# honoured when given on the make command line (`make proxy USERNAME=...`).
# Values that merely exist in the environment are ignored, because some
# desktops export USERNAME and a stray PASSWORD/AUTH_URL must never reach a
# login form by accident.
# $(call cmdline,VAR) -> VAR's value if VAR was set on the command line, else empty.
cmdline = $(and $(filter command line,$(origin $(1))),$($(1)))

# AWS_PROFILE can be overridden: make sso AWS_PROFILE=my-profile
# If not set, it is read from .env (AWS_PROFILE=...) or the default chain is used.
# .env is never `include`d: it is parsed by a quote/CR/comment-safe reader.
ifeq ($(origin AWS_PROFILE),undefined)
AWS_PROFILE := $(shell sh scripts/mkhelper.sh env AWS_PROFILE .env 2>/dev/null)
endif
ifneq ($(strip $(AWS_PROFILE)),)
export AWS_PROFILE
endif

##@ Getting started

help: ## Show this help (default target)
	@echo "Frieren DAST-AI $(PROJECT_VERSION) ($(HOST_OS)-$(HOST_ARCH))"
	@echo ""
	@echo "Usage: make <target> [VAR=value ...]"
	@awk 'BEGIN { FS = ":.*## " } \
		/^##@ / { printf "\n%s\n", substr($$0, 5); next } \
		/^[A-Za-z0-9_.-]+:.*## / { printf "  %-20s %s\n", $$1, $$2 }' $(firstword $(MAKEFILE_LIST))
	@echo ""
	@echo "Optional variables:"
	@echo "  PROXY_PORT=8080  DASHBOARD_PORT=8088   ports for proxy/run/desktop/kill/status/doctor"
	@echo "  AUTHORIZED=1                           skip the startup authorization prompt"
	@echo "  AUTH_URL=...  USERNAME=...  PASSWORD=...  login for proxy/validate (command line only)"
	@echo "  WITH_DEPS=1                            browsers: also install Chromium's Linux system libraries (apt)"
	@echo "  AWS_PROFILE=...                        sso: profile name (default: AWS_PROFILE in .env)"
	@echo "  PY_VERSION=3.12                        deps: Python for a new .venv (default: the CI version)"
	@echo "  CONFIRM=1                              ca-trust/ca-untrust: execute the recipe (default: print it)"
	@echo "  TOOLS_BIN=~/.local/bin                 secrets-tools: where gitleaks/trufflehog are installed"
	@echo "  ARCH=arm64|x64|universal               desktop-dist*: target arch (default $(HOST_ARCH); universal: macOS only)"
	@echo ""
	@echo "Examples:"
	@echo "  make bootstrap setup doctor            first install on a new machine"
	@echo "  make proxy AUTHORIZED=1"
	@echo "  make proxy AUTHORIZED=1 AUTH_URL=https://app.example.com/login USERNAME=admin PASSWORD=secret"
	@echo "  make desktop AUTHORIZED=1              (pre-authorized, skips the prompt)"
	@echo "  make validate REPORT=report.md TARGET=https://app.example.com BROWSE=1"
	@echo "  make validate REPORT=... TARGET=... COOKIE=\"name=val\" SOURCE=/path/to/project"
	@echo "  make bump-version VERSION=x.y.z"

bootstrap: ## Install uv if missing (Homebrew on macOS when available, else the official installer; no sudo)
	@if command -v uv >/dev/null 2>&1; then \
		echo "uv is already installed: $$(uv --version)"; \
	elif [ "$(HOST_OS)" = macos ] && command -v brew >/dev/null 2>&1; then \
		echo "uv not found. Installing it with Homebrew: brew install uv"; \
		brew install uv; \
	elif command -v curl >/dev/null 2>&1; then \
		echo "uv not found. Installing it with the official installer (to ~/.local/bin, no sudo):"; \
		echo "  curl -LsSf https://astral.sh/uv/install.sh | sh"; \
		curl -LsSf https://astral.sh/uv/install.sh | sh || exit 1; \
	elif command -v wget >/dev/null 2>&1; then \
		echo "uv not found. Installing it with the official installer (to ~/.local/bin, no sudo):"; \
		echo "  wget -qO- https://astral.sh/uv/install.sh | sh"; \
		wget -qO- https://astral.sh/uv/install.sh | sh || exit 1; \
	else \
		echo "ERROR: uv is not installed and neither curl nor wget is available."; \
		echo "Install uv yourself: https://docs.astral.sh/uv/getting-started/installation/"; \
		exit 1; \
	fi
	@command -v uv >/dev/null 2>&1 || { \
		echo "ERROR: uv is still not on PATH. Open a new shell (or add ~/.local/bin to PATH)."; exit 1; }
	@if [ "$$(command -v uv)" = "$$HOME/.local/bin/uv" ]; then \
		echo "Note: uv is in ~/.local/bin. If a new shell cannot find it, add that directory to PATH."; fi

install: deps browsers env imports hooks ## Install everything: Python deps, Chromium, .env, import check, git hooks
	@echo "Install complete. Run 'make doctor' to check the setup."

setup: install ## install + the first-run next steps
	@echo ""
	@echo "Setup complete."
	@echo ""
	@echo "Next steps:"
	@echo "  1. Edit .env: choose AI_PROVIDER and set its credentials"
	@echo "     (bedrock: AWS_PROFILE for SSO, or AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY)"
	@echo "  2. First time using SSO? Run 'make sso-configure' to set up the profile"
	@echo "  3. Run 'make sso' to authenticate (required each session)"
	@echo "  4. Run 'make doctor' to check the setup"
	@echo "  5. Run 'make proxy' to start the proxy + dashboard"
	@echo "  6. Open http://127.0.0.1:8088 in your browser"
	@echo "  7. Install the CA cert: download from http://127.0.0.1:8088/ca.crt"
	@echo "     then add it to your browser/OS trust store ('make ca-trust' prints the steps for this OS)"

deps: ## Install/refresh the Python dependencies (uv sync; a new .venv uses Python PY_VERSION, like CI)
	@command -v uv >/dev/null 2>&1 || { echo "ERROR: uv not found. Run 'make bootstrap' first."; exit 1; }
	@if [ -d .venv ]; then \
		echo "Installing Python dependencies: uv sync"; \
		uv sync; \
	else \
		echo "Creating .venv with Python $(PY_VERSION) and installing dependencies: uv sync --python $(PY_VERSION)"; \
		uv sync --python "$(PY_VERSION)"; \
	fi

browsers: ## Install Playwright Chromium (Linux: WITH_DEPS=1 also installs its system libraries, apt only)
	@if [ "$(HOST_OS)" = linux ] && [ -n "$(filter 1 yes true,$(WITH_DEPS))" ]; then \
		if command -v apt-get >/dev/null 2>&1; then \
			echo "Installing Playwright Chromium and its system libraries (apt-get; Playwright uses sudo when not root):"; \
			echo "  uv run playwright install --with-deps chromium"; \
			uv run playwright install --with-deps chromium || exit 1; \
		else \
			echo "NOTICE: WITH_DEPS=1 needs apt-get (Debian/Ubuntu). On this distribution install Chromium's"; \
			echo "  runtime libraries with your package manager (nss, nspr, atk, at-spi2, cups-libs, libdrm,"; \
			echo "  libxkbcommon, libXcomposite, libXdamage, libXrandr, mesa-libgbm/libgbm, pango, cairo, alsa-lib),"; \
			echo "  then rerun 'make doctor'. Installing the Chromium browser itself now:"; \
			echo "  uv run playwright install chromium"; \
			uv run playwright install chromium || exit 1; \
		fi; \
	else \
		if [ -n "$(WITH_DEPS)" ] && [ "$(HOST_OS)" != linux ]; then \
			echo "Note: WITH_DEPS only applies on Linux; ignoring it on $(HOST_OS)."; fi; \
		echo "Installing Playwright Chromium: uv run playwright install chromium"; \
		uv run playwright install chromium || exit 1; \
		if [ "$(HOST_OS)" = linux ]; then \
			echo "Hint: if Chromium fails to start, install its system libraries: make browsers WITH_DEPS=1"; fi; \
	fi

env: ## Create .env from .env.example if it does not exist (never overwrites)
	@if [ -f .env ]; then \
		echo ".env already exists (left unchanged)"; \
	else \
		cp .env.example .env && chmod 600 .env && \
		echo "Created .env from .env.example. Edit it to set your AI provider and credentials."; \
	fi

imports: ## Verify the key Python imports
	uv run python -c "import playwright, boto3, fastapi, dns; print('  All imports OK')"

hooks: ## Install the git secret-scan hooks (pre-commit + pre-push)
	@if git rev-parse --git-dir >/dev/null 2>&1; then \
		echo "Installing git secret-scan hooks (pre-commit + pre-push)..."; \
		uv run pre-commit install --install-hooks && \
		uv run pre-commit install --hook-type pre-push; \
	else \
		echo "Not a git checkout; skipping the git hooks."; \
	fi

doctor: ## Check the local setup (uv, Python, Chromium, node, CA, AI provider, ports); no secrets printed
	@PROXY_PORT=$(or $(PROXY_PORT),8080) DASHBOARD_PORT=$(or $(DASHBOARD_PORT),8088) sh scripts/doctor.sh

update: ## Update this checkout: git pull --ff-only, deps, browsers, hooks, desktop deps (refuses a dirty tree)
	@if [ -n "$$(git status --porcelain --untracked-files=no)" ]; then \
		echo "ERROR: you have uncommitted changes. Commit or stash them, then run 'make update' again."; \
		git status --short --untracked-files=no; \
		exit 1; \
	fi
	git pull --ff-only
	@$(MAKE) --no-print-directory deps browsers hooks
	@if [ -d "$(DESKTOP_DIR)/node_modules" ]; then \
		echo "Updating desktop dependencies (npm ci)..."; \
		cd "$(DESKTOP_DIR)" && npm ci && npm run setup-electron; \
	else \
		echo "Skipping desktop dependencies ($(DESKTOP_DIR)/node_modules not present)."; \
	fi
	@$(MAKE) --no-print-directory version
	@echo "See docs/CHANGELOG.md for what changed."

##@ AWS (bedrock provider)

sso-configure: ## Create the AWS SSO profile (first time only)
	@echo "Configuring AWS SSO profile..."
	@echo "You will be prompted for: SSO start URL, SSO region, account ID, role name."
	@echo "When asked for profile name, use the same value as AWS_PROFILE in your .env"
	aws configure sso

sso: ## AWS SSO login for AWS_PROFILE
	@if [ -z "$(AWS_PROFILE)" ]; then \
		echo "ERROR: AWS_PROFILE is not set."; \
		echo "Set it in .env (AWS_PROFILE=your-profile) or run: make sso AWS_PROFILE=your-profile"; \
		echo "First time? Run 'make sso-configure' to create the profile."; \
		exit 1; \
	fi
	aws sso login --profile "$(AWS_PROFILE)"

##@ Run

# Secrets are passed as "$$VAR" (expanded by the shell from the exported
# command-line variable), so the echoed command never shows their values.
proxy: ## Start the proxy + dashboard (alias: run)
	uv run dast-ai --debug proxy \
		$(if $(PROXY_PORT),--proxy-port $(PROXY_PORT)) \
		$(if $(DASHBOARD_PORT),--dashboard-port $(DASHBOARD_PORT)) \
		$(if $(call cmdline,AUTH_URL),--auth-url "$$AUTH_URL") \
		$(if $(call cmdline,USERNAME),--username "$$USERNAME") \
		$(if $(call cmdline,PASSWORD),--password "$$PASSWORD") \
		$(if $(AUTHORIZED),--authorized)

run: proxy ## Alias of proxy

kill: ## Stop every dast-ai proxy/dashboard process (listeners on the ports only) (alias: stop)
	PROXY_PORT=$(or $(PROXY_PORT),8080) DASHBOARD_PORT=$(or $(DASHBOARD_PORT),8088) \
		uv run python scripts/kill.py

stop: kill ## Alias of kill

status: ## Show whether the proxy and dashboard are listening on their ports
	@printf 'proxy      port %-5s %s\n' "$(or $(PROXY_PORT),8080)" \
		"$$(sh scripts/mkhelper.sh listening $(or $(PROXY_PORT),8080))"
	@printf 'dashboard  port %-5s %s\n' "$(or $(DASHBOARD_PORT),8088)" \
		"$$(sh scripts/mkhelper.sh listening $(or $(DASHBOARD_PORT),8088))"

# ---- Validate report against live target ----------------------------------
# Auth options (pick one):
#   COOKIE="name=value"                       cookie from browser DevTools
#   BROWSE=1                                  open browser for manual login
#   AUTH_URL=... USERNAME=... PASSWORD=...    headless login with credentials
#                                             (command line only, see above)
#
# Source code context (optional, improves agent accuracy):
#   SOURCE=/path/to/project                   local path
#   SOURCE=https://gitlab.com/org/repo        GitLab URL
#   GITLAB_TOKEN=glpat-...                    for private repos
#
# Examples:
#   make validate REPORT=report.md TARGET=https://app.example.com BROWSE=1
#   make validate REPORT=report.md TARGET=https://app.example.com COOKIE=".AspNetCore.Cookies=abc"
#   make validate REPORT=report.md TARGET=https://app.example.com AUTH_URL=https://app/login USERNAME=u PASSWORD=p
#   make validate REPORT=report.md TARGET=https://app.example.com BROWSE=1 SOURCE=/path/to/project
#   make validate REPORT=report.md TARGET=https://app.example.com BROWSE=1 SOURCE=https://gitlab.com/org/repo GITLAB_TOKEN=glpat-...
#   make validate REPORT=report.md TARGET=https://app.example.com COOKIE="..." ONLY="idor nosql" SOURCE=/path/to/project

validate: ## Validate a report against a live target (REPORT=... TARGET=...; AI-driven, no proxy needed)
	@if [ -z "$(REPORT)" ]; then echo "ERROR: REPORT is required. Usage: make validate REPORT=path/to/report.md TARGET=https://..."; exit 1; fi
	@if [ -z "$(TARGET)" ]; then echo "ERROR: TARGET is required. Usage: make validate REPORT=path/to/report.md TARGET=https://..."; exit 1; fi
	uv run python scripts/validate_report.py \
		--report "$(REPORT)" \
		--target "$(TARGET)" \
		$(if $(COOKIE),--cookie "$$COOKIE") \
		$(if $(BROWSE),--browse) \
		$(if $(call cmdline,AUTH_URL),--auth-url "$$AUTH_URL") \
		$(if $(call cmdline,USERNAME),--username "$$USERNAME") \
		$(if $(call cmdline,PASSWORD),--password "$$PASSWORD") \
		$(if $(ONLY),--only $(ONLY)) \
		$(if $(OUTPUT),--output "$(OUTPUT)") \
		$(if $(CONFIDENCE),--confidence $(CONFIDENCE)) \
		$(if $(SOURCE),--source "$(SOURCE)") \
		$(if $(GITLAB_TOKEN),--gitlab-token "$$GITLAB_TOKEN") \
		$(if $(LOGIN_TIMEOUT),--login-timeout $(LOGIN_TIMEOUT))

##@ Proxy CA (trust it once to intercept HTTPS)

# ca-trust / ca-untrust print the recipe for this OS and change nothing unless
# CONFIRM=1. Steps that need root are printed for you to run, never elevated by
# the script. See scripts/ca_trust.sh.
ca-path: ## Print the proxy CA file path (~/.dast-ai/ca.crt; the first 'make proxy' creates it)
	@sh scripts/ca_trust.sh path

ca-trust: ## Print how to trust the proxy CA on this OS (CONFIRM=1 runs it)
	@CONFIRM="$(CONFIRM)" sh scripts/ca_trust.sh trust

ca-untrust: ## Print how to remove exactly what ca-trust added (CONFIRM=1 runs it)
	@CONFIRM="$(CONFIRM)" sh scripts/ca_trust.sh untrust

##@ Desktop (Electron launcher, needs Node.js + npm)

# Native desktop window for the proxy + dashboard (Burp-style). The launcher
# only spawns `dast-ai proxy` and renders the dashboard; no scan logic lives
# in Electron. See desktop/README.md.
#
# First run 'make desktop-install', then 'make desktop'.
#
# On launch the app shows a graphical authorization prompt (you must attest you
# are authorized to test your targets and accept full responsibility) before the
# backend starts. Pass AUTHORIZED=1 to pre-authorize and skip that prompt, handy
# for repeated dev runs and required for automation/CI.
#
# Port overrides pass through to the backend:
#   make desktop PROXY_PORT=9090 DASHBOARD_PORT=9099

desktop-install: ## Install the Electron desktop dependencies (first run only, ~200MB)
	@command -v npm >/dev/null 2>&1 || { \
		echo "ERROR: npm not found. Install Node.js (https://nodejs.org) first."; exit 1; }
	@echo "Installing Electron desktop dependencies (~200MB, first run only)..."
	cd $(DESKTOP_DIR) && npm install
	@echo "Ensuring Electron binary is installed (handles blocked lifecycle scripts)..."
	cd $(DESKTOP_DIR) && npm run setup-electron

desktop: ## Start the native desktop app (Burp-style window)
	@command -v npm >/dev/null 2>&1 || { \
		echo "ERROR: npm not found. Install Node.js (https://nodejs.org) first."; exit 1; }
	@if [ ! -d "$(DESKTOP_DIR)/node_modules" ]; then \
		echo "Dependencies not installed. Run 'make desktop-install' first."; exit 1; fi
	@# Guarantee the Electron binary is present (idempotent, no-op if already good)
	cd $(DESKTOP_DIR) && npm run setup-electron
	cd $(DESKTOP_DIR) && \
		$(if $(PROXY_PORT),PROXY_PORT=$(PROXY_PORT)) \
		$(if $(DASHBOARD_PORT),DASHBOARD_PORT=$(DASHBOARD_PORT)) \
		$(if $(AUTHORIZED),AUTHORIZED=$(AUTHORIZED)) \
		npm start

desktop-test: ## Run the desktop launcher's e2e test (real Electron + backend)
	@if [ ! -d "$(DESKTOP_DIR)/node_modules" ]; then \
		echo "Dependencies not installed. Run 'make desktop-install' first."; exit 1; fi
	cd $(DESKTOP_DIR) && npm test

# Package a distributable. desktop-dist builds an unpacked dir for the current
# OS; the per-OS targets build installers/portables. See desktop/README.md for
# the Phase 1 caveat (packages the launcher, not a self-contained backend).
#
# ARCH=arm64|x64|universal (default: the host arch) is passed to electron-builder
# as --arm64 / --x64 / --universal, after the npm script's own arguments:
#   make desktop-dist-mac ARCH=x64  ->  electron-builder --mac --x64
# universal (one app for Apple silicon + Intel) is macOS only. Building for an
# arch or OS other than the host's is not tested.
DIST_ARCH_IN := $(strip $(or $(ARCH),$(HOST_ARCH)))
DIST_ARCH := $(if $(word 2,$(DIST_ARCH_IN)),,$(if $(filter arm64 aarch64,$(DIST_ARCH_IN)),arm64,$(if $(filter x64 x86_64 amd64,$(DIST_ARCH_IN)),x64,$(if $(filter universal,$(DIST_ARCH_IN)),universal,))))
desktop_dist_check = @if [ -z "$(DIST_ARCH)" ]; then \
		echo "ERROR: ARCH='$(DIST_ARCH_IN)' is not supported. Use ARCH=arm64, ARCH=x64 or ARCH=universal (macOS only)."; exit 1; fi; \
	if [ ! -d "$(DESKTOP_DIR)/node_modules" ]; then \
		echo "Dependencies not installed. Run 'make desktop-install' first."; exit 1; fi
desktop_not_universal = @if [ "$(DIST_ARCH)" = universal ]; then \
		echo "ERROR: ARCH=universal only exists for macOS builds (make desktop-dist-mac ARCH=universal)."; exit 1; fi

desktop-dist: ## Build an unpacked desktop app for the current OS (ARCH=...; universal: macOS host only)
	$(desktop_dist_check)
	@if [ "$(DIST_ARCH)" = universal ] && [ "$(HOST_OS)" != macos ]; then \
		echo "ERROR: ARCH=universal only exists for macOS builds; this host is $(HOST_OS)."; exit 1; fi
	@echo "electron-builder --dir --$(DIST_ARCH)  (via npm run dist)"
	cd $(DESKTOP_DIR) && npm run dist -- --$(DIST_ARCH)

desktop-dist-mac: ## Build the macOS app, dmg + zip (macOS host only; ARCH=arm64|x64|universal)
	$(desktop_dist_check)
	@if [ "$(HOST_OS)" != macos ]; then \
		echo "ERROR: the macOS build makes a dmg, which needs macOS (hdiutil). This host is $(HOST_OS)."; exit 1; fi
	@echo "electron-builder --mac --$(DIST_ARCH)  (via npm run dist:mac)"
	cd $(DESKTOP_DIR) && npm run dist:mac -- --$(DIST_ARCH)

desktop-dist-win: ## Build the Windows portable .exe, no NSIS installer (ARCH=arm64|x64; not tested off Windows)
	$(desktop_dist_check)
	$(desktop_not_universal)
	@case "$(HOST_OS)" in mingw* | msys* | cygwin* | windows*) ;; \
	*) echo "WARNING: building the Windows app on $(HOST_OS) is not tested. If electron-builder asks for"; \
	   echo "  wine (it uses wine for some Windows-only steps), install it, or build on Windows." ;; esac
	@echo "electron-builder --win portable --$(DIST_ARCH)  (via npm run dist:win)"
	cd $(DESKTOP_DIR) && npm run dist:win -- --$(DIST_ARCH)

desktop-dist-linux: ## Build the Linux AppImage (ARCH=arm64|x64; on macOS: not tested)
	$(desktop_dist_check)
	$(desktop_not_universal)
	@if [ "$(HOST_OS)" != linux ]; then \
		echo "WARNING: building the Linux AppImage on $(HOST_OS) is not tested. electron-builder downloads"; \
		echo "  its own AppImage tools (mksquashfs) for this; if that fails, build on Linux or in a Linux container."; fi
	@echo "electron-builder --linux AppImage --$(DIST_ARCH)  (via npm run dist:linux)"
	cd $(DESKTOP_DIR) && npm run dist:linux -- --$(DIST_ARCH)

##@ Quality

test: ## Run the unit tests (verbose)
	uv run pytest tests/unit/ -v

test-fast: ## Run the unit tests (quiet)
	uv run pytest tests/unit/ -q

test-integration: ## Run the integration tests (the proxy must already be running)
	@echo "Running integration tests (proxy must already be running)..."
	uv run python scripts/test_integration.py

lint: ## Lint the UI JS (needs node), ruff, and the key Python imports
	@echo "Linting UI (JS syntax + duplicate declarations)..."
	node scripts/lint_ui.js
	@echo "Linting Python (ruff: dead code, unused imports/locals, see [tool.ruff] in pyproject.toml)..."
	uv run ruff check .
	@echo "Linting Python (imports)..."
	uv run python -c "from dast.proxy.runner import ProxyRunner; from dast.proxy.api.browser_routes import make_router; from dast.proxy.api.proxy_routes import make_router; print('  Python imports OK')"

# Mirrors .github/workflows/tests.yml (ruff + unit tests) and the pre-commit job
# of .github/workflows/secret-scan.yml. The full-history gitleaks/trufflehog
# jobs are covered by `make secrets-scan`.
ci: ## Run locally what CI runs: ruff, unit tests (without the slow SPA test), pre-commit on all files
	uv run ruff check .
	uv run pytest tests/unit/ -q --ignore=tests/unit/test_spa_explorer.py
	uv run pre-commit run --all-files --hook-stage pre-commit

check: ## Verify the passive rule / payload counts and the DNS import
	@echo "Checking passive rule count..."
	uv run python -c "from dast.plugins.passive_scanner import _load_all_rules; print(len(_load_all_rules()), 'passive rules')"
	@echo "Checking payload counts..."
	uv run python -c "\
from dast.payloads.loader import _load; \
files = ['xss','sqli','ssrf','lfi','ssti','llm_injection','cmdi','xxe','jwt','nosql','prototype_pollution']; \
[print(f+':', sum(len(v) for v in _load(f+'.yaml').get('payloads',{}).values()), 'payloads') for f in files]"
	@echo "Checking DNS (dnspython)..."
	uv run python -c "import dns.resolver; print('dnspython OK')"

# Opt-in decision-quality harness for the planner + red-team validator. Calls
# the real Bedrock model (needs AWS creds, costs tokens), not part of 'make test'.
# Optional: SUITE=planner|red_team  MIN_ACCURACY=0.9 (fail if below)
evals: ## Run the LLM decision-quality evals (opt-in, real model calls cost tokens)
	uv run python -m tests.evals.run_evals \
		$(if $(SUITE),--suite $(SUITE)) \
		$(if $(MIN_ACCURACY),--min-accuracy $(MIN_ACCURACY))

# On-demand full-repo scan for secrets / internal data. Runs the same checks as
# the git hooks and CI. gitleaks and trufflehog must be on PATH: 'make
# secrets-tools' installs the pinned versions (or: brew install gitleaks trufflehog).
secrets-scan: ## Full-history gitleaks + trufflehog scan and the internal-data guard on tracked files
	@command -v gitleaks >/dev/null 2>&1 || { echo "ERROR: gitleaks not found. Install the pinned version: make secrets-tools"; exit 1; }
	@command -v trufflehog >/dev/null 2>&1 || { echo "ERROR: trufflehog not found. Install the pinned version: make secrets-tools"; exit 1; }
	@echo "Running gitleaks (full history)..."
	gitleaks detect --config .gitleaks.toml --no-banner
	@echo "Running trufflehog (verified secrets)..."
	trufflehog git file://. --only-verified --fail --no-update --exclude-detectors=lob
	@echo "Running internal-data guard on tracked files..."
	git ls-files -z | xargs -0 uv run python scripts/check_no_internal_data.py

# Pinned, sha256-verified downloads from the projects' GitHub releases (gitleaks
# = the version CI pins). Only for 'make secrets-scan': the pre-commit hooks
# manage their own gitleaks. See scripts/tools.sh.
secrets-tools: ## Install the pinned gitleaks + trufflehog into TOOLS_BIN (default ~/.local/bin; no sudo)
	@TOOLS_CALLER_PATH="$$CALLER_PATH" $(if $(TOOLS_BIN),TOOLS_BIN="$(TOOLS_BIN)") sh scripts/tools.sh install

##@ Maintenance

version: ## Show the dast-ai version, git commit, platform and tool versions
	@echo "dast-ai    $(PROJECT_VERSION)"
	@echo "git        $$(git describe --always --dirty --tags 2>/dev/null || echo 'not a git checkout')"
	@echo "platform   $(HOST_OS)-$(HOST_ARCH) ($(UNAME_S) $(UNAME_M))"
	@echo "make       $(MAKE_VERSION)"
	@echo "uv         $$(uv --version 2>/dev/null || echo 'not installed (make bootstrap)')"

# The version is duplicated in pyproject.toml, desktop/package.json, and
# docs/ARCHITECTURE.md; this bumps all 3 atomically instead of by hand, plus
# the project's own entry in uv.lock and desktop/package-lock.json.
bump-version: ## Sync a new version across pyproject.toml, package.json and docs (VERSION=x.y.z)
	@if [ -z "$(VERSION)" ]; then \
		echo "Usage: make bump-version VERSION=x.y.z"; exit 1; fi
	uv run python scripts/bump_version.py $(VERSION)

# Body of the "## [x.y.z]" section, without its heading and surrounding blank
# lines: the notes for `gh release create --notes-file`. See docs/RELEASING.md.
release-notes: ## Print a version's docs/CHANGELOG.md section, the GitHub Release notes (VERSION=x.y.z)
	@if [ -z "$(VERSION)" ]; then \
		echo "Usage: make release-notes VERSION=x.y.z" >&2; exit 1; fi
	@awk -v v='$(VERSION)' ' \
		index($$0, "## [" v "]") == 1 { found = 1; on = 1; next } \
		on && (/^## \[/ || /^\[[^]]*\]: /) { on = 0 } \
		on { buf[++n] = $$0 } \
		END { \
			if (!found) exit 3; \
			s = 1; while (s <= n && buf[s] ~ /^[ \t]*$$/) s++; \
			e = n; while (e >= s && buf[e] ~ /^[ \t]*$$/) e--; \
			for (i = s; i <= e; i++) print buf[i] \
		}' docs/CHANGELOG.md || { \
		echo "ERROR: no '## [$(VERSION)]' section in docs/CHANGELOG.md" >&2; exit 1; }

# Never touches .venv, .env, ~/.dast-ai, scan-results or node_modules, and does
# not descend into hidden directories (nested git worktrees live there).
clean: ## Remove caches and build artefacts in the repo (__pycache__, .pytest_cache, .ruff_cache, desktop/dist)
	find . -type d \( -name __pycache__ -o -name .pytest_cache -o -name .ruff_cache \) -prune -exec rm -rf {} + \
		-o \( -name '.?*' -o -name node_modules -o -name scan-results \) -prune
	rm -rf $(DESKTOP_DIR)/dist
