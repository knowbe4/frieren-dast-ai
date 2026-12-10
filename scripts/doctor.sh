#!/bin/sh
# Frieren DAST-AI environment check (`make doctor`).
#
# One line per check: OK, WARN or FAIL, and for anything not OK the command that
# fixes it. Exits non-zero only when at least one check FAILs. Never prints a
# secret (API keys, passwords, tokens are reported as "set" / "not set") and
# makes no network call to a cloud AI provider; the only network probe is a
# reachability check of a local (localhost) OpenAI-compatible server.
#
# Ports come from PROXY_PORT / DASHBOARD_PORT (defaults 8080 / 8088).

set -u

cd "$(dirname "$0")/.." || exit 2

HELPER=scripts/mkhelper.sh
PROXY_PORT=${PROXY_PORT:-8080}
DASHBOARD_PORT=${DASHBOARD_PORT:-8088}

fails=0
warns=0

ok() { printf '  OK    %-15s %s\n' "$1" "$2"; }
warn() {
    warns=$((warns + 1))
    if [ -n "${3:-}" ]; then
        printf '  WARN  %-15s %s  -> %s\n' "$1" "$2" "$3"
    else
        printf '  WARN  %-15s %s\n' "$1" "$2"
    fi
}
fail() {
    fails=$((fails + 1))
    printf '  FAIL  %-15s %s  -> %s\n' "$1" "$2" "$3"
}
have() { command -v "$1" >/dev/null 2>&1; }

# Value of a setting the way the app sees it: the process environment wins over
# .env (pydantic-settings order). Only for fixed, known key names.
cfg() {
    eval "_set=\${$1+x}"
    if [ -n "$_set" ]; then
        eval "printf '%s' \"\${$1}\""
    else
        sh "$HELPER" env "$1" .env
    fi
}
# Whether a setting is non-empty (prints nothing, safe for secrets).
is_set() { [ -n "$(cfg "$1")" ]; }

# version_ge HAVE MIN  (dotted numeric versions)
version_ge() {
    awk -v a="$1" -v b="$2" 'BEGIN {
        na = split(a, x, "."); nb = split(b, y, ".")
        n = na > nb ? na : nb
        for (i = 1; i <= n; i++) {
            if ((x[i] + 0) > (y[i] + 0)) exit 0
            if ((x[i] + 0) < (y[i] + 0)) exit 1
        }
        exit 0
    }'
}

url_host() {
    # scheme://[user@]host[:port]/path -> host (IPv6 brackets removed)
    printf '%s' "$1" | awk '{
        u = $0
        sub(/^[A-Za-z][A-Za-z0-9+.-]*:\/\//, "", u)
        sub(/\/.*$/, "", u)
        sub(/^.*@/, "", u)
        if (substr(u, 1, 1) == "[") { sub(/^\[/, "", u); sub(/\].*$/, "", u) }
        else sub(/:[0-9]*$/, "", u)
        print tolower(u)
    }'
}

# ---- platform ------------------------------------------------------------
uname_s=$(uname -s 2>/dev/null || echo unknown)
uname_m=$(uname -m 2>/dev/null || echo unknown)
case $uname_s in
    Darwin) host_os=macos ;;
    Linux) host_os=linux ;;
    *) host_os=$(printf '%s' "$uname_s" | tr '[:upper:]' '[:lower:]') ;;
esac
case $uname_m in
    arm64 | aarch64) host_arch=arm64 ;;
    x86_64 | amd64) host_arch=x64 ;;
    *) host_arch=$uname_m ;;
esac

echo "Frieren DAST-AI doctor ($host_os-$host_arch)"

case $host_os in
    macos | linux) ok platform "$host_os-$host_arch ($uname_s $uname_m)" ;;
    *) warn platform "$uname_s $uname_m is not a supported platform (macOS and Linux are)" ;;
esac
if [ "$host_os" = macos ] && [ "$host_arch" = x64 ] &&
    [ "$(sysctl -n sysctl.proc_translated 2>/dev/null)" = 1 ]; then
    warn platform "this shell runs under Rosetta (x86_64 on Apple silicon)" \
        "use a native arm64 terminal so uv and Chromium install arm64 builds"
fi

# ---- uv ------------------------------------------------------------------
if have uv; then
    ok uv "$(uv --version 2>/dev/null)"
else
    fail uv "not found on PATH" "make bootstrap"
fi

# ---- python --------------------------------------------------------------
spec=$(sed -n 's/^requires-python[ ]*=[ ]*"\(.*\)"/\1/p' pyproject.toml | head -n 1)
case $spec in
    '>='[0-9]*) py_min=${spec#>=} ;;
    *) py_min= ;;
esac
venv_py=.venv/bin/python
if [ -x "$venv_py" ]; then
    py_ver=$("$venv_py" -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])' 2>/dev/null)
    if [ -z "$py_ver" ]; then
        fail python ".venv/bin/python does not run" "make deps"
    elif [ -z "$py_min" ]; then
        warn python "$py_ver (cannot parse requires-python '$spec' in pyproject.toml)"
    elif version_ge "$py_ver" "$py_min"; then
        ok python "$py_ver in .venv (requires $spec)"
    else
        fail python "$py_ver in .venv, but pyproject.toml requires $spec" "uv python install $py_min && make deps"
    fi
elif have uv && [ -n "$py_min" ] && found=$(uv python find "$spec" 2>/dev/null) && [ -n "$found" ]; then
    ok python "a Python $spec is available to uv (no .venv yet)"
elif have uv; then
    warn python "no .venv and no Python $spec found by uv (make deps downloads one)" "make deps"
else
    fail python "no .venv and no uv to create it" "make bootstrap && make deps"
fi

# ---- python dependencies ------------------------------------------------
if [ -x .venv/bin/dast-ai ]; then
    ok deps ".venv is installed (dast-ai entry point present)"
else
    fail deps ".venv missing or incomplete" "make deps"
fi

# ---- playwright chromium -------------------------------------------------
if [ -x "$venv_py" ]; then
    chromium=$("$venv_py" - 2>/dev/null <<'EOF'
import os
try:
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        path = p.chromium.executable_path
    print("yes" if path and os.path.exists(path) else "no")
except Exception:
    print("error")
EOF
)
    case $chromium in
        yes) ok chromium "Playwright Chromium is installed" ;;
        no)
            if [ "$host_os" = linux ]; then
                fail chromium "Playwright Chromium is not installed" "make browsers WITH_DEPS=1"
            else
                fail chromium "Playwright Chromium is not installed" "make browsers"
            fi
            ;;
        *) fail chromium "cannot query Playwright from .venv" "make deps && make browsers" ;;
    esac
else
    fail chromium "cannot check without .venv" "make deps && make browsers"
fi

# ---- node / npm (desktop app + make lint) --------------------------------
if have node && have npm; then
    ok node "node $(node --version 2>/dev/null), npm $(npm --version 2>/dev/null)"
else
    if [ "$host_os" = macos ]; then node_fix="brew install node"; else node_fix="install Node.js and npm with your package manager"; fi
    warn node "node/npm not found (only needed for 'make desktop*' and 'make lint')" "$node_fix"
fi

# ---- git hooks -----------------------------------------------------------
if git rev-parse --git-dir >/dev/null 2>&1; then
    hooks_dir=$(git rev-parse --git-path hooks 2>/dev/null)
    if [ -f "$hooks_dir/pre-commit" ] && [ -f "$hooks_dir/pre-push" ]; then
        ok hooks "pre-commit and pre-push secret-scan hooks installed"
    else
        warn hooks "secret-scan git hooks not installed" "make hooks"
    fi
fi

# ---- secret scanners (make secrets-scan) ---------------------------------
# WARN only: they are needed for 'make secrets-scan', not to run Frieren.
tools_out=$(sh scripts/tools.sh check 2>/dev/null)
while read -r t_name t_state t_detail; do
    [ -n "$t_name" ] || continue
    case $t_state in
        ok) ok "$t_name" "$t_detail" ;;
        missing) warn "$t_name" "not found, $t_detail (only 'make secrets-scan' needs it)" "make secrets-tools" ;;
        drift) warn "$t_name" "$t_detail (version drift)" "make secrets-tools" ;;
        *) warn "$t_name" "$t_detail" "make secrets-tools" ;;
    esac
done <<EOF
$tools_out
EOF

# ---- .env ----------------------------------------------------------------
if [ -f .env ]; then
    ok .env "present"
else
    warn .env "missing (built-in defaults apply)" "make env"
fi

# ---- proxy CA ------------------------------------------------------------
ca="${HOME:-}/.dast-ai/ca.crt"
if [ -f "$ca" ]; then
    ok "proxy CA" "$ca (trust it once to intercept HTTPS: make ca-trust, or dashboard Settings > Scope & Rules > Setup)"
else
    warn "proxy CA" "not created yet; the first 'make proxy' writes ~/.dast-ai/ca.crt" \
        "make proxy, then install the CA from dashboard Settings > Scope & Rules > Setup"
fi

# ---- AI provider ---------------------------------------------------------
# Mirrors dast/config.py: AI_API_KEY / AI_BASE_URL fill the configured
# provider's own key / URL when that variable is unset or empty (anthropic,
# openai, glm: both; gateway: URL only; ollama: its local server; bedrock:
# ignored).

# key_check PROVIDER_VAR: OK when PROVIDER_VAR or AI_API_KEY is set, else FAIL.
key_check() {
    if is_set "$1"; then
        ok "ai creds" "$1 set"
    elif is_set AI_API_KEY; then
        ok "ai creds" "AI_API_KEY set (used because $1 is not set)"
    else
        fail "ai creds" "$1 not set (nor AI_API_KEY)" "set $1 in .env"
    fi
}

# local_probe BASE_URL: reachability of a local OpenAI-compatible server. Only
# loopback hosts are probed; anything else is reported as not probed.
local_probe() {
    lp_host=$(url_host "$1")
    case $lp_host in
        localhost | 127.* | ::1 | 0.0.0.0)
            if have curl; then
                if curl -s -o /dev/null -m 3 "${1%/}/models" 2>/dev/null; then
                    ok "ai server" "local OpenAI-compatible server reachable at $lp_host"
                else
                    warn "ai server" "no answer from the local server at $1" \
                        "start your local model server (see docs/AI.md)"
                fi
            else
                warn "ai server" "curl not found, local server reachability not checked"
            fi
            ;;
        *) ok "ai server" "remote endpoint $lp_host (not probed)" ;;
    esac
}

provider=$(cfg AI_PROVIDER | tr '[:upper:]' '[:lower:]' | tr -d ' \t')
[ -n "$provider" ] || provider=bedrock
case $provider in
    bedrock)
        ok "ai provider" "bedrock"
        if is_set AI_API_KEY || is_set AI_BASE_URL; then
            warn "ai generic" "AI_API_KEY / AI_BASE_URL are set but bedrock ignores them" \
                "remove them, or set AI_PROVIDER to the provider they belong to"
        fi
        if is_set AWS_ACCESS_KEY_ID && is_set AWS_SECRET_ACCESS_KEY; then
            ok "ai creds" "static AWS keys set (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY)"
        elif is_set AWS_PROFILE && [ "$(cfg AWS_PROFILE)" != your-sso-profile-name ]; then
            ok "ai creds" "AWS_PROFILE set (an expired SSO session needs: make sso)"
            have aws || warn "aws cli" "not found ('make sso' needs it)" "install the AWS CLI v2"
        elif is_set AWS_PROFILE; then
            warn "ai creds" "AWS_PROFILE is still the .env.example placeholder" \
                "set AWS_PROFILE in .env, then make sso-configure && make sso"
        else
            warn "ai creds" "no AWS_PROFILE or static keys: using the default AWS credential chain" \
                "set AWS_PROFILE in .env, then make sso"
        fi
        model=$(cfg AI_MODEL_ID)
        [ -n "$model" ] || model=$(cfg ANTHROPIC_DEFAULT_SONNET_MODEL)
        case $model in
            '' | *YOUR_* | *123456789012*)
                warn "ai model" "Bedrock model ARN is still a placeholder" \
                    "set ANTHROPIC_DEFAULT_{SONNET,HAIKU,OPUS}_MODEL (or AI_MODEL_ID) in .env" ;;
            *) ok "ai model" "model configured" ;;
        esac
        ;;
    anthropic)
        ok "ai provider" "anthropic"
        key_check ANTHROPIC_API_KEY
        ;;
    openai)
        ok "ai provider" "openai"
        base=$(cfg OPENAI_BASE_URL)
        [ -n "$base" ] || base=$(cfg AI_BASE_URL)
        [ -n "$base" ] || base=https://api.openai.com/v1
        host=$(url_host "$base")
        case $host in
            api.openai.com | *.openai.com | z.ai | *.z.ai | bigmodel.cn | *.bigmodel.cn)
                key_check OPENAI_API_KEY
                ;;
            localhost | 127.* | ::1 | 0.0.0.0)
                ok "ai creds" "local server, API key optional"
                local_probe "$base"
                ;;
            *) ok "ai creds" "self-hosted OpenAI-compatible endpoint, API key optional (not probed)" ;;
        esac
        ;;
    ollama)
        # The openai provider pointed at a local server; OPENAI_API_KEY is never sent.
        base=$(cfg OPENAI_BASE_URL)
        [ -n "$base" ] || base=$(cfg AI_BASE_URL)
        [ -n "$base" ] || base=http://localhost:11434/v1
        ok "ai provider" "ollama (OpenAI-compatible local server)"
        if is_set AI_API_KEY; then
            ok "ai creds" "AI_API_KEY set (sent to the local server)"
        else
            ok "ai creds" "no key needed"
        fi
        local_probe "$base"
        ;;
    glm)
        ok "ai provider" "glm"
        key_check GLM_API_KEY
        ;;
    gateway)
        ok "ai provider" "gateway"
        if is_set GATEWAY_BASE_URL; then
            ok "ai endpoint" "GATEWAY_BASE_URL set"
        elif is_set AI_BASE_URL; then
            ok "ai endpoint" "AI_BASE_URL set (used because GATEWAY_BASE_URL is not set)"
        else
            warn "ai endpoint" "GATEWAY_BASE_URL not set (falls back to the URL in the CLI session)" \
                "set GATEWAY_BASE_URL in .env"
        fi
        # GATEWAY_JWT and GATEWAY_KEYCHAIN_SERVICE are read from the process
        # environment; dast/config.py copies them there from .env when unset.
        if is_set GATEWAY_JWT; then
            ok "ai creds" "GATEWAY_JWT set"
        elif [ "$host_os" = macos ] && have security; then
            service=$(cfg GATEWAY_KEYCHAIN_SERVICE)
            [ -n "$service" ] || service="Claude Code-credentials"
            if security find-generic-password -s "$service" >/dev/null 2>&1; then
                ok "ai creds" "Claude Code CLI session found in the Keychain"
            else
                fail "ai creds" "no Claude Code CLI session in the Keychain" "run 'claude' and '/login'"
            fi
        else
            fail "ai creds" "no GATEWAY_JWT (no Keychain on $host_os)" \
                "set GATEWAY_JWT in .env or export it before 'make proxy'"
        fi
        ;;
    *)
        fail "ai provider" "unknown AI_PROVIDER '$provider'" \
            "set AI_PROVIDER in .env to one of: bedrock, anthropic, openai, glm, gateway, ollama"
        ;;
esac

# ---- ports ---------------------------------------------------------------
for spec in "proxy:$PROXY_PORT:PROXY_PORT" "dashboard:$DASHBOARD_PORT:DASHBOARD_PORT"; do
    name=${spec%%:*}
    rest=${spec#*:}
    port=${rest%%:*}
    var=${rest#*:}
    state=$(sh "$HELPER" listening "$port")
    rc=$?
    case $rc in
        1) ok "$name port" "$port is free" ;;
        0) warn "$name port" "$port is in use: $state (the proxy would fall back to the next free port)" \
            "make stop (if it is dast-ai), or another port: make proxy $var=<port>" ;;
        *) warn "$name port" "$port: $state" ;;
    esac
done

echo ""
if [ "$fails" -gt 0 ]; then
    echo "doctor: $fails FAIL, $warns WARN"
    exit 1
fi
echo "doctor: no failures ($warns WARN)"
exit 0
