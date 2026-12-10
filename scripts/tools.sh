#!/bin/sh
# Pinned installer for the secret scanners `make secrets-scan` runs (gitleaks
# and trufflehog). Used by `make secrets-tools` and `make doctor`.
#
#   sh scripts/tools.sh install [TOOL ...]   install the pinned TOOL(s) (default:
#                                            gitleaks trufflehog) into TOOLS_BIN
#                                            (default ~/.local/bin, created if missing)
#   sh scripts/tools.sh check                one line per tool, no network:
#                                            "<tool> ok|drift|missing|unknown <detail>"
#
# The pre-commit hooks manage their own gitleaks (pre-commit builds the `rev:`
# pinned in .pre-commit-config.yaml), so this is for `make secrets-scan`. The
# trufflehog pre-push hook is `language: system` and runs whatever trufflehog
# is on PATH, so a trufflehog installed here also serves that hook once
# TOOLS_BIN is on your PATH.
#
# Each release archive is downloaded to a temporary directory and its sha256 is
# checked against the value hard-coded below BEFORE anything is extracted. A
# mismatch fails loudly and installs nothing. Only the binary is extracted; it
# is installed with mode 0755 through a temporary file and a rename, so a failed
# run never leaves a half-written binary behind. The temporary files are
# removed on every exit path.
#
# The checksums are the ones the projects publish with each release
# (gitleaks_<v>_checksums.txt / trufflehog_<v>_checksums.txt on GitHub). The
# gitleaks linux_x64 value is also the one .github/workflows/secret-scan.yml
# pins. When bumping a version, update every hash for that tool.

set -u

GITLEAKS_VERSION=8.18.4 # keep in sync with .github/workflows/secret-scan.yml and .pre-commit-config.yaml
TRUFFLEHOG_VERSION=3.100.1

# pinned_sha256 TOOL OS ARCH   (OS: darwin|linux, ARCH: arm64|x64)
pinned_sha256() {
    case $1-$2-$3 in
        gitleaks-darwin-arm64) echo a480d8593acd8215b22402cf0f3f88b01dcd3610c63b5391db640f7767e62104 ;;
        gitleaks-darwin-x64) echo 1a69e5666b13cd374889cbcb1939ed1573b63b551251283d5d2329a53cf58e2f ;;
        gitleaks-linux-arm64) echo bf5f7f466ebfade1296c8bd32cf7d3f592c2aa78836aa9980ffbe2cadca7a861 ;;
        gitleaks-linux-x64) echo ba6dbb656933921c775ee5a2d1c13a91046e7952e9d919f9bac4cec61d628e7d ;;
        trufflehog-darwin-arm64) echo baf7600403c029adcaabbc7efd262c5e26b7c654fb88d7334eb56682aaa2f000 ;;
        trufflehog-darwin-x64) echo 928cb350c72861077e1e05cca1570513418c54ad22a4fd61141f9fc97634c62f ;;
        trufflehog-linux-arm64) echo 017b4f2124199c164579caff85c07839be1c79f6e5908b0f1dd3bccc775c6452 ;;
        trufflehog-linux-x64) echo b2460688116f29ce33f1afe16d14fef3fa3db928e74ba55a6c9fed392c60ad69 ;;
        *) return 1 ;;
    esac
}

pinned_version() {
    case $1 in
        gitleaks) echo "$GITLEAKS_VERSION" ;;
        trufflehog) echo "$TRUFFLEHOG_VERSION" ;;
        *) return 1 ;;
    esac
}

# Release asset name and URL. The two projects name the x86_64 build
# differently: gitleaks uses "x64", trufflehog uses "amd64"; both use "darwin".
asset_name() { # TOOL OS ARCH
    v=$(pinned_version "$1")
    case $1 in
        gitleaks) echo "gitleaks_${v}_$2_$3.tar.gz" ;;
        trufflehog)
            a=$3
            [ "$a" = x64 ] && a=amd64
            echo "trufflehog_${v}_$2_${a}.tar.gz"
            ;;
    esac
}

asset_url() { # TOOL ASSET
    v=$(pinned_version "$1")
    case $1 in
        gitleaks) echo "https://github.com/gitleaks/gitleaks/releases/download/v${v}/$2" ;;
        trufflehog) echo "https://github.com/trufflesecurity/trufflehog/releases/download/v${v}/$2" ;;
    esac
}

have() { command -v "$1" >/dev/null 2>&1; }
die() {
    echo "ERROR: $*" >&2
    exit 1
}

# Installed version of the binary at PATH, as x.y.z (empty if it cannot tell).
tool_version() { # PATH TOOL
    case $2 in
        gitleaks) out=$("$1" version 2>&1) ;;
        trufflehog) out=$("$1" --no-update --version 2>&1) ;;
        *) out= ;;
    esac
    printf '%s\n' "$out" | awk '{
        for (i = 1; i <= NF; i++) {
            v = $i; sub(/^v/, "", v)
            if (v ~ /^[0-9]+\.[0-9]+\.[0-9]+$/) { print v; exit }
        }
    }'
}

sha256_of() {
    if have sha256sum; then
        sha256sum "$1" | awk '{ print $1 }'
    elif have shasum; then
        shasum -a 256 "$1" | awk '{ print $1 }'
    elif have openssl; then
        openssl dgst -sha256 "$1" | awk '{ print $NF }'
    else
        return 1
    fi
}

download() { # URL OUT
    if have curl; then
        curl -fsSL --proto '=https' --retry 2 -o "$2" "$1"
    elif have wget; then
        wget -q -O "$2" "$1"
    else
        echo "ERROR: neither curl nor wget is available to download $1" >&2
        return 1
    fi
}

host_platform() {
    case $(uname -s 2>/dev/null) in
        Darwin) os=darwin ;;
        Linux) os=linux ;;
        *) os= ;;
    esac
    case $(uname -m 2>/dev/null) in
        arm64 | aarch64) arch=arm64 ;;
        x86_64 | amd64) arch=x64 ;;
        *) arch= ;;
    esac
}

# Where the caller's shell finds TOOL (the Makefile appends ~/.local/bin to
# PATH for its recipes; TOOLS_CALLER_PATH is the PATH from before that).
caller_which() {
    _p=${TOOLS_CALLER_PATH:-$PATH}
    _ifs=$IFS
    IFS=:
    set -f
    for _d in $_p; do
        [ -n "$_d" ] || _d=.
        if [ -f "$_d/$1" ] && [ -x "$_d/$1" ]; then
            set +f
            IFS=$_ifs
            printf '%s\n' "$_d/$1"
            return 0
        fi
    done
    set +f
    IFS=$_ifs
}

tmp=
partial=
cleanup() {
    [ -n "$partial" ] && rm -f "$partial"
    [ -n "$tmp" ] && rm -rf "$tmp"
    partial=
    tmp=
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

install_tool() {
    tool=$1
    pin=$(pinned_version "$tool") || die "unknown tool '$tool' (known: gitleaks trufflehog)"
    dest=$TOOLS_BIN/$tool

    if [ -x "$dest" ] && [ "$(tool_version "$dest" "$tool")" = "$pin" ]; then
        echo "$tool $pin is already installed at $dest (nothing to do)"
        return 0
    fi
    found=$(command -v "$tool" 2>/dev/null || true)
    if [ -n "$found" ] && [ "$found" != "$dest" ] && [ "$(tool_version "$found" "$tool")" = "$pin" ]; then
        echo "$tool $pin is already on PATH at $found (nothing to do)"
        return 0
    fi

    sha=$(pinned_sha256 "$tool" "$os" "$arch") ||
        die "no pinned $tool build for $os-$arch"
    asset=$(asset_name "$tool" "$os" "$arch")
    url=$(asset_url "$tool" "$asset")

    tmp=$(mktemp -d "${TMPDIR:-/tmp}/frieren-tools.XXXXXX" 2>/dev/null) || tmp=$(mktemp -d) ||
        die "cannot create a temporary directory"
    archive=$tmp/$asset

    echo "Downloading $tool $pin ($os-$arch): $url"
    download "$url" "$archive" || die "download failed: $url"

    got=$(sha256_of "$archive") || die "no sha256 tool found (need sha256sum, shasum or openssl)"
    got=$(printf '%s' "$got" | tr '[:upper:]' '[:lower:]')
    if [ "$got" != "$sha" ]; then
        echo "ERROR: sha256 MISMATCH for $asset" >&2
        echo "  expected $sha" >&2
        echo "  got      $got" >&2
        echo "  Nothing was installed. Do not use this download." >&2
        exit 1
    fi
    echo "  sha256 OK ($sha)"

    member=$(tar -tzf "$archive" 2>/dev/null | awk -v t="$tool" '$0 == t || $0 == "./" t { print; exit }')
    [ -n "$member" ] || die "$asset does not contain a '$tool' binary"
    mkdir "$tmp/x" || die "cannot create $tmp/x"
    tar -xzf "$archive" -C "$tmp/x" "$member" || die "cannot extract $tool from $asset"
    bin=$tmp/x/$member
    if [ ! -f "$bin" ] || [ -L "$bin" ]; then
        die "$asset: '$member' is not a regular file"
    fi

    mkdir -p "$TOOLS_BIN" || die "cannot create $TOOLS_BIN"
    partial=$TOOLS_BIN/.$tool.partial.$$
    cp "$bin" "$partial" || die "cannot write to $TOOLS_BIN"
    chmod 0755 "$partial" || die "cannot chmod $partial"
    ver=$(tool_version "$partial" "$tool")
    [ "$ver" = "$pin" ] || die "the downloaded $tool reports version '${ver:-?}', expected $pin; not installed"
    mv -f "$partial" "$dest" || die "cannot install $dest"
    partial=
    echo "Installed $tool $pin -> $dest"
    cleanup

    seen=$(caller_which "$tool")
    if [ -n "$seen" ] && [ "$seen" != "$dest" ]; then
        echo "WARNING: your PATH finds $tool at $seen ($(tool_version "$seen" "$tool")) before $dest." >&2
    fi
}

check_tools() {
    for tool in gitleaks trufflehog; do
        pin=$(pinned_version "$tool")
        found=$(command -v "$tool" 2>/dev/null || true)
        if [ -z "$found" ]; then
            echo "$tool missing pinned $pin"
            continue
        fi
        ver=$(tool_version "$found" "$tool")
        if [ -z "$ver" ]; then
            echo "$tool unknown cannot read the version of $found (pinned $pin)"
        elif [ "$ver" = "$pin" ]; then
            echo "$tool ok $ver ($found)"
        else
            echo "$tool drift $ver at $found, pinned $pin"
        fi
    done
}

cmd=${1:-}
[ $# -gt 0 ] && shift
case $cmd in
    install)
        TOOLS_BIN=${TOOLS_BIN:-}
        [ -n "$TOOLS_BIN" ] || TOOLS_BIN=${HOME:?HOME is not set}/.local/bin
        host_platform
        if [ -z "$os" ] || [ -z "$arch" ]; then
            die "unsupported platform $(uname -s 2>/dev/null) $(uname -m 2>/dev/null) (pinned builds: macOS/Linux, arm64/x64)"
        fi
        [ $# -gt 0 ] || set -- gitleaks trufflehog
        for t in "$@"; do
            install_tool "$t"
        done
        case ":${TOOLS_CALLER_PATH:-$PATH}:" in
            *":$TOOLS_BIN:"* | *":$TOOLS_BIN/:"*) ;;
            *)
                echo "WARNING: $TOOLS_BIN is not on your PATH. Add it so 'make secrets-scan' and the" >&2
                echo "  trufflehog pre-push hook find the tools: export PATH=\"$TOOLS_BIN:\$PATH\"" >&2
                ;;
        esac
        ;;
    check) check_tools ;;
    *)
        echo "usage: $0 {install [gitleaks|trufflehog ...] | check}" >&2
        exit 2
        ;;
esac
