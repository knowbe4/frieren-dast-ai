#!/bin/sh
# Trust / untrust the Frieren proxy CA in this machine's trust store
# (`make ca-path`, `make ca-trust`, `make ca-untrust`).
#
#   sh scripts/ca_trust.sh path      print the CA file path
#   sh scripts/ca_trust.sh trust     print the trust recipe for this OS
#   sh scripts/ca_trust.sh untrust   print the untrust recipe for this OS
#
# trust/untrust only PRINT the commands by default. With CONFIRM=1 they run
# them. A step that needs root is never elevated by this script: when it is not
# running as root it prints the commands for you to run yourself and stops
# before changing anything.
#
# The CA is the one the proxy writes on first start (dast/proxy/cert_authority.py:
# ~/.dast-ai/ca.crt). Nothing is done unless that file exists and holds exactly
# one PEM certificate and no private key. Trust installs it under one fixed
# name (frieren-dast-ai-ca.crt) and untrust removes exactly that file (Linux) or
# that certificate (macOS keychain), nothing else.
#
#   macOS          login keychain: security add-trusted-cert / remove-trusted-cert
#                  (no root; macOS asks for your login password)
#   Debian/Ubuntu  /usr/local/share/ca-certificates + update-ca-certificates
#   Alpine         same as Debian (needs the ca-certificates package)
#   Fedora/RHEL    /etc/pki/ca-trust/source/anchors + update-ca-trust extract
#   Arch           /etc/ca-certificates/trust-source/anchors + update-ca-trust
#
# The distribution comes from ID / ID_LIKE in /etc/os-release (parsed, never
# sourced).

set -u

CA=${HOME:-}/.dast-ai/ca.crt
NAME=frieren-dast-ai-ca
NSS_NICK="Frieren DAST-AI CA"
CONFIRM=${CONFIRM:-}

have() { command -v "$1" >/dev/null 2>&1; }
die() {
    echo "ERROR: $*" >&2
    exit 1
}

# Quote a word for display/eval only when it needs it.
q() {
    case $1 in
        '' | *[!A-Za-z0-9_./:@%+=,-]*) printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")" ;;
        *) printf '%s' "$1" ;;
    esac
}

is_root() { [ "$(id -u 2>/dev/null)" = 0 ]; }

# Whether two files have the same content (cmp is missing from some minimal
# images; cksum is POSIX and enough to tell "same CA" from "an older CA").
same_file() {
    if have cmp; then
        cmp -s "$1" "$2"
    else
        [ "$(cksum <"$1")" = "$(cksum <"$2")" ]
    fi
}

check_ca() {
    if [ ! -e "$CA" ]; then
        echo "ERROR: no proxy CA at $CA" >&2
        echo "  Start the proxy once to create it: make proxy (it writes ~/.dast-ai/ca.crt)." >&2
        if is_root; then
            echo "  You are root, so ~ is $HOME. Run this as your normal user instead; it prints" >&2
            echo "  the commands that need root for you to run." >&2
        fi
        exit 1
    fi
    if [ ! -f "$CA" ] || [ ! -r "$CA" ]; then
        die "$CA is not a readable file"
    fi
    n=$(grep -c -e '-----BEGIN CERTIFICATE-----' "$CA" 2>/dev/null)
    [ "${n:-0}" = 1 ] || die "$CA is not a single PEM certificate (found ${n:-0} certificate blocks); refusing"
    if grep -q -e 'PRIVATE KEY' "$CA"; then
        die "$CA contains a private key; refusing to copy it into a trust store"
    fi
    if have openssl; then
        openssl x509 -in "$CA" -noout 2>/dev/null || die "$CA is not a valid X.509 certificate; refusing"
    fi
}

# ID and ID_LIKE from /etc/os-release, lowercased, quotes removed.
os_release_field() {
    [ -r /etc/os-release ] || return 0
    awk -v k="$1" -F= '$1 == k {
        v = substr($0, length(k) + 2)
        gsub(/^["\047]|["\047]$/, "", v)
        print tolower(v); exit
    }' /etc/os-release
}

detect() {
    case $(uname -s 2>/dev/null) in
        Darwin) family=macos; distro=macOS ;;
        Linux)
            id=$(os_release_field ID)
            like=$(os_release_field ID_LIKE)
            distro="${id:-unknown}${like:+ (like $like)}"
            family=
            for w in $id $like; do
                case $w in
                    debian | ubuntu) family=debian ;;
                    alpine) family=alpine ;;
                    fedora | rhel | centos) family=fedora ;;
                    arch) family=arch ;;
                esac
                [ -n "$family" ] && break
            done
            [ -n "$family" ] || family=linux-unknown
            ;;
        *) family=other; distro=$(uname -s 2>/dev/null) ;;
    esac
}

# Steps: one per line, "<who> <command>". who = root | user | user-tolerant
# (a user step whose failure is reported but does not stop the rest).
STEPS=
step() {
    STEPS="$STEPS$1 $2
"
}
needs_root=
plan_has_root() {
    needs_root=
    case $STEPS in
        root\ * | *"
root "*) needs_root=1 ;;
    esac
}

print_steps() {
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        who=${line%% *}
        cmd=${line#* }
        if [ "$who" = root ] && ! is_root; then
            echo "  sudo $cmd"
        else
            echo "  $cmd"
        fi
    done <<EOF
$STEPS
EOF
}

run_steps() {
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        who=${line%% *}
        cmd=${line#* }
        echo "+ $cmd"
        if ! eval "$cmd" </dev/null; then
            if [ "$who" = user-tolerant ]; then
                echo "  (that step failed; continuing)"
            else
                die "step failed: $cmd"
            fi
        fi
    done <<EOF
$STEPS
EOF
}

linux_paths() {
    case $family in
        debian | alpine)
            dest_dir=/usr/local/share/ca-certificates
            update="update-ca-certificates"
            update_tool="update-ca-certificates"
            bundle=/etc/ssl/certs/ca-certificates.crt
            ;;
        fedora)
            dest_dir=/etc/pki/ca-trust/source/anchors
            update="update-ca-trust extract"
            update_tool="update-ca-trust"
            # Recent Fedora no longer ships the legacy /etc/pki/tls/certs/ca-bundle.crt.
            bundle=/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem
            ;;
        arch)
            dest_dir=/etc/ca-certificates/trust-source/anchors
            update="update-ca-trust"
            update_tool="update-ca-trust"
            bundle=/etc/ssl/certs/ca-certificates.crt
            ;;
    esac
    dest=$dest_dir/$NAME.crt
    case $family in
        debian) pkg_hint="apt-get install ca-certificates" ;;
        alpine) pkg_hint="apk add ca-certificates" ;;
        fedora) pkg_hint="dnf install ca-certificates" ;;
        arch) pkg_hint="pacman -S ca-certificates-utils" ;;
    esac
}

macos_paths() {
    kc=$HOME/Library/Keychains/login.keychain-db
    [ -e "$kc" ] || kc=$HOME/Library/Keychains/login.keychain
    syskc=/Library/Keychains/System.keychain
    sha1=
    if have openssl; then
        sha1=$(openssl x509 -in "$CA" -noout -fingerprint -sha1 2>/dev/null | sed 's/.*=//; s/://g')
    fi
}

tools_note() {
    echo "Node, Python (requests/httpx), curl, git, pip and the AWS CLI read their own CA settings."
    if [ "$1" = trust ]; then
        echo "For a shell whose tools must trust the proxy (this also routes them through it):"
        echo "  eval \"\$(uv run dast-ai proxy-env)\"     (see: uv run dast-ai proxy-env --help)"
    else
        echo "If you used 'eval \"\$(uv run dast-ai proxy-env)\"', open a new shell to drop those variables."
    fi
}

nss_note() {
    echo "Chrome/Chromium on Linux read the per-user NSS database, not the system store"
    echo "(certutil comes with libnss3-tools / nss-tools). Run as your user, not root:"
    if [ "$1" = trust ]; then
        echo "  certutil -d sql:\"\$HOME/.pki/nssdb\" -A -t C,, -n $(q "$NSS_NICK") -i $(q "$CA")"
        echo "Firefox keeps its own store per profile: Settings > Privacy & Security > Certificates >"
        echo "  View Certificates > Authorities > Import (or certutil -d sql:<profile dir> as above)."
    else
        echo "  certutil -d sql:\"\$HOME/.pki/nssdb\" -D -n $(q "$NSS_NICK")"
        echo "Firefox: remove \"$NSS_NICK\" in Settings > Privacy & Security > Certificates > Authorities."
    fi
}

do_path() {
    echo "$CA"
    if [ ! -e "$CA" ]; then
        echo "The CA does not exist yet. Start the proxy once (make proxy) and it writes this file." >&2
        exit 1
    fi
    if ! grep -q -e '-----BEGIN CERTIFICATE-----' "$CA" 2>/dev/null; then
        echo "WARNING: $CA does not look like a PEM certificate." >&2
        exit 1
    fi
}

do_action() { # trust | untrust
    action=$1
    check_ca
    detect
    status=
    case $family in
        macos)
            macos_paths
            if [ "$action" = trust ]; then
                step user "security add-trusted-cert -r trustRoot -k $(q "$kc") $(q "$CA")"
                alt="sudo security add-trusted-cert -d -r trustRoot -k $syskc $(q "$CA")"
            else
                [ -n "$sha1" ] || die "openssl is needed to compute the certificate's SHA-1 for the keychain"
                step user-tolerant "security remove-trusted-cert $(q "$CA")"
                step user "security delete-certificate -Z $sha1 $(q "$kc")"
                alt="sudo security remove-trusted-cert -d $(q "$CA") && sudo security delete-certificate -Z ${sha1:-<SHA-1>} $syskc"
            fi
            installed=
            if [ -n "$sha1" ] && security find-certificate -a -Z "$kc" 2>/dev/null | grep -q "SHA-1 hash: $sha1"; then
                installed=1
                status="the CA is in your login keychain"
            else
                status="the CA is not in your login keychain"
            fi
            if [ -n "$sha1" ] && security find-certificate -a -Z "$syskc" 2>/dev/null | grep -q "SHA-1 hash: $sha1"; then
                status="$status; it is in the System keychain (see the alternative below)"
            fi
            ;;
        debian | alpine | fedora | arch)
            linux_paths
            if [ "$action" = trust ]; then
                step root "install -m 0644 $(q "$CA") $dest"
                step root "$update"
            else
                step root "rm -f $dest"
                step root "$update"
            fi
            installed=
            if [ ! -e "$dest" ]; then
                status="$dest is not installed"
            elif same_file "$CA" "$dest"; then
                installed=1
                status="$dest is installed (same certificate)"
            else
                installed=other
                status="$dest is installed but differs from $CA (an older CA)"
            fi
            ;;
        linux-unknown)
            echo "Proxy CA: $CA"
            echo "Unrecognised Linux distribution ($distro)."
            echo "Add $CA as a trusted CA with your distribution's tool (look for \"anchors\" or"
            echo "\"ca-certificates\" in its documentation), then:"
            echo ""
            nss_note "$action"
            echo ""
            tools_note "$action"
            [ "$CONFIRM" = 1 ] && die "CONFIRM=1: nothing done (no recipe for $distro)"
            exit 0
            ;;
        *) die "unsupported OS: $distro (macOS and Linux are supported)" ;;
    esac

    echo "Proxy CA: $CA"
    echo "Detected: $distro"
    echo "Now:      $status"
    echo ""

    if [ "$CONFIRM" != 1 ]; then
        echo "Recipe to $action the proxy CA (printed only; run 'make ca-$action CONFIRM=1' to execute it):"
        print_steps
        if [ "$family" = macos ]; then
            echo "Alternative for all users of this Mac (System keychain, needs root):"
            echo "  $alt"
        elif [ "$action" = trust ]; then
            [ "$family" = arch ] && echo "  (Arch alternative: trust anchor --store $(q "$CA"); undo with: trust anchor --remove $(q "$CA"))"
            echo "Check afterwards: openssl verify -CAfile $bundle $(q "$CA")"
        fi
        echo ""
        [ "$family" = macos ] || {
            nss_note "$action"
            echo ""
        }
        tools_note "$action"
        exit 0
    fi

    # CONFIRM=1: execute.
    if [ "$action" = trust ] && [ "$installed" = 1 ]; then
        echo "Already trusted; nothing to do."
        exit 0
    fi
    if [ "$action" = untrust ] && [ -z "$installed" ]; then
        echo "Not installed; nothing to remove."
        exit 0
    fi
    if [ "$family" != macos ]; then
        have "$update_tool" || die "$update_tool not found; install it first: $pkg_hint"
    fi
    plan_has_root
    if [ -n "$needs_root" ] && ! is_root; then
        echo "These steps need root. This script does not elevate on its own; run them yourself:"
        print_steps
        exit 2
    fi
    run_steps
    echo ""
    if [ "$family" = macos ]; then
        echo "Done: $action in $kc."
    else
        echo "Done: $action via $dest."
        if [ "$action" = trust ]; then
            echo "Browsers on Linux may also need the NSS step:"
        else
            echo "If you also added it to the NSS database:"
        fi
        nss_note "$action"
    fi
}

cmd=${1:-}
case $cmd in
    path) do_path ;;
    trust | untrust) do_action "$cmd" ;;
    *)
        echo "usage: $0 {path | trust | untrust}   (CONFIRM=1 executes trust/untrust)" >&2
        exit 2
        ;;
esac
