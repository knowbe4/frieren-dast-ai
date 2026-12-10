#!/bin/sh
# Small POSIX sh helpers shared by the Makefile and scripts/doctor.sh.
#
#   sh scripts/mkhelper.sh env KEY [FILE]   print KEY's value from a dotenv file
#                                           (default .env); prints nothing if unset
#   sh scripts/mkhelper.sh listening PORT   report whether something listens on
#                                           TCP PORT; exit 0 = yes, 1 = no,
#                                           2 = cannot tell (no lsof/ss/nc)
#
# The dotenv reader follows python-dotenv's rules closely enough for the keys
# the Makefile and doctor need: optional "export ", spaces around "=", single
# or double quotes, CRLF line endings, "#" comments (whole line, or after
# whitespace in an unquoted value), and the last assignment wins. It never
# evaluates the file, so a value cannot run code.

set -u

env_get() {
    key=$1
    file=${2:-.env}
    case $key in
        '' | [!A-Za-z_]* | *[!A-Za-z0-9_]*) echo "mkhelper: invalid key: $key" >&2; return 2 ;;
    esac
    [ -f "$file" ] || return 0
    awk -v key="$key" '
        {
            line = $0
            sub(/\r$/, "", line)
            sub(/^[ \t]+/, "", line)
            if (substr(line, 1, 7) == "export ") {
                line = substr(line, 8)
                sub(/^[ \t]+/, "", line)
            }
            n = length(key)
            if (substr(line, 1, n) != key) next
            rest = substr(line, n + 1)
            if (rest !~ /^[ \t]*=/) next
            sub(/^[ \t]*=[ \t]*/, "", rest)
            q = substr(rest, 1, 1)
            val = ""
            if (q == "\"") {
                len = length(rest)
                for (i = 2; i <= len; i++) {
                    c = substr(rest, i, 1)
                    if (c == "\\" && i < len) {
                        nx = substr(rest, i + 1, 1)
                        if (nx == "\"" || nx == "\\") { val = val nx; i++; continue }
                    }
                    if (c == "\"") break
                    val = val c
                }
            } else if (q == "\047") {
                rest = substr(rest, 2)
                end = index(rest, "\047")
                val = end ? substr(rest, 1, end - 1) : rest
            } else {
                val = rest
                sub(/[ \t]+#.*$/, "", val)
                sub(/[ \t]+$/, "", val)
            }
            found = 1
            last = val
        }
        END { if (found) print last }
    ' "$file"
}

# Exit 0 and print the owner (when known) if something listens on TCP $1.
listening() {
    port=$1
    case $port in
        '' | *[!0-9]*) echo "mkhelper: invalid port: $port" >&2; return 2 ;;
    esac
    checked=0
    if command -v lsof >/dev/null 2>&1; then
        owner=$(lsof -nP -iTCP:"$port" -sTCP:LISTEN 2>/dev/null | awk 'NR > 1 { print $1 " pid " $2; exit }')
        if [ -n "$owner" ]; then
            echo "listening ($owner)"
            return 0
        fi
        # Without root, lsof only sees this user's processes: keep checking.
    fi
    if command -v ss >/dev/null 2>&1; then
        checked=1
        if ss -ltn 2>/dev/null | awk -v p=":$port" '
            NR > 1 && substr($4, length($4) - length(p) + 1) == p { hit = 1 }
            END { exit !hit }'; then
            echo "listening"
            return 0
        fi
    elif [ -r /proc/net/tcp ]; then
        checked=1
        hex=$(printf '%04X' "$port")
        if cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk -v h=":$hex" '
            $4 == "0A" && substr($2, length($2) - 4) == h { hit = 1 }
            END { exit !hit }'; then
            echo "listening"
            return 0
        fi
    fi
    if [ "$checked" = 0 ] && command -v nc >/dev/null 2>&1; then
        checked=1
        if nc -z -w 1 127.0.0.1 "$port" >/dev/null 2>&1; then
            echo "listening"
            return 0
        fi
    fi
    if [ "$checked" = 0 ] && ! command -v lsof >/dev/null 2>&1; then
        echo "unknown (install lsof, ss or nc to check)"
        return 2
    fi
    echo "not listening"
    return 1
}

cmd=${1:-}
[ $# -gt 0 ] && shift
case $cmd in
    env) [ $# -ge 1 ] || { echo "usage: $0 env KEY [FILE]" >&2; exit 2; }; env_get "$@" ;;
    listening) [ $# -eq 1 ] || { echo "usage: $0 listening PORT" >&2; exit 2; }; listening "$1" ;;
    *) echo "usage: $0 {env KEY [FILE] | listening PORT}" >&2; exit 2 ;;
esac
