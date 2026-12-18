#!/usr/bin/env bash
# Phase 1: Verify Ubuntu Server prerequisites for Linux Server Doctor.
set -euo pipefail

PATH="$PATH:/usr/sbin:/sbin"

PASS=0
FAIL=0

check_cmd() {
    local label="$1"
    local cmd="$2"
    if command -v "$cmd" >/dev/null 2>&1; then
        printf "[OK]      %-18s (%s)\n" "$label" "$(command -v "$cmd")"
        PASS=$((PASS + 1))
    else
        printf "[MISSING] %-18s (command '%s' not found)\n" "$label" "$cmd"
        FAIL=$((FAIL + 1))
    fi
}

echo "=== Linux Server Doctor: Environment Check ==="
if [ -r /etc/os-release ]; then
    # shellcheck source=/dev/null
    . /etc/os-release
    echo "OS:        ${PRETTY_NAME:-Unknown}"
fi
echo "User:      $(whoami)"
echo "Directory: $(pwd)"
echo ""

check_cmd "Python 3" "python3"
check_cmd "Git" "git"
check_cmd "SQLite 3" "sqlite3"
check_cmd "systemctl" "systemctl"
check_cmd "journalctl" "journalctl"
check_cmd "UFW" "ufw"
check_cmd "curl" "curl"
check_cmd "dig (dnsutils)" "dig"
check_cmd "gcc (build tools)" "gcc"

if python3 -m venv --help >/dev/null 2>&1; then
    printf "[OK]      %-18s (python3 -m venv available)\n" "Python venv"
    PASS=$((PASS + 1))
else
    printf "[MISSING] %-18s (install python3-venv)\n" "Python venv"
    FAIL=$((FAIL + 1))
fi

echo ""
echo "Summary: ${PASS} passed, ${FAIL} missing"
[ "$FAIL" -eq 0 ]
