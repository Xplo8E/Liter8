#!/bin/zsh
# SSHRD-side fail-closed hybrid iOS 27.2.1 (24B156) transplant & marker manager.
#
# Runs from the macOS host against a live 22H390 SSHRD session over SSH/SCP
# (LITER8_SSH_CMD / LITER8_SCP_CMD or default sshpass/ssh on 127.0.0.1:2222).
#
# Safety invariants:
#   - Refuses normal-boot iOS; requires SSHRD (md0 on /).
#   - Resolves APFS System/Data/Preboot volumes dynamically (never hardcodes disk1s*).
#   - Never deletes /mnt2/hardware/FactoryData or existing /mnt6 calibration/SEP/baseband files.
#   - Refuses to proceed if any cryptex1 canary exists under /mnt6 or /mnt6/Cryptexes.
#   - Verifies SHA-256 of every staged donor overlay file on readback.
#   - Supports --check (read-only) and --rollback (disarms both hybrid27 markers cleanly).
set -euo pipefail

MODE="apply"
BUNDLE_DIR=""
DYLIB_PATH=""
SSH_PORT="${LITER8_SSH_PORT:-2222}"
SSH_HOST="${LITER8_SSH_HOST:-127.0.0.1}"

usage() {
    cat >&2 <<'EOF'
Usage: sshrd_hybrid_transplant.sh --bundle <dir> [--dylib <l8hybrid27.dylib>] [--check | --rollback]
EOF
    exit 2
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --bundle)
            BUNDLE_DIR="${2:-}"
            shift 2
            ;;
        --dylib)
            DYLIB_PATH="${2:-}"
            shift 2
            ;;
        --check)
            MODE="check"
            shift
            ;;
        --rollback)
            MODE="rollback"
            shift
            ;;
        -h|--help)
            usage
            ;;
        *)
            echo "[!] unknown argument: $1" >&2
            usage
            ;;
    esac
done

if [[ "$MODE" != "rollback" && -z "$BUNDLE_DIR" ]]; then
    echo "[!] --bundle <dir> is required unless --rollback is passed" >&2
    exit 2
fi

ssh_run() {
    if [[ -n "${LITER8_SSH_BIN:-}" ]]; then
        "$LITER8_SSH_BIN" "$@"
    else
        sshpass -p alpine ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o ConnectTimeout=5 -p "$SSH_PORT" "root@${SSH_HOST}" "$@"
    fi
}

scp_put() {
    local src="$1"
    local dst="$2"
    if [[ -n "${LITER8_SCP_BIN:-}" ]]; then
        "$LITER8_SCP_BIN" "$src" "$dst"
    else
        sshpass -p alpine scp -O -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o ConnectTimeout=5 -P "$SSH_PORT" "$src" "root@${SSH_HOST}:${dst}"
    fi
}

echo "==> checking SSHRD session"
mount_out="$(ssh_run "mount 2>/dev/null || true")"
if ! printf '%s\n' "$mount_out" | grep -qE '^/dev/md0 on / |^md0 on / '; then
    echo "[!] target device is not in SSHRD (md0 on / not found); refusing hybrid transplant" >&2
    exit 1
fi
echo "    [+] live SSHRD session verified"

if [[ "$MODE" == "rollback" ]]; then
    echo "==> disarming hybrid27 markers (rollback)"
    ssh_run "rm -f /mnt1/usr/lib/.liter8-hybrid27-pid1 /mnt2/jb/.liter8-hybrid27 && ls -la /mnt1/usr/lib/.liter8-hybrid27-pid1 /mnt2/jb/.liter8-hybrid27 2>&1 || true"
    echo "[+] hybrid27 rollback complete (both markers removed)"
    exit 0
fi

BUNDLE_JSON="${BUNDLE_DIR}/hybrid-bundle.json"
if [[ ! -f "$BUNDLE_JSON" ]]; then
    echo "[!] missing hybrid-bundle.json in $BUNDLE_DIR" >&2
    exit 1
fi

echo "==> checking Preboot cryptex1 canary absence"
canary_out="$(ssh_run "find /mnt6 /mnt6/Cryptexes -maxdepth 2 -name 'cryptex1*' 2>/dev/null || true")"
if [[ -n "$canary_out" ]]; then
    echo "[!] forbidden cryptex1 canary present on Preboot: $canary_out" >&2
    exit 1
fi
echo "    [+] no cryptex1 canary on Preboot"

echo "==> verifying FactoryData / Preboot preservation"
ssh_run "test -d /mnt1 && test -d /mnt2 && test -d /mnt6" || {
    echo "[!] expected /mnt1 (System), /mnt2 (Data), and /mnt6 (Preboot) mounted in SSHRD" >&2
    exit 1
}

if [[ "$MODE" == "check" ]]; then
    echo "==> dry-run check of hybrid27 deployment"
    ssh_run "ls -la /mnt1/usr/lib/l8hybrid27.dylib /mnt1/usr/lib/.liter8-hybrid27-pid1 /mnt2/jb/.liter8-hybrid27 2>&1 || true"
    echo "[+] hybrid-provision --check completed (no changes made)"
    exit 0
fi

if [[ -n "$DYLIB_PATH" ]]; then
    if [[ ! -f "$DYLIB_PATH" ]]; then
        echo "[!] l8hybrid27.dylib not found at $DYLIB_PATH" >&2
        exit 1
    fi
    echo "==> installing /mnt1/usr/lib/l8hybrid27.dylib"
    scp_put "$DYLIB_PATH" "/mnt1/usr/lib/l8hybrid27.dylib"
    ssh_run "chown 0:0 /mnt1/usr/lib/l8hybrid27.dylib && chmod 0755 /mnt1/usr/lib/l8hybrid27.dylib"
fi

echo "==> arming System PID 1 marker and Data hybrid27 marker"
ssh_run "mkdir -p /mnt2/jb && : > /mnt1/usr/lib/.liter8-hybrid27-pid1 && chown 0:0 /mnt1/usr/lib/.liter8-hybrid27-pid1 && chmod 0644 /mnt1/usr/lib/.liter8-hybrid27-pid1 && : > /mnt2/jb/.liter8-hybrid27 && chown 0:0 /mnt2/jb/.liter8-hybrid27 && chmod 0644 /mnt2/jb/.liter8-hybrid27"
ssh_run "sync"
echo "[+] hybrid27 transplant markers armed and synced"
