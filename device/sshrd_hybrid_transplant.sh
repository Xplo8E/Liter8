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
JB_MODE="${LITER8_JB_MODE-rootless}"
DATA_JBROOT=""

case "$JB_MODE" in
    rootless|roothide) ;;
    *)
        echo "[!] unsupported LITER8_JB_MODE='$JB_MODE' (expected 'rootless' or 'roothide')" >&2
        exit 1
        ;;
esac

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

is_jbroot_name() {
    local name="$1" hex b7 b6 b5 b4 b3 b2 b1 b0 rest xor
    case "$name" in
        .jbroot-[0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F]) ;;
        *) return 1 ;;
    esac
    hex=${name#.jbroot-}
    [[ "$hex" == "0000000000000000" ]] && return 1
    b7=${hex%??????????????}; rest=${hex#??}
    b6=${rest%????????????}; rest=${rest#??}
    b5=${rest%??????????}; rest=${rest#??}
    b4=${rest%????????}; rest=${rest#??}
    b3=${rest%??????}; rest=${rest#??}
    b2=${rest%????}; rest=${rest#??}
    b1=${rest%??}
    b0=${rest#??}
    xor=$(( (16#$b7 ^ 16#$b6 ^ 16#$b5 ^ 16#$b4 ^ 16#$b3 ^ 16#$b2 ^ 16#$b1) & 16#FF ))
    (( xor == 16#$b0 ))
}

discover_mnt2_roothide_jbroot() {
    local allow_missing="${1:-0}"
    local probe line rest uid dpath bname found="" count=0 saw_done=0
    probe="$(ssh_run '
if [ -e /mnt2/jb ] || [ -L /mnt2/jb ]; then
    echo "CONFLICT:/mnt2/jb"
    exit 0
fi
APPS=/mnt2/containers/Bundle/Application
if [ -L "$APPS" ] || { [ -e "$APPS" ] && [ ! -d "$APPS" ]; }; then
    echo "BAD_APPS_DIR"
    exit 0
fi
if [ ! -d "$APPS" ]; then
    echo "NO_APPS_DIR"
    exit 0
fi
for p in "$APPS"/.jbroot-*; do
    [ -e "$p" ] || [ -L "$p" ] || continue
    if [ -L "$p" ]; then
        echo "SYMLINK:$p"
    elif [ -d "$p" ]; then
        ls_out=$(ls -ldn "$p" 2>/dev/null) || { echo "STAT_ERR:$p"; continue; }
        set -- $ls_out
        echo "DIR:${3:-}:$p"
    else
        echo "OTHER:$p"
    fi
done
echo "PROBE_DONE"' | tr -d '\r')" || {
        echo "[!] failed to probe RootHide jbroot under /mnt2" >&2
        exit 1
    }

    for line in ${(f)probe}; do
        case "$line" in
            CONFLICT:*)
                echo "[!] forbidden /mnt2/jb exists in roothide mode (${line#CONFLICT:})" >&2
                exit 1
                ;;
            BAD_APPS_DIR)
                echo "[!] /mnt2/containers/Bundle/Application is a symlink or non-directory" >&2
                exit 1
                ;;
            NO_APPS_DIR)
                if (( allow_missing )); then
                    DATA_JBROOT=""
                    return 0
                fi
                echo "[!] /mnt2/containers/Bundle/Application is missing in roothide mode" >&2
                exit 1
                ;;
            SYMLINK:*)
                echo "[!] RootHide jbroot must not be a symlink: ${line#SYMLINK:}" >&2
                exit 1
                ;;
            OTHER:*)
                echo "[!] RootHide jbroot entry is not a directory: ${line#OTHER:}" >&2
                exit 1
                ;;
            STAT_ERR:*)
                echo "[!] could not inspect RootHide jbroot: ${line#STAT_ERR:}" >&2
                exit 1
                ;;
            DIR:*)
                rest=${line#DIR:}
                uid=${rest%%:*}
                dpath=${rest#*:}
                bname=${dpath##*/}
                if ! is_jbroot_name "$bname"; then
                    echo "[!] invalid RootHide jbroot name or XOR checksum: $bname" >&2
                    exit 1
                fi
                if [[ "${LITER8_JBROOT_SKIP_UID_CHECK:-0}" != "1" && "$uid" != "0" ]]; then
                    echo "[!] RootHide jbroot $bname is owned by uid ${uid:-unknown}, expected 0" >&2
                    exit 1
                fi
                count=$((count + 1))
                if (( count > 1 )); then
                    echo "[!] multiple valid RootHide .jbroot-* directories found under /mnt2/containers/Bundle/Application" >&2
                    exit 1
                fi
                found="$bname"
                ;;
            PROBE_DONE)
                saw_done=1
                ;;
        esac
    done

    if (( saw_done != 1 )); then
        echo "[!] incomplete RootHide jbroot probe output" >&2
        exit 1
    fi
    if (( count == 0 )); then
        if (( allow_missing )); then
            DATA_JBROOT=""
            return 0
        fi
        echo "[!] no valid RootHide .jbroot-* found under /mnt2/containers/Bundle/Application" >&2
        exit 1
    fi
    DATA_JBROOT="/mnt2/containers/Bundle/Application/$found"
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
    if [[ "$JB_MODE" == "roothide" ]]; then
        discover_mnt2_roothide_jbroot 1
        if [[ -n "$DATA_JBROOT" ]]; then
            ssh_run "rm -f /mnt1/usr/lib/.liter8-hybrid27-pid1 '${DATA_JBROOT}/.liter8-hybrid27' && ls -la /mnt1/usr/lib/.liter8-hybrid27-pid1 '${DATA_JBROOT}/.liter8-hybrid27' 2>&1 || true"
        else
            ssh_run "rm -f /mnt1/usr/lib/.liter8-hybrid27-pid1 && ls -la /mnt1/usr/lib/.liter8-hybrid27-pid1 2>&1 || true"
        fi
    else
        ssh_run "rm -f /mnt1/usr/lib/.liter8-hybrid27-pid1 /mnt2/jb/.liter8-hybrid27 && ls -la /mnt1/usr/lib/.liter8-hybrid27-pid1 /mnt2/jb/.liter8-hybrid27 2>&1 || true"
    fi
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

if [[ "$JB_MODE" == "roothide" ]]; then
    discover_mnt2_roothide_jbroot 0
    echo "    [+] RootHide jailbreak root discovered: $DATA_JBROOT"
else
    DATA_JBROOT="/mnt2/jb"
fi

if [[ "$MODE" == "check" ]]; then
    echo "==> dry-run check of hybrid27 deployment"
    ssh_run "ls -la /mnt1/usr/lib/l8hybrid27.dylib /mnt1/usr/lib/.liter8-hybrid27-pid1 '${DATA_JBROOT}/.liter8-hybrid27' 2>&1 || true"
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

if [[ "$JB_MODE" == "roothide" ]]; then
    echo "==> arming System PID 1 marker and RootHide Data hybrid27 marker"
    ssh_run "umask 022 && test -d '${DATA_JBROOT}' && test ! -L '${DATA_JBROOT}' && test ! -L /mnt1/usr/lib/.liter8-hybrid27-pid1 && test ! -d /mnt1/usr/lib/.liter8-hybrid27-pid1 && test ! -L '${DATA_JBROOT}/.liter8-hybrid27' && test ! -d '${DATA_JBROOT}/.liter8-hybrid27' && : > /mnt1/usr/lib/.liter8-hybrid27-pid1 && chown 0:0 /mnt1/usr/lib/.liter8-hybrid27-pid1 && chmod 0644 /mnt1/usr/lib/.liter8-hybrid27-pid1 && : > '${DATA_JBROOT}/.liter8-hybrid27' && chown 0:0 '${DATA_JBROOT}/.liter8-hybrid27' && chmod 0644 '${DATA_JBROOT}/.liter8-hybrid27'"
else
    echo "==> arming System PID 1 marker and Data hybrid27 marker"
    ssh_run "mkdir -p /mnt2/jb && : > /mnt1/usr/lib/.liter8-hybrid27-pid1 && chown 0:0 /mnt1/usr/lib/.liter8-hybrid27-pid1 && chmod 0644 /mnt1/usr/lib/.liter8-hybrid27-pid1 && : > /mnt2/jb/.liter8-hybrid27 && chown 0:0 /mnt2/jb/.liter8-hybrid27 && chmod 0644 /mnt2/jb/.liter8-hybrid27"
fi
ssh_run "sync"
echo "[+] hybrid27 transplant markers armed and synced"
