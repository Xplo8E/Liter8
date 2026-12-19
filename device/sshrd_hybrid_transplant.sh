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
RUNTIME_DIR="${LITER8_HYBRID_RUNTIME_DIR:-}"
SYNC_CRYPTEX="${LITER8_HYBRID_SYNC_CRYPTEX:-0}"
TRACE_ARM="${LITER8_HYBRID_TRACE:-0}"
SSH_PORT="${LITER8_SSH_PORT:-2222}"
SSH_HOST="${LITER8_SSH_HOST:-127.0.0.1}"
JB_MODE="${LITER8_JB_MODE-rootless}"
DATA_JBROOT=""
SCRIPT_DIR="${0:A:h}"
REPO_ROOT="${SCRIPT_DIR:h}"
TOOLS_DIR="${REPO_ROOT}/tools"
LDID_HOST="${TOOLS_DIR}/ldid_macosx_arm64"
_ldid_ver="$("$LDID_HOST" -v 2>&1 || true)"
[[ "$_ldid_ver" == *"Link Identity Editor"* ]] || LDID_HOST="$(command -v ldid || true)"
unset _ldid_ver

case "$JB_MODE" in
    rootless|roothide) ;;
    *)
        echo "[!] unsupported LITER8_JB_MODE='$JB_MODE' (expected 'rootless' or 'roothide')" >&2
        exit 1
        ;;
esac

case "$TRACE_ARM" in
    0|1) ;;
    *)
        echo "[!] unsupported LITER8_HYBRID_TRACE='$TRACE_ARM' (expected '0' or '1')" >&2
        exit 1
        ;;
esac

usage() {
    cat >&2 <<'EOF'
Usage: sshrd_hybrid_transplant.sh --bundle <dir> [--dylib <l8hybrid27.dylib>] [--runtime-dir <payload-dir>] [--sync-cryptex] [--trace] [--check | --rollback]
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
        --runtime-dir)
            RUNTIME_DIR="${2:-}"
            shift 2
            ;;
        --sync-cryptex)
            SYNC_CRYPTEX=1
            shift
            ;;
        --trace)
            TRACE_ARM=1
            shift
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

WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/liter8-htransplant.XXXXXX")"
cleanup() {
    rm -rf "$WORK_TMP"
}
trap cleanup EXIT

REMOTE_IS_MOCKED=0
if [[ -n "${LITER8_SSH_BIN:-}" ]]; then
    REMOTE_IS_MOCKED=1
fi

ssh_run() {
    if [[ -n "${LITER8_SSH_BIN:-}" ]]; then
        "$LITER8_SSH_BIN" "$@"
        return $?
    fi
    local attempt=1 rc=0
    while (( attempt <= 3 )); do
        sshpass -p alpine ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o ConnectTimeout=5 -p "$SSH_PORT" "root@${SSH_HOST}" \
            "export PATH=\"\${PATH:+\${PATH}:}/usr/local/bin:/usr/local/sbin:/usr/bin:/usr/sbin:/bin:/sbin\"; $*"
        rc=$?
        if (( rc == 0 || rc != 255 || attempt == 3 )); then
            return "$rc"
        fi
        attempt=$((attempt + 1))
        sleep 1
    done
    return "$rc"
}

scp_put() {
    local src="$1"
    local dst="$2"
    if [[ -n "${LITER8_SCP_BIN:-}" ]]; then
        "$LITER8_SCP_BIN" "$src" "$dst"
        return $?
    fi
    local attempt=1 rc=0
    while (( attempt <= 3 )); do
        sshpass -p alpine scp -O -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o ConnectTimeout=5 -P "$SSH_PORT" "$src" "root@${SSH_HOST}:${dst}"
        rc=$?
        if (( rc == 0 || attempt == 3 )); then
            return "$rc"
        fi
        attempt=$((attempt + 1))
        sleep 1
    done
    return "$rc"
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
if ! grep -qE '^/dev/md0 on / |^md0 on / ' <<< "$mount_out"; then
    echo "[!] target device is not in SSHRD (md0 on / not found); refusing hybrid transplant" >&2
    exit 1
fi
echo "    [+] live SSHRD session verified"

if [[ "$MODE" == "rollback" ]]; then
    echo "==> disarming hybrid27 markers and restoring donor backups (rollback)"
    if [[ "$JB_MODE" == "roothide" ]]; then
        discover_mnt2_roothide_jbroot 1
        if [[ -n "$DATA_JBROOT" ]]; then
            ssh_run "rm -f /mnt1/usr/lib/.liter8-hybrid27-pid1 /mnt1/usr/lib/.liter8-hybrid27-trace '${DATA_JBROOT}/.liter8-hybrid27' && if [ -d /mnt2/tmp ] && [ ! -L /mnt2/tmp ]; then rm -f /mnt2/tmp/h27-spawn.log; fi && ls -la /mnt1/usr/lib/.liter8-hybrid27-pid1 /mnt1/usr/lib/.liter8-hybrid27-trace '${DATA_JBROOT}/.liter8-hybrid27' 2>&1 || true"
        else
            ssh_run "rm -f /mnt1/usr/lib/.liter8-hybrid27-pid1 /mnt1/usr/lib/.liter8-hybrid27-trace && if [ -d /mnt2/tmp ] && [ ! -L /mnt2/tmp ]; then rm -f /mnt2/tmp/h27-spawn.log; fi && ls -la /mnt1/usr/lib/.liter8-hybrid27-pid1 /mnt1/usr/lib/.liter8-hybrid27-trace 2>&1 || true"
        fi
    else
        ssh_run "rm -f /mnt1/usr/lib/.liter8-hybrid27-pid1 /mnt2/jb/.liter8-hybrid27 /mnt1/usr/lib/.liter8-hybrid27-trace && if [ -d /mnt2/tmp ] && [ ! -L /mnt2/tmp ]; then rm -f /mnt2/tmp/h27-spawn.log; fi && ls -la /mnt1/usr/lib/.liter8-hybrid27-pid1 /mnt2/jb/.liter8-hybrid27 /mnt1/usr/lib/.liter8-hybrid27-trace 2>&1 || true"
    fi

    if [[ -n "$BUNDLE_DIR" && -f "${BUNDLE_DIR}/hybrid-overlay-manifest.json" ]]; then
        python3 - "${BUNDLE_DIR}/hybrid-overlay-manifest.json" "$WORK_TMP/rollback_manifest_paths.txt" <<'PY'
import json
import sys
from pathlib import Path

manifest = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
out_lines = []
for entry in manifest.get("donorFiles", []):
    rel = entry.get("relativePath", "")
    if not isinstance(rel, str) or not rel or rel.startswith("/") or "\x00" in rel or "\n" in rel or "\r" in rel or "\\" in rel:
        continue
    if any(p in ("", ".", "..") for p in rel.split("/")):
        continue
    out_lines.append(rel)
Path(sys.argv[2]).write_text("".join(f"{line}\n" for line in out_lines), encoding="utf-8")
PY
    else
        : > "$WORK_TMP/rollback_manifest_paths.txt"
    fi

    ssh_run '
STATE=/mnt1/usr/lib/.liter8-hybrid27-donor.state
if [ -L "$STATE" ]; then
    echo "[!] unsafe symlink at $STATE" >&2
    exit 1
fi
DYLIB=/mnt1/usr/lib/l8hybrid27.dylib
DYLIB_ORIG=/mnt1/usr/lib/l8hybrid27.dylib.liter8-hybrid27-orig
if [ -L "$DYLIB_ORIG" ] || [ -d "$DYLIB_ORIG" ]; then
    echo "[!] unsafe backup at $DYLIB_ORIG" >&2
    exit 1
fi
if [ -f "$DYLIB_ORIG" ]; then
    mv -f "$DYLIB_ORIG" "$DYLIB" || exit 1
    chown -h 0:0 "$DYLIB" || exit 1
else
    rm -f "$DYLIB"
fi
if [ -f "$STATE" ]; then
    RMDIRS=""
    while IFS= read -r entry || [ -n "$entry" ]; do
        case "$entry" in
            RESTORE:*)
                rel=${entry#RESTORE:}
                case "$rel" in ""|/*|*..*|*\\*) continue ;; esac
                if [ -f "/mnt1/${rel}.liter8-hybrid27-orig" ] && [ ! -L "/mnt1/${rel}.liter8-hybrid27-orig" ]; then
                    mv -f "/mnt1/${rel}.liter8-hybrid27-orig" "/mnt1/$rel" || exit 1
                    chown -h 0:0 "/mnt1/$rel" || exit 1
                fi
                ;;
            RESTORE_LINK:*)
                payload=${entry#RESTORE_LINK:}
                rel=${payload%%	*}
                target=${payload#*	}
                case "$rel" in ""|/*|*..*|*\\*) continue ;; esac
                [ -n "$target" ] || continue
                rm -f "/mnt1/$rel"
                ln -s "$target" "/mnt1/$rel" || exit 1
                chown -h 0:0 "/mnt1/$rel" || exit 1
                ;;
            REMOVE:*)
                rel=${entry#REMOVE:}
                case "$rel" in ""|/*|*..*|*\\*) continue ;; esac
                rm -f "/mnt1/$rel" "/mnt1/${rel}.liter8-hybrid27-orig"
                ;;
            RMDIR:*)
                rel=${entry#RMDIR:}
                case "$rel" in ""|/*|*..*|*\\*) continue ;; esac
                RMDIRS="$rel
$RMDIRS"
                ;;
            RUNTIME_RESTORE:*)
                rpath=${entry#RUNTIME_RESTORE:}
                case "$rpath" in ""|*..*|*\\*) continue ;; esac
                case "$rpath" in /mnt1/*|/mnt2/*) ;; *) continue ;; esac
                if [ -f "${rpath}.liter8-hybrid27-orig" ] && [ ! -L "${rpath}.liter8-hybrid27-orig" ]; then
                    mv -f "${rpath}.liter8-hybrid27-orig" "$rpath" || exit 1
                    chown -h 0:0 "$rpath" || exit 1
                fi
                ;;
            RUNTIME_REMOVE:*)
                rpath=${entry#RUNTIME_REMOVE:}
                case "$rpath" in ""|*..*|*\\*) continue ;; esac
                case "$rpath" in /mnt1/*|/mnt2/*) ;; *) continue ;; esac
                rm -f "$rpath" "${rpath}.liter8-hybrid27-orig"
                ;;
        esac
    done < "$STATE"
    printf "%s" "$RMDIRS" | while IFS= read -r d || [ -n "$d" ]; do
        [ -n "$d" ] || continue
        rmdir "/mnt1/$d" 2>/dev/null || true
    done
    rm -f "$STATE"
fi
while IFS= read -r mrel || [ -n "$mrel" ]; do
    [ -n "$mrel" ] || continue
    if [ -f "/mnt1/${mrel}.liter8-hybrid27-orig" ] && [ ! -L "/mnt1/${mrel}.liter8-hybrid27-orig" ]; then
        mv -f "/mnt1/${mrel}.liter8-hybrid27-orig" "/mnt1/$mrel" || exit 1
        chown -h 0:0 "/mnt1/$mrel" || exit 1
    fi
done
' < "$WORK_TMP/rollback_manifest_paths.txt"
    ssh_run "sync"
    echo "[+] hybrid27 rollback complete (markers, dylib, and donor backups restored/removed)"
    exit 0
fi

BUNDLE_JSON="${BUNDLE_DIR}/hybrid-bundle.json"
if [[ ! -f "$BUNDLE_JSON" ]] || [[ -L "$BUNDLE_JSON" ]]; then
    echo "[!] missing or symlinked hybrid-bundle.json in $BUNDLE_DIR" >&2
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

# Validate bundle metadata and prepare donor-overlay tar/manifest lists (if present).
DONOR_FILE_COUNT=0
python3 - "$BUNDLE_DIR" "$MODE" "$WORK_TMP" <<'PY'
import hashlib
import json
import os
import stat
import sys
import tarfile
from pathlib import Path

bundle_dir = Path(sys.argv[1])
mode = sys.argv[2]
work_tmp = Path(sys.argv[3])

bundle_path = bundle_dir / "hybrid-bundle.json"
bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
if not isinstance(bundle, dict) or bundle.get("schema") != 1:
    raise SystemExit("[!] invalid hybrid-bundle.json schema")
if bundle.get("omit_cryptex1_canary") is not True:
    raise SystemExit("[!] hybrid-bundle.json must set omit_cryptex1_canary=true")
if bundle.get("checkOnly") is True:
    raise SystemExit("[!] hybrid-bundle.json was produced by --check; materialize first")

overlay_manifest_path = bundle_dir / "hybrid-overlay-manifest.json"
donor_overlay_dir = bundle_dir / "donor-overlay"
expected_count = bundle.get("donorFileCount", 0)

if donor_overlay_dir.is_symlink():
    raise SystemExit(f"[!] donor-overlay must not be a symlink: {donor_overlay_dir}")
if overlay_manifest_path.is_symlink():
    raise SystemExit(f"[!] hybrid-overlay-manifest.json must not be a symlink: {overlay_manifest_path}")

if donor_overlay_dir.exists() and not overlay_manifest_path.is_file():
    raise SystemExit(f"[!] donor-overlay exists without hybrid-overlay-manifest.json in {bundle_dir}")

donor_files = []
if overlay_manifest_path.is_file():
    manifest = json.loads(overlay_manifest_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or manifest.get("schema") != 1:
        raise SystemExit("[!] invalid hybrid-overlay-manifest.json schema")
    raw_files = manifest.get("donorFiles")
    if not isinstance(raw_files, list):
        raise SystemExit("[!] hybrid-overlay-manifest.json donorFiles must be a list")
    donor_files = raw_files
    if donor_files and not donor_overlay_dir.is_dir():
        raise SystemExit(f"[!] missing donor-overlay directory in {bundle_dir}")
elif expected_count:
    raise SystemExit(f"[!] hybrid-bundle.json declares {expected_count} donor files but hybrid-overlay-manifest.json is missing")

seen_rels = set()
parent_dirs = set()
tsv_lines = []
sym_lines = []
prep_lines = []
reg_rels = []

resolved_overlay = donor_overlay_dir.resolve() if donor_overlay_dir.is_dir() else None
tar_path = work_tmp / "donor.tar"
tar_handle = tarfile.open(tar_path, "w", format=tarfile.GNU_FORMAT) if (mode != "check" and donor_files) else None

try:
    for entry in donor_files:
        if not isinstance(entry, dict):
            raise SystemExit("[!] malformed donorFiles entry")
        rel = entry.get("relativePath")
        entry_type = entry.get("entryType", "file")
        expected_sha = entry.get("sha256")
        expected_size = entry.get("size")
        if not isinstance(rel, str) or not rel:
            raise SystemExit("[!] donorFiles entry missing relativePath")
        if rel.startswith("/") or any(ch in rel for ch in ("\x00", "\r", "\n", "\\", "'", "\t")):
            raise SystemExit(f"[!] unsafe donor relativePath: {rel!r}")
        parts = rel.split("/")
        if any(p in ("", ".", "..") for p in parts):
            raise SystemExit(f"[!] traversal component in donor relativePath: {rel!r}")
        if rel in seen_rels:
            raise SystemExit(f"[!] duplicate donor relativePath: {rel}")
        seen_rels.add(rel)

        for idx in range(1, len(parts)):
            parent_dirs.add("/".join(parts[:idx]))

        if entry_type == "symlink":
            link_target = entry.get("linkTarget")
            if not isinstance(link_target, str) or not link_target or any(ch in link_target for ch in ("\x00", "\r", "\n", "'", "\t")):
                raise SystemExit(f"[!] unsafe symlink target for donor {rel}: {link_target!r}")
            if link_target.startswith("/"):
                raise SystemExit(f"[!] donor symlink target must be relative: {rel} -> {link_target}")
            norm = os.path.normpath(os.path.join("/".join(parts[:-1]), link_target))
            if norm == ".." or norm.startswith("../") or norm.startswith("/"):
                raise SystemExit(f"[!] donor symlink target escapes /mnt1: {rel} -> {link_target}")
            if mode != "check":
                assert resolved_overlay is not None
                cur = donor_overlay_dir
                for idx, part in enumerate(parts):
                    cur = cur / part
                    if idx < len(parts) - 1:
                        if cur.is_symlink() or not cur.is_dir():
                            raise SystemExit(f"[!] donor-overlay expected non-symlink directory: {cur}")
                    else:
                        if not cur.is_symlink():
                            raise SystemExit(f"[!] donor-overlay missing symlink: {cur}")
                        actual_target = os.readlink(cur)
                        if actual_target != link_target:
                            raise SystemExit(
                                f"[!] staged donor symlink mismatch for {rel}: "
                                f"got {actual_target!r}, expected {link_target!r}"
                            )
                assert tar_handle is not None
                ti = tarfile.TarInfo(name=rel)
                ti.type = tarfile.SYMTYPE
                ti.linkname = link_target
                ti.uid = 0
                ti.gid = 0
                ti.uname = "root"
                ti.gname = "wheel"
                ti.mode = 0o777
                tar_handle.addfile(ti)
            sym_lines.append(f"{rel}\t{link_target}\n")
            continue

        if entry_type != "file":
            raise SystemExit(f"[!] unsupported donor entryType {entry_type!r} for {rel}")
        if not isinstance(expected_sha, str) or len(expected_sha) != 64:
            raise SystemExit(f"[!] invalid sha256 for donor file {rel}")
        if isinstance(expected_size, bool) or not isinstance(expected_size, int) or expected_size < 0:
            raise SystemExit(f"[!] invalid size for donor file {rel}")

        if mode != "check":
            assert resolved_overlay is not None
            cur = donor_overlay_dir
            for idx, part in enumerate(parts):
                cur = cur / part
                if cur.is_symlink():
                    raise SystemExit(f"[!] donor-overlay entry must not be a symlink: {cur}")
                if idx < len(parts) - 1:
                    if not cur.is_dir():
                        raise SystemExit(f"[!] donor-overlay expected directory: {cur}")
                else:
                    if not cur.exists() or not stat.S_ISREG(cur.lstat().st_mode):
                        raise SystemExit(f"[!] donor-overlay missing regular file: {cur}")
            if not cur.resolve(strict=True).is_relative_to(resolved_overlay):
                raise SystemExit(f"[!] donor-overlay file escapes root: {cur}")

            h = hashlib.sha256()
            actual_size = 0
            with cur.open("rb") as fh:
                while True:
                    chunk = fh.read(1024 * 1024)
                    if not chunk:
                        break
                    h.update(chunk)
                    actual_size += len(chunk)
            actual_sha = h.hexdigest()
            if actual_size != expected_size or actual_sha != expected_sha:
                raise SystemExit(
                    f"[!] staged donor file integrity mismatch for {rel}: "
                    f"got size={actual_size} sha={actual_sha}, expected size={expected_size} sha={expected_sha}"
                )

            assert tar_handle is not None
            ti = tar_handle.gettarinfo(str(cur), arcname=rel)
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "wheel"
            ti.mode = 0o755 if (ti.mode & 0o111) else 0o644
            with cur.open("rb") as fh:
                tar_handle.addfile(ti, fh)

        reg_rels.append(rel)
        tsv_lines.append(f"{expected_sha}\t{expected_size}\t{rel}\n")
finally:
    if tar_handle is not None:
        tar_handle.close()

sorted_dirs = sorted(parent_dirs, key=lambda d: (d.count("/"), d))
sorted_rels = sorted(seen_rels)
sorted_reg_rels = sorted(reg_rels)
sym_map = dict(line.rstrip("\n").split("\t", 1) for line in sym_lines)
for d in sorted_dirs:
    prep_lines.append(f"D {d}\n")
for r in sorted_reg_rels:
    prep_lines.append(f"F {r}\n")
for r in sorted(sym_map):
    prep_lines.append(f"S {r}\t{sym_map[r]}\n")

(work_tmp / "donor_files.tsv").write_text("".join(tsv_lines), encoding="utf-8")
(work_tmp / "donor_symlinks.tsv").write_text("".join(sym_lines), encoding="utf-8")
(work_tmp / "donor_dirs.txt").write_text("".join(f"{d}\n" for d in sorted_dirs), encoding="utf-8")
(work_tmp / "donor_relpaths.txt").write_text("".join(f"{r}\n" for r in sorted_rels), encoding="utf-8")
(work_tmp / "donor_reg_relpaths.txt").write_text("".join(f"{r}\n" for r in sorted_reg_rels), encoding="utf-8")
(work_tmp / "donor_prep.txt").write_text("".join(prep_lines), encoding="utf-8")
(work_tmp / "donor_count.txt").write_text(f"{len(sorted_rels)}\n", encoding="utf-8")
PY
DONOR_FILE_COUNT="$(cat "$WORK_TMP/donor_count.txt" | tr -d ' \n')"

verify_donor_readback() {
    local tsv_path="$WORK_TMP/donor_files.tsv"
    local rels_path="$WORK_TMP/donor_reg_relpaths.txt"
    local sym_path="$WORK_TMP/donor_symlinks.tsv"
    [[ "$DONOR_FILE_COUNT" -gt 0 ]] || return 0

    local chunk_idx=0
    local batch=()
    local line
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -n "$line" ]] || continue
        batch+=("$line")
        if (( ${#batch[@]} >= 40 )); then
            _verify_donor_chunk "$chunk_idx" "${batch[@]}"
            chunk_idx=$((chunk_idx + 1))
            batch=()
        fi
    done < "$rels_path"
    if (( ${#batch[@]} > 0 )); then
        _verify_donor_chunk "$chunk_idx" "${batch[@]}"
    fi

    if [[ -s "$sym_path" ]]; then
        ssh_run '
while IFS="$(printf "\t")" read -r rel want || [ -n "$rel" ]; do
    [ -n "$rel" ] || continue
    p="/mnt1/$rel"
    [ -L "$p" ] || { echo "[!] missing or non-symlink donor entry /mnt1/$rel" >&2; exit 1; }
    got=$(readlink "$p") || exit 1
    if [ "$got" != "$want" ]; then
        echo "[!] readback symlink mismatch for /mnt1/$rel: got $got, expected $want" >&2
        exit 1
    fi
done
' < "$sym_path"
    fi
}

_verify_donor_chunk() {
    local chunk_idx="$1"
    shift
    local chunk_tar="$WORK_TMP/readback_${chunk_idx}.tar"
    local chunk_args
    chunk_args="$(python3 - "$@" <<'PY'
import shlex
import sys
print(" ".join(shlex.quote(a) for a in sys.argv[1:]))
PY
)"
    ssh_run "cd /mnt1 && for p in ${chunk_args}; do [ -f \"\$p\" ] && [ ! -L \"\$p\" ] || { echo \"[!] missing or non-regular donor file /mnt1/\$p\" >&2; exit 1; }; done && COPYFILE_DISABLE=1 tar cf - ${chunk_args}" > "$chunk_tar"
    python3 - "$WORK_TMP/donor_files.tsv" "$chunk_tar" "$@" <<'PY'
import hashlib
import sys
import tarfile
from pathlib import Path

tsv_path = Path(sys.argv[1])
tar_path = Path(sys.argv[2])
expected_rels = set(sys.argv[3:])

expected = {}
for line in tsv_path.read_text(encoding="utf-8").splitlines():
    if not line:
        continue
    sha, size_s, rel = line.split("\t", 2)
    if rel in expected_rels:
        expected[rel] = (sha, int(size_s))

seen = set()
try:
    with tarfile.open(tar_path, "r:*") as tf:
        for member in tf.getmembers():
            name = member.name
            while name.startswith("./"):
                name = name[2:]
            if name not in expected:
                raise SystemExit(f"[!] unexpected readback tar member: {member.name}")
            if not member.isreg():
                raise SystemExit(f"[!] readback donor entry is not a regular file: {name}")
            fh = tf.extractfile(member)
            if fh is None:
                raise SystemExit(f"[!] failed to read back donor entry: {name}")
            data = fh.read()
            exp_sha, exp_size = expected[name]
            got_sha = hashlib.sha256(data).hexdigest()
            if len(data) != exp_size or got_sha != exp_sha:
                raise SystemExit(
                    f"[!] readback SHA-256 mismatch for /mnt1/{name}: "
                    f"got size={len(data)} sha={got_sha}, expected size={exp_size} sha={exp_sha}"
                )
            seen.add(name)
except tarfile.TarError as exc:
    raise SystemExit(f"[!] invalid donor readback tar stream: {exc}") from exc

missing = sorted(expected_rels - seen)
if missing:
    raise SystemExit(f"[!] missing donor files in readback: {missing}")
PY
}

runtime_entitlements_check() {
    local bin_path="$1" profile="$2"
    [[ "$profile" == "none" || "$profile" == "container" || "$profile" == "reboot" ]] || return 0
    if [[ -z "$LDID_HOST" ]]; then
        return 0
    fi
    local ents compact bad key req
    ents="$("$LDID_HOST" -e "$bin_path" 2>/dev/null || true)"
    if [[ "$profile" == "none" ]]; then
        if [[ -n "$ents" ]]; then
            echo "[!] $bin_path unexpectedly carries entitlements" >&2
            return 1
        fi
        return 0
    fi
    compact="${ents//[[:space:]]/}"
    case "$profile" in
        container)
            req=(com.apple.private.security.storage.AppBundles com.apple.private.security.storage.AppDataContainers com.apple.private.security.no-container platform-application)
            ;;
        reboot)
            req=(com.apple.private.xpc.launchd.userspace-reboot com.apple.private.security.storage.AppBundles com.apple.private.security.storage.AppDataContainers com.apple.private.security.no-container platform-application)
            ;;
    esac
    for key in "${req[@]}"; do
        if [[ "$compact" != *"<key>${key}</key><true/>"* ]]; then
            echo "[!] $bin_path missing $key entitlement" >&2
            return 1
        fi
    done
    for bad in get-task-allow task_for_pid-allow com.apple.private.security.no-sandbox; do
        if [[ "$ents" == *"$bad"* ]]; then
            echo "[!] $bin_path unexpectedly carries $bad" >&2
            return 1
        fi
    done
}

verify_host_runtime_item() {
    local src="$1" kind="$2" ent_profile="$3"
    if [[ -L "$src" || ! -f "$src" ]]; then
        echo "[!] runtime payload must be a non-symlink regular file: $src" >&2
        return 1
    fi
    case "$kind" in
        plist)
            plutil -lint "$src" >/dev/null || { echo "[!] invalid runtime plist: $src" >&2; return 1; }
            ;;
        macho)
            codesign -v "$src" >/dev/null 2>&1 || { echo "[!] invalid runtime signature: $src" >&2; return 1; }
            local cs_info
            cs_info="$(codesign -dv "$src" 2>&1 || true)"
            [[ "$cs_info" == *"flags=0x2(adhoc)"* ]] || { echo "[!] runtime binary not ad-hoc flags=0x2: $src" >&2; return 1; }
            local archs
            archs="$(lipo -archs "$src" 2>/dev/null || true)"
            case " $archs " in *" arm64 "*) ;; *) echo "[!] $src missing arm64 slice ($archs)" >&2; return 1 ;; esac
            case " $archs " in *" arm64e "*) ;; *) echo "[!] $src missing arm64e slice ($archs)" >&2; return 1 ;; esac
            runtime_entitlements_check "$src" "$ent_profile" || return 1
            ;;
    esac
}

prepare_runtime_overlay_list() {
    local out_tsv="$WORK_TMP/runtime_entries.tsv"
    : > "$out_tsv"
    local rdir="$RUNTIME_DIR"
    if [[ -z "$rdir" && -d "${BUNDLE_DIR}/runtime-overlay" && ! -L "${BUNDLE_DIR}/runtime-overlay" ]]; then
        rdir="${BUNDLE_DIR}/runtime-overlay"
    fi
    [[ -n "$rdir" ]] || return 0
    if [[ -L "$rdir" || ! -d "$rdir" ]]; then
        echo "[!] runtime payload directory missing or symlinked: $rdir" >&2
        exit 1
    fi
    python3 - "$rdir" "$REPO_ROOT/device" "$DATA_JBROOT" "$JB_MODE" "$out_tsv" <<'PY'
import hashlib
import os
import sys
from pathlib import Path

rdir = Path(sys.argv[1])
dev_dir = Path(sys.argv[2])
jbroot = sys.argv[3]
jb_mode = sys.argv[4]
out_tsv = Path(sys.argv[5])

def resolve_non_symlink(path: Path) -> Path | None:
    if path.is_symlink():
        raise SystemExit(f"[!] runtime payload entry must not be a symlink: {path}")
    return path if path.is_file() else None

# Optional System/Data binaries accepted from a payload dir (e.g. payload-roothide) or explicit runtime-overlay tree.
siblings_parent = rdir.parent if rdir.parent.is_dir() else dev_dir
specs: list[tuple[list[Path], str, str, str, str]] = [
    ([rdir / "lhook.dylib", rdir / "usr/lib/lhook"], "/mnt1/usr/lib/lhook", "0755", "macho", "none"),
    ([rdir / "systemhook.dylib", rdir / "usr/lib/systemhook.dylib"], "/mnt1/usr/lib/systemhook.dylib", "0755", "macho", "none"),
    ([rdir / "l8hybrid27.dylib", rdir / "usr/lib/l8hybrid27.dylib"], "/mnt1/usr/lib/l8hybrid27.dylib", "0755", "macho", "none"),
    ([rdir / "sbextissue", rdir / "usr/local/bin/sbextissue"], "/mnt1/usr/local/bin/sbextissue", "0755", "macho", "container"),
    ([rdir / "lhookctl", rdir / "usr/bin/lhookctl"], f"{jbroot}/usr/bin/lhookctl", "0755", "macho", "container"),
    ([rdir / "tweaks/l8sepbag", rdir / "usr/bin/l8sepbag"], f"{jbroot}/usr/bin/l8sepbag", "0755", "macho", "container"),
    ([rdir / "usr/local/bin/l8boot", rdir / "l8boot", siblings_parent / "boothelper/l8boot"], "/mnt1/usr/local/bin/l8boot", "0755", "macho", "container"),
    ([rdir / "usr/local/bin/l8roothide", rdir / "l8roothide", siblings_parent / "roothide/l8roothide"], "/mnt1/usr/local/bin/l8roothide", "0755", "macho", "container"),
    ([rdir / "usr/local/bin/l8reboot", rdir / "l8reboot", siblings_parent / "reboot/l8reboot"], "/mnt1/usr/local/bin/l8reboot", "0755", "macho", "reboot"),
    ([rdir / "usr/local/bin/pfwatch", rdir / "pfwatch", siblings_parent / "photoforce/pfwatch"], "/mnt1/usr/local/bin/pfwatch", "0755", "macho", "skip"),
    ([rdir / "usr/local/bin/ddiwatch", rdir / "ddiwatch", siblings_parent / "ddiwatch/ddiwatch"], "/mnt1/usr/local/bin/ddiwatch", "0755", "macho", "skip"),
    ([rdir / "usr/local/bin/personaalloc", rdir / "personaalloc", siblings_parent / "spawnprobe/personaalloc"], "/mnt1/usr/local/bin/personaalloc", "0755", "macho", "skip"),
    ([rdir / "usr/local/bin/jbboot.sh", rdir / "jbboot.sh", siblings_parent / "boot/jbboot.sh"], "/mnt1/usr/local/bin/jbboot.sh", "0755", "text", "skip"),
]
for dylib_name in (
    "l8keychain.dylib",
    "l8trustd.dylib",
    "l8coreauth.dylib",
    "l8fdr.dylib",
    "l8pair.dylib",
    "l8remotepairing.dylib",
    "l8usermanager.dylib",
):
    specs.append(([rdir / dylib_name, rdir / "usr/lib" / dylib_name], f"/mnt1/usr/lib/{dylib_name}", "0755", "macho", "none"))

if jb_mode == "roothide":
    specs.append(([rdir / "tweaks/libroot.dylib", rdir / "usr/lib/libroot.dylib"], f"{jbroot}/usr/lib/libroot.dylib", "0755", "macho", "none"))

rows = []
seen_dsts = set()
explicit_mode = rdir == (Path(os.environ.get("BUNDLE_DIR", "")) / "runtime-overlay")
for candidates, dst, mode, kind, ent in specs:
    # Only scan fallback sibling helpers if explicit --runtime-dir is NOT just a minimal custom runtime-overlay directory
    chosen = None
    for cand in candidates:
        if rdir.name == "runtime-overlay" and cand.parent not in (rdir, rdir / "usr/lib", rdir / "usr/local/bin", rdir / "usr/bin", rdir / "tweaks", rdir / "tweaks/TweakInject"):
            continue
        chosen = resolve_non_symlink(cand)
        if chosen is not None:
            break
    if chosen is not None:
        if dst in seen_dsts:
            raise SystemExit(f"[!] duplicate runtime overlay target {dst}")
        seen_dsts.add(dst)
        sha = hashlib.sha256(chosen.read_bytes()).hexdigest()
        rows.append(f"{chosen}\t{dst}\t{mode}\t{kind}\t{sha}\t{ent}\n")

for sub_dir in (rdir / "tweaks/TweakInject", rdir / "usr/lib/TweakInject"):
    if sub_dir.is_symlink():
        raise SystemExit(f"[!] runtime TweakInject directory must not be a symlink: {sub_dir}")
    if not sub_dir.is_dir():
        continue
    for item in sorted(sub_dir.iterdir(), key=lambda p: p.name):
        if item.name.startswith("."):
            continue
        chosen = resolve_non_symlink(item)
        if chosen is None:
            continue
        dst = f"{jbroot}/usr/lib/TweakInject/{item.name}"
        if dst in seen_dsts:
            continue
        seen_dsts.add(dst)
        if item.suffix == ".dylib":
            kind, mode = "macho", "0755"
        elif item.suffix == ".plist":
            kind, mode = "plist", "0644"
        else:
            continue
        sha = hashlib.sha256(chosen.read_bytes()).hexdigest()
        rows.append(f"{chosen}\t{dst}\t{mode}\t{kind}\t{sha}\tnone\n")

out_tsv.write_text("".join(rows), encoding="utf-8")
PY
    while IFS=$'\t' read -r r_src r_dst r_mode r_kind r_sha r_ent; do
        [[ -n "$r_src" ]] || continue
        verify_host_runtime_item "$r_src" "$r_kind" "$r_ent" || exit 1
    done < "$out_tsv"
}

check_runtime_overlay_state() {
    [[ -s "$WORK_TMP/runtime_entries.tsv" ]] || return 0
    local r_src r_dst r_mode r_kind r_sha r_ent r_meta r_rb r_got r_want_sym r_count=0
    while IFS=$'\t' read -r r_src r_dst r_mode r_kind r_sha r_ent; do
        [[ -n "$r_dst" ]] || continue
        r_want_sym="-rw-r--r--"
        [[ "$r_mode" == "0755" ]] && r_want_sym="-rwxr-xr-x"
        r_meta="$(ssh_run "REMOTE_IS_MOCKED='$REMOTE_IS_MOCKED' P='$r_dst' WANT_M='$r_want_sym'"'
case "$P" in
    /mnt1/*) _root=/mnt1; _rest=${P#/mnt1/} ;;
    /mnt2/*) _root=/mnt2; _rest=${P#/mnt2/} ;;
    *) echo BAD_ROOT; exit 0 ;;
esac
_cur=$_root
_parent=${_rest%/*}
if [ "$_parent" != "$_rest" ]; then
    _old_ifs=$IFS; IFS=/
    for _seg in $_parent; do
        [ -n "$_seg" ] || continue
        _cur="$_cur/$_seg"
        if [ -L "$_cur" ]; then
            IFS=$_old_ifs; echo "ANCESTOR_SYMLINK"; exit 0
        fi
    done
    IFS=$_old_ifs
fi
if [ -L "$P" ]; then echo SYMLINK; exit 0; fi
if [ ! -f "$P" ]; then echo ABSENT; exit 0; fi
_ls=$(ls -ldn "$P" 2>/dev/null) || { echo STAT_ERR; exit 0; }
set -- $_ls
_m=${1%[.+@]}
if [ "$_m" != "$WANT_M" ]; then echo "MODE:$_m"; exit 0; fi
if [ "$REMOTE_IS_MOCKED" != 1 ] && { [ "${3:-}" != 0 ] || [ "${4:-}" != 0 ]; }; then
    echo "OWNER:${3:-?}:${4:-?}"; exit 0
fi
echo OK' | tr -d ' \r')"
        if [[ "$r_meta" != "OK" ]]; then
            echo "[!] runtime payload check failed at $r_dst: ${r_meta:-UNKNOWN}" >&2
            exit 1
        fi
        r_rb="$WORK_TMP/rt_chk_${r_count}.bin"
        ssh_run "/bin/cat '$r_dst' 2>/dev/null || cat '$r_dst'" > "$r_rb"
        r_got="$(shasum -a 256 "$r_rb" | awk '{print $1}')"
        if [[ ! -s "$r_rb" || "$r_got" != "$r_sha" ]]; then
            echo "[!] runtime payload SHA-256 mismatch at $r_dst (got ${r_got:-empty}, expected $r_sha)" >&2
            exit 1
        fi
        if [[ "$r_kind" == "macho" ]]; then
            codesign -v "$r_rb" >/dev/null 2>&1 || { echo "[!] runtime readback signature invalid: $r_dst" >&2; exit 1; }
        fi
        if [[ "$r_dst" == "/mnt1/usr/local/bin/l8reboot" ]]; then
            local p_meta p_rb p_got
            p_meta="$(ssh_run "REMOTE_IS_MOCKED='$REMOTE_IS_MOCKED'"'
P=/mnt2/root/.liter8/l8reboot.sha256
if [ -L /mnt2/root ] || [ -L /mnt2/root/.liter8 ] || [ -L "$P" ]; then echo SYMLINK; exit 0; fi
if [ ! -f "$P" ]; then echo ABSENT; exit 0; fi
_ls=$(ls -ldn "$P" 2>/dev/null) || { echo STAT_ERR; exit 0; }
set -- $_ls
_m=${1%[.+@]}
if [ "$_m" != "-rw-------" ]; then echo "MODE:$_m"; exit 0; fi
if [ "$REMOTE_IS_MOCKED" != 1 ] && { [ "${3:-}" != 0 ] || [ "${4:-}" != 0 ]; }; then
    echo "OWNER:${3:-?}:${4:-?}"; exit 0
fi
echo OK' | tr -d ' \r')"
            if [[ "$p_meta" != "OK" ]]; then
                echo "[!] l8reboot pin check failed at /mnt2/root/.liter8/l8reboot.sha256: ${p_meta:-UNKNOWN}" >&2
                exit 1
            fi
            p_rb="$WORK_TMP/l8reboot.sha256.chk"
            ssh_run "/bin/cat /mnt2/root/.liter8/l8reboot.sha256 2>/dev/null || cat /mnt2/root/.liter8/l8reboot.sha256" > "$p_rb"
            p_got="$(tr -d '\r\n' < "$p_rb")"
            if [[ "$p_got" != "$r_sha" ]]; then
                echo "[!] /mnt2/root/.liter8/l8reboot.sha256 mismatch (got ${p_got:-empty}, expected $r_sha)" >&2
                exit 1
            fi
        fi
        r_count=$((r_count + 1))
    done < "$WORK_TMP/runtime_entries.tsv"
    echo "    [+] all $r_count runtime payload file(s) verified (SHA-256 + mode + signature)"
}

apply_runtime_overlay() {
    [[ -s "$WORK_TMP/runtime_entries.tsv" ]] || return 0
    local r_src r_dst r_mode r_kind r_sha r_ent r_rb r_got r_count=0
    echo "==> deploying incremental runtime payload(s)"
    while IFS=$'\t' read -r r_src r_dst r_mode r_kind r_sha r_ent; do
        [[ -n "$r_dst" ]] || continue
        local r_dir="${r_dst:h}" r_staged="${r_dst}.liter8-new" r_orig="${r_dst}.liter8-hybrid27-orig"
        ssh_run "DIR='$r_dir' P='$r_dst' ORIG='$r_orig' STAGED='$r_staged' STATE=/mnt1/usr/lib/.liter8-hybrid27-donor.state"'
case "$DIR" in
    /mnt1/*) _root=/mnt1; _rest=${DIR#/mnt1/} ;;
    /mnt2/*) _root=/mnt2; _rest=${DIR#/mnt2/} ;;
    *) echo "[!] unsafe runtime parent $DIR" >&2; exit 1 ;;
esac
_cur=$_root
_old_ifs=$IFS; IFS=/
for _seg in $_rest; do
    [ -n "$_seg" ] || continue
    _cur="$_cur/$_seg"
    if [ -L "$_cur" ]; then
        IFS=$_old_ifs
        echo "[!] symlink blocks runtime ancestor $_cur" >&2
        exit 1
    fi
    if [ -e "$_cur" ] && [ ! -d "$_cur" ]; then
        IFS=$_old_ifs
        echo "[!] non-directory blocks runtime ancestor $_cur" >&2
        exit 1
    fi
done
IFS=$_old_ifs
[ ! -L "$DIR" ] || { echo "[!] symlink blocks runtime parent $DIR" >&2; exit 1; }
mkdir -p "$DIR" || exit 1
if [ -L "$P" ] || [ -d "$P" ]; then echo "[!] unsafe target at $P" >&2; exit 1; fi
if [ -L "$ORIG" ] || [ -d "$ORIG" ]; then echo "[!] unsafe backup at $ORIG" >&2; exit 1; fi
rm -f "$STAGED"
if [ -f "$P" ] && [ ! -f "$ORIG" ]; then
    if [ ! -f "$STATE" ] || ! grep -Fx "RUNTIME_REMOVE:$P" "$STATE" >/dev/null 2>&1; then
        cp -p "$P" "$ORIG" || exit 1
        chown -h 0:0 "$ORIG" || exit 1
    fi
fi'
        scp_put "$r_src" "$r_staged"
        r_rb="$WORK_TMP/rt_stage_${r_count}.bin"
        ssh_run "/bin/cat '$r_staged' 2>/dev/null || cat '$r_staged'" > "$r_rb"
        r_got="$(shasum -a 256 "$r_rb" | awk '{print $1}')"
        if [[ ! -s "$r_rb" || "$r_got" != "$r_sha" ]]; then
            echo "[!] staged runtime readback mismatch for $r_dst (got ${r_got:-empty}, expected $r_sha)" >&2
            exit 1
        fi
        ssh_run "P='$r_dst' ORIG='$r_orig' STAGED='$r_staged' MODE='$r_mode' STATE=/mnt1/usr/lib/.liter8-hybrid27-donor.state"'
chown -h 0:0 "$STAGED" && chmod "$MODE" "$STAGED" && mv -f "$STAGED" "$P" || exit 1
if [ -f "$ORIG" ]; then
    tag="RUNTIME_RESTORE:$P"
    other="RUNTIME_REMOVE:$P"
else
    tag="RUNTIME_REMOVE:$P"
    other="RUNTIME_RESTORE:$P"
fi
if [ ! -f "$STATE" ] || { ! grep -Fx "$tag" "$STATE" >/dev/null 2>&1 && ! grep -Fx "$other" "$STATE" >/dev/null 2>&1; }; then
    printf "%s\n" "$tag" >> "$STATE" && chmod 0600 "$STATE" && chown -h 0:0 "$STATE"
fi'
        r_rb="$WORK_TMP/rt_live_${r_count}.bin"
        ssh_run "/bin/cat '$r_dst' 2>/dev/null || cat '$r_dst'" > "$r_rb"
        r_got="$(shasum -a 256 "$r_rb" | awk '{print $1}')"
        if [[ ! -s "$r_rb" || "$r_got" != "$r_sha" ]]; then
            echo "[!] live runtime readback mismatch for $r_dst" >&2
            exit 1
        fi
        if [[ "$r_kind" == "macho" ]]; then
            codesign -v "$r_rb" >/dev/null 2>&1 || { echo "[!] live runtime signature invalid: $r_dst" >&2; exit 1; }
        fi
        if [[ "$r_dst" == "/mnt1/usr/local/bin/l8reboot" ]]; then
            local pin_local="$WORK_TMP/l8reboot.sha256"
            local pin_rb="$WORK_TMP/l8reboot.sha256.readback"
            printf '%s\n' "$r_sha" > "$pin_local"
            ssh_run '
if [ -L /mnt2/root ]; then echo "[!] symlink /mnt2/root" >&2; exit 1; fi
if [ -L /mnt2/root/.liter8 ]; then echo "[!] symlink /mnt2/root/.liter8" >&2; exit 1; fi
if [ -e /mnt2/root/.liter8 ] && [ ! -d /mnt2/root/.liter8 ]; then echo "[!] /mnt2/root/.liter8 is not a directory" >&2; exit 1; fi
mkdir -p /mnt2/root/.liter8 || exit 1
chown -h 0:0 /mnt2/root/.liter8 && chmod 0700 /mnt2/root/.liter8 || exit 1
rm -f /mnt2/root/.liter8/l8reboot.sha256.liter8-new || exit 1'
            scp_put "$pin_local" "/mnt2/root/.liter8/l8reboot.sha256.liter8-new"
            ssh_run '
if [ -L /mnt2/root/.liter8/l8reboot.sha256.liter8-new ]; then echo "[!] symlink staged l8reboot.sha256" >&2; exit 1; fi
if [ -d /mnt2/root/.liter8/l8reboot.sha256 ]; then echo "[!] /mnt2/root/.liter8/l8reboot.sha256 is a directory" >&2; exit 1; fi
chown -h 0:0 /mnt2/root/.liter8/l8reboot.sha256.liter8-new && chmod 0600 /mnt2/root/.liter8/l8reboot.sha256.liter8-new && mv -f /mnt2/root/.liter8/l8reboot.sha256.liter8-new /mnt2/root/.liter8/l8reboot.sha256 || exit 1'
            ssh_run "/bin/cat /mnt2/root/.liter8/l8reboot.sha256 2>/dev/null || cat /mnt2/root/.liter8/l8reboot.sha256" > "$pin_rb"
            if ! cmp -s "$pin_local" "$pin_rb"; then
                echo "[!] /mnt2/root/.liter8/l8reboot.sha256 readback mismatch" >&2
                exit 1
            fi
            echo "    [+] pinned /mnt2/root/.liter8/l8reboot.sha256 ($r_sha)"
        fi
        r_count=$((r_count + 1))
    done < "$WORK_TMP/runtime_entries.tsv"
    echo "    [+] deployed and verified $r_count runtime payload file(s)"
}

verify_preboot_cryptex_headers() {
    local probe_mode="${1:-0}"
    local c_manifest="${BUNDLE_DIR}/preboot-stage/hybrid-cryptex-manifest.json"
    [[ -f "$c_manifest" ]] || return 0
    python3 - "$c_manifest" "$WORK_TMP/cryptex_dsc_checks.tsv" <<'PY'
import json
import sys
from pathlib import Path

manifest = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
rows = []
dsc = manifest.get("dsc") or {}
primary = dsc.get("primaryFile")
primary_sha = dsc.get("primaryHeaderSHA256")
primary_n = dsc.get("primaryHeaderBytesHashed", 65536)
if isinstance(primary, str) and isinstance(primary_sha, str) and primary:
    rows.append(f"optional\tCryptexes/OS/{primary}\t{primary_n}\t{primary_sha}\n")
# Ordered so later patches on the same subcache (e.g. telephony after baseband on .19)
# supersede earlier intermediate header digests for that target.
patch_keys = (
    ("required_va", "dscA12VAMaskPatch"),
    ("required_bb", "dscA12BasebandBootStrategyPatch"),
    ("required_tel", "dscA12TelephonyCapabilitiesPatch"),
    ("required_cam_data", "dscA12CameraCapsDataPatch"),
    ("required_cam_avf", "dscA12CameraCapsAVFPatch"),
    ("required_cam_cm", "dscA12CameraCapsCMPatch"),
    ("required_sb", "dscUnencryptedSplashBoardProtClassPatch"),
)
required_by_target = {}
for kind, key in patch_keys:
    entry = manifest.get(key) or {}
    if entry.get("applied") is True:
        target = entry.get("target")
        post_sha = entry.get("postPatchHeadSHA256")
        nbytes = entry.get("headerBytesHashed", 65536)
        if isinstance(target, str) and isinstance(post_sha, str):
            required_by_target[target] = f"{kind}\t{target}\t{nbytes}\t{post_sha}\n"
rows.extend(required_by_target.values())
Path(sys.argv[2]).write_text("".join(rows), encoding="utf-8")
PY
    [[ -s "$WORK_TMP/cryptex_dsc_checks.tsv" ]] || return 0
    local mnt6_os_present
    mnt6_os_present="$(ssh_run '[ -d /mnt6/Cryptexes/OS ] && echo 1 || echo 0' | tr -d ' \r')"
    if [[ "$mnt6_os_present" != "1" ]]; then
        if [[ "$probe_mode" == "1" ]]; then
            return 2
        fi
        return 0
    fi
    local c_kind c_rel c_n c_sha has_file dd_out got_head
    while IFS=$'\t' read -r c_kind c_rel c_n c_sha; do
        [[ -n "$c_rel" ]] || continue
        has_file="$(ssh_run "if [ -f '/mnt6/$c_rel' ] && [ ! -L '/mnt6/$c_rel' ]; then echo 1; elif [ -L '/mnt6/$c_rel' ]; then echo SYM; else echo 0; fi" | tr -d ' \r')"
        if [[ "$has_file" == "SYM" ]]; then
            echo "[!] unexpected symlink at /mnt6/$c_rel" >&2
            exit 1
        elif [[ "$has_file" == "0" ]]; then
            if [[ "$c_kind" == required_* ]]; then
                if [[ "$probe_mode" == "1" ]]; then
                    return 2
                fi
                echo "[!] missing patched Cryptex subcache /mnt6/$c_rel" >&2
                exit 1
            fi
            if [[ "$probe_mode" == "1" ]]; then
                return 2
            fi
            continue
        fi
        dd_out="$WORK_TMP/dsc_head.bin"
        ssh_run "dd if='/mnt6/$c_rel' bs=${c_n} count=1 2>/dev/null" > "$dd_out"
        got_head="$(shasum -a 256 "$dd_out" | awk '{print $1}')"
        if [[ "$got_head" != "$c_sha" ]]; then
            if [[ "$probe_mode" == "1" ]]; then
                return 2
            fi
            echo "[!] Preboot /mnt6/$c_rel header SHA-256 mismatch (got $got_head, expected $c_sha)" >&2
            exit 1
        fi
    done < "$WORK_TMP/cryptex_dsc_checks.tsv"
    if [[ "$probe_mode" != "1" ]]; then
        echo "    [+] Preboot Cryptex DSC headers verified"
    fi
    return 0
}

sync_preboot_cryptex_if_needed() {
    local preboot_stage="${BUNDLE_DIR}/preboot-stage"
    [[ -d "$preboot_stage/Cryptexes/OS" && ! -L "$preboot_stage/Cryptexes/OS" ]] || return 0
    local should_sync="$SYNC_CRYPTEX"
    if [[ "$should_sync" != "1" && -f "$preboot_stage/hybrid-cryptex-manifest.json" ]]; then
        local dsc_patched
        dsc_patched="$(python3 -c 'import json, sys; m = json.loads(open(sys.argv[1]).read()); keys = ("dscA12VAMaskPatch", "dscA12BasebandBootStrategyPatch", "dscA12TelephonyCapabilitiesPatch", "dscA12CameraCapsDataPatch", "dscA12CameraCapsAVFPatch", "dscA12CameraCapsCMPatch", "dscUnencryptedSplashBoardProtClassPatch"); print("1" if any((m.get(k) or {}).get("applied") is True for k in keys) else "0")' "$preboot_stage/hybrid-cryptex-manifest.json")"
        if [[ "$dsc_patched" == "1" ]]; then
            if ! verify_preboot_cryptex_headers 1; then
                should_sync=1
            fi
        fi
    fi
    [[ "$should_sync" == "1" ]] || return 0
    local cryptex_canary_hits
    cryptex_canary_hits="$(find "$preboot_stage" -maxdepth 3 -name 'cryptex1*' 2>/dev/null || true)"
    if [[ -n "$cryptex_canary_hits" ]]; then
        echo "[!] forbidden cryptex1 canary found under $preboot_stage" >&2
        exit 1
    fi
    echo "==> syncing Preboot Cryptexes to /mnt6/Cryptexes (no cryptex1 canary)"
    ssh_run '
[ ! -L /mnt6/Cryptexes ] || { echo "[!] /mnt6/Cryptexes is a symlink" >&2; exit 1; }
rm -rf /mnt6/.Cryptexes.liter8-stage && mkdir -p /mnt6/.Cryptexes.liter8-stage || exit 1'
    python3 "$REPO_ROOT/scripts/hybrid_rootfs.py" pack-root-tar --src "$preboot_stage/Cryptexes" --out - \
        | ssh_run "umask 022 && cd /mnt6/.Cryptexes.liter8-stage && tar xf - --numeric-owner 2>/dev/null || (cd /mnt6/.Cryptexes.liter8-stage && tar xf -)"
    ssh_run '
[ -d /mnt6/.Cryptexes.liter8-stage/OS ] || { echo "[!] staged /mnt6/.Cryptexes.liter8-stage/OS missing" >&2; exit 1; }
chown -Rh 0:0 /mnt6/.Cryptexes.liter8-stage || exit 1
rm -rf /mnt6/.Cryptexes.liter8-prev
if [ -e /mnt6/Cryptexes ]; then
    mv -f /mnt6/Cryptexes /mnt6/.Cryptexes.liter8-prev || exit 1
fi
mv -f /mnt6/.Cryptexes.liter8-stage /mnt6/Cryptexes || exit 1
rm -rf /mnt6/.Cryptexes.liter8-prev'
    verify_preboot_cryptex_headers
}

BUNDLE_DIR="${BUNDLE_DIR}" prepare_runtime_overlay_list

if [[ "$MODE" == "check" ]]; then
    echo "==> dry-run check of hybrid27 deployment"
    ssh_run "ls -la /mnt1/usr/lib/l8hybrid27.dylib /mnt1/usr/lib/.liter8-hybrid27-pid1 '${DATA_JBROOT}/.liter8-hybrid27' 2>&1 || true"

    ssh_run "REMOTE_IS_MOCKED='$REMOTE_IS_MOCKED'
MNT1=/mnt1
JB_HYBRID_MARKER='${DATA_JBROOT}/.liter8-hybrid27'
MNT6_CRYPTEX=/mnt6/Cryptexes"'
NEED_UID0=1
if [ "$REMOTE_IS_MOCKED" = 1 ] && command -v id >/dev/null 2>&1; then
    _ruid=$(id -u 2>/dev/null || true)
    if [ -n "$_ruid" ] && [ "$_ruid" != 0 ]; then
        NEED_UID0=0
    fi
fi
check_owner_00() {
    _p=$1
    [ "$NEED_UID0" = 1 ] || return 0
    _ls=$(ls -ldn "$_p" 2>/dev/null) || { echo "[!] ls -ldn failed for $_p" >&2; return 1; }
    set -- $_ls
    _uid=${3:-}
    _gid=${4:-}
    if [ "$_uid" != 0 ] || [ "$_gid" != 0 ]; then
        echo "[!] bad ownership on $_p: ${_uid:-?}:${_gid:-?} (expected 0:0)" >&2
        return 1
    fi
    return 0
}
for p in "$MNT1/usr/lib/l8hybrid27.dylib" "$MNT1/usr/lib/.liter8-hybrid27-pid1" "$JB_HYBRID_MARKER"; do
    if [ -L "$p" ]; then
        echo "[!] unexpected symlink at $p" >&2
        exit 1
    fi
    if [ -e "$p" ]; then
        check_owner_00 "$p" || exit 1
    fi
done
while IFS= read -r rel || [ -n "$rel" ]; do
    [ -n "$rel" ] || continue
    p="$MNT1/$rel"
    if [ -L "$p" ]; then
        echo "[!] unexpected symlink at $p" >&2
        exit 1
    fi
    if [ -e "$p" ]; then
        check_owner_00 "$p" || exit 1
    fi
done
if [ -L "$MNT6_CRYPTEX" ]; then
    echo "[!] unexpected symlink at $MNT6_CRYPTEX" >&2
    exit 1
fi
if [ -e "$MNT6_CRYPTEX" ]; then
    check_owner_00 "$MNT6_CRYPTEX" || exit 1
    for sub in OS App; do
        cp="$MNT6_CRYPTEX/$sub"
        if [ -L "$cp" ]; then
            echo "[!] unexpected symlink at $cp" >&2
            exit 1
        fi
        if [ -e "$cp" ]; then
            if [ "$NEED_UID0" = 1 ]; then
                find "$cp" | while IFS= read -r fp || [ -n "$fp" ]; do
                    check_owner_00 "$fp" || exit 1
                done || exit 1
            fi
        fi
    done
fi
' < "$WORK_TMP/donor_reg_relpaths.txt"

    if [[ -s "$WORK_TMP/donor_symlinks.tsv" ]]; then
        ssh_run "REMOTE_IS_MOCKED='$REMOTE_IS_MOCKED'"'
NEED_UID0=1
if [ "$REMOTE_IS_MOCKED" = 1 ] && command -v id >/dev/null 2>&1; then
    _ruid=$(id -u 2>/dev/null || true)
    if [ -n "$_ruid" ] && [ "$_ruid" != 0 ]; then
        NEED_UID0=0
    fi
fi
while IFS="$(printf "\t")" read -r rel want || [ -n "$rel" ]; do
    [ -n "$rel" ] || continue
    p="/mnt1/$rel"
    if [ -e "$p" ] && [ ! -L "$p" ]; then
        echo "[!] expected symlink at $p, found non-symlink" >&2
        exit 1
    fi
    if [ -L "$p" ]; then
        if [ "$NEED_UID0" = 1 ]; then
            _ls=$(ls -ldn "$p" 2>/dev/null) || exit 1
            set -- $_ls
            if [ "${3:-}" != 0 ] || [ "${4:-}" != 0 ]; then
                echo "[!] bad ownership on $p: ${3:-?}:${4:-?} (expected 0:0)" >&2
                exit 1
            fi
        fi
        got=$(readlink "$p") || exit 1
        if [ "$got" != "$want" ]; then
            echo "[!] symlink mismatch on $p: got $got, expected $want" >&2
            exit 1
        fi
    fi
done
' < "$WORK_TMP/donor_symlinks.tsv"
    fi

    verify_preboot_cryptex_headers

    if (( DONOR_FILE_COUNT > 0 )); then
        installed_donor="$(ssh_run "cd /mnt1 && any=0 && while IFS= read -r r || [ -n \"\$r\" ]; do if [ -e \"\$r\" ] || [ -L \"\$r\" ]; then any=1; fi; done && echo \$any" < "$WORK_TMP/donor_relpaths.txt" | tr -d ' \r')"
        if [[ "$installed_donor" == "1" ]]; then
            verify_donor_readback
            echo "    [+] installed donor overlay files verified (SHA-256 + ownership)"
        fi
    fi

    check_runtime_overlay_state
    echo "[+] hybrid-provision --check completed (no changes made)"
    exit 0
fi

# Reconcile obsolete donor files/symlinks tracked in previous state that are absent from the new manifest.
ssh_run '
STATE=/mnt1/usr/lib/.liter8-hybrid27-donor.state
[ ! -L "$STATE" ] || { echo "[!] unsafe symlink at $STATE" >&2; exit 1; }
if [ -f "$STATE" ]; then
    WANT_RELS=""
    while IFS= read -r r || [ -n "$r" ]; do
        [ -n "$r" ] && WANT_RELS="$WANT_RELS
$r"
    done
    has_want() {
        case "$WANT_RELS" in *"
$1
"*|*"
$1") return 0 ;; *) return 1 ;; esac
    }
    STATE_KEEP=/mnt1/usr/lib/.liter8-hybrid27-donor.state.reconcile
    : > "$STATE_KEEP" || exit 1
    RMDIRS=""
    while IFS= read -r entry || [ -n "$entry" ]; do
        case "$entry" in
            RESTORE:*)
                rel=${entry#RESTORE:}
                if has_want "$rel"; then
                    printf "%s\n" "$entry" >> "$STATE_KEEP"
                else
                    case "$rel" in ""|/*|*..*|*\\*) continue ;; esac
                    if [ -f "/mnt1/${rel}.liter8-hybrid27-orig" ] && [ ! -L "/mnt1/${rel}.liter8-hybrid27-orig" ]; then
                        mv -f "/mnt1/${rel}.liter8-hybrid27-orig" "/mnt1/$rel" || exit 1
                        chown -h 0:0 "/mnt1/$rel" || exit 1
                    fi
                fi
                ;;
            RESTORE_LINK:*)
                payload=${entry#RESTORE_LINK:}
                rel=${payload%%	*}
                target=${payload#*	}
                if has_want "$rel"; then
                    printf "%s\n" "$entry" >> "$STATE_KEEP"
                else
                    case "$rel" in ""|/*|*..*|*\\*) continue ;; esac
                    [ -n "$target" ] || continue
                    rm -f "/mnt1/$rel"
                    ln -s "$target" "/mnt1/$rel" || exit 1
                    chown -h 0:0 "/mnt1/$rel" || exit 1
                fi
                ;;
            REMOVE:*)
                rel=${entry#REMOVE:}
                if has_want "$rel"; then
                    printf "%s\n" "$entry" >> "$STATE_KEEP"
                else
                    case "$rel" in ""|/*|*..*|*\\*) continue ;; esac
                    rm -f "/mnt1/$rel" "/mnt1/${rel}.liter8-hybrid27-orig"
                fi
                ;;
            RMDIR:*)
                rel=${entry#RMDIR:}
                case "$rel" in ""|/*|*..*|*\\*) continue ;; esac
                RMDIRS="$rel
$RMDIRS"
                printf "%s\n" "$entry" >> "$STATE_KEEP"
                ;;
            *)
                [ -n "$entry" ] && printf "%s\n" "$entry" >> "$STATE_KEEP"
                ;;
        esac
    done < "$STATE"
    chmod 0600 "$STATE_KEEP" && chown -h 0:0 "$STATE_KEEP" && mv -f "$STATE_KEEP" "$STATE"
fi
' < "$WORK_TMP/donor_relpaths.txt"

if (( DONOR_FILE_COUNT > 0 )); then
    echo "==> preparing /mnt1 backups and parent directories for $DONOR_FILE_COUNT donor file(s)"
    ssh_run '
STATE=/mnt1/usr/lib/.liter8-hybrid27-donor.state
STATE_NEW=/mnt1/usr/lib/.liter8-hybrid27-donor.state.new
[ -d /mnt1/usr/lib ] && [ ! -L /mnt1/usr/lib ] || { echo "[!] /mnt1/usr/lib missing or symlink" >&2; exit 1; }
[ ! -L "$STATE" ] || { echo "[!] unsafe symlink at $STATE" >&2; exit 1; }
: > "$STATE_NEW" || exit 1
state_has_line() {
    [ -f "$STATE" ] && grep -Fx "$1" "$STATE" >/dev/null 2>&1
}
if state_has_line "DYLIB_RESTORE"; then
    printf "%s\n" "DYLIB_RESTORE" >> "$STATE_NEW"
elif state_has_line "DYLIB_REMOVE"; then
    printf "%s\n" "DYLIB_REMOVE" >> "$STATE_NEW"
fi
if [ -f "$STATE" ]; then
    grep -E "^RUNTIME_(RESTORE|REMOVE):" "$STATE" >> "$STATE_NEW" 2>/dev/null || true
fi
while IFS= read -r item || [ -n "$item" ]; do
    case "$item" in
        "D "*)
            rel=${item#"D "}
            target="/mnt1/$rel"
            if [ -L "$target" ]; then
                echo "[!] refusing donor directory symlink: $target" >&2
                rm -f "$STATE_NEW"; exit 1
            fi
            if [ -e "$target" ]; then
                if [ ! -d "$target" ]; then
                    echo "[!] donor directory path is not a directory: $target" >&2
                    rm -f "$STATE_NEW"; exit 1
                fi
                if state_has_line "RMDIR:$rel"; then
                    chown -h 0:0 "$target" || { rm -f "$STATE_NEW"; exit 1; }
                    printf "RMDIR:%s\n" "$rel" >> "$STATE_NEW"
                fi
            else
                mkdir -p "$target" || { rm -f "$STATE_NEW"; exit 1; }
                chown -h 0:0 "$target" || { rm -f "$STATE_NEW"; exit 1; }
                printf "RMDIR:%s\n" "$rel" >> "$STATE_NEW"
            fi
            ;;
        "F "*)
            rel=${item#"F "}
            target="/mnt1/$rel"
            orig="${target}.liter8-hybrid27-orig"
            if [ -L "$target" ] || [ -d "$target" ]; then
                echo "[!] refusing to overwrite symlink or directory at $target" >&2
                rm -f "$STATE_NEW"; exit 1
            fi
            if [ -L "$orig" ] || [ -d "$orig" ]; then
                echo "[!] unsafe backup path at $orig" >&2
                rm -f "$STATE_NEW"; exit 1
            fi
            if state_has_line "REMOVE:$rel" && [ ! -e "$orig" ]; then
                printf "REMOVE:%s\n" "$rel" >> "$STATE_NEW"
            elif [ -f "$orig" ] || state_has_line "RESTORE:$rel"; then
                if [ ! -f "$orig" ] && [ -f "$target" ]; then
                    cp -p "$target" "$orig" || { rm -f "$STATE_NEW"; exit 1; }
                    chown -h 0:0 "$orig" || { rm -f "$STATE_NEW"; exit 1; }
                fi
                printf "RESTORE:%s\n" "$rel" >> "$STATE_NEW"
            elif [ -f "$target" ]; then
                cp -p "$target" "$orig" || { rm -f "$STATE_NEW"; exit 1; }
                chown -h 0:0 "$orig" || { rm -f "$STATE_NEW"; exit 1; }
                printf "RESTORE:%s\n" "$rel" >> "$STATE_NEW"
            else
                printf "REMOVE:%s\n" "$rel" >> "$STATE_NEW"
            fi
            ;;
        "S "*)
            payload=${item#"S "}
            rel=${payload%%	*}
            target="/mnt1/$rel"
            orig="${target}.liter8-hybrid27-orig"
            if [ -d "$target" ] && [ ! -L "$target" ]; then
                echo "[!] refusing to replace directory with symlink at $target" >&2
                rm -f "$STATE_NEW"; exit 1
            fi
            if [ -L "$orig" ] || [ -d "$orig" ]; then
                echo "[!] unsafe backup path at $orig" >&2
                rm -f "$STATE_NEW"; exit 1
            fi
            existing_rlink=""
            if [ -f "$STATE" ]; then
                existing_rlink=$(grep -F "RESTORE_LINK:${rel}	" "$STATE" 2>/dev/null | head -n 1 || true)
            fi
            if state_has_line "REMOVE:$rel" && [ ! -e "$orig" ]; then
                printf "REMOVE:%s\n" "$rel" >> "$STATE_NEW"
            elif [ -n "$existing_rlink" ]; then
                printf "%s\n" "$existing_rlink" >> "$STATE_NEW"
            elif [ -f "$orig" ] || state_has_line "RESTORE:$rel"; then
                if [ ! -f "$orig" ] && [ -f "$target" ] && [ ! -L "$target" ]; then
                    cp -p "$target" "$orig" || { rm -f "$STATE_NEW"; exit 1; }
                    chown -h 0:0 "$orig" || { rm -f "$STATE_NEW"; exit 1; }
                fi
                printf "RESTORE:%s\n" "$rel" >> "$STATE_NEW"
            elif [ -L "$target" ]; then
                old_link=$(readlink "$target") || { rm -f "$STATE_NEW"; exit 1; }
                printf "RESTORE_LINK:%s\t%s\n" "$rel" "$old_link" >> "$STATE_NEW"
            elif [ -f "$target" ]; then
                cp -p "$target" "$orig" || { rm -f "$STATE_NEW"; exit 1; }
                chown -h 0:0 "$orig" || { rm -f "$STATE_NEW"; exit 1; }
                printf "RESTORE:%s\n" "$rel" >> "$STATE_NEW"
            else
                printf "REMOVE:%s\n" "$rel" >> "$STATE_NEW"
            fi
            if [ -L "$target" ] || [ -f "$target" ]; then
                rm -f "$target" || { rm -f "$STATE_NEW"; exit 1; }
            fi
            ;;
    esac
done
chmod 0600 "$STATE_NEW" && chown -h 0:0 "$STATE_NEW" && mv -f "$STATE_NEW" "$STATE"
' < "$WORK_TMP/donor_prep.txt"

    echo "==> deploying donor overlay files to /mnt1"
    python3 -c 'import sys; from pathlib import Path; Path(sys.argv[1]).write_bytes(b"\0" * 1024)' "$WORK_TMP/empty.tar"
    if ssh_run "tar tf - --numeric-owner >/dev/null 2>&1" < "$WORK_TMP/empty.tar"; then
        ssh_run "umask 022 && cd /mnt1 && tar xf - --numeric-owner" < "$WORK_TMP/donor.tar"
    else
        ssh_run "umask 022 && cd /mnt1 && tar xf -" < "$WORK_TMP/donor.tar"
    fi

    ssh_run '
STATE=/mnt1/usr/lib/.liter8-hybrid27-donor.state
while IFS= read -r item || [ -n "$item" ]; do
    case "$item" in
        "D "*)
            rel=${item#"D "}
            if [ -f "$STATE" ] && grep -Fx "RMDIR:$rel" "$STATE" >/dev/null 2>&1; then
                chown -h 0:0 "/mnt1/$rel" || exit 1
            fi
            ;;
        "F "*)
            rel=${item#"F "}
            chown -h 0:0 "/mnt1/$rel" || exit 1
            ;;
        "S "*)
            payload=${item#"S "}
            rel=${payload%%	*}
            chown -h 0:0 "/mnt1/$rel" || exit 1
            ;;
    esac
done
' < "$WORK_TMP/donor_prep.txt"

    echo "==> verifying SHA-256 readback of transplanted donor files"
    verify_donor_readback
    echo "    [+] all $DONOR_FILE_COUNT donor file(s) verified on readback"
fi

sync_preboot_cryptex_if_needed
apply_runtime_overlay

if [[ -n "$DYLIB_PATH" ]]; then
    if [[ ! -f "$DYLIB_PATH" ]] || [[ -L "$DYLIB_PATH" ]]; then
        echo "[!] l8hybrid27.dylib not found or unsafe symlink at $DYLIB_PATH" >&2
        exit 1
    fi
    echo "==> installing /mnt1/usr/lib/l8hybrid27.dylib"
    ssh_run '
DYLIB=/mnt1/usr/lib/l8hybrid27.dylib
ORIG=/mnt1/usr/lib/l8hybrid27.dylib.liter8-hybrid27-orig
STATE=/mnt1/usr/lib/.liter8-hybrid27-donor.state
if [ -L "$DYLIB" ] || [ -d "$DYLIB" ]; then
    echo "[!] unsafe target at $DYLIB" >&2
    exit 1
fi
if [ -L "$ORIG" ] || [ -d "$ORIG" ]; then
    echo "[!] unsafe backup at $ORIG" >&2
    exit 1
fi
if [ -f "$DYLIB" ] && [ ! -f "$ORIG" ]; then
    if [ ! -f "$STATE" ] || ! grep -Fx "DYLIB_REMOVE" "$STATE" >/dev/null 2>&1; then
        cp -p "$DYLIB" "$ORIG" || exit 1
        chown -h 0:0 "$ORIG" || exit 1
    fi
fi
'
    scp_put "$DYLIB_PATH" "/mnt1/usr/lib/l8hybrid27.dylib"
    ssh_run "chown -h 0:0 /mnt1/usr/lib/l8hybrid27.dylib && chmod 0755 /mnt1/usr/lib/l8hybrid27.dylib"

    DYLIB_WANT="$(shasum -a 256 "$DYLIB_PATH" | awk '{print $1}')"
    ssh_run "/bin/cat /mnt1/usr/lib/l8hybrid27.dylib 2>/dev/null || cat /mnt1/usr/lib/l8hybrid27.dylib" > "$WORK_TMP/l8hybrid27.readback"
    DYLIB_GOT="$(shasum -a 256 "$WORK_TMP/l8hybrid27.readback" | awk '{print $1}')"
    if [[ ! -s "$WORK_TMP/l8hybrid27.readback" || "$DYLIB_GOT" != "$DYLIB_WANT" ]]; then
        echo "[!] /mnt1/usr/lib/l8hybrid27.dylib readback SHA-256 mismatch (got ${DYLIB_GOT:-empty}, expected $DYLIB_WANT)" >&2
        exit 1
    fi
    ssh_run '
STATE=/mnt1/usr/lib/.liter8-hybrid27-donor.state
ORIG=/mnt1/usr/lib/l8hybrid27.dylib.liter8-hybrid27-orig
if [ -f "$ORIG" ]; then
    tag="DYLIB_RESTORE"
else
    tag="DYLIB_REMOVE"
fi
if [ ! -f "$STATE" ] || { ! grep -Fx "DYLIB_RESTORE" "$STATE" >/dev/null 2>&1 && ! grep -Fx "DYLIB_REMOVE" "$STATE" >/dev/null 2>&1; }; then
    printf "%s\n" "$tag" >> "$STATE" && chmod 0600 "$STATE" && chown -h 0:0 "$STATE"
fi
'
fi

if [[ "$JB_MODE" == "roothide" ]]; then
    echo "==> arming System PID 1 marker and RootHide Data hybrid27 marker"
    ssh_run "umask 022 && test -d '${DATA_JBROOT}' && test ! -L '${DATA_JBROOT}' && test ! -L /mnt1/usr/lib/.liter8-hybrid27-pid1 && test ! -d /mnt1/usr/lib/.liter8-hybrid27-pid1 && test ! -L '${DATA_JBROOT}/.liter8-hybrid27' && test ! -d '${DATA_JBROOT}/.liter8-hybrid27' && : > /mnt1/usr/lib/.liter8-hybrid27-pid1 && chown -h 0:0 /mnt1/usr/lib/.liter8-hybrid27-pid1 && chmod 0644 /mnt1/usr/lib/.liter8-hybrid27-pid1 && : > '${DATA_JBROOT}/.liter8-hybrid27' && chown -h 0:0 '${DATA_JBROOT}/.liter8-hybrid27' && chmod 0644 '${DATA_JBROOT}/.liter8-hybrid27'"
    ssh_run "JB='${DATA_JBROOT}'; JB_BASE=\"\${JB##*/}\"; DB=\"/mnt2/mobile/Containers/Shared/AppGroup/\${JB_BASE}/var/mobile/Library/Preferences/com.liter8.passcode.db\"; if [ -f \"\$JB/usr/lib/TweakInject/l8localauth.dylib\" ] && [ ! -L \"\$JB/usr/lib/TweakInject/l8localauth.dylib\" ]; then if [ -L \"\$JB/.liter8-localauth\" ] || [ -d \"\$JB/.liter8-localauth\" ]; then echo '[!] unsafe .liter8-localauth marker' >&2; exit 1; elif [ ! -f \"\$JB/.liter8-localauth\" ]; then if [ -f \"\$DB\" ]; then echo '[*] leaving .liter8-localauth disarmed because existing com.liter8.passcode.db was found'; else umask 022 && : > \"\$JB/.liter8-localauth\" && chown -h 0:0 \"\$JB/.liter8-localauth\" && chmod 0644 \"\$JB/.liter8-localauth\" && echo '[+] armed clean RootHide .liter8-localauth marker for hybrid iOS 27 passcode'; fi; fi; fi"
else
    echo "==> arming System PID 1 marker and Data hybrid27 marker"
    ssh_run "umask 022 && mkdir -p /mnt2/jb && test ! -L /mnt2/jb && test ! -L /mnt1/usr/lib/.liter8-hybrid27-pid1 && test ! -d /mnt1/usr/lib/.liter8-hybrid27-pid1 && test ! -L /mnt2/jb/.liter8-hybrid27 && test ! -d /mnt2/jb/.liter8-hybrid27 && chown -h 0:0 /mnt2/jb && : > /mnt1/usr/lib/.liter8-hybrid27-pid1 && chown -h 0:0 /mnt1/usr/lib/.liter8-hybrid27-pid1 && chmod 0644 /mnt1/usr/lib/.liter8-hybrid27-pid1 && : > /mnt2/jb/.liter8-hybrid27 && chown -h 0:0 /mnt2/jb/.liter8-hybrid27 && chmod 0644 /mnt2/jb/.liter8-hybrid27"
    ssh_run "JB=/mnt2/jb; DB=\"\$JB/var/mobile/Library/Preferences/com.liter8.passcode.db\"; if [ -f \"\$JB/usr/lib/TweakInject/l8localauth.dylib\" ] && [ ! -L \"\$JB/usr/lib/TweakInject/l8localauth.dylib\" ]; then if [ -L \"\$JB/.liter8-localauth\" ] || [ -d \"\$JB/.liter8-localauth\" ]; then echo '[!] unsafe .liter8-localauth marker' >&2; exit 1; elif [ ! -f \"\$JB/.liter8-localauth\" ]; then if [ -f \"\$DB\" ]; then echo '[*] leaving .liter8-localauth disarmed because existing com.liter8.passcode.db was found'; else umask 022 && : > \"\$JB/.liter8-localauth\" && chown -h 0:0 \"\$JB/.liter8-localauth\" && chmod 0644 \"\$JB/.liter8-localauth\" && echo '[+] armed clean .liter8-localauth marker for hybrid iOS 27 passcode'; fi; fi; fi"
fi

if [[ "$TRACE_ARM" == "1" ]]; then
    echo "==> arming early-boot hybrid27 trace marker (--trace / LITER8_HYBRID_TRACE=1)"
    ssh_run "umask 022 && test ! -L /mnt1/usr/lib/.liter8-hybrid27-trace && test ! -d /mnt1/usr/lib/.liter8-hybrid27-trace && : > /mnt1/usr/lib/.liter8-hybrid27-trace && chown -h 0:0 /mnt1/usr/lib/.liter8-hybrid27-trace && chmod 0644 /mnt1/usr/lib/.liter8-hybrid27-trace"
else
    ssh_run "if [ -d /mnt1/usr/lib/.liter8-hybrid27-trace ] && [ ! -L /mnt1/usr/lib/.liter8-hybrid27-trace ]; then echo '[!] unsafe directory at /mnt1/usr/lib/.liter8-hybrid27-trace' >&2; exit 1; fi; rm -f /mnt1/usr/lib/.liter8-hybrid27-trace && if [ -d /mnt2/tmp ] && [ ! -L /mnt2/tmp ]; then rm -f /mnt2/tmp/h27-spawn.log; fi"
fi

echo "==> enforcing 0:0 ownership on Preboot Cryptexes (if present)"
ssh_run '
if [ -e /mnt6/Cryptexes ] && [ ! -L /mnt6/Cryptexes ]; then
    chown -h 0:0 /mnt6/Cryptexes || exit 1
    for sub in OS App; do
        p="/mnt6/Cryptexes/$sub"
        if [ -e "$p" ] || [ -L "$p" ]; then
            chown -Rh 0:0 "$p" || exit 1
        fi
    done
    for sc in .11 .13 .19 .25.dylddata .69; do
        scp="/mnt6/Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e${sc}"
        if [ -f "$scp" ] && [ ! -L "$scp" ]; then
            chmod 0755 "$scp" || exit 1
        fi
    done
fi
'

ssh_run "sync"
echo "[+] hybrid27 transplant markers armed and synced"
