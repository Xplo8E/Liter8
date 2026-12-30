#!/bin/zsh
#
# Extract upstream's Procursus rootless bootstrap into the device's /var/jb.
# RUN FROM THE MAC, with the device booted into SSHRD.
#
#   ./install_bootstrap.sh            install
#   ./install_bootstrap.sh --check    report current state, change nothing
# Reuses `iproxy 2222:22` when running, or starts its own fallback.
#
# Source: bootstrap_1900.tar.zst here, byte-identical to ../work-27.0b2/bootstrap_1900.tar.zst
#   20.7 MB compressed, 103 MB extracted, 6529 entries, all uid 0.
#   1151 symlinks and 8 setuid binaries (sudo, su, passwd, login, chpass, newgrp,
#   quota, shshd).
#
# Why the archive is transferred and extracted ON THE DEVICE rather than scp -r'd:
# scp -r dereferences symlinks. With 1151 of them the tree would be wrong and far
# larger. The ramdisk has GNU tar 1.17, which preserves symlinks, ownership and
# setuid bits when run as root, so we send one .tar.gz and unpack it there.
#
# We ship .tar.gz rather than the original .zst because the ramdisk has no zstd.
# Repack verified lossless: uid 0 on all 6529 entries, all 8 setuid bits intact.
#
# Path mapping: on the device /var IS the Data volume, and under SSHRD the Data
# volume is /mnt2. Confirmed by /mnt2/db/com.apple.xpc.launchd/ existing, which on
# a booted device is /var/db/com.apple.xpc.launchd/. So /var/jb == /mnt2/jb.
#
# This installs FILES ONLY. It does not run prep_bootstrap.sh, which needs to
# execute on a booted device (all its paths are absolute /var/jb/..., and /var on
# the ramdisk is read-only so it cannot be redirected). See the closing note.

set -u
DIR="${0:A:h}"
cd "$DIR"

JB_MODE="${LITER8_JB_MODE-rootless}"
case "$JB_MODE" in
    rootless|roothide) ;;
    *)
        print -u2 "[!] invalid LITER8_JB_MODE: '${JB_MODE}' (expected rootless or roothide)"
        exit 1
        ;;
esac

ZST=bootstrap_1900.tar.zst
ZST_SHA=8354c3aa1ecdad8ebc47d9a76dfca6f830a2b757278068bd33b98bf1d638a9cb

RH_ZST=bootstrap_roothide_1900.tar.zst
# OwnGoal Stripe latest bootstrap (https://github.com/owngoal-dev/owngoal-stripe, 0BSD).
# Intentionally unpinned by default so fresh installs pull the latest release;
# operators may set LITER8_ROOTHIDE_BOOTSTRAP_SHA256 to enforce a digest pin.
RH_ZST_URL="${LITER8_ROOTHIDE_BOOTSTRAP_URL:-https://stripe.owngoal.dev/bootstraps/1900/bootstrap-iphoneos-arm64e.tar.zst}"
RH_ZST_PIN="${LITER8_ROOTHIDE_BOOTSTRAP_SHA256:-}"

# The bootstrap's own launchctl aborts on load from iOS 26 onwards: it imports
# _launch_active_user_switch strongly and Apple removed that routine. See
# launchctl/README.md for the reversing notes and what this replacement changes.
LAUNCHCTL=launchctl/launchctl
LAUNCHCTL_SHA=c46e143151f4d56fd9e3c088d74e231f4b6f4ff7477aad080359454821ec0125
STAGE=${TMPDIR:-/tmp}/bootstrap-stage-$$
TGZ=$STAGE/bootstrap.tar.gz
# ssh's own askpass hook rather than sshpass, which races this dropbear's
# password prompt and intermittently sends the wrong secret. The shim keeps the
# `-p <password> ssh|scp ...` call shape, so the call sites below are unchanged.
# Its header has the measurements.
SSHPASS=${0:A:h}/askpass-sshpass

DEV_TGZ=/mnt2/_bootstrap.tar.gz     # transferred archive, removed on success
DEV_STAGE=/mnt2/_bsstage            # unpack target, removed on success
DEV_JB=/mnt2/jb                     # final location == /var/jb on the device
DEV_APPS=/mnt2/containers/Bundle/Application
DEV_APPGROUP=/mnt2/mobile/Containers/Shared/AppGroup
DEV_SECONDARY=""
DEV_VAR=/mnt2/jb/var

# Allow the device's ECDSA key and AES-CTR cipher without dropping SSH defaults.
COMMON=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
        -o LogLevel=ERROR -o ConnectTimeout=10
        -o HostKeyAlgorithms=+ecdsa-sha2-nistp521 -o Ciphers=+aes128-ctr)
SSH_OPTS=("${COMMON[@]}" -p 2222)
SCP_OPTS=("${COMMON[@]}" -P 2222)

CHECK_ONLY=0
[[ "${1:-}" == "--check" ]] && CHECK_ONLY=1

# Keep this as host-side data. Sending it over ssh stdin avoids a remote shell
# here-document: SSHRD's root filesystem is read-only, so its shell cannot
# create the temporary file traditionally used to feed a here-document.
APT_TRUST_CONFIG='// Jailbreak repos are unsigned. Trust is declared here rather than per-repo
// because Sileo cannot parse [trusted=yes] or a Trusted: yes line, and drops
// or mangles any source that carries one.
Acquire::AllowInsecureRepositories "true";
Acquire::AllowDowngradeToInsecureRepositories "true";
APT::Get::AllowUnauthenticated "true";'

ROOTHIDE_PROCURSUS_SOURCES='Types: deb
URIs: https://stripe.owngoal.dev/
Suites: 1900
Components: main
Signed-By: /usr/share/keyrings/owngoal-procursus.gpg'

# Matches Dopamine2-roothide 3.0.13-30 DOBootstrapper.m DEFAULT_SOURCES
# (excluding roothide.github.io/procursus which lives in procursus.sources).
ROOTHIDE_DEFAULT_SOURCES='Types: deb
URIs: https://yourepo.com/
Suites: ./
Components:

Types: deb
URIs: https://repo.chariz.com/
Suites: ./
Components:

Types: deb
URIs: https://havoc.app/
Suites: ./
Components:

Types: deb
URIs: http://apt.thebigboss.org/repofiles/cydia/
Suites: stable
Components: main

Types: deb
URIs: https://roothide.github.io/
Suites: ./
Components:

Types: deb
URIs: https://github.com/roothide/roothide.github.io/releases/download/1900/
Suites: ./
Components:'

# Rootless Procursus has no _apt sandbox account and runs apt as root, so
# without APT::Sandbox::User "root"; apt either fails sandbox drop or tightens
# archives/partial away from mobile (501).
APT_SANDBOX_CONFIG='APT::Sandbox::User "root";'

# Insurance on a physical link, not a workaround for a known fault: the
# password-prompt race that used to make this look flaky was sshpass, and
# askpass-sshpass fixed it (measured 0 failures in 70 connections, and a full
# bootstrap and provision with no retries). iproxy over USB can still drop a
# connection under load, and restarting provisioning is expensive, so one
# transport failure is not treated as the device being unreachable. 255 is ssh's
# own transport/auth failure; every other status is the remote command's result
# and must be passed through untouched, because callers use this for boolean
# tests.
sshdev() {
    # Not named `status`: zsh reserves that as a read-only alias for $?.
    local -i attempt rc
    for attempt in 1 2 3 4; do
        # SSHRD's shell has umask 0000; see sh_dev in sshrd_provision.sh.
        "$SSHPASS" -p alpine ssh "${SSH_OPTS[@]}" root@localhost "umask 022;" "$@"
        rc=$?
        (( rc == 255 )) || return $rc
        sleep 1
    done
    return 255
}

# Same reasoning. scp has no status that means "the file legitimately
# did not copy", so retrying any failure is safe.
scpdev() {
    local -i attempt
    for attempt in 1 2 3 4; do
        "$SSHPASS" -p alpine scp "${SCP_OPTS[@]}" "$@" && return 0
        sleep 1
    done
    return 1
}

# Streams a local file into a remote command's stdin. The source is a file
# rather than a pipe because a consumed pipe cannot be replayed, and the retry
# has to send the whole payload again from the start.
sshdev_send() {
    local src=$1 remote=$2
    local -i attempt
    for attempt in 1 2 3 4; do
        "$SSHPASS" -p alpine ssh "${SSH_OPTS[@]}" root@localhost "umask 022; $remote" < "$src" && return 0
        sleep 1
    done
    return 1
}

trust_state() {
    local got
    got=$(sshdev "/bin/cat '$DEV_JB/etc/apt/apt.conf.d/99-sileo-unsigned-repos'" 2>/dev/null)
    [[ "$got" == "$APT_TRUST_CONFIG" ]] && print "exact" || print "MISSING_OR_DIFFERENT"
}

sandbox_state() {
    local meta got
    meta=$(sshdev "[ -f '$DEV_JB/etc/apt/apt.conf.d/03sandbox.conf' ] && [ ! -L '$DEV_JB/etc/apt/apt.conf.d/03sandbox.conf' ] || exit 1
        set -- \$(ls -ln '$DEV_JB/etc/apt/apt.conf.d/03sandbox.conf')
        case \"\${1%[.+@]}\" in -rw-r--r--) ;; *) exit 1 ;; esac
        [ \"\$3\" = 0 ] && [ \"\$4\" = 0 ] || exit 1
        echo OK" 2>/dev/null | tr -d '\r')
    [[ "$meta" == "OK" ]] || { print "MISSING_OR_DIFFERENT"; return; }
    got=$(sshdev "/bin/cat '$DEV_JB/etc/apt/apt.conf.d/03sandbox.conf'" 2>/dev/null | tr -d '\r')
    [[ "$got" == "$APT_SANDBOX_CONFIG" ]] && print "exact" || print "MISSING_OR_DIFFERENT"
}

apt_partial_state() {
    sshdev "[ -d '$DEV_VAR/cache/apt/archives/partial' ] && [ ! -L '$DEV_VAR/cache/apt/archives/partial' ] || { echo ABSENT; exit 0; }
        set -- \$(ls -ldn '$DEV_VAR/cache/apt/archives/partial')
        case \"\${1%[.+@]}\" in drwxr-xr-x) ;; *) echo \"BAD_MODE(\${1%[.+@]}) \${3}:\${4}\"; exit 0 ;; esac
        [ \"\$3\" = 501 ] && [ \"\$4\" = 501 ] && echo '501:501 0755' || echo \"BAD_OWNER(\${3}:\${4} \${1%[.+@]})\"" 2>/dev/null | tr -d '\r'
}

if [[ "$JB_MODE" == "roothide" ]]; then
    # OwnGoal Stripe 1900 drops us.diatr.shshd (7 setuid binaries).
    SETUID_BINS=(
        usr/bin/sudo
        usr/bin/su
        usr/bin/passwd
        usr/bin/login
        usr/bin/chpass
        usr/bin/newgrp
        usr/bin/quota
    )
else
    SETUID_BINS=(
        usr/bin/sudo
        usr/bin/su
        usr/bin/passwd
        usr/bin/login
        usr/bin/chpass
        usr/bin/newgrp
        usr/bin/quota
        usr/sbin/shshd
    )
fi

setuid_bin_state() {
    local rel=$1 p="$DEV_JB/$1"
    sshdev "p='$p'
if [ -L \"\$p\" ]; then echo SYMLINK; exit 0; fi
if [ ! -f \"\$p\" ]; then echo MISSING; exit 0; fi
set -- \$(ls -ln \"\$p\" 2>/dev/null) || { echo STAT_ERR; exit 0; }
m=\${1%[.+@]}
[ \"\$m\" = '-rwsr-xr-x' ] || { echo \"BAD_MODE(\$m)\"; exit 0; }
[ \"\$3\" = 0 ] && [ \"\$4\" = 0 ] && [ -O \"\$p\" ] || { echo \"BAD_OWNER(\${3:-unknown}:\${4:-unknown})\"; exit 0; }
echo ok" 2>/dev/null | tr -d ' \r'
}

validate_mnt2_probe() {
    python3 -c '
import re, sys

apps_dir = "/mnt2/containers/Bundle/Application"
name_re = re.compile(r"^\.jbroot-([0-9A-F]{16})$")

def valid_name(name: str) -> bool:
    m = name_re.fullmatch(name)
    if not m:
        return False
    val = int(m.group(1), 16)
    if val == 0:
        return False
    chk = ((val >> 8) ^ (val >> 16) ^ (val >> 24) ^ (val >> 32) ^ (val >> 40) ^ (val >> 48) ^ (val >> 56)) & 0xFF
    return (val & 0xFF) == chk

mode = sys.argv[1]
raw = sys.stdin.read()
candidates = []
ag_candidates = []
for raw_line in raw.splitlines():
    line = raw_line.rstrip("\r")
    if not line:
        continue
    if line.startswith("CONFLICT:"):
        if mode == "roothide":
            path = line.split(":", 1)[1]
            raise SystemExit(f"[!] {path} exists; refusing roothide mode")
        continue
    if line.startswith(("APPS_SYMLINK:", "APPS_NOT_DIR:")):
        if mode == "roothide":
            path = line.split(":", 1)[1]
            raise SystemExit(f"[!] invalid RootHide applications directory: {path}")
        continue
    if line.startswith(("AG_SYMLINK:", "AG_NOT_DIR:")):
        if mode == "roothide":
            path = line.split(":", 1)[1]
            raise SystemExit(f"[!] invalid RootHide AppGroup directory: {path}")
        continue
    if line in ("NO_APPS_DIR", "NO_AG_DIR"):
        continue
    if line.startswith("SYMLINK:"):
        if mode == "roothide":
            path = line.split(":", 1)[1]
            raise SystemExit(f"[!] RootHide jbroot must not be a symlink: {path}")
        continue
    if line.startswith("OTHER:"):
        if mode == "roothide":
            path = line.split(":", 1)[1]
            raise SystemExit(f"[!] RootHide jbroot entry is not a directory: {path}")
        continue
    if line.startswith("STAT_ERR:"):
        if mode == "roothide":
            path = line.split(":", 1)[1]
            raise SystemExit(f"[!] failed to inspect RootHide jbroot entry: {path}")
        continue
    if line.startswith("AG_SYMLINK_ENTRY:"):
        if mode == "roothide":
            path = line.split(":", 1)[1]
            raise SystemExit(f"[!] RootHide AppGroup .jbroot must not be a symlink: {path}")
        continue
    if line.startswith("AG_OTHER:"):
        if mode == "roothide":
            path = line.split(":", 1)[1]
            raise SystemExit(f"[!] RootHide AppGroup .jbroot entry is not a directory: {path}")
        continue
    if line.startswith("AG_STAT_ERR:"):
        if mode == "roothide":
            path = line.split(":", 1)[1]
            raise SystemExit(f"[!] failed to inspect RootHide AppGroup .jbroot entry: {path}")
        continue
    if line.startswith("AG_DIR:"):
        parts = line.split(":", 2)
        if len(parts) != 3:
            raise SystemExit(f"[!] unexpected device probe output: {line!r}")
        _, uid, entry_path = parts
        base = entry_path.rsplit("/", 1)[-1]
        if mode == "rootless":
            if valid_name(base):
                raise SystemExit(f"[!] RootHide AppGroup jbroot detected at {entry_path}; refusing rootless mode")
            continue
        if not valid_name(base):
            raise SystemExit(f"[!] invalid RootHide AppGroup jbroot directory name: {base}")
        if uid != "0":
            raise SystemExit(f"[!] RootHide AppGroup jbroot directory is not root-owned (uid={uid}): {entry_path}")
        ag_candidates.append(entry_path)
        continue
    if line.startswith("DIR:"):
        parts = line.split(":", 2)
        if len(parts) != 3:
            raise SystemExit(f"[!] unexpected device probe output: {line!r}")
        _, uid, entry_path = parts
        base = entry_path.rsplit("/", 1)[-1]
        if mode == "rootless":
            if valid_name(base):
                raise SystemExit(f"[!] RootHide jbroot detected at {entry_path}; refusing rootless mode")
            continue
        if not valid_name(base):
            raise SystemExit(f"[!] invalid RootHide jbroot directory name: {base}")
        if uid != "0":
            raise SystemExit(f"[!] RootHide jbroot directory is not root-owned (uid={uid}): {entry_path}")
        candidates.append(entry_path)
        continue
    raise SystemExit(f"[!] unexpected device probe output: {line!r}")

if mode == "roothide":
    if len(candidates) > 1:
        joined = ", ".join(candidates)
        raise SystemExit(f"[!] multiple RootHide .jbroot-* directories exist: {joined}")
    if len(ag_candidates) > 1:
        joined = ", ".join(ag_candidates)
        raise SystemExit(f"[!] multiple RootHide AppGroup .jbroot-* directories exist: {joined}")
    if ag_candidates:
        if not candidates:
            raise SystemExit(f"[!] orphaned RootHide AppGroup container exists without primary jbroot: {ag_candidates[0]}")
        prim_base = candidates[0].rsplit("/", 1)[-1]
        ag_base = ag_candidates[0].rsplit("/", 1)[-1]
        if prim_base != ag_base:
            raise SystemExit(f"[!] RootHide primary ({prim_base}) and AppGroup ({ag_base}) jbrand mismatch")
    if len(candidates) == 1:
        print(candidates[0])
' "$1"
}

stage_dual_container_links() {
    local jb_dir=$1 sec_dir=$2 jb_name=$3
    local links_tgz
    links_tgz=$(mktemp "${TMPDIR:-/tmp}/liter8-rh-dual-links.XXXXXX.tar.gz") || return 1
    python3 - "$links_tgz" "$jb_name" <<'PY' || { rm -f "$links_tgz"; return 1; }
import sys, tarfile

out_tgz, jb_name = sys.argv[1], sys.argv[2]
prim_ios = f"/private/var/containers/Bundle/Application/{jb_name}"
sec_ios = f"/private/var/mobile/Containers/Shared/AppGroup/{jb_name}"

entries = [
    ("primary/private/var", f"{sec_ios}/var"),
    ("primary/var", "private/var"),
    ("primary/tmp", "var/tmp"),
    ("secondary/.jbroot", prim_ios),
]

with tarfile.open(out_tgz, "w:gz", format=tarfile.GNU_FORMAT) as tf:
    for arcname, target in entries:
        ti = tarfile.TarInfo(name=arcname)
        ti.type = tarfile.SYMTYPE
        ti.linkname = target
        ti.mode = 0o777
        ti.uid = 0
        ti.gid = 0
        ti.uname = "root"
        ti.gname = "wheel"
        tf.addfile(ti)
PY
    sshdev_send "$links_tgz" "/bin/rm -rf /mnt2/_l8duallinks && /bin/mkdir -p /mnt2/_l8duallinks && cd /mnt2/_l8duallinks && /usr/bin/tar xzf -" \
        || { rm -f "$links_tgz"; return 1; }
    rm -f "$links_tgz"
    sshdev "/bin/mkdir -p '$jb_dir/private' && /usr/sbin/chown 0:0 '$jb_dir/private' && /bin/chmod 0755 '$jb_dir/private' && \
            /bin/rm -rf '$jb_dir/private/var' '$jb_dir/var' '$jb_dir/tmp' '$sec_dir/.jbroot' && \
            /bin/mv /mnt2/_l8duallinks/primary/private/var '$jb_dir/private/var' && \
            /bin/mv /mnt2/_l8duallinks/primary/var '$jb_dir/var' && \
            /bin/mv /mnt2/_l8duallinks/primary/tmp '$jb_dir/tmp' && \
            /bin/mv /mnt2/_l8duallinks/secondary/.jbroot '$sec_dir/.jbroot' && \
            /bin/rm -rf /mnt2/_l8duallinks"
}

setup_roothide_dual_container() {
    local jb_dir=$1 sec_dir=$2 jb_name=$3
    print "[*] configuring upstream dual-container AppGroup /var split ($sec_dir)"
    sshdev "if [ -L '$DEV_APPGROUP' ]; then exit 1; fi; \
            if [ ! -e '$DEV_APPGROUP' ]; then \
                /bin/mkdir -p '$DEV_APPGROUP' && \
                /usr/sbin/chown 501:501 '$DEV_APPGROUP' && \
                /bin/chmod 0755 '$DEV_APPGROUP' || exit 1; \
            elif [ ! -d '$DEV_APPGROUP' ]; then exit 1; fi; \
            if [ -L '$sec_dir' ]; then exit 1; fi; \
            if [ ! -e '$sec_dir' ]; then \
                /bin/mkdir -p '$sec_dir' || exit 1; \
            elif [ ! -d '$sec_dir' ]; then exit 1; fi; \
            /usr/sbin/chown 0:0 '$sec_dir' && /bin/chmod 0755 '$sec_dir' || exit 1; \
            if [ -d '$jb_dir/var' ] && [ ! -L '$jb_dir/var' ]; then \
                if [ -e '$sec_dir/var' ] || [ -L '$sec_dir/var' ]; then exit 1; fi; \
                /bin/mv '$jb_dir/var' '$sec_dir/var' || exit 1; \
            elif [ ! -d '$sec_dir/var' ] || [ -L '$sec_dir/var' ]; then \
                exit 1; \
            fi; \
            if [ -d '$jb_dir/tmp' ] && [ ! -L '$jb_dir/tmp' ]; then \
                /bin/rm -rf '$sec_dir/var/tmp' && /bin/mv '$jb_dir/tmp' '$sec_dir/var/tmp' || exit 1; \
            elif [ ! -d '$sec_dir/var/tmp' ]; then \
                /bin/mkdir -p '$sec_dir/var/tmp' && /bin/chmod 1777 '$sec_dir/var/tmp' || exit 1; \
            fi; \
            printf '5' > '$sec_dir/.thebootstrapped' && \
            /usr/sbin/chown 0:0 '$sec_dir/.thebootstrapped' && \
            /bin/chmod 0644 '$sec_dir/.thebootstrapped' && \
            if [ -L '$sec_dir/var/mobile' ] || [ -L '$sec_dir/var/mobile/Library' ] || [ -L '$sec_dir/var/mobile/Library/Preferences' ] || [ -L '$sec_dir/var/mobile/Library/RootHide' ]; then exit 1; fi; \
            if [ ! -e '$sec_dir/var/mobile' ]; then \
                /bin/mkdir -p '$sec_dir/var/mobile' && /usr/sbin/chown 501:501 '$sec_dir/var/mobile' && /bin/chmod 0755 '$sec_dir/var/mobile' || exit 1; \
            elif [ ! -d '$sec_dir/var/mobile' ]; then exit 1; fi; \
            /bin/mkdir -p '$sec_dir/var/mobile/Library/Preferences' '$sec_dir/var/mobile/Library/RootHide' && \
            /usr/sbin/chown 501:501 '$sec_dir/var/mobile/Library' '$sec_dir/var/mobile/Library/Preferences' '$sec_dir/var/mobile/Library/RootHide' && \
            /bin/chmod 0755 '$sec_dir/var/mobile/Library' '$sec_dir/var/mobile/Library/Preferences' '$sec_dir/var/mobile/Library/RootHide'" \
        || return 1
    stage_dual_container_links "$jb_dir" "$sec_dir" "$jb_name"
}

generate_jbroot_name() {
    python3 - <<'PY'
import secrets

while True:
    b = bytearray(secrets.token_bytes(8))
    b[7] = b[0] ^ b[1] ^ b[2] ^ b[3] ^ b[4] ^ b[5] ^ b[6]
    val = int.from_bytes(b, "big")
    if val != 0:
        chk = ((val >> 8) ^ (val >> 16) ^ (val >> 24) ^ (val >> 32) ^ (val >> 40) ^ (val >> 48) ^ (val >> 56)) & 0xFF
        assert (val & 0xFF) == chk
        print(f".jbroot-{val:016X}")
        break
PY
}

verify_roothide_zst() {
    local archive=$1
    local got pin
    [[ -f "$archive" && ! -L "$archive" ]] || {
        print -u2 "[!] roothide bootstrap is not a regular file: $archive"
        return 1
    }
    python3 - "$archive" <<'PY' || return 1
import sys
with open(sys.argv[1], "rb") as fh:
    magic = fh.read(4)
if magic != b"\x28\xb5\x2f\xfd":
    raise SystemExit("[!] roothide bootstrap is not a valid zstd archive")
PY
    pin=${RH_ZST_PIN:l}
    if [[ -n "$pin" ]]; then
        [[ "$pin" =~ '^[0-9a-f]{64}$' ]] || {
            print -u2 "[!] LITER8_ROOTHIDE_BOOTSTRAP_SHA256 must be a 64-character hex digest"
            return 1
        }
        got=$(shasum -a 256 "$archive" | awk '{print $1}')
        [[ "$got" == "$pin" ]] || {
            print -u2 "[!] roothide bootstrap SHA-256 mismatch: got $got expected $pin"
            return 1
        }
    fi
}

prepare_roothide_tgz() {
    local raw_tar=$1 tree_dir=$2 out_tgz=$3
    python3 - "$raw_tar" "$tree_dir" "$out_tgz" "$DIR/roothide_fixlinks.py" <<'PY'
import copy
import os
import posixpath
import shutil
import subprocess
import sys
import tarfile

raw_tar, tree_dir, out_tgz, fixlinks_py = sys.argv[1:]

def clean_rel(member_name: str) -> str:
    if member_name != "." and not member_name.startswith("./"):
        raise SystemExit(f"[!] non-root-relative tar entry: {member_name!r}")
    if member_name.startswith("/"):
        raise SystemExit(f"[!] absolute tar entry: {member_name!r}")
    parts = member_name.split("/")
    if ".." in parts:
        raise SystemExit(f"[!] path traversal in tar entry: {member_name!r}")
    norm = posixpath.normpath(member_name)
    if norm == ".." or norm.startswith("../") or norm.startswith("/"):
        raise SystemExit(f"[!] normalized tar entry escapes root: {member_name!r}")
    return norm

CORE_SETUIDS = (
    "usr/bin/sudo",
    "usr/bin/su",
    "usr/bin/passwd",
    "usr/bin/login",
    "usr/bin/chpass",
    "usr/bin/newgrp",
    "usr/bin/quota",
)

def verify_core_setuids(member_map: dict, label: str) -> None:
    bad = []
    for rel in CORE_SETUIDS:
        m = member_map.get(rel)
        if m is None:
            bad.append(f"{rel}:missing")
        elif not m.isreg():
            bad.append(f"{rel}:not-regular")
        elif (m.mode & 0o7777) != 0o4755 or m.uid != 0 or m.gid != 0:
            bad.append(f"{rel}:mode={oct(m.mode)}/{m.uid}:{m.gid}")
    if bad:
        raise SystemExit(f"[!] invalid core setuid binaries in roothide bootstrap ({label}): {', '.join(bad)}")

if os.path.exists(tree_dir):
    shutil.rmtree(tree_dir)
os.makedirs(tree_dir, exist_ok=True)

with tarfile.open(raw_tar, "r:") as tf:
    members = tf.getmembers()
    entries = len(members)
    member_map = {clean_rel(m.name): m for m in members}
    member_names = set(member_map)
    uids = sorted({m.uid for m in members})
    gids = sorted({m.gid for m in members})
    setuids = sum(1 for m in members if m.isreg() and (m.mode & 0o4000))
    print(f"[*] preflight: {entries} entries, uids={uids}, gids={gids}, {setuids} setuid")
    if entries < 1000:
        raise SystemExit(f"[!] roothide bootstrap unexpectedly small: {entries} entries")
    if not set(uids).issubset({0, 501}):
        raise SystemExit(f"[!] unexpected uid(s) in roothide bootstrap: {uids}")
    if not set(gids).issubset({0, 1, 3, 501}):
        raise SystemExit(f"[!] unexpected gid(s) in roothide bootstrap: {gids}")
    verify_core_setuids(member_map, "preflight")
    # Version-independent required files (RootHide tarballs are root-relative).
    required_paths = (
        ".jbroot",
        ".procursus_strapped",
        "prep_bootstrap.sh",
        "usr/bin/dash",
        "bin/sh",
        "usr/bin/sh",
        "usr/bin/zsh",
        "usr/bin/apt",
        "usr/bin/dpkg",
        "usr/bin/launchctl",
        "usr/share/keyrings/owngoal-procursus.gpg",
    )
    missing_paths = [p for p in required_paths if p not in member_names]
    if missing_paths:
        raise SystemExit(f"[!] roothide bootstrap is missing required path(s): {missing_paths}")

    # Materialize a host staging tree without sudo so roothide_fixlinks.py can
    # inspect Mach-O headers and normalize symlinks without losing tar ownership/setuid.
    # OwnGoal Stripe ships case-colliding entries strictly under usr/share/terminfo/;
    # skip duplicate lowercased paths during host staging on case-insensitive APFS while
    # preserving every original tar entry verbatim in out_tgz.
    deferred_dirs = []
    seen_lower = set()
    skipped_terminfo = 0
    for m in members:
        rel = clean_rel(m.name)
        if m.isdev() or m.ischr() or m.isblk() or m.isfifo():
            raise SystemExit(f"[!] unsupported special file in bootstrap: {m.name!r}")
        if rel != ".":
            rel_lower = rel.lower()
            if rel_lower in seen_lower:
                if rel_lower.startswith("usr/share/terminfo/"):
                    skipped_terminfo += 1
                    continue
                raise SystemExit(f"[!] unexpected case-colliding entry in bootstrap: {m.name!r}")
            seen_lower.add(rel_lower)
        dst = tree_dir if rel == "." else os.path.join(tree_dir, rel)
        if rel != ".":
            parent = os.path.dirname(dst)
            os.makedirs(parent, mode=0o755, exist_ok=True)
        if m.isdir():
            os.makedirs(dst, mode=0o755, exist_ok=True)
            deferred_dirs.append(dst)
        elif m.issym():
            if os.path.lexists(dst):
                os.unlink(dst)
            os.symlink(m.linkname, dst)
        elif m.islnk():
            link_rel = clean_rel(m.linkname if m.linkname.startswith("./") or m.linkname == "." else "./" + m.linkname.lstrip("/"))
            src = tree_dir if link_rel == "." else os.path.join(tree_dir, link_rel)
            if os.path.lexists(dst):
                os.unlink(dst)
            shutil.copyfile(src, dst)
            os.chmod(dst, (m.mode & 0o777) | 0o600)
        elif m.isreg():
            with tf.extractfile(m) as src_fh, open(dst, "wb") as dst_fh:
                shutil.copyfileobj(src_fh, dst_fh)
            os.chmod(dst, (m.mode & 0o777) | 0o600)
        else:
            raise SystemExit(f"[!] unsupported tar entry type for {m.name!r}: {m.type!r}")
    for d in deferred_dirs:
        os.chmod(d, 0o755)

    # Guard against an older or regressed launchctl that strongly imports
    # _launch_active_user_switch (removed on iOS 26+).
    nm_bin = shutil.which("nm")
    launchctl_path = os.path.join(tree_dir, "usr/bin/launchctl")
    if nm_bin and os.path.isfile(launchctl_path):
        nm_res = subprocess.run([nm_bin, "-m", launchctl_path], capture_output=True, text=True)
        if nm_res.returncode == 0:
            for line in nm_res.stdout.splitlines():
                if "_launch_active_user_switch" in line and "undefined" in line and "weak external" not in line:
                    raise SystemExit(f"[!] bootstrap launchctl strongly imports _launch_active_user_switch: {line.strip()}")

    subprocess.run([sys.executable, fixlinks_py, "--allow-staging-name", tree_dir], check=True)
    subprocess.run([sys.executable, fixlinks_py, "--check", "--allow-staging-name", tree_dir], check=True)

    fixed_symlinks = {}
    for cur_dir, dirnames, filenames in os.walk(tree_dir, followlinks=False):
        rel_dir = os.path.relpath(cur_dir, tree_dir)
        for name in dirnames + filenames:
            p = os.path.join(cur_dir, name)
            if os.path.islink(p):
                rel = name if rel_dir == "." else f"{rel_dir}/{name}"
                fixed_symlinks[rel] = os.readlink(p)

    root_mtime = members[0].mtime if members else 0
    seen_symlinks = set()
    seen_symlinks_lower = set()
    with tarfile.open(out_tgz, "w:gz", format=tarfile.GNU_FORMAT) as out_tf:
        for m in members:
            rel = clean_rel(m.name)
            out_m = copy.copy(m)
            out_m.pax_headers = {}
            if m.issym():
                seen_symlinks.add(rel)
                seen_symlinks_lower.add(rel.lower())
                if rel in fixed_symlinks:
                    out_m.linkname = fixed_symlinks[rel]
                out_tf.addfile(out_m)
            elif m.isreg():
                with tf.extractfile(m) as src_fh:
                    out_tf.addfile(out_m, src_fh)
            else:
                out_tf.addfile(out_m)

        for rel, target in sorted(fixed_symlinks.items()):
            if rel in seen_symlinks:
                continue
            if rel.lower().startswith("usr/share/terminfo/") and rel.lower() in seen_symlinks_lower:
                continue
            new_m = tarfile.TarInfo(name="./" + rel)
            new_m.type = tarfile.SYMTYPE
            new_m.linkname = target
            new_m.mode = 0o755
            new_m.uid = 0
            new_m.gid = 0
            new_m.uname = "root"
            new_m.gname = "wheel"
            new_m.size = 0
            new_m.mtime = root_mtime
            out_tf.addfile(new_m)

with tarfile.open(out_tgz, "r:gz") as ver_tf:
    ver_members = ver_tf.getmembers()
    ver_map = {posixpath.normpath(m.name): m for m in ver_members}
    ver_uids = sorted({m.uid for m in ver_members})
    ver_gids = sorted({m.gid for m in ver_members})
    ver_setuids = sum(1 for m in ver_members if m.isreg() and (m.mode & 0o4000))
    has_root_jbroot = any(
        posixpath.normpath(m.name) == ".jbroot" and m.issym() and m.linkname == "."
        for m in ver_members
    )
    bad_abs = [
        m.name for m in ver_members
        if m.issym() and (m.linkname.startswith("/var/jb") or m.linkname.startswith("/private/var/jb"))
    ]
    print(f"[*] repack: {len(ver_members)} entries, uids={ver_uids}, gids={ver_gids}, {ver_setuids} setuid (skipped_terminfo={skipped_terminfo})")
    if len(ver_members) < entries:
        raise SystemExit(f"[!] expected at least {entries} entries after repack, got {len(ver_members)}")
    verify_core_setuids(ver_map, "repack")
    if not set(ver_uids).issubset({0, 501}):
        raise SystemExit(f"[!] unexpected uid(s) after repack: {ver_uids}")
    if not set(ver_gids).issubset({0, 1, 3, 501}):
        raise SystemExit(f"[!] unexpected gid(s) after repack: {ver_gids}")
    if not has_root_jbroot:
        raise SystemExit("[!] missing ./.jbroot -> . symlink in repacked archive")
    if bad_abs:
        raise SystemExit(f"[!] forbidden /var/jb symlink(s) in repacked archive: {bad_abs[:5]}")
PY
}

cleanup_all() {
    local rc=$?
    [[ -n "${IPROXY_PID:-}" ]] && kill "$IPROXY_PID" 2>/dev/null || true
    if [[ "$JB_MODE" == "roothide" && -d "${STAGE:-}" ]]; then
        rm -rf "$STAGE" || true
    fi
    return $rc
}
trap cleanup_all EXIT
# ---------------------------------------------------------------- preflight
if [[ "$JB_MODE" == "rootless" ]]; then
    [[ -f "$ZST" ]]     || { print -u2 "[!] missing $ZST"; exit 1; }
    GOT_SHA=$(shasum -a 256 "$ZST" | awk '{print $1}')
    [[ "$GOT_SHA" == "$ZST_SHA" ]] || {
        print -u2 "[!] bootstrap SHA-256 mismatch: got $GOT_SHA expected $ZST_SHA"
        exit 1
    }
    [[ -f "$LAUNCHCTL" ]] || { print -u2 "[!] missing $LAUNCHCTL"; exit 1; }
    GOT_LAUNCHCTL_SHA=$(shasum -a 256 "$LAUNCHCTL" | awk '{print $1}')
    [[ "$GOT_LAUNCHCTL_SHA" == "$LAUNCHCTL_SHA" ]] || {
        print -u2 "[!] launchctl SHA-256 mismatch: got $GOT_LAUNCHCTL_SHA expected $LAUNCHCTL_SHA"
        exit 1
    }
else
    command -v python3 >/dev/null || { print -u2 "[!] python3 not installed on the Mac"; exit 1; }
    [[ -f "$DIR/roothide_fixlinks.py" ]] || { print -u2 "[!] missing $DIR/roothide_fixlinks.py"; exit 1; }
    if [[ -e "$RH_ZST" || -L "$RH_ZST" ]]; then
        [[ -f "$RH_ZST" ]] || { print -u2 "[!] $RH_ZST is not a regular file"; exit 1; }
        verify_roothide_zst "$RH_ZST" || exit 1
    fi
fi
[[ -x "$SSHPASS" ]] || { print -u2 "[!] missing $SSHPASS"; exit 1; }
command -v zstd >/dev/null || { print -u2 "[!] zstd not installed on the Mac (brew install zstd)"; exit 1; }

if ! sshdev true 2>/dev/null; then
    command -v iproxy >/dev/null || { print -u2 "[!] iproxy not installed (brew install libimobiledevice)"; exit 1; }
    iproxy 2222:22 >/dev/null 2>&1 &
    IPROXY_PID=$!
    sleep 2
fi

sshdev true 2>/dev/null || { print -u2 "[!] no SSH on port 2222. Is the device booted into SSHRD?"; exit 1; }

WHERE=$(sshdev "/sbin/mount | grep -q 'md0 on /' && echo SSHRD || echo NORMAL" 2>/dev/null)
[[ "$WHERE" == "SSHRD" ]] || {
    print -u2 "[!] device reports '${WHERE:-unknown}', not SSHRD. Refusing."
    exit 1
}
print "[*] device is in SSHRD"

if (( CHECK_ONLY )); then
    sshdev "/sbin/mount | grep -q ' on /mnt2 ' || /sbin/mount_apfs -o rdonly /dev/disk1s2 /mnt2" >/dev/null 2>&1
    sshdev "/sbin/mount | grep -q ' on /mnt2 '" || { print -u2 "[!] /mnt2 (Data volume) not mounted"; exit 1; }
    print "[*] /mnt2 mounted (this is the device's /var)"
else
    sshdev "/sbin/mount | grep -q ' on /mnt2 ' || /sbin/mount_apfs /dev/disk1s2 /mnt2" >/dev/null 2>&1
    sshdev "/sbin/mount | grep -q ' on /mnt2 '" || { print -u2 "[!] /mnt2 (Data volume) not mounted"; exit 1; }
    # A prior --check run may have mounted /mnt2 read-only; upgrade to rw before writing.
    sshdev "/sbin/mount -u -o rw /dev/disk1s2 2>/dev/null; touch /mnt2/.liter8-write-test && rm -f /mnt2/.liter8-write-test" \
        || { print -u2 "[!] /mnt2 (Data volume) is not writable"; exit 1; }
    print "[*] /mnt2 mounted rw (this is the device's /var)"
fi

MNT2_PROBE_CMD='if [ -e /mnt2/jb ] || [ -L /mnt2/jb ]; then echo CONFLICT:/mnt2/jb; fi
if [ -d /mnt2/containers/Bundle/Application ] && [ ! -L /mnt2/containers/Bundle/Application ]; then
    for p in /mnt2/containers/Bundle/Application/.jbroot-*; do
        [ -e "$p" ] || [ -L "$p" ] || continue
        if [ -L "$p" ]; then echo "SYMLINK:$p"
        elif [ -d "$p" ]; then
            ls_out=$(ls -ldn "$p" 2>/dev/null) || { echo "STAT_ERR:$p"; continue; }
            set -- $ls_out
            echo "DIR:${3:-}:$p"
        else
            echo "OTHER:$p"
        fi
    done
elif [ -L /mnt2/containers/Bundle/Application ]; then
    echo "APPS_SYMLINK:/mnt2/containers/Bundle/Application"
elif [ -e /mnt2/containers/Bundle/Application ]; then
    echo "APPS_NOT_DIR:/mnt2/containers/Bundle/Application"
else
    echo "NO_APPS_DIR"
fi
if [ -d /mnt2/mobile/Containers/Shared/AppGroup ] && [ ! -L /mnt2/mobile/Containers/Shared/AppGroup ]; then
    for p in /mnt2/mobile/Containers/Shared/AppGroup/.jbroot-*; do
        [ -e "$p" ] || [ -L "$p" ] || continue
        if [ -L "$p" ]; then echo "AG_SYMLINK_ENTRY:$p"
        elif [ -d "$p" ]; then
            ls_out=$(ls -ldn "$p" 2>/dev/null) || { echo "AG_STAT_ERR:$p"; continue; }
            set -- $ls_out
            echo "AG_DIR:${3:-}:$p"
        else
            echo "AG_OTHER:$p"
        fi
    done
elif [ -L /mnt2/mobile/Containers/Shared/AppGroup ]; then
    echo "AG_SYMLINK:/mnt2/mobile/Containers/Shared/AppGroup"
elif [ -e /mnt2/mobile/Containers/Shared/AppGroup ]; then
    echo "AG_NOT_DIR:/mnt2/mobile/Containers/Shared/AppGroup"
else
    echo "NO_AG_DIR"
fi'

PROBE_RAW=$(sshdev "$MNT2_PROBE_CMD" 2>/dev/null) || {
    print -u2 "[!] failed to probe /mnt2 jailbreak roots"
    exit 1
}

if [[ "$JB_MODE" == "roothide" ]]; then
    DEV_JB=$(print -r -- "$PROBE_RAW" | validate_mnt2_probe roothide) || exit 1
    if [[ -n "$DEV_JB" ]]; then
        JBROOT_NAME=${DEV_JB##*/}
        DEV_SECONDARY="$DEV_APPGROUP/$JBROOT_NAME"
        if sshdev "[ -d '$DEV_SECONDARY/var' ] && [ ! -L '$DEV_SECONDARY/var' ]" 2>/dev/null; then
            DEV_VAR="$DEV_SECONDARY/var"
        else
            DEV_VAR="$DEV_JB/var"
        fi
    fi
else
    print -r -- "$PROBE_RAW" | validate_mnt2_probe rootless >/dev/null || exit 1
    DEV_VAR="$DEV_JB/var"
fi

# ---------------------------------------------------------------- state report
jb_state() {
    if [[ -z "$DEV_JB" ]] || ! sshdev "[ -d '$DEV_JB' ]" 2>/dev/null; then print "ABSENT"; return; fi
    local n strapped
    n=$(sshdev "ls -1 '$DEV_JB' 2>/dev/null | wc -l" 2>/dev/null | tr -d ' ')
    strapped=$(sshdev "[ -f '$DEV_JB/.procursus_strapped' ] && echo yes || echo no" 2>/dev/null)
    print "PRESENT (${n} top-level entries, .procursus_strapped=${strapped})"
}

if (( CHECK_ONLY )); then
    print "\n[*] --check (mode: $JB_MODE)\n"
    if [[ "$JB_MODE" == "roothide" && -z "$DEV_JB" ]]; then
        printf "  %-24s %s\n" "$DEV_APPS/.jbroot-*" "ABSENT"
    else
        printf "  %-24s %s\n" "$DEV_JB" "$(jb_state)"
        printf "  %-24s %s\n" ".installed_usbl8r" \
            "$(sshdev "[ -f '$DEV_JB/.installed_usbl8r' ] && echo present || echo ABSENT" 2>/dev/null)"
        if [[ "$JB_MODE" == "roothide" ]]; then
            printf "  %-24s %s\n" ".thebootstrapped" \
                "$(sshdev "[ -f '$DEV_JB/.thebootstrapped' ] && cat '$DEV_JB/.thebootstrapped' || echo ABSENT" 2>/dev/null)"
            printf "  %-24s %s\n" ".jbroot link" \
                "$(sshdev "[ -L '$DEV_JB/.jbroot' ] && echo present || echo ABSENT" 2>/dev/null)"
            printf "  %-24s %s\n" "AppGroup /var split" \
                "$(sshdev "[ -d '$DEV_SECONDARY/var' ] && [ ! -L '$DEV_SECONDARY/var' ] && [ -L '$DEV_JB/private/var' ] && echo dual-container || echo single-container" 2>/dev/null)"
        fi
        printf "  %-24s %s\n" "repo trust config" "$(trust_state)"
        printf "  %-24s %s\n" "apt sandbox config" "$(sandbox_state)"
        printf "  %-24s %s\n" "apt partial state" "$(apt_partial_state)"
        sileo_owner=$(sshdev "ls -ldn '$DEV_VAR/lib/apt/sileolists' 2>/dev/null" | awk '{print $3}')
        printf "  %-24s %s\n" "Sileo lists owner" "${sileo_owner:-ABSENT}"
        bad_suid=()
        for rel in "${SETUID_BINS[@]}"; do
            suid_st=$(setuid_bin_state "$rel")
            [[ "$suid_st" == "ok" ]] || bad_suid+=("${rel##*/}:${suid_st:-empty}")
        done
        if (( ${#bad_suid} == 0 )); then
            printf "  %-24s %s\n" "setuid binaries (${#SETUID_BINS})" "ok (04755 root:wheel)"
        else
            printf "  %-24s %s\n" "setuid binaries (${#SETUID_BINS})" "FAULT (${bad_suid[*]})"
        fi
    fi
    for p in "$DEV_TGZ" "$DEV_STAGE"; do
        sshdev "[ -e '$p' ]" 2>/dev/null && printf "  %-24s leftover from a previous run\n" "$p"
    done
    exit 0
fi

# Never clobber an unknown bootstrap. A Liter8-marked Procursus tree may resume
# the small post-install steps below; the archive itself is never unpacked over it.
RESUME=0
if [[ "$JB_MODE" == "roothide" ]]; then
    if [[ -n "$DEV_JB" ]]; then
        if sshdev "[ -f '$DEV_JB/.installed_usbl8r' ] && \
                   [ -f '$DEV_JB/.procursus_strapped' ] && \
                   [ -x '$DEV_JB/usr/bin/apt' ]" 2>/dev/null; then
            RESUME=1
            print "[*] existing Liter8 RootHide bootstrap detected at $DEV_JB; resuming post-install setup"
        else
            print -u2 "[!] $DEV_JB already exists but is not a verified Liter8 RootHide bootstrap."
            print -u2 "    Refusing to overwrite it. Inspect with --check and repair deliberately."
            exit 1
        fi
    fi
elif sshdev "[ -e '$DEV_JB' ]" 2>/dev/null; then
    if sshdev "[ -f '$DEV_JB/.installed_usbl8r' ] && \
               [ -f '$DEV_JB/.procursus_strapped' ] && \
               [ -x '$DEV_JB/usr/bin/apt' ]" 2>/dev/null; then
        RESUME=1
        print "[*] existing Liter8 bootstrap detected; resuming post-install setup"
    else
        print -u2 "[!] $DEV_JB already exists but is not a verified Liter8 bootstrap."
        print -u2 "    Refusing to overwrite it. Inspect with --check and repair deliberately."
        exit 1
    fi
fi

if (( ! RESUME )); then
    if [[ "$JB_MODE" == "roothide" ]]; then
        if [[ -z "$RH_ZST_PIN" ]]; then
            command -v curl >/dev/null || { print -u2 "[!] curl not installed on the Mac"; exit 1; }
            [[ "$RH_ZST_URL" == https://* ]] || {
                print -u2 "[!] RH_ZST_URL must use https://: $RH_ZST_URL"
                exit 1
            }
            print "[*] fetching latest OwnGoal Stripe RootHide bootstrap -> $RH_ZST"
            rm -f "$RH_ZST.part"
            if [[ -f "$RH_ZST" ]]; then
                verify_roothide_zst "$RH_ZST" || exit 1
                curl -fSL --proto '=https' --tlsv1.2 --retry 3 --retry-delay 2 \
                    --connect-timeout 20 --speed-time 30 --speed-limit 1024 \
                    -z "$RH_ZST" -o "$RH_ZST.part" "$RH_ZST_URL" || {
                    rm -f "$RH_ZST.part"
                    print -u2 "[!] download failed: $RH_ZST_URL"
                    exit 1
                }
            else
                curl -fSL --proto '=https' --tlsv1.2 --retry 3 --retry-delay 2 \
                    --connect-timeout 20 --speed-time 30 --speed-limit 1024 \
                    -o "$RH_ZST.part" "$RH_ZST_URL" || {
                    rm -f "$RH_ZST.part"
                    print -u2 "[!] download failed: $RH_ZST_URL"
                    exit 1
                }
            fi
            if [[ -f "$RH_ZST.part" ]]; then
                verify_roothide_zst "$RH_ZST.part" || { rm -f "$RH_ZST.part"; exit 1; }
                mv -f "$RH_ZST.part" "$RH_ZST" || { rm -f "$RH_ZST.part"; exit 1; }
            fi
        elif [[ ! -f "$RH_ZST" ]]; then
            command -v curl >/dev/null || { print -u2 "[!] curl not installed on the Mac"; exit 1; }
            [[ "$RH_ZST_URL" == https://* ]] || {
                print -u2 "[!] RH_ZST_URL must use https://: $RH_ZST_URL"
                exit 1
            }
            print "[*] downloading pinned OwnGoal Stripe RootHide bootstrap -> $RH_ZST"
            curl -fSL --proto '=https' --tlsv1.2 --retry 3 --retry-delay 2 \
                --connect-timeout 20 --speed-time 30 --speed-limit 1024 \
                -o "$RH_ZST.part" "$RH_ZST_URL" || {
                rm -f "$RH_ZST.part"
                print -u2 "[!] download failed: $RH_ZST_URL"
                exit 1
            }
            verify_roothide_zst "$RH_ZST.part" || { rm -f "$RH_ZST.part"; exit 1; }
            mv -f "$RH_ZST.part" "$RH_ZST" || { rm -f "$RH_ZST.part"; exit 1; }
        else
            verify_roothide_zst "$RH_ZST" || exit 1
        fi

        mkdir -p "$STAGE" || exit 1
        print "[*] decompressing & normalizing RootHide bootstrap (zstd -> tar -> fixlinks -> gz)"
        zstd -d -q -f "$RH_ZST" -o "$STAGE/bootstrap.tar" || { print -u2 "[!] zstd failed"; exit 1; }
        prepare_roothide_tgz "$STAGE/bootstrap.tar" "$STAGE/tree" "$TGZ" || exit 1

        print "[*] sending $(du -h "$TGZ" | awk '{print $1}') to $DEV_TGZ"
        scpdev "$TGZ" "root@localhost:$DEV_TGZ" || {
            print -u2 "[!] transfer failed"; exit 1; }

        print "[*] extracting on the device into staging (GNU tar 1.17, as root: preserves symlinks/owner/setuid)"
        sshdev "/bin/rm -rf '$DEV_STAGE' && /bin/mkdir -p '$DEV_STAGE' && cd '$DEV_STAGE' && /usr/bin/tar xzf '$DEV_TGZ'" \
            || { print -u2 "[!] extraction failed"; exit 1; }

        sshdev "[ -f '$DEV_STAGE/.procursus_strapped' ] && [ -x '$DEV_STAGE/usr/bin/apt' ] && [ -L '$DEV_STAGE/.jbroot' ]" || {
            print -u2 "[!] expected root-relative Procursus tree at $DEV_STAGE after extraction"
            print -u2 "    staging left in place at $DEV_STAGE for inspection."
            exit 1
        }

        print "[*] creating .installed_usbl8r and .thebootstrapped markers"
        sshdev ": > '$DEV_STAGE/.installed_usbl8r' && \
                /usr/sbin/chown 0:0 '$DEV_STAGE/.installed_usbl8r' && \
                /bin/chmod 0644 '$DEV_STAGE/.installed_usbl8r' && \
                printf '5' > '$DEV_STAGE/.thebootstrapped' && \
                /usr/sbin/chown 0:0 '$DEV_STAGE/.thebootstrapped' && \
                /bin/chmod 0644 '$DEV_STAGE/.thebootstrapped'" \
            || { print -u2 "[!] failed to stage RootHide markers"; exit 1; }

        JBROOT_NAME=$(generate_jbroot_name) || { print -u2 "[!] failed to generate .jbroot name"; exit 1; }
        DEV_JB="$DEV_APPS/$JBROOT_NAME"
        DEV_SECONDARY="$DEV_APPGROUP/$JBROOT_NAME"
        DEV_VAR="$DEV_SECONDARY/var"

        print "[*] moving into place: $DEV_STAGE -> $DEV_JB"
        sshdev "if [ -L '$DEV_APPS' ]; then exit 1; fi; \
                if [ ! -e '$DEV_APPS' ]; then \
                    /bin/mkdir -p '$DEV_APPS' && \
                    /usr/sbin/chown 0:0 '$DEV_APPS' && \
                    /bin/chmod 0755 '$DEV_APPS' || exit 1; \
                elif [ ! -d '$DEV_APPS' ]; then exit 1; fi; \
                if [ -e '$DEV_JB' ] || [ -L '$DEV_JB' ]; then exit 1; fi; \
                /usr/sbin/chown 0:0 '$DEV_STAGE' && \
                /bin/chmod 0755 '$DEV_STAGE' && \
                /bin/mv '$DEV_STAGE' '$DEV_JB'" \
            || { print -u2 "[!] move to $DEV_JB failed"; exit 1; }

        setup_roothide_dual_container "$DEV_JB" "$DEV_SECONDARY" "$JBROOT_NAME" \
            || { print -u2 "[!] failed to set up dual-container AppGroup /var split"; exit 1; }

        # Match vphone-cli's ensureRootHideBase: kernel resolves symlink text
        # outside vroot, so dev must target /dev (never /rootfs/dev) and rootfs
        # must target /; create missing base dirs with exact modes.
        sshdev "if [ -L '$DEV_JB/dev' ] && [ \"\$(readlink '$DEV_JB/dev')\" = '/rootfs/dev' ]; then \
                    /bin/rm -f '$DEV_JB/dev' || exit 1; \
                fi; \
                [ -e '$DEV_JB/dev' ] || [ -L '$DEV_JB/dev' ] || /bin/ln -s /dev '$DEV_JB/dev' || exit 1; \
                [ -e '$DEV_JB/rootfs' ] || [ -L '$DEV_JB/rootfs' ] || /bin/ln -s / '$DEV_JB/rootfs' || exit 1; \
                [ -e '$DEV_JB/etc' ] || { /bin/mkdir -p '$DEV_JB/etc' && /usr/sbin/chown 0:0 '$DEV_JB/etc' && /bin/chmod 0755 '$DEV_JB/etc' || exit 1; }; \
                [ -e '$DEV_VAR/root' ] || { /bin/mkdir -p '$DEV_VAR/root' && /usr/sbin/chown 0:0 '$DEV_VAR/root' && /bin/chmod 0700 '$DEV_VAR/root' || exit 1; }" \
            || { print -u2 "[!] failed to ensure RootHide base links/dirs"; exit 1; }
    else
        # ------------------------------------------------------------- prepare
        mkdir -p "$STAGE" || exit 1
        print "[*] decompressing (zstd -> tar -> gz, ramdisk has no zstd)"
        zstd -d -q -f "$ZST" -o "$STAGE/bootstrap.tar" || { print -u2 "[!] zstd failed"; exit 1; }
        gzip -c -6 "$STAGE/bootstrap.tar" > "$TGZ" || { print -u2 "[!] gzip failed"; exit 1; }

        # Prove the repack did not lose ownership or setuid, since those are what
        # make the bootstrap work and they are silent if lost.
        ENTRIES=$(tar tzf "$TGZ" 2>/dev/null | wc -l | tr -d ' ')
        UIDS=$(tar tvzf "$TGZ" 2>/dev/null | awk '{print $2}' | sort -u | tr '\n' ' ')
        SETUID=$(tar tvzf "$TGZ" 2>/dev/null | grep -cE '^-rws')
        print "[*] repack: ${ENTRIES} entries, uid(s)='${UIDS% }', ${SETUID} setuid"
        [[ "$ENTRIES" == "6529" ]] || { print -u2 "[!] expected 6529 entries, got $ENTRIES"; exit 1; }
        [[ "${UIDS% }" == "0" ]]   || { print -u2 "[!] expected every entry uid 0, got '${UIDS% }'"; exit 1; }
        [[ "$SETUID" == "8" ]]     || { print -u2 "[!] expected 8 setuid binaries, got $SETUID"; exit 1; }

        # ------------------------------------------------------------ transfer
        print "[*] sending $(du -h "$TGZ" | awk '{print $1}') to $DEV_TGZ"
        scpdev "$TGZ" "root@localhost:$DEV_TGZ" || {
            print -u2 "[!] transfer failed"; exit 1; }

        # ------------------------------------------------------------- extract
        # Unpack into staging first so an incomplete transfer can never become
        # /mnt2/jb. The archive keeps its leading ./var/jb hierarchy intact.
        print "[*] extracting on the device (GNU tar 1.17, as root: preserves symlinks/owner/setuid)"
        sshdev "/bin/mkdir -p '$DEV_STAGE' && cd '$DEV_STAGE' && /usr/bin/tar xzf '$DEV_TGZ'" \
            || { print -u2 "[!] extraction failed"; exit 1; }

        sshdev "[ -d '$DEV_STAGE/var/jb' ]" || {
            print -u2 "[!] expected $DEV_STAGE/var/jb after extraction; archive layout changed?"
            print -u2 "    staging left in place at $DEV_STAGE for inspection."
            exit 1
        }

        # The private marker selects this compatibility path without pretending to
        # be another jailbreak, which would change third-party package behaviour.
        print "[*] creating the private usbliter8 marker used by Sileo"
        sshdev ": > '$DEV_STAGE/var/jb/.installed_usbl8r' && \
                /usr/sbin/chown 0:0 '$DEV_STAGE/var/jb/.installed_usbl8r' && \
                /bin/chmod 0644 '$DEV_STAGE/var/jb/.installed_usbl8r'" \
            || { print -u2 "[!] failed to stage .installed_usbl8r"; exit 1; }

        print "[*] moving into place: $DEV_STAGE/var/jb -> $DEV_JB"
        sshdev "/bin/mv '$DEV_STAGE/var/jb' '$DEV_JB'" || { print -u2 "[!] move failed"; exit 1; }
    fi
fi

# Ensure RootHide markers and dual-container AppGroup split on resume as well (only if verified bootstrap).
if [[ "$JB_MODE" == "roothide" && "$RESUME" -eq 1 ]]; then
    JBROOT_NAME=${DEV_JB##*/}
    DEV_SECONDARY="$DEV_APPGROUP/$JBROOT_NAME"
    sshdev "[ -f '$DEV_JB/.thebootstrapped' ] || printf '5' > '$DEV_JB/.thebootstrapped'; \
            /usr/sbin/chown 0:0 '$DEV_JB/.thebootstrapped' && \
            /bin/chmod 0644 '$DEV_JB/.thebootstrapped'" \
        || { print -u2 "[!] failed to ensure .thebootstrapped"; exit 1; }
    setup_roothide_dual_container "$DEV_JB" "$DEV_SECONDARY" "$JBROOT_NAME" \
        || { print -u2 "[!] failed to verify/migrate dual-container AppGroup /var split"; exit 1; }
    DEV_VAR="$DEV_SECONDARY/var"
fi

# Upstream Procursus-roothide 1900 ships ./Library with mode 0775 (group-writable),
# which sshrd_provision.sh's tweak-destination safety guard rightly refuses.
if [[ "$JB_MODE" == "roothide" ]]; then
    sshdev "if [ -d '$DEV_JB/Library' ] && [ ! -L '$DEV_JB/Library' ]; then \
                /bin/chmod go-w '$DEV_JB/Library'; \
            fi" \
        || { print -u2 "[!] failed to tighten $DEV_JB/Library permissions"; exit 1; }
fi

# Outside the branch on purpose. A run that died between transfer and move
# leaves the archive and the staging tree behind, and the next run takes the
# resume path, so cleanup placed inside the branch above would never reach them
# and --check would report the leftovers forever.
# rmdir refuses non-empty paths, so cleanup doubles as a staging check.
sshdev "/bin/rmdir '$DEV_STAGE/var' '$DEV_STAGE' 2>/dev/null; /bin/rm -f '$DEV_TGZ'; sync" >/dev/null 2>&1

# ---------------------------------------------------------------- launchctl
if [[ "$JB_MODE" == "rootless" ]]; then
    # Procursus launchctl 1:1.1.1 imports _launch_active_user_switch strongly, and
    # Apple removed that routine in the iOS 26 line, so dyld aborts the process
    # during load and every subcommand fails, not just userswitch. The bootstrap
    # archive stays byte-identical to the reviewed copy; the replacement goes in
    # afterwards so the archive digest above keeps meaning what it says.
    #
    # Outside the extraction branch on purpose: re-running against an already
    # installed bootstrap must still repair launchctl.
    print "[*] replacing launchctl (bootstrap copy aborts on load from iOS 26 onwards)"
    sshdev "[ -f '$DEV_JB/usr/bin/launchctl.procursus' ] || \
            /bin/cp -p '$DEV_JB/usr/bin/launchctl' '$DEV_JB/usr/bin/launchctl.procursus'" \
        || { print -u2 "[!] could not back up the original launchctl"; exit 1; }

    # Staged next to the target and renamed, so an interrupted transfer can never
    # leave a truncated launchctl in place. cat rather than scp so the staged name is
    # chosen here rather than by the transfer, and because scp -r would dereference
    # symlinks anyway. The ramdisk does carry /usr/libexec/sftp-server from
    # ssh.tar.gz, which is what makes the plain scpdev above work at all.
    sshdev_send "$LAUNCHCTL" "/bin/cat > '$DEV_JB/usr/bin/launchctl.new'" \
        || { print -u2 "[!] could not transfer launchctl"; exit 1; }

    DEV_LAUNCHCTL_SIZE=$(sshdev "stat -f %z '$DEV_JB/usr/bin/launchctl.new'" 2>/dev/null | tr -d ' \r')
    LOCAL_LAUNCHCTL_SIZE=$(stat -f %z "$LAUNCHCTL")
    [[ "$DEV_LAUNCHCTL_SIZE" == "$LOCAL_LAUNCHCTL_SIZE" ]] || {
        print -u2 "[!] launchctl transfer truncated: got $DEV_LAUNCHCTL_SIZE want $LOCAL_LAUNCHCTL_SIZE"
        sshdev "/bin/rm -f '$DEV_JB/usr/bin/launchctl.new'"
        exit 1
    }

    sshdev "/usr/sbin/chown 0:0 '$DEV_JB/usr/bin/launchctl.new' && \
            /bin/chmod 0755 '$DEV_JB/usr/bin/launchctl.new' && \
            /bin/mv '$DEV_JB/usr/bin/launchctl.new' '$DEV_JB/usr/bin/launchctl'" \
        || { print -u2 "[!] could not install launchctl"; exit 1; }
else
    print "[*] keeping OwnGoal Stripe launchctl 1:1.2.0-2 (weak imports, iOS 26+ compatible)"
fi

# ---------------------------------------------------------------- apt cache owner
# Sileo downloads as mobile and only installs as root, so the apt archive directory
# has to be writable by mobile or every install dies with "Unable to fetch some
# archives", which reads like a network fault and is not one.
#
# The bootstrap ships these 0755 root, but the first root apt run tightens
# archives/partial to 0700 owned by APT::Sandbox::User, and etc/apt/apt.conf.d/
# 03sandbox.conf sets that to root. Nothing then loosens it again, so a fresh device
# always ends up with Sileo unable to write there.
#
# Numeric 501:501 rather than mobile:mobile: the ramdisk has no user database, so a
# name would not resolve. Root keeps write access regardless of owner, so CLI apt is
# unaffected, and this survives later root apt runs (verified on 24A5390f).
print "[*] making the apt archive dir writable by mobile (Sileo fetches as mobile)"
sshdev "/bin/mkdir -p '$DEV_VAR/cache/apt/archives/partial' && \
        /usr/sbin/chown 501:501 '$DEV_VAR/cache/apt/archives' \
                                '$DEV_VAR/cache/apt/archives/partial' && \
        /bin/chmod 0755 '$DEV_VAR/cache/apt/archives' \
                        '$DEV_VAR/cache/apt/archives/partial'" \
    || print -u2 "[!] chown/chmod of the apt archive dir failed; Sileo installs will fail until it is fixed"

print "[*] making Sileo's repository lists writable by mobile"
sshdev "/bin/mkdir -p '$DEV_VAR/lib/apt/sileolists/partial' && \
        /usr/sbin/chown 501:501 '$DEV_VAR/lib/apt/sileolists' \
                                '$DEV_VAR/lib/apt/sileolists/partial' && \
        /bin/chmod 0755 '$DEV_VAR/lib/apt/sileolists' \
                        '$DEV_VAR/lib/apt/sileolists/partial'" \
    || { print -u2 "[!] could not prepare Sileo's repository lists"; exit 1; }

# ---------------------------------------------------------------- repo trust
# Jailbreak repos are unsigned, so apt needs to be told to trust them or it
# refuses with "There were unauthenticated packages". The usual way is
# [trusted=yes] in a .list or Trusted: yes in a .sources, but Sileo's parser
# breaks on both: with the bracket it treats "[trusted=yes]" as the URL, and a
# Trusted line makes it drop the repo from Sources entirely. Declaring it once
# here keeps apt happy and leaves the source files in a shape Sileo can read.
#
# Repos must then be written WITHOUT any trust directive, and flat ones as
# one-line .list rather than deb822, which Sileo only parses when the repo has
# real Suites and Components:
#     deb https://example.github.io/repo/ ./
print "[*] declaring repo trust globally (Sileo cannot parse per-repo trust)"
sshdev "/bin/mkdir -p '$DEV_JB/etc/apt/apt.conf.d'" \
    || { print -u2 "[!] could not create apt configuration directory"; exit 1; }
TRUST_FILE=$(mktemp) || exit 1
print -r -- "$APT_TRUST_CONFIG" > "$TRUST_FILE"
sshdev_send "$TRUST_FILE" "/bin/cat > '$DEV_JB/etc/apt/apt.conf.d/99-sileo-unsigned-repos'" \
    || { rm -f "$TRUST_FILE"; print -u2 "[!] could not write 99-sileo-unsigned-repos"; exit 1; }
rm -f "$TRUST_FILE"

print "[*] configuring apt sandbox user (03sandbox.conf)"
SANDBOX_FILE=$(mktemp) || exit 1
print -r -- "$APT_SANDBOX_CONFIG" > "$SANDBOX_FILE"
sshdev "/bin/rm -f '$DEV_JB/etc/apt/apt.conf.d/03sandbox.conf.new'" >/dev/null 2>&1 || true
sshdev_send "$SANDBOX_FILE" "/bin/cat > '$DEV_JB/etc/apt/apt.conf.d/03sandbox.conf.new'" \
    || { rm -f "$SANDBOX_FILE"; print -u2 "[!] could not write 03sandbox.conf"; exit 1; }
rm -f "$SANDBOX_FILE"
sshdev "/usr/sbin/chown 0:0 '$DEV_JB/etc/apt/apt.conf.d/03sandbox.conf.new' && \
        /bin/chmod 0644 '$DEV_JB/etc/apt/apt.conf.d/03sandbox.conf.new' && \
        /bin/mv -f '$DEV_JB/etc/apt/apt.conf.d/03sandbox.conf.new' '$DEV_JB/etc/apt/apt.conf.d/03sandbox.conf'" \
    || { print -u2 "[!] could not install 03sandbox.conf"; exit 1; }

if [[ "$JB_MODE" == "roothide" ]]; then
    # OwnGoal Stripe ships procursus.sources pointing at stripe.owngoal.dev with
    # Signed-By: /usr/share/keyrings/owngoal-procursus.gpg. Only write that
    # stanza when the keyring is present so resuming an older pre-OwnGoal
    # RootHide install does not break apt with a missing Signed-By file.
    if sshdev "[ -f '$DEV_JB/usr/share/keyrings/owngoal-procursus.gpg' ]" >/dev/null 2>&1; then
        print "[*] configuring OwnGoal Stripe APT source (procursus.sources)"
        RH_SRC_FILE=$(mktemp) || exit 1
        print -r -- "$ROOTHIDE_PROCURSUS_SOURCES" > "$RH_SRC_FILE"
        sshdev "/bin/mkdir -p '$DEV_JB/etc/apt/sources.list.d' && /bin/rm -f '$DEV_JB/etc/apt/sources.list.d/procursus.sources.new'" >/dev/null 2>&1 || true
        sshdev_send "$RH_SRC_FILE" "/bin/cat > '$DEV_JB/etc/apt/sources.list.d/procursus.sources.new'" \
            || { rm -f "$RH_SRC_FILE"; print -u2 "[!] could not write procursus.sources"; exit 1; }
        rm -f "$RH_SRC_FILE"
        sshdev "/usr/sbin/chown 0:0 '$DEV_JB/etc/apt/sources.list.d/procursus.sources.new' && \
                /bin/chmod 0644 '$DEV_JB/etc/apt/sources.list.d/procursus.sources.new' && \
                /bin/mv -f '$DEV_JB/etc/apt/sources.list.d/procursus.sources.new' '$DEV_JB/etc/apt/sources.list.d/procursus.sources'" \
            || { print -u2 "[!] could not install procursus.sources"; exit 1; }
    fi

    if ! sshdev "[ -f '$DEV_JB/etc/apt/sources.list.d/default.sources' ]" >/dev/null 2>&1; then
        print "[*] installing Dopamine2-roothide default APT sources (default.sources)"
        RH_DEF_FILE=$(mktemp) || exit 1
        print -r -- "$ROOTHIDE_DEFAULT_SOURCES" > "$RH_DEF_FILE"
        sshdev "/bin/mkdir -p '$DEV_JB/etc/apt/sources.list.d' && /bin/rm -f '$DEV_JB/etc/apt/sources.list.d/default.sources.new'" >/dev/null 2>&1 || true
        sshdev_send "$RH_DEF_FILE" "/bin/cat > '$DEV_JB/etc/apt/sources.list.d/default.sources.new'" \
            || { rm -f "$RH_DEF_FILE"; print -u2 "[!] could not write default.sources"; exit 1; }
        rm -f "$RH_DEF_FILE"
        sshdev "/usr/sbin/chown 0:0 '$DEV_JB/etc/apt/sources.list.d/default.sources.new' && \
                /bin/chmod 0644 '$DEV_JB/etc/apt/sources.list.d/default.sources.new' && \
                /bin/mv -f '$DEV_JB/etc/apt/sources.list.d/default.sources.new' '$DEV_JB/etc/apt/sources.list.d/default.sources'" \
            || { print -u2 "[!] could not install default.sources"; exit 1; }
    fi

    # Seed RootHideConfig.plist with whitelistMode=true on fresh RootHide installs
    # so containerized third-party App Store apps stay clean/uninjected by default
    # while com.apple.* and builtin jailbreak apps remain unaffected. Never overwrite
    # an existing user or RootHideManagerApp config.
    RH_CFG_DIR="$DEV_VAR/mobile/Library/RootHide"
    RH_CFG_PATH="$RH_CFG_DIR/RootHideConfig.plist"
    if ! sshdev "[ -e '$RH_CFG_PATH' ] || [ -L '$RH_CFG_PATH' ]" >/dev/null 2>&1; then
        print "[*] seeding RootHideConfig.plist (settings.whitelistMode = true)"
        RH_CFG_FILE=$(mktemp) || exit 1
        cat > "$RH_CFG_FILE" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>blacklistDisabled</key>
	<false/>
	<key>settings</key>
	<dict>
		<key>whitelistMode</key>
		<true/>
	</dict>
	<key>appconfig</key>
	<dict>
	</dict>
</dict>
</plist>
EOF
        sshdev "/bin/mkdir -p '$RH_CFG_DIR' && /bin/rm -f '$RH_CFG_PATH.new'" >/dev/null 2>&1 || { rm -f "$RH_CFG_FILE"; print -u2 "[!] could not create RootHide config dir"; exit 1; }
        sshdev_send "$RH_CFG_FILE" "/bin/cat > '$RH_CFG_PATH.new'" \
            || { rm -f "$RH_CFG_FILE"; print -u2 "[!] could not write RootHideConfig.plist"; exit 1; }
        rm -f "$RH_CFG_FILE"
        sshdev "/usr/sbin/chown 501:501 '$RH_CFG_DIR' '$RH_CFG_PATH.new' && \
                /bin/chmod 0755 '$RH_CFG_DIR' && \
                /bin/chmod 0644 '$RH_CFG_PATH.new' && \
                { [ -e '$RH_CFG_PATH' ] || [ -L '$RH_CFG_PATH' ] || /bin/mv '$RH_CFG_PATH.new' '$RH_CFG_PATH'; } && \
                /bin/rm -f '$RH_CFG_PATH.new'" \
            || { print -u2 "[!] could not install RootHideConfig.plist"; exit 1; }
    fi
fi

# ---------------------------------------------------------------- verify
print "\n[*] verifying on the device\n"
fail=0
chk() {
    local desc="$1" cmd="$2" want="$3" got
    got=$(sshdev "$cmd" 2>/dev/null | tr -d ' \r')
    if [[ "$got" == "$want" ]]; then printf "  OK    %-42s %s\n" "$desc" "$got"
    else printf "  FAIL  %-42s got '%s', want '%s'\n" "$desc" "${got:-empty}" "$want"; fail=1; fi
}
if [[ "$JB_MODE" == "roothide" ]]; then
    chk "/mnt2/jb absent"             "[ ! -e /mnt2/jb ] && [ ! -L /mnt2/jb ] && echo absent || echo present" "absent"
    chk "jbroot real root-owned dir"  "[ -d '$DEV_JB' ] && [ ! -L '$DEV_JB' ] && [ -O '$DEV_JB' ] && echo ok || echo bad" "ok"
    chk ".jbroot -> . present"        "ls -ld '$DEV_JB/.jbroot' 2>/dev/null | grep -q ' -> \.\$' && echo yes || echo no" "yes"
    chk ".thebootstrapped == 5"       "[ -f '$DEV_JB/.thebootstrapped' ] && cat '$DEV_JB/.thebootstrapped' || echo no" "5"
    chk "AppGroup secondary dir"      "[ -d '$DEV_SECONDARY/var' ] && [ ! -L '$DEV_SECONDARY' ] && [ -O '$DEV_SECONDARY' ] && echo ok || echo bad" "ok"
    chk "dual-container var bridge"   "[ -L '$DEV_JB/private/var' ] && [ -L '$DEV_JB/var' ] && [ -L '$DEV_JB/tmp' ] && [ -L '$DEV_SECONDARY/.jbroot' ] && echo ok || echo bad" "ok"
    chk "secondary .thebootstrapped"  "[ -f '$DEV_SECONDARY/.thebootstrapped' ] && cat '$DEV_SECONDARY/.thebootstrapped' || echo no" "5"
    chk "RootHideConfig.plist exists" "[ -f '$DEV_VAR/mobile/Library/RootHide/RootHideConfig.plist' ] && [ ! -L '$DEV_VAR/mobile/Library/RootHide/RootHideConfig.plist' ] && echo yes || echo no" "yes"
fi
chk ".procursus_strapped present" "[ -f '$DEV_JB/.procursus_strapped' ] && echo yes || echo no" "yes"
chk "Sileo private marker present" "[ -f '$DEV_JB/.installed_usbl8r' ] && echo yes || echo no"   "yes"
chk "prep_bootstrap.sh present"   "[ -f '$DEV_JB/prep_bootstrap.sh' ] && echo yes || echo no"   "yes"
# -O is true when the file is owned by the effective uid (uid 0 on SSHRD). Deliberately
# not `ls -l | awk '{print $3}'`: the ramdisk HAS NO awk, so that silently returns empty
# and reports a false failure on a perfectly good install. Every other awk in these
# scripts runs on the Mac against ssh output, not inside the remote command.
# Check all bootstrap setuid binaries for this mode (8 rootless, 7 roothide).
for rel in "${SETUID_BINS[@]}"; do
    suid_got=$(setuid_bin_state "$rel")
    if [[ "$suid_got" == "ok" ]]; then
        printf "  OK    %-42s %s\n" "${rel##*/} setuid root (04755 root:wheel)" "$suid_got"
    else
        printf "  FAIL  %-42s got '%s', want 'ok'\n" "${rel##*/} setuid root (04755 root:wheel)" "${suid_got:-empty}"
        fail=1
    fi
done
if [[ "$JB_MODE" == "roothide" ]]; then
    chk "symlinks preserved (sh)"     "{ [ -L '$DEV_JB/bin/sh' ] || [ -L '$DEV_JB/usr/bin/sh' ]; } && echo yes || echo no" "yes"
else
    chk "symlinks preserved (sh)"     "[ -L '$DEV_JB/usr/bin/sh' ] && echo yes || echo no"          "yes"
fi
chk "dpkg present"                "[ -x '$DEV_JB/usr/bin/dpkg' ] && echo yes || echo no"        "yes"
if [[ "$JB_MODE" == "rootless" ]]; then
    # Size, not a digest: the ramdisk has no shasum, and the Mac-side digest was
    # already checked in preflight. This only has to prove the right file landed.
    chk "launchctl replaced"          "stat -f %z '$DEV_JB/usr/bin/launchctl'"                      "$(stat -f %z "$LAUNCHCTL")"
    chk "original launchctl kept"     "[ -f '$DEV_JB/usr/bin/launchctl.procursus' ] && echo yes || echo no" "yes"
else
    chk "launchctl present"           "[ -x '$DEV_JB/usr/bin/launchctl' ] && echo yes || echo no"   "yes"
fi
chk "apt present"                 "[ -x '$DEV_JB/usr/bin/apt' ] && echo yes || echo no"         "yes"
if [[ "$JB_MODE" == "roothide" ]]; then
    chk_uid() {
        local desc="$1" p="$2" got
        got=$(sshdev "ls -ldn '$p' 2>/dev/null" | awk '{print $3}')
        if [[ "$got" == "501" ]]; then printf "  OK    %-42s %s\n" "$desc" "$got"
        else printf "  FAIL  %-42s got '%s', want '501'\n" "$desc" "${got:-empty}"; fail=1; fi
    }
    chk_uid "apt archives uid 501 (mobile)"  "$DEV_VAR/cache/apt/archives"
    chk_uid "apt partial uid 501 (mobile)"   "$DEV_VAR/cache/apt/archives/partial"
    partial_got=$(apt_partial_state)
    if [[ "$partial_got" == "501:501 0755" ]]; then
        printf "  OK    %-42s %s\n" "apt partial owner/mode" "$partial_got"
    else
        printf "  FAIL  %-42s %s\n" "apt partial owner/mode" "$partial_got"
        fail=1
    fi
    chk_uid "Sileo lists uid 501 (mobile)"   "$DEV_VAR/lib/apt/sileolists"
    chk_uid "Sileo partial uid 501 (mobile)" "$DEV_VAR/lib/apt/sileolists/partial"
else
    # stat -f %u, not ls: the ramdisk ships no passwd or group file, so ls would print the
    # numeric id anyway, and -O only ever tests against the effective uid, which is root.
    chk "apt archives uid 501 (mobile)" "stat -f %u '$DEV_JB/var/cache/apt/archives'"                "501"
    chk "apt partial uid 501 (mobile)"  "stat -f %u '$DEV_JB/var/cache/apt/archives/partial'"        "501"
    chk "apt partial gid 501 (mobile)"  "stat -f %g '$DEV_JB/var/cache/apt/archives/partial'"        "501"
    chk "apt partial mode 0755"         "ls -ld '$DEV_JB/var/cache/apt/archives/partial' | cut -c1-10" "drwxr-xr-x"
    chk "Sileo lists uid 501 (mobile)" "stat -f %u '$DEV_JB/var/lib/apt/sileolists'"                  "501"
    chk "Sileo partial uid 501 (mobile)" "stat -f %u '$DEV_JB/var/lib/apt/sileolists/partial'"         "501"
fi
trust_got=$(trust_state)
if [[ "$trust_got" == "exact" ]]; then
    printf "  OK    %-42s %s\n" "repo trust config exact" "$trust_got"
else
    printf "  FAIL  %-42s %s\n" "repo trust config exact" "$trust_got"
    fail=1
fi
sandbox_got=$(sandbox_state)
if [[ "$sandbox_got" == "exact" ]]; then
    printf "  OK    %-42s %s\n" "apt sandbox config exact" "$sandbox_got"
else
    printf "  FAIL  %-42s %s\n" "apt sandbox config exact" "$sandbox_got"
    fail=1
fi
chk "staging cleaned up"          "[ -e '$DEV_STAGE' ] && echo left || echo clean"              "clean"
chk "archive cleaned up"          "[ -e '$DEV_TGZ' ] && echo left || echo clean"                "clean"

print ""
if (( fail )); then
    print -u2 "[!] verification failed. $DEV_JB may be incomplete; inspect before booting."
    exit 1
fi

if [[ "$JB_MODE" == "roothide" ]]; then
    print "[+] RootHide bootstrap installed at $DEV_JB"
    print ""
    print "    NOT finished. After provisioning and the first normal boot, run:"
    print ""
    print "        liter8 fw finalize --jb-mode roothide --check"
    print "        liter8 fw finalize --jb-mode roothide"
    print ""
else
    print "[+] bootstrap installed at $DEV_JB  (== /var/jb on a booted device)"
    print ""
    print "    NOT finished. After the first normal boot, let Liter8 configure the"
    print "    bootstrap, shell and one-time System application registration:"
    print ""
    print "        liter8 fw finalize --check"
    print "        liter8 fw finalize"
    print ""
    print "    finalize invokes /var/jb/bin/sh explicitly because the kernel refuses direct"
    print "    shebang execution here. It also sets NO_PASSWORD_PROMPT=1, skipping the uialert"
    print "    password dialog while preserving the rest of Procursus configuration."
    print ""
    print "    It cannot be run from SSHRD: every path in it is an absolute /var/jb/..., and"
    print "    /var on the ramdisk is a read-only symlink to private/var, so it cannot be"
    print "    redirected at /mnt2/jb."
    print ""
    print "    Staging dir on the Mac: $STAGE"
fi
