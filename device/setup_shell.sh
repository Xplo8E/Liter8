#!/bin/zsh
#
# Make the SSH shell usable. RUN FROM THE MAC, with the device on a NORMAL BOOT.
#
#   ./setup_shell.sh            install
#   ./setup_shell.sh --check    compare device against repo, change nothing
#
# Three separate annoyances, all fixed here:
#
#   1. dropbear complains twice per login that /var/log/lastlog does not exist.
#   2. The prompt is a bare `-sh-3.2#`, because /etc/passwd gives root /bin/sh
#      and sh has no prompt configured.
#   3. zsh has to be started by hand, and then has no prompt either.
#
# The proper fix for 2 is changing root's login shell in /etc/passwd, but that
# file is on the read-only System volume and would need an SSHRD trip. Everything
# here lives on the Data volume instead: /var/root and /var/log are both writable
# on a normal boot, and both survive reboots. Only an erase restore wipes them,
# which is why this is a script rather than something you do by hand.
#
# Deliberately NOT part of sshrd_provision.sh. That script exists for things that
# require the System volume mounted read-write, and refuses to run on a normal
# boot for that reason. None of this needs SSHRD, so folding it in there would
# force a DFU cycle for a cosmetic change.
#
# Requires the bootstrap, since zsh comes from it. Run install_bootstrap.sh first.
# The Liter8 command owns its temporary iproxy just like the SSHRD workflows;
# callers should not need to keep a separate forwarding terminal open.

set -e
cd "${0:A:h}"

# Allow the device's ECDSA key and AES-CTR cipher without dropping SSH defaults.
SSHOPT=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
        -o LogLevel=ERROR -o ConnectTimeout=25
        -o HostKeyAlgorithms=+ecdsa-sha2-nistp521 -o Ciphers=+aes128-ctr
        -p "${LITER8_SSH_PORT:-2222}")
DEV="root@${LITER8_SSH_HOST:-localhost}"
PW=alpine
# ssh's own askpass hook rather than sshpass, which races this dropbear's
# password prompt and intermittently sends the wrong secret. The shim keeps the
# `-p <password> ssh|scp ...` call shape, so the call sites below are unchanged.
# Its header has the measurements.
SSHPASS=${0:A:h}/askpass-sshpass

CHECK_ONLY=0
[[ "${1:-}" == "--check" ]] && CHECK_ONLY=1

say()  { printf '\n\033[1m==> %s\033[0m\n' "$1" }
ok()   { printf '    [+] %s\n' "$1" }
skip() { printf '    [=] %s\n' "$1" }
die()  { printf '    [!] %s\n' "$1"; exit 1 }

JB_MODE="${LITER8_JB_MODE-rootless}"
case "$JB_MODE" in
    rootless|roothide) ;;
    *) die "invalid LITER8_JB_MODE '${JB_MODE}' (expected rootless or roothide)" ;;
esac

sh_dev() { "$SSHPASS" -p "$PW" ssh "${SSHOPT[@]}" "$DEV" "$@" }
put()    { "$SSHPASS" -p "$PW" ssh "${SSHOPT[@]}" "$DEV" "cat > $2" < "$1" }

# Remote PATH. The System volume ships about five commands, so anything beyond
# the shell builtins has to come from the bootstrap.
RPATH='export PATH=/var/jb/usr/bin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/sbin:/usr/bin:/bin:/usr/sbin:/sbin'
JBROOT="/var/jb"
ZSH_BIN="/var/jb/bin/zsh"
HOST_ROOT=""

validate_roothide_probe() {
    python3 -c '
import re, sys

apps_dir = "/private/var/containers/Bundle/Application"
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
for raw_line in raw.splitlines():
    line = raw_line.rstrip("\r")
    if not line:
        continue
    if line.startswith("CONFLICT:"):
        if mode == "roothide":
            path = line.split(":", 1)[1]
            raise SystemExit(f"RootHide mode refuses mixed rootless state: {path} exists on device")
        continue
    if line == "NO_APPS_DIR":
        if mode == "roothide":
            raise SystemExit(f"RootHide applications directory is missing or invalid: {apps_dir}")
        continue
    if line.startswith("SYMLINK:"):
        if mode == "roothide":
            path = line.split(":", 1)[1]
            raise SystemExit(f"RootHide jbroot must not be a symbolic link: {path}")
        continue
    if line.startswith("OTHER:"):
        if mode == "roothide":
            path = line.split(":", 1)[1]
            raise SystemExit(f"RootHide jbroot entry is not a directory: {path}")
        continue
    if line.startswith("STAT_ERR:"):
        if mode == "roothide":
            path = line.split(":", 1)[1]
            raise SystemExit(f"failed to inspect RootHide jbroot entry: {path}")
        continue
    if line.startswith("DIR:"):
        parts = line.split(":", 2)
        if len(parts) != 3:
            raise SystemExit(f"unexpected RootHide probe output: {line!r}")
        _, uid, entry_path = parts
        base = entry_path.rsplit("/", 1)[-1]
        if mode == "rootless":
            if valid_name(base):
                raise SystemExit(f"rootless mode refuses mixed RootHide jbroot: {entry_path}")
            continue
        if not valid_name(base):
            raise SystemExit(f"invalid RootHide jbroot directory name: {base}")
        if uid != "0":
            raise SystemExit(f"RootHide jbroot directory is not root-owned (uid={uid}): {entry_path}")
        candidates.append(entry_path)
        continue
    raise SystemExit(f"unexpected probe output: {line!r}")

if mode == "roothide":
    if not candidates:
        raise SystemExit(f"no valid RootHide .jbroot-<16HEX> directory found under {apps_dir}")
    if len(candidates) > 1:
        joined = ", ".join(candidates)
        raise SystemExit(f"multiple RootHide .jbroot-<16HEX> directories found under {apps_dir}: {joined}")
    print(candidates[0])
' "$1"
}

[[ -f shell/profile && -f shell/zshrc ]] || die "shell/profile and shell/zshrc must be next to this script"

say "checking the device"

# Try an existing forward first, then create a temporary one when Liter8 owns
# the session. The trap closes only the process started here.
if ! sh_dev 'exit 0' >/dev/null 2>&1; then
    [[ "$DEV" == root@localhost && "${LITER8_SSH_PORT:-2222}" == 2222 ]] \
        || die "cannot reach $DEV on port ${LITER8_SSH_PORT:-2222}"
    command -v iproxy >/dev/null 2>&1 || die "iproxy not found (brew install libimobiledevice)"
    # Older iproxy 2222 22 syntax fails with the installed version; use 2222:22.
    iproxy 2222:22 >/dev/null 2>&1 &
    IPROXY_PID=$!
    trap 'kill "$IPROXY_PID" 2>/dev/null' EXIT
    sleep 2
fi

# Refuse SSHRD. There /var/root is the ramdisk's own root, not the device's, so
# the files would be written somewhere that vanishes on reboot. This is the
# mirror image of the guard in sshrd_provision.sh.
if ! MOUNTS=$(sh_dev '/sbin/mount' 2>/dev/null); then
    die "cannot reach normal-boot SSH on port 2222; the device may still be booting"
fi
if print -r -- "$MOUNTS" | grep -q 'md0 on /'; then
    die "device is in SSHRD. This one runs on a NORMAL boot; /var/root there is the ramdisk."
fi
ok "normal boot"

PROBE_CMD='if [ -e /var/jb ] || [ -L /var/jb ]; then echo CONFLICT:/var/jb; fi
if [ -e /private/var/jb ] || [ -L /private/var/jb ]; then echo CONFLICT:/private/var/jb; fi
if [ ! -d /private/var/containers/Bundle/Application ] || [ -L /private/var/containers/Bundle/Application ]; then
    echo NO_APPS_DIR
else
    for p in /private/var/containers/Bundle/Application/.jbroot-*; do
        [ -e "$p" ] || [ -L "$p" ] || continue
        if [ -L "$p" ]; then echo "SYMLINK:$p"
        elif [ -d "$p" ]; then
            ls_out=$(/bin/ls -ldn "$p" 2>/dev/null) || { echo "STAT_ERR:$p"; continue; }
            set -- $ls_out
            echo "DIR:${3:-}:$p"
        else
            echo "OTHER:$p"
        fi
    done
fi'

if ! PROBE_RAW=$(sh_dev "$PROBE_CMD" 2>/dev/null); then
    die "normal-boot SSH disconnected while probing the bootstrap"
fi

if [[ "$JB_MODE" == "roothide" ]]; then
    JBROOT=$(print -r -- "$PROBE_RAW" | validate_roothide_probe roothide) || exit 1
    RPATH="export PATH=${JBROOT}/usr/bin:${JBROOT}/usr/sbin:${JBROOT}/bin:${JBROOT}/sbin:/usr/bin:/bin:/usr/sbin:/sbin"
    ZSH_BIN="${JBROOT}/bin/zsh"
    # Procursus-roothide binaries (cp, chmod, sha256sum, zsh) redirect /var/* into
    # <jbroot>/var/* unless prefixed with /rootfs, while System /bin/sh uses /var/*.
    HOST_ROOT="/rootfs"
    ok "RootHide jbroot: $JBROOT"
else
    print -r -- "$PROBE_RAW" | validate_roothide_probe rootless >/dev/null || exit 1
fi

if ! ZSH_STATE=$(sh_dev "$RPATH; [ -x '$ZSH_BIN' ] && echo present || echo absent" 2>/dev/null); then
    die "normal-boot SSH disconnected while checking the bootstrap"
fi
[[ "$ZSH_STATE" == "present" ]] \
    || die "zsh not found at $ZSH_BIN. Run ./install_bootstrap.sh first."
ok "zsh present"

# ---------------------------------------------------------------- compare
say "comparing"
FAIL=0
for f in profile zshrc; do
    want=$(shasum -a 256 "shell/$f" | awk '{print $1}')
    got=$(sh_dev "$RPATH; sha256sum ${HOST_ROOT}/var/root/.$f 2>/dev/null" | awk '{print $1}')
    if [[ "$want" == "$got" ]]; then
        ok ".$f up to date"
    elif [[ -z "$got" ]]; then
        skip ".$f absent on device"
        FAIL=1
    else
        skip ".$f differs from repo"
        FAIL=1
    fi
done

if sh_dev "$RPATH; [ -f /var/log/lastlog ]" 2>/dev/null; then
    ok "lastlog present"
else
    skip "lastlog absent, dropbear will warn on every login"
    FAIL=1
fi

if (( CHECK_ONLY )); then
    if (( FAIL )); then
        printf '\n    run without --check to fix\n'
        exit 1
    fi
    printf '\n    nothing to do\n'
    exit 0
fi

# ---------------------------------------------------------------- install
say "installing"

# Keep one copy of whatever was there first, and only the first time, so
# re-running this never overwrites a real original with our own file.
sh_dev "$RPATH
for f in .profile .zprofile .zshrc; do
    if [ -f /var/root/\$f ] && [ ! -f /var/root/\$f.orig ]; then
        cp ${HOST_ROOT}/var/root/\$f ${HOST_ROOT}/var/root/\$f.orig || exit 1
    fi
done"
ok "originals preserved as .orig (first run only)"

put shell/profile /var/root/.profile
put shell/zshrc   /var/root/.zshrc
ok "profile and zshrc written"

# .zprofile only needs PATH: .zshrc does the rest, and is what interactive
# shells read. Written inline rather than shipped, since it is one line in
# rootless mode, and dynamic jbroot resolution in roothide mode.
if [[ "$JB_MODE" == "roothide" ]]; then
    ZPROF_TMP=$(mktemp "${TMPDIR:-/tmp}/liter8-zprofile.XXXXXX") || exit 1
    sed -n '1,/^unset _l8_jbroot$/p' shell/zshrc > "$ZPROF_TMP"
    put "$ZPROF_TMP" /var/root/.zprofile
    # Procursus-roothide zsh resolves HOME=/var/root to <jbroot>/var/root, so
    # mirror .zprofile and .zshrc there too for interactive root zsh sessions.
    sh_dev "$RPATH; mkdir -p /var/root"
    sh_dev "$RPATH; tee '${JBROOT}/var/root/.zprofile' >/dev/null" < "$ZPROF_TMP"
    sh_dev "$RPATH; tee '${JBROOT}/var/root/.zshrc' >/dev/null" < shell/zshrc
    rm -f "$ZPROF_TMP"
else
    sh_dev "printf '%s\n' '$RPATH' > /var/root/.zprofile"
fi
ok "zprofile written"

sh_dev "$RPATH; : > /var/log/lastlog && chmod 644 ${HOST_ROOT}/var/log/lastlog"
ok "lastlog created"

# ---------------------------------------------------------------- verify
say "verifying"
for f in profile zshrc; do
    want=$(shasum -a 256 "shell/$f" | awk '{print $1}')
    got=$(sh_dev "$RPATH; sha256sum ${HOST_ROOT}/var/root/.$f" | awk '{print $1}')
    [[ "$want" == "$got" ]] || die ".$f did not land intact"
    ok ".$f matches repo"
done

# A syntax error in either file would break every future login, so both are
# parsed on the device before we call this done.
sh_dev '/bin/sh -n /var/root/.profile'      || die ".profile has a syntax error, reverting is advised"
sh_dev "'$ZSH_BIN' -n ${HOST_ROOT}/var/root/.zprofile"  || die ".zprofile has a syntax error"
sh_dev "'$ZSH_BIN' -n ${HOST_ROOT}/var/root/.zshrc"     || die ".zshrc has a syntax error"
ok "both parse on the device"

printf '\n    Reconnect to pick it up. Expect:\n'
printf '        <device-name>:~ #            normal boot\n'
printf '        [SSHRD] <device-name>:~ #    SSH ramdisk\n\n'
