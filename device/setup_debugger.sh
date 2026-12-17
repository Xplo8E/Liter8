#!/bin/zsh
#
# Install debugserver. RUN FROM THE MAC, with the device on a NORMAL BOOT.
#
#   ./setup_debugger.sh            install
#   ./setup_debugger.sh --check    report device state, change nothing
#
# Needs ./fetch_payloads.sh debugserver first. That downloads three pinned debs
# from the Procursus index, verifies their SHA256, and re-signs debugserver with
# the three entitlements it ships without. Everything here just moves those
# artifacts onto the device, so the phone itself needs no network and no apt.
#
# Deliberately NOT part of sshrd_provision.sh: /var/jb lives on the Data volume
# and is writable on a normal boot, so none of this needs the System volume
# mounted read-write and folding it in would force a DFU cycle for a debugger.
#
# Deliberately NOT part of finalize.sh either. finalize completes the bootstrap
# and must stay on the critical path; a 53 MB optional debugger does not belong
# there.
#
# Why debugserver is re-signed at all: the stock binary can attach to a platform
# daemon, but it CANNOT set a hardware breakpoint. lldb reports the breakpoint as
# set and it then never fires. Verified by an A/B on one boot against one target.
#
# And why hardware breakpoints specifically: software breakpoints do not work on
# this platform at all. The write to a shared-cache code page is silently
# discarded, so `breakpoint set -H` is mandatory. Before the TXM debug-mapping
# gates were understood, the same attempt SIGKILLed the target with
# CODESIGNING / Invalid Page. See docs/design/DEBUGGING_PLATFORM_DAEMONS.md.

set -e
cd "${0:A:h}"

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
put() {
    if [[ "$JB_MODE" == "roothide" ]]; then
        [[ -n "${JBROOT:-}" ]] || die "RootHide jbroot is not resolved"
        [[ "$2" != *"'"* ]] || die "unsafe remote path: $2"
        case "$2" in
            "$JBROOT"/*|*/.jbroot-*/*)
                # /bin/sh redirection (> $2) and /bin/cat lack AppBundles storage
                # entitlements and fail with EPERM inside JBROOT; Procursus tee
                # writes inside AppBundles directly.
                sh_dev "$RPATH; rm -f '$2' && '${JBROOT}/usr/bin/tee' '$2' >/dev/null" < "$1"
                ;;
            *)
                "$SSHPASS" -p "$PW" ssh "${SSHOPT[@]}" "$DEV" "cat > $2" < "$1"
                ;;
        esac
    else
        "$SSHPASS" -p "$PW" ssh "${SSHOPT[@]}" "$DEV" "cat > $2" < "$1"
    fi
}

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

# apt_install_dev <deb> <tail-lines> [extra apt flags...]
#
# Install one staged deb and return apt's own exit status.
#
# This exists because the obvious spelling is wrong in a way that hides
# failures. `apt-get install ... | tail -6` returns *tail's* status, which is
# always 0, so a `|| die` after it never fires: apt would print
# "E: Unmet dependencies", the script would report success, and the real failure
# surfaced two stages later as a confusing missing-file error. That happened, and
# it took three passes to diagnose.
#
# apt's output is still wanted, since its last few lines are what explain a
# failure, so it is redirected to a file, replayed, and the saved status
# returned. `set -o pipefail` is deliberately not used instead: this runs under
# whatever /bin/sh the ramdisk and the booted device provide, and POSIX sh does
# not require pipefail.
apt_install_dev() {
    local deb=$1 lines=$2; shift 2
    sh_dev "$RPATH; cd /var/root/.liter8-debs || exit 1
        DEBIAN_FRONTEND=noninteractive apt-get install -y $* ./$deb \
            > /tmp/.liter8-apt.log 2>&1
        rc=\$?
        tail -$lines /tmp/.liter8-apt.log
        rm -f /tmp/.liter8-apt.log
        exit \$rc"
}

LDID=../tools/ldid_macosx_arm64
"$LDID" -v 2>&1 | grep -q "Link Identity Editor" || LDID=$(command -v ldid || true)

RPATH='export PATH=/var/jb/usr/bin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/sbin:/usr/bin:/bin:/usr/sbin:/sbin'

# Must match the pins in fetch_payloads.sh.
LLVM_VER="16.0.0~5.9.2~RELEASE-1"
DEBUGSERVER_DEB="debugserver-16_${LLVM_VER}_iphoneos-arm64.deb"
TROLLSTORE_VER="2.1.1-ios27+2"
TROLLSTORE_DEB="com.opa334.trollstorehelper27_${TROLLSTORE_VER}_iphoneos-arm64.deb"
DS_PATH=/var/jb/usr/lib/llvm-16/bin/debugserver

# apt resolves each deb's dependencies on the device, so this script never has
# to know about libllvm16, libclang-cpp16, ldid or libplist3. That needs working
# internet on the phone, which is checked before anything is installed.

if [[ "$JB_MODE" == "roothide" ]]; then
    "$LDID" -v 2>&1 | grep -q "Link Identity Editor" \
        || die "ldid not found on host; brew install ldid-procursus"
    command -v python3 >/dev/null || die "python3 not found on host"
    command -v codesign >/dev/null || die "codesign not found on host"
    command -v plutil >/dev/null || die "plutil not found on host"
    [[ -x /usr/libexec/PlistBuddy ]] || die "/usr/libexec/PlistBuddy not found on host"
else
    say "checking payloads"
    for f in debugserver "$DEBUGSERVER_DEB" "$TROLLSTORE_DEB"; do
        [[ -f "payload/$f" ]] \
            || die "payload/$f missing. Run ./fetch_payloads.sh debugserver trollstore first."
    done
    for k in set-exception-port thread-set-state cs.debugger; do
        "$LDID" -e payload/debugserver 2>/dev/null \
            | grep -q "com.apple.private.$k" \
            || die "payload/debugserver is missing com.apple.private.$k; re-run fetch_payloads.sh"
    done
    PAYLOAD_SHA=$(shasum -a 256 payload/debugserver | awk '{print $1}')
    ok "payload present, re-signed, all three entitlements"
fi

say "checking the device"
if ! sh_dev 'exit 0' >/dev/null 2>&1; then
    [[ "$DEV" == root@localhost && "${LITER8_SSH_PORT:-2222}" == 2222 ]] \
        || die "cannot reach $DEV on port ${LITER8_SSH_PORT:-2222}"
    command -v iproxy >/dev/null 2>&1 || die "iproxy not found (brew install libimobiledevice)"
    iproxy 2222:22 >/dev/null 2>&1 &
    IPROXY_PID=$!
    trap 'kill "$IPROXY_PID" 2>/dev/null' EXIT
    sleep 2
fi

if ! MOUNTS=$(sh_dev '/sbin/mount' 2>/dev/null); then
    die "cannot reach normal-boot SSH on port 2222; the device may still be booting"
fi
if print -r -- "$MOUNTS" | grep -q 'md0 on /'; then
    die "device is in SSHRD. This one runs on a NORMAL boot."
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
    DS_PATH="${JBROOT}/usr/lib/llvm-16/bin/debugserver"
    DS_BIN="${JBROOT}/usr/bin/debugserver-16"
    WORK_DIR="payload-roothide/.work"
    ok "RootHide jbroot: $JBROOT"

    sh_dev "$RPATH; [ -x '${JBROOT}/usr/bin/dpkg' ]" \
        || die "dpkg not found under $JBROOT. Run ./install_bootstrap.sh first."
    sh_dev "$RPATH; [ -x '${JBROOT}/usr/bin/apt-get' ]" \
        || die "apt-get not found under $JBROOT. Run ./install_bootstrap.sh first."
else
    print -r -- "$PROBE_RAW" | validate_roothide_probe rootless >/dev/null || exit 1
    WORK_DIR="payload/.work"
    sh_dev "$RPATH; command -v dpkg >/dev/null" \
        || die "dpkg not found. Run ./install_bootstrap.sh first."
    sh_dev "$RPATH; command -v apt-get >/dev/null" \
        || die "apt-get not found. Run ./install_bootstrap.sh first."
fi

# The device needs internet because apt resolves the dependencies there. Probe
# the repo itself rather than a generic host: a captive portal or a DNS-only
# answer would pass a ping and then fail the install halfway through.
#
# `apt-get update` is the probe, not wget. A fresh Procursus bootstrap has no
# wget, no curl, no nc and no ping, so probing with any of them reports "cannot
# reach the repo" on exactly the first run this check exists to protect. apt is
# guaranteed present because the install below needs it, and succeeding here
# proves the one thing that has to work.
say "checking device internet"
IFACE_STATE=$(sh_dev "$RPATH; ifconfig en0 2>/dev/null | grep -c 'status: active'" | tr -d '\r')
if ! sh_dev "$RPATH; apt-get update -o Acquire::Retries=1" >/dev/null 2>&1; then
    if [[ "$IFACE_STATE" == "0" ]]; then
        die "the device has no Wi-Fi connection. Connect it to Wi-Fi and run this again."
    fi
    die "the device is on Wi-Fi but apt could not reach its repositories. Check its internet connection and run this again."
fi
ok "device package lists updated"

# A fresh install leaves the bootstrap's own dependencies unmet: `essential`
# wants a package manager dpkg knows about (Sileo.app is installed outside dpkg)
# and `libkrw0` wants a libkrw0-plugin. apt then refuses every install below with
# "Unmet dependencies". Repair them here, where the network is known to work; it
# is what `apt --fix-broken install` did by hand on the devices that hit this.
# In roothide mode, require fw finalize --jb-mode roothide (roothide-fixlinks)
# BEFORE any mutating apt-get commands so apt --fix-broken cannot run before
# sileo-roothide.deb is registered/held and libkrw0-dummy is installed.
if [[ "$JB_MODE" == "roothide" ]] && (( ! CHECK_ONLY )); then
    sh_dev "$RPATH; [ -x '${JBROOT}/usr/libexec/liter8/roothide-fixlinks' ]" \
        || die "${JBROOT}/usr/libexec/liter8/roothide-fixlinks missing; run fw finalize --jb-mode roothide first"
fi

# --no-remove: a repair is only allowed to install. If apt's plan would remove
# a package (one of the user's, or a bootstrap one whose dependency vanished),
# it aborts instead of -y silently accepting the removal.
say "checking apt dependencies"
if sh_dev "$RPATH; apt-get check" >/dev/null 2>&1; then
    ok "no broken dependencies"
elif (( CHECK_ONLY )); then
    skip "broken dependencies; a normal run repairs them with apt --fix-broken install"
else
    sh_dev "$RPATH
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-remove --fix-broken > /tmp/.liter8-apt.log 2>&1
        rc=\$?
        tail -8 /tmp/.liter8-apt.log
        rm -f /tmp/.liter8-apt.log
        exit \$rc" || die "apt could not repair dependencies without removing packages; run 'apt --fix-broken install' on the device and review what it removes"
    sh_dev "$RPATH; apt-get check" >/dev/null 2>&1 \
        || die "dependencies are still broken after apt --fix-broken install"
    ok "broken dependencies repaired"
fi

if [[ "$JB_MODE" == "roothide" ]]; then
    has_resigned_debugger() {
        local candidate=$1
        [[ -s "$candidate" ]] || return 1
        codesign -dv "$candidate" 2>&1 | grep -q 'flags=0x2(adhoc)' || return 1
        codesign -v "$candidate" >/dev/null 2>&1 || return 1
        local k
        for k in set-exception-port thread-set-state cs.debugger; do
            "$LDID" -e "$candidate" 2>/dev/null | grep -q "com.apple.private.$k" || return 1
        done
        return 0
    }

    mkdir -p "$WORK_DIR"
    READBACK="$WORK_DIR/setup_debugger.readback"
    rm -f "$READBACK"
    sh_dev "$RPATH; [ -f '$DS_PATH' ] && cat '$DS_PATH'" > "$READBACK" 2>/dev/null || true

    INSTALLED=0
    if has_resigned_debugger "$READBACK" && sh_dev "$RPATH; [ -x '$DS_BIN' ]" >/dev/null 2>&1; then
        skip "device already has re-signed debugserver with all three debugger entitlements"
        INSTALLED=1
    elif [[ -s "$READBACK" ]]; then
        ok "device has debugserver without full debugger entitlements/signature, will re-sign"
    else
        ok "debugserver not installed yet"
    fi

    if (( CHECK_ONLY )); then
        say "check only, nothing changed"
        sh_dev "$RPATH; dpkg-query -W -f='    \${Package} \${Version} \${db:Status-Status}\n' \
            debugserver-16 libllvm16 libclang-cpp16 2>&1" || true
        if (( INSTALLED )); then
            ok "debugserver at $DS_PATH is ad-hoc signed with all 3 debugger entitlements"
        else
            skip "debugserver is absent or not re-signed with the 3 debugger entitlements"
        fi
        skip "TrollStore Lite skipped in roothide mode (com.opa334.trollstorehelper27 has no pinned iphoneos-arm64e RootHide package)"
        exit 0
    fi

    if (( ! INSTALLED )); then
        say "installing debugserver-16 from RootHide APT"
        sh_dev "$RPATH
            DEBIAN_FRONTEND=noninteractive '${JBROOT}/usr/bin/apt-get' install -y debugserver-16 > /tmp/.liter8-apt.log 2>&1
            rc=\$?
            tail -8 /tmp/.liter8-apt.log
            rm -f /tmp/.liter8-apt.log
            exit \$rc" || die "apt-get install -y debugserver-16 failed"
        ok "debugserver-16 and its RootHide dependencies installed"

        sh_dev "$RPATH; [ -x '${JBROOT}/usr/libexec/liter8/roothide-fixlinks' ]" \
            || die "${JBROOT}/usr/libexec/liter8/roothide-fixlinks missing; run fw finalize --jb-mode roothide first"
        sh_dev "$RPATH; '${JBROOT}/usr/libexec/liter8/roothide-fixlinks'" \
            || die "roothide-fixlinks failed after installing debugserver-16"
        ok "roothide-fixlinks normalized debugserver symlinks and .jbroot links"

        say "re-signing debugserver with debugger entitlements"
        STOCK_BIN="$WORK_DIR/debugserver.stock"
        ENT_PLIST="$WORK_DIR/debugserver.entitlements.plist"
        rm -f "$STOCK_BIN" "$ENT_PLIST"
        sh_dev "$RPATH; [ -f '$DS_PATH' ] && cat '$DS_PATH'" > "$STOCK_BIN" 2>/dev/null || true
        [[ -s "$STOCK_BIN" ]] || die "$DS_PATH missing after installing debugserver-16"

        codesign -d --entitlements "$ENT_PLIST" --xml "$STOCK_BIN" 2>/dev/null \
            || die "cannot read stock debugserver entitlements"
        plutil -convert xml1 "$ENT_PLIST"
        stock_count=$(grep -c '<key>' "$ENT_PLIST" || true)
        [[ "${stock_count:-0}" -ge 1 ]] || die "unexpected empty entitlements on stock debugserver"

        for k in com.apple.private.set-exception-port \
                 com.apple.private.thread-set-state \
                 com.apple.private.cs.debugger; do
            if /usr/libexec/PlistBuddy -c "Print :$k" "$ENT_PLIST" >/dev/null 2>&1; then
                /usr/libexec/PlistBuddy -c "Set :$k true" "$ENT_PLIST" >/dev/null \
                    || die "could not set $k"
            else
                /usr/libexec/PlistBuddy -c "Add :$k bool true" "$ENT_PLIST" >/dev/null \
                    || die "could not add $k"
            fi
        done

        "$LDID" -Idebugserver -S"$ENT_PLIST" -Cadhoc "$STOCK_BIN" \
            || die "ldid failed to re-sign debugserver"
        has_resigned_debugger "$STOCK_BIN" \
            || die "re-signed debugserver failed entitlements or ad-hoc signature check"

        RESIGNED_SHA=$(shasum -a 256 "$STOCK_BIN" | awk '{print $1}')
        put "$STOCK_BIN" "$DS_PATH.liter8-new" \
            || die "could not stage $DS_PATH.liter8-new on device"
        sh_dev "$RPATH; chown 0:0 '$DS_PATH.liter8-new' && chmod 755 '$DS_PATH.liter8-new' && mv -f '$DS_PATH.liter8-new' '$DS_PATH'" \
            || die "could not replace $DS_PATH on device"
        sh_dev "$RPATH; cat '$DS_PATH'" > "$READBACK" 2>/dev/null || true
        GOT=$(shasum -a 256 "$READBACK" | awk '{print $1}')
        [[ "$GOT" == "$RESIGNED_SHA" ]] \
            || die "on-device debugserver hash is ${GOT:-unreadable}, expected $RESIGNED_SHA"

        # Ensure debugserver-16 resolves cleanly to the re-signed debugserver.
        if sh_dev "$RPATH; [ -L '$DS_BIN' ]" >/dev/null 2>&1; then
            sh_dev "$RPATH; '${JBROOT}/usr/libexec/liter8/roothide-fixlinks'" \
                || die "roothide-fixlinks failed"
        elif sh_dev "$RPATH; [ -f '$DS_BIN' ]" >/dev/null 2>&1; then
            put "$STOCK_BIN" "$DS_BIN.liter8-new" \
                || die "could not stage $DS_BIN.liter8-new on device"
            sh_dev "$RPATH; chown 0:0 '$DS_BIN.liter8-new' && chmod 755 '$DS_BIN.liter8-new' && mv -f '$DS_BIN.liter8-new' '$DS_BIN'" \
                || die "could not replace $DS_BIN on device"
            sh_dev "$RPATH; cat '$DS_BIN'" > "$READBACK" 2>/dev/null || true
            GOT_BIN=$(shasum -a 256 "$READBACK" | awk '{print $1}')
            [[ "$GOT_BIN" == "$RESIGNED_SHA" ]] \
                || die "on-device $DS_BIN hash is ${GOT_BIN:-unreadable}, expected $RESIGNED_SHA"
        else
            sh_dev "$RPATH; ln -s ../lib/llvm-16/bin/debugserver '$DS_BIN'" \
                || die "could not link $DS_BIN -> ../lib/llvm-16/bin/debugserver"
        fi
        ok "re-signed debugserver in place ($RESIGNED_SHA)"
    fi

    say "holding the packages"
    sh_dev "$RPATH; '${JBROOT}/usr/bin/apt-mark' hold debugserver-16 libllvm16 libclang-cpp16 2>&1 | sed 's/^/    /'" || true

    if sh_dev "$RPATH; [ -x '${JBROOT}/usr/libexec/liter8/roothide-fixlinks' ]" >/dev/null 2>&1; then
        sh_dev "$RPATH; '${JBROOT}/usr/libexec/liter8/roothide-fixlinks'" \
            || die "roothide-fixlinks failed"
        ok "roothide-fixlinks verified"
    fi
    if sh_dev "$RPATH; [ -x '${JBROOT}/usr/libexec/liter8/tweaksign' ]" >/dev/null 2>&1; then
        sh_dev "$RPATH; '${JBROOT}/usr/libexec/liter8/tweaksign'" >/dev/null 2>&1 || true
    fi

    say "TrollStore helper (roothide)"
    skip "TrollStore Lite skipped in roothide mode (com.opa334.trollstorehelper27 has no pinned iphoneos-arm64e RootHide package)"

    say "verifying"
    VER=$(sh_dev "$RPATH; '$DS_BIN' --version 2>&1 | head -1" | tr -d '\r')
    print -r -- "$VER" | grep -q 'PROJECT:lldb' || die "debugserver did not report a version: $VER"
    ok "$VER"

    say "done"
    cat <<EOF
    Start a session (one pid or process name):

      ssh -p 2222 root@localhost \\
        'nohup $DS_BIN 127.0.0.1:1237 --attach=<pid> >/var/root/ds.log 2>&1 &'
      ssh -N -L 1237:127.0.0.1:1237 -p 2222 root@127.0.0.1

      lldb -o 'platform select remote-ios' -o 'process connect connect://127.0.0.1:1237'
      (lldb) breakpoint set -H -n <symbol>

    breakpoint set -H is required. Software breakpoints are silently dropped.
    Always \`detach\` in lldb before stopping debugserver: killing debugserver
    takes the attached process with it.

    Attaching to a daemon needs a DeviceSupport tree for this exact build or
    lldb hangs on connect. See docs/design/DEBUGGING_PLATFORM_DAEMONS.md.
EOF
    exit 0
fi

# The device has no shasum and no openssl, so the file is read back and hashed
# on the Mac. Same approach as the uicache staging check in sshrd_provision.sh.
dev_sha_of() {
    local staged="payload/.work/setup_debugger.readback"
    mkdir -p payload/.work
    rm -f "$staged"
    sh_dev "$RPATH; [ -f $1 ] && cat $1" > "$staged" 2>/dev/null || true
    [[ -s "$staged" ]] || { print -n ""; return }
    shasum -a 256 "$staged" | awk '{print $1}'
}

DEV_SHA=$(dev_sha_of "$DS_PATH")
if [[ "$DEV_SHA" == "$PAYLOAD_SHA" ]]; then
    skip "device already has this exact re-signed debugserver"
    INSTALLED=1
else
    [[ -n "$DEV_SHA" ]] && ok "device has a different debugserver, will replace" \
                        || ok "debugserver not installed yet"
    INSTALLED=0
fi

if (( CHECK_ONLY )); then
    say "check only, nothing changed"
    # dpkg-query -f uses ${variable} substitution, not printf conversions.
    sh_dev "$RPATH; dpkg-query -W -f='    \${Package} \${Version} \${db:Status-Status}\n' \
        debugserver-16 libllvm16 libclang-cpp16 ldid com.opa334.trollstorehelper27 2>&1" || true
    TS_APP=$(sh_dev "$RPATH
        find /var/containers/Bundle/Application -maxdepth 2 -name 'TrollStoreLite.app' -print -quit 2>/dev/null" | tr -d '\r')
    [[ -n "$TS_APP" ]] && ok "TrollStore Lite registered at $TS_APP" \
                       || skip "TrollStore Lite not registered"
    exit 0
fi

# Shared staging directory. Created before either install because the TrollStore
# step below runs even when debugserver was already present.
sh_dev "$RPATH; mkdir -p /var/root/.liter8-debs"

if (( ! INSTALLED )); then
    say "installing debugserver"
    # `apt-get install ./file.deb` installs the verified local deb AND resolves
    # its dependencies from the repo, which is why the internet check above is a
    # hard requirement rather than a warning.
    put "payload/$DEBUGSERVER_DEB" "/var/root/.liter8-debs/$DEBUGSERVER_DEB"
    apt_install_dev "$DEBUGSERVER_DEB" 6 --allow-downgrades \
        || die "apt-get install of $DEBUGSERVER_DEB failed"
    ok "debugserver-16 and its dependencies installed"

    say "installing the re-signed debugserver"
    # dpkg has just written the stock binary. Replace it in place, so the
    # packaged debugserver-16 symlink keeps working and there is no second copy
    # to keep in sync.
    put payload/debugserver "$DS_PATH.liter8-new"
    sh_dev "$RPATH; chmod 755 $DS_PATH.liter8-new && mv -f $DS_PATH.liter8-new $DS_PATH"
    GOT=$(dev_sha_of "$DS_PATH")
    [[ "$GOT" == "$PAYLOAD_SHA" ]] \
        || die "on-device debugserver hash is ${GOT:-unreadable}, expected $PAYLOAD_SHA"
    ok "re-signed debugserver in place"
fi

say "holding the packages"
# Without this an apt upgrade reinstalls the stock binary over the re-signed one
# and hardware breakpoints silently stop firing, which is a miserable thing to
# debug. --check reports drift via the hash comparison above.
sh_dev "$RPATH; apt-mark hold debugserver-16 libllvm16 libclang-cpp16 2>&1 | sed 's/^/    /'" || true

say "TrollStore helper $TROLLSTORE_VER"
TS_HAVE=$(sh_dev "$RPATH; dpkg-query -W -f='\${Version}' com.opa334.trollstorehelper27 2>/dev/null" | tr -d '\r')
if [[ "$TS_HAVE" == "$TROLLSTORE_VER" ]]; then
    skip "already installed"
else
    # Nothing is re-signed: the deb carries the iOS 27 patched helper and its
    # postinst installs the bundled TrollStoreLite.ipa. apt pulls ldid, and
    # libplist3 beneath it.
    put "payload/$TROLLSTORE_DEB" "/var/root/.liter8-debs/$TROLLSTORE_DEB"
    apt_install_dev "$TROLLSTORE_DEB" 8 \
        || die "apt-get install of $TROLLSTORE_DEB failed"
    TS_NOW=$(sh_dev "$RPATH; dpkg-query -W -f='\${Version}' com.opa334.trollstorehelper27 2>/dev/null" | tr -d '\r')
    [[ "$TS_NOW" == "$TROLLSTORE_VER" ]] \
        || die "trollstorehelper27 reports '${TS_NOW:-nothing}' after install, expected $TROLLSTORE_VER"
    ok "helper $TS_NOW installed"
fi

# The postinst registers TrollStore Lite as a container app. Report it rather
# than asserting: registration can legitimately be deferred, and a missing
# bundle is worth seeing without failing the whole stage.
TS_APP=$(sh_dev "$RPATH
    find /var/containers/Bundle/Application -maxdepth 2 -name 'TrollStoreLite.app' -print -quit 2>/dev/null" | tr -d '\r')
if [[ -n "$TS_APP" ]]; then
    ok "TrollStore Lite registered at $TS_APP"
else
    skip "TrollStore Lite not registered yet; run: trollstorehelper install /var/jb/usr/share/trollstore27/TrollStoreLite.ipa"
fi

sh_dev "$RPATH; rm -rf /var/root/.liter8-debs" >/dev/null 2>&1 || true

say "verifying"
VER=$(sh_dev "$RPATH; /var/jb/usr/bin/debugserver-16 --version 2>&1 | head -1" | tr -d '\r')
print -r -- "$VER" | grep -q 'PROJECT:lldb' || die "debugserver did not report a version: $VER"
ok "$VER"

say "done"
cat <<'EOF'
    Start a session (one pid or process name):

      ssh -p 2222 root@localhost \
        'nohup /var/jb/usr/bin/debugserver-16 127.0.0.1:1237 --attach=<pid> >/var/root/ds.log 2>&1 &'
      ssh -N -L 1237:127.0.0.1:1237 -p 2222 root@127.0.0.1

      lldb -o 'platform select remote-ios' -o 'process connect connect://127.0.0.1:1237'
      (lldb) breakpoint set -H -n <symbol>

    breakpoint set -H is required. Software breakpoints are silently dropped.
    Always `detach` in lldb before stopping debugserver: killing debugserver
    takes the attached process with it.

    Attaching to a daemon needs a DeviceSupport tree for this exact build or
    lldb hangs on connect. See docs/design/DEBUGGING_PLATFORM_DAEMONS.md.
EOF
