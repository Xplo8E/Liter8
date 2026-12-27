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

. ./normal_boot_ssh.zsh

CHECK_ONLY=0
[[ "$1" == "--check" ]] && CHECK_ONLY=1

# apt_install_dev <tail-lines> <apt-get install arguments...>
#
# Run one apt-get install and return apt's own exit status. Name a staged deb by
# absolute path: the repair call runs before the staging directory exists, so
# this must not cd into it.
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
    local lines=$1; shift
    sh_dev "$RPATH
        DEBIAN_FRONTEND=noninteractive apt-get install -y $* \
            > /tmp/.liter8-apt.log 2>&1
        rc=\$?
        tail -$lines /tmp/.liter8-apt.log
        rm -f /tmp/.liter8-apt.log
        exit \$rc"
}

# report_trollstore <skip text>: say whether TrollStore Lite is registered. The
# callers' skip texts differ because the install hint names a file that only
# exists once the helper deb is installed.
report_trollstore() {
    local app
    app=$(sh_dev "$RPATH
        find /var/containers/Bundle/Application -maxdepth 2 -name 'TrollStoreLite.app' -print -quit 2>/dev/null" | tr -d '\r')
    if [[ -n "$app" ]]; then
        ok "TrollStore Lite registered at $app"
    else
        skip "$1"
    fi
}

# Must match the pins in fetch_payloads.sh.
LLVM_VER="16.0.0~5.9.2~RELEASE-1"
DEBUGSERVER_DEB="debugserver-16_${LLVM_VER}_iphoneos-arm64.deb"
TROLLSTORE_VER="2.1.1-ios27+2"
TROLLSTORE_DEB="com.opa334.trollstorehelper27_${TROLLSTORE_VER}_iphoneos-arm64.deb"
DS_PATH=/var/jb/usr/lib/llvm-16/bin/debugserver

# apt resolves each deb's dependencies on the device, so this script never has
# to know about libllvm16, libclang-cpp16, ldid or libplist3. That needs working
# internet on the phone, which is checked before anything is installed.

say "checking payloads"
for f in debugserver "$DEBUGSERVER_DEB" "$TROLLSTORE_DEB"; do
    [[ -f "payload/$f" ]] \
        || die "payload/$f missing. Run ./fetch_payloads.sh debugserver trollstore first."
done
for k in set-exception-port thread-set-state cs.debugger; do
    ../tools/ldid_macosx_arm64 -e payload/debugserver 2>/dev/null \
        | grep -q "com.apple.private.$k" \
        || die "payload/debugserver is missing com.apple.private.$k; re-run fetch_payloads.sh"
done
PAYLOAD_SHA=$(shasum -a 256 payload/debugserver | awk '{print $1}')
ok "payload present, re-signed, all three entitlements"

say "checking the device"
trap '[[ -z "$IPROXY_PID" ]] || kill "$IPROXY_PID" 2>/dev/null' EXIT
connect_normal_boot

if ! MOUNTS=$(sh_dev '/sbin/mount' 2>/dev/null); then
    die "cannot reach normal-boot SSH on port 2222; the device may still be booting"
fi
if print -r -- "$MOUNTS" | grep -q 'md0 on /'; then
    die "device is in SSHRD. This one runs on a NORMAL boot."
fi
ok "normal boot"

sh_dev "$RPATH; command -v dpkg >/dev/null" \
    || die "dpkg not found. Run ./install_bootstrap.sh first."
sh_dev "$RPATH; command -v apt-get >/dev/null" \
    || die "apt-get not found. Run ./install_bootstrap.sh first."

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
# --no-remove: a repair is only allowed to install. If apt's plan would remove
# a package (one of the user's, or a bootstrap one whose dependency vanished),
# it aborts instead of -y silently accepting the removal.
say "checking apt dependencies"
if sh_dev "$RPATH; apt-get check" >/dev/null 2>&1; then
    ok "no broken dependencies"
elif (( CHECK_ONLY )); then
    skip "broken dependencies; a normal run repairs them with apt --fix-broken install"
else
    apt_install_dev 8 --no-remove --fix-broken \
        || die "apt could not repair dependencies without removing packages; run 'apt --fix-broken install' on the device and review what it removes"
    sh_dev "$RPATH; apt-get check" >/dev/null 2>&1 \
        || die "dependencies are still broken after apt --fix-broken install"
    ok "broken dependencies repaired"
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
    report_trollstore "TrollStore Lite not registered"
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
    apt_install_dev 6 --allow-downgrades "/var/root/.liter8-debs/$DEBUGSERVER_DEB" \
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
    apt_install_dev 8 "/var/root/.liter8-debs/$TROLLSTORE_DEB" \
        || die "apt-get install of $TROLLSTORE_DEB failed"
    TS_NOW=$(sh_dev "$RPATH; dpkg-query -W -f='\${Version}' com.opa334.trollstorehelper27 2>/dev/null" | tr -d '\r')
    [[ "$TS_NOW" == "$TROLLSTORE_VER" ]] \
        || die "trollstorehelper27 reports '${TS_NOW:-nothing}' after install, expected $TROLLSTORE_VER"
    ok "helper $TS_NOW installed"
fi

# The postinst registers TrollStore Lite as a container app. Report it rather
# than asserting: registration can legitimately be deferred, and a missing
# bundle is worth seeing without failing the whole stage.
report_trollstore "TrollStore Lite not registered yet; run: trollstorehelper install /var/jb/usr/share/trollstore27/TrollStoreLite.ipa"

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
