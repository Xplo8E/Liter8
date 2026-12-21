#!/bin/sh
# sshrd_provision.sh - everything that has to happen from SSHRD, in one pass.
#
# Run on the HOST with the device booted into SSHRD. It stages payloads over
# ssh and runs the device-side work, then verifies. Every step is idempotent:
# re-running is safe and already-done steps are skipped, so this can be used
# both for a fresh restore and to top up a device after a partial run.
#
# The System volume is read-only on a normal boot, which is the only reason any
# of this needs SSHRD at all. Group it here so one trip does the lot.
#
#   ./sshrd_provision.sh              # everything
#   ./sshrd_provision.sh --list       # show the steps
#   ./sshrd_provision.sh resolv apps  # only the named steps
#   ./sshrd_provision.sh --check      # mount volumes and verify end state
#
# Nothing is deleted. Replaced files keep a .orig; replaced directories a .prev.

set -e
BASE="$(cd "$(dirname "$0")" && pwd)"
cd "$BASE"

# Host-side helper binaries. Resolved from $BASE rather than the working
# directory so the script works when invoked by an absolute path. Where tools/
# sits is the only thing that differs between the repo and research copies, so
# it is resolved once here rather than spelled out at each call site.
TOOLS="$BASE/../tools"

# The unified-log reader. The staged runtime carries it beside the scripts,
# as a symlink into the immutable resource directory. A run from the checkout
# finds the committed copy one level up, beside the tools.
OSLOG="$BASE/oslog"
[ -f "$OSLOG" ] || OSLOG="$BASE/../payloads/oslog"

STEPS="mounts ticket setup userland pairing wifi keychain truststore usermanager cellular screentime injection tweaks cache jbtools logging sileo resolv apps hybrid27 verify"

usage() {
    echo "steps: $STEPS"
    echo "  mounts   mount System rw, Data and Preboot (always runs first)"
    echo "  ticket   extract this restore's APTicket from Preboot"
    echo "  setup    patch Setup.app to skip unavailable first-run panes"
    echo "  userland patch and re-sign the SEP/activation daemons"
    echo "  pairing  install lockdownd, coreauthd companion guard and RemoteXPC repair"
    echo "  wifi     keep Wi-Fi network passwords across reboots without SEP"
  echo "  keychain software system keychain: securityd wraps keychain items"
    echo "           with software class keys (marker-gated; see E04 notes)"
    echo "  truststore user-domain trust store: trustd accepts .mobileconfig certs on SEP-less boots"
    echo "  usermanager personal persona: usermanagerd provides real type 0 persona on SEP-less boots"
    echo "  cellular unseal baseband calibration and stop CommCenter refusing a data context"
    echo "  screentime make Setup's unavailable ScreenTime requests fail fast"
    echo "  injection install launchd hook plus icon grant, disabled for first boot"
    echo "  tweaks   install the tweak loader and the TweakInject payloads"
    echo "  cache    deploy the launchd service cache (dropbear + jbboot + DDI watcher + watchdogd mitigation)"
    echo "  jbtools  install boot helpers and the iOS 27 uicache"
    echo "  logging  install the os_log reader so the device's log can be read"
    echo "  sileo      install Sileo (from payload/, built by fetch_payloads.sh)"
    # TrollStore is not installed here. It goes on after first boot from a deb,
    # so it can be updated without another DFU trip. See COMMANDS.md.
    echo "  resolv   write /private/etc/resolv.conf so CLI DNS works"
    echo "  apps     copy the 50 removable system apps into /Applications"
    echo "  hybrid27 stage optional marker-gated l8hybrid27.dylib (dormant without .liter8-hybrid27)"
    echo "  verify   check the end state"
    exit 0
}

CHECK_ONLY=0
WITH_SEP=0
[ "${LITER8_WITH_SEP:-0}" = 1 ] && WITH_SEP=1
PKG_MANAGER="${LITER8_PKG_MANAGER-sileo}"
case "$PKG_MANAGER" in
    sileo|irisin|both) ;;
    *)
        printf '    [!] unsupported LITER8_PKG_MANAGER=%s (expected sileo, irisin, or both)\n' "$PKG_MANAGER" >&2
        exit 1
        ;;
esac
want_sileo()  { [ "$PKG_MANAGER" = sileo ] || [ "$PKG_MANAGER" = both ]; }
want_irisin() { [ "$PKG_MANAGER" = irisin ] || [ "$PKG_MANAGER" = both ]; }
case "${1:-}" in
    --list|-h|--help) usage ;;
    --check) CHECK_ONLY=1; WANT="mounts verify" ;;
    "") WANT="$STEPS" ;;
    *) WANT="mounts $* verify" ;;
esac

wants() { case " $WANT " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }

# ssh's own askpass hook rather than sshpass, which races this dropbear's
# password prompt and intermittently sends the wrong secret. The shim keeps the
# `-p <password> ssh|scp ...` call shape, so the call sites below are unchanged.
# Its header has the measurements.
SSHPASS="$BASE/askpass-sshpass"
# Prefer a native ldid. The bundled one is arm64 only, so it cannot run on an
# Intel Mac. See https://github.com/Xplo8E/Liter8/issues/2.
LDID="$TOOLS/ldid_macosx_arm64"
"$LDID" -v 2>&1 | grep -q "Link Identity Editor" || LDID=$(command -v ldid || true)
# The bundled gtar is x86_64, so it needs Rosetta on Apple Silicon. Liter8 also
# puts tools/ first on PATH, so `command -v gtar` finds that same x86_64 copy
# and falling back to "$TOOLS/gtar" lands on the binary that just failed. Walk
# every directory for one that runs before accepting the bundled copy. The two
# Homebrew prefixes come last because the inherited PATH may carry neither,
# matching HostTool.homebrewBinaryDirectories.
GTAR=""
gtar_ifs=$IFS
IFS=:
for gtar_directory in $PATH /opt/homebrew/bin /usr/local/bin; do
    [ -x "$gtar_directory/gtar" ] || continue
    "$gtar_directory/gtar" --version >/dev/null 2>&1 || continue
    GTAR="$gtar_directory/gtar"
    break
done
IFS=$gtar_ifs
[ -n "$GTAR" ] || GTAR="$TOOLS/gtar"
# Allow the device's ECDSA key and AES-CTR cipher without dropping SSH defaults.
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=25 -o HostKeyAlgorithms=+ecdsa-sha2-nistp521 -o Ciphers=+aes128-ctr -p 2222"
DEV="root@localhost"
PW=alpine
SSH_ATTEMPTS=5

IPSW_ROOT=${IPSW_ROOT:-/tmp/ios27-rootfs} # decrypted root filesystem, mounted
STAGE=/mnt2/_provision                # device-side staging, Data volume
LAUNCHD_SHA=${LITER8_LAUNCHD_SHA:?Liter8 did not provide the reviewed launchd hash}
LAUNCHD_CACHE_SHA=${LITER8_LAUNCHD_CACHE_SHA:?Liter8 did not provide the reviewed launchd cache hash}
LAUNCHD_CACHE_DAEMONS=${LITER8_LAUNCHD_CACHE_DAEMONS:?Liter8 did not provide the reviewed launchd daemon count}
SETUP_METHODS=${LITER8_SETUP_METHODS:?Liter8 did not provide the reviewed Setup method count}

say()  { printf '\n\033[1m==> %s\033[0m\n' "$1"; }
ok()   { printf '    [+] %s\n' "$1"; }
skip() { printf '    [=] %s\n' "$1"; }
die()  { printf '    [!] %s\n' "$1"; exit 1; }

JB_MODE="${LITER8_JB_MODE-rootless}"
case "$JB_MODE" in
    rootless)
        PAYLOAD_DIR="payload"
        ;;
    roothide)
        PAYLOAD_DIR="payload-roothide"
        ;;
    *)
        die "unsupported LITER8_JB_MODE='$JB_MODE' (expected 'rootless' or 'roothide')"
        ;;
esac
JBROOT=""
JBROOT_NAME=""

is_jbroot_name() {
    _jbn=$1
    case "$_jbn" in
        .jbroot-[0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F]) ;;
        *) return 1 ;;
    esac
    _hex=${_jbn#.jbroot-}
    [ "$_hex" = "0000000000000000" ] && return 1
    _b7=${_hex%??????????????}; _rest=${_hex#??}
    _b6=${_rest%????????????}; _rest=${_rest#??}
    _b5=${_rest%??????????}; _rest=${_rest#??}
    _b4=${_rest%????????}; _rest=${_rest#??}
    _b3=${_rest%??????}; _rest=${_rest#??}
    _b2=${_rest%????}; _rest=${_rest#??}
    _b1=${_rest%??}
    _b0=${_rest#??}
    _xor=$(( (0x$_b7 ^ 0x$_b6 ^ 0x$_b5 ^ 0x$_b4 ^ 0x$_b3 ^ 0x$_b2 ^ 0x$_b1) & 0xFF ))
    [ "$_xor" -eq "$((0x$_b0))" ]
}

discover_roothide_jbroot() {
    _probe=$(sh_dev '
if [ -e /mnt2/jb ] || [ -L /mnt2/jb ]; then
    echo "CONFLICT:/mnt2/jb"
    exit 0
fi
APPS=/mnt2/containers/Bundle/Application
if [ ! -d "$APPS" ] || [ -L "$APPS" ]; then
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
echo "PROBE_DONE"
' | tr -d '\r') || die "failed to probe RootHide jbroot under /mnt2"

    _rh_count=0
    _saw_done=0
    _found_name=""
    _old_ifs=$IFS
    IFS='
'
    for _line in $_probe; do
        case "$_line" in
            CONFLICT:*)
                IFS=$_old_ifs
                die "forbidden /mnt2/jb exists in roothide mode (${_line#CONFLICT:})"
                ;;
            NO_APPS_DIR)
                IFS=$_old_ifs
                die "/mnt2/containers/Bundle/Application is missing or a symlink; run liter8 fw bootstrap --jb-mode roothide first"
                ;;
            SYMLINK:*)
                IFS=$_old_ifs
                die "RootHide jbroot must not be a symlink: ${_line#SYMLINK:}"
                ;;
            OTHER:*)
                IFS=$_old_ifs
                die "RootHide jbroot entry is not a directory: ${_line#OTHER:}"
                ;;
            STAT_ERR:*)
                IFS=$_old_ifs
                die "could not inspect RootHide jbroot: ${_line#STAT_ERR:}"
                ;;
            DIR:*)
                _drest=${_line#DIR:}
                _duid=${_drest%%:*}
                _dpath=${_drest#*:}
                _bname=${_dpath##*/}
                if ! is_jbroot_name "$_bname"; then
                    IFS=$_old_ifs
                    die "invalid RootHide jbroot name or XOR checksum: $_bname"
                fi
                if [ "${LITER8_JBROOT_SKIP_UID_CHECK:-0}" != 1 ] && [ "$_duid" != 0 ]; then
                    IFS=$_old_ifs
                    die "RootHide jbroot $_bname is owned by uid ${_duid:-unknown}, expected 0"
                fi
                _rh_count=$((_rh_count + 1))
                if [ "$_rh_count" -gt 1 ]; then
                    IFS=$_old_ifs
                    die "multiple valid RootHide .jbroot-* directories found under /mnt2/containers/Bundle/Application"
                fi
                _found_name=$_bname
                ;;
            PROBE_DONE)
                _saw_done=1
                ;;
        esac
    done
    IFS=$_old_ifs

    [ "$_saw_done" = 1 ] || die "incomplete RootHide jbroot probe output"
    [ "$_rh_count" = 1 ] || die "no valid RootHide .jbroot-* found under /mnt2/containers/Bundle/Application; run liter8 fw bootstrap --jb-mode roothide first"
    JBROOT_NAME=$_found_name
    JBROOT="/mnt2/containers/Bundle/Application/$JBROOT_NAME"
}

# Create/replace relative symlinks inside $JBROOT via a host-built tar.gz so
# provisioning never relies on `ln` existing in the SSHRD ramdisk.
# Arguments: alternating <rel_link_path> <target> pairs.
install_jbroot_symlinks() {
    _links_tar=payload/.work/roothide-links.tar.gz
    mkdir -p payload/.work
    rm -f "$_links_tar"
    python3 - "$_links_tar" "$@" <<'PY' || die "failed to package RootHide symlinks"
import io, os, sys, tarfile

out_tar = sys.argv[1]
args = sys.argv[2:]
if len(args) % 2 != 0:
    raise SystemExit("symlink args must be link/target pairs")

with tarfile.open(out_tar, "w:gz", format=tarfile.GNU_FORMAT) as tf:
    for i in range(0, len(args), 2):
        link_rel = args[i].lstrip("/")
        target = args[i + 1]
        info = tarfile.TarInfo(name=link_rel)
        info.type = tarfile.SYMTYPE
        info.linkname = target
        info.mode = 0o777
        info.uid = 0
        info.gid = 0
        tf.addfile(info)
PY
    _rm_list=""
    _dir_list=""
    _is_link=1
    for _arg in "$@"; do
        if [ "$_is_link" = 1 ]; then
            case "$_arg" in
                */*) _dir_list="$_dir_list '${_arg%/*}'" ;;
            esac
            _rm_list="$_rm_list '$_arg'"
            _is_link=0
        else
            _is_link=1
        fi
    done
    must_dev "
cd '$JBROOT' || { echo 'missing $JBROOT'; exit 1; }
for d in $_dir_list; do
    [ -L \"\$d\" ] && { echo \"symlink dir \$d\"; exit 1; }
    mkdir -p \"\$d\" || exit 1
done
for l in $_rm_list; do
    [ -d \"\$l\" ] && [ ! -L \"\$l\" ] && { echo \"directory blocks symlink \$l\"; exit 1; }
    rm -f \"\$l\"
done
echo DONE_OK
" "could not prepare RootHide symlink targets"
    timeout 900 "$SSHPASS" -p "$PW" ssh $SSHOPT "$DEV" \
        "umask 022; cd '$JBROOT' && tar xzf - --numeric-owner" < "$_links_tar" \
        || die "failed to install RootHide symlinks"
}

check_jbroot_symlink() {
    _link=$1
    _want=$2
    _res=$(sh_dev "P='$_link'
if [ ! -e \"\$P\" ] && [ ! -L \"\$P\" ]; then echo 'STATE:ABSENT'; exit 0; fi
if [ ! -L \"\$P\" ]; then echo 'STATE:NOT_SYMLINK'; exit 0; fi
_ls=\$(ls -ldn \"\$P\" 2>/dev/null) || { echo 'STATE:UNREADABLE'; exit 0; }
echo \"LS:\$_ls\"
if [ ! -e \"\$P\" ]; then echo 'STATE:DANGLING'; else echo 'STATE:EXISTS'; fi" < /dev/null 2>/dev/null | tr -d '\r') || { echo "UNREADABLE"; return; }

    case "$_res" in
        *STATE:ABSENT*)      echo "ABSENT"; return ;;
        *STATE:NOT_SYMLINK*) echo "MISMATCH (not a symlink)"; return ;;
        *STATE:UNREADABLE*)  echo "UNREADABLE"; return ;;
    esac

    _ls=$(printf '%s\n' "$_res" | sed -n 's/^LS://p' | head -n 1)
    [ -n "$_ls" ] || { echo "UNREADABLE"; return; }
    _got=${_ls#*" -> "}
    if [ "$_got" = "$_ls" ]; then
        echo "UNREADABLE (no symlink target in ls output)"
        return
    fi
    if [ "$_got" != "$_want" ]; then
        echo "MISMATCH (points to $_got, expected $_want)"
        return
    fi
    case "$_res" in
        *STATE:EXISTS*) echo "OK" ;;
        *)              echo "MISMATCH (dangling -> $_got)" ;;
    esac
}

# SSHRD's old Dropbear occasionally rejects a valid password when the workflow
# opens several connections back-to-back. Buffer each attempt independently so
# a partial failed read cannot be concatenated with the successful retry.
sh_dev() {
    _L8_SSH_OUT=$(mktemp "${TMPDIR:-/tmp}/liter8-ssh-out.XXXXXX")
    _L8_SSH_ERR=$(mktemp "${TMPDIR:-/tmp}/liter8-ssh-err.XXXXXX")
    _L8_SSH_TRY=1
    while [ "$_L8_SSH_TRY" -le "$SSH_ATTEMPTS" ]; do
        : > "$_L8_SSH_OUT"
        : > "$_L8_SSH_ERR"
        # The SSH ramdisk shell runs with umask 0000, so every directory a
        # step creates implicitly would come out world-writable (777). Set the
        # usual 022 here rather than trusting each mkdir to chmod.
        # shellcheck disable=SC2086  # $SSHOPT is an option LIST and must word-split
        if timeout 900 "$SSHPASS" -p "$PW" ssh $SSHOPT "$DEV" "umask 022;" "$@" \
                > "$_L8_SSH_OUT" 2> "$_L8_SSH_ERR"; then
            cat "$_L8_SSH_OUT"
            rm -f "$_L8_SSH_OUT" "$_L8_SSH_ERR"
            return 0
        else
            _L8_SSH_STATUS=$?
        fi
        if [ "$_L8_SSH_TRY" -eq "$SSH_ATTEMPTS" ]; then
            cat "$_L8_SSH_OUT"
            cat "$_L8_SSH_ERR" >&2
            rm -f "$_L8_SSH_OUT" "$_L8_SSH_ERR"
            return "$_L8_SSH_STATUS"
        fi
        _L8_SSH_TRY=$((_L8_SSH_TRY + 1))
        sleep 1
    done
}

# Single-quoted bodies passed to must_dev/sh_dev are deliberate: the variables
# inside them belong to the DEVICE and must not be expanded on the host. Linters
# will flag those quotes as a mistake; they are not. Run the linter with that
# check suppressed rather than "fixing" the quoting.
#
# Run device-side work and require it to print DONE_OK as its last act.
# ssh's exit status is not trustworthy enough on its own here: it reports the
# transport result, and `set -e` does not propagate out of $(...) or pipelines.
# An explicit marker is unambiguous.
must_dev() {
    _out=$(sh_dev "$1" 2>&1) || true
    if ! printf '%s' "$_out" | grep -q DONE_OK; then
        printf '%s\n' "$_out" | sed 's/^/        /'
        die "${2:-device step failed: $1}"
    fi
    printf '%s' "$_out" | grep -v DONE_OK | sed 's/^/        /' || true
}

# Copy a file to the device and verify the byte count landed.
put() {
    [ -f "$1" ] || die "missing local file: $1"
    _sz=$(wc -c < "$1" | tr -d ' ')
    _L8_PUT_ERR=$(mktemp "${TMPDIR:-/tmp}/liter8-ssh-put.XXXXXX")
    _L8_PUT_TRY=1
    while :; do
        : > "$_L8_PUT_ERR"
        # shellcheck disable=SC2086  # same: $SSHOPT must word-split
        if timeout 900 "$SSHPASS" -p "$PW" ssh $SSHOPT "$DEV" "umask 022; cat > $2" \
                < "$1" 2> "$_L8_PUT_ERR"; then
            rm -f "$_L8_PUT_ERR"
            break
        fi
        if [ "$_L8_PUT_TRY" -eq "$SSH_ATTEMPTS" ]; then
            cat "$_L8_PUT_ERR" >&2
            rm -f "$_L8_PUT_ERR"
            die "transfer failed: $1 -> $2"
        fi
        _L8_PUT_TRY=$((_L8_PUT_TRY + 1))
        sleep 1
    done
    # tr runs on the HOST here (output of ssh), so it is fine
    _got=$(sh_dev "wc -c < $2" 2>/dev/null | tr -d ' \r')
    [ "$_got" = "$_sz" ] || die "short write: $2 is $_got bytes, expected $_sz"
}

# Reap an owned USB forward before the shell exits. Provisioning runs directly
# after install_dropbear.sh, and allowing either phase's old iproxy to linger
# can make the next SSH connection authenticate through a dying transport.
stop_owned_iproxy() {
    kill "$IPROXY_PID" 2>/dev/null || true
    wait "$IPROXY_PID" 2>/dev/null || true
}

# Check a binary's entitlements against one of the reviewed profiles:
#   none      - zero entitlements permitted
#   container - platform-application, no-container, AppBundles, AppDataContainers
#   reboot    - container entitlements + userspace-reboot
# Returns 0 on match; on mismatch writes a concise reason to stdout and returns 1.
binary_entitlements_fault() {
    _bef_bin=$1
    _bef_profile=$2
    _bef_ents=$("$LDID" -e "$_bef_bin" 2>/dev/null) || {
        echo "could not read entitlements"
        return 1
    }
    if [ "$_bef_profile" = none ]; then
        [ -z "$_bef_ents" ] && return 0
        echo "unexpectedly carries entitlements"
        return 1
    fi
    _bef_compact=$(printf '%s' "$_bef_ents" | tr -d ' \t\r\n')
    case "$_bef_profile" in
        container)
            _bef_req="com.apple.private.security.storage.AppBundles com.apple.private.security.storage.AppDataContainers com.apple.private.security.no-container platform-application"
            ;;
        reboot)
            _bef_req="com.apple.private.xpc.launchd.userspace-reboot com.apple.private.security.storage.AppBundles com.apple.private.security.storage.AppDataContainers com.apple.private.security.no-container platform-application"
            ;;
        *)
            echo "unknown entitlement profile $_bef_profile"
            return 1
            ;;
    esac
    for _bef_key in $_bef_req; do
        if ! printf '%s' "$_bef_compact" | grep -qF "<key>${_bef_key}</key><true/>"; then
            echo "missing ${_bef_key} entitlement"
            return 1
        fi
    done
    for _bef_bad in get-task-allow task_for_pid-allow com.apple.private.security.no-sandbox; do
        if printf '%s\n' "$_bef_ents" | grep -qF "$_bef_bad"; then
            echo "unexpectedly carries $_bef_bad"
            return 1
        fi
    done
    return 0
}

verify_binary_signing() {
    _vbs_bin=$1
    _vbs_profile=$2
    codesign -v "$_vbs_bin" || die "$_vbs_bin signature verification failed"
    codesign -dv "$_vbs_bin" 2>&1 | grep -q 'flags=0x2(adhoc)' \
        || die "$_vbs_bin is not ad-hoc signed"
    if ! _vbs_err=$(binary_entitlements_fault "$_vbs_bin" "$_vbs_profile"); then
        die "$_vbs_bin $_vbs_err"
    fi
    _vbs_archs=$(lipo -archs "$_vbs_bin")
    case " $_vbs_archs " in *" arm64 "*)  ;; *) die "$_vbs_bin is missing arm64"  ;; esac
    case " $_vbs_archs " in *" arm64e "*) ;; *) die "$_vbs_bin is missing arm64e" ;; esac
}

verify_readback_signing() {
    _vrs_bin=$1
    _vrs_profile=$2
    _vrs_label=${3:-$_vrs_bin}
    codesign -v "$_vrs_bin" || die "$_vrs_label signature verification failed"
    codesign -dv "$_vrs_bin" 2>&1 | grep -q 'flags=0x2(adhoc)' \
        || die "$_vrs_label is not ad-hoc signed"
    if ! _vrs_err=$(binary_entitlements_fault "$_vrs_bin" "$_vrs_profile"); then
        die "$_vrs_label $_vrs_err"
    fi
}

# ---------------------------------------------------------------- preflight
say "preflight"
# -x passes for an arm64 binary on an Intel Mac, so the native helpers below are
# run rather than just tested. They fail far into provisioning otherwise, with
# only "Bad CPU type in executable". askpass-sshpass is a /bin/sh script with no
# architecture to get wrong, so -x is the whole check for it.
[ -x "$SSHPASS" ] || die "missing $SSHPASS"
"$LDID" -v 2>&1 | grep -q "Link Identity Editor" \
    || die "ldid at $LDID cannot run on this host; brew install ldid-procursus"
"$GTAR" --version >/dev/null 2>&1 \
    || die "gtar at $GTAR cannot run on this host; brew install gnu-tar"
command -v timeout >/dev/null 2>&1 || die "timeout not found (brew install coreutils)"
if ! sh_dev 'exit 0' >/dev/null 2>&1; then
    command -v iproxy >/dev/null 2>&1 || die "iproxy not found (brew install libimobiledevice)"
    iproxy 2222:22 >/dev/null 2>&1 &
    IPROXY_PID=$!
    trap stop_owned_iproxy EXIT
    sleep 2
fi
sh_dev 'exit 0' >/dev/null 2>&1 || die "cannot reach SSH on port 2222 (is SSHRD booted?)"

sh_dev '/sbin/mount | /usr/bin/grep -q "md0 on /"' \
    || die "device is NOT in SSHRD. Refusing; this would write to the wrong place."
ok "device is in SSHRD"

# ------------------------------------------------------------------ mounts
say "mounts"
# Preboot holds the restore-bound APTicket extracted by the ticket step below. The ramdisk
# mounts only System and Data on its own, so searching an unmounted /mnt6 would otherwise
# look like a missing ticket. The ticket step requires exactly one matching image.
# Preboot's partition number differs by device (disk1s6 on n104, disk1s5 on j171aap,
# where disk1s6 is Update), so select it by its APFS role. /mnt6 stays the mountpoint.
mkdir -p payload/.work
sh_dev '/usr/sbin/ioreg -r -c AppleAPFSVolume -l' > payload/.work/apfs-volumes.txt \
    || die "could not read APFS volume roles"
preboot_device=$(python3 apfs_role.py Preboot < payload/.work/apfs-volumes.txt) \
    || die "could not identify the Preboot volume"
must_dev "
mkdir -p /mnt1 /mnt2 /mnt6 2>/dev/null
/sbin/mount | /usr/bin/grep -q '^$preboot_device on /mnt6 ' || {
    /sbin/umount /mnt6 2>/dev/null
    /sbin/mount_apfs -o rdonly '$preboot_device' /mnt6 || { echo 'could not mount Preboot'; exit 1; }
}
echo DONE_OK
" "could not mount the Preboot volume"
if [ "$CHECK_ONLY" = 1 ]; then
    if [ "$JB_MODE" = roothide ]; then
        must_dev '
mkdir -p /mnt1 /mnt2 /mnt6 2>/dev/null
/sbin/mount | /usr/bin/grep -q " on /mnt1 " || /sbin/mount_apfs -o rdonly /dev/disk1s1 /mnt1 2>/dev/null
/sbin/mount | /usr/bin/grep -q " on /mnt2 " || /sbin/mount_apfs -o rdonly /dev/disk1s2 /mnt2 2>/dev/null
/sbin/mount | /usr/bin/grep -q " on /mnt1 " || { echo "System volume not mounted"; exit 1; }
/sbin/mount | /usr/bin/grep -q " on /mnt2 " || { echo "Data volume not mounted"; exit 1; }
[ -d /mnt1/Applications ] || { echo "System volume not mounted"; exit 1; }
if [ -e /mnt2/jb ] || [ -L /mnt2/jb ]; then echo "forbidden /mnt2/jb exists in roothide mode"; exit 1; fi
[ -d /mnt2/containers/Bundle/Application ] && [ ! -L /mnt2/containers/Bundle/Application ] || { echo "RootHide bootstrap is absent; run liter8 fw bootstrap --jb-mode roothide first"; exit 1; }
echo DONE_OK
' "could not mount System and Data read-only"
    else
        must_dev '
mkdir -p /mnt1 /mnt2 /mnt6 2>/dev/null
/sbin/mount | /usr/bin/grep -q " on /mnt1 " || /sbin/mount_apfs -o rdonly /dev/disk1s1 /mnt1 2>/dev/null
/sbin/mount | /usr/bin/grep -q " on /mnt2 " || /sbin/mount_apfs -o rdonly /dev/disk1s2 /mnt2 2>/dev/null
/sbin/mount | /usr/bin/grep -q " on /mnt1 " || { echo "System volume not mounted"; exit 1; }
/sbin/mount | /usr/bin/grep -q " on /mnt2 " || { echo "Data volume not mounted"; exit 1; }
[ -d /mnt1/Applications ] || { echo "System volume not mounted"; exit 1; }
[ -d /mnt2/jb ] || { echo "bootstrap is absent at /mnt2/jb; run liter8 fw bootstrap first"; exit 1; }
echo DONE_OK
' "could not mount System and Data read-only"
    fi
    ok "System, Data and Preboot mounted (read-only)"
else
    if [ "$JB_MODE" = roothide ]; then
        must_dev '
mkdir -p /mnt1 /mnt2 /mnt6 2>/dev/null
/sbin/mount_apfs /dev/disk1s1 /mnt1 2>/dev/null
/sbin/mount_apfs /dev/disk1s2 /mnt2 2>/dev/null
/sbin/mount -u -o rw /dev/disk1s1 2>/dev/null
/sbin/mount -u -o rw /dev/disk1s2 2>/dev/null
[ -d /mnt1/Applications ] || { echo "System volume not mounted"; exit 1; }
if [ -e /mnt2/jb ] || [ -L /mnt2/jb ]; then echo "forbidden /mnt2/jb exists in roothide mode"; exit 1; fi
[ -d /mnt2/containers/Bundle/Application ] && [ ! -L /mnt2/containers/Bundle/Application ] || { echo "RootHide bootstrap is absent; run liter8 fw bootstrap --jb-mode roothide first"; exit 1; }
touch /mnt1/Applications/.wtest 2>/dev/null || { echo "System volume NOT writable"; exit 1; }
rm -f /mnt1/Applications/.wtest
touch /mnt2/.wtest 2>/dev/null || { echo "Data volume NOT writable"; exit 1; }
rm -f /mnt2/.wtest
echo DONE_OK
' "could not mount System and Data read-write"
    else
        must_dev '
mkdir -p /mnt1 /mnt2 /mnt6 2>/dev/null
/sbin/mount_apfs /dev/disk1s1 /mnt1 2>/dev/null
/sbin/mount_apfs /dev/disk1s2 /mnt2 2>/dev/null
/sbin/mount -u -o rw /dev/disk1s1 2>/dev/null
/sbin/mount -u -o rw /dev/disk1s2 2>/dev/null
[ -d /mnt1/Applications ] || { echo "System volume not mounted"; exit 1; }
[ -d /mnt2/jb ] || { echo "bootstrap is absent at /mnt2/jb; run liter8 fw bootstrap first"; exit 1; }
touch /mnt1/Applications/.wtest 2>/dev/null || { echo "System volume NOT writable"; exit 1; }
rm -f /mnt1/Applications/.wtest
touch /mnt2/.wtest 2>/dev/null || { echo "Data volume NOT writable"; exit 1; }
rm -f /mnt2/.wtest
echo DONE_OK
' "could not mount System and Data read-write"
    fi
    ok "System and Data rw, Preboot mounted"
fi
# /mnt1 and /mnt2 are still mounted by fixed partition number. That number is
# not portable -- Preboot above already differs between n104 (disk1s6) and
# j171aap (disk1s5) -- and the /mnt2/jb guard below cannot prove which volume
# it is, because this workflow created that directory. Compare the mounted
# device against the role the device itself reports instead of trusting the
# number, so provisioning cannot land the bootstrap on the wrong volume.
data_device=$(python3 apfs_role.py Data < payload/.work/apfs-volumes.txt) \
    || die "could not identify the Data volume"
mounted_data=$(sh_dev "/sbin/mount | /usr/bin/grep ' on /mnt2 ' | /usr/bin/sed -e 's/ on .*//'" \
    | tr -d '\r' | sed -n '1p')
[ "$mounted_data" = "$data_device" ] \
    || die "/mnt2 is '$mounted_data', but the APFS Data role is '$data_device'"
ok "Data volume matches its APFS role"
if [ "$JB_MODE" = roothide ]; then
    discover_roothide_jbroot
    ok "RootHide jbroot validated: $JBROOT_NAME"
fi
if [ "$CHECK_ONLY" = 0 ]; then
    sh_dev "mkdir -p $STAGE" >/dev/null
fi

# --------------------------------------------------------------- APTicket
if wants ticket && [ "$CHECK_ONLY" = 0 ]; then
    say "restore-bound APTicket"
    mkdir -p payload/.work
    sep_paths=$(sh_dev '/usr/bin/find /mnt6 -type f -name sep-firmware.img4 2>/dev/null' \
        | tr -d '\r')
    sep_count=$(printf '%s\n' "$sep_paths" | sed '/^$/d' | wc -l | tr -d ' ')
    [ "$sep_count" = 1 ] \
        || die "expected one sep-firmware.img4 in Preboot, found $sep_count"
    sep_path=$(printf '%s\n' "$sep_paths" | sed -n '1p')

    sep_new=payload/.work/dev_sep.img4.new
    ticket_new=payload/.work/t8030_apticket.der.new
    rm -f "$sep_new" "$ticket_new"
    sh_dev "/bin/cat '$sep_path'" > "$sep_new" \
        || die "could not read $sep_path"
    [ -s "$sep_new" ] || die "downloaded sep-firmware.img4 is empty"
    "$LITER8_SELF" img4 extract-manifest "$sep_new" "$ticket_new" >/dev/null \
        || die "could not extract the APTicket from $sep_path"
    [ -s "$ticket_new" ] || die "extracted APTicket is empty"

    [ ! -f dev_sep.img4 ] \
        || cp -p dev_sep.img4 payload/.work/dev_sep.img4.prev
    [ ! -f t8030_apticket.der ] \
        || cp -p t8030_apticket.der payload/.work/t8030_apticket.der.prev
    mv -f "$sep_new" dev_sep.img4
    mv -f "$ticket_new" t8030_apticket.der
    ok "t8030_apticket.der extracted ($(wc -c < t8030_apticket.der | tr -d ' ') bytes)"
fi

# ------------------------------------------------------------------- Setup
if wants setup && [ "$CHECK_ONLY" = 0 ]; then
    say "Setup.app first-run panes"
    mkdir -p payload/.work
    setup_dev=/mnt1/Applications/Setup.app/Setup
    setup_local=payload/.work/Setup.pristine
    setup_patched=payload/.work/Setup.patched
    setup_entitlements=payload/.work/Setup.entitlements.plist
    setup_stage=${setup_dev}.usbl8r-new

    sh_dev "[ -f '$setup_dev' ]" || die "Setup executable missing at $setup_dev"
    # Always rebuild from Apple's preserved executable. Re-patching the deployed
    # copy is byte-safe, but it cannot recover the signing metadata that an older
    # broken provisioning pass may already have invalidated.
    sh_dev "if [ -f '$setup_dev.orig' ]; then /bin/cat '$setup_dev.orig'; else /bin/cat '$setup_dev'; fi" \
        > "$setup_local" || die "could not read the pristine Setup executable"
    [ -s "$setup_local" ] || die "downloaded Setup executable is empty"
    cp "$setup_local" "$setup_patched"
    python3 patch_setup.py "$setup_patched" --apply \
        --expect-count "$SETUP_METHODS" \
        --records payload/.work/Setup.records.json >/dev/null \
        || die "Setup patch failed"

    # Raw instruction edits invalidate the embedded CodeDirectory. That reaches
    # launchd as BADEXEC (0x55), then SpringBoard aborts until launchd reboots the
    # phone. Preserve Apple's complete entitlement set and bundle identifier while
    # replacing the stale signature, exactly as the successful beta-4 research did.
    "$LDID" -e "$setup_local" > "$setup_entitlements" \
        || die "could not read Setup entitlements"
    [ -s "$setup_entitlements" ] || die "Setup entitlement plist is empty"
    setup_identifier=$(codesign -d --verbose=4 "$setup_local" 2>&1 \
        | sed -n 's/^Identifier=//p' | sed -n '1p')
    [ "$setup_identifier" = com.apple.purplebuddy ] \
        || die "unexpected Setup signing identifier: ${setup_identifier:-missing}"
    "$LDID" -I"$setup_identifier" \
        -S"$setup_entitlements" -Cadhoc "$setup_patched" \
        || die "could not re-sign patched Setup"
    codesign -v "$setup_patched" \
        || die "patched Setup has an invalid CodeDirectory"
    [ "$(codesign -d --verbose=4 "$setup_patched" 2>&1 | sed -n 's/^Identifier=//p' | sed -n '1p')" = "$setup_identifier" ] \
        || die "patched Setup signing identifier changed"
    [ "$("$LDID" -e "$setup_patched")" = "$(cat "$setup_entitlements")" ] \
        || die "patched Setup entitlements changed"

    setup_sha=$(shasum -a 256 "$setup_patched" | awk '{print $1}')
    put "$setup_patched" "$setup_stage"
    sh_dev "/bin/cat '$setup_stage'" > payload/.work/Setup.staged
    [ "$(shasum -a 256 payload/.work/Setup.staged | awk '{print $1}')" = "$setup_sha" ] \
        || die "staged Setup hash mismatch"
    must_dev "
[ -f '$setup_dev.orig' ] || cp '$setup_dev' '$setup_dev.orig'
chmod 0755 '$setup_stage'
mv -f '$setup_stage' '$setup_dev'
echo DONE_OK
" "could not activate patched Setup executable"
    sh_dev "/bin/cat '$setup_dev'" > payload/.work/Setup.readback
    [ "$(shasum -a 256 payload/.work/Setup.readback | awk '{print $1}')" = "$setup_sha" ] \
        || die "Setup readback hash mismatch"
    ok "Setup patched, entitlement-preserving signature verified, deployed and read back"
fi

# --------------------------------------------------------------- userland
# These daemons are ordinary files on the System volume, but their
# failures happen late enough to resemble a bad kernel boot. Build every patch
# from the device's preserved .orig file so retries never patch an already
# modified executable. Swift finds the instruction patches; lockdownd uses one
# reviewed structural load-command edit. Python preserves the original signing
# identity and entitlements for both paths.
build_userland_patch() {
    U_NAME=$1
    U_DEVICE=$2
    U_DIR=payload/.work/userland
    U_PRISTINE=$U_DIR/$U_NAME.pristine
    U_PATCHED=$U_DIR/$U_NAME.patched
    U_RECORDS=$U_DIR/$U_NAME.records.json
    mkdir -p "$U_DIR"

    sh_dev "if [ -f '$U_DEVICE.orig' ]; then /bin/cat '$U_DEVICE.orig'; else /bin/cat '$U_DEVICE'; fi" \
        > "$U_PRISTINE" || die "could not read pristine $U_NAME from the device"
    [ -s "$U_PRISTINE" ] || die "pristine $U_NAME is empty"

    python3 userland_fixups.py binary "$U_NAME" "$U_PRISTINE" "$U_PATCHED" "$U_RECORDS" \
        --liter8 "$LITER8_SELF" --ldid "$LDID" \
        || die "could not build the $U_NAME fix"
}

deploy_userland_patch() {
    U_NAME=$1
    U_DEVICE=$2
    U_PATCHED=payload/.work/userland/$U_NAME.patched
    U_STAGED=$U_DEVICE.liter8-new
    U_READBACK=payload/.work/userland/$U_NAME.readback
    U_WANT=$(shasum -a 256 "$U_PATCHED" | awk '{print $1}')

    put "$U_PATCHED" "$U_STAGED"
    must_dev "
[ -f '$U_DEVICE.orig' ] || cp '$U_DEVICE' '$U_DEVICE.orig'
chmod 0755 '$U_STAGED'
mv -f '$U_STAGED' '$U_DEVICE'
echo DONE_OK
" "could not activate patched $U_NAME"

    sh_dev "/bin/cat '$U_DEVICE'" > "$U_READBACK" \
        || die "could not read back $U_NAME"
    U_GOT=$(shasum -a 256 "$U_READBACK" | awk '{print $1}')
    [ "$U_GOT" = "$U_WANT" ] || die "$U_NAME readback hash mismatch"
    ok "$U_NAME deployed and read back ($U_WANT)"
}

deploy_pairing_library() {
    P_LOCAL="$PAYLOAD_DIR/l8pair.dylib"
    P_DEVICE=/mnt1/usr/lib/l8pair.dylib
    P_STAGED=$P_DEVICE.liter8-new
    P_READBACK=payload/.work/userland/l8pair.readback
    mkdir -p payload/.work/userland

    [ -f "$P_LOCAL" ] || die "missing $P_LOCAL; run fetch_payloads.sh pairing"
    codesign -v "$P_LOCAL" || die "l8pair.dylib has an invalid CodeDirectory"
    P_WANT=$(shasum -a 256 "$P_LOCAL" | awk '{print $1}')
    put "$P_LOCAL" "$P_STAGED"
    must_dev "
[ -f '$P_DEVICE' ] && [ ! -f '$P_DEVICE.orig' ] && cp '$P_DEVICE' '$P_DEVICE.orig'
chmod 0755 '$P_STAGED'
mv -f '$P_STAGED' '$P_DEVICE'
echo DONE_OK
" "could not activate l8pair.dylib"
    sh_dev "/bin/cat '$P_DEVICE'" > "$P_READBACK" \
        || die "could not read back l8pair.dylib"
    P_GOT=$(shasum -a 256 "$P_READBACK" | awk '{print $1}')
    [ "$P_GOT" = "$P_WANT" ] || die "l8pair.dylib readback hash mismatch"
    ok "l8pair.dylib deployed and read back ($P_WANT)"
}

deploy_remotepairing_library() {
    R_LOCAL="$PAYLOAD_DIR/l8remotepairing.dylib"
    R_DEVICE=/mnt1/usr/lib/l8remotepairing.dylib
    R_STAGED=$R_DEVICE.liter8-new
    R_READBACK=payload/.work/userland/l8remotepairing.readback
    mkdir -p payload/.work/userland

    [ -f "$R_LOCAL" ] || die "missing $R_LOCAL; run fetch_payloads.sh pairing"
    codesign -v "$R_LOCAL" \
        || die "l8remotepairing.dylib has an invalid CodeDirectory"
    R_WANT=$(shasum -a 256 "$R_LOCAL" | awk '{print $1}')
    put "$R_LOCAL" "$R_STAGED"
    must_dev "
[ -f '$R_DEVICE' ] && [ ! -f '$R_DEVICE.orig' ] && cp '$R_DEVICE' '$R_DEVICE.orig'
chmod 0755 '$R_STAGED'
mv -f '$R_STAGED' '$R_DEVICE'
echo DONE_OK
" "could not activate l8remotepairing.dylib"
    sh_dev "/bin/cat '$R_DEVICE'" > "$R_READBACK" \
        || die "could not read back l8remotepairing.dylib"
    R_GOT=$(shasum -a 256 "$R_READBACK" | awk '{print $1}')
    [ "$R_GOT" = "$R_WANT" ] \
        || die "l8remotepairing.dylib readback hash mismatch"
    ok "l8remotepairing.dylib deployed and read back ($R_WANT)"
}

deploy_coreauth_library() {
    C_LOCAL="$PAYLOAD_DIR/l8coreauth.dylib"
    C_DEVICE=/mnt1/usr/lib/l8coreauth.dylib
    C_STAGED=$C_DEVICE.liter8-new
    C_READBACK=payload/.work/userland/l8coreauth.readback
    mkdir -p payload/.work/userland

    [ -f "$C_LOCAL" ] || die "missing $C_LOCAL; run fetch_payloads.sh pairing"
    codesign -v "$C_LOCAL" || die "l8coreauth.dylib has an invalid CodeDirectory"
    C_WANT=$(shasum -a 256 "$C_LOCAL" | awk '{print $1}')
    put "$C_LOCAL" "$C_STAGED"
    must_dev "
[ -f '$C_DEVICE' ] && [ ! -f '$C_DEVICE.orig' ] && cp '$C_DEVICE' '$C_DEVICE.orig'
chmod 0755 '$C_STAGED'
mv -f '$C_STAGED' '$C_DEVICE'
echo DONE_OK
" "could not activate l8coreauth.dylib"
    sh_dev "/bin/cat '$C_DEVICE'" > "$C_READBACK" \
        || die "could not read back l8coreauth.dylib"
    C_GOT=$(shasum -a 256 "$C_READBACK" | awk '{print $1}')
    [ "$C_GOT" = "$C_WANT" ] || die "l8coreauth.dylib readback hash mismatch"
    ok "l8coreauth.dylib deployed and read back ($C_WANT)"
}

deploy_hybrid27_library() {
    H27_LOCAL="$PAYLOAD_DIR/l8hybrid27.dylib"
    H27_DEVICE=/mnt1/usr/lib/l8hybrid27.dylib
    H27_STAGED=$H27_DEVICE.liter8-new
    H27_READBACK=payload/.work/userland/l8hybrid27.readback
    mkdir -p payload/.work/userland

    if [ ! -f "$H27_LOCAL" ]; then
        skip "missing $H27_LOCAL; l8hybrid27.dylib remains omitted (dormant)"
        return 0
    fi
    codesign -v "$H27_LOCAL" || die "l8hybrid27.dylib has an invalid CodeDirectory"
    codesign -dv "$H27_LOCAL" 2>&1 | grep -q 'flags=0x2(adhoc)' \
        || die "l8hybrid27.dylib is not ad-hoc signed"
    [ -z "$("$LDID" -e "$H27_LOCAL")" ] \
        || die "l8hybrid27.dylib unexpectedly carries entitlements"
    archs=$(lipo -archs "$H27_LOCAL")
    case " $archs " in *" arm64 "*)  ;; *) die "l8hybrid27.dylib is missing arm64"  ;; esac
    case " $archs " in *" arm64e "*) ;; *) die "l8hybrid27.dylib is missing arm64e" ;; esac

    H27_WANT=$(shasum -a 256 "$H27_LOCAL" | awk '{print $1}')
    put "$H27_LOCAL" "$H27_STAGED"
    must_dev "
[ -f '$H27_DEVICE' ] && [ ! -f '$H27_DEVICE.orig' ] && cp '$H27_DEVICE' '$H27_DEVICE.orig'
chmod 0755 '$H27_STAGED'
mv -f '$H27_STAGED' '$H27_DEVICE'
echo DONE_OK
" "could not activate l8hybrid27.dylib"
    sh_dev "/bin/cat '$H27_DEVICE'" > "$H27_READBACK" \
        || die "could not read back l8hybrid27.dylib"
    H27_GOT=$(shasum -a 256 "$H27_READBACK" | awk '{print $1}')
    [ "$H27_GOT" = "$H27_WANT" ] || die "l8hybrid27.dylib readback hash mismatch"
    ok "l8hybrid27.dylib deployed and read back ($H27_WANT) (dormant without .liter8-hybrid27)"
}

deploy_wifi_library() {
    W_LOCAL="$PAYLOAD_DIR/l8wifi.dylib"
    # Sealed System volume on purpose: see the comment in userland_fixups.py.
    W_DEVICE=/mnt1/usr/lib/l8wifi.dylib
    W_STAGED=$W_DEVICE.liter8-new
    W_READBACK=payload/.work/userland/l8wifi.readback
    mkdir -p payload/.work/userland

    [ -f "$W_LOCAL" ] || die "missing $W_LOCAL; run fetch_payloads.sh wifi"
    codesign -v "$W_LOCAL" || die "l8wifi.dylib has an invalid CodeDirectory"
    W_WANT=$(shasum -a 256 "$W_LOCAL" | awk '{print $1}')
    put "$W_LOCAL" "$W_STAGED"
    must_dev "
[ -f '$W_DEVICE' ] && [ ! -f '$W_DEVICE.orig' ] && cp '$W_DEVICE' '$W_DEVICE.orig'
chmod 0755 '$W_STAGED'
mv -f '$W_STAGED' '$W_DEVICE'
echo DONE_OK
" "could not activate l8wifi.dylib"
    sh_dev "/bin/cat '$W_DEVICE'" > "$W_READBACK" \
        || die "could not read back l8wifi.dylib"
    W_GOT=$(shasum -a 256 "$W_READBACK" | awk '{print $1}')
    [ "$W_GOT" = "$W_WANT" ] || die "l8wifi.dylib readback hash mismatch"
    ok "l8wifi.dylib deployed and read back ($W_WANT)"
}

retire_wifi_library() {
    # Remove a previously deployed l8wifi fallback (dylib, marker, patched
    # wifid restored from .orig if present) so AirPort SecItem writes reach
    # securityd and the keychain path owns them.
    must_dev "
rm -f /mnt1/usr/lib/l8wifi.dylib /mnt1/usr/lib/.liter8-wifi-credentials
if [ -f /mnt1/usr/sbin/wifid.orig ]; then
  cp /mnt1/usr/sbin/wifid.orig /mnt1/usr/sbin/wifid
  chmod 0755 /mnt1/usr/sbin/wifid
fi
ls -la /mnt1/usr/lib/l8wifi.dylib 2>/dev/null || echo L8WIFI-GONE
echo DONE_OK
" "could not retire the l8wifi fallback"
    ok "l8wifi fallback retired (keychain owns AirPort credentials)"
}

# The shim is inert without this marker, so a device whose Wi-Fi misbehaves is
# recovered by deleting one file from SSHRD rather than by restoring a
# re-signed binary. It sits beside the dylib on the System volume.
enable_wifi_credentials() {
    W_MARKER=/mnt1/usr/lib/.liter8-wifi-credentials
    must_dev "
: > '$W_MARKER.new'
chmod 0600 '$W_MARKER.new'
mv -f '$W_MARKER.new' '$W_MARKER'
echo DONE_OK
" "could not enable the AirPort credential shim marker"
    ok "wifid AirPort credential fallback enabled by scoped marker"
}

# The os_log reader. It goes on the Data volume, in root's home directory,
# because that is the only writable location on a normally booted device: the
# System volume is sealed read-only once the device has booted, and /var/root
# is where the host-side log reader looks for it. The binary carries Apple's
# private logging entitlements, and logd checks the caller's entitlements
# before it will open a stream, so the copy has to arrive byte for byte.
deploy_oslog() {
    O_LOCAL="$OSLOG"
    O_DEVICE=/mnt2/root/oslog
    O_STAGED=$O_DEVICE.liter8-new
    O_READBACK=payload/.work/oslog.readback
    mkdir -p payload/.work

    [ -f "$O_LOCAL" ] || die "missing $O_LOCAL; it is a Liter8 resource beside the scripts or in payloads/"
    O_WANT=$(shasum -a 256 "$O_LOCAL" | awk '{print $1}')
    put "$O_LOCAL" "$O_STAGED"
    must_dev "
chmod 0755 '$O_STAGED'
mv -f '$O_STAGED' '$O_DEVICE'
echo DONE_OK
" "could not activate oslog"
    sh_dev "/bin/cat '$O_DEVICE'" > "$O_READBACK" \
        || die "could not read back oslog"
    O_GOT=$(shasum -a 256 "$O_READBACK" | awk '{print $1}')
    [ "$O_GOT" = "$O_WANT" ] || die "oslog readback hash mismatch"
    # The signature is written by ldid, whose CodeDirectory does not carry the
    # ad-hoc flag that the host codesign insists on. The entitlement blob is
    # what logd reads, so that is what has to survive the transfer.
    "$LDID" -e "$O_READBACK" 2>/dev/null | grep -q com.apple.private.logging.stream \
        || die "oslog readback lost its logging entitlements"
    ok "oslog ($O_WANT)"
}

enable_pairing_fallback() {
    P_DIR=/mnt2/root/Library/Lockdown
    P_MARKER=$P_DIR/.liter8-pairing-fallback
    R_MARKER=/mnt1/usr/lib/.liter8-remotepairing-fallback
    must_dev "
mkdir -p '$P_DIR'
: > '$P_MARKER.new'
chmod 0600 '$P_MARKER.new'
mv -f '$P_MARKER.new' '$P_MARKER'
: > '$R_MARKER.new'
chmod 0600 '$R_MARKER.new'
mv -f '$R_MARKER.new' '$R_MARKER'
echo DONE_OK
" "could not enable the marker-gated pairing fallback"
    ok "lockdownd and RemoteXPC fallbacks enabled by scoped markers"
}

deploy_fdr_library() {
    F_LOCAL="$PAYLOAD_DIR/l8fdr.dylib"
    # Sealed System volume on purpose: see the comment in userland_fixups.py.
    F_DEVICE=/mnt1/usr/lib/l8fdr.dylib
    F_STAGED=$F_DEVICE.liter8-new
    F_READBACK=payload/.work/userland/l8fdr.readback
    mkdir -p payload/.work/userland

    [ -f "$F_LOCAL" ] || die "missing $F_LOCAL; run fetch_payloads.sh cellular"
    codesign -v "$F_LOCAL" || die "l8fdr.dylib has an invalid CodeDirectory"
    F_WANT=$(shasum -a 256 "$F_LOCAL" | awk '{print $1}')
    put "$F_LOCAL" "$F_STAGED"
    must_dev "
[ -f '$F_DEVICE' ] && [ ! -f '$F_DEVICE.orig' ] && cp '$F_DEVICE' '$F_DEVICE.orig'
chmod 0755 '$F_STAGED'
mv -f '$F_STAGED' '$F_DEVICE'
echo DONE_OK
" "could not activate l8fdr.dylib"
    sh_dev "/bin/cat '$F_DEVICE'" > "$F_READBACK" \
        || die "could not read back l8fdr.dylib"
    F_GOT=$(shasum -a 256 "$F_READBACK" | awk '{print $1}')
    [ "$F_GOT" = "$F_WANT" ] || die "l8fdr.dylib readback hash mismatch"
    ok "l8fdr.dylib deployed and read back ($F_WANT)"
}

# The dylib is inert without this marker, so a boot where CommCenter misbehaves
# is recovered by deleting one file from SSHRD rather than by restoring a 40 MB
# re-signed binary.
enable_fdr_bypass() {
    F_MARKER=/mnt1/usr/lib/.liter8-fdr-sik-bypass
    must_dev "
: > '$F_MARKER.new'
chmod 0600 '$F_MARKER.new'
mv -f '$F_MARKER.new' '$F_MARKER'
echo DONE_OK
" "could not enable the FDR sik bypass marker"
    ok "CommCenter FDR sik bypass enabled by scoped marker"
}

deploy_userland_daemon() {
    U_NAME=$1
    case "$U_NAME" in
        coreauthd)
            U_DEVICE=/mnt1/System/Library/Frameworks/LocalAuthentication.framework/Support/coreauthd
            ;;
        mobileactivationd)
            U_DEVICE=/mnt1/usr/libexec/mobileactivationd
            ;;
        ctkd)
            U_DEVICE=/mnt1/System/Library/Frameworks/CryptoTokenKit.framework/ctkd
            ;;
        lockdownd)
            U_DEVICE=/mnt1/usr/libexec/lockdownd
            ;;
        remotepairingdeviced)
            U_DEVICE=/mnt1/usr/libexec/remotepairingdeviced
            ;;
        wifid)
            U_DEVICE=/mnt1/usr/sbin/wifid
            ;;
        CommCenter)
            U_DEVICE=/mnt1/System/Library/Frameworks/CoreTelephony.framework/Support/CommCenter
            ;;
        *)
            die "unsupported userland daemon: $U_NAME"
            ;;
    esac
    sh_dev "[ -f '$U_DEVICE' ]" || die "$U_NAME is absent at $U_DEVICE"
    build_userland_patch "$U_NAME" "$U_DEVICE"
    deploy_userland_patch "$U_NAME" "$U_DEVICE"
}

restore_stock_ctkd() {
    C_DEVICE=/mnt1/System/Library/Frameworks/CryptoTokenKit.framework/ctkd
    C_WORK=payload/.work/userland-ctkd
    C_REF="${IPSW_ROOT:-}/System/Library/Frameworks/CryptoTokenKit.framework/ctkd"
    mkdir -p "$C_WORK"
    sh_dev "[ -f '$C_DEVICE' ]" || die "ctkd is absent at $C_DEVICE"
    sh_dev "/bin/cat '$C_DEVICE'" > "$C_WORK/ctkd.active" \
        || die "could not read on-device ctkd"
    [ -s "$C_WORK/ctkd.active" ] || die "on-device ctkd is empty"

    if sh_dev "[ -f '$C_DEVICE.orig' ]"; then
        sh_dev "/bin/cat '$C_DEVICE.orig'" > "$C_WORK/ctkd.orig" \
            || die "could not read on-device ctkd.orig"
        [ -s "$C_WORK/ctkd.orig" ] || die "on-device ctkd.orig is empty"
        if [ -n "${IPSW_ROOT:-}" ] && [ -f "$C_REF" ]; then
            cmp -s "$C_WORK/ctkd.orig" "$C_REF" \
                || die "on-device ctkd.orig does not match mounted rootfs under --with-sep"
        fi
        if cmp -s "$C_WORK/ctkd.orig" "$C_WORK/ctkd.active"; then
            ok "ctkd is already stock (--with-sep)"
            return
        fi
        must_dev "
cp '$C_DEVICE.orig' '$C_DEVICE.usbl8r-new'
chmod 0755 '$C_DEVICE.usbl8r-new'
mv -f '$C_DEVICE.usbl8r-new' '$C_DEVICE'
echo DONE_OK
" "could not restore stock ctkd from ctkd.orig"
        sh_dev "/bin/cat '$C_DEVICE'" > "$C_WORK/ctkd.readback" \
            || die "could not read back restored stock ctkd"
        cmp -s "$C_WORK/ctkd.orig" "$C_WORK/ctkd.readback" \
            || die "restored stock ctkd readback mismatch"
        ok "ctkd restored to stock from ctkd.orig (--with-sep)"
        return
    fi

    if [ -n "${IPSW_ROOT:-}" ] && [ -f "$C_REF" ]; then
        cmp -s "$C_WORK/ctkd.active" "$C_REF" \
            || die "on-device ctkd does not match pristine rootfs under --with-sep"
    elif codesign -dv "$C_WORK/ctkd.active" 2>&1 | grep -q 'flags=0x2(adhoc)'; then
        die "on-device ctkd is ad-hoc patched with no ctkd.orig backup under --with-sep"
    fi
    ok "ctkd kept stock (--with-sep)"
}

if wants userland && [ "$CHECK_ONLY" = 0 ]; then
    say "post-restore userland crash fixes"
    deploy_coreauth_library
    if [ "$WITH_SEP" = 1 ]; then
        for U_NAME in coreauthd mobileactivationd; do
            deploy_userland_daemon "$U_NAME"
        done
        restore_stock_ctkd
    else
        for U_NAME in coreauthd mobileactivationd ctkd; do
            deploy_userland_daemon "$U_NAME"
        done
    fi
fi

if wants pairing && [ "$CHECK_ONLY" = 0 ]; then
    say "lockdownd and RemoteXPC pairing fallbacks"
    # The Trust path asks coreauthd to parse ACM's empty SEP ratchet state.
    # A selective `pairing` run therefore needs the companion guard even when
    # the broader `userland` step was not requested. The normal full workflow
    # already installed it immediately above, so do not rebuild it twice.
    if ! wants userland; then
        deploy_coreauth_library
        deploy_userland_daemon coreauthd
    fi
    deploy_pairing_library
    deploy_remotepairing_library
    for U_NAME in lockdownd remotepairingdeviced; do
        deploy_userland_daemon "$U_NAME"
    done
    enable_pairing_fallback
fi

# ------------------------------------------------------------------- wifi
# Without SEP the system keychain cannot retain the generic-password record
# that carries a Wi-Fi network password, so the device forgets it on the next
# boot and a password-protected network has to be typed again. The dylib keeps
# that one record in a file on Data instead, and only while the marker is
# present.
#
# The shim stores the password unencrypted, protected only by Unix mode 0600.
# That is an explicit security tradeoff of the experimental SEP-less system,
# and the same one the pairing fallback already makes for the lockdownd RSA
# key.
if wants wifi && [ "$CHECK_ONLY" = 0 ]; then
    if wants keychain; then
        # The keychain path supersedes the l8wifi side store: wifid's hooks
        # would keep AirPort SecItem writes out of securityd, so the real
        # keychain never sees them. Retire the fallback instead of enabling
        # both (the PR body: "l8wifi is hereby retired").
        say "AirPort credential fallback (retired: superseded by the keychain)"
        retire_wifi_library
    else
        keychain_present=$(sh_dev "if [ -e /mnt1/usr/lib/.liter8-keychain ]; then echo yes; else echo no; fi" | tr -d ' \r')
        case "$keychain_present" in
            yes)
                say "AirPort credential fallback (skipped: /mnt1/usr/lib/.liter8-keychain is present)"
                skip "refusing to install l8wifi while /mnt1/usr/lib/.liter8-keychain is present on /mnt1 (software system keychain owns AirPort credentials)"
                ;;
            no)
                say "AirPort credential fallback"
                deploy_wifi_library
                deploy_userland_daemon wifid
                enable_wifi_credentials
                ;;
            *)
                die "could not check whether /mnt1/usr/lib/.liter8-keychain is present"
                ;;
        esac
    fi
fi

# ---------------------------------------------------------------- keychain
# The software system keychain: securityd gets a dyld interposer that wraps
# and unwraps keychain items with software class keys (marker-gated). The
# master key persists on Data so items survive reboots. See
# docs/aks-research/E04 and the research story document.
deploy_keychain_library() {
    K_LOCAL="$PAYLOAD_DIR/l8keychain.dylib"
    K_DEVICE=/mnt1/usr/lib/l8keychain.dylib
    K_STAGED=$K_DEVICE.liter8-new
    K_READBACK=payload/.work/userland/l8keychain.readback
    mkdir -p payload/.work/userland

    [ -f "$K_LOCAL" ] || die "missing $K_LOCAL; run fetch_payloads.sh keychain"
    codesign -v "$K_LOCAL" || die "l8keychain.dylib has an invalid CodeDirectory"
    K_WANT=$(shasum -a 256 "$K_LOCAL" | awk '{print $1}')
    put "$K_LOCAL" "$K_STAGED"
    must_dev "
chmod 0755 '$K_STAGED'
mv -f '$K_STAGED' '$K_DEVICE'
echo DONE_OK
" "could not activate l8keychain.dylib"
    sh_dev "/bin/cat '$K_DEVICE'" > "$K_READBACK" \
        || die "could not read back l8keychain.dylib"
    K_GOT=$(shasum -a 256 "$K_READBACK" | awk '{print $1}')
    [ "$K_GOT" = "$K_WANT" ] || die "l8keychain.dylib readback hash mismatch"
    ok "l8keychain.dylib deployed and read back ($K_WANT)"
}

# securityd runs as _securityd, not root, and the shim inside it trusts only a
# master owned by root or by its own euid with no group or other bits. A root
# owned 0600 master is therefore unreadable to it: every wrap falls back to the
# real AKS path, and securityd deletes those items as corrupt on the first read
# after a reboot. That is how a fresh 24B156 install lost its Wi-Fi password.
# The uid is read from the target's own passwd rather than written down, so a
# firmware that renumbers the account is still handled.
securityd_uid() {
    sh_dev 'cat /mnt1/private/etc/passwd' 2>/dev/null | tr -d '\r' \
        | sed -n 's/^_securityd:[^:]*:\([0-9][0-9]*\):.*/\1/p' | head -n 1
}

# The master as the shim's load_master_locked() would judge it, with one
# stricter rule: provisioning writes exactly -rw-------, so that is what is
# required. $1 is the securityd uid.
keychain_master_state() {
    sh_dev "M=/mnt2/Keychains/l8keychain.master U='$1'"'
if [ -L "$M" ]; then echo "MISMATCH (symlink: the shim opens the master with O_NOFOLLOW, so securityd cannot use it)"; exit 0; fi
if [ ! -f "$M" ]; then echo MISSING; exit 0; fi
set -- $(ls -ln "$M")
case "$1" in -rw-------*) ;; *) echo "MISMATCH (mode $1, must be -rw-------; fw provision repairs this)"; exit 0 ;; esac
[ "$3" = "$U" ] || { echo "MISMATCH (owner uid $3, but securityd runs as uid $U and cannot read it; fw provision repairs this)"; exit 0; }
[ "$5" = 32 ] || { echo "MISMATCH (size $5, must be 32; not repaired automatically, since replacing it orphans what it wraps)"; exit 0; }
echo OK' | tr -d '\r'
}

# The SSH ramdisk has no chown on PATH (/usr/bin:/bin:/tmp/bin:...:/binpack/bin)
# but does carry /usr/sbin/chown. A bare `chown` failed silently while the
# device script still printed DONE_OK, which is how a root-owned master and a
# never-checked marker owner shipped. Every chown below names this path and
# aborts the device script if it fails.
RAMDISK_CHOWN=/usr/sbin/chown

create_keychain_master() {
    # /private/var on the device is the Data-volume ROOT (= /mnt2), so the
    # shim's /private/var/Keychains/... is /mnt2/Keychains/... - the previous
    # /mnt2/var/Keychains path was a double-var and the shim never saw it.
    K_MASTER=/mnt2/Keychains/l8keychain.master
    K_UID=$(securityd_uid)
    [ -n "$K_UID" ] || die "could not read the _securityd uid from /mnt1/private/etc/passwd"
    # An existing master keeps its bytes and only has its owner and mode
    # repaired, so the items it already wraps stay readable. A master of the
    # wrong size is not regenerated here: keychain_master_state fails it, and
    # replacing it silently would orphan whatever it wraps.
    #
    # Ownership copies stock: keychain-2.db and its directory are
    # _securityd:wheel, and a freshly restored 24B156 already carries the
    # directory as 64:0 0755. It is only created and owned here when it does
    # not exist yet. A root-owned one, which a bare mkdir would leave, would
    # stop securityd creating keychain-2.db at all; an existing one is left
    # exactly as the restore made it.
    must_dev "
[ -x $RAMDISK_CHOWN ] || { echo 'no $RAMDISK_CHOWN on this ramdisk'; exit 1; }
if [ ! -d /mnt2/Keychains ]; then
  mkdir /mnt2/Keychains || exit 1
  $RAMDISK_CHOWN $K_UID:0 /mnt2/Keychains || exit 1
  chmod 0755 /mnt2/Keychains || exit 1
fi
if [ ! -s '$K_MASTER' ]; then
  dd if=/dev/urandom of='$K_MASTER.new' bs=32 count=1 2>/dev/null || exit 1
  chmod 0600 '$K_MASTER.new' || exit 1
  $RAMDISK_CHOWN $K_UID:0 '$K_MASTER.new' || exit 1
  mv -f '$K_MASTER.new' '$K_MASTER' || exit 1
fi
$RAMDISK_CHOWN $K_UID:0 '$K_MASTER' || exit 1
chmod 0600 '$K_MASTER' || exit 1
echo DONE_OK
" "could not create the l8keychain master key"
    K_STATE=$(keychain_master_state "$K_UID")
    [ "$K_STATE" = OK ] || die "l8keychain master key is not usable by securityd: $K_STATE"
    ok "l8keychain master key owned by _securityd:wheel (uid $K_UID), 0600, 32 bytes"
}

create_keychain_marker() {
    # The shim's shim_enabled() requires one of these markers; without it the
    # weak-loaded interposer stays inert on a fresh device.
    K_MARKER=/mnt1/usr/lib/.liter8-keychain
    must_dev "
touch '$K_MARKER' || exit 1
$RAMDISK_CHOWN 0:0 '$K_MARKER' || exit 1
chmod 0600 '$K_MARKER' || exit 1
ls -la '$K_MARKER'
echo DONE_OK
" "could not create the l8keychain enable marker"
    ok "l8keychain enable marker present (root 0600)"
}

# securityd is patched with LC_LOAD_WEAK_DYLIB for /usr/lib/l8keychain.dylib
# (the same structural edit launchdhook/patch_launchd.py applies to the other
# shim consumers), then re-signed preserving Apple's identity and
# entitlements. The pristine binary is preserved as keybagd.orig-style
# .orig for rollback.
patch_securityd_for_keychain() {
    S_NAME=securityd
    S_DEVICE=/mnt1/usr/libexec/securityd
    S_DIR=payload/.work/userland
    S_PRISTINE=$S_DIR/$S_NAME.pristine
    S_PATCHED=$S_DIR/$S_NAME.patched
    mkdir -p "$S_DIR"

    sh_dev "if [ -f '$S_DEVICE.orig' ]; then /bin/cat '$S_DEVICE.orig'; else /bin/cat '$S_DEVICE'; fi" \
        > "$S_PRISTINE" || die "could not read pristine securityd"
    [ -s "$S_PRISTINE" ] || die "pristine securityd is empty"

    python3 launchdhook/patch_launchd.py "$S_PRISTINE" \
        -o "$S_PATCHED" --path /usr/lib/l8keychain.dylib --apply \
        || die "could not append the weak l8keychain load command"

    # Re-sign preserving Apple's identity and entitlements.
    IDENT=$(/usr/bin/codesign -d --verbose=4 "$S_PRISTINE" 2>&1 | sed -n 's/^Identifier=//p' | head -1)
    [ -n "$IDENT" ] || die "codesign did not report securityd's identifier"
    /usr/bin/codesign -d --entitlements "$S_DIR/securityd.entitlements" --xml "$S_PRISTINE" >/dev/null 2>&1 \
        || die "could not read securityd entitlements"
    "$LDID" -I"$IDENT" -S"$S_DIR/securityd.entitlements" -Cadhoc "$S_PATCHED" \
        || die "could not re-sign patched securityd"
    /usr/bin/codesign -v "$S_PATCHED" >/dev/null 2>&1 \
        || die "patched securityd signature verification failed"

    S_STAGED=$S_DEVICE.liter8-new
    S_WANT=$(shasum -a 256 "$S_PATCHED" | awk '{print $1}')
    put "$S_PATCHED" "$S_STAGED"
    must_dev "
[ -f '$S_DEVICE.orig' ] || cp '$S_DEVICE' '$S_DEVICE.orig'
chmod 0755 '$S_STAGED'
mv -f '$S_STAGED' '$S_DEVICE'
echo DONE_OK
" "could not activate patched securityd"
    sh_dev "/bin/cat '$S_DEVICE'" > "$S_DIR/securityd.readback" \
        || die "could not read back securityd"
    S_GOT=$(shasum -a 256 "$S_DIR/securityd.readback" | awk '{print $1}')
    [ "$S_GOT" = "$S_WANT" ] || die "securityd readback hash mismatch"
    ok "securityd patched, deployed and read back ($S_WANT)"
}
if wants keychain && [ "$CHECK_ONLY" = 0 ]; then
    say "software system keychain"
    deploy_keychain_library
    patch_securityd_for_keychain
    create_keychain_master
    create_keychain_marker
    wifi_artifacts=$(sh_dev "if [ -e /mnt1/usr/lib/l8wifi.dylib ] || [ -e /mnt1/usr/lib/.liter8-wifi-credentials ] || [ -e /mnt1/usr/sbin/wifid.orig ]; then echo yes; else echo no; fi" | tr -d ' \r')
    case "$wifi_artifacts" in
        yes) retire_wifi_library ;;
        no)  ;;
        *)   die "could not check for existing l8wifi artifacts on /mnt1" ;;
    esac
fi

# ------------------------------------------------------------ trust store
# The user-domain trust store: trustd refuses to create its user- and
# admin-domain stores when os_variant_uses_ephemeral_storage("com.apple.security")
# answers true (it logs "variant does not allow file writes" once, then every
# trust_store_* op on those domains fails -26276 for the process lifetime),
# and the DT SEP workaround that keeps this boot alive makes the flag
# globally true. The result: every .mobileconfig carrying a certificate rolls
# back with "The certificate could not be imported". The l8trustd interposer
# flips that one answer inside trustd only, and trustd then builds
# /private/var/protected/trustd/private/TrustStore.sqlite3 as on any
# persistent-storage device. Delivery is the securityd/l8keychain precedent,
# not a tweak: trustd is in lhook's compiled-in kHardDeny list, so TweakInject
# can never load into it and provision appends the weak load instead.
deploy_system_shim_library() {
    D_STEP=$1
    D_NAME=$2
    D_LOCAL="$PAYLOAD_DIR/$D_NAME"
    D_DEVICE=/mnt1/usr/lib/$D_NAME
    D_STAGED=$D_DEVICE.liter8-new
    D_READBACK=payload/.work/userland/$D_NAME.readback
    mkdir -p payload/.work/userland

    [ -f "$D_LOCAL" ] || die "missing $D_LOCAL; run fetch_payloads.sh $D_STEP"
    codesign -v "$D_LOCAL" || die "$D_NAME has an invalid CodeDirectory"
    D_WANT=$(shasum -a 256 "$D_LOCAL" | awk '{print $1}')
    put "$D_LOCAL" "$D_STAGED"
    must_dev "
chmod 0755 '$D_STAGED'
mv -f '$D_STAGED' '$D_DEVICE'
echo DONE_OK
" "could not activate $D_NAME"
    sh_dev "/bin/cat '$D_DEVICE'" > "$D_READBACK" \
        || die "could not read back $D_NAME"
    D_GOT=$(shasum -a 256 "$D_READBACK" | awk '{print $1}')
    [ "$D_GOT" = "$D_WANT" ] || die "$D_NAME readback hash mismatch"
    ok "$D_NAME deployed and read back ($D_WANT)"
}

# System daemon patching with LC_LOAD_WEAK_DYLIB, re-signing preserving Apple's
# identity and entitlements, and verified .orig backup before activation.
patch_daemon_weak_dylib() {
    D_NAME=$1
    D_DEVICE=$2
    D_DYLIB=$3
    D_DIR=payload/.work/userland
    D_PRISTINE=$D_DIR/$D_NAME.pristine
    D_PATCHED=$D_DIR/$D_NAME.patched
    D_ENTS=$D_DIR/$D_NAME.entitlements
    mkdir -p "$D_DIR"

    sh_dev "if [ -f '$D_DEVICE.orig' ]; then /bin/cat '$D_DEVICE.orig'; else /bin/cat '$D_DEVICE'; fi" \
        > "$D_PRISTINE" || die "could not read pristine $D_NAME"
    [ -s "$D_PRISTINE" ] || die "pristine $D_NAME is empty"

    python3 launchdhook/patch_launchd.py "$D_PRISTINE" \
        -o "$D_PATCHED" --path "$D_DYLIB" --apply \
        || die "could not append the weak $D_DYLIB load command to $D_NAME"

    # Re-sign preserving Apple's identity and entitlements.
    IDENT=$(/usr/bin/codesign -d --verbose=4 "$D_PRISTINE" 2>&1 | sed -n 's/^Identifier=//p' | head -1)
    [ -n "$IDENT" ] || die "codesign did not report $D_NAME's identifier"
    /usr/bin/codesign -d --entitlements "$D_ENTS" --xml "$D_PRISTINE" >/dev/null 2>&1 \
        || die "could not read $D_NAME entitlements"
    "$LDID" -I"$IDENT" -S"$D_ENTS" -Cadhoc "$D_PATCHED" \
        || die "could not re-sign patched $D_NAME"
    /usr/bin/codesign -v "$D_PATCHED" >/dev/null 2>&1 \
        || die "patched $D_NAME signature verification failed"

    D_STAGED=$D_DEVICE.liter8-new
    D_WANT=$(shasum -a 256 "$D_PATCHED" | awk '{print $1}')
    put "$D_PATCHED" "$D_STAGED"
    # The backup must exist, complete, before the active binary is replaced.
    # A partway cp (the System volume ran out of space mid-copy, say) leaves
    # a truncated .orig that every later provision unconditionally treats as
    # the pristine: re-provisioning would patch from garbage and the rollback
    # would be garbage too. The backup is staged to .orig.part and verified
    # against the live binary by hash on the HOST - the ramdisk is not
    # trusted to carry a hashing tool, and two empty strings compare equal -
    # and only a verified backup is published as .orig. The swap itself runs
    # as a separate transaction that requires .orig to exist first; a
    # failure anywhere leaves the staged patch inert next to the untouched
    # daemon and a harmless .orig.part the next run overwrites.
    if [ -z "$(sh_dev "[ -f '$D_DEVICE.orig' ] && echo present" | tr -d '\r')" ]; then
        must_dev "cp '$D_DEVICE' '$D_DEVICE.orig.part' && echo DONE_OK" \
            "could not stage the $D_NAME backup"
        sh_dev "/bin/cat '$D_DEVICE'" > "$D_DIR/$D_NAME.live.readback" \
            || die "could not read the live $D_NAME for the backup check"
        sh_dev "/bin/cat '$D_DEVICE.orig.part'" > "$D_DIR/$D_NAME.orig.readback" \
            || die "could not read back the staged $D_NAME backup"
        D_LIVE_WANT=$(shasum -a 256 "$D_DIR/$D_NAME.live.readback" | awk '{print $1}')
        D_BACKUP_GOT=$(shasum -a 256 "$D_DIR/$D_NAME.orig.readback" | awk '{print $1}')
        [ "$D_BACKUP_GOT" = "$D_LIVE_WANT" ] \
            || die "$D_NAME backup does not match the live binary ($D_BACKUP_GOT vs $D_LIVE_WANT); nothing was replaced"
        must_dev "mv '$D_DEVICE.orig.part' '$D_DEVICE.orig' && echo DONE_OK" \
            "could not publish the verified $D_NAME backup"
        ok "$D_NAME backup created and verified ($D_LIVE_WANT)"
    fi
    must_dev "
[ -f '$D_DEVICE.orig' ] || exit 1
chmod 0755 '$D_STAGED'
mv -f '$D_STAGED' '$D_DEVICE'
echo DONE_OK
" "could not activate patched $D_NAME (no verified backup in place; the original was left alone)"
    sh_dev "/bin/cat '$D_DEVICE'" > "$D_DIR/$D_NAME.readback" \
        || die "could not read back $D_NAME"
    D_GOT=$(shasum -a 256 "$D_DIR/$D_NAME.readback" | awk '{print $1}')
    [ "$D_GOT" = "$D_WANT" ] || die "$D_NAME readback hash mismatch"
    ok "$D_NAME patched, deployed and read back ($D_WANT)"
}

create_system_shim_marker() {
    D_LABEL=$1
    D_MARKER=$2
    must_dev "
touch '$D_MARKER' || exit 1
$RAMDISK_CHOWN 0:0 '$D_MARKER' || exit 1
chmod 0600 '$D_MARKER' || exit 1
ls -la '$D_MARKER'
echo DONE_OK
" "could not create the $D_LABEL enable marker"
    ok "$D_LABEL enable marker present (root 0600)"
}

if wants truststore && [ "$CHECK_ONLY" = 0 ]; then
    say "user-domain trust store"
    deploy_system_shim_library truststore l8trustd.dylib
    patch_daemon_weak_dylib trustd /mnt1/usr/libexec/trustd /usr/lib/l8trustd.dylib
    create_system_shim_marker l8trustd /mnt1/usr/lib/.liter8-trustd
fi

# l8usermanager is delivered only as a System weak-load into usermanagerd
# (/usr/lib/l8usermanager.dylib). A manually staged TweakInject copy would
# inject a second instance into the same process; remove it when present.
retire_stale_usermanager_tweak() {
    R_JBROOT=$1
    r_state=$(sh_dev "b='$R_JBROOT'; p=\"\$b/usr/lib/TweakInject\"; if [ -L \"\$b\" ] || [ -L \"\$b/usr\" ] || [ -L \"\$b/usr/lib\" ] || [ -L \"\$p\" ]; then echo UNSAFE; elif [ -e \"\$p\" ] && [ ! -d \"\$p\" ]; then echo UNSAFE; elif [ -e \"\$p/l8usermanager.dylib\" ] || [ -L \"\$p/l8usermanager.dylib\" ] || [ -e \"\$p/l8usermanager.plist\" ] || [ -L \"\$p/l8usermanager.plist\" ]; then echo STALE; else echo CLEAN; fi" | tr -d ' \r')
    case "$r_state" in
        CLEAN) ;;
        STALE)
            must_dev "b='$R_JBROOT'; p=\"\$b/usr/lib/TweakInject\"; if [ -L \"\$b\" ] || [ -L \"\$b/usr\" ] || [ -L \"\$b/usr/lib\" ] || [ -L \"\$p\" ] || [ ! -d \"\$p\" ]; then exit 1; fi; rm -f \"\$p/l8usermanager.dylib\" \"\$p/l8usermanager.plist\" && echo DONE_OK" \
                "could not remove stale TweakInject/l8usermanager payloads"
            ok "removed stale TweakInject/l8usermanager payloads (System weak-load remains the only delivery mode)"
            ;;
        UNSAFE)
            die "unsafe TweakInject destination at $R_JBROOT/usr/lib/TweakInject; refusing to follow it"
            ;;
        *)
            die "could not check for stale TweakInject/l8usermanager payloads"
            ;;
    esac
}

# ------------------------------------------------------ usermanager personal persona
# Personal persona support: usermanagerd checks
# os_variant_uses_ephemeral_storage("com.apple.mobile.keybagd") and skips type 0
# (Personal) persona setup when true. On SEP-less boots the flag is globally true,
# causing RunningBoard / FileProvider / Downloads / App extensions to see nil for
# type 0 personal personas. l8usermanager pre-populates persona.kb + kernel
# PERSONA_DEFAULT (id >= 1000, uid 501) and flips that one os_variant answer
# inside usermanagerd after main(). Note: usermanagerd main() calls
# os_log_set_client_type(1, 0) which traps with brk #1 if any os_log runs
# pre-main; delivery MUST be LC_LOAD_WEAK_DYLIB /usr/lib/l8usermanager.dylib
# (fits in 72B header slack without --reclaim-metadata) while usermanagerd stays
# in lhook's kHardDeny list (and etc/lhook.deny for older lhook binaries).
if wants usermanager && [ "$CHECK_ONLY" = 0 ]; then
    say "personal persona (usermanagerd)"
    deploy_system_shim_library usermanager l8usermanager.dylib
    patch_daemon_weak_dylib usermanagerd /mnt1/usr/libexec/usermanagerd /usr/lib/l8usermanager.dylib
    create_system_shim_marker l8usermanager /mnt1/usr/lib/.liter8-usermanager
    if [ "$JB_MODE" = roothide ]; then
        UM_JBROOT=$JBROOT
    else
        UM_JBROOT=/mnt2/jb
    fi
    sh_dev "
        f='$UM_JBROOT/etc/lhook.deny'
        if [ -f \"\$f\" ] && ! grep -qx usermanagerd \"\$f\" 2>/dev/null; then
            printf '%s\n' usermanagerd >> \"\$f\"
        fi
    " || die "could not update lhook.deny with usermanagerd"
fi

# -------------------------------------------------------------- cellular
# Baseband calibration is sealed to an AP identity key this device cannot
# reproduce, so CommCenter cannot unseal it from FactoryData and the modem comes
# up without calibration. The dylib reaches libFDR's own "ignore sik
# verification" path inside CommCenter only.
#
# CommCenter also gets a semantic instruction patch so canActivateDataSettings
# stops refusing a cellular data context because the device has no real
# activation record, which is what leaves IMS without a PDN and voice without
# VoLTE. Both are applied by userland_fixups.py in one re-sign. See
# docs/design/BASEBAND_AND_CELLULAR.md.
if wants cellular && [ "$CHECK_ONLY" = 0 ]; then
    say "baseband calibration FDR bypass"
    deploy_fdr_library
    deploy_userland_daemon CommCenter
    enable_fdr_bypass
fi

# ------------------------------------------------------------- ScreenTime
# ScreenTimeAgent accepts Setup's XPC request but cannot answer in this SEP-less
# environment. Refusing its on-demand launch makes Setup fail fast instead of
# waiting for the watchdog and restarting at the Hello screen.
if wants screentime && [ "$CHECK_ONLY" = 0 ]; then
    say "ScreenTime Setup deadlock override"
    DISABLED_DEVICE=/mnt2/db/com.apple.xpc.launchd/disabled.plist
    DISABLED_LOCAL=payload/.work/disabled.plist
    DISABLED_STAGE=$DISABLED_DEVICE.liter8-new
    mkdir -p payload/.work

    if sh_dev "[ -f '$DISABLED_DEVICE' ]"; then
        sh_dev "/bin/cat '$DISABLED_DEVICE'" > "$DISABLED_LOCAL" \
            || die "could not read launchd disabled overrides"
    else
        # userland_fixups.py deliberately treats a missing input as an empty
        # database. Do not create a zero-byte file, which is not a valid plist.
        unlink "$DISABLED_LOCAL" 2>/dev/null || true
    fi
    python3 userland_fixups.py screen-time "$DISABLED_LOCAL" \
        || die "could not build ScreenTime overrides"
    put "$DISABLED_LOCAL" "$DISABLED_STAGE"
    must_dev "
mkdir -p /mnt2/db/com.apple.xpc.launchd
if [ -f '$DISABLED_DEVICE' ] && [ ! -f '$DISABLED_DEVICE.orig' ]; then
    cp '$DISABLED_DEVICE' '$DISABLED_DEVICE.orig'
fi
chmod 0644 '$DISABLED_STAGE'
mv -f '$DISABLED_STAGE' '$DISABLED_DEVICE'
echo DONE_OK
" "could not install ScreenTime overrides"
    sh_dev "/bin/cat '$DISABLED_DEVICE'" > payload/.work/disabled.readback \
        || die "could not read back ScreenTime overrides"
    cmp "$DISABLED_LOCAL" payload/.work/disabled.readback \
        || die "ScreenTime override readback mismatch"
    ok "five ScreenTime and FamilyControls override labels installed"
fi

# --------------------------------------------------------------- injection
if wants injection && [ "$CHECK_ONLY" = 0 ]; then
    say "launchd injection bootstrap"
    if [ "$JB_MODE" = roothide ]; then
        INJ_JBROOT=$JBROOT
    else
        INJ_JBROOT=/mnt2/jb
    fi
    [ -n "$INJ_JBROOT" ] || die "jailbreak root is unset for injection step"
    # launchd.hooked-legacy is deliberately absent on a build whose launchd has
    # under 48 bytes of load-command slack, because the previous 48-byte hook
    # path could never have fitted there and so is not a state to recognise.
    # fetch_payloads.sh skips it on exactly that condition; requiring it here
    # would move the same abort one stage later.
    for required in "$PAYLOAD_DIR/launchd.orig" "$PAYLOAD_DIR/launchd.hooked" \
                    "$PAYLOAD_DIR/lhook.dylib" "$PAYLOAD_DIR/systemhook.dylib" \
                    "$PAYLOAD_DIR/sbextissue" "$PAYLOAD_DIR/lhookctl" \
                    launchdhook/lhook.deny; do
        [ -f "$required" ] || die "$required absent; run ./fetch_payloads.sh injection"
    done

    stock_sha=$(shasum -a 256 "$PAYLOAD_DIR/launchd.orig" | awk '{print $1}')
    hooked_sha=$(shasum -a 256 "$PAYLOAD_DIR/launchd.hooked" | awk '{print $1}')
    # An unset legacy hash can never equal a real one, so the recognition case
    # below simply never fires where no legacy image exists.
    legacy_sha=
    [ -f "$PAYLOAD_DIR/launchd.hooked-legacy" ] \
        && legacy_sha=$(shasum -a 256 "$PAYLOAD_DIR/launchd.hooked-legacy" | awk '{print $1}')
    hook_sha=$(shasum -a 256 "$PAYLOAD_DIR/lhook.dylib" | awk '{print $1}')
    systemhook_sha=$(shasum -a 256 "$PAYLOAD_DIR/systemhook.dylib" | awk '{print $1}')
    sbextissue_sha=$(shasum -a 256 "$PAYLOAD_DIR/sbextissue" | awk '{print $1}')
    lhookctl_sha=$(shasum -a 256 "$PAYLOAD_DIR/lhookctl" | awk '{print $1}')
    [ "$stock_sha" = "$LAUNCHD_SHA" ] \
        || die "$PAYLOAD_DIR/launchd.orig does not match the selected firmware profile"
    python3 launchdhook/verify_diff.py "$PAYLOAD_DIR/launchd.orig" "$PAYLOAD_DIR/launchd.hooked" >/dev/null \
        || die "launchd payload byte-diff verification failed"
    codesign -v "$PAYLOAD_DIR/launchd.hooked" \
        || die "launchd payload code-slot verification failed"
    # The previous-path image is never installed, only recognised, so it is
    # verified by the same rules before its hash is allowed to mean anything.
    if [ -n "$legacy_sha" ]; then
        python3 launchdhook/verify_diff.py "$PAYLOAD_DIR/launchd.orig" "$PAYLOAD_DIR/launchd.hooked-legacy" \
            /usr/lib/lhook.dylib >/dev/null \
            || die "previous-path launchd byte-diff verification failed"
        codesign -v "$PAYLOAD_DIR/launchd.hooked-legacy" \
            || die "previous-path launchd code-slot verification failed"
        [ "$legacy_sha" != "$hooked_sha" ] \
            || die "the two hook paths hash identically; the path change is not in effect"
    fi
    for binary in "$PAYLOAD_DIR/lhook.dylib" "$PAYLOAD_DIR/systemhook.dylib" \
                  "$PAYLOAD_DIR/sbextissue" "$PAYLOAD_DIR/lhookctl"; do
        case "${binary##*/}" in
            l8sepbag|lhookctl) _inj_ent=container ;;
            *)                 _inj_ent=none ;;
        esac
        verify_binary_signing "$binary" "$_inj_ent"
    done
    otool -l "$PAYLOAD_DIR/lhook.dylib" | grep -q __interpose \
        || die "lhook has no __interpose section"
    ok "host payload verified before any boot-critical write"

    mkdir -p payload/.work
    sh_dev 'cat /mnt1/sbin/launchd' > payload/.work/launchd.ondevice \
        || die "could not read on-device /sbin/launchd"
    current_sha=$(shasum -a 256 payload/.work/launchd.ondevice | awk '{print $1}')
    # hooked-legacy is a device this repo hooked before the load command moved
    # from /usr/lib/lhook.dylib to /usr/lib/lhook. It is an image this script
    # built and verified above, so it is as known a state as the other two, and
    # it is replaced the same way. Without this case every device provisioned by
    # an older revision hit a hard die on its first upgrade, naming no cause and
    # offering no recovery.
    case "$current_sha" in
        "$stock_sha") current_state=stock ;;
        "$hooked_sha") current_state=hooked ;;
        "$legacy_sha") current_state=hooked-legacy ;;
        *) die "on-device /sbin/launchd is none of reviewed stock, reviewed hooked or the previous hook path ($current_sha)" ;;
    esac
    ok "on-device launchd is $current_state"
    [ "$current_state" != hooked-legacy ] \
        || ok "upgrading from the previous hook path; the inert /usr/lib/lhook.dylib is left in place"

    if sh_dev '[ -f /mnt1/sbin/launchd.bak ]'; then
        sh_dev 'cat /mnt1/sbin/launchd.bak' > payload/.work/launchd.bak.ondevice \
            || die "could not read /sbin/launchd.bak"
        backup_sha=$(shasum -a 256 payload/.work/launchd.bak.ondevice | awk '{print $1}')
        [ "$backup_sha" = "$stock_sha" ] \
            || die "existing /sbin/launchd.bak is not exact stock ($backup_sha)"
    elif [ "$current_state" = stock ]; then
        sh_dev 'cp /mnt1/sbin/launchd /mnt1/sbin/launchd.bak' \
            || die "could not back up stock launchd"
    else
        put "$PAYLOAD_DIR/launchd.orig" /mnt1/sbin/launchd.bak
    fi
    sh_dev 'chmod 0755 /mnt1/sbin/launchd.bak' \
        || die "could not make launchd backup executable"
    ok "exact stock backup preserved at /sbin/launchd.bak"

    must_dev "INJ_JBROOT='$INJ_JBROOT'; "'
if [ -L "$INJ_JBROOT/etc" ] || [ -L "$INJ_JBROOT/usr/bin" ]; then
    echo "unsafe symlink blocking injection directory"; exit 1
fi
mkdir -p /mnt1/usr/lib /mnt1/usr/local/bin "$INJ_JBROOT/etc" "$INJ_JBROOT/usr/bin" || exit 1
echo DONE_OK' "could not create injection directories"
    must_dev "INJ_JBROOT='$INJ_JBROOT'; "'
if [ -f /mnt1/usr/lib/lhook ] && [ ! -f /mnt1/usr/lib/lhook.orig ]; then
    cp /mnt1/usr/lib/lhook /mnt1/usr/lib/lhook.orig
fi
if [ -f /mnt1/usr/lib/systemhook.dylib ] && [ ! -f /mnt1/usr/lib/systemhook.dylib.orig ]; then
    cp /mnt1/usr/lib/systemhook.dylib /mnt1/usr/lib/systemhook.dylib.orig
fi
if [ -f /mnt1/usr/local/bin/sbextissue ] && [ ! -f /mnt1/usr/local/bin/sbextissue.orig ]; then
    cp /mnt1/usr/local/bin/sbextissue /mnt1/usr/local/bin/sbextissue.orig
fi
if [ -f "$INJ_JBROOT/etc/lhook.deny" ] && [ ! -f "$INJ_JBROOT/etc/lhook.deny.orig" ]; then
    cp "$INJ_JBROOT/etc/lhook.deny" "$INJ_JBROOT/etc/lhook.deny.orig"
fi
echo DONE_OK
' "could not preserve existing injection files"
    put "$PAYLOAD_DIR/launchd.hooked" /mnt1/sbin/launchd.usbl8r-new
    put "$PAYLOAD_DIR/lhook.dylib" /mnt1/usr/lib/lhook.usbl8r-new
    put "$PAYLOAD_DIR/systemhook.dylib" /mnt1/usr/lib/systemhook.dylib.usbl8r-new
    put "$PAYLOAD_DIR/sbextissue" /mnt1/usr/local/bin/sbextissue.usbl8r-new
    put "$PAYLOAD_DIR/lhookctl" "$INJ_JBROOT/usr/bin/lhookctl.new"
    put launchdhook/lhook.deny "$INJ_JBROOT/etc/lhook.deny.new"
    sh_dev 'cat /mnt1/sbin/launchd.usbl8r-new' > payload/.work/launchd.staged
    sh_dev 'cat /mnt1/usr/lib/lhook.usbl8r-new' > payload/.work/lhook.staged
    sh_dev 'cat /mnt1/usr/lib/systemhook.dylib.usbl8r-new' > payload/.work/systemhook.staged
    sh_dev 'cat /mnt1/usr/local/bin/sbextissue.usbl8r-new' > payload/.work/sbextissue.staged
    sh_dev "cat '$INJ_JBROOT/usr/bin/lhookctl.new'" > payload/.work/lhookctl.staged
    [ "$(shasum -a 256 payload/.work/lhookctl.staged | awk '{print $1}')" = "$lhookctl_sha" ] \
        || die "staged lhookctl hash mismatch; original is still active"
    [ "$(shasum -a 256 payload/.work/launchd.staged | awk '{print $1}')" = "$hooked_sha" ] \
        || die "staged launchd hash mismatch; original is still active"
    [ "$(shasum -a 256 payload/.work/lhook.staged | awk '{print $1}')" = "$hook_sha" ] \
        || die "staged lhook hash mismatch; original is still active"
    [ "$(shasum -a 256 payload/.work/systemhook.staged | awk '{print $1}')" = "$systemhook_sha" ] \
        || die "staged systemhook hash mismatch; original is still active"
    [ "$(shasum -a 256 payload/.work/sbextissue.staged | awk '{print $1}')" = "$sbextissue_sha" ] \
        || die "staged sbextissue hash mismatch; original is still active"
    must_dev "INJ_JBROOT='$INJ_JBROOT'; "'
chmod 0755 /mnt1/sbin/launchd.usbl8r-new /mnt1/usr/lib/lhook.usbl8r-new
chmod 0755 /mnt1/usr/lib/systemhook.dylib.usbl8r-new /mnt1/usr/local/bin/sbextissue.usbl8r-new
chmod 0644 "$INJ_JBROOT/etc/lhook.deny.new"
chmod 0755 "$INJ_JBROOT/usr/bin/lhookctl.new"
mv -f "$INJ_JBROOT/usr/bin/lhookctl.new" "$INJ_JBROOT/usr/bin/lhookctl"
mv -f /mnt1/sbin/launchd.usbl8r-new /mnt1/sbin/launchd
mv -f /mnt1/usr/lib/lhook.usbl8r-new /mnt1/usr/lib/lhook
mv -f /mnt1/usr/lib/systemhook.dylib.usbl8r-new /mnt1/usr/lib/systemhook.dylib
mv -f /mnt1/usr/local/bin/sbextissue.usbl8r-new /mnt1/usr/local/bin/sbextissue
mv -f "$INJ_JBROOT/etc/lhook.deny.new" "$INJ_JBROOT/etc/lhook.deny"
if [ -e "$INJ_JBROOT/.lhook_enabled" ]; then
    mv -f "$INJ_JBROOT/.lhook_enabled" "$INJ_JBROOT/.lhook_enabled.pre-provision"
fi
echo DONE_OK
' "could not install injection payload"

    sh_dev 'cat /mnt1/sbin/launchd' > payload/.work/launchd.readback
    sh_dev 'cat /mnt1/sbin/launchd.bak' > payload/.work/launchd.bak.readback
    sh_dev 'cat /mnt1/usr/lib/lhook' > payload/.work/lhook.readback
    sh_dev 'cat /mnt1/usr/lib/systemhook.dylib' > payload/.work/systemhook.readback
    sh_dev 'cat /mnt1/usr/local/bin/sbextissue' > payload/.work/sbextissue.readback
    sh_dev "cat '$INJ_JBROOT/usr/bin/lhookctl'" > payload/.work/lhookctl.readback
    [ "$(shasum -a 256 payload/.work/lhookctl.readback | awk '{print $1}')" = "$lhookctl_sha" ] \
        || die "lhookctl readback hash mismatch"
    verify_readback_signing payload/.work/lhookctl.readback container "lhookctl readback"
    [ "$(shasum -a 256 payload/.work/launchd.readback | awk '{print $1}')" = "$hooked_sha" ] \
        || die "launchd readback hash mismatch"
    [ "$(shasum -a 256 payload/.work/launchd.bak.readback | awk '{print $1}')" = "$stock_sha" ] \
        || die "launchd backup readback hash mismatch"
    [ "$(shasum -a 256 payload/.work/lhook.readback | awk '{print $1}')" = "$hook_sha" ] \
        || die "lhook readback hash mismatch"
    [ "$(shasum -a 256 payload/.work/systemhook.readback | awk '{print $1}')" = "$systemhook_sha" ] \
        || die "systemhook readback hash mismatch"
    [ "$(shasum -a 256 payload/.work/sbextissue.readback | awk '{print $1}')" = "$sbextissue_sha" ] \
        || die "sbextissue readback hash mismatch"
    if [ "$JB_MODE" = roothide ]; then
        install_jbroot_symlinks .jbroot . usr/bin/.jbroot ../../.jbroot
    fi
    ok "installed launch hook and icon grant payload; first-boot injection is disabled"
fi

# ------------------------------------------------------------------ tweaks
# What lhook dlopens, and what the loader then loads. Separate from injection
# because it is all Data-volume content: it can be reinstalled without touching
# /sbin/launchd, and a failure here cannot affect booting.
#
# Installing this changes no behaviour on its own. Injection still needs
# lhookctl enable for the current boot session, and l8localauth stays dormant
# until the root-owned .liter8-localauth marker exists inside the active jbroot.
# Two separate switches, neither of which this step touches.
#
# local:device:mode:package-form, declared here rather than inside the step
# because the verification at the bottom of this script reads the same table.
# Two copies drifted: one listed the mode and the other did not check it.
if [ "$JB_MODE" = roothide ]; then
    TWEAK_JBROOT=$JBROOT
    . ./ellekit-roothide.pin
    if [ -f "$PAYLOAD_DIR/tweaks/ellekit.deb" ]; then
        ek_got=$(shasum -a 256 "$PAYLOAD_DIR/tweaks/ellekit.deb" | awk '{print $1}')
        [ "$ek_got" = "$ELLEKIT_SHA" ] \
            || die "$PAYLOAD_DIR/tweaks/ellekit.deb does not match the pinned digest; got $ek_got"
    fi
    TWEAK_SET="
$PAYLOAD_DIR/tweaks/libinjector.dylib:$JBROOT/usr/lib/ellekit/libinjector.dylib:0755:pkg=dylib
$PAYLOAD_DIR/tweaks/MobileSafety.dylib:$JBROOT/usr/lib/ellekit/MobileSafety.dylib:0755:pkg=dylib
$PAYLOAD_DIR/tweaks/libellekit.dylib:$JBROOT/usr/lib/libellekit.dylib:0755:pkg=dylib
$PAYLOAD_DIR/tweaks/TweakInject/l8localauth.dylib:$JBROOT/usr/lib/TweakInject/l8localauth.dylib:0755:-
$PAYLOAD_DIR/tweaks/TweakInject/l8localauth.plist:$JBROOT/usr/lib/TweakInject/l8localauth.plist:0644:-
$PAYLOAD_DIR/tweaks/TweakInject/l8persona.dylib:$JBROOT/usr/lib/TweakInject/l8persona.dylib:0755:-
$PAYLOAD_DIR/tweaks/TweakInject/l8persona.plist:$JBROOT/usr/lib/TweakInject/l8persona.plist:0644:-
$PAYLOAD_DIR/tweaks/TweakInject/l8files.dylib:$JBROOT/usr/lib/TweakInject/l8files.dylib:0755:-
$PAYLOAD_DIR/tweaks/TweakInject/l8files.plist:$JBROOT/usr/lib/TweakInject/l8files.plist:0644:-
$PAYLOAD_DIR/tweaks/TweakInject/l8lsrebuild.dylib:$JBROOT/usr/lib/TweakInject/l8lsrebuild.dylib:0755:-
$PAYLOAD_DIR/tweaks/TweakInject/l8lsrebuild.plist:$JBROOT/usr/lib/TweakInject/l8lsrebuild.plist:0644:-
$PAYLOAD_DIR/tweaks/TweakInject/l8icloud.dylib:$JBROOT/usr/lib/TweakInject/l8icloud.dylib:0755:-
$PAYLOAD_DIR/tweaks/TweakInject/l8icloud.plist:$JBROOT/usr/lib/TweakInject/l8icloud.plist:0644:-
$PAYLOAD_DIR/tweaks/TweakInject/l8cdp.dylib:$JBROOT/usr/lib/TweakInject/l8cdp.dylib:0755:-
$PAYLOAD_DIR/tweaks/TweakInject/l8cdp.plist:$JBROOT/usr/lib/TweakInject/l8cdp.plist:0644:-
$PAYLOAD_DIR/tweaks/TweakInject/l8ctkd.dylib:$JBROOT/usr/lib/TweakInject/l8ctkd.dylib:0755:-
$PAYLOAD_DIR/tweaks/TweakInject/l8ctkd.plist:$JBROOT/usr/lib/TweakInject/l8ctkd.plist:0644:-
$PAYLOAD_DIR/tweaks/TweakInject/l8act.dylib:$JBROOT/usr/lib/TweakInject/l8act.dylib:0755:-
$PAYLOAD_DIR/tweaks/TweakInject/l8act.plist:$JBROOT/usr/lib/TweakInject/l8act.plist:0644:-
$PAYLOAD_DIR/tweaks/TweakInject/l8rebootui.dylib:$JBROOT/usr/lib/TweakInject/l8rebootui.dylib:0755:-
$PAYLOAD_DIR/tweaks/TweakInject/l8rebootui.plist:$JBROOT/usr/lib/TweakInject/l8rebootui.plist:0644:-
$PAYLOAD_DIR/tweaks/TweakInject/l8roothidehooks.dylib:$JBROOT/usr/lib/TweakInject/l8roothidehooks.dylib:0755:-
$PAYLOAD_DIR/tweaks/TweakInject/l8roothidehooks.plist:$JBROOT/usr/lib/TweakInject/l8roothidehooks.plist:0644:-
$PAYLOAD_DIR/tweaks/TweakInject/l8cfprefshook.dylib:$JBROOT/usr/lib/TweakInject/l8cfprefshook.dylib:0755:-
$PAYLOAD_DIR/tweaks/TweakInject/l8cfprefshook.plist:$JBROOT/usr/lib/TweakInject/l8cfprefshook.plist:0644:-
$PAYLOAD_DIR/tweaks/libroot.dylib:$JBROOT/usr/lib/libroot.dylib:0755:-
$PAYLOAD_DIR/tweaks/l8sepbag:$JBROOT/usr/bin/l8sepbag:0755:-
"
    if [ -f "$PAYLOAD_DIR/tweaks/LICENSE" ]; then
        TWEAK_SET="$TWEAK_SET
$PAYLOAD_DIR/tweaks/LICENSE:$JBROOT/usr/share/doc/ellekit/LICENSE:0644:pkg=doc
"
    fi
else
    TWEAK_JBROOT=/mnt2/jb
    TWEAK_SET="
payload/tweaks/libinjector.dylib:/mnt2/jb/usr/lib/ellekit/libinjector.dylib:0755:pkg=./var/jb/usr/lib/ellekit/libinjector.dylib
payload/tweaks/libinjector.dylib:/mnt2/jb/usr/lib/TweakLoader.dylib:0755:pkglink=./var/jb/usr/lib/ellekit/libinjector.dylib
payload/tweaks/MobileSafety.dylib:/mnt2/jb/usr/lib/ellekit/MobileSafety.dylib:0755:pkg=./var/jb/usr/lib/ellekit/MobileSafety.dylib
payload/tweaks/LICENSE:/mnt2/jb/usr/share/doc/ellekit/LICENSE:0644:pkg=./var/jb/usr/share/doc/ellekit/LICENSE
payload/tweaks/TweakInject/l8localauth.dylib:/mnt2/jb/usr/lib/TweakInject/l8localauth.dylib:0755:-
payload/tweaks/TweakInject/l8localauth.plist:/mnt2/jb/usr/lib/TweakInject/l8localauth.plist:0644:-
payload/tweaks/TweakInject/l8persona.dylib:/mnt2/jb/usr/lib/TweakInject/l8persona.dylib:0755:-
payload/tweaks/TweakInject/l8persona.plist:/mnt2/jb/usr/lib/TweakInject/l8persona.plist:0644:-
payload/tweaks/TweakInject/l8files.dylib:/mnt2/jb/usr/lib/TweakInject/l8files.dylib:0755:-
payload/tweaks/TweakInject/l8files.plist:/mnt2/jb/usr/lib/TweakInject/l8files.plist:0644:-
payload/tweaks/TweakInject/l8lsrebuild.dylib:/mnt2/jb/usr/lib/TweakInject/l8lsrebuild.dylib:0755:-
payload/tweaks/TweakInject/l8lsrebuild.plist:/mnt2/jb/usr/lib/TweakInject/l8lsrebuild.plist:0644:-
payload/tweaks/TweakInject/l8icloud.dylib:/mnt2/jb/usr/lib/TweakInject/l8icloud.dylib:0755:-
payload/tweaks/TweakInject/l8icloud.plist:/mnt2/jb/usr/lib/TweakInject/l8icloud.plist:0644:-
payload/tweaks/TweakInject/l8cdp.dylib:/mnt2/jb/usr/lib/TweakInject/l8cdp.dylib:0755:-
payload/tweaks/TweakInject/l8cdp.plist:/mnt2/jb/usr/lib/TweakInject/l8cdp.plist:0644:-
payload/tweaks/TweakInject/l8ctkd.dylib:/mnt2/jb/usr/lib/TweakInject/l8ctkd.dylib:0755:-
payload/tweaks/TweakInject/l8ctkd.plist:/mnt2/jb/usr/lib/TweakInject/l8ctkd.plist:0644:-
payload/tweaks/TweakInject/l8act.dylib:/mnt2/jb/usr/lib/TweakInject/l8act.dylib:0755:-
payload/tweaks/TweakInject/l8act.plist:/mnt2/jb/usr/lib/TweakInject/l8act.plist:0644:-
payload/tweaks/TweakInject/l8rebootui.dylib:/mnt2/jb/usr/lib/TweakInject/l8rebootui.dylib:0755:-
payload/tweaks/TweakInject/l8rebootui.plist:/mnt2/jb/usr/lib/TweakInject/l8rebootui.plist:0644:-
payload/tweaks/l8sepbag:/mnt2/jb/usr/bin/l8sepbag:0755:-
"
    . ./ellekit.pin
    if [ -f payload/tweaks/ellekit.deb ]; then
        ek_got=$(shasum -a 256 payload/tweaks/ellekit.deb | awk '{print $1}')
        [ "$ek_got" = "$ELLEKIT_SHA" ] \
            || die "payload/tweaks/ellekit.deb does not match the pinned digest; got $ek_got"
    fi
fi

# Split one table entry into tweak_src/tweak_dst/tweak_mode/tweak_pkg. Written
# once because four colon-separated fields parsed inline three times is where
# the install and verify copies drifted apart in the first place.
tweak_fields() {
    tweak_src=${1%%:*}
    _rest=${1#*:}
    tweak_dst=${_rest%%:*}
    _rest=${_rest#*:}
    tweak_mode=${_rest%%:*}
    tweak_pkg=${_rest#*:}
}

# How much of the set the host built, decided once so this step and the
# verification at the bottom cannot disagree about what "nothing built" means.
TWEAK_PAYLOAD=complete
tweak_any=0
for entry in $TWEAK_SET; do
    if [ -f "${entry%%:*}" ]; then tweak_any=1; else TWEAK_PAYLOAD=partial; fi
done
[ "$tweak_any" = 1 ] || TWEAK_PAYLOAD=none

# The package members the table refers to, deduplicated. Derived from TWEAK_SET
# so the extraction below and the comparisons above cannot ask for different
# files.
tweak_pkg_members() {
    for entry in $TWEAK_SET; do
        case "${entry##*:}" in pkg=*|pkglink=*) echo "${entry##*=}" ;; esac
    done | sort -u
}

# The mode ellekit.pin records for one device path, or nothing if the pin does
# not describe it. Same table finalize.sh checks against, so the two scripts
# cannot disagree about what the package ships.
tweak_pkg_mode() {
    for entry in $ELLEKIT_FILE_MODES; do
        [ "${entry#*:}" = "$1" ] && { echo "${entry%%:*}"; return 0; }
    done
    return 0
}

# sha256 of one member of ElleKit's deb, extracted once and cached. Needed to
# recognise the post-finalize form of the three paths dpkg owns. Prints nothing
# when the deb is absent, which the callers treat as "cannot compare".
tweak_pkg_hash() {
    [ "$JB_MODE" = rootless ] || return 0
    [ -f payload/tweaks/ellekit.deb ] || return 0
    if [ "$(cat payload/.work/ekpkg/.complete 2>/dev/null)" != "$ELLEKIT_SHA" ]; then
        rm -rf payload/.work/ekpkg
        mkdir -p payload/.work/ekpkg || return 0
        # shellcheck disable=SC2046  # one tar argument per member, so it must split
        ( cd payload/.work/ekpkg \
            && ar x "$PWD/../../tweaks/ellekit.deb" \
            && xz -dc data.tar.xz | tar xf - $(tweak_pkg_members) ) >/dev/null 2>&1 \
            || return 0
        for member in $(tweak_pkg_members); do
            [ -f "payload/.work/ekpkg/$member" ] || return 0
        done
        printf '%s\n' "$ELLEKIT_SHA" > payload/.work/ekpkg/.complete
    fi
    [ -f "payload/.work/ekpkg/$1" ] || return 0
    shasum -a 256 "payload/.work/ekpkg/$1" | awk '{print $1}'
}

tweak_stage() {
    if [ "$JB_MODE" = roothide ]; then
        ts_out=$(sh_dev "[ -f '$JBROOT/var/lib/dpkg/info/ellekit.list' ] && echo finalized || echo provisioned") \
            || { echo unreadable; return; }
    else
        ts_out=$(sh_dev '[ -L /mnt2/jb/usr/lib/TweakLoader.dylib ] && echo finalized || echo provisioned') \
            || { echo unreadable; return; }
    fi
    # Matched as substrings so a trailing carriage return needs no stripping.
    case "$ts_out" in
        *finalized*)   echo finalized ;;
        *provisioned*) echo provisioned ;;
        *)             echo unreadable ;;
    esac
}

tweak_dir_faults() {
    if [ "$JB_MODE" = roothide ]; then
        _tweak_dirs="'$JBROOT/usr' '$JBROOT/usr/lib' '$JBROOT/usr/lib/ellekit' '$JBROOT/usr/lib/TweakInject' '$JBROOT/usr/share/doc/ellekit' '$JBROOT/usr/bin' '$JBROOT/Library' '$JBROOT/Library/Frameworks' '$JBROOT/Library/Frameworks/CydiaSubstrate.framework'"
    else
        _tweak_dirs="/mnt2/jb/usr/lib/ellekit /mnt2/jb/usr/lib/TweakInject /mnt2/jb/usr/share/doc/ellekit /mnt2/jb/usr/bin"
    fi
    td_out=$(sh_dev "
for d in $_tweak_dirs; do "'
    if [ -L "$d" ]; then echo "symlink $d"; continue; fi
    [ -e "$d" ] || continue
    if [ ! -d "$d" ]; then echo "not a directory $d"; continue; fi
    set -- $(ls -ldn "$d")
    case "$1" in
        ?????w*)    echo "group writable $d" ;;
        ????????w*) echo "other writable $d" ;;
    esac
    [ "$3" = 0 ] || echo "owner uid $3 $d"
done
echo CHECKED_OK') || { echo "could not read the tweak destinations"; return; }
    case "$td_out" in
        *CHECKED_OK*) ;;
        *) echo "could not read the tweak destinations"; return ;;
    esac
    printf '%s\n' "$td_out" | tr -d '\r' | grep -v CHECKED_OK || true
}

# Tweaks arm first-boot markers at the top of the active jbroot ($JBROOT in
# roothide mode, /mnt2/jb for rootless). The /mnt1/usr/lib/.liter8-* markers
# belong to System shims and are owned by their own steps; the Wi-Fi marker is
# retired by retire_wifi_library at the keychain step, not here.
set_aside_tweak_markers() {
    must_dev "TWEAK_JBROOT='$TWEAK_JBROOT'; "'
for m in .liter8-localauth .liter8-persona .liter8-files .liter8-lsrebuild .liter8-icloud .liter8-sep-ctkd .liter8-real-activate .liter8-hybrid27 .liter8-roothide-hooks .liter8-cfprefsd-hook; do
    if [ -e "$TWEAK_JBROOT/$m" ] || [ -L "$TWEAK_JBROOT/$m" ]; then
        mv -f "$TWEAK_JBROOT/$m" "$TWEAK_JBROOT/$m.pre-provision"
    fi
done
if [ "$TWEAK_JBROOT" != /mnt2/jb ]; then
    if [ -e /mnt2/jb/.liter8-hybrid27 ] || [ -L /mnt2/jb/.liter8-hybrid27 ]; then
        mv -f /mnt2/jb/.liter8-hybrid27 /mnt2/jb/.liter8-hybrid27.pre-provision
    fi
fi
echo DONE_OK
' "could not set aside an existing tweak marker"
}

if wants tweaks && [ "$CHECK_ONLY" = 0 ] && [ "$TWEAK_PAYLOAD" = none ]; then
    say "tweak loader and TweakInject payloads"
    skip "$PAYLOAD_DIR/tweaks absent; run ./fetch_payloads.sh tweaks with network"
    skip "installed loader: $(tweak_stage)"
    set_aside_tweak_markers
    retire_stale_usermanager_tweak "$TWEAK_JBROOT"
    skip "any armed tweak marker has been set aside; injection needs lhookctl enable"
elif wants tweaks && [ "$CHECK_ONLY" = 0 ]; then
    say "tweak loader and TweakInject payloads"
    for entry in $TWEAK_SET; do
        required=${entry%%:*}
        [ -f "$required" ] || die "$required absent; run ./fetch_payloads.sh tweaks"
    done

    for entry in $TWEAK_SET; do
        binary=${entry%%:*}
        case "$binary" in
            *.dylib|*/l8sepbag) ;;
            *) continue ;;
        esac
        case "${binary##*/}" in
            l8sepbag|lhookctl) _tw_ent=container ;;
            *)                 _tw_ent=none ;;
        esac
        verify_binary_signing "$binary" "$_tw_ent"
    done
    for filter in "$PAYLOAD_DIR"/tweaks/TweakInject/*.plist; do
        plutil -lint "$filter" >/dev/null || die "$filter does not lint"
    done
    ok "host payload verified: ad-hoc, both slices, expected entitlements, filters lint"

    mkdir -p payload/.work
    if [ "$JB_MODE" = roothide ]; then
        _mkdir_dirs="'$JBROOT/usr/lib/ellekit' '$JBROOT/usr/lib/TweakInject' '$JBROOT/usr/share/doc/ellekit' '$JBROOT/usr/bin' '$JBROOT/Library/Frameworks/CydiaSubstrate.framework'"
        _parent_symlinks="'$JBROOT/usr' '$JBROOT/usr/lib' '$JBROOT/Library' '$JBROOT/Library/Frameworks'"
    else
        _mkdir_dirs="/mnt2/jb/usr/lib/ellekit /mnt2/jb/usr/lib/TweakInject /mnt2/jb/usr/share/doc/ellekit /mnt2/jb/usr/bin"
        _parent_symlinks=""
    fi
    must_dev "
for p in $_parent_symlinks $_mkdir_dirs; do
    if [ -L \"\$p\" ]; then echo \"SYMLINK \$p\"; exit 1; fi
done
for d in $_mkdir_dirs; do
    mkdir -p \"\$d\" || exit 1
done
echo DONE_OK
" "could not create a tweak destination directory"
    tweak_dirs=$(tweak_dir_faults)
    [ -z "$tweak_dirs" ] || {
        printf '%s\n' "$tweak_dirs" | sed 's/^/        /'
        die "a tweak destination is unsafe or could not be read (if a pre-umask-fix run made it 0777, check its contents, chmod go-w, rerun)"
    }

    TWEAK_AT=$(tweak_stage)
    case "$TWEAK_AT" in
        finalized|provisioned) ;;
        *) die "could not read the tweak layout from the device" ;;
    esac
    [ "$TWEAK_AT" = finalized ] \
        && skip "ellekit's deb is installed; the files it owns are left to dpkg"
    set_aside_tweak_markers
    retire_stale_usermanager_tweak "$TWEAK_JBROOT"
    for entry in $TWEAK_SET; do
        tweak_fields "$entry"
        src=$tweak_src
        dst=$tweak_dst
        mode=$tweak_mode
        if [ "$JB_MODE" = roothide ]; then
            _disp="$JBROOT_NAME${dst#"$JBROOT"}"
        else
            _disp="/var/jb${dst#/mnt2/jb}"
        fi
        if [ "$TWEAK_AT" = finalized ] && [ "$tweak_pkg" != - ]; then
            skip "$_disp (package owned)"
            continue
        fi
        want=$(shasum -a 256 "$src" | awk '{print $1}')
        must_dev "rm -f '$dst.new' && echo DONE_OK" "could not clear $dst.new"
        put "$src" "$dst.new"
        sh_dev "cat '$dst.new'" > payload/.work/tweak.staged
        [ "$(shasum -a 256 payload/.work/tweak.staged | awk '{print $1}')" = "$want" ] \
            || die "staged $dst hash mismatch; nothing was activated"
        must_dev "chmod $mode '$dst.new' && mv -f '$dst.new' '$dst' && echo DONE_OK" \
            "could not install $dst"
        sh_dev "cat '$dst'" > payload/.work/tweak.readback
        [ "$(shasum -a 256 payload/.work/tweak.readback | awk '{print $1}')" = "$want" ] \
            || die "$dst readback hash mismatch"
        case "${src##*/}" in
            l8sepbag)
                verify_readback_signing payload/.work/tweak.readback container "$dst readback"
                ;;
        esac
        ok "$_disp ($mode)"
    done

    if [ "$JB_MODE" = roothide ]; then
        install_jbroot_symlinks \
            .jbroot . \
            usr/lib/.jbroot ../../.jbroot \
            usr/lib/ellekit/.jbroot ../../../.jbroot \
            usr/lib/TweakInject/.jbroot ../../../.jbroot \
            usr/bin/.jbroot ../../.jbroot \
            usr/lib/TweakLoader.dylib ellekit/libinjector.dylib \
            usr/lib/TweakInject.dylib ellekit/libinjector.dylib \
            usr/lib/libsubstrate.dylib libellekit.dylib \
            usr/lib/libhooker.dylib libellekit.dylib \
            usr/lib/libblackjack.dylib libellekit.dylib \
            Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate ../../../usr/lib/libellekit.dylib
        ok "$JBROOT_NAME ElleKit compatibility symlinks and .jbroot links installed"
    fi

    ok "loader in place; injection needs lhookctl enable, each tweak needs its marker"
fi

# ------------------------------------------------------------------- cache
if wants cache && [ "$CHECK_ONLY" = 0 ]; then
    say "launchd service cache"
    CACHE=boot/work/launchd.plist
    [ -f "$CACHE" ] && [ ! -L "$CACHE" ] \
        || die "no patched cache at $CACHE; build it with ./fetch_payloads.sh cache"
    [ -f "$CACHE.build" ] && [ ! -L "$CACHE.build" ] \
        && [ "$(cat "$CACHE.build" 2>/dev/null)" = "$LAUNCHD_CACHE_SHA" ] \
        || die "$CACHE was built for another profile (or is missing its .build marker); rebuild it with ./fetch_payloads.sh cache"
    n=$(python3 -c "
import plistlib, sys
d = plistlib.load(open(sys.argv[1], 'rb')).get('LaunchDaemons')
if not isinstance(d, dict):
    sys.exit(1)
print(len(d))" "$CACHE" 2>/dev/null) \
        || die "$CACHE is not a readable launchd service cache"
    [ "$n" = "$((LAUNCHD_CACHE_DAEMONS + 3))" ] \
        || die "$CACHE has $n daemons, expected $((LAUNCHD_CACHE_DAEMONS + 3)) for this profile"
    for j in com.dropbear com.jbboot com.liter8.ddi-services; do
        python3 -c "
import plistlib, sys
d = plistlib.load(open(sys.argv[1], 'rb'))['LaunchDaemons']
sys.exit(0 if '/System/Library/LaunchDaemons/' + sys.argv[2] + '.plist' in d else 1)" "$CACHE" "$j" \
            || die "$CACHE is missing the $j job; build it before deploying"
    done
    python3 -c "
import plistlib, sys
from patch_launchd_cache import CACHE_KEY, DROPBEAR_JOB
d = plistlib.load(open(sys.argv[1], 'rb'))['LaunchDaemons']
sys.exit(0 if d.get(CACHE_KEY) == DROPBEAR_JOB else 1)" "$CACHE" \
        || die "$CACHE contains a stale or modified com.dropbear job"
    python3 -c "
import plistlib, sys
from add_jbboot import CACHE_KEY, JBBOOT_JOB
d = plistlib.load(open(sys.argv[1], 'rb'))['LaunchDaemons']
sys.exit(0 if d.get(CACHE_KEY) == JBBOOT_JOB else 1)" "$CACHE" \
        || die "$CACHE contains a stale or modified com.jbboot job"
    python3 -c "
import plistlib, sys
from patch_watchdogd_job import watchdogd_job_is_mitigated
d = plistlib.load(open(sys.argv[1], 'rb'))
sys.exit(0 if watchdogd_job_is_mitigated(d) else 1)" "$CACHE" \
        || die "$CACHE does not contain the reviewed watchdogd mitigation"
    python3 -c "
import plistlib, sys
from add_ddi_services import CACHE_KEY, DDI_SERVICES_JOB
d = plistlib.load(open(sys.argv[1], 'rb'))['LaunchDaemons']
sys.exit(0 if d.get(CACHE_KEY) == DDI_SERVICES_JOB else 1)" "$CACHE" \
        || die "$CACHE contains a stale or modified DeveloperDiskImage registration job"
    ok "cache has $n daemons including Dropbear, jbboot, DDI registration and the watchdogd mitigation"

    must_dev '
T=/mnt1/System/Library/xpc/launchd.plist
[ -f "$T" ] && [ ! -L "$T" ] && [ ! -L "$T.orig" ] && [ -f "$T.sig" ] \
    || { echo "service cache missing, symlinked, or missing .sig on device"; exit 1; }
[ ! -e "$T.orig" ] || [ -f "$T.orig" ] \
    || { echo "service cache backup is not a regular file on device"; exit 1; }
echo DONE_OK
' "device launchd cache preconditions failed"

    # A stale .orig from another build would make a later rollback worse
    # than the active patch. Bind the preserved source to this profile
    # before changing the boot-critical service cache.
    mkdir -p payload/.work
    sh_dev 'T=/mnt1/System/Library/xpc/launchd.plist; if [ -f "$T.orig" ]; then cat "$T.orig"; else cat "$T"; fi' \
        > payload/.work/device.launchd.plist.pristine \
        || die "could not read the pristine launchd cache from device"
    device_cache_sha=$(shasum -a 256 payload/.work/device.launchd.plist.pristine | awk '{print $1}')
    [ "$device_cache_sha" = "$LAUNCHD_CACHE_SHA" ] \
        || die "device launchd cache belongs to another build: $device_cache_sha"

    want_sha=$(shasum -a 256 "$CACHE" | awk '{print $1}')
    want=$(wc -c < "$CACHE" | tr -d ' ')
    has_orig=$(sh_dev 'T=/mnt1/System/Library/xpc/launchd.plist; [ -f "$T.orig" ] && [ ! -L "$T.orig" ] && [ -f "$T.sig" ] && [ -f "$T" ] && [ ! -L "$T" ] && echo yes || echo no' | tr -d ' \r')
    sh_dev 'cat /mnt1/System/Library/xpc/launchd.plist' \
        > payload/.work/device.launchd.plist.live \
        || die "could not read the active launchd cache from device"
    live_sha=$(shasum -a 256 payload/.work/device.launchd.plist.live | awk '{print $1}')

    if [ "$has_orig" = yes ] && [ "$live_sha" = "$want_sha" ]; then
        skip "device launchd cache already matches $CACHE ($want bytes)"
    else
        put "$CACHE" "$STAGE/launchd.plist"
        must_dev "CACHE_STAGE='$STAGE/launchd.plist'; CACHE_WANT='$want'; "'
T=/mnt1/System/Library/xpc/launchd.plist
[ -f "$T" ] && [ ! -L "$T" ] && [ ! -L "$T.orig" ] && [ -f "$T.sig" ] \
    || { echo "service cache missing, symlinked, or missing .sig on device"; exit 1; }
if [ ! -f "$T.orig" ]; then
    rm -f "$T.orig.part"
    cp "$T" "$T.orig.part" && mv "$T.orig.part" "$T.orig" \
        || { rm -f "$T.orig.part"; echo "failed to back up original service cache"; exit 1; }
fi
rm -f "$T.usbl8r-new"
cat "$CACHE_STAGE" > "$T.usbl8r-new" && chmod 0644 "$T.usbl8r-new" && mv -f "$T.usbl8r-new" "$T" \
    || { rm -f "$T.usbl8r-new"; echo "failed to write service cache"; exit 1; }
rm -f "$CACHE_STAGE"
set -- $(wc -c < "$T"); got=$1
[ "$got" = "$CACHE_WANT" ] || { echo "deployed cache is $got bytes, expected $CACHE_WANT"; exit 1; }
[ -f "$T.sig" ] || { echo "detached launchd.plist.sig is absent"; exit 1; }
echo DONE_OK
' "failed to deploy the service cache"
        sh_dev '/bin/cat /mnt1/System/Library/xpc/launchd.plist' \
            > payload/.work/device.launchd.plist.readback \
            || die "could not read back deployed launchd cache"
        readback_bytes=$(wc -c < payload/.work/device.launchd.plist.readback | tr -d ' ')
        readback_sha=$(shasum -a 256 payload/.work/device.launchd.plist.readback | awk '{print $1}')
        [ "$readback_bytes" = "$want" ] \
            || die "deployed launchd cache is $readback_bytes bytes, expected $want"
        [ "$readback_sha" = "$want_sha" ] \
            || die "deployed launchd cache sha256 mismatch: got $readback_sha expected $want_sha"
        ok "deployed, $want bytes (the detached .sig is left in place deliberately)"
    fi
fi

# ----------------------------------------------------------------- jbtools
deploy_jbtool_verified() {
    J_LOCAL=$1
    J_DEVICE=$2
    J_LABEL=$3
    J_SIGN=${4:-1}
    J_ENT_PROFILE=${5:-}
    J_TAG=$(printf '%s' "$J_DEVICE" | tr '/' '_')
    J_STAGED=$J_DEVICE.usbl8r-new
    if [ -n "$J_ENT_PROFILE" ]; then
        verify_binary_signing "$J_LOCAL" "$J_ENT_PROFILE"
    elif [ "$J_SIGN" = 1 ]; then
        codesign -v "$J_LOCAL" || die "$J_LOCAL signature verification failed"
    fi
    J_WANT=$(shasum -a 256 "$J_LOCAL" | awk '{print $1}')
    must_dev "rm -f '$J_STAGED' && echo DONE_OK" "could not clear staged $J_LABEL"
    put "$J_LOCAL" "$J_STAGED"
    sh_dev "/bin/cat '$J_STAGED'" > "payload/.work/staged.$J_TAG" \
        || die "could not read back staged $J_LABEL"
    [ "$(shasum -a 256 "payload/.work/staged.$J_TAG" | awk '{print $1}')" = "$J_WANT" ] \
        || die "staged $J_LABEL hash mismatch; original is still active"
    if [ -n "$J_ENT_PROFILE" ]; then
        verify_readback_signing "payload/.work/staged.$J_TAG" "$J_ENT_PROFILE" "staged $J_LABEL"
    elif [ "$J_SIGN" = 1 ]; then
        codesign -v "payload/.work/staged.$J_TAG" \
            || die "staged $J_LABEL signature verification failed; original is still active"
    fi
    must_dev "chmod 0755 '$J_STAGED' && mv -f '$J_STAGED' '$J_DEVICE' && echo DONE_OK" \
        "could not activate $J_LABEL"
    sh_dev "/bin/cat '$J_DEVICE'" > "payload/.work/readback.$J_TAG" \
        || die "could not read back $J_LABEL"
    [ "$(shasum -a 256 "payload/.work/readback.$J_TAG" | awk '{print $1}')" = "$J_WANT" ] \
        || die "$J_LABEL readback hash mismatch"
    if [ -n "$J_ENT_PROFILE" ]; then
        verify_readback_signing "payload/.work/readback.$J_TAG" "$J_ENT_PROFILE" "$J_LABEL readback"
    elif [ "$J_SIGN" = 1 ]; then
        codesign -v "payload/.work/readback.$J_TAG" \
            || die "$J_LABEL readback signature verification failed"
    fi
    ok "$J_LABEL ($J_WANT)"
}

if wants jbtools && [ "$CHECK_ONLY" = 0 ]; then
    if [ "$JB_MODE" = roothide ]; then
        TOOLS_JBROOT=$JBROOT
        REQUIRED_JBTOOLS="boot/jbboot.sh spawnprobe/personaalloc ddiwatch/ddiwatch boothelper/l8boot reboot/l8reboot roothide/l8roothide photoforce/pfwatch photoforce/pfruntimeprobe"
        say "per-boot tools into System /usr/local and $JBROOT_NAME"
    else
        TOOLS_JBROOT=/mnt2/jb
        REQUIRED_JBTOOLS="boot/jbboot.sh spawnprobe/personaalloc ddiwatch/ddiwatch boothelper/l8boot reboot/l8reboot photoforce/pfwatch photoforce/pfruntimeprobe payload/uicache"
        say "per-boot tools into System /usr/local and /var/jb"
    fi
    mkdir -p payload/.work
    for required in $REQUIRED_JBTOOLS; do
        [ -f "$required" ] || die "$required absent; run ./fetch_payloads.sh helpers"
    done
    must_dev "TOOLS_JBROOT='$TOOLS_JBROOT'; "'
if [ -L "$TOOLS_JBROOT/bin" ] || [ -L "$TOOLS_JBROOT/usr/bin" ]; then
    echo "unsafe symlink blocking $TOOLS_JBROOT tool directories"; exit 1
fi
mkdir -p /mnt1/usr/local/bin "$TOOLS_JBROOT/bin" "$TOOLS_JBROOT/usr/bin" || exit 1
echo DONE_OK' "could not create jbtools directories" >/dev/null
    deploy_jbtool_verified boot/jbboot.sh /mnt1/usr/local/bin/jbboot.sh "jbboot.sh (System)" 0
    deploy_jbtool_verified boot/jbboot.sh "$TOOLS_JBROOT/bin/jbboot.sh" "jbboot.sh (Data)" 0
    for b in spawnprobe/personaalloc photodiag/photodiag spawnprobe/personaprobe; do
        [ -f "$b" ] || continue
        n=$(basename "$b")
        deploy_jbtool_verified "$b" "$TOOLS_JBROOT/usr/bin/$n" "$n (Data)" 1
    done
    deploy_jbtool_verified spawnprobe/personaalloc /mnt1/usr/local/bin/personaalloc "personaalloc (System)" 1
    deploy_jbtool_verified photoforce/pfwatch /mnt1/usr/local/bin/pfwatch "pfwatch (System)" 1
    deploy_jbtool_verified photoforce/pfwatch "$TOOLS_JBROOT/usr/bin/pfwatch" "pfwatch (Data)" 1
    deploy_jbtool_verified photoforce/pfruntimeprobe "$TOOLS_JBROOT/usr/bin/pfruntimeprobe" "pfruntimeprobe" 1
    ddiwatch_sha=$(shasum -a 256 ddiwatch/ddiwatch | awk '{print $1}')
    put ddiwatch/ddiwatch /mnt1/usr/local/bin/ddiwatch.usbl8r-new
    put ddiwatch/ddiwatch "$TOOLS_JBROOT/usr/bin/ddiwatch.usbl8r-new"
    sh_dev "
chmod 755 /mnt1/usr/local/bin/ddiwatch.usbl8r-new '$TOOLS_JBROOT/usr/bin/ddiwatch.usbl8r-new'
mv -f /mnt1/usr/local/bin/ddiwatch.usbl8r-new /mnt1/usr/local/bin/ddiwatch
mv -f '$TOOLS_JBROOT/usr/bin/ddiwatch.usbl8r-new' '$TOOLS_JBROOT/usr/bin/ddiwatch'
"
    sh_dev '/bin/cat /mnt1/usr/local/bin/ddiwatch' > payload/.work/ddiwatch.readback
    [ "$(shasum -a 256 payload/.work/ddiwatch.readback | awk '{print $1}')" = "$ddiwatch_sha" ] \
        || die "ddiwatch readback hash mismatch"
    codesign -v payload/.work/ddiwatch.readback \
        || die "ddiwatch readback signature verification failed"
    ok "ddiwatch ($ddiwatch_sha)"

    # System copy only: jbboot.sh runs it from the com.jbboot job, and launchd
    # cannot exec anything under /var/jb or .jbroot-*.
    [ -f boothelper/l8boot ] && [ ! -L boothelper/l8boot ] \
        || die "boothelper/l8boot is missing or a symlink; run ./fetch_payloads.sh helpers"
    verify_binary_signing boothelper/l8boot container
    l8boot_sha=$(shasum -a 256 boothelper/l8boot | awk '{print $1}')
    must_dev '
if [ -L /mnt1/usr/local/bin ]; then echo "symlink /mnt1/usr/local/bin"; exit 1; fi
rm -f /mnt1/usr/local/bin/l8boot.usbl8r-new || exit 1
echo DONE_OK
' "could not prepare /mnt1/usr/local/bin for l8boot"
    put boothelper/l8boot /mnt1/usr/local/bin/l8boot.usbl8r-new
    sh_dev '/bin/cat /mnt1/usr/local/bin/l8boot.usbl8r-new' > payload/.work/l8boot.staged \
        || die "could not read back staged l8boot"
    [ "$(shasum -a 256 payload/.work/l8boot.staged | awk '{print $1}')" = "$l8boot_sha" ] \
        || die "staged l8boot readback hash mismatch; original left untouched"
    verify_readback_signing payload/.work/l8boot.staged container "staged l8boot readback"
    sh_dev 'chmod 755 /mnt1/usr/local/bin/l8boot.usbl8r-new && mv -f /mnt1/usr/local/bin/l8boot.usbl8r-new /mnt1/usr/local/bin/l8boot' \
        || die "could not activate l8boot"
    sh_dev '/bin/cat /mnt1/usr/local/bin/l8boot' > payload/.work/l8boot.readback
    [ "$(shasum -a 256 payload/.work/l8boot.readback | awk '{print $1}')" = "$l8boot_sha" ] \
        || die "l8boot readback hash mismatch"
    verify_readback_signing payload/.work/l8boot.readback container "l8boot readback"
    ok "l8boot ($l8boot_sha)"

    if [ -f roothide/l8roothide ]; then
        [ ! -L roothide/l8roothide ] \
            || die "roothide/l8roothide must not be a symlink"
        deploy_jbtool_verified roothide/l8roothide /mnt1/usr/local/bin/l8roothide "l8roothide (System)" 1 container
    fi

    # Userspace reboot helper on System volume and its root-only SHA-256 pin on Data.
    [ -f reboot/l8reboot ] && [ ! -L reboot/l8reboot ] \
        || die "reboot/l8reboot is missing or a symlink; run ./fetch_payloads.sh helpers"
    verify_binary_signing reboot/l8reboot reboot
    l8reboot_sha=$(shasum -a 256 reboot/l8reboot | awk '{print $1}')
    [ "${#l8reboot_sha}" = 64 ] && printf '%s\n' "$l8reboot_sha" | grep -qx '[0-9a-f]*' \
        || die "unexpected l8reboot sha256: ${l8reboot_sha:-empty}"

    must_dev "RAMDISK_CHOWN='$RAMDISK_CHOWN'; "'
[ -x "$RAMDISK_CHOWN" ] || { echo "no $RAMDISK_CHOWN on this ramdisk"; exit 1; }
if [ -L /mnt1/usr/local/bin ]; then echo "symlink /mnt1/usr/local/bin"; exit 1; fi
rm -f /mnt1/usr/local/bin/l8reboot.usbl8r-new || exit 1
echo DONE_OK
' "could not prepare /mnt1/usr/local/bin for l8reboot"
    put reboot/l8reboot /mnt1/usr/local/bin/l8reboot.usbl8r-new
    sh_dev '/bin/cat /mnt1/usr/local/bin/l8reboot.usbl8r-new' > payload/.work/l8reboot.staged \
        || die "could not read back staged l8reboot"
    [ "$(shasum -a 256 payload/.work/l8reboot.staged | awk '{print $1}')" = "$l8reboot_sha" ] \
        || die "staged l8reboot readback hash mismatch; original left untouched"
    codesign -v payload/.work/l8reboot.staged \
        || die "staged l8reboot readback signature verification failed; original left untouched"
    verify_readback_signing payload/.work/l8reboot.staged reboot "staged l8reboot readback"
    must_dev "RAMDISK_CHOWN='$RAMDISK_CHOWN'; "'
[ -x "$RAMDISK_CHOWN" ] || { echo "no $RAMDISK_CHOWN on this ramdisk"; exit 1; }
if [ -L /mnt1/usr/local/bin/l8reboot.usbl8r-new ]; then echo "symlink staged l8reboot"; exit 1; fi
if [ -d /mnt1/usr/local/bin/l8reboot ]; then echo "/mnt1/usr/local/bin/l8reboot is a directory"; exit 1; fi
"$RAMDISK_CHOWN" 0:0 /mnt1/usr/local/bin/l8reboot.usbl8r-new || exit 1
chmod 0755 /mnt1/usr/local/bin/l8reboot.usbl8r-new || exit 1
mv -f /mnt1/usr/local/bin/l8reboot.usbl8r-new /mnt1/usr/local/bin/l8reboot || exit 1
echo DONE_OK
' "could not activate l8reboot"
    sh_dev '/bin/cat /mnt1/usr/local/bin/l8reboot' > payload/.work/l8reboot.readback \
        || die "could not read back l8reboot"
    [ "$(shasum -a 256 payload/.work/l8reboot.readback | awk '{print $1}')" = "$l8reboot_sha" ] \
        || die "l8reboot readback hash mismatch"
    codesign -v payload/.work/l8reboot.readback \
        || die "l8reboot readback signature verification failed"
    verify_readback_signing payload/.work/l8reboot.readback reboot "l8reboot readback"
    ok "l8reboot ($l8reboot_sha)"

    printf '%s\n' "$l8reboot_sha" > payload/.work/l8reboot.sha256
    must_dev "RAMDISK_CHOWN='$RAMDISK_CHOWN'; "'
[ -x "$RAMDISK_CHOWN" ] || { echo "no $RAMDISK_CHOWN on this ramdisk"; exit 1; }
if [ -L /mnt2/root ]; then echo "symlink /mnt2/root"; exit 1; fi
if [ -L /mnt2/root/.liter8 ]; then echo "symlink /mnt2/root/.liter8"; exit 1; fi
if [ -e /mnt2/root/.liter8 ] && [ ! -d /mnt2/root/.liter8 ]; then echo "/mnt2/root/.liter8 is not a directory"; exit 1; fi
mkdir -p /mnt2/root/.liter8 || exit 1
"$RAMDISK_CHOWN" 0:0 /mnt2/root/.liter8 || exit 1
chmod 0700 /mnt2/root/.liter8 || exit 1
rm -f /mnt2/root/.liter8/l8reboot.sha256.usbl8r-new || exit 1
echo DONE_OK
' "could not prepare /mnt2/root/.liter8"
    put payload/.work/l8reboot.sha256 /mnt2/root/.liter8/l8reboot.sha256.usbl8r-new
    must_dev "RAMDISK_CHOWN='$RAMDISK_CHOWN'; "'
[ -x "$RAMDISK_CHOWN" ] || { echo "no $RAMDISK_CHOWN on this ramdisk"; exit 1; }
if [ -L /mnt2/root/.liter8/l8reboot.sha256.usbl8r-new ]; then echo "symlink staged l8reboot.sha256"; exit 1; fi
if [ -d /mnt2/root/.liter8/l8reboot.sha256 ]; then echo "/mnt2/root/.liter8/l8reboot.sha256 is a directory"; exit 1; fi
"$RAMDISK_CHOWN" 0:0 /mnt2/root/.liter8/l8reboot.sha256.usbl8r-new || exit 1
chmod 0600 /mnt2/root/.liter8/l8reboot.sha256.usbl8r-new || exit 1
mv -f /mnt2/root/.liter8/l8reboot.sha256.usbl8r-new /mnt2/root/.liter8/l8reboot.sha256 || exit 1
echo DONE_OK
' "could not activate l8reboot.sha256"
    sh_dev '/bin/cat /mnt2/root/.liter8/l8reboot.sha256' > payload/.work/l8reboot.sha256.readback \
        || die "could not read back l8reboot.sha256"
    cmp -s payload/.work/l8reboot.sha256 payload/.work/l8reboot.sha256.readback \
        || die "l8reboot.sha256 readback mismatch"
    ok "l8reboot.sha256 ($l8reboot_sha)"

    if [ "$JB_MODE" = roothide ]; then
        # Procursus-roothide 1900 ships uikittools 2.1.8 uicache which uses
        # standard APIs and supports both System apps (`-a`) and Data-volume
        # `<jbroot>/Applications/Sileo.app` (`-p`). Do NOT overwrite it with
        # rootless uicache27 or touch uicache.stock.bak.
        must_dev "JBROOT='$JBROOT'; "'
U="$JBROOT/usr/bin/uicache"
[ -x "$U" ] && [ ! -L "$U" ] || { echo "Procursus-roothide uicache missing or symlinked at $U"; exit 1; }
[ ! -e "$U.stock.bak" ] || { echo "unexpected $U.stock.bak in roothide mode"; exit 1; }
echo DONE_OK' "Procursus-roothide uicache validation failed"
        install_jbroot_symlinks .jbroot . bin/.jbroot ../.jbroot usr/bin/.jbroot ../../.jbroot
        ok "Procursus uicache preserved at $JBROOT_NAME/usr/bin/uicache"
    else
        # Preserve the Procursus copy once, then install the iOS 27 transport. Package upgrades
        # can replace this file, so normal-boot verification checks its hash explicitly.
        sh_dev '[ ! -f /mnt2/jb/usr/bin/uicache ] || [ -f /mnt2/jb/usr/bin/uicache.stock.bak ] || cp /mnt2/jb/usr/bin/uicache /mnt2/jb/usr/bin/uicache.stock.bak' \
            || die "could not preserve the bootstrap uicache"
        put payload/uicache /mnt2/jb/usr/bin/uicache.usbl8r-new
        uicache_sha=$(shasum -a 256 payload/uicache | awk '{print $1}')
        sh_dev 'cat /mnt2/jb/usr/bin/uicache.usbl8r-new' > payload/.work/uicache.staged
        [ "$(shasum -a 256 payload/.work/uicache.staged | awk '{print $1}')" = "$uicache_sha" ] \
            || die "staged uicache hash mismatch"
        sh_dev 'chmod 755 /mnt2/jb/usr/bin/uicache.usbl8r-new && mv -f /mnt2/jb/usr/bin/uicache.usbl8r-new /mnt2/jb/usr/bin/uicache' \
            || die "could not activate the iOS 27 uicache"
        ok "uicache (iOS 27 containerized registration)"
    fi
fi

# ----------------------------------------------------------------- logging
if wants logging && [ "$CHECK_ONLY" = 0 ]; then
    say "os_log reader on the Data volume"
    deploy_oslog
fi

# ----------------------------------------------------------------- bundles
# Sileo comes from payload/ (rootless) or payload-roothide/ (roothide), built by
# fetch_payloads.sh from the upstream release.
#
# Sent as a tar with ownership baked in, because the ramdisk has no chown, and
# extracted device-side as root so modes survive. giveMeRoot's setuid bit is the
# one that matters: without it Sileo cannot escalate and installs fail silently.
for pair in "Sileo.app:sileo"; do
    bundle=${pair%%:*}; step=${pair#*:}
    wants "$step" || continue
    if [ "$step" = sileo ] && ! want_sileo; then
        skip "Sileo.app skipped (LITER8_PKG_MANAGER=$PKG_MANAGER)"
        continue
    fi
    [ "$CHECK_ONLY" = 0 ] || continue
    say "$bundle"
    if [ ! -d "$PAYLOAD_DIR/$bundle" ]; then
        skip "$PAYLOAD_DIR/$bundle absent; run ./fetch_payloads.sh first"
        continue
    fi
    TARB="payload/.work/$bundle.tar.gz"
    mkdir -p payload/.work
    if [ "$JB_MODE" = roothide ]; then
        rm -f "$TARB"
        python3 - "$TARB" "$PAYLOAD_DIR" "$bundle" <<'PY' || die "failed to package RootHide $bundle"
import os, stat, sys, tarfile

out_tar, payload_dir, bundle = sys.argv[1], sys.argv[2], sys.argv[3]
src_root = os.path.join(payload_dir, bundle)

def add_tree(tf, host_path, arcname):
    st = os.lstat(host_path)
    info = tarfile.TarInfo(name=arcname)
    info.uid = 0
    info.gid = 80
    info.uname = "root"
    info.gname = "admin"
    info.mtime = int(st.st_mtime)
    if stat.S_ISLNK(st.st_mode):
        info.type = tarfile.SYMTYPE
        info.linkname = os.readlink(host_path)
        info.mode = 0o777
        tf.addfile(info)
    elif stat.S_ISDIR(st.st_mode):
        info.type = tarfile.DIRTYPE
        info.mode = 0o755
        tf.addfile(info)
        for name in sorted(os.listdir(host_path)):
            if name.startswith("._"):
                continue
            if arcname == bundle and name == ".jbroot":
                continue
            add_tree(tf, os.path.join(host_path, name), f"{arcname}/{name}")
    elif stat.S_ISREG(st.st_mode):
        info.type = tarfile.REGTYPE
        info.size = st.st_size
        if arcname == f"{bundle}/giveMeRoot":
            info.mode = 0o4755
        elif st.st_mode & 0o111:
            info.mode = 0o755
        else:
            info.mode = 0o644
        with open(host_path, "rb") as f:
            tf.addfile(info, f)

with tarfile.open(out_tar, "w:gz", format=tarfile.GNU_FORMAT) as tf:
    add_tree(tf, src_root, bundle)
    jb_link = tarfile.TarInfo(name=f"{bundle}/.jbroot")
    jb_link.type = tarfile.SYMTYPE
    jb_link.linkname = "../../.jbroot"
    jb_link.mode = 0o777
    jb_link.uid = 0
    jb_link.gid = 80
    jb_link.uname = "root"
    jb_link.gname = "admin"
    tf.addfile(jb_link)
PY
        must_dev "JBROOT='$JBROOT'; "'
if [ -e /mnt1/Applications/Sileo.app ] || [ -L /mnt1/Applications/Sileo.app ]; then
    echo "/mnt1/Applications/Sileo.app exists in roothide mode"; exit 1
fi
if [ -L "$JBROOT/Applications" ]; then
    echo "symlink $JBROOT/Applications"; exit 1
fi
mkdir -p "$JBROOT/Applications" || exit 1
rm -rf "$JBROOT/Applications/.sileo-stage" || exit 1
mkdir -p "$JBROOT/Applications/.sileo-stage" || exit 1
echo DONE_OK' "could not prepare $JBROOT/Applications for $bundle"
        timeout 900 "$SSHPASS" -p "$PW" ssh $SSHOPT "$DEV" \
            "umask 022; cd '$JBROOT/Applications/.sileo-stage' && tar xzf - --numeric-owner" < "$TARB" \
            || die "failed to extract $bundle into $JBROOT/Applications"
        must_dev "JBROOT='$JBROOT'; BUNDLE='$bundle'; "'
S="$JBROOT/Applications/.sileo-stage/$BUNDLE"
B="$JBROOT/Applications/$BUNDLE"
[ -d "$S" ] && [ ! -L "$S" ] || { echo "$BUNDLE missing after staged extract"; exit 1; }
[ -L "$S/.jbroot" ] || { echo "$BUNDLE/.jbroot symlink missing after extract"; exit 1; }
if [ -f "$S/giveMeRoot" ]; then
    chmod 4755 "$S/giveMeRoot"
    [ -u "$S/giveMeRoot" ] || { echo "giveMeRoot LOST its setuid bit"; exit 1; }
fi
rm -rf "$JBROOT/Applications/.$BUNDLE.prev"
if [ -e "$B" ] || [ -L "$B" ]; then
    mv -f "$B" "$JBROOT/Applications/.$BUNDLE.prev" || exit 1
fi
mv -f "$S" "$B" || exit 1
rm -rf "$JBROOT/Applications/.$BUNDLE.prev" "$JBROOT/Applications/.sileo-stage"
: > "$JBROOT/.installed_usbl8r"
chmod 0644 "$JBROOT/.installed_usbl8r"
echo DONE_OK' "$bundle did not land correctly in $JBROOT/Applications"
        ok "$bundle deployed into $JBROOT_NAME/Applications/$bundle"
    else
        "$GTAR" czf "$TARB" --owner=0 --group=80 --numeric-owner --no-xattrs \
            -C payload "$bundle"
        timeout 900 "$SSHPASS" -p "$PW" ssh $SSHOPT "$DEV" \
            "cd /mnt1/Applications && tar xzf - --numeric-owner" < "$TARB" \
            || die "failed to extract $bundle on the device"
        must_dev "
B=/mnt1/Applications/$bundle
[ -d \$B ] || { echo '$bundle missing after extract'; exit 1; }
if [ -f \$B/giveMeRoot ]; then
    chmod 4755 \$B/giveMeRoot
    [ -u \$B/giveMeRoot ] || { echo 'giveMeRoot LOST its setuid bit'; exit 1; }
fi
if [ -d /mnt2/jb ]; then
    : > /mnt2/jb/.installed_usbl8r
    chmod 0644 /mnt2/jb/.installed_usbl8r
    # Retire the temporary live-device compatibility marker. The patched
    # Sileo recognizes only .installed_usbl8r, so other software should no
    # longer be told this custom CFW is XinaA15.
    if [ -e /mnt2/jb/.installed_xina15 ]; then
        mv -f /mnt2/jb/.installed_xina15 /mnt2/jb/.installed_xina15.sileo-compat.bak
    fi
fi
echo DONE_OK
" "$bundle did not land correctly"
        ok "$bundle deployed"
    fi
done

# ------------------------------------------------------------------ resolv
if wants resolv && [ "$CHECK_ONLY" = 0 ]; then
    say "resolv.conf"
    # -s not -e: a failed earlier run once left a 0-byte file that an
    # exists-check happily skipped, and an empty resolv.conf is no better
    # than none. printf not heredoc: the ramdisk root is read-only, no /tmp.
    must_dev '
R=/mnt1/private/etc/resolv.conf
if [ -s "$R" ]; then
  echo "already present, leaving alone"
else
  printf "%s\n" \
    "# Added so command-line tools (apt) can resolve names." \
    "# iOS system APIs use mDNSResponder and do not need this." \
    "nameserver 1.1.1.1" "nameserver 8.8.8.8" "nameserver 8.8.4.4" > "$R"
  chmod 644 "$R"
  echo "wrote $R"
fi
# -s not -e: a failed run once left a 0-byte file that an exists-check skipped,
# and an empty resolv.conf is no better than none.
[ -s "$R" ] || { echo "resolv.conf is empty after write"; exit 1; }
echo DONE_OK
' "could not write resolv.conf"
    ok "resolv.conf in place"
fi

# -------------------------------------------------------------------- apps
if wants apps && [ "$CHECK_ONLY" = 0 ]; then
    say "system apps"
    # Check for actual bundles rather than a count threshold: a device could
    # have 260+ bundles and still be missing ours.
    missing=$(sh_dev '
n=0
for a in Camera MobileSafari Calculator Maps Photos; do
    [ -d "/mnt1/Applications/$a.app" ] || n=$((n+1))
done
echo $n' | tr -d ' \r')
    have=$(sh_dev 'ls /mnt1/Applications | wc -l' | tr -d ' \r')
    if [ "$missing" = 0 ]; then
        skip "the system apps are already present ($have bundles), skipping the 659 MB copy"
    elif [ ! -d "$IPSW_ROOT/private/var/staged_system_apps" ]; then
        skip "IPSW not mounted at $IPSW_ROOT; cannot source the apps (the decrypted rootfs must stay mounted until provision finishes)"
    else
        SRC="$IPSW_ROOT/private/var/staged_system_apps"
        TAR=payload/apps50.tar.gz
        # Bound to the firmware it was built from, not just to its own
        # existence. A work directory reused across builds kept a 659 MB archive
        # of the previous firmware's system apps and streamed it onto
        # /Applications, which is the wrong apps installed quietly. The reviewed
        # stock launchd hash is the build fingerprint this script already has.
        TAR_BUILD=payload/apps50.build
        if [ ! -f "$TAR" ] || [ "$(cat "$TAR_BUILD" 2>/dev/null)" != "$LAUNCHD_SHA" ]; then
            [ -f "$TAR" ] && ok "$TAR was built from another firmware; rebuilding"
            rm -f "$TAR" "$TAR_BUILD"
            ok "building $TAR (659 MB, about a minute)"
            mkdir -p payload
            # -C "$SRC" . rather than a word-split $(ls): archives the whole
            # directory without relying on app names being space-free.
            # Entries come out as ./Calculator.app/..., which extracts correctly.
            "$GTAR" czf "$TAR" --owner=0 --group=80 --numeric-owner \
                --no-xattrs --mode='g+w' -C "$SRC" . \
                || die "could not build $TAR"
            # After the archive, so an interrupted build is not taken for a
            # finished one on the next run.
            printf '%s\n' "$LAUNCHD_SHA" > "$TAR_BUILD"
        fi
        ok "streaming $(du -h "$TAR" | cut -f1) to /Applications"
        timeout 1800 "$SSHPASS" -p "$PW" ssh $SSHOPT "$DEV" \
            'cd /mnt1/Applications && tar xzf - --numeric-owner' < "$TAR" \
            || die "app archive extraction failed with status $?; /Applications may hold a partial copy"
        ok "extracted"
    fi
fi

# ---------------------------------------------------------------- hybrid27
# Optional marker-gated iOS 27 hybrid userland compatibility shim. Installing
# the dylib keeps stock iOS 27 and 22H390 boots 100% unchanged unless BOTH the
# lhook session guard AND /private/var/jb/.liter8-hybrid27 are explicitly armed.
if wants hybrid27 && [ "$CHECK_ONLY" = 0 ]; then
    say "optional hybrid iOS 27 shim"
    deploy_hybrid27_library
    if [ "$JB_MODE" = roothide ]; then
        H27_JBROOT=$JBROOT
    else
        H27_JBROOT=/mnt2/jb
    fi
    must_dev "H27_JBROOT='$H27_JBROOT'; "'
if [ -e "$H27_JBROOT/.liter8-hybrid27" ] || [ -L "$H27_JBROOT/.liter8-hybrid27" ]; then
    mv -f "$H27_JBROOT/.liter8-hybrid27" "$H27_JBROOT/.liter8-hybrid27.pre-provision"
fi
if [ -e /mnt1/usr/lib/.liter8-hybrid27-pid1 ] || [ -L /mnt1/usr/lib/.liter8-hybrid27-pid1 ]; then
    mv -f /mnt1/usr/lib/.liter8-hybrid27-pid1 /mnt1/usr/lib/.liter8-hybrid27-pid1.pre-provision
fi
echo DONE_OK
' "could not set aside an existing hybrid27 marker"
fi

# ------------------------------------------------------------------ verify
say "verify"
FAIL=0
# Empty output is also a failure. A dropped SSH command used to render a blank
# value here and then fall through to the misleading "safe to reboot" result.
note() {
    printf '    %-24s %s\n' "$1" "${2:-NO RESULT}"
    case "$2" in
        ""|*ABSENT*|*MISSING*|*LOST*|*MISMATCH*|*UNREADABLE*|*UNSAFE*|*STALE*|*CHECK-FAILED*|ENABLED) FAIL=1 ;;
    esac
}

# One dylib on the System volume: the local copy's hash against the copy on
# the device, and the signature on the readback.
verify_system_dylib() {
    V_LABEL=$1
    V_LOCAL=$2
    V_DEVICE=$3
    V_READBACK=payload/.work/verify.$(basename "$V_LOCAL")
    if [ ! -f "$V_LOCAL" ]; then
        note "$V_LABEL" "MISSING"
        return
    fi
    V_WANT=$(shasum -a 256 "$V_LOCAL" | awk '{print $1}')
    sh_dev "/bin/cat '$V_DEVICE'" > "$V_READBACK" 2>/dev/null || true
    if [ -s "$V_READBACK" ] && \
       [ "$(shasum -a 256 "$V_READBACK" | awk '{print $1}')" = "$V_WANT" ] && \
       codesign -v "$V_READBACK" >/dev/null 2>&1; then
        note "$V_LABEL" "OK"
    else
        note "$V_LABEL" "MISMATCH"
    fi
}

# Reports a state without making it a boot-readiness failure. Used for the
# helpers nothing else on the device depends on: their absence is worth
# saying out loud, but it must not tell the operator not to boot.
report() {
    printf '    %-24s %s\n' "$1" "${2:-NO RESULT}"
}

# Decide a presence marker exactly as the code that reads it decides: a regular
# file, root owned, and not group or other writable. l8fdr.c:bypass_enabled(),
# l8localauth.m:marker_enabled() and l8persona.m:marker_enabled() all test that,
# so testing only for existence reported markers live that every consumer then
# rejects, which leaves the feature off while provisioning calls it on.
#
# Parsed out of `ls -ln` rather than stat(1), whose format flag is not portable:
# this ramdisk carries GNU coreutils, where `stat -f` asks about the filesystem
# instead of the file and the owner test silently reads as a failure. awk is not
# present either, so the mode string is matched with shell globs. Fields are
# mode, links, uid; mode positions 6 and 9 are the group and other write bits.
#
# Prints MISSING, OK, or BAD with the reason.
marker_state() {
    sh_dev "M='$1'"'
if [ ! -f "$M" ] || [ -L "$M" ]; then echo MISSING; exit 0; fi
set -- $(ls -ln "$M")
case "$1" in
    ?????w*)    echo "BAD (group writable)"; exit 0 ;;
    ????????w*) echo "BAD (other writable)"; exit 0 ;;
esac
[ "$3" = 0 ] && echo OK || echo "BAD (owner uid $3, not root)"' | tr -d '\r'
}

# The same verdict in the vocabulary the two tweak markers report in. A
# provision sets both aside, so one that is live here is an anomaly and ENABLED
# fails the run. A malformed one is not an anomaly: the tweak rejects it, so it
# reports dormant with the reason instead of failing on a device that is in fact
# inert.
tweak_marker() {
    state=$(marker_state "$1")
    case "$state" in
        MISSING) echo dormant ;;
        OK)      echo ENABLED ;;
        *)       echo "dormant, $state" ;;
    esac
}

# The opposite case: a marker the device is meant to be carrying, where both
# absent and malformed are faults. Testing only for existence reported OK for
# markers l8pair.c and l8remotepairing.c then reject on exactly the terms
# marker_state checks, which leaves the fallback off while this calls it on.
required_marker() {
    state=$(marker_state "$1")
    case "$state" in BAD*) echo "MISMATCH $state" ;; *) echo "$state" ;; esac
}

# `ls -ln` is the only mode reader this ramdisk can be relied on for, so the
# octal modes in TWEAK_SET are matched against their symbolic form. Listed
# rather than computed, and fatal on anything unlisted, so adding a mode to the
# table cannot quietly turn its verification into a no-op.
symbolic_mode() {
    case "$1" in
        0755) echo '-rwxr-xr-x' ;;
        0644) echo '-rw-r--r--' ;;
        *)    die "no symbolic form recorded for mode $1" ;;
    esac
}

# Say why one tweak-set entry's device copy is unacceptable, or print nothing.
#
# Two layouts are valid and a correct device can be in either: what provisioning
# wrote, and what ElleKit's deb leaves at the three paths it owns once finalize
# has installed it. Accepting only the first reported MISMATCH for a finalized
# device, which is the normal end state of the documented workflow.
tweak_entry_fault() {
    tweak_fields "$1"
    tf_read=$tweak_dst
    tf_islink=0
    tf_link_probe=$(sh_dev "P='$tweak_dst'; [ -L \"\$P\" ] && echo L || echo N" < /dev/null 2>/dev/null | tr -d '\r') || { echo "unreadable"; return; }
    if [ "$JB_MODE" = rootless ]; then
        case "$tweak_pkg" in
            pkglink=*)
                if [ "$tf_link_probe" = L ]; then
                    tf_islink=1
                    tf_read=/mnt2/jb${tweak_pkg#*=./var/jb}
                fi ;;
        esac
    else
        if [ "$tf_link_probe" = L ]; then
            echo "unexpected symlink"
            return
        fi
    fi
    sh_dev "cat '$tf_read'" > payload/.work/verify.tweak 2>/dev/null || true
    [ -s payload/.work/verify.tweak ] || { echo absent; return; }
    tf_got=$(shasum -a 256 payload/.work/verify.tweak | awk '{print $1}')

    # Content alone is not enough: these reads run as root over ssh, so cat of a
    # mode-000 loader returns the right bytes while dlopen from every ordinary
    # process fails. Compared symbolically because `ls -ldn` is what this ramdisk
    # can be relied on to produce; see marker_state above for why not stat(1).
    # GNU ls appends '.', '+' or '@' for ACLs/xattrs, so a trailing one is dropped.
    tf_ls=$(sh_dev "ls -ldn '$tweak_dst'" | tr -d '\r')
    tf_mode=$(printf '%s\n' "$tf_ls" | awk '{print $1}')
    tf_mode=${tf_mode%[.+@]}
    tf_uid=$(printf '%s\n' "$tf_ls" | awk '{print $3}')
    [ "$tf_uid" = 0 ] || { echo "owner uid $tf_uid, not root"; return; }

    # The form provisioning writes. Its mode is ours to require.
    if [ "$tf_got" = "$(shasum -a 256 "$tweak_src" | awk '{print $1}')" ]; then
        [ "$tf_mode" = "$(symbolic_mode "$tweak_mode")" ] || { echo "mode $tf_mode"; return; }
        case "${tweak_src##*/}" in
            l8sepbag)
                codesign -v payload/.work/verify.tweak >/dev/null 2>&1 \
                    || { echo "invalid signature"; return; }
                codesign -dv payload/.work/verify.tweak 2>&1 | grep -q 'flags=0x2(adhoc)' \
                    || { echo "not ad-hoc signed"; return; }
                _tef_err=$(binary_entitlements_fault payload/.work/verify.tweak container) \
                    || { echo "$_tef_err"; return; }
                ;;
        esac
        return
    fi

    if [ "$JB_MODE" = roothide ]; then
        case "$tweak_pkg" in
            pkg=*) ;;
            *) echo content; return ;;
        esac
        [ "${TWEAK_AT_VERIFY:-}" = finalized ] \
            || { echo "content before finalize"; return; }
        case "$tf_mode" in
            -rwxr-xr-x|-rw-r--r--) ;;
            *) echo "unsafe mode $tf_mode"; return ;;
        esac
        if [ "$tweak_pkg" = "pkg=dylib" ]; then
            codesign -v payload/.work/verify.tweak >/dev/null 2>&1 \
                || { echo "package dylib invalid signature"; return; }
            codesign -dv payload/.work/verify.tweak 2>&1 | grep -q 'flags=0x2(adhoc)' \
                || { echo "package dylib missing ad-hoc signature"; return; }
            tf_archs=$(lipo -archs payload/.work/verify.tweak 2>/dev/null || true)
            case " $tf_archs " in *" arm64 "*) ;; *) echo "package dylib missing arm64"; return ;; esac
            case " $tf_archs " in *" arm64e "*) ;; *) echo "package dylib missing arm64e"; return ;; esac
        fi
        return
    fi

    # The form ElleKit's package leaves behind. Only the paths carrying a package
    # form may take it.
    case "$tweak_pkg" in
        pkg=*|pkglink=*) ;;
        *) echo "content"; return ;;
    esac
    tf_pkg=$(tweak_pkg_hash "${tweak_pkg#*=}")
    [ -n "$tf_pkg" ] \
        || { echo "content, and no ellekit.deb here to compare the package form"; return; }
    [ "$tf_got" = "$tf_pkg" ] || { echo content; return; }
    tf_want=$(tweak_pkg_mode "/var/jb${tweak_pkg#*=./var/jb}")
    if [ -n "$tf_want" ] && [ "$tf_islink" = 0 ] && [ "$tf_mode" != "$tf_want" ]; then
        echo "mode $tf_mode, the package ships $tf_want"
        return
    fi
    case "$tweak_pkg" in
        pkglink=*)
            [ "$tf_islink" = 1 ] \
                || { echo "the package ships a symlink here, found $tf_mode"; return; }
            tf_target=${tf_ls#*" -> "}
            [ "$tf_target" != "$tf_ls" ] \
                || { echo "could not read the link target from: $tf_ls"; return; }
            [ "$tf_target" = "/var/jb${tweak_pkg#*=./var/jb}" ] \
                || echo "link points at $tf_target" ;;
    esac
}
mkdir -p payload/.work

note "/Applications bundles"  "$(sh_dev 'ls /mnt1/Applications | wc -l' | tr -d ' \r')"
if [ "$JB_MODE" = roothide ]; then
    note "RootHide jbroot" "$(is_jbroot_name "$JBROOT_NAME" && echo "$JBROOT_NAME" || echo MISMATCH)"
    note "RootHide .jbroot link" "$(check_jbroot_symlink "$JBROOT/.jbroot" ".")"
    note "rootless /var/jb absent" "$(sh_dev '[ ! -e /mnt2/jb ] && [ ! -L /mnt2/jb ] && echo OK || echo UNSAFE_VAR_JB_EXISTS' | tr -d '\r')"
    note "System Sileo absent" "$(sh_dev '[ ! -e /mnt1/Applications/Sileo.app ] && [ ! -L /mnt1/Applications/Sileo.app ] && echo OK || echo UNSAFE_SYSTEM_SILEO_PRESENT' | tr -d '\r')"
    if want_sileo; then
        note "Sileo.app" "$(sh_dev "[ -d '$JBROOT/Applications/Sileo.app' ] && [ ! -L '$JBROOT/Applications/Sileo.app' ] && echo present || echo ABSENT" | tr -d '\r')"
        note "Sileo .jbroot link" "$(check_jbroot_symlink "$JBROOT/Applications/Sileo.app/.jbroot" "../../.jbroot")"
        note "giveMeRoot setuid" "$(sh_dev "[ -u '$JBROOT/Applications/Sileo.app/giveMeRoot' ] && echo OK || echo LOST" | tr -d '\r')"
        note "Sileo private marker" "$(sh_dev "[ -f '$JBROOT/.installed_usbl8r' ] && echo present || echo ABSENT" | tr -d '\r')"
    else
        report "Sileo.app" "skipped (LITER8_PKG_MANAGER=$PKG_MANAGER; Irisin installs in finalize)"
    fi
else
    if want_sileo; then
        for b in Sileo.app; do
            note "$b" "$(sh_dev "[ -d /mnt1/Applications/$b ] && echo present || echo ABSENT" | tr -d '\r')"
        done
        note "giveMeRoot setuid" "$(sh_dev '[ -u /mnt1/Applications/Sileo.app/giveMeRoot ] && echo OK || echo LOST' | tr -d '\r')"
        note "Sileo private marker" "$(sh_dev '[ -f /mnt2/jb/.installed_usbl8r ] && echo present || echo ABSENT' | tr -d '\r')"
    else
        report "Sileo.app" "skipped (LITER8_PKG_MANAGER=$PKG_MANAGER; Irisin installs in finalize)"
    fi
fi
sh_dev '/bin/cat /mnt1/Applications/Setup.app/Setup' > payload/.work/verify.Setup 2>/dev/null || true
sh_dev '/bin/cat /mnt1/Applications/Setup.app/Setup.orig' > payload/.work/verify.Setup.orig 2>/dev/null || true
if [ -s payload/.work/verify.Setup ] && \
   python3 patch_setup.py payload/.work/verify.Setup --verify \
       --expect-count "$SETUP_METHODS" >/dev/null 2>&1; then
    setup_state=OK
else
    setup_state=MISMATCH
fi
note "Setup pane patch" "$setup_state"
if [ -s payload/.work/verify.Setup ] && \
   [ -s payload/.work/verify.Setup.orig ] && \
   codesign -v payload/.work/verify.Setup >/dev/null 2>&1 && \
   [ "$(codesign -d --verbose=4 payload/.work/verify.Setup 2>&1 | sed -n 's/^Identifier=//p' | sed -n '1p')" = com.apple.purplebuddy ] && \
   [ "$("$LDID" -e payload/.work/verify.Setup)" = \
     "$("$LDID" -e payload/.work/verify.Setup.orig)" ]; then
    setup_signing_state=OK
else
    setup_signing_state=MISMATCH
fi
note "Setup CodeDirectory/id" "$setup_signing_state"
note "Setup original backup" "$(sh_dev '[ -f /mnt1/Applications/Setup.app/Setup.orig ] && echo present || echo ABSENT' | tr -d '\r')"
note "System /bin/sh" "$(sh_dev '[ -x /mnt1/bin/sh ] && echo present || echo ABSENT' | tr -d '\r')"

# Rebuild the expected signed daemon from the immutable on-device .orig and
# compare the whole file. ldid's ad-hoc output is deterministic for these
# inputs, so this catches missing patches, wrong entitlements, wrong signing
# identifiers and unrelated byte changes in one check.
verify_userland_patch() {
    V_NAME=$1
    V_DEVICE=$2
    V_DIR=payload/.work/userland-verify
    V_PRISTINE=$V_DIR/$V_NAME.pristine
    V_EXPECTED=$V_DIR/$V_NAME.expected
    V_ACTIVE=$V_DIR/$V_NAME.active
    V_RECORDS=$V_DIR/$V_NAME.records.json
    mkdir -p "$V_DIR"

    if ! sh_dev "[ -f '$V_DEVICE.orig' ]"; then
        note "$V_NAME original backup" "MISSING"
        note "$V_NAME patch" "MISSING"
        return
    fi
    note "$V_NAME original backup" "present"
    sh_dev "/bin/cat '$V_DEVICE.orig'" > "$V_PRISTINE" 2>/dev/null || true
    sh_dev "/bin/cat '$V_DEVICE'" > "$V_ACTIVE" 2>/dev/null || true
    if [ ! -s "$V_PRISTINE" ] || [ ! -s "$V_ACTIVE" ]; then
        note "$V_NAME patch" "UNREADABLE"
        return
    fi

    if python3 userland_fixups.py binary "$V_NAME" "$V_PRISTINE" "$V_EXPECTED" "$V_RECORDS" \
            --liter8 "$LITER8_SELF" --ldid "$LDID" \
            >/dev/null 2>&1 && cmp -s "$V_EXPECTED" "$V_ACTIVE"; then
        note "$V_NAME patch" "OK"
    else
        note "$V_NAME patch" "MISMATCH"
    fi
}

verify_stock_ctkd() {
    V_DEVICE=/mnt1/System/Library/Frameworks/CryptoTokenKit.framework/ctkd
    V_DIR=payload/.work/userland-verify
    V_ACTIVE=$V_DIR/ctkd.active
    V_ORIG=$V_DIR/ctkd.orig
    V_REF="${IPSW_ROOT:-}/System/Library/Frameworks/CryptoTokenKit.framework/ctkd"
    mkdir -p "$V_DIR"

    sh_dev "/bin/cat '$V_DEVICE'" > "$V_ACTIVE" 2>/dev/null || true
    if [ ! -s "$V_ACTIVE" ]; then
        note "ctkd (--with-sep stock)" "UNREADABLE"
        return
    fi

    if sh_dev "[ -f '$V_DEVICE.orig' ]"; then
        sh_dev "/bin/cat '$V_DEVICE.orig'" > "$V_ORIG" 2>/dev/null || true
        if [ ! -s "$V_ORIG" ]; then
            note "ctkd (--with-sep stock)" "UNREADABLE"
            return
        fi
        if ! cmp -s "$V_ORIG" "$V_ACTIVE"; then
            note "ctkd (--with-sep stock)" "MISMATCH (patched; re-run fw provision --with-sep)"
            return
        fi
        if [ -n "${IPSW_ROOT:-}" ] && [ -f "$V_REF" ] && ! cmp -s "$V_REF" "$V_ACTIVE"; then
            note "ctkd (--with-sep stock)" "MISMATCH (differs from rootfs)"
            return
        fi
        note "ctkd (--with-sep stock)" "OK"
    elif [ -n "${IPSW_ROOT:-}" ] && [ -f "$V_REF" ]; then
        if cmp -s "$V_REF" "$V_ACTIVE"; then
            note "ctkd (--with-sep stock)" "OK"
        else
            note "ctkd (--with-sep stock)" "MISMATCH (differs from rootfs)"
        fi
    elif codesign -v "$V_ACTIVE" >/dev/null 2>&1 &&
         ! codesign -dv "$V_ACTIVE" 2>&1 | grep -q 'flags=0x2(adhoc)'; then
        note "ctkd (--with-sep stock)" "OK"
    else
        note "ctkd (--with-sep stock)" "MISMATCH (ad-hoc patched)"
    fi
}

verify_userland_patch coreauthd \
    /mnt1/System/Library/Frameworks/LocalAuthentication.framework/Support/coreauthd
verify_userland_patch mobileactivationd /mnt1/usr/libexec/mobileactivationd
if [ "$WITH_SEP" = 1 ]; then
    verify_stock_ctkd
else
    verify_userland_patch ctkd \
        /mnt1/System/Library/Frameworks/CryptoTokenKit.framework/ctkd
fi
verify_userland_patch lockdownd /mnt1/usr/libexec/lockdownd
verify_userland_patch remotepairingdeviced /mnt1/usr/libexec/remotepairingdeviced
# The keychain path retires the l8wifi fallback (the wifi step handles this);
# the verify then expects the pieces absent instead of failing on them.
#
# This is a query, not a mutation, so it goes through sh_dev and never
# must_dev: must_dev demands DONE_OK, which a query cannot print, and this
# line once died the whole verify report with a swallowed default message
# while the command substitution hid even that. The answer is checked against
# the only two values it can have, and anything else dies naming what the
# device actually returned.
W_RETIRED=$(sh_dev "if test -f /mnt1/usr/lib/.liter8-keychain && ! test -f /mnt1/usr/lib/l8wifi.dylib; then echo yes; else echo no; fi" 2>&1 | tr -d ' \r')
case "$W_RETIRED" in
    yes)
        note "AirPort credential fallback" "retired - keychain owns credentials"
        note "AirPort credential marker" "retired"
        ;;
    no)
        verify_userland_patch wifid /mnt1/usr/sbin/wifid
        note "AirPort credential marker" "$(required_marker /mnt1/usr/lib/.liter8-wifi-credentials)"
        ;;
    *)
        die "could not query the keychain/wifi state: expected yes or no, got '${W_RETIRED:-nothing}'"
        ;;
esac
verify_userland_patch CommCenter \
    /mnt1/System/Library/Frameworks/CoreTelephony.framework/Support/CommCenter

verify_system_dylib "l8pair dylib" "$PAYLOAD_DIR/l8pair.dylib" /mnt1/usr/lib/l8pair.dylib
verify_system_dylib "l8remotepairing dylib" "$PAYLOAD_DIR/l8remotepairing.dylib" /mnt1/usr/lib/l8remotepairing.dylib
verify_system_dylib "l8coreauth dylib" "$PAYLOAD_DIR/l8coreauth.dylib" /mnt1/usr/lib/l8coreauth.dylib
verify_system_dylib "l8fdr dylib" "$PAYLOAD_DIR/l8fdr.dylib" /mnt1/usr/lib/l8fdr.dylib
# Reported separately from the dylib: with the dylib present and the marker gone the
# bypass is deliberately inert, which is a recovery state rather than a broken one.
note "FDR sik bypass marker" "$(required_marker /mnt1/usr/lib/.liter8-fdr-sik-bypass)"
note "pairing fallback marker" "$(required_marker /mnt2/root/Library/Lockdown/.liter8-pairing-fallback)"
note "RemoteXPC fallback marker" "$(required_marker /mnt1/usr/lib/.liter8-remotepairing-fallback)"
case "$W_RETIRED" in
    yes)
        # The keychain path owns AirPort credentials: the wifi dylib and the
        # credentials marker are absent BY DESIGN in this state. Verifying the
        # dylib against its payload copy would report a healthy retirement as
        # MISMATCH, and the marker's absence as MISSING, so both are reported
        # as the retirement they are instead.
        note "l8wifi dylib" "retired (absent by design)"
        ;;
    *)
        verify_system_dylib "l8wifi dylib" "$PAYLOAD_DIR/l8wifi.dylib" /mnt1/usr/lib/l8wifi.dylib
        note "AirPort credential marker" "$(required_marker /mnt1/usr/lib/.liter8-wifi-credentials)"
        ;;
esac
verify_system_dylib "l8keychain dylib" "$PAYLOAD_DIR/l8keychain.dylib" /mnt1/usr/lib/l8keychain.dylib
note "l8keychain enable marker" "$(required_marker /mnt1/usr/lib/.liter8-keychain)"
sh_dev 'cat /mnt1/usr/libexec/securityd' > payload/.work/verify.securityd 2>/dev/null || true
# The string alone is not proof: what keeps securityd startable when the shim
# is absent is the load command being LC_LOAD_WEAK_DYLIB (0x80000018). The
# path sits 24 bytes into that command, so the command word is checked at
# path-24 and the verdict names what was actually found.
SEC_STATE=$(python3 - payload/.work/verify.securityd <<'PY' 2>&1
import sys

try:
    blob = open(sys.argv[1], "rb").read()
except OSError as error:
    print(f"CHECK-FAILED: could not read securityd over the SSHRD link ({error})")
    sys.exit(0)
# The redirect above always creates the file, so a failed SSHRD read shows up
# as an empty readback, not a missing file. Reporting that as MISSING would
# blame the patch for a link failure.
if not blob:
    print("CHECK-FAILED: empty readback of securityd over the SSHRD link")
    sys.exit(0)
needle = b"/usr/lib/l8keychain.dylib"
i = blob.find(needle)
if i < 0:
    print("MISSING: securityd carries no l8keychain.dylib path")
    sys.exit(0)
cmd = blob[i - 24:i - 20]
if cmd == b"\x18\x00\x00\x80":
    print("present")
else:
    print(f"MISSING: the l8keychain load command is {cmd.hex()}, not LC_LOAD_WEAK_DYLIB")
PY
)
# Only the checker's three known verdicts pass through as-is. Anything else
# (a python3 traceback, an empty capture) matches none of note()'s failure
# patterns and would leave FAIL unset, so it is reported as CHECK-FAILED.
case "$SEC_STATE" in
    present|MISSING:*|CHECK-FAILED:*) note "securityd weak load" "$SEC_STATE" ;;
    *) note "securityd weak load" "CHECK-FAILED: unexpected checker output: $(printf '%s' "$SEC_STATE" | tail -1)" ;;
esac
# Present is not enough: a master securityd cannot read leaves the keychain
# unable to keep anything across a reboot, so the owner is checked too.
SECD_UID=$(securityd_uid)
if [ -n "$SECD_UID" ]; then
    note "l8keychain master" "$(keychain_master_state "$SECD_UID")"
else
    note "l8keychain master" "CHECK-FAILED: could not read the _securityd uid from the target's passwd"
fi
note "pairing fallback key" "$(sh_dev '[ -s /mnt2/root/Library/Lockdown/liter8_pairing_key.der ] && echo generated || echo pending' | tr -d '\r')"

# The trustd user-domain trust store: the interposer, its enable marker, and
# the same weak-load needle check securityd gets. The string alone is not
# proof the shim will load: the command word must be LC_LOAD_WEAK_DYLIB
# (0x80000018) at path-24, or trustd dies at exec when the dylib is absent.
# Without the interposer every certificate profile install rolls back with
# "unable to initialize trust store for user domain" (-26276), so a MISSING
# here means profile installs are broken on this device, not a convenience.
verify_system_weak_load() {
    V_NOTE=$1
    V_DEV_BIN=$2
    V_DYLIB_PATH=$3
    V_WORK_BIN=$4
    V_DAEMON=$5
    V_DYLIB_BASE=$(basename "$V_DYLIB_PATH")
    sh_dev "cat '$V_DEV_BIN'" > "$V_WORK_BIN" 2>/dev/null || true
    V_STATE=$(python3 - "$V_WORK_BIN" "$V_DAEMON" "$V_DYLIB_PATH" "$V_DYLIB_BASE" <<'PY' 2>&1
import sys

work_bin, daemon, needle_str, dylib_base = sys.argv[1:5]
try:
    blob = open(work_bin, "rb").read()
except OSError as error:
    print(f"CHECK-FAILED: could not read {daemon} over the SSHRD link ({error})")
    sys.exit(0)
# The redirect above always creates the file, so a failed SSHRD read shows up
# as an empty readback, not a missing file. Reporting that as MISSING would
# blame the patch for a link failure.
if not blob:
    print(f"CHECK-FAILED: empty readback of {daemon} over the SSHRD link")
    sys.exit(0)
needle = needle_str.encode("utf-8")
i = blob.find(needle)
if i < 0:
    print(f"MISSING: {daemon} carries no {dylib_base} path")
    sys.exit(0)
cmd = blob[i - 24:i - 20]
if cmd == b"\x18\x00\x00\x80":
    print("present")
else:
    print(f"MISSING: the {dylib_base} load command is {cmd.hex()}, not LC_LOAD_WEAK_DYLIB")
PY
)
    # Only the checker's three known verdicts pass through as-is; anything else
    # is reported as CHECK-FAILED, the same contract the securityd check keeps.
    case "$V_STATE" in
        present|MISSING:*|CHECK-FAILED:*) note "$V_NOTE" "$V_STATE" ;;
        *) note "$V_NOTE" "CHECK-FAILED: unexpected checker output: $(printf '%s' "$V_STATE" | tail -1)" ;;
    esac
}

verify_system_dylib "l8trustd dylib" "$PAYLOAD_DIR/l8trustd.dylib" /mnt1/usr/lib/l8trustd.dylib
note "l8trustd enable marker" "$(required_marker /mnt1/usr/lib/.liter8-trustd)"
verify_system_weak_load "trustd weak load" /mnt1/usr/libexec/trustd /usr/lib/l8trustd.dylib payload/.work/verify.trustd trustd

verify_system_dylib "l8usermanager dylib" "$PAYLOAD_DIR/l8usermanager.dylib" /mnt1/usr/lib/l8usermanager.dylib
note "l8usermanager enable marker" "$(required_marker /mnt1/usr/lib/.liter8-usermanager)"
verify_system_weak_load "usermanagerd weak load" /mnt1/usr/libexec/usermanagerd /usr/lib/l8usermanager.dylib payload/.work/verify.usermanagerd usermanagerd

# The os_log reader. Its state is the file's own hash, because the binary is
# a fixed resource: the same bytes, or the tool is not the one that was
# validated. Reported and never fatal, because the reader is a convenience
# and nothing else on the device depends on it. Failing here would make a
# device provisioned without the logging step report "do not boot".
if [ -f "$OSLOG" ]; then
    oslog_want=$(shasum -a 256 "$OSLOG" | awk '{print $1}')
    sh_dev '/bin/cat /mnt2/root/oslog' \
        > payload/.work/verify.oslog 2>/dev/null || true
    if [ -s payload/.work/verify.oslog ] && \
       [ "$(shasum -a 256 payload/.work/verify.oslog | awk '{print $1}')" = "$oslog_want" ]; then
        oslog_state=OK
    elif [ -s payload/.work/verify.oslog ]; then
        oslog_state=MISMATCH
    else
        oslog_state="not installed"
    fi
else
    oslog_state="not installed"
fi
report "oslog reader" "$oslog_state"

sh_dev '/bin/cat /mnt2/db/com.apple.xpc.launchd/disabled.plist' \
    > payload/.work/verify.disabled.plist 2>/dev/null || true
if [ -s payload/.work/verify.disabled.plist ] && \
   python3 userland_fixups.py screen-time payload/.work/verify.disabled.plist --verify \
       >/dev/null 2>&1; then
    screentime_state=OK
else
    screentime_state=MISSING
fi
note "ScreenTime overrides" "$screentime_state"

if [ -s t8030_apticket.der ]; then
    ticket_state="$(wc -c < t8030_apticket.der | tr -d ' ') bytes"
else
    ticket_state=MISSING
fi
note "local APTicket" "$ticket_state"
note "resolv.conf bytes"  "$(sh_dev '[ -s /mnt1/private/etc/resolv.conf ] && wc -c < /mnt1/private/etc/resolv.conf || echo MISSING' | tr -d ' \r')"
note "System applications" "$(sh_dev 'for a in Camera MobileSafari Calculator Maps Photos; do [ -d "/mnt1/Applications/$a.app" ] || { echo MISSING; exit; }; done; echo OK' | tr -d '\r')"
verify_jbtool_sha() {
    V_LABEL=$1
    V_LOCAL=$2
    V_DEVICE=$3
    V_SIGN=${4:-1}
    V_TAG=$(printf '%s' "$V_LOCAL" | tr '/.' '__')
    V_READBACK=payload/.work/verify.$V_TAG
    if [ -f "$V_LOCAL" ]; then
        V_WANT=$(shasum -a 256 "$V_LOCAL" | awk '{print $1}')
        sh_dev "/bin/cat '$V_DEVICE'" > "$V_READBACK" 2>/dev/null || true
        if [ -s "$V_READBACK" ] && \
           [ "$(shasum -a 256 "$V_READBACK" | awk '{print $1}')" = "$V_WANT" ] && \
           sh_dev "[ -x '$V_DEVICE' ]" >/dev/null 2>&1 && \
           { [ "$V_SIGN" = 0 ] || codesign -v "$V_READBACK" >/dev/null 2>&1; }; then
            note "$V_LABEL" "OK"
        else
            note "$V_LABEL" "MISMATCH"
        fi
    else
        note "$V_LABEL" "$(sh_dev "[ -x '$V_DEVICE' ] && echo present || echo ABSENT" | tr -d '\r')"
    fi
}
verify_jbtool_sha "jbboot.sh System" boot/jbboot.sh /mnt1/usr/local/bin/jbboot.sh 0
verify_jbtool_sha "personaalloc System" spawnprobe/personaalloc /mnt1/usr/local/bin/personaalloc 1
verify_jbtool_sha "pfwatch System" photoforce/pfwatch /mnt1/usr/local/bin/pfwatch 1
if [ -f ddiwatch/ddiwatch ]; then
    expected_ddiwatch=$(shasum -a 256 ddiwatch/ddiwatch | awk '{print $1}')
    sh_dev '/bin/cat /mnt1/usr/local/bin/ddiwatch' \
        > payload/.work/verify.ddiwatch 2>/dev/null || true
    if [ -s payload/.work/verify.ddiwatch ] && \
       [ "$(shasum -a 256 payload/.work/verify.ddiwatch | awk '{print $1}')" = "$expected_ddiwatch" ] && \
       codesign -v payload/.work/verify.ddiwatch >/dev/null 2>&1; then
        ddiwatch_state=OK
    else
        ddiwatch_state=MISMATCH
    fi
else
    ddiwatch_state=MISSING
fi
note "ddiwatch System" "$ddiwatch_state"
if [ -f boothelper/l8boot ] && [ ! -L boothelper/l8boot ]; then
    expected_l8boot=$(shasum -a 256 boothelper/l8boot | awk '{print $1}')
    sh_dev '/bin/cat /mnt1/usr/local/bin/l8boot' \
        > payload/.work/verify.l8boot 2>/dev/null || true
    if [ -s payload/.work/verify.l8boot ] && \
       [ "$(shasum -a 256 payload/.work/verify.l8boot | awk '{print $1}')" = "$expected_l8boot" ] && \
       codesign -v payload/.work/verify.l8boot >/dev/null 2>&1 && \
       codesign -dv payload/.work/verify.l8boot 2>&1 | grep -q 'flags=0x2(adhoc)' && \
       binary_entitlements_fault payload/.work/verify.l8boot container >/dev/null 2>&1; then
        l8boot_state=OK
    else
        l8boot_state=MISMATCH
    fi
else
    l8boot_state=MISSING
fi
note "l8boot System" "$l8boot_state"
if [ "$JB_MODE" = roothide ] || [ -f roothide/l8roothide ]; then
    if [ -f roothide/l8roothide ] && [ ! -L roothide/l8roothide ]; then
        expected_l8roothide=$(shasum -a 256 roothide/l8roothide | awk '{print $1}')
        l8roothide_meta=$(sh_dev '
P=/mnt1/usr/local/bin/l8roothide
if [ -L "$P" ]; then echo UNSAFE_SYMLINK; exit 0; fi
if [ ! -f "$P" ]; then echo ABSENT; exit 0; fi
set -- $(ls -ln "$P")
m=${1%[.+@]}
[ "$m" = -rwxr-xr-x ] || { echo "MISMATCH_MODE_$m"; exit 0; }
[ "$3" = 0 ] || { echo "UNSAFE_UID_$3"; exit 0; }
echo OK' 2>/dev/null | tr -d '\r')
        case "$l8roothide_meta" in
            OK|ABSENT|UNSAFE_*|MISMATCH_*) ;;
            *) l8roothide_meta="UNREADABLE${l8roothide_meta:+ ($l8roothide_meta)}" ;;
        esac
        if [ "$l8roothide_meta" != OK ]; then
            l8roothide_state=$l8roothide_meta
        else
            sh_dev '/bin/cat /mnt1/usr/local/bin/l8roothide' \
                > payload/.work/verify.l8roothide 2>/dev/null || true
            if [ -s payload/.work/verify.l8roothide ] && \
               [ "$(shasum -a 256 payload/.work/verify.l8roothide | awk '{print $1}')" = "$expected_l8roothide" ] && \
               codesign -v payload/.work/verify.l8roothide >/dev/null 2>&1 && \
               codesign -dv payload/.work/verify.l8roothide 2>&1 | grep -q 'flags=0x2(adhoc)' && \
               binary_entitlements_fault payload/.work/verify.l8roothide container >/dev/null 2>&1; then
                l8roothide_state=OK
            else
                l8roothide_state=MISMATCH
            fi
        fi
    else
        l8roothide_state=MISSING
    fi
    note "l8roothide System" "$l8roothide_state"
fi
if [ -f reboot/l8reboot ] && [ ! -L reboot/l8reboot ]; then
    expected_l8reboot=$(shasum -a 256 reboot/l8reboot | awk '{print $1}')
    l8reboot_meta=$(sh_dev '
P=/mnt1/usr/local/bin/l8reboot
if [ -L "$P" ]; then echo UNSAFE_SYMLINK; exit 0; fi
if [ ! -f "$P" ]; then echo ABSENT; exit 0; fi
set -- $(ls -ln "$P")
m=${1%[.+@]}
[ "$m" = -rwxr-xr-x ] || { echo "MISMATCH_MODE_$m"; exit 0; }
[ "$3" = 0 ] || { echo "UNSAFE_UID_$3"; exit 0; }
echo OK' 2>/dev/null | tr -d '\r')
    case "$l8reboot_meta" in
        OK|ABSENT|UNSAFE_*|MISMATCH_*) ;;
        *) l8reboot_meta="UNREADABLE${l8reboot_meta:+ ($l8reboot_meta)}" ;;
    esac
    if [ "$l8reboot_meta" != OK ]; then
        l8reboot_state=$l8reboot_meta
    else
        sh_dev '/bin/cat /mnt1/usr/local/bin/l8reboot' \
            > payload/.work/verify.l8reboot 2>/dev/null || true
        if [ -s payload/.work/verify.l8reboot ] && \
           [ "$(shasum -a 256 payload/.work/verify.l8reboot | awk '{print $1}')" = "$expected_l8reboot" ] && \
           codesign -v payload/.work/verify.l8reboot >/dev/null 2>&1 && \
           codesign -dv payload/.work/verify.l8reboot 2>&1 | grep -q 'flags=0x2(adhoc)' && \
           binary_entitlements_fault payload/.work/verify.l8reboot reboot >/dev/null 2>&1; then
            l8reboot_state=OK
        else
            l8reboot_state=MISMATCH
        fi
    fi

    l8reboot_pin_meta=$(sh_dev '
D=/mnt2/root/.liter8
P=/mnt2/root/.liter8/l8reboot.sha256
if [ -L "$D" ]; then echo "UNSAFE dir symlink"; exit 0; fi
if [ ! -d "$D" ]; then echo "MISSING dir"; exit 0; fi
set -- $(ls -ldn "$D")
dm=${1%[.+@]}
[ "$dm" = drwx------ ] || { echo "UNSAFE dir mode $dm"; exit 0; }
[ "$3" = 0 ] || { echo "UNSAFE dir uid $3"; exit 0; }
if [ -L "$P" ]; then echo "UNSAFE symlink"; exit 0; fi
if [ ! -f "$P" ]; then echo "MISSING"; exit 0; fi
set -- $(ls -ln "$P")
pm=${1%[.+@]}
[ "$pm" = -rw------- ] || { echo "MISMATCH mode $pm"; exit 0; }
[ "$3" = 0 ] || { echo "MISMATCH uid $3"; exit 0; }
echo OK' 2>/dev/null | tr -d '\r')
    case "$l8reboot_pin_meta" in
        OK|MISSING|"MISSING dir"|"UNSAFE "*|"MISMATCH "*) ;;
        *) l8reboot_pin_meta="UNREADABLE${l8reboot_pin_meta:+ ($l8reboot_pin_meta)}" ;;
    esac
    if [ "$l8reboot_pin_meta" != OK ]; then
        l8reboot_pin_state=$l8reboot_pin_meta
    else
        printf '%s\n' "$expected_l8reboot" > payload/.work/verify.l8reboot.sha256.want
        sh_dev '/bin/cat /mnt2/root/.liter8/l8reboot.sha256' \
            > payload/.work/verify.l8reboot.sha256 2>/dev/null || true
        if [ -s payload/.work/verify.l8reboot.sha256 ] && \
           cmp -s payload/.work/verify.l8reboot.sha256.want payload/.work/verify.l8reboot.sha256; then
            l8reboot_pin_state=OK
        else
            l8reboot_pin_state=MISMATCH
        fi
    fi
else
    l8reboot_state=MISSING
    l8reboot_pin_state=MISSING
fi
note "l8reboot System" "$l8reboot_state"
note "l8reboot pin" "$l8reboot_pin_state"
note "sbextissue System"  "$(sh_dev '[ -x /mnt1/usr/local/bin/sbextissue ] && echo present || echo ABSENT' | tr -d '\r')"
if [ "$JB_MODE" = roothide ]; then
    verify_jbtool_sha "jbboot.sh jbroot" boot/jbboot.sh "$JBROOT/bin/jbboot.sh" 0
    verify_jbtool_sha "pfruntimeprobe" photoforce/pfruntimeprobe "$JBROOT/usr/bin/pfruntimeprobe" 1
    note "Procursus uicache" "$(sh_dev "[ -x '$JBROOT/usr/bin/uicache' ] && [ ! -L '$JBROOT/usr/bin/uicache' ] && [ ! -e '$JBROOT/usr/bin/uicache.stock.bak' ] && echo OK || echo MISMATCH" | tr -d '\r')"
else
    verify_jbtool_sha "pfruntimeprobe" photoforce/pfruntimeprobe /mnt2/jb/usr/bin/pfruntimeprobe 1

    if [ -f payload/uicache ]; then
        expected_uicache=$(shasum -a 256 payload/uicache | awk '{print $1}')
        sh_dev 'cat /mnt2/jb/usr/bin/uicache' > payload/.work/verify.uicache 2>/dev/null || true
        [ -s payload/.work/verify.uicache ] && \
            [ "$(shasum -a 256 payload/.work/verify.uicache | awk '{print $1}')" = "$expected_uicache" ] \
            && uicache_state=OK || uicache_state=MISMATCH
    else
        uicache_state=MISSING
    fi
    note "uicache iOS 27" "$uicache_state"
fi

# One device build output against its staged copy: same hash and executable.
# lhook, systemhook.dylib and sbextissue are build outputs that do not depend
# on which launchd the build ships, so their staged copies stay a valid
# reference even when the staged launchd pair is from another build.
# $4 is appended to MISMATCH so the caller can say why a mismatch is ambiguous.
staged_output_state() {
    sh_dev "cat '$2'" > "$3" 2>/dev/null || true
    if [ -s "$3" ] && \
       [ "$(shasum -a 256 "$3" | awk '{print $1}')" = "$1" ] && \
       sh_dev "[ -x '$2' ]" >/dev/null 2>&1; then
        echo OK
    else
        echo "MISMATCH$4"
    fi
}

if [ -f "$PAYLOAD_DIR/launchd.orig" ] && [ -f "$PAYLOAD_DIR/launchd.hooked" ] && \
   [ -f "$PAYLOAD_DIR/lhook.dylib" ] && [ -f "$PAYLOAD_DIR/systemhook.dylib" ] && \
   [ -f "$PAYLOAD_DIR/sbextissue" ]; then
    verify_stock=$(shasum -a 256 "$PAYLOAD_DIR/launchd.orig" | awk '{print $1}')
    verify_hooked=$(shasum -a 256 "$PAYLOAD_DIR/launchd.hooked" | awk '{print $1}')
    verify_lhook=$(shasum -a 256 "$PAYLOAD_DIR/lhook.dylib" | awk '{print $1}')
    verify_systemhook=$(shasum -a 256 "$PAYLOAD_DIR/systemhook.dylib" | awk '{print $1}')
    verify_sbextissue=$(shasum -a 256 "$PAYLOAD_DIR/sbextissue" | awk '{print $1}')
    if [ "$verify_stock" != "$LAUNCHD_SHA" ] || \
       ! python3 launchdhook/verify_diff.py "$PAYLOAD_DIR/launchd.orig" "$PAYLOAD_DIR/launchd.hooked" >/dev/null; then
        # The five verdicts below compare the device against the staged
        # payload copies, so a stale reference reports the healthy device as
        # MISMATCH without a word of why. A --check run re-stages the workflow
        # directory and drops the Nov-1-era copies from device/payload back
        # in, which is exactly how this bit a correctly provisioned 24B156.
        # Only the launchd pair is build-specific, so only those two verdicts
        # need another reference.
        #
        # The stock backup is verified against the profile oracle directly:
        # LAUNCHD_SHA IS the stock launchd of this build, wherever it came
        # from. The hooked launchd is re-derived from the device's own backup
        # with the same deterministic patcher the deploy ran, then compared
        # byte for byte. lhook, systemhook.dylib and sbextissue do not depend
        # on the launchd build, so they are still checked against their staged
        # copies. Those copies may be as old as the launchd pair, so a
        # mismatch here says so instead of blaming the device outright.
        stale_note=" vs staged copy, which may be as stale as the launchd pair"
        injection_hook=$(staged_output_state "$verify_lhook" /mnt1/usr/lib/lhook payload/.work/verify.lhook "$stale_note")
        injection_systemhook=$(staged_output_state "$verify_systemhook" /mnt1/usr/lib/systemhook.dylib payload/.work/verify.systemhook "$stale_note")
        injection_sbextissue=$(staged_output_state "$verify_sbextissue" /mnt1/usr/local/bin/sbextissue payload/.work/verify.sbextissue "$stale_note")

        sh_dev 'cat /mnt1/sbin/launchd.bak' > payload/.work/verify.launchd.bak 2>/dev/null || true
        if [ -s payload/.work/verify.launchd.bak ] && \
           [ "$(shasum -a 256 payload/.work/verify.launchd.bak | awk '{print $1}')" = "$LAUNCHD_SHA" ] && \
           sh_dev '[ -x /mnt1/sbin/launchd.bak ]'; then
            injection_backup=OK
        else
            injection_backup=MISMATCH
        fi

        injection_launchd=STALE-REF
        if [ -s payload/.work/verify.launchd.bak ]; then
            # --reclaim-metadata: this re-derives the expected image from the
            # device's own backup, so it must produce the same bytes the
            # deploy did. 22H390 has 16 bytes of slack and needs 40; without
            # the flag the patcher refuses, the healthy device reports
            # MISMATCH and the run ends INCOMPLETE. A no-op where it fits.
            python3 launchdhook/patch_launchd.py payload/.work/verify.launchd.bak \
                --reclaim-metadata \
                -o payload/.work/verify.launchd.expected --apply >/dev/null 2>&1 \
                && python3 launchdhook/resign_pagehashes.py payload/.work/verify.launchd.expected --apply >/dev/null 2>&1 \
                && sh_dev 'cat /mnt1/sbin/launchd' > payload/.work/verify.launchd 2>/dev/null \
                && cmp -s payload/.work/verify.launchd.expected payload/.work/verify.launchd \
                && sh_dev '[ -x /mnt1/sbin/launchd ]' \
                && injection_launchd=OK || injection_launchd=MISMATCH
        fi

        # report, not note: this describes the host's staged copies, not the
        # device. Every device verdict below still fails closed on its own, so
        # a stale host reference no longer blocks a device that verified.
        if [ "$verify_stock" != "$LAUNCHD_SHA" ]; then
            report "staged launchd reference" "STALE: launchd.orig is $verify_stock, not this profile's stock $LAUNCHD_SHA; the launchd lines below verify against the device's own stock backup and the deterministic patcher"
        else
            report "staged launchd reference" "STALE: launchd.hooked does not correspond to launchd.orig (verify_diff failed); the launchd lines below verify against the device's own stock backup and the deterministic patcher"
        fi
    else
        sh_dev 'cat /mnt1/sbin/launchd' > payload/.work/verify.launchd 2>/dev/null || true
        sh_dev 'cat /mnt1/sbin/launchd.bak' > payload/.work/verify.launchd.bak 2>/dev/null || true
        [ -s payload/.work/verify.launchd ] && \
            [ "$(shasum -a 256 payload/.work/verify.launchd | awk '{print $1}')" = "$verify_hooked" ] && \
            sh_dev '[ -x /mnt1/sbin/launchd ]' \
            && injection_launchd=OK || injection_launchd=MISMATCH
        [ -s payload/.work/verify.launchd.bak ] && \
            [ "$(shasum -a 256 payload/.work/verify.launchd.bak | awk '{print $1}')" = "$verify_stock" ] && \
            sh_dev '[ -x /mnt1/sbin/launchd.bak ]' \
            && injection_backup=OK || injection_backup=MISMATCH
        injection_hook=$(staged_output_state "$verify_lhook" /mnt1/usr/lib/lhook payload/.work/verify.lhook "")
        injection_systemhook=$(staged_output_state "$verify_systemhook" /mnt1/usr/lib/systemhook.dylib payload/.work/verify.systemhook "")
        injection_sbextissue=$(staged_output_state "$verify_sbextissue" /mnt1/usr/local/bin/sbextissue payload/.work/verify.sbextissue "")
    fi
else
    injection_launchd=MISSING
    injection_backup=MISSING
    injection_hook=MISSING
    injection_systemhook=MISSING
    injection_sbextissue=MISSING
fi
note "launchd injection" "$injection_launchd"
note "launchd stock backup" "$injection_backup"
note "lhook.dylib" "$injection_hook"
note "icon systemhook" "$injection_systemhook"
note "icon token issuer" "$injection_sbextissue"
if [ "$JB_MODE" = roothide ]; then
    V_JBROOT=$JBROOT
else
    V_JBROOT=/mnt2/jb
fi
note "lhook deny policy" "$(sh_dev "[ -s '$V_JBROOT/etc/lhook.deny' ] && ! grep -qx xpcproxy '$V_JBROOT/etc/lhook.deny' && echo OK || echo MISSING" | tr -d '\r')"

if [ -f "$PAYLOAD_DIR/lhookctl" ]; then
    verify_lhookctl=$(shasum -a 256 "$PAYLOAD_DIR/lhookctl" | awk '{print $1}')
    sh_dev "cat '$V_JBROOT/usr/bin/lhookctl'" > payload/.work/verify.lhookctl 2>/dev/null || true
    [ -s payload/.work/verify.lhookctl ] && \
        [ "$(shasum -a 256 payload/.work/verify.lhookctl | awk '{print $1}')" = "$verify_lhookctl" ] && \
        sh_dev "[ -x '$V_JBROOT/usr/bin/lhookctl' ]" && \
        codesign -v payload/.work/verify.lhookctl >/dev/null 2>&1 && \
        codesign -dv payload/.work/verify.lhookctl 2>&1 | grep -q 'flags=0x2(adhoc)' && \
        binary_entitlements_fault payload/.work/verify.lhookctl container >/dev/null 2>&1 \
        && lhookctl_state=OK || lhookctl_state=MISMATCH
else
    lhookctl_state=MISSING
fi
note "lhookctl" "$lhookctl_state"

note "lhook first boot" "$(sh_dev "[ -e '$V_JBROOT/.lhook_enabled' ] && echo 'stale marker, guard disables it' || echo disabled" | tr -d '\r')"

if [ "$JB_MODE" = roothide ]; then
    TWEAK_AT_VERIFY=$(tweak_stage)
fi

if [ "$TWEAK_PAYLOAD" = none ]; then
    tweak_state="not built"
elif [ "$TWEAK_PAYLOAD" = partial ]; then
    tweak_state="MISSING part of the host tweak payload"
else
    tweak_state=OK
    for entry in $TWEAK_SET; do
        tweak_fields "$entry"
        v_fault=$(tweak_entry_fault "$entry")
        [ -z "$v_fault" ] || {
            if [ "$JB_MODE" = roothide ]; then
                _v_disp="$JBROOT_NAME${tweak_dst#"$JBROOT"}"
            else
                _v_disp="/var/jb${tweak_dst#/mnt2/jb}"
            fi
            tweak_state="MISMATCH $_v_disp ($v_fault)"
            break
        }
    done
fi
note "tweak loader set" "$tweak_state"

if [ "$JB_MODE" = roothide ]; then
    note "TweakLoader.dylib link" "$(check_jbroot_symlink "$JBROOT/usr/lib/TweakLoader.dylib" "ellekit/libinjector.dylib")"
    note "TweakInject.dylib link" "$(check_jbroot_symlink "$JBROOT/usr/lib/TweakInject.dylib" "ellekit/libinjector.dylib")"
    note "libsubstrate.dylib link" "$(check_jbroot_symlink "$JBROOT/usr/lib/libsubstrate.dylib" "libellekit.dylib")"
    note "libhooker.dylib link" "$(check_jbroot_symlink "$JBROOT/usr/lib/libhooker.dylib" "libellekit.dylib")"
    note "libblackjack.dylib link" "$(check_jbroot_symlink "$JBROOT/usr/lib/libblackjack.dylib" "libellekit.dylib")"
    note "CydiaSubstrate link" "$(check_jbroot_symlink "$JBROOT/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate" "../../../usr/lib/libellekit.dylib")"
    note "usr/lib .jbroot" "$(check_jbroot_symlink "$JBROOT/usr/lib/.jbroot" "../../.jbroot")"
    note "ellekit .jbroot" "$(check_jbroot_symlink "$JBROOT/usr/lib/ellekit/.jbroot" "../../../.jbroot")"
    note "TweakInject .jbroot" "$(check_jbroot_symlink "$JBROOT/usr/lib/TweakInject/.jbroot" "../../../.jbroot")"
    note "bin .jbroot" "$(check_jbroot_symlink "$JBROOT/bin/.jbroot" "../.jbroot")"
    note "usr/bin .jbroot" "$(check_jbroot_symlink "$JBROOT/usr/bin/.jbroot" "../../.jbroot")"
fi

tweak_dirs=$(tweak_dir_faults)
if [ -n "$tweak_dirs" ]; then
    note "tweak destinations" "UNSAFE $(printf '%s' "$tweak_dirs" | tr '\n' ',')"
else
    note "tweak destinations" "no symlink, nothing writable by another account"
fi
# ENABLED is a failure for these markers but not for .lhook_enabled above, and the
# difference is real rather than an oversight. The injection marker is session
# bound: it carries a boot-session UUID the guard compares, so a leftover one is
# inert. These markers have no session to compare, so a well-formed leftover is live
# on the next boot. Nothing neutralises them, which is why a provision sets them
# aside and why finding one here is a genuine anomaly.
note "l8localauth first boot" "$(tweak_marker "$V_JBROOT/.liter8-localauth")"
note "l8persona first boot" "$(tweak_marker "$V_JBROOT/.liter8-persona")"
note "l8files first boot" "$(tweak_marker "$V_JBROOT/.liter8-files")"
note "l8lsrebuild first boot" "$(tweak_marker "$V_JBROOT/.liter8-lsrebuild")"
note "l8icloud/l8cdp first boot" "$(tweak_marker "$V_JBROOT/.liter8-icloud")"
note "l8ctkd first boot" "$(tweak_marker "$V_JBROOT/.liter8-sep-ctkd")"
note "l8act first boot" "$(tweak_marker "$V_JBROOT/.liter8-real-activate")"
H27_LOCAL="$PAYLOAD_DIR/l8hybrid27.dylib"
H27_DEVICE=/mnt1/usr/lib/l8hybrid27.dylib
H27_DEV_PRESENT=$(sh_dev "if [ -e '$H27_DEVICE' ]; then echo yes; else echo no; fi" | tr -d ' \r')
if [ -f "$H27_LOCAL" ] && [ "$H27_DEV_PRESENT" = yes ]; then
    verify_system_dylib "l8hybrid27 dylib" "$H27_LOCAL" "$H27_DEVICE"
elif [ "$H27_DEV_PRESENT" = yes ]; then
    sh_dev "/bin/cat '$H27_DEVICE'" > payload/.work/verify.l8hybrid27.dylib 2>/dev/null || true
    if [ -s payload/.work/verify.l8hybrid27.dylib ] && \
       codesign -v payload/.work/verify.l8hybrid27.dylib >/dev/null 2>&1; then
        report "l8hybrid27 dylib" "installed (dormant without .liter8-hybrid27; no host payload)"
    else
        note "l8hybrid27 dylib" "MISMATCH (invalid CodeDirectory)"
    fi
elif [ -f "$H27_LOCAL" ]; then
    report "l8hybrid27 dylib" "not installed on device (dormant; staged locally)"
else
    report "l8hybrid27 dylib" "not staged (optional hybrid iOS 27 shim)"
fi
note "l8hybrid27 first boot" "$(tweak_marker "$V_JBROOT/.liter8-hybrid27")"
note "l8hybrid27 pid1 boot" "$(tweak_marker /mnt1/usr/lib/.liter8-hybrid27-pid1)"

# The cache is the one file that can be the right SIZE and still be wrong, and
# it is what provides SSH on a normal boot. Pull it back and check its contents.
sh_dev '/bin/cat /mnt1/System/Library/xpc/launchd.plist' > payload/.work/dev_cache.plist 2>/dev/null || true
if [ -s payload/.work/dev_cache.plist ]; then
    cache_state=$(python3 - <<'PY'
import plistlib
try:
    ld = plistlib.load(open("payload/.work/dev_cache.plist","rb"))["LaunchDaemons"]
    if not isinstance(ld, dict):
        raise TypeError("LaunchDaemons is not a dictionary")
except Exception as e:
    print(f"UNREADABLE ({e})"); raise SystemExit
need = ["com.dropbear", "com.jbboot", "com.liter8.ddi-services"]
missing = [j for j in need if f"/System/Library/LaunchDaemons/{j}.plist" not in ld]
from patch_launchd_cache import CACHE_KEY, DROPBEAR_JOB
dropbear_ok = ld.get(CACHE_KEY) == DROPBEAR_JOB
from add_jbboot import CACHE_KEY as JBBOOT_CACHE_KEY, JBBOOT_JOB
jbboot_ok = ld.get(JBBOOT_CACHE_KEY) == JBBOOT_JOB
from add_ddi_services import CACHE_KEY as DDI_CACHE_KEY, DDI_SERVICES_JOB
ddi_ok = ld.get(DDI_CACHE_KEY) == DDI_SERVICES_JOB
from patch_watchdogd_job import watchdogd_job_is_mitigated
watchdogd_ok = watchdogd_job_is_mitigated({"LaunchDaemons": ld})
if missing:
    state = f"MISSING {missing}"
elif not dropbear_ok:
    state = "MISMATCH com.dropbear"
elif not jbboot_ok:
    state = "MISMATCH com.jbboot"
elif not ddi_ok:
    state = "MISMATCH com.liter8.ddi-services"
elif not watchdogd_ok:
    state = "MISMATCH watchdogd mitigation"
else:
    state = "all jobs present, watchdogd mitigated"
expected = int(__import__("os").environ["LITER8_LAUNCHD_CACHE_DAEMONS"]) + 3
if len(ld) != expected:
    state = f"MISMATCH count, expected {expected}"
print(f"{len(ld)} daemons, {state}")
PY
)
    note "launchd cache" "$cache_state"
else
    note "launchd cache" "MISSING"
fi

if [ "$CHECK_ONLY" = 0 ]; then
    sh_dev 'sync; sync' >/dev/null 2>&1 || true
fi

if [ "$FAIL" != 0 ]; then
    printf '\n\033[1m==> INCOMPLETE\033[0m\n'
    echo "    something above is absent, mismatched, lost, or unsafely enabled. Do not boot."
    exit 1
fi

say "done, safe to reboot"
if [ "$JB_MODE" = roothide ]; then
    if [ "$WITH_SEP" = 1 ]; then
        echo "    next: pwn DFU, then  liter8 fw get-boot --with-sep && liter8 fw boot"
        echo "    first normal boot:  liter8 fw finalize --jb-mode roothide --with-sep --check"
        echo "                        liter8 fw finalize --jb-mode roothide --with-sep"
    else
        echo "    next: pwn DFU, then  liter8 fw get-boot && liter8 fw boot"
        echo "    first normal boot:  liter8 fw finalize --jb-mode roothide --check"
        echo "                        liter8 fw finalize --jb-mode roothide"
    fi
elif [ "$WITH_SEP" = 1 ]; then
    echo "    next: pwn DFU, then  liter8 fw get-boot --with-sep && liter8 fw boot"
    echo "    first normal boot:  liter8 fw finalize --with-sep --check"
    echo "                        liter8 fw finalize --with-sep"
else
    echo "    next: pwn DFU, then  ./get_boot.py && ./boot.py"
    echo "    first normal boot:  liter8 fw finalize --check"
    echo "                        liter8 fw finalize"
fi
