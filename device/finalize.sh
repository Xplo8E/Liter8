#!/bin/zsh
#
# Finish the extracted rootless bootstrap after the first normal boot.
#
# This cannot run from SSHRD. Procursus is mounted at /var/jb only during a
# normal boot, and LaunchServices plus SpringBoard do not exist in the ramdisk.
#
#   ./finalize.sh           finish bootstrap, shell and app registration
#   ./finalize.sh --check   report state without changing the device
#   ./finalize.sh --rearm-passcode
#                           explicitly arm .liter8-localauth (l8localauth.dylib required)
#   ./finalize.sh --repair-shell
#                           reinstall the dash package when usr/bin/sh is broken
#   ./finalize.sh --clear-stale-ddi
#                           move a stored Xcode DDI cryptex aside (it blocks USB at boot)
#
# Every mutation is one-time and guarded. In particular, uicache -a must never
# become a per-boot repair: after container applications exist it can classify
# them incorrectly and make them disappear from the home screen.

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
TOOLS_DIR=${0:A:h}/../tools
LDID_HOST="$TOOLS_DIR/ldid_macosx_arm64"
"$LDID_HOST" -v 2>&1 | grep -q "Link Identity Editor" || LDID_HOST=$(command -v ldid || true)
CHECK_ONLY=0
REARM_PASSCODE=0
REPAIR_SHELL=0
CLEAR_STALE_DDI=0
for arg in "$@"; do
    case "$arg" in
        --check) CHECK_ONLY=1 ;;
        --rearm-passcode) REARM_PASSCODE=1 ;;
        --repair-shell) REPAIR_SHELL=1 ;;
        --clear-stale-ddi) CLEAR_STALE_DDI=1 ;;
        *)
            printf '    [!] unknown argument: %s\n' "$arg"
            exit 1
            ;;
    esac
done
WITH_SEP=0
[[ "${LITER8_WITH_SEP:-0}" == "1" ]] && WITH_SEP=1

JB_MODE="${LITER8_JB_MODE-rootless}"
case "$JB_MODE" in
    rootless|roothide) ;;
    *)
        printf '    [!] unsupported LITER8_JB_MODE=%s (expected '\''rootless'\'' or '\''roothide'\'')\n' "$JB_MODE"
        exit 1
        ;;
esac

PKG_MANAGER="${LITER8_PKG_MANAGER-sileo}"
case "$PKG_MANAGER" in
    sileo|irisin|both) ;;
    *)
        printf '    [!] unsupported LITER8_PKG_MANAGER=%s (expected '\''sileo'\'', '\''irisin'\'', or '\''both'\'')\n' "$PKG_MANAGER"
        exit 1
        ;;
esac

want_sileo()  { [[ "$PKG_MANAGER" == sileo  || "$PKG_MANAGER" == both ]]; }
want_irisin() { [[ "$PKG_MANAGER" == irisin || "$PKG_MANAGER" == both ]]; }

JBROOT=/var/jb
JBROOT_NAME=""
RPATH='export PATH=/var/jb/usr/bin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/sbin:/usr/bin:/bin:/usr/sbin:/sbin'
REGISTRATION_MARKER=/var/jb/.liter8-system-apps-registered
SILEO_REG_MARKER=""
IRISIN_REG_MARKER=/var/jb/.liter8-irisin-registered

ASSISTIVE_STAGING_DIR=/var/root

cleanup() {
    [[ -z "${IPROXY_PID:-}" ]] || kill "$IPROXY_PID" 2>/dev/null
    [[ -z "${ASSISTIVE_TMP:-}" ]] || rm -rf -- "$ASSISTIVE_TMP"
}
trap cleanup EXIT

say()  { printf '\n\033[1m==> %s\033[0m\n' "$1" }
ok()   { printf '    [+] %s\n' "$1" }
skip() { printf '    [=] %s\n' "$1" }
die()  { printf '    [!] %s\n' "$1"; exit 1 }

run_remote_dpkg_install() {
    local deb_remote="$1" allow_postinst_nonzero="${2:-0}" out="" rc=0
    out=$(sh_dev "$RPATH; dpkg -i ${(q)deb_remote} 2>&1" < /dev/null) || rc=$?
    if [[ -n "$out" ]]; then
        print -r -- "$out" | tail -n 4 | sed 's/^/        /'
    fi
    if (( rc != 0 && ! allow_postinst_nonzero )); then
        if [[ -n "$out" ]]; then
            print -r -- "$out" | tail -n 12 | sed 's/^/        /' >&2
        fi
        die "dpkg -i $deb_remote failed with status $rc"
    fi
}

verify_irisin_helpers() {
    local helper_meta helper_rb rb_dir helper_rel helper_ents plist_state plist_content
    helper_meta=$(sh_dev "$RPATH
        for rel in usr/libexec/irisind usr/libexec/irisin-install usr/bin/irisin-cli; do
            p='$JBROOT/'\$rel
            if [ -L \"\$p\" ] || [ ! -f \"\$p\" ]; then echo \"FAULT:\$rel(missing)\"; continue; fi
            set -- \$(ls -ln \"\$p\")
            [ \"\${1%[.+@]}\" = -rwxr-xr-x ] && [ \"\$3\" = 0 ] || echo \"FAULT:\$rel(perm=\${1:-?},uid=\${3:-?})\"
        done
        echo HELPER_META_OK" < /dev/null 2>/dev/null | tr -d '\r') || return 1
    [[ "$helper_meta" == *HELPER_META_OK* ]] || return 1
    if print -r -- "$helper_meta" | grep -q '^FAULT:'; then
        return 1
    fi

    rb_dir=$(mktemp -d "${TMPDIR:-/tmp}/liter8-irisin-helpers.XXXXXX")
    for helper_rel in usr/libexec/irisind usr/libexec/irisin-install usr/bin/irisin-cli; do
        helper_rb="$rb_dir/$(basename "$helper_rel")"
        if ! sh_dev "$RPATH; cat '$JBROOT/$helper_rel'" < /dev/null > "$helper_rb" \
            || ! codesign -v "$helper_rb" >/dev/null 2>&1 \
            || ! codesign -dv "$helper_rb" 2>&1 | grep -q 'flags=0x2(adhoc)'; then
            rm -rf "$rb_dir"
            return 1
        fi
        if [[ -n "$LDID_HOST" ]]; then
            helper_ents=$("$LDID_HOST" -e "$helper_rb" 2>/dev/null || true)
            if print -r -- "$helper_ents" | grep -qE 'get-task-allow|task_for_pid-allow|run-unsigned-code'; then
                rm -rf "$rb_dir"
                return 1
            fi
            if ! print -r -- "$helper_ents" | grep -q 'platform-application'; then
                rm -rf "$rb_dir"
                return 1
            fi
        fi
    done

    # Validate wiki.qaq.irisind.plist whenever present (and require it for real >= 4096B Mach-O irisind).
    local irisind_size
    irisind_size=$(wc -c < "$rb_dir/irisind" | tr -d ' ')
    plist_state=$(sh_dev "$RPATH
        P='$JBROOT/Library/LaunchDaemons/wiki.qaq.irisind.plist'
        if [ -L \"\$P\" ]; then echo SYMLINK; exit 0; fi
        if [ ! -e \"\$P\" ]; then echo ABSENT; exit 0; fi
        [ -f \"\$P\" ] || { echo NOTFILE; exit 0; }
        set -- \$(ls -ln \"\$P\")
        case \"\${1%[.+@]}\" in ?????w*|????????w*) echo WRITABLE; exit 0 ;; esac
        [ \"\$3\" = 0 ] || { echo UID; exit 0; }
        echo OK" < /dev/null 2>/dev/null | tr -d '\r') || { rm -rf "$rb_dir"; return 1; }
    case "$plist_state" in
        OK)
            if ! sh_dev "$RPATH; cat '$JBROOT/Library/LaunchDaemons/wiki.qaq.irisind.plist'" < /dev/null > "$rb_dir/irisind.plist"; then
                rm -rf "$rb_dir"; return 1
            fi
            plist_content=$(<"$rb_dir/irisind.plist")
            if [[ "$plist_content" != *"wiki.qaq.irisind"* ]]; then
                rm -rf "$rb_dir"; return 1
            fi
            if [[ "$JB_MODE" == roothide && "$plist_content" == *"/var/jb"* ]]; then
                rm -rf "$rb_dir"; return 1
            fi
            ;;
        ABSENT)
            if (( irisind_size >= 4096 )); then
                rm -rf "$rb_dir"; return 1
            fi
            ;;
        *)
            rm -rf "$rb_dir"; return 1
            ;;
    esac
    rm -rf "$rb_dir"
    return 0
}

bootstrap_irisind_if_present() {
    sh_dev "$RPATH
        P='$JBROOT/Library/LaunchDaemons/wiki.qaq.irisind.plist'
        H='$JBROOT/usr/libexec/irisin-install'
        [ -f \"\$P\" ] && [ ! -L \"\$P\" ] && [ -x \"\$H\" ] && [ ! -L \"\$H\" ] || exit 0
        printf '{\"bootstrapIrisinDaemon\":{}}\n' | DISABLE_TWEAKS=1 \"\$H\" >/dev/null
    " < /dev/null 2>/dev/null || return 1
}

source "${0:A:h}/common/jbroot.sh"

sh_dev() { "$SSHPASS" -p "$PW" ssh "${SSHOPT[@]}" "$DEV" "$@" }

assistive_probe_remote_plist() {
    # `path` is a special zsh array tied to PATH. A local named `path` would
    # dynamically replace PATH while sh_dev runs and break askpass-sshpass.
    local remote_path=$1
    local state
    if ! state=$(sh_dev "
        if [ -L $remote_path ]; then printf symlink
        elif [ -f $remote_path ]; then printf file
        elif [ -e $remote_path ]; then printf other
        else printf absent
        fi" \
        < /dev/null 2>/dev/null); then
        die "could not inspect $remote_path"
        return 1
    fi
    case "$state" in
        file) assistive_present=yes ;;
        absent) assistive_present=no ;;
        symlink)
            die "refusing symlink at $remote_path"
            return 1
            ;;
        other)
            die "refusing non-regular file at $remote_path"
            return 1
            ;;
        *)
            die "unexpected response while inspecting $remote_path"
            return 1
            ;;
    esac
}

assistive_push_plist_atomically() {
    local local_path=$1
    local remote_path=$2
    local remote_tmp suffix

    # The Preferences directory is mobile-writable, so a predictable sibling
    # path can be planted as a symlink before root opens it. mktemp creates the
    # staging file exclusively in root's home instead. /var/root and
    # /var/mobile are on the Data volume, so the final rename remains atomic.
    if ! remote_tmp=$(sh_dev "$RPATH; umask 077; mktemp $ASSISTIVE_STAGING_DIR/.liter8-accessibility.XXXXXX" \
        < /dev/null 2>/dev/null); then
        die "could not allocate staging for $remote_path"
        return 1
    fi
    remote_tmp=${remote_tmp//$'\r'/}
    case "$remote_tmp" in
        "$ASSISTIVE_STAGING_DIR"/.liter8-accessibility.*) ;;
        *)
            die "unexpected staging path for $remote_path"
            return 1
            ;;
    esac
    suffix=${remote_tmp#"$ASSISTIVE_STAGING_DIR"/.liter8-accessibility.}
    if [[ -z "$suffix" || "$suffix" == *[^A-Za-z0-9]* ]]; then
        die "unexpected staging path for $remote_path"
        return 1
    fi

    if ! sh_dev "cat > $remote_tmp" < "$local_path"; then
        sh_dev "$RPATH; rm -f $remote_tmp" < /dev/null >/dev/null 2>&1 || true
        die "could not stage $remote_path"
        return 1
    fi
    # Dropbear's compiled-in PATH is /usr/bin:/bin:/tmp/bin:... with no
    # /usr/sbin, so bare chown only resolves through the /tmp links l8boot
    # recreates each boot. When the boot job is too unhealthy to have run
    # l8boot, this install must still succeed, or d79ap ends Setup with no
    # navigation. Every remote call below carries RPATH, and each sh_dev is
    # a separate SSH session, so one prefix cannot serve another call.
    if ! sh_dev "$RPATH; chown mobile:mobile $remote_tmp && chmod 0644 $remote_tmp && mv -f $remote_tmp $remote_path" \
        < /dev/null; then
        sh_dev "$RPATH; rm -f $remote_tmp" < /dev/null >/dev/null 2>&1 || true
        die "could not install $remote_path"
        return 1
    fi
}

restart_springboard() {
    say "SpringBoard restart"
    sh_dev "$RPATH; $JBROOT/usr/bin/killall -9 SpringBoard" \
        || die "could not restart SpringBoard"
    ok "SpringBoard restart requested"
}

[[ -x "$SSHPASS" ]] || die "missing $SSHPASS"
[[ -x setup_shell.sh ]] || die "setup_shell.sh is missing beside finalize.sh"
[[ -f reboot/l8reboot-wrapper.sh && ! -L reboot/l8reboot-wrapper.sh ]] \
    || die "reboot/l8reboot-wrapper.sh is missing beside finalize.sh"

[[ -f tweaksign/tweaksign.sh ]] || die "tweaksign/tweaksign.sh is missing beside finalize.sh"
[[ -f tweaksign/liter8-tweaksign.cfg ]] || die "tweaksign/liter8-tweaksign.cfg is missing beside finalize.sh"
if [[ "$JB_MODE" == roothide ]]; then
    [[ -f tweaksign/roothide-fixlinks.sh ]] || die "tweaksign/roothide-fixlinks.sh is missing beside finalize.sh"
fi

# Note: keep this after the mode-specific checks above.
ENABLE_ASSISTIVE_TOUCH=${LITER8_ENABLE_ASSISTIVE_TOUCH:-}
[[ $ENABLE_ASSISTIVE_TOUCH == 0 || $ENABLE_ASSISTIVE_TOUCH == 1 ]] \
    || die "LITER8_ENABLE_ASSISTIVE_TOUCH must be 0 or 1; Liter8 sets it from the workflow profile"

say "normal-boot connection"

# Reuse an operator-owned forward when one exists. Otherwise Liter8 owns this
# temporary process and reliably stops it on every exit path.
if ! sh_dev 'exit 0' >/dev/null 2>&1; then
    [[ "$DEV" == root@localhost && "${LITER8_SSH_PORT:-2222}" == 2222 ]] \
        || die "cannot reach $DEV on port ${LITER8_SSH_PORT:-2222}"
    command -v iproxy >/dev/null 2>&1 \
        || die "iproxy not found (brew install libimobiledevice)"
    iproxy 2222:22 >/dev/null 2>&1 &
    IPROXY_PID=$!
    sleep 2
fi

if ! MOUNTS=$(sh_dev '/sbin/mount' 2>/dev/null); then
    die "SSH handshake with $DEV failed; if Dropbear sends a banner but closes during key exchange, rerun fw provision from SSHRD to generate its host keys"
fi
if print -r -- "$MOUNTS" | grep -q 'md0 on /'; then
    die "device is in SSHRD; finalize requires a normal boot"
fi
ok "normal boot and root SSH"

# Reaching this point proves Dropbear completed key exchange. Check the durable
# reason it can do so, rather than accepting a one-off process state.
sh_dev '[ -s /private/var/dropbear/dropbear_rsa_host_key ] &&
        [ -s /private/var/dropbear/dropbear_ecdsa_host_key ] &&
        [ -s /private/var/dropbear/dropbear_dss_host_key ]' \
    || die "Dropbear connected but one or more per-device host keys are missing"
ok "per-device Dropbear host keys present on Data"

discover_roothide_jbroot() {
    local probe line rest uid dpath bname found="" count=0 saw_done=0
    probe=$(sh_dev '
if [ -e /var/jb ] || [ -L /var/jb ] || [ -e /private/var/jb ] || [ -L /private/var/jb ]; then
    echo "CONFLICT:/var/jb"
    exit 0
fi
APPS=/var/containers/Bundle/Application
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
echo "PROBE_DONE"' < /dev/null | tr -d '\r') || die "failed to probe RootHide jbroot on device"

    for line in ${(f)probe}; do
        case "$line" in
            CONFLICT:*) die "forbidden rootless /var/jb exists on device in roothide mode (${line#CONFLICT:})" ;;
            NO_APPS_DIR) die "/var/containers/Bundle/Application is missing or a symlink" ;;
            SYMLINK:*) die "RootHide jbroot must not be a symlink: ${line#SYMLINK:}" ;;
            OTHER:*) die "RootHide jbroot entry is not a directory: ${line#OTHER:}" ;;
            STAT_ERR:*) die "could not inspect RootHide jbroot: ${line#STAT_ERR:}" ;;
            DIR:*)
                rest=${line#DIR:}
                uid=${rest%%:*}
                dpath=${rest#*:}
                bname=${dpath##*/}
                is_jbroot_name "$bname" || die "invalid RootHide jbroot name or XOR checksum: $bname"
                if [[ "${LITER8_JBROOT_SKIP_UID_CHECK:-0}" != "1" && "$uid" != "0" ]]; then
                    die "RootHide jbroot $bname is owned by uid ${uid:-unknown}, expected 0"
                fi
                count=$((count + 1))
                (( count <= 1 )) || die "multiple valid RootHide .jbroot-* directories found on device"
                found=$bname
                ;;
            PROBE_DONE) saw_done=1 ;;
        esac
    done
    (( saw_done == 1 )) || die "incomplete RootHide jbroot probe output"
    (( count == 1 )) || die "no valid RootHide .jbroot-* found under /var/containers/Bundle/Application"
    JBROOT_NAME=$found
    JBROOT="/var/containers/Bundle/Application/$JBROOT_NAME"
    RPATH="export PATH=$JBROOT/usr/bin:$JBROOT/bin:$JBROOT/usr/sbin:$JBROOT/sbin:\${PATH:-/usr/bin:/bin:/usr/sbin:/sbin}"
    REGISTRATION_MARKER="$JBROOT/.liter8-system-apps-registered"
    SILEO_REG_MARKER="$JBROOT/.liter8-sileo-registered"
    IRISIN_REG_MARKER="$JBROOT/.liter8-irisin-registered"
}

sync_staged_tweaks() {
    local pay_dir="payload"
    [[ "$JB_MODE" == roothide ]] && pay_dir="payload-roothide"
    local tweaks_dir="$pay_dir/tweaks" ti_dir="$pay_dir/tweaks/TweakInject"
    [[ -d "$tweaks_dir" && ! -L "$tweaks_dir" ]] || return 0

    local -a items
    items=()
    if [[ -d "$ti_dir" && ! -L "$ti_dir" ]]; then
        local f
        for f in "$ti_dir"/*(.N); do
            case "${f:t}" in
                *.dylib) items+=("$f:$JBROOT/usr/lib/TweakInject/${f:t}:0755:macho") ;;
                *.plist) items+=("$f:$JBROOT/usr/lib/TweakInject/${f:t}:0644:plist") ;;
            esac
        done
    fi
    if [[ "$JB_MODE" == roothide && -f "$tweaks_dir/libroot.dylib" && ! -L "$tweaks_dir/libroot.dylib" ]]; then
        items+=("$tweaks_dir/libroot.dylib:$JBROOT/usr/lib/libroot.dylib:0755:macho")
    fi
    if [[ -f "$tweaks_dir/l8sepbag" && ! -L "$tweaks_dir/l8sepbag" ]] \
        && codesign -v "$tweaks_dir/l8sepbag" >/dev/null 2>&1 \
        && lipo -archs "$tweaks_dir/l8sepbag" >/dev/null 2>&1; then
        items+=("$tweaks_dir/l8sepbag:$JBROOT/usr/bin/l8sepbag:0755:macho")
    fi
    (( ${#items} > 0 )) || return 0

    say "staged TweakInject and Data helper sync"
    local synced=0 updated=0 tweak_pending=0 item src dst mode kind want_sym want_sha dev_meta rb_dir rb_file got_sha archs cs_info
    rb_dir=$(mktemp -d "${TMPDIR:-/tmp}/liter8-fin-tweaks.XXXXXX")
    for item in "${items[@]}"; do
        src=${item%%:*}; rest=${item#*:}
        dst=${rest%%:*}; rest=${rest#*:}
        mode=${rest%%:*}; kind=${rest#*:}
        want_sym="-rw-r--r--"
        [[ "$mode" == "0755" ]] && want_sym="-rwxr-xr-x"

        if [[ "$kind" == "plist" ]]; then
            plutil -lint "$src" >/dev/null || { rm -rf "$rb_dir"; die "invalid staged plist: $src"; }
        else
            codesign -v "$src" >/dev/null 2>&1 || { rm -rf "$rb_dir"; die "invalid staged signature: $src"; }
            cs_info=$(codesign -dv "$src" 2>&1 || true)
            [[ "$cs_info" == *"flags=0x2(adhoc)"* ]] || { rm -rf "$rb_dir"; die "not ad-hoc signed: $src"; }
            if archs=$(lipo -archs "$src" 2>/dev/null); then
                case " $archs " in *" arm64 "*) ;; *) rm -rf "$rb_dir"; die "$src missing arm64 ($archs)" ;; esac
                case " $archs " in *" arm64e "*) ;; *) rm -rf "$rb_dir"; die "$src missing arm64e ($archs)" ;; esac
            fi
        fi
        want_sha=$(shasum -a 256 "$src" | awk '{print $1}')

        dev_meta=$(sh_dev "$RPATH
            P='$dst'
            if [ -L \"\$P\" ]; then echo SYMLINK; exit 0; fi
            if [ ! -f \"\$P\" ]; then echo ABSENT; exit 0; fi
            set -- \$(ls -ln \"\$P\")
            [ \"\${1%[.+@]}\" = '$want_sym' ] && [ \"\$3\" = 0 ] && echo OK || echo META:\${1:-?}:uid=\${3:-?}" < /dev/null 2>/dev/null | tr -d '\r') || dev_meta="ERR"
        rb_file="$rb_dir/${dst:t}"
        got_sha=""
        if [[ "$dev_meta" == "OK" ]]; then
            if sh_dev "$RPATH; cat '$dst'" < /dev/null > "$rb_file" 2>/dev/null; then
                got_sha=$(shasum -a 256 "$rb_file" | awk '{print $1}')
            fi
        fi

        if [[ "$dev_meta" == "OK" && "$got_sha" == "$want_sha" ]]; then
            synced=$((synced + 1))
            continue
        fi

        if (( CHECK_ONLY )); then
            skip "PENDING: $dst differs from host staged $src (${dev_meta}:${got_sha:-none})"
            tweak_pending=1
            FINALIZE_INCOMPLETE=1
        else
            sh_dev "$RPATH
                D='${dst:h}'
                P='$dst'
                if [ -L '$JBROOT' ] || [ -L '$JBROOT/usr' ] || [ -L '$JBROOT/usr/lib' ] || [ -L \"\$D\" ]; then echo 'symlink parent' >&2; exit 1; fi
                mkdir -p \"\$D\" &&
                if [ -L \"\$P\" ] || [ -d \"\$P\" ]; then echo 'unsafe destination path' >&2; exit 1; fi
                rm -f '$dst.new' && tee '$dst.new' >/dev/null &&
                chown 0:0 '$dst.new' && chmod $mode '$dst.new' &&
                mv -f '$dst.new' '$dst'" < "$src" || { rm -rf "$rb_dir"; die "could not install $dst"; }
            sh_dev "$RPATH; cat '$dst'" < /dev/null > "$rb_file" || { rm -rf "$rb_dir"; die "could not read back $dst"; }
            got_sha=$(shasum -a 256 "$rb_file" | awk '{print $1}')
            [[ "$got_sha" == "$want_sha" ]] || { rm -rf "$rb_dir"; die "readback SHA-256 mismatch for $dst"; }
            if [[ "$kind" == "macho" ]]; then
                codesign -v "$rb_file" >/dev/null 2>&1 || { rm -rf "$rb_dir"; die "readback signature invalid for $dst"; }
            fi
            updated=$((updated + 1))
            ok "updated $dst ($want_sha)"
        fi
    done
    rm -rf "$rb_dir"
    if (( ! CHECK_ONLY && updated > 0 )) && [[ "$JB_MODE" == roothide && -n "${TS_SCRIPT:-}" ]]; then
        sh_dev "$RPATH; [ -x '$TS_SCRIPT' ] && '$TS_SCRIPT'" < /dev/null >/dev/null 2>&1 || true
    fi
    if (( synced > 0 && updated == 0 && ! tweak_pending )); then
        ok "all $synced host-staged Data tweaks/helpers match device SHA-256"
    fi
}

if [[ "$JB_MODE" == roothide ]]; then
    discover_roothide_jbroot
    ok "RootHide jailbreak root discovered: $JBROOT_NAME"
    sh_dev "[ ! -e /var/jb ] && [ ! -L /var/jb ] && [ ! -e /private/var/jb ] && [ ! -L /private/var/jb ]" < /dev/null \
        || die "mixed-mode conflict: /var/jb exists in roothide mode"
fi

sh_dev "$RPATH; [ -x '$JBROOT/bin/sh' ] && [ -x '$JBROOT/usr/bin/zsh' ]" \
    || die "bootstrap shells are missing under $JBROOT"
ok "bootstrap shells present"

# dash half-install guard: procursus links usr/bin/sh to dash. When dash is
# missing, usr/bin/sh dangles and every #!/usr/bin/sh script fails with ENOENT,
# including procursus's own maintainer scripts. This is a hard failure, not a
# warning. --repair-shell is the only path that mutates, and it is opt-in
# because the reinstall runs dash.postinst, which rewrites /bin/sh and
# /usr/bin/sh. See docs/research/ROUND11_DASH_XRASH_SHSHD.md.
DASH_HINT='apt-get install --reinstall -y dash'
sh_probe=$(sh_dev "$RPATH
    SH='$JBROOT/usr/bin/sh'
    if [ -L \"\$SH\" ] && [ ! -e \"\$SH\" ]; then
        echo DANGLING
    elif [ -e \"\$SH\" ]; then
        if \"\$SH\" -c true >/dev/null 2>&1; then echo OK; else echo EXEC_FAIL; fi
    else
        echo ABSENT
    fi" < /dev/null 2>/dev/null | tr -d '\r') || sh_probe="ERR"
if (( REPAIR_SHELL )) && [[ "$sh_probe" == DANGLING || "$sh_probe" == EXEC_FAIL ]]; then
    if (( CHECK_ONLY )); then
        skip "PENDING: --repair-shell is not run in --check mode ($JBROOT/usr/bin/sh: $sh_probe)"
    else
        say "dash repair (--repair-shell)"
        # A plain reinstall cannot work while sh is broken: apt first configures
        # any half-installed package, every maintainer script and dpkg hook runs
        # through sh, and dpkg aborts (hook exit 32512) before dash is unpacked.
        # Measured on iPhone11,6 24B156 RootHide. So: download the package
        # without running dpkg, place only its usr/bin/dash so sh works again,
        # finish the pending configures, then reinstall so dpkg owns the file.
        dash_boot=$(sh_dev "$RPATH
            apt-get install --reinstall -y --download-only dash >/dev/null 2>&1 || { echo DOWNLOAD_FAIL; exit 0; }
            ver=\$(dpkg-query -W -f='\${Version}' dash 2>/dev/null) || { echo NOT_INSTALLED; exit 0; }
            deb=''; n=0
            for d in '$JBROOT/var/cache/apt/archives'/dash_*.deb; do
                [ -f \"\$d\" ] || continue
                [ \"\$(dpkg-deb -f \"\$d\" Package 2>/dev/null)\" = dash ] || continue
                [ \"\$(dpkg-deb -f \"\$d\" Version 2>/dev/null)\" = \"\$ver\" ] || continue
                deb=\$d; n=\$((n + 1))
            done
            [ \"\$n\" -eq 1 ] || { echo \"DEB_COUNT:\$n\"; exit 0; }
            mkdir -p '$JBROOT/var/tmp' && tmp=\$(mktemp -d '$JBROOT/var/tmp/liter8-dash.XXXXXX') || { echo MKTEMP_FAIL; exit 0; }
            if dpkg-deb -x \"\$deb\" \"\$tmp/x\" && [ -f \"\$tmp/x/usr/bin/dash\" ] && [ ! -L \"\$tmp/x/usr/bin/dash\" ] \\
                && cp \"\$tmp/x/usr/bin/dash\" '$JBROOT/usr/bin/.dash.liter8' \\
                && chown 0:0 '$JBROOT/usr/bin/.dash.liter8' && chmod 0755 '$JBROOT/usr/bin/.dash.liter8' \\
                && mv -f '$JBROOT/usr/bin/.dash.liter8' '$JBROOT/usr/bin/dash' \\
                && '$JBROOT/usr/bin/dash' -c true; then
                rm -rf \"\$tmp\"; echo BOOTSTRAPPED
            else
                rm -rf \"\$tmp\"; rm -f '$JBROOT/usr/bin/.dash.liter8'; echo EXTRACT_FAIL
            fi" < /dev/null 2>/dev/null | tr -d '\r') || dash_boot="PROBE_ERR"
        [[ "$dash_boot" == BOOTSTRAPPED ]] \
            || die "could not restore usr/bin/dash from the dash package: $dash_boot"
        ok "usr/bin/dash restored from the cached dash package"
        sh_dev "$RPATH; dpkg --configure -a" < /dev/null \
            || die "dpkg --configure -a failed after restoring dash"
        sh_dev "$RPATH; apt-get install --reinstall -y dash" < /dev/null \
            || die "$DASH_HINT failed"
        # Verify the package, not only the exit status: dpkg -V must be silent,
        # both shell entries must execute, and they must reach one target.
        repair_probe=$(sh_dev "$RPATH
            out=\$(dpkg -V dash 2>&1) || true
            [ -z \"\$out\" ] || { echo \"DPKG_VERIFY:\$out\"; exit 0; }
            '$JBROOT/usr/bin/sh' -c true >/dev/null 2>&1 || { echo USR_SH_EXEC_FAIL; exit 0; }
            '$JBROOT/bin/sh' -c true >/dev/null 2>&1 || { echo BIN_SH_EXEC_FAIL; exit 0; }
            a=\$(readlink -f '$JBROOT/bin/sh' 2>/dev/null) || a=\"\"
            b=\$(readlink -f '$JBROOT/usr/bin/sh' 2>/dev/null) || b=\"\"
            if [ -z \"\$a\" ] || [ \"\$a\" != \"\$b\" ]; then echo \"SH_LINK_MISMATCH:\${a:-none}:\${b:-none}\"; exit 0; fi
            echo REPAIRED" < /dev/null 2>/dev/null | tr -d '\r') || repair_probe="PROBE_ERR"
        [[ "$repair_probe" == REPAIRED ]] \
            || die "dash reinstall did not restore the shell chain: $repair_probe"
        ok "dash reinstalled: dpkg -V clean, $JBROOT/usr/bin/sh and $JBROOT/bin/sh execute, links agree"
        sh_probe=OK
    fi
fi
case "$sh_probe" in
    OK)
        ok "$JBROOT/usr/bin/sh resolves and executes"
        ;;
    ABSENT)
        skip "$JBROOT/usr/bin/sh is absent; dash/sh integrity check skipped"
        ;;
    DANGLING)
        if (( CHECK_ONLY )); then
            skip "PENDING: $JBROOT/usr/bin/sh is a dangling symlink (dash missing); repair with: $DASH_HINT"
            FINALIZE_INCOMPLETE=1
        else
            die "$JBROOT/usr/bin/sh is a dangling symlink (dash missing); repair with: $DASH_HINT, or rerun with --repair-shell"
        fi
        ;;
    EXEC_FAIL)
        if (( CHECK_ONLY )); then
            skip "PENDING: $JBROOT/usr/bin/sh -c true failed (dash missing or broken); repair with: $DASH_HINT"
            FINALIZE_INCOMPLETE=1
        else
            die "$JBROOT/usr/bin/sh -c true failed (dash missing or broken); repair with: $DASH_HINT, or rerun with --repair-shell"
        fi
        ;;
    *)
        if (( CHECK_ONLY )); then
            skip "INCOMPLETE: could not verify $JBROOT/usr/bin/sh"
            FINALIZE_INCOMPLETE=1
        else
            skip "WARNING: could not verify $JBROOT/usr/bin/sh"
        fi
        ;;
esac

# Stored DDI cryptex guard. When Xcode mounts its Developer Disk Image,
# cryptexd stores it under codex.system/cryptex and re-installs it on every
# boot. On this hybrid its trust cache load fails with "device is locked"
# (0xe00002d8), cryptexd's bootstrap never completes, lockdownd blocks in
# MobileStorageCopyDevices -> cryptex_copy_list behind it, and USB device mode
# never comes up (measured on iPhone11,6 24B156 RootHide; see
# docs/research/ROUND12_CRYPTEXD_DEVICE_LOCKED.md). --check reports it;
# --clear-stale-ddi moves it aside. Never restart cryptexd here: that unmounts
# the live cryptexes and hung the device. The move takes effect on next boot.
DDI_REL=private/var/db/com.apple.security.cryptexd/codex.system/cryptex/com.apple.MobileAsset.DDI
ddi_probe=$(sh_dev "$RPATH
    # RootHide jbroot tools see the real root under /rootfs; rootless sees it
    # directly. Report which view matched, not a path, and build it host-side.
    if ls -d '/rootfs/$DDI_REL' >/dev/null 2>&1; then echo PRESENT:/rootfs
    elif ls -d '/$DDI_REL' >/dev/null 2>&1; then echo PRESENT:
    else echo ABSENT; fi" < /dev/null 2>/dev/null | tr -d '\r') || ddi_probe=ERR
case "$ddi_probe" in
    ABSENT)
        ok "no stored Xcode DDI cryptex (USB is not blocked by cryptexd)"
        ;;
    PRESENT:*)
        ddi_root=${ddi_probe#PRESENT:}
        ddi_path="$ddi_root/$DDI_REL"
        if (( CLEAR_STALE_DDI )) && (( ! CHECK_ONLY )); then
            say "stored DDI cryptex (--clear-stale-ddi)"
            # Not /private/var/tmp: it is wiped at boot, and the move only
            # takes effect on the next boot. Same volume, so mv is a rename.
            ddi_bak="$ddi_root/private/var/root/Library/Liter8/ddi-bak-$(date +%Y%m%d%H%M%S)"
            ddi_move=$(sh_dev "$RPATH
                ls -d '$ddi_bak' >/dev/null 2>&1 && { echo BACKUP_EXISTS; exit 0; }
                mkdir -p '$ddi_bak' && mv '$ddi_path' '$ddi_bak/' || { echo MOVE_FAIL; exit 0; }
                ls -d '$ddi_path' >/dev/null 2>&1 && { echo STILL_PRESENT; exit 0; }
                ls '$ddi_bak/com.apple.MobileAsset.DDI' | grep -q . || { echo BACKUP_EMPTY; exit 0; }
                sync; echo MOVED" < /dev/null 2>/dev/null | tr -d '\r') || ddi_move=PROBE_ERR
            [[ "$ddi_move" == MOVED ]] || die "could not move the stored DDI cryptex aside: $ddi_move"
            ok "moved the stored DDI cryptex to $ddi_bak; reboot to bring USB back"
        elif (( CHECK_ONLY )); then
            skip "PENDING: stored Xcode DDI cryptex at $ddi_path blocks lockdownd and USB at boot; clear with: finalize.sh --clear-stale-ddi"
            FINALIZE_INCOMPLETE=1
        else
            skip "WARNING: stored Xcode DDI cryptex at $ddi_path blocks lockdownd and USB at boot; rerun with --clear-stale-ddi"
        fi
        ;;
    *)
        skip "WARNING: could not check for a stored DDI cryptex"
        ;;
esac

bootstrap_complete() {
    if [[ "$JB_MODE" == roothide ]]; then
        sh_dev "$RPATH
            [ ! -e '$JBROOT/prep_bootstrap.sh' ] &&
            [ -s '$JBROOT/etc/pwd.db' ] &&
            [ -s '$JBROOT/etc/spwd.db' ] &&
            grep -Eq '^root:.*:(${JBROOT})?/usr/bin/zsh$' '$JBROOT/etc/master.passwd' &&
            grep -Eq '^mobile:.*:(${JBROOT})?/usr/bin/zsh$' '$JBROOT/etc/master.passwd'" \
            >/dev/null 2>&1
    else
        sh_dev "$RPATH
            [ ! -e /var/jb/prep_bootstrap.sh ] &&
            [ -s /var/jb/etc/pwd.db ] &&
            [ -s /var/jb/etc/spwd.db ] &&
            grep -q '^root:.*:/var/jb/usr/bin/zsh$' /var/jb/etc/master.passwd &&
            grep -q '^mobile:.*:/var/jb/usr/bin/zsh$' /var/jb/etc/master.passwd" \
            >/dev/null 2>&1
    fi
}

passwd_dbs_only_missing() {
    if [[ "$JB_MODE" == roothide ]]; then
        sh_dev "$RPATH
            [ ! -e '$JBROOT/prep_bootstrap.sh' ] &&
            [ ! -L '$JBROOT/etc/master.passwd' ] && [ -f '$JBROOT/etc/master.passwd' ] &&
            [ ! -L '$JBROOT/usr/sbin/pwd_mkdb' ] && [ -x '$JBROOT/usr/sbin/pwd_mkdb' ] &&
            grep -Eq '^root:.*:(${JBROOT})?/usr/bin/zsh$' '$JBROOT/etc/master.passwd' &&
            grep -Eq '^mobile:.*:(${JBROOT})?/usr/bin/zsh$' '$JBROOT/etc/master.passwd'" \
            >/dev/null 2>&1
    else
        sh_dev "$RPATH
            [ ! -e /var/jb/prep_bootstrap.sh ] &&
            [ ! -L /var/jb/etc/master.passwd ] && [ -f /var/jb/etc/master.passwd ] &&
            [ ! -L /var/jb/usr/sbin/pwd_mkdb ] && [ -x /var/jb/usr/sbin/pwd_mkdb ] &&
            grep -q '^root:.*:/var/jb/usr/bin/zsh$' /var/jb/etc/master.passwd &&
            grep -q '^mobile:.*:/var/jb/usr/bin/zsh$' /var/jb/etc/master.passwd" \
            >/dev/null 2>&1
    fi
}

say "Procursus bootstrap"
if bootstrap_complete; then
    skip "already finalized"
elif (( CHECK_ONLY )); then
    skip "PENDING: prep_bootstrap.sh has not completed"
    FINALIZE_INCOMPLETE=1
elif [[ "$JB_MODE" == roothide ]]; then
    if passwd_dbs_only_missing; then
        skip "passwd databases missing/empty; rebuilding from finalized master.passwd"
    else
    sh_dev "$RPATH; [ -f '$JBROOT/prep_bootstrap.sh' ]" \
        || die "bootstrap is incomplete but $JBROOT/prep_bootstrap.sh is absent"
    sh_dev "$RPATH
        cp '$JBROOT/prep_bootstrap.sh' '$JBROOT/prep_bootstrap.sh.liter8-backup' &&
        NO_PASSWORD_PROMPT=1 '$JBROOT/bin/sh' '$JBROOT/prep_bootstrap.sh'" \
        || die "prep_bootstrap.sh failed"
    if ! bootstrap_complete; then
        sh_dev "$RPATH
            [ ! -f '$JBROOT/prep_bootstrap.sh.liter8-backup' ] ||
            cp '$JBROOT/prep_bootstrap.sh.liter8-backup' '$JBROOT/prep_bootstrap.sh'" \
            >/dev/null 2>&1 || true
        die "bootstrap outputs failed verification; retry script was restored"
    fi
    sh_dev "$RPATH; rm -f '$JBROOT/prep_bootstrap.sh.liter8-backup'"
    # Align with vphone-cli ensureRootHideBase: replace dangling dev -> /rootfs/dev,
    # ensure rootfs -> /, enforce pwd.db/spwd.db modes and verify id root, and
    # generate missing OpenSSH host keys if /etc/ssh exists.
    sh_dev "$RPATH
        if [ -L '$JBROOT/dev' ] && [ \"\$(readlink '$JBROOT/dev')\" = '/rootfs/dev' ]; then
            rm -f '$JBROOT/dev' && ln -s /dev '$JBROOT/dev'
        elif [ ! -e '$JBROOT/dev' ] && [ ! -L '$JBROOT/dev' ]; then
            ln -s /dev '$JBROOT/dev'
        fi
        [ -e '$JBROOT/rootfs' ] || [ -L '$JBROOT/rootfs' ] || ln -s / '$JBROOT/rootfs'
        [ ! -f '$JBROOT/etc/pwd.db' ] || { chown 0:0 '$JBROOT/etc/pwd.db' && chmod 0644 '$JBROOT/etc/pwd.db'; }
        [ ! -f '$JBROOT/etc/spwd.db' ] || { chown 0:0 '$JBROOT/etc/spwd.db' && chmod 0600 '$JBROOT/etc/spwd.db'; }
        [ ! -x '$JBROOT/usr/bin/id' ] || '$JBROOT/usr/bin/id' root >/dev/null
        if [ -d '$JBROOT/etc/ssh' ] && [ -x '$JBROOT/usr/bin/ssh-keygen' ]; then
            if [ ! -e '$JBROOT/etc/ssh/ssh_host_ed25519_key' ] ||
               [ ! -e '$JBROOT/etc/ssh/ssh_host_ecdsa_key' ] ||
               [ ! -e '$JBROOT/etc/ssh/ssh_host_rsa_key' ]; then
                '$JBROOT/usr/bin/ssh-keygen' -A >/dev/null 2>&1 || true
            fi
        fi" || die "RootHide base link/account/host-key verification failed"
    ok "packages, passwd databases and root/mobile zsh shells configured"
    fi
else
    if passwd_dbs_only_missing; then
        skip "passwd databases missing/empty; rebuilding from finalized master.passwd"
    else
    sh_dev "$RPATH; [ -f /var/jb/prep_bootstrap.sh ]" \
        || die "bootstrap is incomplete but prep_bootstrap.sh is absent"

    # The script removes itself. Preserve a retry copy until its concrete
    # outputs have been checked, otherwise an internal failure could leave no
    # way to resume without extracting the entire bootstrap again.
    sh_dev "$RPATH
        cp /var/jb/prep_bootstrap.sh /var/jb/prep_bootstrap.sh.liter8-backup &&
        NO_PASSWORD_PROMPT=1 /var/jb/bin/sh /var/jb/prep_bootstrap.sh" \
        || die "prep_bootstrap.sh failed"

    if ! bootstrap_complete; then
        sh_dev "$RPATH
            [ ! -f /var/jb/prep_bootstrap.sh.liter8-backup ] ||
            cp /var/jb/prep_bootstrap.sh.liter8-backup /var/jb/prep_bootstrap.sh" \
            >/dev/null 2>&1 || true
        die "bootstrap outputs failed verification; retry script was restored"
    fi
    sh_dev "$RPATH; rm -f /var/jb/prep_bootstrap.sh.liter8-backup"
    ok "packages, passwd databases and root/mobile zsh shells configured"
    fi
fi

say "root account password"
# Procursus ships root locked ('!') in master.passwd and prep_bootstrap.sh only
# sets mobile (UID 501), so `su` / `su root` fails with "UNIX authentication
# refused" even though `sudo` works for mobile. Sync root's crypt hash from
# mobile ONLY when root is still locked, preserving any custom root password
# and never hardcoding a plaintext credential or static hash.
root_pw_probe=$(sh_dev "$RPATH
    MP='$JBROOT/etc/master.passwd'
    ETC_DIR='$JBROOT/etc'
    PWD_MKDB='$JBROOT/usr/sbin/pwd_mkdb'
    CHECK=$CHECK_ONLY
    if [ -L \"\$MP\" ] || [ ! -f \"\$MP\" ]; then
        echo 'ERROR:master-passwd-missing-or-invalid'
        exit 0
    fi
    root_cnt=\$(grep -c '^root:' \"\$MP\" 2>/dev/null || true)
    case \"\$root_cnt\" in ''|*[!0-9]*) root_cnt=0 ;; esac
    if [ \"\$root_cnt\" -ne 1 ]; then
        echo \"ERROR:root-entry-count-\$root_cnt\"
        exit 0
    fi
    root_line=\$(grep '^root:' \"\$MP\")
    root_rest=\${root_line#*:}
    root_hash=\${root_rest%%:*}
    case \"\$root_hash\" in
        ''|!*|\\**)
            ;;
        *)
            if [ -L \"\$ETC_DIR/pwd.db\" ] || [ -L \"\$ETC_DIR/spwd.db\" ] \
                || [ ! -s \"\$ETC_DIR/pwd.db\" ] || [ ! -s \"\$ETC_DIR/spwd.db\" ] \
                || [ \"\$MP\" -nt \"\$ETC_DIR/pwd.db\" ] || [ \"\$MP\" -nt \"\$ETC_DIR/spwd.db\" ]; then
                if [ \"\$CHECK\" -eq 1 ]; then
                    echo 'PENDING:db-stale-or-missing'
                    exit 0
                fi
                if [ -L \"\$PWD_MKDB\" ] || [ ! -x \"\$PWD_MKDB\" ]; then
                    echo 'ERROR:pwd-mkdb-missing'
                    exit 0
                fi
                if ! \"\$PWD_MKDB\" -p -d \"\$ETC_DIR\" \"\$MP\" >/dev/null 2>&1; then
                    echo 'ERROR:pwd-mkdb-failed'
                    exit 0
                fi
                if [ -L \"\$ETC_DIR/pwd.db\" ] || [ -L \"\$ETC_DIR/spwd.db\" ] \
                    || [ ! -s \"\$ETC_DIR/pwd.db\" ] || [ ! -s \"\$ETC_DIR/spwd.db\" ]; then
                    echo 'ERROR:post-verify-db-failed'
                    exit 0
                fi
                echo 'REBUILT-DB'
                exit 0
            fi
            echo 'OK:already-unlocked'
            exit 0
            ;;
    esac
    if [ \"\$CHECK\" -eq 1 ]; then
        echo 'PENDING:root-locked'
        exit 0
    fi
    mob_cnt=\$(grep -c '^mobile:' \"\$MP\" 2>/dev/null || true)
    case \"\$mob_cnt\" in ''|*[!0-9]*) mob_cnt=0 ;; esac
    if [ \"\$mob_cnt\" -ne 1 ]; then
        echo \"ERROR:mobile-entry-count-\$mob_cnt\"
        exit 0
    fi
    mob_line=\$(grep '^mobile:' \"\$MP\")
    mob_rest=\${mob_line#*:}
    mob_hash=\${mob_rest%%:*}
    case \"\$mob_hash\" in
        ''|!*|\\**|*:*|*' '*|*'	'*)
            echo 'ERROR:mobile-hash-unavailable'
            exit 0
            ;;
    esac
    if [ \"\${#mob_hash}\" -lt 13 ]; then
        echo 'ERROR:mobile-hash-too-short'
        exit 0
    fi
    if [ -L \"\$PWD_MKDB\" ] || [ ! -x \"\$PWD_MKDB\" ]; then
        echo 'ERROR:pwd-mkdb-missing'
        exit 0
    fi
    TMP=\"\$ETC_DIR/.master.passwd.liter8.\$\$\"
    BAK=\"\$ETC_DIR/.master.passwd.liter8-bak.\$\$\"
    trap 'rm -f \"\$TMP\" \"\$BAK\"' EXIT HUP INT TERM
    umask 077
    cp -p \"\$MP\" \"\$BAK\" || { echo 'ERROR:backup-failed'; exit 0; }
    orig_lines=\$(grep -c '' \"\$MP\" 2>/dev/null || true)
    case \"\$orig_lines\" in ''|*[!0-9]*) orig_lines=0 ;; esac
    {
        while IFS= read -r line || [ -n \"\$line\" ]; do
            case \"\$line\" in
                root:*)
                    r_rest=\${line#*:}
                    r_tail=\${r_rest#*:}
                    printf 'root:%s:%s\\n' \"\$mob_hash\" \"\$r_tail\"
                    ;;
                *)
                    printf '%s\\n' \"\$line\"
                    ;;
            esac
        done < \"\$MP\"
    } > \"\$TMP\" || { echo 'ERROR:rewrite-failed'; exit 0; }
    new_lines=\$(grep -c '' \"\$TMP\" 2>/dev/null || true)
    case \"\$new_lines\" in ''|*[!0-9]*) new_lines=0 ;; esac
    if [ \"\$new_lines\" -ne \"\$orig_lines\" ]; then
        echo 'ERROR:line-count-mismatch'
        exit 0
    fi
    chown 0:0 \"\$TMP\" && chmod 600 \"\$TMP\" || { echo 'ERROR:perms-failed'; exit 0; }
    mv -f \"\$TMP\" \"\$MP\" || { echo 'ERROR:replace-failed'; exit 0; }
    if ! \"\$PWD_MKDB\" -p -d \"\$ETC_DIR\" \"\$MP\" >/dev/null 2>&1; then
        cp -p \"\$BAK\" \"\$MP\" >/dev/null 2>&1 || true
        chown 0:0 \"\$MP\" >/dev/null 2>&1 || true
        chmod 600 \"\$MP\" >/dev/null 2>&1 || true
        echo 'ERROR:pwd-mkdb-failed'
        exit 0
    fi
    post_cnt=\$(grep -c '^root:' \"\$MP\" 2>/dev/null || true)
    case \"\$post_cnt\" in ''|*[!0-9]*) post_cnt=0 ;; esac
    post_line=\$(grep '^root:' \"\$MP\" 2>/dev/null || true)
    post_rest=\${post_line#*:}
    post_hash=\${post_rest%%:*}
    case \"\$post_hash\" in
        ''|!*|\\**)
            echo 'ERROR:post-verify-locked'
            exit 0
            ;;
    esac
    if [ \"\$post_cnt\" -ne 1 ] || [ ! -s \"\$ETC_DIR/pwd.db\" ] || [ ! -s \"\$ETC_DIR/spwd.db\" ]; then
        echo 'ERROR:post-verify-db-failed'
        exit 0
    fi
    echo 'SYNCED'" < /dev/null 2>/dev/null | tr -d '\r') || true

case "$root_pw_probe" in
    OK:already-unlocked)
        skip "root already unlocked in $JBROOT/etc/master.passwd"
        ;;
    PENDING:db-stale-or-missing)
        skip "PENDING: $JBROOT/etc/pwd.db or spwd.db missing, empty, or older than master.passwd (su root will fail)"
        FINALIZE_INCOMPLETE=1
        ;;
    REBUILT-DB)
        ok "rebuilt stale or missing pwd.db/spwd.db (existing unlocked root hash preserved)"
        ;;
    PENDING:root-locked)
        skip "PENDING: root password is locked in $JBROOT/etc/master.passwd (su root will fail)"
        FINALIZE_INCOMPLETE=1
        ;;
    SYNCED)
        ok "synced locked root password hash from mobile and rebuilt pwd.db/spwd.db"
        ;;
    ERROR:*)
        if (( CHECK_ONLY )); then
            skip "INCOMPLETE: root password check failed (${root_pw_probe#ERROR:})"
            FINALIZE_INCOMPLETE=1
        else
            die "root password sync failed (${root_pw_probe#ERROR:})"
        fi
        ;;
    *)
        if (( CHECK_ONLY )); then
            skip "INCOMPLETE: could not verify root password state on device"
            FINALIZE_INCOMPLETE=1
        else
            die "could not verify or sync root password state on device"
        fi
        ;;
esac

say "root shell profile"
if (( CHECK_ONLY )); then
    if LITER8_JB_MODE="$JB_MODE" ./setup_shell.sh --check; then
        ok "shell profile complete"
    else
        FINALIZE_INCOMPLETE=1
    fi
else
    LITER8_JB_MODE="$JB_MODE" ./setup_shell.sh
    ok "shell profile installed and parsed"
fi

# ElleKit, installed as its own package on a booted device. This is what brings
# the hooking library, the six substrate compatibility names and, most
# importantly, the dpkg record: without a package declaring it, a tweak whose
# control says Depends: mobilesubstrate cannot be configured, and PreferenceLoader
# and most repo tweaks say exactly that.
#
# It is upstream's deb, unmodified and hash-pinned by fetch_payloads.sh, so
# ElleKit stays ElleKit's in dpkg: its control, its maintainer, its version.
#
# It cannot happen during provisioning. dpkg needs a booted bootstrap, and the
# compatibility names have to be symlinks, which the deb creates and the ramdisk
# has no known ln for. Provisioning installs only the injector and the two
# tweaks, which is enough for injection to work before this step ever runs.
#
# It overwrites the injector and safe-mode payload provisioning installed, with
# upstream's own unsigned copies. Measured: those load and run perfectly well, so
# the overwrite is harmless.
if [[ "$JB_MODE" == roothide ]]; then
    say "RootHide packages, Sileo overlay, and dpkg hooks"
    . ./ellekit-roothide.pin

    KRW_SHA="2e0054419a379ba3ca8d42f5769cbdcd1b85e5e753a73cf1204039472e0388b4"
    SILEO_SHA="ba1e5c2f07e58aadba1acfcff946472de74eb8a7d34fcc79f54101e6c22ff636"

    rh_locate_deb() {
        local candidate
        for candidate in "payload-roothide/$1" "payload-roothide/tweaks/$1"; do
            if [[ -f "$candidate" ]]; then
                print -r -- "$candidate"
                return 0
            fi
        done
        return 1
    }

    rh_pkg_status() {
        sh_dev "$RPATH; dpkg-query -W -f='\${Status}\n' ${(q)1} 2>/dev/null" < /dev/null | tr -d '\r'
    }

    rh_pkg_installed() {
        local st
        st=$(rh_pkg_status "$1")
        [[ "$st" == "install ok installed" || "$st" == "hold ok installed" ]]
    }

    rh_pkg_version() {
        sh_dev "$RPATH; dpkg-query -W -f='\${Version}\n' ${(q)1} 2>/dev/null" < /dev/null | tr -d '\r'
    }

    rh_stage_deb() {
        local local_deb="$1" want_sha="$2" remote_deb="$3"
        local got_sha rb_dir landed_sha
        [[ -f "$local_deb" ]] || die "missing $local_deb"
        got_sha=$(shasum -a 256 "$local_deb" | awk '{print $1}')
        [[ "$got_sha" == "$want_sha" ]] \
            || die "$local_deb does not match pinned SHA-256 ($want_sha); got $got_sha"
        sh_dev "$RPATH; rm -f ${(q)remote_deb}" < /dev/null >/dev/null \
            || die "could not clear $remote_deb on device"
        sh_dev "$RPATH; tee ${(q)remote_deb} >/dev/null" < "$local_deb" \
            || die "could not upload $local_deb to device"
        rb_dir=$(mktemp -d "${TMPDIR:-/tmp}/liter8-rh-deb.XXXXXX")
        if ! sh_dev "$RPATH; cat ${(q)remote_deb}" < /dev/null > "$rb_dir/${local_deb:t}"; then
            rm -rf "$rb_dir"
            die "could not read back $remote_deb from device"
        fi
        landed_sha=$(shasum -a 256 "$rb_dir/${local_deb:t}" | awk '{print $1}')
        if [[ "$landed_sha" != "$want_sha" ]] || ! cmp -s "$local_deb" "$rb_dir/${local_deb:t}"; then
            rm -rf "$rb_dir"
            die "device copy of ${local_deb:t} failed SHA-256 readback check (${landed_sha:-empty})"
        fi
        rm -rf "$rb_dir"
    }

    rh_hook_installed() {
        local script_dev="$1" cfg_dev="$2" script_sha="$3" cfg_sha="$4" got
        got=$(sh_dev "$RPATH
            [ -f '$script_dev' ] && [ ! -L '$script_dev' ] && [ -f '$cfg_dev' ] && [ ! -L '$cfg_dev' ] || exit 1
            set -- \$(ls -ln '$script_dev'); [ \"\${1%[.+@]}\" = -rwxr-xr-x ] && [ \"\$3\" = 0 ] || exit 1
            set -- \$(ls -ln '$cfg_dev'); [ \"\${1%[.+@]}\" = -rw-r--r-- ] && [ \"\$3\" = 0 ] || exit 1
            sha256sum '$script_dev' '$cfg_dev'" < /dev/null 2>/dev/null) || return 1
        [[ "$got" == *"$script_sha"* && "$got" == *"$cfg_sha"* ]]
    }

    rh_install_hook() {
        local src_script="$1" cfg_text="$2" script_dev="$3" cfg_dev="$4"
        local script_sha cfg_sha
        script_sha=$(shasum -a 256 "$src_script" | awk '{print $1}')
        cfg_sha=$(printf '%s' "$cfg_text" | shasum -a 256 | awk '{print $1}')
        sh_dev "$RPATH
            if [ -L '${script_dev:h}' ]; then echo 'symlink parent' >&2; exit 1; fi
            mkdir -p '${script_dev:h}' && rm -f '${script_dev}.new' &&
            tee '${script_dev}.new' >/dev/null && chown 0:0 '${script_dev}.new' && chmod 0755 '${script_dev}.new' &&
            mv -f '${script_dev}.new' '$script_dev'" < "$src_script" \
            || die "could not install $script_dev"
        printf '%s' "$cfg_text" | sh_dev "$RPATH
            if [ -L '${cfg_dev:h}' ]; then echo 'symlink parent' >&2; exit 1; fi
            mkdir -p '${cfg_dev:h}' && rm -f '${cfg_dev}.new' &&
            tee '${cfg_dev}.new' >/dev/null && chown 0:0 '${cfg_dev}.new' && chmod 0644 '${cfg_dev}.new' &&
            mv -f '${cfg_dev}.new' '$cfg_dev'" \
            || die "could not install $cfg_dev"
        rh_hook_installed "$script_dev" "$cfg_dev" "$script_sha" "$cfg_sha" \
            || die "installed hook failed verification: $script_dev"
    }

    rh_check_sileo_rpath() {
        local bin_path="$1" rpaths
        rpaths=$(otool -l "$bin_path" 2>/dev/null | awk '
            $1 == "cmd" && $2 == "LC_RPATH" { in_rpath = 1; next }
            in_rpath && $1 == "path" {
                sub(/^[[:space:]]*path[[:space:]]+/, "")
                sub(/[[:space:]]*\(offset [0-9]+\)[[:space:]]*$/, "")
                print
                in_rpath = 0
                next
            }
            in_rpath && $1 == "cmd" { in_rpath = 0 }
        ') || return 1
        print -r -- "$rpaths" | grep -qx '@loader_path/.jbroot/usr/local/lib' || return 1
        ! print -r -- "$rpaths" | grep -q '/var/jb' || return 1
        return 0
    }

    # Upstream Sileo-roothide links @rpath/liblzma.5.dylib and only carries the
    # @loader_path/.jbroot/usr/lib RootHide rpath. The bootstrap ships liblzma in
    # usr/lib, but liblzma5 5.4.4-1 from the roothide repo moves it to
    # usr/local/lib, after which a Sileo updated from its own repo (which drops our
    # host-patched rpath) aborts at launch. Measured on iPhone11,6 24B156 RootHide,
    # 2026-12-23. A relative usr/lib link to the package's file fixes it; it is only
    # created when usr/lib has no entry at all, so a real file is never replaced.
    rh_lzma_compat_state() {
        sh_dev "$RPATH
            L='$JBROOT/usr/lib/liblzma.5.dylib'
            if [ -e \"\$L\" ]; then echo OK
            elif [ -L \"\$L\" ]; then echo DANGLING
            elif [ -f '$JBROOT/usr/local/lib/liblzma.5.dylib' ]; then echo MISSING
            else echo NO_LZMA; fi" < /dev/null 2>/dev/null | tr -d '\r'
    }

    rh_ensure_lzma_compat() {
        local state
        state=$(rh_lzma_compat_state)
        case "$state" in
            OK) skip "$JBROOT/usr/lib/liblzma.5.dylib already resolves" ;;
            NO_LZMA) skip "liblzma5 is not installed; no usr/lib compat link needed" ;;
            MISSING)
                sh_dev "$RPATH; ln -s ../local/lib/liblzma.5.dylib '$JBROOT/usr/lib/liblzma.5.dylib'" < /dev/null >/dev/null \
                    || die "could not link $JBROOT/usr/lib/liblzma.5.dylib"
                [[ "$(rh_lzma_compat_state)" == OK ]] \
                    || die "$JBROOT/usr/lib/liblzma.5.dylib does not resolve after linking"
                ok "linked $JBROOT/usr/lib/liblzma.5.dylib -> ../local/lib/liblzma.5.dylib for Sileo"
                ;;
            *) die "$JBROOT/usr/lib/liblzma.5.dylib is a dangling link or could not be checked ($state)" ;;
        esac
    }

    rh_overlay_sileo() {
        local sileo_src="payload-roothide/Sileo.app" sileo_tar ents bin_check
        [[ -d "$sileo_src" && ! -L "$sileo_src" ]] \
            || die "$sileo_src is missing; run ./fetch_payloads.sh --jb-mode roothide"
        [[ -f "$sileo_src/Sileo" && -f "$sileo_src/giveMeRoot" ]] \
            || die "$sileo_src is incomplete (missing Sileo or giveMeRoot)"
        rh_check_sileo_rpath "$sileo_src/Sileo" \
            || die "$sileo_src/Sileo lacks @loader_path/.jbroot/usr/local/lib or retains /var/jb LC_RPATH; re-run ./fetch_payloads.sh --jb-mode roothide"
        for bin_check in "$sileo_src/Sileo" "$sileo_src/giveMeRoot"; do
            codesign -v "$bin_check" >/dev/null 2>&1 \
                || die "$bin_check has an invalid signature"
            codesign -dv "$bin_check" 2>&1 | grep -q 'flags=0x2(adhoc)' \
                || die "$bin_check is not ad-hoc signed"
            if [[ -n "$LDID_HOST" ]]; then
                ents=$("$LDID_HOST" -e "$bin_check" 2>/dev/null || true)
                ! print -r -- "$ents" | grep -q 'get-task-allow' \
                    || die "$bin_check unexpectedly contains get-task-allow; re-run fetch_payloads.sh --jb-mode roothide"
            fi
        done
        sileo_tar=$(mktemp "${TMPDIR:-/tmp}/liter8-rh-sileo.XXXXXX.tar")
        build_roothide_app_tar "$sileo_tar" "payload-roothide" "Sileo.app" 80 admin giveMeRoot \
            || { rm -f "$sileo_tar"; die "failed to archive sanitized Sileo.app"; }
        sh_dev "$RPATH
            if [ -e /Applications/Sileo.app ] || [ -L /Applications/Sileo.app ]; then
                echo '/Applications/Sileo.app exists on System in roothide mode' >&2
                exit 1
            fi
            if [ -L '$JBROOT/Applications' ]; then echo 'symlink Applications dir' >&2; exit 1; fi
            mkdir -p '$JBROOT/Applications' &&
            rm -rf '$JBROOT/Applications/.sileo-stage' &&
            mkdir -p '$JBROOT/Applications/.sileo-stage'" < /dev/null \
            || { rm -f "$sileo_tar"; die "could not prepare $JBROOT/Applications staging dir"; }
        sh_dev "$RPATH; umask 022; cd '$JBROOT/Applications/.sileo-stage' && tar xf - --numeric-owner" < "$sileo_tar" \
            || { rm -f "$sileo_tar"; die "failed to extract sanitized Sileo.app into $JBROOT/Applications"; }
        rm -f "$sileo_tar"
        sh_dev "$RPATH
            S='$JBROOT/Applications/.sileo-stage/Sileo.app'
            B='$JBROOT/Applications/Sileo.app'
            [ -d \"\$S\" ] && [ ! -L \"\$S\" ] || exit 1
            chown 0:0 \"\$S/giveMeRoot\" && chmod 4755 \"\$S/giveMeRoot\" && [ -u \"\$S/giveMeRoot\" ] || exit 1
            [ -L \"\$S/.jbroot\" ] || exit 1
            rm -rf '$JBROOT/Applications/.Sileo.app.prev'
            if [ -e \"\$B\" ] || [ -L \"\$B\" ]; then
                mv -f \"\$B\" '$JBROOT/Applications/.Sileo.app.prev' || exit 1
            fi
            mv -f \"\$S\" \"\$B\" || exit 1
            rm -rf '$JBROOT/Applications/.Sileo.app.prev' '$JBROOT/Applications/.sileo-stage'
            rm -f '$JBROOT/.installed_usbl8r' && touch '$JBROOT/.installed_usbl8r' && chmod 0644 '$JBROOT/.installed_usbl8r'" < /dev/null \
            || die "could not activate sanitized Sileo.app under $JBROOT/Applications"
    }

    rh_verify_sileo_app() {
        local rb_dir sileo_rb gmr_rb ents hold_out sileo_meta jb_target
        sileo_meta=$(sh_dev "$RPATH
            [ ! -e /Applications/Sileo.app ] && [ ! -L /Applications/Sileo.app ] || { echo SYS_SILEO; exit 0; }
            B='$JBROOT/Applications/Sileo.app'
            [ -d \"\$B\" ] && [ ! -L \"\$B\" ] || { echo NO_DIR; exit 0; }
            [ -f \"\$B/Sileo\" ] && [ ! -L \"\$B/Sileo\" ] || { echo NO_BIN; exit 0; }
            [ -f \"\$B/giveMeRoot\" ] && [ ! -L \"\$B/giveMeRoot\" ] || { echo NO_GMR; exit 0; }
            set -- \$(ls -ln \"\$B/giveMeRoot\")
            [ \"\${1%[.+@]}\" = -rwsr-xr-x ] && [ \"\$3\" = 0 ] || { echo GMR_PERM; exit 0; }
            [ -L \"\$B/.jbroot\" ] && [ -e \"\$B/.jbroot\" ] || { echo NO_JBLINK; exit 0; }
            echo \"JBTARGET:\$(readlink \"\$B/.jbroot\")\"
            echo SILEO_META_OK" < /dev/null 2>/dev/null | tr -d '\r') || return 1
        [[ "$sileo_meta" == *SILEO_META_OK* ]] || return 1
        jb_target=$(print -r -- "$sileo_meta" | sed -n 's/^JBTARGET://p' | sed -n '1p')
        [[ "$jb_target" == "../../.jbroot" ]] || return 1
        hold_out=$(sh_dev "$RPATH; apt-mark showhold org.coolstar.sileo 2>/dev/null" < /dev/null | tr -d '\r') || return 1
        print -r -- "$hold_out" | grep -qx 'org.coolstar.sileo' || return 1

        rb_dir=$(mktemp -d "${TMPDIR:-/tmp}/liter8-rh-sileo-rb.XXXXXX")
        sileo_rb="$rb_dir/Sileo"
        gmr_rb="$rb_dir/giveMeRoot"
        if ! sh_dev "$RPATH; cat '$JBROOT/Applications/Sileo.app/Sileo'" < /dev/null > "$sileo_rb" \
            || ! sh_dev "$RPATH; cat '$JBROOT/Applications/Sileo.app/giveMeRoot'" < /dev/null > "$gmr_rb"; then
            rm -rf "$rb_dir"
            return 1
        fi
        if [[ -f "payload-roothide/Sileo.app/Sileo" ]]; then
            if ! cmp -s "payload-roothide/Sileo.app/Sileo" "$sileo_rb" \
                || ! codesign -v "payload-roothide/Sileo.app" >/dev/null 2>&1; then
                rm -rf "$rb_dir"
                return 1
            fi
        fi
        if ! codesign -v "$gmr_rb" >/dev/null 2>&1; then
            rm -rf "$rb_dir"
            return 1
        fi
        if ! rh_check_sileo_rpath "$sileo_rb"; then
            rm -rf "$rb_dir"
            return 1
        fi
        for rb in "$sileo_rb" "$gmr_rb"; do
            if ! codesign -dv "$rb" 2>&1 | grep -q 'flags=0x2(adhoc)'; then
                rm -rf "$rb_dir"
                return 1
            fi
            if [[ -n "$LDID_HOST" ]]; then
                ents=$("$LDID_HOST" -e "$rb" 2>/dev/null || true)
                if print -r -- "$ents" | grep -q 'get-task-allow'; then
                    rm -rf "$rb_dir"
                    return 1
                fi
            fi
        done
        rm -rf "$rb_dir"
        return 0
    }

    if want_irisin; then
        [[ -f ./irisin.pin ]] || die "irisin.pin is missing beside finalize.sh"
        . ./irisin.pin
    fi

    rh_locate_irisin_deb() {
        rh_locate_deb "$IRISIN_DEB" || rh_locate_deb "irisin.deb"
    }

    rh_check_irisin_rpath() {
        local bin_path="$1" rpaths
        rpaths=$(otool -l "$bin_path" 2>/dev/null | awk '
            $1 == "cmd" && $2 == "LC_RPATH" { in_rpath = 1; next }
            in_rpath && $1 == "path" {
                sub(/^[[:space:]]*path[[:space:]]+/, "")
                sub(/[[:space:]]*\(offset [0-9]+\)[[:space:]]*$/, "")
                print
                in_rpath = 0
                next
            }
            in_rpath && $1 == "cmd" { in_rpath = 0 }
        ') || return 1
        print -r -- "$rpaths" | grep -qx '@loader_path/.jbroot/usr/lib' || return 1
        ! print -r -- "$rpaths" | grep -q '/var/jb' || return 1
        return 0
    }

    rh_overlay_irisin() {
        local irisin_src="payload-roothide/$IRISIN_APP" irisin_tar ents
        [[ -d "$irisin_src" && ! -L "$irisin_src" ]] \
            || die "$irisin_src is missing; run ./fetch_payloads.sh"
        [[ -f "$irisin_src/$IRISIN_BIN" && ! -L "$irisin_src/$IRISIN_BIN" ]] \
            || die "$irisin_src/$IRISIN_BIN is missing"
        rh_check_irisin_rpath "$irisin_src/$IRISIN_BIN" \
            || die "$irisin_src/$IRISIN_BIN lacks @loader_path/.jbroot/usr/lib or retains /var/jb LC_RPATH; re-run ./fetch_payloads.sh"
        codesign -v "$irisin_src/$IRISIN_BIN" >/dev/null 2>&1 \
            || die "$irisin_src/$IRISIN_BIN has an invalid signature"
        codesign -dv "$irisin_src/$IRISIN_BIN" 2>&1 | grep -q 'flags=0x2(adhoc)' \
            || die "$irisin_src/$IRISIN_BIN is not ad-hoc signed"
        if [[ -n "$LDID_HOST" ]]; then
            ents=$("$LDID_HOST" -e "$irisin_src/$IRISIN_BIN" 2>/dev/null || true)
            ! print -r -- "$ents" | grep -q 'get-task-allow' \
                || die "$irisin_src/$IRISIN_BIN unexpectedly contains get-task-allow; re-run fetch_payloads.sh"
        fi
        irisin_tar=$(mktemp "${TMPDIR:-/tmp}/liter8-rh-irisin.XXXXXX.tar")
        build_roothide_app_tar "$irisin_tar" "payload-roothide" "$IRISIN_APP" 0 wheel "" \
            || { rm -f "$irisin_tar"; die "failed to archive sanitized $IRISIN_APP"; }
        sh_dev "$RPATH
            if [ -e '/Applications/$IRISIN_APP' ] || [ -L '/Applications/$IRISIN_APP' ]; then
                echo '/Applications/$IRISIN_APP exists on System in roothide mode' >&2
                exit 1
            fi
            if [ -L '$JBROOT/Applications' ]; then echo 'symlink Applications dir' >&2; exit 1; fi
            mkdir -p '$JBROOT/Applications' &&
            rm -rf '$JBROOT/Applications/.irisin-stage' &&
            mkdir -p '$JBROOT/Applications/.irisin-stage'" < /dev/null \
            || { rm -f "$irisin_tar"; die "could not prepare $JBROOT/Applications staging dir"; }
        sh_dev "$RPATH; umask 022; cd '$JBROOT/Applications/.irisin-stage' && tar xf - --numeric-owner" < "$irisin_tar" \
            || { rm -f "$irisin_tar"; die "failed to extract sanitized $IRISIN_APP into $JBROOT/Applications"; }
        rm -f "$irisin_tar"
        sh_dev "$RPATH
            S='$JBROOT/Applications/.irisin-stage/$IRISIN_APP'
            B='$JBROOT/Applications/$IRISIN_APP'
            [ -d \"\$S\" ] && [ ! -L \"\$S\" ] && [ -f \"\$S/$IRISIN_BIN\" ] && [ ! -L \"\$S/$IRISIN_BIN\" ] || exit 1
            chown 0:0 \"\$S\" \"\$S/$IRISIN_BIN\" && chmod 0755 \"\$S\" \"\$S/$IRISIN_BIN\" || exit 1
            [ -L \"\$S/.jbroot\" ] && [ \"\$(readlink \"\$S/.jbroot\")\" = '../../.jbroot' ] || exit 1
            rm -rf '$JBROOT/Applications/.$IRISIN_APP.prev'
            if [ -e \"\$B\" ] || [ -L \"\$B\" ]; then
                mv -f \"\$B\" '$JBROOT/Applications/.$IRISIN_APP.prev' || exit 1
            fi
            mv -f \"\$S\" \"\$B\" || exit 1
            rm -rf '$JBROOT/Applications/.$IRISIN_APP.prev' '$JBROOT/Applications/.irisin-stage'" < /dev/null \
            || die "could not activate sanitized $IRISIN_APP under $JBROOT/Applications"
    }

    rh_verify_irisin_app() {
        local rb_dir irisin_rb ents hold_out irisin_meta jb_target
        irisin_meta=$(sh_dev "$RPATH
            [ ! -e '/Applications/$IRISIN_APP' ] && [ ! -L '/Applications/$IRISIN_APP' ] || { echo SYS_IRISIN; exit 0; }
            B='$JBROOT/Applications/$IRISIN_APP'
            [ -d \"\$B\" ] && [ ! -L \"\$B\" ] || { echo NO_DIR; exit 0; }
            set -- \$(ls -ldn \"\$B\")
            case \"\${1%[.+@]}\" in ?????w*|????????w*) echo DIR_WRITABLE; exit 0 ;; esac
            [ \"\$3\" = 0 ] || { echo DIR_UID; exit 0; }
            [ -f \"\$B/$IRISIN_BIN\" ] && [ ! -L \"\$B/$IRISIN_BIN\" ] || { echo NO_BIN; exit 0; }
            set -- \$(ls -ln \"\$B/$IRISIN_BIN\")
            [ \"\${1%[.+@]}\" = -rwxr-xr-x ] && [ \"\$3\" = 0 ] || { echo BIN_PERM; exit 0; }
            [ -L \"\$B/.jbroot\" ] && [ -e \"\$B/.jbroot\" ] || { echo NO_JBLINK; exit 0; }
            echo \"JBTARGET:\$(readlink \"\$B/.jbroot\")\"
            echo IRISIN_META_OK" < /dev/null 2>/dev/null | tr -d '\r') || return 1
        [[ "$irisin_meta" == *IRISIN_META_OK* ]] || return 1
        jb_target=$(print -r -- "$irisin_meta" | sed -n 's/^JBTARGET://p' | sed -n '1p')
        [[ "$jb_target" == "../../.jbroot" ]] || return 1
        hold_out=$(sh_dev "$RPATH; apt-mark showhold ${(q)IRISIN_PKG} 2>/dev/null" < /dev/null | tr -d '\r') || return 1
        print -r -- "$hold_out" | grep -qx "$IRISIN_PKG" || return 1

        rb_dir=$(mktemp -d "${TMPDIR:-/tmp}/liter8-rh-irisin-rb.XXXXXX")
        irisin_rb="$rb_dir/$IRISIN_BIN"
        if ! sh_dev "$RPATH; cat '$JBROOT/Applications/$IRISIN_APP/$IRISIN_BIN'" < /dev/null > "$irisin_rb"; then
            rm -rf "$rb_dir"
            return 1
        fi
        sh_dev "$RPATH; cat '$JBROOT/Applications/$IRISIN_APP/Info.plist'" < /dev/null > "$rb_dir/Info.plist" 2>/dev/null || rm -f "$rb_dir/Info.plist"
        if [[ -f "payload-roothide/$IRISIN_APP/$IRISIN_BIN" ]]; then
            if ! cmp -s "payload-roothide/$IRISIN_APP/$IRISIN_BIN" "$irisin_rb" \
                || { [[ -f "payload-roothide/$IRISIN_APP/Info.plist" ]] && ! cmp -s "payload-roothide/$IRISIN_APP/Info.plist" "$rb_dir/Info.plist"; } \
                || ! codesign -v "payload-roothide/$IRISIN_APP" >/dev/null 2>&1; then
                rm -rf "$rb_dir"
                return 1
            fi
        fi
        if ! codesign -v "$irisin_rb" >/dev/null 2>&1; then
            if [[ ! -s "$rb_dir/Info.plist" ]] || ! codesign -v --ignore-resources "$irisin_rb" >/dev/null 2>&1; then
                rm -rf "$rb_dir"
                return 1
            fi
        fi
        if ! rh_check_irisin_rpath "$irisin_rb"; then
            rm -rf "$rb_dir"
            return 1
        fi
        local cs_irisin
        cs_irisin=$(codesign -dv "$irisin_rb" 2>&1 || true)
        if [[ "$cs_irisin" != *"flags=0x2(adhoc)"* ]]; then
            rm -rf "$rb_dir"
            return 1
        fi
        if [[ -n "$LDID_HOST" ]]; then
            ents=$("$LDID_HOST" -e "$irisin_rb" 2>/dev/null || true)
            if print -r -- "$ents" | grep -q 'get-task-allow'; then
                rm -rf "$rb_dir"
                return 1
            fi
        fi
        rm -rf "$rb_dir"
        return 0
    }

    rh_verify_links_and_dylibs() {
        local allow_host_resign="$1"
        local spec link want got dir_faults rel rb_dir rb signed_rb want_mode
        local -a rh_links
        rh_links=(
            "$JBROOT/usr/lib/TweakLoader.dylib:ellekit/libinjector.dylib"
            "$JBROOT/usr/lib/TweakInject.dylib:ellekit/libinjector.dylib"
            "$JBROOT/usr/lib/libsubstrate.dylib:libellekit.dylib"
            "$JBROOT/usr/lib/libhooker.dylib:libellekit.dylib"
            "$JBROOT/usr/lib/libblackjack.dylib:libellekit.dylib"
            "$JBROOT/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate:../../../usr/lib/libellekit.dylib"
            "$JBROOT/.jbroot:."
            "$JBROOT/usr/lib/.jbroot:../../.jbroot"
            "$JBROOT/usr/lib/ellekit/.jbroot:../../../.jbroot"
            "$JBROOT/usr/lib/TweakInject/.jbroot:../../../.jbroot"
            "$JBROOT/usr/bin/.jbroot:../../.jbroot"
        )
        for spec in "${rh_links[@]}"; do
            link=${spec%%:*}
            want=${spec#*:}
            got=$(sh_dev "$RPATH; [ -L '$link' ] && [ -e '$link' ] && readlink '$link'" < /dev/null | tr -d '\r') || return 1
            if [[ "$got" != "$want" ]]; then
                print -r -- "link mismatch at $link: got '${got:-missing}', expected '$want'" >&2
                return 1
            fi
        done
        dir_faults=$(sh_dev "$RPATH
            for d in '$JBROOT/usr/lib' '$JBROOT/usr/lib/TweakInject' '$JBROOT/usr/lib/ellekit'; do
                if [ -L \"\$d\" ]; then echo \"symlink \$d\"; continue; fi
                [ -d \"\$d\" ] || { echo \"absent \$d\"; continue; }
                set -- \$(ls -ldn \"\$d\")
                case \"\${1%[.+@]}\" in ?????w*|????????w*) echo \"writable \$d\" ;; esac
                [ \"\$3\" = 0 ] || echo \"uid \$3 \$d\"
            done" < /dev/null | tr -d '\r') || return 1
        if [[ -n "${dir_faults// /}" ]]; then
            print -r -- "$dir_faults" >&2
            return 1
        fi
        rb_dir=$(mktemp -d "${TMPDIR:-/tmp}/liter8-rh-ek.XXXXXX")
        for rel in "${ELLEKIT_FILES[@]}"; do
            rb="$rb_dir/${rel:t}"
            got=$(sh_dev "$RPATH
                P='$JBROOT/$rel'
                [ -f \"\$P\" ] && [ ! -L \"\$P\" ] || { echo ABSENT; exit 0; }
                set -- \$(ls -ln \"\$P\")
                case \"\${1%[.+@]}\" in -rwxr-xr-x|-rw-r--r--) ;; *) echo \"MODE:\$1\"; exit 0 ;; esac
                [ \"\$3\" = 0 ] || { echo \"UID:\$3\"; exit 0; }
                echo OK:\${1%[.+@]}" < /dev/null | tr -d '\r') || { rm -rf "$rb_dir"; return 1; }
            if [[ "$got" != OK:* ]]; then
                print -r -- "ellekit dylib $rel check failed: $got" >&2
                rm -rf "$rb_dir"
                return 1
            fi
            want_mode=0755
            [[ "$got" == "OK:-rw-r--r--" ]] && want_mode=0644
            sh_dev "$RPATH; cat '$JBROOT/$rel'" < /dev/null > "$rb" || { rm -rf "$rb_dir"; return 1; }
            if ! codesign -v "$rb" >/dev/null 2>&1 || ! codesign -dv "$rb" 2>&1 | grep -q 'flags=0x2(adhoc)'; then
                if [[ "$allow_host_resign" == "1" && -n "$LDID_HOST" ]]; then
                    signed_rb="$rb.resigned"
                    cp "$rb" "$signed_rb"
                    ident=$("$LDID_HOST" -h "$rb" 2>/dev/null | sed -n 's/^Identifier=//p' | head -n 1)
                    [[ -n "$ident" ]] || ident="${rel:t}"
                    ent_rb="$rb.ent"
                    "$LDID_HOST" -e "$rb" > "$ent_rb" 2>/dev/null || rm -f "$ent_rb"
                    if [[ -s "$ent_rb" ]]; then
                        "$LDID_HOST" -S"$ent_rb" -Cadhoc -I"$ident" "$signed_rb" || { rm -rf "$rb_dir"; return 1; }
                    else
                        "$LDID_HOST" -S -Cadhoc -I"$ident" "$signed_rb" || { rm -rf "$rb_dir"; return 1; }
                    fi
                    codesign -v "$signed_rb" >/dev/null 2>&1 && codesign -dv "$signed_rb" 2>&1 | grep -q 'flags=0x2(adhoc)' \
                        || { rm -rf "$rb_dir"; return 1; }
                    sh_dev "$RPATH; rm -f '$JBROOT/$rel.new' && tee '$JBROOT/$rel.new' >/dev/null && chown 0:0 '$JBROOT/$rel.new' && chmod $want_mode '$JBROOT/$rel.new' && mv -f '$JBROOT/$rel.new' '$JBROOT/$rel'" < "$signed_rb" \
                        || { rm -rf "$rb_dir"; return 1; }
                    sh_dev "$RPATH; cat '$JBROOT/$rel'" < /dev/null > "$rb" || { rm -rf "$rb_dir"; return 1; }
                    codesign -v "$rb" >/dev/null 2>&1 && codesign -dv "$rb" 2>&1 | grep -q 'flags=0x2(adhoc)' \
                        || { rm -rf "$rb_dir"; return 1; }
                else
                    print -r -- "$JBROOT/$rel lacks flags=0x2(adhoc) signature" >&2
                    rm -rf "$rb_dir"
                    return 1
                fi
            fi
        done
        rm -rf "$rb_dir"
        return 0
    }

    RF_SCRIPT="$JBROOT/usr/libexec/liter8/roothide-fixlinks"
    RF_CFG="$JBROOT/etc/dpkg/dpkg.cfg.d/liter8-roothide-fixlinks"
    RF_SCRIPT_SHA=$(shasum -a 256 tweaksign/roothide-fixlinks.sh | awk '{print $1}')
    RF_CFG_TEXT="# Liter8: normalize internal symlinks and .jbroot links before tweaksign runs.
post-invoke=$JBROOT/usr/libexec/liter8/roothide-fixlinks
"
    RF_CFG_SHA=$(printf '%s' "$RF_CFG_TEXT" | shasum -a 256 | awk '{print $1}')

    TS_SCRIPT="$JBROOT/usr/libexec/liter8/tweaksign"
    TS_CFG="$JBROOT/etc/dpkg/dpkg.cfg.d/liter8-tweaksign"
    TS_SCRIPT_SHA=$(shasum -a 256 tweaksign/tweaksign.sh | awk '{print $1}')
    TS_CFG_TEXT="$(sed "s|/var/jb|$JBROOT|g" tweaksign/liter8-tweaksign.cfg)"$'\n'
    TS_CFG_SHA=$(printf '%s' "$TS_CFG_TEXT" | shasum -a 256 | awk '{print $1}')

    FIXLINKS_DAEMON_PLIST="$JBROOT/Library/LaunchDaemons/com.liter8.roothide-fixlinks.plist"
    FIXLINKS_WATCH_PATH="$JBROOT/var/lib/dpkg/status"
    [[ "$FIXLINKS_WATCH_PATH" == /var/* ]] && FIXLINKS_WATCH_PATH="/private$FIXLINKS_WATCH_PATH"
    FIXLINKS_DAEMON_TEXT="<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\">
<dict>
	<key>Label</key>
	<string>com.liter8.roothide-fixlinks</string>
	<key>ProgramArguments</key>
	<array>
		<string>/usr/local/bin/l8roothide</string>
		<string>fixlinks-sync</string>
	</array>
	<key>WatchPaths</key>
	<array>
		<string>$FIXLINKS_WATCH_PATH</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<false/>
	<key>ThrottleInterval</key>
	<integer>10</integer>
	<key>ProcessType</key>
	<string>Background</string>
</dict>
</plist>
"
    FIXLINKS_DAEMON_SHA=$(printf '%s' "$FIXLINKS_DAEMON_TEXT" | shasum -a 256 | awk '{print $1}')

    rh_fixlinks_daemon_state() {
        local got
        got=$(sh_dev "$RPATH
            P='$FIXLINKS_DAEMON_PLIST'
            if [ -L \"\$P\" ]; then echo SYMLINK; exit 0; fi
            if [ ! -e \"\$P\" ]; then echo MISSING; exit 0; fi
            if [ ! -f \"\$P\" ]; then echo NOTFILE; exit 0; fi
            set -- \$(ls -ln \"\$P\" 2>/dev/null) || { echo STAT_ERR; exit 0; }
            [ \"\${1%[.+@]}\" = -rw-r--r-- ] && [ \"\$3\" = 0 ] || { echo BADMETA; exit 0; }
            sha256sum \"\$P\"" < /dev/null 2>/dev/null | tr -d '\r') || { echo PROBE_ERR; return 0; }
        case "$got" in
            SYMLINK|MISSING|NOTFILE|STAT_ERR|BADMETA) echo "$got" ;;
            "") echo PROBE_ERR ;;
            *)
                if [[ "$got" == *"$FIXLINKS_DAEMON_SHA"* ]]; then
                    echo OK
                else
                    echo MODIFIED
                fi
                ;;
        esac
    }

    rh_fixlinks_daemon_installed() {
        [[ "$(rh_fixlinks_daemon_state)" == "OK" ]]
    }

    rh_install_fixlinks_daemon() {
        printf '%s' "$FIXLINKS_DAEMON_TEXT" | sh_dev "$RPATH
            if [ -L '${FIXLINKS_DAEMON_PLIST:h}' ]; then echo 'symlink parent' >&2; exit 1; fi
            mkdir -p '${FIXLINKS_DAEMON_PLIST:h}' && rm -f '${FIXLINKS_DAEMON_PLIST}.new' &&
            tee '${FIXLINKS_DAEMON_PLIST}.new' >/dev/null && chown 0:0 '${FIXLINKS_DAEMON_PLIST}.new' && chmod 0644 '${FIXLINKS_DAEMON_PLIST}.new' &&
            mv -f '${FIXLINKS_DAEMON_PLIST}.new' '$FIXLINKS_DAEMON_PLIST'" \
            || die "could not install $FIXLINKS_DAEMON_PLIST"
        rh_fixlinks_daemon_installed \
            || die "installed LaunchDaemon failed verification: $FIXLINKS_DAEMON_PLIST"
    }

    if (( CHECK_ONLY )); then
        if [[ "$(rh_pkg_status libkrw0-dummy)" == "install ok installed" ]]; then
            ok "libkrw0-dummy registered in dpkg"
        else
            skip "PENDING: libkrw0-dummy is not installed"
            FINALIZE_INCOMPLETE=1
        fi
        if [[ "$(rh_pkg_status ellekit)" == "install ok installed" && "$(rh_pkg_version ellekit)" == "$ELLEKIT_VER" ]]; then
            if rh_verify_links_and_dylibs 0; then
                ok "ellekit $ELLEKIT_VER installed with flags=0x2 dylibs and relative symlinks"
            else
                skip "INCOMPLETE: ellekit $ELLEKIT_VER links, modes, or flags=0x2 signature failed check"
                FINALIZE_INCOMPLETE=1
            fi
        else
            skip "PENDING: ellekit $ELLEKIT_VER is not installed"
            FINALIZE_INCOMPLETE=1
        fi
        if want_sileo; then
            if rh_pkg_installed org.coolstar.sileo; then
                if rh_verify_sileo_app; then
                    ok "org.coolstar.sileo installed, held, sanitized, and verified in $JBROOT/Applications/Sileo.app"
                else
                    skip "INCOMPLETE: Sileo.app hold, 8-entitlement overlay, setuid giveMeRoot, or .jbroot link failed verification"
                    FINALIZE_INCOMPLETE=1
                fi
            else
                skip "PENDING: org.coolstar.sileo is not installed"
                FINALIZE_INCOMPLETE=1
            fi
            case "$(rh_lzma_compat_state)" in
                OK|NO_LZMA) ok "liblzma.5.dylib resolves under $JBROOT/usr/lib" ;;
                *) skip "PENDING: $JBROOT/usr/lib/liblzma.5.dylib is missing (Sileo aborts at launch with 'Library not loaded: @rpath/liblzma.5.dylib')"
                   FINALIZE_INCOMPLETE=1 ;;
            esac
        fi
        if want_irisin; then
            IRISIN_ST=$(rh_pkg_status "$IRISIN_PKG" || true)
            IRISIN_VER_GOT=$(rh_pkg_version "$IRISIN_PKG" || true)
            if [[ "$IRISIN_ST" == "install ok installed" || "$IRISIN_ST" == "hold ok installed" ]]; then
                if [[ "$IRISIN_VER_GOT" != "$IRISIN_VER" ]]; then
                    skip "INCOMPLETE: $IRISIN_PKG $IRISIN_VER_GOT is installed, expected $IRISIN_VER"
                    FINALIZE_INCOMPLETE=1
                elif rh_verify_irisin_app && verify_irisin_helpers; then
                    ok "$IRISIN_PKG $IRISIN_VER installed, held, sanitized, helpers & wiki.qaq.irisind verified in $JBROOT/Applications/$IRISIN_APP"
                else
                    skip "INCOMPLETE: $IRISIN_APP hold, LC_RPATH, signature, .jbroot link, or irisind helpers failed verification"
                    FINALIZE_INCOMPLETE=1
                fi
            else
                skip "PENDING: $IRISIN_PKG $IRISIN_VER is not installed"
                FINALIZE_INCOMPLETE=1
            fi
        fi
        if rh_hook_installed "$RF_SCRIPT" "$RF_CFG" "$RF_SCRIPT_SHA" "$RF_CFG_SHA"; then
            ok "roothide-fixlinks dpkg hook installed"
        else
            skip "PENDING: roothide-fixlinks dpkg hook missing or modified"
            FINALIZE_INCOMPLETE=1
        fi
        if rh_hook_installed "$TS_SCRIPT" "$TS_CFG" "$TS_SCRIPT_SHA" "$TS_CFG_SHA"; then
            ok "tweaksign dpkg hook installed"
            TS_LDID=$(sh_dev "$RPATH; command -v ldid >/dev/null && echo HAVE_LDID || echo NO_LDID" < /dev/null 2>/dev/null) || true
            if [[ "$TS_LDID" == *HAVE_LDID* ]]; then
                if ! TS_LIST=$(sh_dev "$RPATH; '$TS_SCRIPT' --list" < /dev/null); then
                    skip "INCOMPLETE: tweaksign --list check failed"
                    FINALIZE_INCOMPLETE=1
                else
                    TS_LIST=${TS_LIST//$'\r'/}
                    TS_PENDING=(${(f)TS_LIST})
                    TS_PENDING=(${TS_PENDING:#})
                    if (( ${#TS_PENDING} == 0 )); then
                        ok "tweaksign reports all Mach-Os ad-hoc signed"
                    else
                        skip "INCOMPLETE: Mach-Os lacking flags=0x2: ${TS_PENDING[*]}"
                        FINALIZE_INCOMPLETE=1
                    fi
                fi
            elif [[ "$TS_LDID" == *NO_LDID* ]]; then
                skip "ldid is not installed yet on device (readback flags=0x2 checks still apply)"
            else
                skip "INCOMPLETE: could not check device ldid availability"
                FINALIZE_INCOMPLETE=1
            fi
        else
            skip "PENDING: tweaksign dpkg hook missing or modified"
            FINALIZE_INCOMPLETE=1
        fi
        fixlinks_daemon_state=$(rh_fixlinks_daemon_state)
        case "$fixlinks_daemon_state" in
            OK)
                ok "com.liter8.roothide-fixlinks WatchPaths LaunchDaemon installed"
                ;;
            MISSING)
                skip "PENDING: $FIXLINKS_DAEMON_PLIST is missing (com.liter8.roothide-fixlinks LaunchDaemon not installed)"
                FINALIZE_INCOMPLETE=1
                ;;
            MODIFIED)
                skip "PENDING: $FIXLINKS_DAEMON_PLIST content differs from expected com.liter8.roothide-fixlinks LaunchDaemon"
                FINALIZE_INCOMPLETE=1
                ;;
            *)
                skip "PENDING: $FIXLINKS_DAEMON_PLIST missing or modified (state=${fixlinks_daemon_state:-UNKNOWN})"
                FINALIZE_INCOMPLETE=1
                ;;
        esac
    else
        # Install dpkg hooks first so dpkg -i triggers them cleanly, then also run explicitly below.
        if ! rh_hook_installed "$RF_SCRIPT" "$RF_CFG" "$RF_SCRIPT_SHA" "$RF_CFG_SHA"; then
            rh_install_hook tweaksign/roothide-fixlinks.sh "$RF_CFG_TEXT" "$RF_SCRIPT" "$RF_CFG"
            ok "installed roothide-fixlinks dpkg post-invoke hook"
        fi
        if ! rh_hook_installed "$TS_SCRIPT" "$TS_CFG" "$TS_SCRIPT_SHA" "$TS_CFG_SHA"; then
            rh_install_hook tweaksign/tweaksign.sh "$TS_CFG_TEXT" "$TS_SCRIPT" "$TS_CFG"
            ok "installed tweaksign dpkg post-invoke hook"
        fi
        if ! rh_fixlinks_daemon_installed; then
            rh_install_fixlinks_daemon
            ok "installed com.liter8.roothide-fixlinks WatchPaths LaunchDaemon"
        fi

        if [[ "$(rh_pkg_status libkrw0-dummy)" != "install ok installed" ]]; then
            KRW_DEB=$(rh_locate_deb "libkrw0-dummy.deb") \
                || die "payload-roothide/libkrw0-dummy.deb is missing"
            rh_stage_deb "$KRW_DEB" "$KRW_SHA" "/var/root/libkrw0-dummy.deb"
            run_remote_dpkg_install /var/root/libkrw0-dummy.deb 0
            [[ "$(rh_pkg_status libkrw0-dummy)" == "install ok installed" ]] \
                || die "libkrw0-dummy did not register as install ok installed"
            ok "installed libkrw0-dummy"
        else
            skip "libkrw0-dummy already installed"
        fi

        EK_RH_STATUS=$(rh_pkg_status ellekit || true)
        EK_RH_VER=$(rh_pkg_version ellekit || true)
        if [[ "$EK_RH_STATUS" == "install ok installed" ]]; then
            [[ "$EK_RH_VER" == "$ELLEKIT_VER" ]] \
                || die "ellekit $EK_RH_VER is installed, expected $ELLEKIT_VER"
            skip "ellekit $ELLEKIT_VER already installed in dpkg"
        else
            EK_DEB=$(rh_locate_deb "ellekit.deb") \
                || die "payload-roothide/tweaks/ellekit.deb is missing"
            rh_stage_deb "$EK_DEB" "$ELLEKIT_SHA" "/var/root/ellekit.deb"
            run_remote_dpkg_install /var/root/ellekit.deb 0
            [[ "$(rh_pkg_status ellekit)" == "install ok installed" ]] \
                || die "ellekit did not reach install ok installed"
            [[ "$(rh_pkg_version ellekit)" == "$ELLEKIT_VER" ]] \
                || die "ellekit version mismatch, expected $ELLEKIT_VER"
            ok "installed ellekit $ELLEKIT_VER"
        fi

        if want_sileo; then
            SILEO_INSTALLED_NOW=0
            if ! rh_pkg_installed org.coolstar.sileo; then
                SILEO_DEB=$(rh_locate_deb "sileo-roothide.deb") \
                    || die "payload-roothide/sileo-roothide.deb is missing"
                rh_stage_deb "$SILEO_DEB" "$SILEO_SHA" "/var/root/sileo-roothide.deb"
                run_remote_dpkg_install /var/root/sileo-roothide.deb 0
                rh_pkg_installed org.coolstar.sileo \
                    || die "org.coolstar.sileo did not reach installed state"
                SILEO_INSTALLED_NOW=1
                ok "installed sileo-roothide.deb"
            else
                skip "org.coolstar.sileo already installed in dpkg"
            fi

            if (( SILEO_INSTALLED_NOW )) || ! rh_verify_sileo_app; then
                sh_dev "$RPATH; apt-mark hold org.coolstar.sileo" < /dev/null >/dev/null \
                    || die "could not hold org.coolstar.sileo in apt"
                rh_overlay_sileo
                rh_verify_sileo_app \
                    || die "sanitized Sileo.app verification failed after overlay"
                ok "overlaid host-sanitized 8-entitlement Sileo.app, held org.coolstar.sileo, and verified setuid + .jbroot"
            else
                skip "sanitized Sileo.app already overlaid and held"
            fi
            rh_ensure_lzma_compat
        fi

        if want_irisin; then
            IRISIN_INSTALLED_NOW=0
            if ! rh_pkg_installed "$IRISIN_PKG" || [[ "$(rh_pkg_version "$IRISIN_PKG")" != "$IRISIN_VER" ]]; then
                IRISIN_DEB_HOST=$(rh_locate_irisin_deb) \
                    || die "payload-roothide/$IRISIN_DEB is missing"
                rh_stage_deb "$IRISIN_DEB_HOST" "$IRISIN_SHA" "/var/root/$IRISIN_DEB"
                run_remote_dpkg_install "/var/root/$IRISIN_DEB" 0
                rh_pkg_installed "$IRISIN_PKG" \
                    || die "$IRISIN_PKG did not reach installed state"
                [[ "$(rh_pkg_version "$IRISIN_PKG")" == "$IRISIN_VER" ]] \
                    || die "$IRISIN_PKG version mismatch, expected $IRISIN_VER"
                IRISIN_INSTALLED_NOW=1
                ok "installed $IRISIN_DEB"
            else
                skip "$IRISIN_PKG $IRISIN_VER already installed in dpkg"
            fi

            if (( IRISIN_INSTALLED_NOW )) || ! rh_verify_irisin_app || ! verify_irisin_helpers; then
                sh_dev "$RPATH; apt-mark hold ${(q)IRISIN_PKG}" < /dev/null >/dev/null \
                    || die "could not hold $IRISIN_PKG in apt"
                rh_overlay_irisin
                rh_verify_irisin_app \
                    || die "sanitized $IRISIN_APP verification failed after overlay"
                verify_irisin_helpers \
                    || die "Irisin daemon helpers or wiki.qaq.irisind.plist verification failed"
                bootstrap_irisind_if_present \
                    || die "could not bootstrap wiki.qaq.irisind via irisin-install"
                ok "overlaid host-sanitized $IRISIN_APP, held $IRISIN_PKG, and verified LC_RPATH + helpers + .jbroot"
            else
                bootstrap_irisind_if_present \
                    || die "could not verify/bootstrap wiki.qaq.irisind via irisin-install"
                skip "sanitized $IRISIN_APP and irisind helpers already overlaid and held"
            fi
        fi

        # Ensure the RootHide base APT mirror is configured (OwnGoal Stripe when its
        # keyring is present, else legacy RootHide Procursus mirror) and install ldid
        # so tweaksign can ad-hoc sign packages installed via Sileo.
        sh_dev "$RPATH
            src='$JBROOT/etc/apt/sources.list.d/procursus.sources'
            if [ -f '$JBROOT/usr/share/keyrings/owngoal-procursus.gpg' ]; then
                if ! grep -q 'stripe.owngoal.dev' \"\$src\" 2>/dev/null; then
                    mkdir -p '$JBROOT/etc/apt/sources.list.d' &&
                    printf 'Types: deb\nURIs: https://stripe.owngoal.dev/\nSuites: 1900\nComponents: main\nSigned-By: /usr/share/keyrings/owngoal-procursus.gpg\n' | tee \"\$src.new\" >/dev/null &&
                    chown 0:0 \"\$src.new\" && chmod 0644 \"\$src.new\" && mv -f \"\$src.new\" \"\$src\"
                fi
            elif ! grep -q 'roothide.github.io/procursus' \"\$src\" 2>/dev/null; then
                mkdir -p '$JBROOT/etc/apt/sources.list.d' &&
                printf 'Types: deb\nURIs: https://roothide.github.io/procursus/\nSuites: iphoneos-arm64e/1900\nComponents: main\n' | tee \"\$src.new\" >/dev/null &&
                chown 0:0 \"\$src.new\" && chmod 0644 \"\$src.new\" && mv -f \"\$src.new\" \"\$src\"
            fi
            def='$JBROOT/etc/apt/sources.list.d/default.sources'
            if [ ! -f \"\$def\" ]; then
                printf 'Types: deb\nURIs: https://yourepo.com/\nSuites: ./\nComponents:\n\nTypes: deb\nURIs: https://repo.chariz.com/\nSuites: ./\nComponents:\n\nTypes: deb\nURIs: https://havoc.app/\nSuites: ./\nComponents:\n\nTypes: deb\nURIs: http://apt.thebigboss.org/repofiles/cydia/\nSuites: stable\nComponents: main\n\nTypes: deb\nURIs: https://roothide.github.io/\nSuites: ./\nComponents:\n\nTypes: deb\nURIs: https://github.com/roothide/roothide.github.io/releases/download/1900/\nSuites: ./\nComponents:\n' | tee \"\$def.new\" >/dev/null &&
                chown 0:0 \"\$def.new\" && chmod 0644 \"\$def.new\" && mv -f \"\$def.new\" \"\$def\"
            fi" < /dev/null >/dev/null 2>&1 || true
        if ! sh_dev "$RPATH; command -v ldid >/dev/null 2>&1" < /dev/null >/dev/null 2>&1; then
            if sh_dev "$RPATH; apt-get update -qq && apt-get install -y ldid" < /dev/null >/dev/null 2>&1; then
                ok "installed ldid from RootHide Procursus mirror"
            else
                skip "ldid could not be installed via apt (device offline?); host flags=0x2 verification still applies"
            fi
        fi

        # Run both hooks immediately so ellekit relative symlinks, .jbroot links, and
        # flags=0x2 signatures are normalized even if dpkg postinst/unpack bypassed hooks.
        rf_out=$(sh_dev "$RPATH; '$RF_SCRIPT'" < /dev/null) \
            || die "roothide-fixlinks execution failed"
        [[ -n "$rf_out" ]] && print -r -- "$rf_out" | sed 's/^/        /'
        ts_out=$(sh_dev "$RPATH; '$TS_SCRIPT'" < /dev/null) \
            || die "tweaksign execution failed"
        [[ -n "$ts_out" ]] && print -r -- "$ts_out" | sed 's/^/        /'
        rh_verify_links_and_dylibs 1 \
            || die "ellekit verification failed (flags=0x2 or relative symlinks / .jbroot links)"
        TS_LDID=$(sh_dev "$RPATH; command -v ldid >/dev/null && echo HAVE_LDID || echo NO_LDID" < /dev/null 2>/dev/null) || true
        if [[ "$TS_LDID" == *HAVE_LDID* ]]; then
            TS_LIST=$(sh_dev "$RPATH; '$TS_SCRIPT' --list" < /dev/null) \
                || die "could not verify tweaksign --list on device"
            TS_LIST=${TS_LIST//$'\r'/}
            TS_PENDING=(${(f)TS_LIST})
            TS_PENDING=(${TS_PENDING:#})
            (( ${#TS_PENDING} == 0 )) \
                || die "these Mach-Os could not be re-signed: ${TS_PENDING[*]}"
            ok "roothide-fixlinks and tweaksign verified (all Mach-Os ad-hoc flags=0x2)"
        else
            ok "roothide-fixlinks and host flags=0x2 ElleKit verification complete"
        fi
        # Bootstrap the WatchPaths LaunchDaemon if launchctl and l8roothide are available
        # (best-effort/non-fatal because older provisioned devices may not yet carry
        # the updated /usr/local/bin/l8roothide binary until next SSHRD provision).
        sh_dev "$RPATH
            if [ -x /usr/local/bin/l8roothide ] && [ -x '$JBROOT/usr/bin/launchctl' ] && [ -f '$FIXLINKS_DAEMON_PLIST' ] && [ ! -L '$FIXLINKS_DAEMON_PLIST' ]; then
                '$JBROOT/usr/bin/launchctl' bootout system/com.liter8.roothide-fixlinks >/dev/null 2>&1 || true
                '$JBROOT/usr/bin/launchctl' bootstrap system '$FIXLINKS_DAEMON_PLIST' >/dev/null 2>&1 || true
            fi" < /dev/null >/dev/null 2>&1 || true
    fi

    # Optional RootHide ecosystem apps (RootHide Manager + Patcher) — installed
    # when host-staged in payload-roothide/, overlaid with sanitized 8-entitlement
    # flags=0x2 bundles, held in apt, and registered via uicache -p.
    rh_overlay_optional_app() {
        local app_name="$1" bin_name="$2" src_dir="payload-roothide/$1" app_tar ents
        [[ -d "$src_dir" && ! -L "$src_dir" && -f "$src_dir/$bin_name" ]] || return 1
        codesign -v "$src_dir/$bin_name" >/dev/null 2>&1 \
            || die "$src_dir/$bin_name has an invalid signature"
        codesign -dv "$src_dir/$bin_name" 2>&1 | grep -q 'flags=0x2(adhoc)' \
            || die "$src_dir/$bin_name is not ad-hoc signed"
        if [[ -n "$LDID_HOST" ]]; then
            ents=$("$LDID_HOST" -e "$src_dir/$bin_name" 2>/dev/null || true)
            ! print -r -- "$ents" | grep -q 'get-task-allow' \
                || die "$src_dir/$bin_name unexpectedly contains get-task-allow"
        fi
        app_tar=$(mktemp "${TMPDIR:-/tmp}/liter8-rh-app.XXXXXX.tar")
        build_roothide_app_tar "$app_tar" "payload-roothide" "$app_name" 80 admin "" \
            || { rm -f "$app_tar"; die "failed to archive sanitized $app_name"; }
        sh_dev "$RPATH
            if [ -L '$JBROOT/Applications' ]; then exit 1; fi
            mkdir -p '$JBROOT/Applications' &&
            rm -rf '$JBROOT/Applications/.app-stage' &&
            mkdir -p '$JBROOT/Applications/.app-stage'" < /dev/null \
            || { rm -f "$app_tar"; die "could not stage $app_name"; }
        sh_dev "$RPATH; umask 022; cd '$JBROOT/Applications/.app-stage' && tar xf - --numeric-owner" < "$app_tar" \
            || { rm -f "$app_tar"; die "failed to extract sanitized $app_name"; }
        rm -f "$app_tar"
        sh_dev "$RPATH
            S='$JBROOT/Applications/.app-stage/$app_name'
            B='$JBROOT/Applications/$app_name'
            [ -d \"\$S\" ] && [ ! -L \"\$S\" ] && [ -L \"\$S/.jbroot\" ] || exit 1
            rm -rf '$JBROOT/Applications/.$app_name.prev'
            if [ -e \"\$B\" ] || [ -L \"\$B\" ]; then
                mv -f \"\$B\" '$JBROOT/Applications/.$app_name.prev' || exit 1
            fi
            mv -f \"\$S\" \"\$B\" || exit 1
            rm -rf '$JBROOT/Applications/.$app_name.prev' '$JBROOT/Applications/.app-stage'" < /dev/null \
            || die "could not activate sanitized $app_name"
    }

    RH_MGR_SHA="51c2b92260921908bd281bc06285196a2ae73e4d51258fe5f2db10dd5d21dca7"
    RH_PAT_SHA="40b9aaddd4bd3a294337cc7694c57dbd3496714c3871c6c1c4646c72abc1ee86"
    for rh_app_spec in \
        "com.roothide.manager:roothideapp.deb:$RH_MGR_SHA:RootHide.app:RootHide" \
        "com.roothide.patcher:roothide-patcher.deb:$RH_PAT_SHA:Patcher.app:Patcher"; do
        rh_pkg=${rh_app_spec%%:*}; rest=${rh_app_spec#*:}
        rh_deb_name=${rest%%:*}; rest=${rest#*:}
        rh_sha=${rest%%:*}; rest=${rest#*:}
        rh_bundle=${rest%%:*}
        rh_bin=${rest#*:}
        if [[ -f "payload-roothide/$rh_deb_name" && -d "payload-roothide/$rh_bundle" ]]; then
            if (( CHECK_ONLY )); then
                if rh_pkg_installed "$rh_pkg" &&
                   sh_dev "$RPATH; [ -d '$JBROOT/Applications/$rh_bundle' ] && [ -L '$JBROOT/Applications/$rh_bundle/.jbroot' ]" < /dev/null >/dev/null 2>&1; then
                    ok "$rh_pkg installed and verified at $JBROOT/Applications/$rh_bundle"
                else
                    skip "PENDING: optional $rh_pkg is staged on host but not installed on device"
                    FINALIZE_INCOMPLETE=1
                fi
            else
                if ! rh_pkg_installed "$rh_pkg"; then
                    rh_stage_deb "payload-roothide/$rh_deb_name" "$rh_sha" "/var/root/$rh_deb_name"
                    run_remote_dpkg_install "/var/root/$rh_deb_name" 0
                    rh_pkg_installed "$rh_pkg" \
                        || die "$rh_pkg did not reach installed state"
                fi
                sh_dev "$RPATH; apt-mark hold '$rh_pkg'" < /dev/null >/dev/null \
                    || die "could not hold $rh_pkg in apt"
                rh_overlay_optional_app "$rh_bundle" "$rh_bin"
                sh_dev "$RPATH; mkdir -p '$JBROOT/var/mobile/Library/RootHide' && chown 501:501 '$JBROOT/var/mobile/Library/RootHide' && chmod 0755 '$JBROOT/var/mobile/Library/RootHide'" < /dev/null >/dev/null 2>&1 || true
                sh_dev "$RPATH; '$JBROOT/usr/bin/uicache' -p '$JBROOT/Applications/$rh_bundle'" < /dev/null >/dev/null 2>&1 || true
                ok "$rh_pkg installed, overlaid (flags=0x2, 8 ents), held, and registered"
            fi
        fi
    done

    sync_staged_tweaks

    # Pure-ObjC, PPL-safe RootHide daemon hiding hooks (SpringBoard + lsd).
    # Armed only when l8roothidehooks.dylib is present on the device.
    if sh_dev "$RPATH; [ -f '$JBROOT/usr/lib/TweakInject/l8roothidehooks.dylib' ] && [ -f '$JBROOT/usr/lib/TweakInject/l8roothidehooks.plist' ]" < /dev/null >/dev/null 2>&1; then
        RH_HOOKS_MARKER="$JBROOT/.liter8-roothide-hooks"
        rh_hooks_state=$(sh_dev "$RPATH
            m='$RH_HOOKS_MARKER'
            if [ -L \"\$m\" ]; then echo BAD
            elif [ ! -e \"\$m\" ]; then echo ABSENT
            else
                set -- \$(ls -ln \"\$m\"); mode=\${1%[.+@]}
                case \"\$mode\" in -*) ;; *) echo BAD; exit 0 ;; esac
                case \"\$mode\" in ?????w*|????????w*) echo BAD; exit 0 ;; esac
                [ \"\$3\" = 0 ] && echo OK || echo BAD
            fi" < /dev/null 2>/dev/null | tr -d '\r') || true
        if [[ "$rh_hooks_state" == "OK" ]]; then
            ok "$RH_HOOKS_MARKER is armed (SpringBoard + lsd hiding hooks active)"
        elif (( CHECK_ONLY )); then
            skip "PENDING: $RH_HOOKS_MARKER is ${rh_hooks_state:-ABSENT}"
            FINALIZE_INCOMPLETE=1
        else
            sh_dev "$RPATH; rm -f '$RH_HOOKS_MARKER' && touch '$RH_HOOKS_MARKER' && chown 0:0 '$RH_HOOKS_MARKER' && chmod 0644 '$RH_HOOKS_MARKER'" < /dev/null \
                || die "could not create $RH_HOOKS_MARKER"
            ok "armed $RH_HOOKS_MARKER (SpringBoard + lsd pure-ObjC hiding hooks)"
        fi
    fi

    # Seed RootHideConfig.plist with settings.whitelistMode=true on fresh
    # installs or upgrades where no config exists yet. Never overwrite an
    # existing user or RootHideManagerApp configuration.
    RH_CFG_DIR="$JBROOT/var/mobile/Library/RootHide"
    RH_CFG_PATH="$RH_CFG_DIR/RootHideConfig.plist"
    rh_cfg_state=$(sh_dev "$RPATH
        d='$RH_CFG_DIR'
        p='$RH_CFG_PATH'
        if [ -L \"\$d\" ] || [ -L \"\$p\" ]; then echo SYMLINK
        elif [ -e \"\$p\" ]; then
            if [ -f \"\$p\" ]; then echo PRESENT; else echo BAD; fi
        else
            echo ABSENT
        fi" < /dev/null 2>/dev/null | tr -d '\r') || true
    if [[ "$rh_cfg_state" == "PRESENT" ]]; then
        ok "$RH_CFG_PATH present (existing config preserved)"
    elif [[ "$rh_cfg_state" == "ABSENT" ]]; then
        if (( CHECK_ONLY )); then
            skip "PENDING: $RH_CFG_PATH is absent (will seed settings.whitelistMode = true)"
            FINALIZE_INCOMPLETE=1
        else
            rh_cfg_tmp=$(mktemp) || die "could not allocate temp file for RootHideConfig.plist"
            cat > "$rh_cfg_tmp" <<'RHCFGEOF'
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
RHCFGEOF
            sh_dev "$RPATH
                d='$RH_CFG_DIR'
                p='$RH_CFG_PATH'
                if [ -L \"\$d\" ] || [ -L \"\$p\" ]; then echo 'symlink path' >&2; exit 1; fi
                mkdir -p \"\$d\" &&
                rm -f '$RH_CFG_PATH.new' && tee '$RH_CFG_PATH.new' >/dev/null &&
                chown 501:501 \"\$d\" '$RH_CFG_PATH.new' &&
                chmod 0755 \"\$d\" && chmod 0644 '$RH_CFG_PATH.new' &&
                { [ -e \"\$p\" ] || [ -L \"\$p\" ] || mv '$RH_CFG_PATH.new' \"\$p\"; } &&
                rm -f '$RH_CFG_PATH.new'" < "$rh_cfg_tmp" || { rm -f "$rh_cfg_tmp"; die "could not seed $RH_CFG_PATH"; }
            rm -f "$rh_cfg_tmp"
            ok "seeded $RH_CFG_PATH (settings.whitelistMode = true)"
        fi
    else
        if (( CHECK_ONLY )); then
            skip "INCOMPLETE: unsafe $RH_CFG_PATH (${rh_cfg_state:-UNKNOWN})"
            FINALIZE_INCOMPLETE=1
        else
            die "unsafe $RH_CFG_PATH (${rh_cfg_state:-UNKNOWN})"
        fi
    fi

    # Merge new entries from launchdhook/lhook.deny into existing etc/lhook.deny
    # unconditionally (independent of whether payload-roothide/tweaks is staged).
    if [[ -f launchdhook/lhook.deny && ! -L launchdhook/lhook.deny ]]; then
        while IFS= read -r dline || [[ -n "$dline" ]]; do
            [[ -n "$dline" && "$dline" != \#* ]] || continue
            deny_chk=$(sh_dev "$RPATH; f='$JBROOT/etc/lhook.deny'; if [ -L \"\$f\" ]; then echo SYMLINK; elif [ ! -f \"\$f\" ]; then echo ABSENT; elif grep -qx ${(q)dline} \"\$f\" 2>/dev/null; then echo OK; else echo MISSING; fi" < /dev/null 2>/dev/null | tr -d '\r') || true
            if [[ "$deny_chk" == "MISSING" ]]; then
                if (( CHECK_ONLY )); then
                    skip "PENDING: $JBROOT/etc/lhook.deny missing $dline"
                    FINALIZE_INCOMPLETE=1
                else
                    sh_dev "$RPATH; f='$JBROOT/etc/lhook.deny'; [ -f \"\$f\" ] && [ ! -L \"\$f\" ] && printf '\n%s\n' ${(q)dline} >> \"\$f\"" < /dev/null \
                        || die "could not append $dline to $JBROOT/etc/lhook.deny"
                    ok "added $dline to $JBROOT/etc/lhook.deny"
                fi
            elif [[ "$deny_chk" == "SYMLINK" ]]; then
                if (( CHECK_ONLY )); then
                    skip "INCOMPLETE: unsafe symlink at $JBROOT/etc/lhook.deny"
                    FINALIZE_INCOMPLETE=1
                else
                    die "unsafe symlink at $JBROOT/etc/lhook.deny"
                fi
            fi
        done < launchdhook/lhook.deny
    fi

    # Marker-gated RootHide cfprefsd preference-redirection hook.
    # Uses MSHookFunction, so on A12 T8020 PPL (no kernel-codesign-invalid)
    # leave unarmed unless an operator opts in explicitly; on A13 TXM
    # (boot-permissive), arm <jbroot>/.liter8-cfprefsd-hook and ensure both
    # mobile and root Preferences directories exist inside <jbroot>/var.
    if sh_dev "$RPATH; [ -f '$JBROOT/usr/lib/TweakInject/l8cfprefshook.dylib' ] && [ -f '$JBROOT/usr/lib/TweakInject/l8cfprefshook.plist' ]" < /dev/null >/dev/null 2>&1; then
        CFPREFS_MARKER="$JBROOT/.liter8-cfprefsd-hook"
        DEV_KVER=$(sh_dev "$RPATH; uname -v" < /dev/null 2>/dev/null | tr -d '\r') || true
        if [[ "$DEV_KVER" == *T8020* ]]; then
            skip "A12 T8020 PPL lacks kernel-codesign-invalid; leaving $CFPREFS_MARKER unarmed so cfprefsd stays PPL-safe"
        else
            cfprefs_state=$(sh_dev "$RPATH
                m='$CFPREFS_MARKER'
                if [ -L \"\$m\" ]; then echo BAD
                elif [ ! -e \"\$m\" ]; then echo ABSENT
                else
                    set -- \$(ls -ln \"\$m\"); mode=\${1%[.+@]}
                    case \"\$mode\" in -*) ;; *) echo BAD; exit 0 ;; esac
                    case \"\$mode\" in ?????w*|????????w*) echo BAD; exit 0 ;; esac
                    [ \"\$3\" = 0 ] && echo OK || echo BAD
                fi" < /dev/null 2>/dev/null | tr -d '\r') || true
            if [[ "$cfprefs_state" == "OK" ]]; then
                ok "$CFPREFS_MARKER is armed (cfprefsd preference redirection active)"
            elif (( CHECK_ONLY )); then
                skip "PENDING: $CFPREFS_MARKER is ${cfprefs_state:-ABSENT}"
                FINALIZE_INCOMPLETE=1
            else
                sh_dev "$RPATH
                    mkdir -p '$JBROOT/var/mobile/Library/Preferences' '$JBROOT/var/root/Library/Preferences' &&
                    chown 501:501 '$JBROOT/var/mobile/Library/Preferences' &&
                    chmod 0755 '$JBROOT/var/mobile/Library/Preferences' '$JBROOT/var/root/Library/Preferences' &&
                    rm -f '$CFPREFS_MARKER' && touch '$CFPREFS_MARKER' && chown 0:0 '$CFPREFS_MARKER' && chmod 0644 '$CFPREFS_MARKER'" < /dev/null \
                    || die "could not arm $CFPREFS_MARKER"
                ok "armed $CFPREFS_MARKER (cfprefsd preference redirection)"
            fi
        fi
    fi
    # Unconditionally (including on A12 T8020) ensure mobile Library and
    # Preferences inside <jbroot>/var are owned by mobile (501:501) mode 0755 so
    # mobile processes (Preferences and coreauthd on 22H390) can persist
    # l8acm.master and com.liter8.passcode.db.
    rh_mobile_lib_probe() {
        sh_dev "$RPATH
            for d in '$JBROOT/var/mobile/Library' '$JBROOT/var/mobile/Library/Preferences'; do
                if [ -L \"\$d\" ]; then
                    echo \"FAULT:\$d(symlink)\"
                elif [ ! -e \"\$d\" ]; then
                    echo \"ABSENT:\$d\"
                elif [ ! -d \"\$d\" ]; then
                    echo \"FAULT:\$d(not-dir)\"
                else
                    set -- \$(ls -ldn \"\$d\" 2>/dev/null) || { echo \"FAULT:\$d(stat-err)\"; continue; }
                    m=\${1%[.+@]}
                    if [ \"\$m\" = 'drwxr-xr-x' ] && [ \"\$3\" = 501 ] && [ \"\$4\" = 501 ]; then
                        echo \"OK:\$d\"
                    else
                        echo \"BAD:\$d(\$m uid=\${3:-?}:\${4:-?})\"
                    fi
                fi
            done
            echo MOBILE_LIB_DONE" < /dev/null 2>/dev/null | tr -d '\r'
    }

    mobile_lib_state=$(rh_mobile_lib_probe) || true
    if ! print -r -- "$mobile_lib_state" | grep -qx 'MOBILE_LIB_DONE'; then
        if (( CHECK_ONLY )); then
            skip "INCOMPLETE: could not verify mobile Library directories under $JBROOT"
            FINALIZE_INCOMPLETE=1
        else
            die "could not verify mobile Library directories under $JBROOT"
        fi
    else
        mobile_lib_faults=(${(f)"$(print -r -- "$mobile_lib_state" | sed -n 's/^FAULT://p')"})
        mobile_lib_faults=(${mobile_lib_faults:#})
        mobile_lib_pending=(${(f)"$(print -r -- "$mobile_lib_state" | sed -n -e 's/^ABSENT://p' -e 's/^BAD://p')"})
        mobile_lib_pending=(${mobile_lib_pending:#})
        if (( ${#mobile_lib_faults} )); then
            if (( CHECK_ONLY )); then
                skip "INCOMPLETE: unsafe mobile Library path(s): ${mobile_lib_faults[*]}"
                FINALIZE_INCOMPLETE=1
            else
                die "unsafe mobile Library path(s): ${mobile_lib_faults[*]}"
            fi
        elif (( ${#mobile_lib_pending} )); then
            if (( CHECK_ONLY )); then
                skip "PENDING: mobile Library directories require 501:501 0755: ${mobile_lib_pending[*]}"
                FINALIZE_INCOMPLETE=1
            else
                sh_dev "$RPATH
                    if [ -L '$JBROOT/var/mobile' ]; then echo 'symlink mobile' >&2; exit 1; fi
                    if [ ! -e '$JBROOT/var/mobile' ]; then
                        mkdir -p '$JBROOT/var/mobile' && chown 501:501 '$JBROOT/var/mobile' && chmod 0755 '$JBROOT/var/mobile' || exit 1
                    elif [ ! -d '$JBROOT/var/mobile' ]; then
                        exit 1
                    fi
                    for d in '$JBROOT/var/mobile/Library' '$JBROOT/var/mobile/Library/Preferences'; do
                        if [ -L \"\$d\" ] || { [ -e \"\$d\" ] && [ ! -d \"\$d\" ]; }; then
                            echo \"unsafe path: \$d\" >&2
                            exit 1
                        fi
                    done
                    mkdir -p '$JBROOT/var/mobile/Library/Preferences' &&
                    chown 501:501 '$JBROOT/var/mobile/Library' '$JBROOT/var/mobile/Library/Preferences' &&
                    chmod 0755 '$JBROOT/var/mobile/Library' '$JBROOT/var/mobile/Library/Preferences'" < /dev/null \
                    || die "could not repair 501:501 0755 ownership on $JBROOT/var/mobile/Library and Preferences"
                mobile_lib_verify=$(rh_mobile_lib_probe) || true
                if ! print -r -- "$mobile_lib_verify" | grep -qx 'MOBILE_LIB_DONE' \
                    || print -r -- "$mobile_lib_verify" | grep -qE '^(FAULT|ABSENT|BAD):'; then
                    die "mobile Library ownership verification failed after repair"
                fi
                ok "verified and repaired 501:501 0755 ownership on $JBROOT/var/mobile/Library and Preferences"
            fi
        else
            ok "$JBROOT/var/mobile/Library and Preferences are 501:501 0755"
        fi
    fi
else
say "ElleKit package"
# Version and digest come from device/ellekit.pin, the same file fetch_payloads.sh
# checked on download.
. ./ellekit.pin
EK_DEB=payload/tweaks/ellekit.deb

# link:target, read out of the package itself rather than guessed:
#   ar x ellekit.deb && xz -dc data.tar.xz | tar tvf -
# lists all seven as symlinks with these targets. The pin carries a digest, so
# a version that changed them could not be installed without bumping the pin.
EK_LINKS=(
    "/var/jb/usr/lib/TweakLoader.dylib:/var/jb/usr/lib/ellekit/libinjector.dylib"
    "/var/jb/usr/lib/TweakInject.dylib:/var/jb/usr/lib/ellekit/libinjector.dylib"
    "/var/jb/usr/lib/libsubstrate.dylib:/var/jb/usr/lib/libellekit.dylib"
    "/var/jb/usr/lib/libhooker.dylib:/var/jb/usr/lib/libellekit.dylib"
    "/var/jb/usr/lib/libblackjack.dylib:/var/jb/usr/lib/libellekit.dylib"
    "/var/jb/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate:/var/jb/usr/lib/libellekit.dylib"
    "/var/jb/Library/MobileSubstrate/DynamicLibraries:/var/jb/usr/lib/TweakInject"
)

# What has to be true after this step whether or not it installed anything.
# A finalize interrupted between dpkg registering the package and this running
# leaves the competing boot script in place and the links unchecked, and the
# retry must not accept that state just because dpkg says "installed".
#
# Resolution alone is not the check. `[ -e ]` passed for a link repointed at any
# other existing file: aim TweakLoader.dylib at MobileSafety.dylib and the old
# check reported ElleKit complete while lhook dlopens the wrong image and no
# TweakInject payload loads at all. The target is compared, and a symlink is
# required, so a regular file left where the package wants a link is caught too.
#
# readlink is read once and cached: an absent tool prints nothing, which would
# read as "every target is wrong" instead of "this was not checked".
EK_READLINK=""
# Read once and cached. Its own function because ek_readlink_complaint needs the
# same answer, and because this must not print to ek_broken_links' stdout: that
# stdout IS the broken-link list and the callers word-split it, so a warning
# emitted there became fake broken links.
ek_probe_readlink() {
    [[ -n "$EK_READLINK" ]] && return 0
    EK_READLINK=$(sh_dev "$RPATH; command -v readlink >/dev/null && echo yes || echo no" | tr -d '\r')
}

ek_broken_links() {
    local bad=() spec link want got
    ek_probe_readlink
    for spec in $EK_LINKS; do
        link=${spec%%:*}
        want=${spec#*:}
        if [[ "$EK_READLINK" != yes ]]; then
            sh_dev "$RPATH; [ -e '$link' ]" >/dev/null 2>&1 || bad+=("$link")
            continue
        fi
        got=$(sh_dev "$RPATH; [ -L '$link' ] && [ -e '$link' ] && readlink '$link'" | tr -d '\r')
        [[ "$got" == "$want" ]] || bad+=("$link")
    done
    print -r -- "${bad[@]}"
}
EK_BOOT_SCRIPT=/var/jb/etc/rc.d/ellekit-loader
EK_BOOT_DIVERSION="$EK_BOOT_SCRIPT.liter8-disabled"

ek_boot_script_present() {
    sh_dev "$RPATH; [ -e '$EK_BOOT_SCRIPT' ]" >/dev/null 2>&1
}

# Divert the package's boot script instead of deleting it.
#
# Deleting it was a one-time act, so any later `dpkg -i`, apt reinstall or
# upgrade put it straight back: measured on device, a reinstall of the pinned
# deb recreates ellekit-loader as a symlink to usr/libexec/ellekit/loader. A
# local diversion survives that, because dpkg writes the package's copy to the
# diverted name and leaves rc.d alone. Confirmed on device: with the diversion
# added, the same reinstall left rc.d holding only the diverted name.
#
# The reason is not that the script would otherwise run. Nothing on this
# bootstrap executes /var/jb/etc/rc.d: there is no runner in jbboot.sh, no
# ElleKit launchd job, and the postinst invokes the loader directly at install
# time, which is the assertion failure dpkg prints and carries on from. An
# earlier comment here claimed it runs at every boot, which is wrong. What the
# diversion buys is that the removal stays done across package operations, that
# `dpkg -V` becomes a clean signal rather than permanently reporting one missing
# file, and that this is still correct if a future bootstrap does add a runner.
ek_divert_boot_script() {
    if sh_dev "$RPATH; dpkg-divert --list '$EK_BOOT_SCRIPT'" 2>/dev/null \
        | grep -q "$EK_BOOT_DIVERSION"; then
        return 0
    fi
    sh_dev "$RPATH; command -v dpkg-divert >/dev/null" >/dev/null 2>&1 || {
        # No dpkg-divert: fall back to the old removal rather than leaving the
        # competing script in place, and say that it will not stay removed.
        sh_dev "$RPATH; rm -f '$EK_BOOT_SCRIPT'" >/dev/null
        printf '    [!] no dpkg-divert on the device; removed the boot script without a diversion\n'
        printf '    [!] a package reinstall will put it back\n'
        return 0
    }
    sh_dev "$RPATH; dpkg-divert --divert '$EK_BOOT_DIVERSION' --rename --add '$EK_BOOT_SCRIPT'" \
        >/dev/null 2>&1 \
        || die "could not divert $EK_BOOT_SCRIPT"
    # --rename moves an existing file; nothing to move is equally fine, but the
    # path itself must be clear either way before this is called a success.
    sh_dev "$RPATH; rm -f '$EK_BOOT_SCRIPT'" >/dev/null
    ek_boot_script_present && die "$EK_BOOT_SCRIPT is still present after diverting it"
    return 0
}

# What `dpkg -V` says about the package's own files, one line per complaint.
#
# The link checks above verify where each name points, not what is at the other
# end, so a truncated or replaced libinjector.dylib passed every one of them
# while TweakLoader.dylib resolved to an unloadable image. This asks dpkg to
# compare its recorded md5sums instead, which covers every file the package
# owns rather than the handful this script would otherwise pick.
#
# Judged by output, not exit status: measured on device, `dpkg -V` exits 0 even
# while reporting a missing file. A device diverted by this script is expected
# to be silent; one finalized before the diversion existed reports exactly the
# boot script as missing, which is that older intended state and not damage.
# `|| true` because no complaints is the good case and the last grep exits 1 on
# empty output, which under `set -e` aborted finalize at the assignment without
# printing anything at all.
ek_package_complaints() {
    sh_dev "$RPATH; dpkg -V ellekit 2>&1" | tr -d '\r' \
        | grep -v "^missing[[:space:]]*$EK_BOOT_SCRIPT\$" \
        | grep -v '^[[:space:]]*$' || true
    ek_mode_complaints
    ek_mode_table_drift
    ek_readlink_complaint
    ek_dir_complaints
}

# The directories the files live in, which neither dpkg -V nor the mode table
# looks at. Measured on device with every content, link and mode check passing:
# /var/jb/usr/lib/TweakInject at mode 0777, from a third-party tweak's package
# shipping Library/MobileSubstrate/DynamicLibraries (a symlink to it here) as a
# directory entry. lhook loads what is there into root processes.
ek_dir_complaints() {
    sh_dev "$RPATH"'
for d in /var/jb/usr/lib /var/jb/usr/lib/TweakInject /var/jb/usr/lib/ellekit /var/jb/usr/share/doc/ellekit; do
    # -L first: -d follows the link, so a redirected TweakInject would pass.
    if [ -L "$d" ]; then echo "unsafe directory $d is a symlink"; continue; fi
    [ -d "$d" ] || { echo "unsafe directory $d is absent"; continue; }
    set -- $(ls -ldn "$d")
    case "${1%[.+@]}" in
        ?????w*)    echo "unsafe directory $d is group writable ($1)" ;;
        ????????w*) echo "unsafe directory $d is other writable ($1)" ;;
    esac
    [ "$3" = 0 ] || echo "unsafe directory $d is owned by uid $3"
done' < /dev/null | tr -d '\r'
}

# Modes and owners of the package's regular files, which dpkg -V does not look
# at: its only functional check is the stored MD5 digest, so `chmod 000` on
# ellekit/libinjector.dylib left every content and link check passing while no
# non-root process could load the injector. Measured on device before this
# existed: finalize --check reported complete and exited 0.
#
# The expected modes come out of the pinned archive rather than a list written
# here, so they cannot drift from the package. Regular files only: dpkg owns
# the symlinks' targets and ek_broken_links already covers the links.
# Expectations come from ellekit.pin, not from the archive in payload/.
#
# Reading them from the deb meant no deb, no checks: `fw finalize` does not
# fetch payloads, so on a fresh work directory the whole function returned
# early and said nothing was wrong. Measured on device: the loader at mode 000
# with no cached deb was reported complete, which is the common case rather
# than an edge one. It also meant device commands were built out of member
# names taken from a downloaded archive.
#
# Not `path` for the loop variable: in zsh that name is tied to $PATH, so
# declaring it local emptied PATH inside the function and ar and xz stopped
# resolving.
ek_mode_complaints() {
    local entry want member got
    for entry in ${(f)ELLEKIT_FILE_MODES}; do
        [[ -n "$entry" ]] || continue
        want=${entry%%:*}
        member=${entry#*:}
        got=$(sh_dev "$RPATH; ls -ln ${(q)member} 2>/dev/null" < /dev/null | tr -d '\r')
        [[ -n "$got" ]] || { print -r -- "absent $member"; continue; }
        [[ "${${got%% *}%[.+@]}" == "$want" && "${${(z)got}[3]}" == 0 ]] \
            || print -r -- "mode/owner $member is ${${(z)got}[1]} uid ${${(z)got}[3]}, expected $want uid 0"
    done
}

# Whenever the archive is here, the table has to agree with it, so bumping the
# pin cannot leave the table describing the version before it.
ek_mode_table_drift() {
    [[ -f "$EK_DEB" ]] || return 0
    local from_archive from_pin
    from_archive=$(tar tvf <(xz -dc < <(ar p "$EK_DEB" data.tar.xz)) 2>/dev/null \
        | sed -n 's|^\(-[rwxsStT-]*\) .* \./\(.*\)$|\1:/\2|p' | sort)
    from_pin=$(print -rl -- ${(f)ELLEKIT_FILE_MODES} | grep -v '^[[:space:]]*$' | sort)
    [[ "$from_archive" == "$from_pin" ]] \
        || print -r -- "ellekit.pin's ELLEKIT_FILE_MODES does not match $EK_DEB"
}

# An unverifiable link is not a verified one. Without readlink the fallback can
# only ask whether each name resolves, which accepts a loader repointed at any
# other existing file, so the absence of the verifier is itself a reason to
# call finalization incomplete rather than a warning to print and carry on.
ek_readlink_complaint() {
    ek_probe_readlink
    [[ "$EK_READLINK" == yes ]] \
        || print -r -- "link targets unverified: no readlink on the device PATH"
}

# Ask for the status, not the version. A removed package keeps its version in
# dpkg's database while its state is "deinstall ok config-files" and every one
# of its files is gone, so a non-empty version means "dpkg has heard of it",
# not "it is installed".
EK_STATE=$(sh_dev "$RPATH; dpkg-query -W -f='\${Version} \${Status}' ellekit 2>/dev/null" | tr -d '\r')
EK_INSTALLED=0
[[ "$EK_STATE" == *"install ok installed"* ]] && EK_INSTALLED=1

if (( EK_INSTALLED )) && [[ "${EK_STATE%% *}" != "$ELLEKIT_VER" ]]; then
    skip "ellekit ${EK_STATE%% *} is installed, but this tree pins $ELLEKIT_VER"
    FINALIZE_INCOMPLETE=1
elif (( EK_INSTALLED )); then
    EK_BAD=(${=$(ek_broken_links)})
    EK_COMPLAINTS=(${(f)"$(ek_package_complaints)"})
    EK_COMPLAINTS=(${EK_COMPLAINTS:#})
    if ek_boot_script_present || (( ${#EK_BAD} )) || (( ${#EK_COMPLAINTS} )); then
        if (( CHECK_ONLY )); then
            printf '    [=] ellekit %s installed but incomplete: %s\n' "$ELLEKIT_VER" \
                "$(ek_boot_script_present && print -n 'boot script present; ')${EK_BAD:+broken links: ${${(@)EK_BAD:t}[*]}; }${EK_COMPLAINTS:+${EK_COMPLAINTS[*]}}"
            FINALIZE_INCOMPLETE=1
        else
            ek_divert_boot_script
            EK_BAD=(${=$(ek_broken_links)})
            EK_COMPLAINTS=(${(f)"$(ek_package_complaints)"})
            EK_COMPLAINTS=(${EK_COMPLAINTS:#})
            if (( ${#EK_BAD} )) || (( ${#EK_COMPLAINTS} )); then
                # The links and the files behind them are the package's own, so
                # this step cannot repair them without guessing. Say what is
                # wrong and let the rest of finalize run: nothing after this
                # depends on them.
                (( ${#EK_BAD} )) && printf '    [!] ellekit is installed but these do not resolve: %s\n' \
                    "${${(@)EK_BAD:t}[*]}"
                (( ${#EK_COMPLAINTS} )) && printf '    [!] the installed package is not as expected: %s\n' \
                    "${EK_COMPLAINTS[*]}"
                printf '    [!] reinstall it: dpkg -i /var/root/ellekit.deb on the device\n'
                FINALIZE_INCOMPLETE=1
            else
                ok "ellekit $ELLEKIT_VER already installed; boot script diverted, links and package files checked"
            fi
        fi
    else
        skip "ellekit $ELLEKIT_VER already installed and complete"
    fi
elif [[ ! -f "$EK_DEB" ]]; then
    # An absent archive is two different states, and treating both as incomplete
    # made the optional ElleKit download mandatory one stage after provisioning
    # stopped requiring it: with only ellekit.space blocked, fetch and provision
    # both skip the tweak set by design, and `fw finalize` then still exited
    # nonzero with every required bootstrap and boot-job check passing.
    #
    # The loader on the device is what separates them. Present means
    # provisioning installed the tweak stack and the package is still owed:
    # without its dpkg record a tweak declaring Depends: mobilesubstrate cannot
    # be configured. Absent means there is no tweak stack to finish.
    if sh_dev "$RPATH; [ -e /var/jb/usr/lib/TweakLoader.dylib ]" >/dev/null 2>&1; then
        skip "the loader is installed but $EK_DEB is absent; run ./fetch_payloads.sh tweaks"
        skip "until then a tweak needing Depends: mobilesubstrate cannot configure"
        FINALIZE_INCOMPLETE=1
    else
        skip "no tweak stack provisioned and no $EK_DEB; tweak support is off, not unfinished"
    fi
elif (( CHECK_ONLY )); then
    skip "ellekit is not installed; this step would install $EK_DEB"
    FINALIZE_INCOMPLETE=1
else
    # Re-verify the pinned digest here, not only at fetch time. finalize is a
    # separate action that does not rerun the fetch, and this file has sat in a
    # mutable work directory since. dpkg runs maintainer scripts as root, so the
    # thing being handed to it gets checked immediately before the handover.
    EK_GOT_SHA=$(shasum -a 256 "$EK_DEB" | awk '{print $1}')
    [[ "$EK_GOT_SHA" == "$ELLEKIT_SHA" ]] \
        || die "$EK_DEB does not match the pinned digest; refusing to install. got $EK_GOT_SHA"
    # Unlinked first, for the reason the tweak staging paths are: tee follows a
    # symlink already sitting there and would overwrite its target as root, and
    # the readback below follows the same link so the digest check would agree.
    sh_dev "$RPATH; rm -f /var/root/ellekit.deb" >/dev/null \
        || die "could not clear the staging path on the device"
    sh_dev "$RPATH; tee /var/root/ellekit.deb >/dev/null" < "$EK_DEB" \
        || die "could not copy $EK_DEB to the device"
    # Hash the readback here, not on the device: shasum is not part of the
    # on-device tool set, and a missing tool returns empty rather than failing.
    EK_LANDED=$(sh_dev "$RPATH; cat /var/root/ellekit.deb" | shasum -a 256 | awk '{print $1}')
    [[ "$EK_LANDED" == "$ELLEKIT_SHA" ]] \
        || die "the copy on the device does not match the pinned digest: ${EK_LANDED:-nothing}"
    # Its postinst runs ElleKit's own loader, which asserts and dies here
    # because lhook already owns launchd. dpkg carries on and the install is
    # fine, so the exit status is not the thing to judge this by: ask dpkg.
    run_remote_dpkg_install /var/root/ellekit.deb 1
    EK_STATE=$(sh_dev "$RPATH; dpkg-query -W -f='\${Version} \${Status}' ellekit 2>/dev/null" | tr -d '\r')
    [[ "$EK_STATE" == *"install ok installed"* ]] \
        || die "ellekit did not register with dpkg: ${EK_STATE:-nothing}"
    [[ "${EK_STATE%% *}" == "$ELLEKIT_VER" ]] \
        || die "dpkg registered ellekit ${EK_STATE%% *}, expected $ELLEKIT_VER"
    # The package's own loader has no business competing with lhook, so its
    # boot script is diverted rather than deleted. See ek_divert_boot_script for
    # what that does and, more to the point, what it does not: nothing on this
    # bootstrap runs rc.d, so this is about the removal staying done across
    # package operations rather than about stopping a boot-time loader.
    ek_divert_boot_script
    EK_BAD=(${=$(ek_broken_links)})
    (( ${#EK_BAD} == 0 )) \
        || die "these do not resolve after installing ellekit: ${${(@)EK_BAD:t}[*]}"
    EK_COMPLAINTS=(${(f)"$(ek_package_complaints)"})
    EK_COMPLAINTS=(${EK_COMPLAINTS:#})
    (( ${#EK_COMPLAINTS} == 0 )) \
        || die "what was just installed is not as expected: ${EK_COMPLAINTS[*]}"
    ok "ellekit $ELLEKIT_VER installed, digest verified; all ${#EK_LINKS} names resolve; package files verified; boot script diverted"
fi

if want_irisin; then
    say "Irisin package"
    [[ -f ./irisin.pin ]] || die "irisin.pin is missing beside finalize.sh"
    . ./irisin.pin

    rl_locate_irisin_deb() {
        local candidate
        for candidate in "payload/$IRISIN_DEB" "payload/irisin.deb"; do
            if [[ -f "$candidate" ]]; then
                print -r -- "$candidate"
                return 0
            fi
        done
        return 1
    }

    rl_verify_irisin_app() {
        local rb_dir irisin_rb ents irisin_meta
        irisin_meta=$(sh_dev "$RPATH
            B='$JBROOT/Applications/$IRISIN_APP'
            [ -d \"\$B\" ] && [ ! -L \"\$B\" ] || { echo NO_DIR; exit 0; }
            set -- \$(ls -ldn \"\$B\")
            case \"\${1%[.+@]}\" in ?????w*|????????w*) echo DIR_WRITABLE; exit 0 ;; esac
            [ \"\$3\" = 0 ] || { echo DIR_UID; exit 0; }
            [ -f \"\$B/$IRISIN_BIN\" ] && [ ! -L \"\$B/$IRISIN_BIN\" ] || { echo NO_BIN; exit 0; }
            set -- \$(ls -ln \"\$B/$IRISIN_BIN\")
            [ \"\${1%[.+@]}\" = -rwxr-xr-x ] && [ \"\$3\" = 0 ] || { echo BIN_PERM; exit 0; }
            echo IRISIN_META_OK" < /dev/null 2>/dev/null | tr -d '\r') || return 1
        [[ "$irisin_meta" == *IRISIN_META_OK* ]] || return 1

        rb_dir=$(mktemp -d "${TMPDIR:-/tmp}/liter8-rl-irisin-rb.XXXXXX")
        irisin_rb="$rb_dir/$IRISIN_BIN"
        if ! sh_dev "$RPATH; cat '$JBROOT/Applications/$IRISIN_APP/$IRISIN_BIN'" < /dev/null > "$irisin_rb"; then
            rm -rf "$rb_dir"
            return 1
        fi
        sh_dev "$RPATH; cat '$JBROOT/Applications/$IRISIN_APP/Info.plist'" < /dev/null > "$rb_dir/Info.plist" 2>/dev/null || rm -f "$rb_dir/Info.plist"
        if ! codesign -v "$irisin_rb" >/dev/null 2>&1; then
            if [[ ! -s "$rb_dir/Info.plist" ]] || ! codesign -v --ignore-resources "$irisin_rb" >/dev/null 2>&1; then
                rm -rf "$rb_dir"
                return 1
            fi
        fi
        local cs_irisin
        cs_irisin=$(codesign -dv "$irisin_rb" 2>&1 || true)
        if [[ "$cs_irisin" != *"flags=0x2(adhoc)"* ]]; then
            rm -rf "$rb_dir"
            return 1
        fi
        if [[ -n "$LDID_HOST" ]]; then
            ents=$("$LDID_HOST" -e "$irisin_rb" 2>/dev/null || true)
            if print -r -- "$ents" | grep -q 'get-task-allow'; then
                rm -rf "$rb_dir"
                return 1
            fi
        fi
        rm -rf "$rb_dir"
        return 0
    }

    IRISIN_RL_STATE=$(sh_dev "$RPATH; dpkg-query -W -f='\${Version} \${Status}' ${(q)IRISIN_PKG} 2>/dev/null" < /dev/null | tr -d '\r') || true
    IRISIN_RL_INSTALLED=0
    [[ "$IRISIN_RL_STATE" == *"install ok installed"* || "$IRISIN_RL_STATE" == *"hold ok installed"* ]] && IRISIN_RL_INSTALLED=1

    if (( CHECK_ONLY )); then
        if (( IRISIN_RL_INSTALLED )) && [[ "${IRISIN_RL_STATE%% *}" != "$IRISIN_VER" ]]; then
            skip "INCOMPLETE: $IRISIN_PKG ${IRISIN_RL_STATE%% *} is installed, expected $IRISIN_VER"
            FINALIZE_INCOMPLETE=1
        elif (( IRISIN_RL_INSTALLED )); then
            if rl_verify_irisin_app && verify_irisin_helpers; then
                ok "$IRISIN_PKG $IRISIN_VER installed and verified in $JBROOT/Applications/$IRISIN_APP (with irisind helpers)"
            else
                skip "INCOMPLETE: $JBROOT/Applications/$IRISIN_APP/$IRISIN_BIN or irisind helpers missing, unsafe, or signature check failed"
                FINALIZE_INCOMPLETE=1
            fi
        else
            skip "PENDING: $IRISIN_PKG $IRISIN_VER is not installed"
            FINALIZE_INCOMPLETE=1
        fi
    else
        if (( IRISIN_RL_INSTALLED )) && [[ "${IRISIN_RL_STATE%% *}" == "$IRISIN_VER" ]] && rl_verify_irisin_app && verify_irisin_helpers; then
            bootstrap_irisind_if_present \
                || die "could not bootstrap wiki.qaq.irisind via irisin-install"
            skip "$IRISIN_PKG $IRISIN_VER already installed and verified"
        else
            IRISIN_DEB_HOST=$(rl_locate_irisin_deb) \
                || die "payload/$IRISIN_DEB is missing"
            IRISIN_GOT_SHA=$(shasum -a 256 "$IRISIN_DEB_HOST" | awk '{print $1}')
            [[ "$IRISIN_GOT_SHA" == "$IRISIN_SHA" ]] \
                || die "$IRISIN_DEB_HOST does not match pinned SHA-256 ($IRISIN_SHA); got $IRISIN_GOT_SHA"
            IRISIN_REMOTE_DEB="/var/root/$IRISIN_DEB"
            sh_dev "$RPATH; rm -f ${(q)IRISIN_REMOTE_DEB}" < /dev/null >/dev/null \
                || die "could not clear $IRISIN_REMOTE_DEB on device"
            sh_dev "$RPATH; tee ${(q)IRISIN_REMOTE_DEB} >/dev/null" < "$IRISIN_DEB_HOST" \
                || die "could not upload $IRISIN_DEB_HOST to device"
            IRISIN_RB_DIR=$(mktemp -d "${TMPDIR:-/tmp}/liter8-rl-irisin-deb.XXXXXX")
            if ! sh_dev "$RPATH; cat ${(q)IRISIN_REMOTE_DEB}" < /dev/null > "$IRISIN_RB_DIR/${IRISIN_DEB_HOST:t}"; then
                rm -rf "$IRISIN_RB_DIR"
                die "could not read back $IRISIN_REMOTE_DEB from device"
            fi
            IRISIN_LANDED=$(shasum -a 256 "$IRISIN_RB_DIR/${IRISIN_DEB_HOST:t}" | awk '{print $1}')
            if [[ "$IRISIN_LANDED" != "$IRISIN_SHA" ]] || ! cmp -s "$IRISIN_DEB_HOST" "$IRISIN_RB_DIR/${IRISIN_DEB_HOST:t}"; then
                rm -rf "$IRISIN_RB_DIR"
                die "device copy of ${IRISIN_DEB_HOST:t} failed SHA-256 readback check (${IRISIN_LANDED:-empty})"
            fi
            rm -rf "$IRISIN_RB_DIR"
            run_remote_dpkg_install "$IRISIN_REMOTE_DEB" 0
            IRISIN_RL_STATE=$(sh_dev "$RPATH; dpkg-query -W -f='\${Version} \${Status}' ${(q)IRISIN_PKG} 2>/dev/null" < /dev/null | tr -d '\r') || true
            [[ "$IRISIN_RL_STATE" == *"install ok installed"* || "$IRISIN_RL_STATE" == *"hold ok installed"* ]] \
                || die "$IRISIN_PKG did not register with dpkg: ${IRISIN_RL_STATE:-nothing}"
            [[ "${IRISIN_RL_STATE%% *}" == "$IRISIN_VER" ]] \
                || die "dpkg registered $IRISIN_PKG ${IRISIN_RL_STATE%% *}, expected $IRISIN_VER"
            rl_verify_irisin_app \
                || die "$JBROOT/Applications/$IRISIN_APP/$IRISIN_BIN verification failed after install"
            verify_irisin_helpers \
                || die "Irisin daemon helpers or wiki.qaq.irisind.plist verification failed after install"
            bootstrap_irisind_if_present \
                || die "could not bootstrap wiki.qaq.irisind via irisin-install"
            ok "$IRISIN_PKG $IRISIN_VER installed, digest verified, helpers verified, and $JBROOT/Applications/$IRISIN_APP verified"
        fi
    fi
fi

# Theos signs tweaks with ldid's default flags=0x0, and SpringBoard once silently
# refused those on this device (tweaksign/tweaksign.sh has the measurement). A
# later test on the same build loaded a plain Theos flags=0x0 build without it, and
# the cause of the refusal is unknown, so this stays as a safety net. dpkg runs the
# re-signer after every run that changes packages, so repo tweaks load without
# rebuilding; this installs it and runs it once for what is already there.
#
# Installed as liter8-tweaksign with no extension: dpkg ignores any file in
# dpkg.cfg.d whose name contains a dot, which is also why a .new staging copy
# there is never read.
say "tweak signing hook"
TS_SCRIPT=/var/jb/usr/libexec/liter8/tweaksign
TS_CFG=/var/jb/etc/dpkg/dpkg.cfg.d/liter8-tweaksign
TS_SCRIPT_SHA=$(shasum -a 256 tweaksign/tweaksign.sh | cut -d' ' -f1)
TS_CFG_SHA=$(shasum -a 256 tweaksign/liter8-tweaksign.cfg | cut -d' ' -f1)

# Content, and the owner and exact mode: dpkg runs the script as root on every
# install, and a third-party package has already loosened a directory's mode on
# this device, so a correct hash in a file another account can rewrite is not an
# installed hook. Modes come from ls -ln, the reliable reader here; a trailing
# ACL marker is dropped.
ts_installed() {
    local got
    got=$(sh_dev "$RPATH
        [ -f $TS_SCRIPT ] && [ ! -L $TS_SCRIPT ] && [ -f $TS_CFG ] && [ ! -L $TS_CFG ] || exit 1
        set -- \$(ls -ln $TS_SCRIPT); [ \"\${1%[.+@]}\" = -rwxr-xr-x ] && [ \"\$3\" = 0 ] || exit 1
        set -- \$(ls -ln $TS_CFG); [ \"\${1%[.+@]}\" = -rw-r--r-- ] && [ \"\$3\" = 0 ] || exit 1
        sha256sum $TS_SCRIPT $TS_CFG" < /dev/null 2>/dev/null) || return 1
    [[ "$got" == *"$TS_SCRIPT_SHA"* && "$got" == *"$TS_CFG_SHA"* ]]
}

# Names of TweakInject dylibs that are not ad-hoc, decided by the script in this
# tree rather than a copy of its rule, and without installing anything. The
# status is the script's, not a pipe's: --list exits 2 when ldid is missing, and
# an empty list from a failed run would read as "all signed".
ts_pending() {
    local out
    out=$(sh_dev "$RPATH; /var/jb/bin/sh -s -- --list" < tweaksign/tweaksign.sh) || return 1
    print -r -- "${out//$'\r'/}"
}

if ts_installed; then
    skip "re-sign hook already installed"
elif (( CHECK_ONLY )); then
    skip "PENDING: the dpkg re-sign hook is missing, differs from this tree, or is not root-owned 0755/0644"
    FINALIZE_INCOMPLETE=1
else
    sh_dev "$RPATH; mkdir -p ${TS_SCRIPT:h} && rm -f $TS_SCRIPT.new &&
        tee $TS_SCRIPT.new >/dev/null && chmod 0755 $TS_SCRIPT.new && mv -f $TS_SCRIPT.new $TS_SCRIPT" \
        < tweaksign/tweaksign.sh || die "could not install $TS_SCRIPT"
    sh_dev "$RPATH; mkdir -p ${TS_CFG:h} && rm -f $TS_CFG.new &&
        tee $TS_CFG.new >/dev/null && chmod 0644 $TS_CFG.new && mv -f $TS_CFG.new $TS_CFG" \
        < tweaksign/liter8-tweaksign.cfg || die "could not install $TS_CFG"
    ts_installed || die "the dpkg re-sign hook does not read back as installed"
    ok "dpkg re-signs TweakInject dylibs ad-hoc after every package change"
fi

# The bundled bootstrap has no ldid; it arrives with apt, for instance as a
# Sileo dependency. Its absence is not a finalize failure: tweaks are optional,
# and the dpkg run that installs ldid triggers the hook, which signs whatever is
# waiting. Asked as a yes/no so a dropped connection is not read as "absent".
TS_LDID=$(sh_dev "$RPATH; command -v ldid >/dev/null && echo HAVE_LDID || echo NO_LDID" \
    < /dev/null 2>/dev/null) || true
if [[ "$TS_LDID" == *NO_LDID* ]]; then
    skip "ldid is not installed yet; the hook re-signs tweaks once apt installs it (apt install ldid)"
elif [[ "$TS_LDID" != *HAVE_LDID* ]]; then
    (( CHECK_ONLY )) || die "could not ask the device whether ldid is installed"
    skip "INCOMPLETE: could not ask the device whether ldid is installed"
    FINALIZE_INCOMPLETE=1
elif ! TS_LIST=$(ts_pending); then
    (( CHECK_ONLY )) || die "could not check TweakInject signatures"
    skip "INCOMPLETE: could not check TweakInject signatures"
    FINALIZE_INCOMPLETE=1
else
    TS_PENDING=(${(f)TS_LIST})
    TS_PENDING=(${TS_PENDING:#})
    if (( ${#TS_PENDING} == 0 )); then
        ok "every TweakInject dylib is ad-hoc signed"
    elif (( CHECK_ONLY )); then
        skip "INCOMPLETE: not ad-hoc, so SpringBoard will not load them: ${TS_PENDING[*]}"
        FINALIZE_INCOMPLETE=1
    else
        sh_dev "$RPATH; $TS_SCRIPT" < /dev/null | sed 's/^/        /'
        TS_LIST=$(ts_pending) || die "could not re-check TweakInject signatures"
        TS_PENDING=(${(f)TS_LIST})
        TS_PENDING=(${TS_PENDING:#})
        (( ${#TS_PENDING} == 0 )) \
            || die "these TweakInject dylibs could not be re-signed: ${TS_PENDING[*]}"
        ok "re-signed the TweakInject dylibs that were not ad-hoc"
    fi
fi
fi

# Wrapper for /usr/local/bin/l8reboot. Installed under /var/jb/usr/bin (rootless)
# or <jbroot>/usr/bin (roothide) so terminal apps and scripts on the default PATH
# can run `l8reboot` directly without hardcoding /usr/local/bin, and verified by
# exact SHA-256 + root ownership + 0755 permissions on every finalize / --check pass.
say "userspace reboot wrapper"
L8REBOOT_WRAPPER_SRC=reboot/l8reboot-wrapper.sh
if [[ "$JB_MODE" == roothide ]]; then
    L8REBOOT_WRAPPER_DEV="$JBROOT/usr/bin/l8reboot"
else
    L8REBOOT_WRAPPER_DEV=/var/jb/usr/bin/l8reboot
fi
L8REBOOT_WRAPPER_SHA=$(shasum -a 256 "$L8REBOOT_WRAPPER_SRC" | awk '{print $1}')
[[ ${#L8REBOOT_WRAPPER_SHA} -eq 64 ]] \
    || die "could not compute SHA-256 of $L8REBOOT_WRAPPER_SRC"

l8reboot_wrapper_installed() {
    local meta readback got_sha
    meta=$(sh_dev "$RPATH
        [ -d '${L8REBOOT_WRAPPER_DEV:h}' ] && [ ! -L '${L8REBOOT_WRAPPER_DEV:h}' ] || exit 1
        [ -f '$L8REBOOT_WRAPPER_DEV' ] && [ ! -L '$L8REBOOT_WRAPPER_DEV' ] || exit 1
        set -- \$(ls -ln '$L8REBOOT_WRAPPER_DEV')
        [ \"\${1%[.+@]}\" = -rwxr-xr-x ] && [ \"\$3\" = 0 ] || exit 1
        echo META_OK" < /dev/null 2>/dev/null) || return 1
    [[ "$meta" == *META_OK* ]] || return 1
    readback=$(mktemp "${TMPDIR:-/tmp}/liter8-l8reboot-wrapper.XXXXXX")
    if ! sh_dev "$RPATH; [ -f '$L8REBOOT_WRAPPER_DEV' ] && [ ! -L '$L8REBOOT_WRAPPER_DEV' ] && cat '$L8REBOOT_WRAPPER_DEV'" \
        < /dev/null > "$readback" 2>/dev/null; then
        rm -f "$readback"
        return 1
    fi
    got_sha=$(shasum -a 256 "$readback" | awk '{print $1}')
    rm -f "$readback"
    [[ "$got_sha" == "$L8REBOOT_WRAPPER_SHA" ]]
}

if l8reboot_wrapper_installed; then
    skip "userspace reboot wrapper already installed"
elif (( CHECK_ONLY )); then
    skip "PENDING: $L8REBOOT_WRAPPER_DEV is missing, differs from $L8REBOOT_WRAPPER_SRC, or is not root-owned 0755"
    FINALIZE_INCOMPLETE=1
else
    sh_dev "$RPATH
        if [ -L '${L8REBOOT_WRAPPER_DEV:h}' ]; then echo 'symlink parent directory' >&2; exit 1; fi
        mkdir -p '${L8REBOOT_WRAPPER_DEV:h}' &&
        if [ -d '$L8REBOOT_WRAPPER_DEV' ]; then echo 'destination is a directory' >&2; exit 1; fi
        rm -f '$L8REBOOT_WRAPPER_DEV.new' &&
        tee '$L8REBOOT_WRAPPER_DEV.new' >/dev/null &&
        chown 0:0 '$L8REBOOT_WRAPPER_DEV.new' &&
        chmod 0755 '$L8REBOOT_WRAPPER_DEV.new' &&
        mv -f '$L8REBOOT_WRAPPER_DEV.new' '$L8REBOOT_WRAPPER_DEV'" \
        < "$L8REBOOT_WRAPPER_SRC" || die "could not install $L8REBOOT_WRAPPER_DEV"
    l8reboot_wrapper_installed \
        || die "$L8REBOOT_WRAPPER_DEV does not read back as installed"
    ok "userspace reboot wrapper installed at $L8REBOOT_WRAPPER_DEV ($L8REBOOT_WRAPPER_SHA)"
fi

# Injection is on by default: at every boot l8boot, run by the com.jbboot job,
# enables it once SpringBoard is up and resprings once, provided this file
# exists, root-owned and not group or other writable (the predicate every
# liter8 marker uses). lhookctl still turns it off or on for the current boot.
# Removing the file stops the boot-time enable; that is a choice, not a fault,
# so --check reports it rather than failing, and re-running finalize puts it back.
say "injection auto-enable"
AUTO_MARKER="$JBROOT/.lhook_autoenable"
auto_state=$(sh_dev "$RPATH
    [ -x /usr/local/bin/l8boot ] || echo NO_HELPER
    if [ -L '$AUTO_MARKER' ]; then echo BAD
    elif [ ! -e '$AUTO_MARKER' ]; then echo ABSENT
    else
        set -- \$(ls -ln '$AUTO_MARKER'); m=\${1%[.+@]}
        case \"\$m\" in -*) ;; *) echo BAD; exit 0 ;; esac
        case \"\$m\" in ?????w*|????????w*) echo BAD; exit 0 ;; esac
        [ \"\$3\" = 0 ] && echo OK || echo BAD
    fi" < /dev/null 2>/dev/null) || true

if [[ "$auto_state" == *NO_HELPER* ]]; then
    skip "INCOMPLETE: /usr/local/bin/l8boot is missing; re-provision from SSHRD so the boot job can enable injection and set up the SSH PATH"
    FINALIZE_INCOMPLETE=1
fi
if [[ "$auto_state" == *OK* ]]; then
    ok "on: injection is enabled at every boot once SpringBoard is up"
elif [[ "$auto_state" != *ABSENT* && "$auto_state" != *BAD* ]]; then
    (( CHECK_ONLY )) || die "could not read $AUTO_MARKER"
    skip "INCOMPLETE: could not read $AUTO_MARKER"
    FINALIZE_INCOMPLETE=1
elif (( CHECK_ONLY )) && [[ "$auto_state" == *ABSENT* ]]; then
    skip "off: $AUTO_MARKER is absent, so injection needs lhookctl enable each boot"
elif (( CHECK_ONLY )); then
    skip "INCOMPLETE: $AUTO_MARKER is not a root-owned file that only root can write; l8boot ignores it"
    FINALIZE_INCOMPLETE=1
else
    sh_dev "$RPATH; rm -f '$AUTO_MARKER' && touch '$AUTO_MARKER' && chown 0:0 '$AUTO_MARKER' && chmod 0644 '$AUTO_MARKER'" < /dev/null \
        || die "could not create $AUTO_MARKER"
    ok "on: created $AUTO_MARKER; injection is enabled at every boot once SpringBoard is up"
    # l8boot checked the marker before it existed, so enable this boot here;
    # the SpringBoard restart below then loads tweaks without a reboot.
    if sh_dev "$RPATH; '$JBROOT/usr/bin/lhookctl' enable" < /dev/null >/dev/null 2>&1; then
        ok "injection enabled for this boot"
    else
        skip "could not enable injection for this boot; run lhookctl enable or reboot"
    fi
fi

if (( WITH_SEP )); then
    say "live hardware SEP and iCloud shims (--with-sep)"
    if [[ "$JB_MODE" == roothide ]]; then
        SEP_BASE="$JBROOT"
    else
        SEP_BASE="/private/var/jb"
    fi
    sep_payload_out=$(sh_dev "$RPATH; SEP_JB='$JBROOT'"'
        for p in "$SEP_JB/usr/bin/l8sepbag" \
                 "$SEP_JB/usr/lib/TweakInject/l8ctkd.dylib" \
                 "$SEP_JB/usr/lib/TweakInject/l8ctkd.plist" \
                 "$SEP_JB/usr/lib/TweakInject/l8act.dylib" \
                 "$SEP_JB/usr/lib/TweakInject/l8act.plist" \
                 "$SEP_JB/usr/lib/TweakInject/l8icloud.dylib" \
                 "$SEP_JB/usr/lib/TweakInject/l8icloud.plist" \
                 "$SEP_JB/usr/lib/TweakInject/l8cdp.dylib" \
                 "$SEP_JB/usr/lib/TweakInject/l8cdp.plist"; do
            if [ -L "$p" ] || [ ! -f "$p" ]; then
                echo "FAULT:$p"
                continue
            fi
            if [ "$p" = "$SEP_JB/usr/bin/l8sepbag" ] && [ ! -x "$p" ]; then
                echo "FAULT:$p(not-exec)"
                continue
            fi
            set -- $(ls -ln "$p"); m=${1%[.+@]}
            case "$m" in ?????w*|????????w*) echo "FAULT:$p(writable)"; continue ;; esac
            [ "$3" = 0 ] || echo "FAULT:$p(uid=$3)"
        done
        echo PAYLOAD_CHECK_OK' < /dev/null 2>/dev/null | tr -d '\r') || true

    if ! print -r -- "$sep_payload_out" | grep -qx 'PAYLOAD_CHECK_OK'; then
        if (( CHECK_ONLY )); then
            skip "INCOMPLETE: could not verify --with-sep payloads on device"
            FINALIZE_INCOMPLETE=1
        else
            die "could not verify --with-sep payloads on device"
        fi
    else
        sep_payload_missing=$(print -r -- "$sep_payload_out" | sed -n 's/^FAULT://p' | tr '\n' ' ')
        if [[ -n "${sep_payload_missing// /}" ]]; then
            if (( CHECK_ONLY )); then
                skip "INCOMPLETE: missing or unsafe --with-sep payloads: ${sep_payload_missing}"
                FINALIZE_INCOMPLETE=1
            else
                die "missing or unsafe --with-sep payloads (${sep_payload_missing}); re-run fw provision --with-sep"
            fi
        else
            ok "all --with-sep TweakInject shims and l8sepbag are present and root-owned"
        fi
    fi

    SEP_BAG="$SEP_BASE/etc/l8sepbag.kb"
    sep_bag_state=$(sh_dev "$RPATH; p='$SEP_BAG'"'
        if [ -L "$p" ]; then echo BAD
        elif [ ! -e "$p" ]; then echo ABSENT
        elif [ ! -f "$p" ] || [ ! -s "$p" ]; then echo BAD
        else
            set -- $(ls -ln "$p"); m=${1%[.+@]}
            case "$m" in ?????w*|????????w*) echo BAD; exit 0 ;; esac
            [ "$3" = 0 ] && echo OK || echo BAD
        fi' < /dev/null 2>/dev/null | tr -d '\r') || true

    if (( CHECK_ONLY )); then
        if [[ "$sep_bag_state" == "OK" ]]; then
            ok "persistent SEPOS keybag present at $SEP_BAG"
        else
            skip "INCOMPLETE: persistent SEPOS keybag $SEP_BAG is ${sep_bag_state:-UNREADABLE}"
            FINALIZE_INCOMPLETE=1
        fi
    else
        # l8sepbag is idempotent: verifies an existing bag or creates one on live
        # hardware SEPOS. Fail closed before arming any markers if SEPOS is not live.
        sep_bag_out=$(sh_dev "$RPATH; mkdir -p '$SEP_BASE/etc' && '$JBROOT/usr/bin/l8sepbag' '$SEP_BAG'" < /dev/null 2>&1) \
            || die "l8sepbag failed (${sep_bag_out:-no output}); confirm the device booted with 'fw get-boot --with-sep'"
        ok "${sep_bag_out//$'\r'/}"
    fi

    for SEP_MARKER in "$SEP_BASE/.liter8-sep-ctkd" \
                      "$SEP_BASE/.liter8-real-activate" \
                      "$SEP_BASE/.liter8-icloud"; do
        m_state=$(sh_dev "$RPATH
            m='$SEP_MARKER'
            if [ -L \"\$m\" ]; then echo BAD
            elif [ ! -e \"\$m\" ]; then echo ABSENT
            else
                set -- \$(ls -ln \"\$m\"); mode=\${1%[.+@]}
                case \"\$mode\" in -*) ;; *) echo BAD; exit 0 ;; esac
                case \"\$mode\" in ?????w*|????????w*) echo BAD; exit 0 ;; esac
                [ \"\$3\" = 0 ] && echo OK || echo BAD
            fi" < /dev/null 2>/dev/null | tr -d '\r') || true
        if [[ "$m_state" == "OK" ]]; then
            ok "$SEP_MARKER is armed"
        elif [[ "$m_state" != "ABSENT" && "$m_state" != "BAD" ]]; then
            if (( CHECK_ONLY )); then
                skip "INCOMPLETE: could not inspect $SEP_MARKER"
                FINALIZE_INCOMPLETE=1
            else
                die "could not inspect $SEP_MARKER"
            fi
        elif (( CHECK_ONLY )); then
            skip "INCOMPLETE: $SEP_MARKER is $m_state"
            FINALIZE_INCOMPLETE=1
        else
            sh_dev "$RPATH; rm -f '$SEP_MARKER' && touch '$SEP_MARKER' && chown 0:0 '$SEP_MARKER' && chmod 0644 '$SEP_MARKER'" < /dev/null \
                || die "could not create $SEP_MARKER"
            ok "armed $SEP_MARKER"
        fi
    done

    if (( ! CHECK_ONLY )); then
        sh_dev "$RPATH; '$JBROOT/usr/bin/lhookctl' enable" < /dev/null >/dev/null 2>&1 \
            || die "could not enable lhook for this boot; cannot activate --with-sep shims"
        ok "injection session flag active for this boot"
    fi
fi

if [[ "$JB_MODE" != roothide ]]; then
    sync_staged_tweaks
fi

# Needed on BOTH --with-sep and SEP-less boots when the tweak stack is installed:
# appstored/installcoordinationd/installd persona resolution (l8persona),
# Safari/Files/fileproviderd Personal persona & path fix (l8files), and
# TrollStore Lite LaunchServices rebuild preservation (l8lsrebuild).
say "install persona, files, and LaunchServices rebuild shims"
if ! sh_dev "$RPATH; [ -e '$JBROOT/usr/lib/TweakLoader.dylib' ] || [ -e '$JBROOT/usr/lib/TweakInject/l8persona.dylib' ] || [ -e '$JBROOT/usr/lib/TweakInject/l8files.dylib' ] || [ -e '$JBROOT/usr/lib/TweakInject/l8lsrebuild.dylib' ]" < /dev/null >/dev/null 2>&1 && (( ! WITH_SEP )); then
    skip "tweak stack not installed; skipping l8persona/l8files/l8lsrebuild checks"
else
    install_tweak_out=$(sh_dev "$RPATH
        for p in '$JBROOT/usr/lib/TweakInject/l8persona.dylib' \\
                 '$JBROOT/usr/lib/TweakInject/l8persona.plist' \\
                 '$JBROOT/usr/lib/TweakInject/l8files.dylib' \\
                 '$JBROOT/usr/lib/TweakInject/l8files.plist' \\
                 '$JBROOT/usr/lib/TweakInject/l8lsrebuild.dylib' \\
                 '$JBROOT/usr/lib/TweakInject/l8lsrebuild.plist'; do
            if [ -L \"\$p\" ] || [ ! -f \"\$p\" ] || [ ! -s \"\$p\" ]; then
                echo \"FAULT:\$p\"
                continue
            fi
            set -- \$(ls -ln \"\$p\"); m=\${1%[.+@]}
            case \"\$m\" in ?????w*|????????w*) echo \"FAULT:\$p(writable)\"; continue ;; esac
            [ \"\$3\" = 0 ] || echo \"FAULT:\$p(uid=\$3)\"
        done
        echo PAYLOAD_CHECK_OK" < /dev/null 2>/dev/null | tr -d '\r') || true

    if ! print -r -- "$install_tweak_out" | grep -qx 'PAYLOAD_CHECK_OK'; then
        if (( CHECK_ONLY )); then
            skip "INCOMPLETE: could not verify l8persona/l8files/l8lsrebuild payloads on device"
            FINALIZE_INCOMPLETE=1
        else
            die "could not verify l8persona/l8files/l8lsrebuild payloads on device"
        fi
    else
        install_tweak_missing=$(print -r -- "$install_tweak_out" | sed -n 's/^FAULT://p' | tr '\n' ' ')
        if [[ -n "${install_tweak_missing// /}" ]]; then
            if (( CHECK_ONLY )); then
                skip "INCOMPLETE: missing or unsafe l8persona/l8files/l8lsrebuild payloads: ${install_tweak_missing}"
                FINALIZE_INCOMPLETE=1
            else
                die "missing or unsafe l8persona/l8files/l8lsrebuild payloads (${install_tweak_missing}); re-run fw provision"
            fi
        else
            ok "l8persona, l8files, and l8lsrebuild TweakInject payloads are present and root-owned"
        fi
    fi

    if [[ "$JB_MODE" == roothide ]]; then
        INSTALL_MARKERS=("$JBROOT/.liter8-persona" "$JBROOT/.liter8-files" "$JBROOT/.liter8-lsrebuild")
    else
        INSTALL_MARKERS=("/private/var/jb/.liter8-persona" "/private/var/jb/.liter8-files" "/private/var/jb/.liter8-lsrebuild")
    fi
    for TWEAK_MARKER in "${INSTALL_MARKERS[@]}"; do
        m_state=$(sh_dev "$RPATH
            m='$TWEAK_MARKER'
            if [ -L \"\$m\" ]; then echo BAD
            elif [ ! -e \"\$m\" ]; then echo ABSENT
            else
                set -- \$(ls -ln \"\$m\"); mode=\${1%[.+@]}
                case \"\$mode\" in -*) ;; *) echo BAD; exit 0 ;; esac
                case \"\$mode\" in ?????w*|????????w*) echo BAD; exit 0 ;; esac
                [ \"\$3\" = 0 ] && echo OK || echo BAD
            fi" < /dev/null 2>/dev/null | tr -d '\r') || true
        if [[ "$m_state" == "OK" ]]; then
            ok "$TWEAK_MARKER is armed"
        elif [[ "$m_state" != "ABSENT" && "$m_state" != "BAD" ]]; then
            if (( CHECK_ONLY )); then
                skip "INCOMPLETE: could not inspect $TWEAK_MARKER"
                FINALIZE_INCOMPLETE=1
            else
                die "could not inspect $TWEAK_MARKER"
            fi
        elif (( CHECK_ONLY )); then
            skip "INCOMPLETE: $TWEAK_MARKER is $m_state"
            FINALIZE_INCOMPLETE=1
        else
            sh_dev "$RPATH
                m='$TWEAK_MARKER'
                if [ -d \"\$m\" ]; then echo 'marker path is a directory' >&2; exit 1; fi
                rm -f \"\$m\" && touch \"\$m\" && chown 0:0 \"\$m\" && chmod 0644 \"\$m\"" < /dev/null \
                || die "could not create $TWEAK_MARKER"
            ok "armed $TWEAK_MARKER"
        fi
    done
fi

say "apt bootstrap dependencies"
# A fresh Procursus bootstrap leaves `essential` waiting for a dpkg-registered
# package manager (Sileo.app is initially staged outside dpkg) and `libkrw0`
# waiting for a `libkrw0-plugin`. Repairing them here when the device has
# network unblocks Sileo and `apt install` immediately without making offline
# finalization fail. `--no-remove` ensures a repair can only add packages.
if sh_dev "$RPATH; apt-get check" < /dev/null >/dev/null 2>&1; then
    ok "apt dependencies are satisfied"
elif ! want_sileo; then
    # Procursus `essential` depends on `org.coolstar.sileo | ... | openssh-server`,
    # and `wiki.qaq.irisin` does not declare `Provides:`. Never run
    # `apt-get install --fix-broken` here when Sileo is deselected, because APT
    # would silently pull unpinned, unsanitized `org.coolstar.sileo`.
    if (( CHECK_ONLY )); then
        skip "apt-get check reports unmet Procursus essential package-manager dependency (expected with LITER8_PKG_MANAGER=$PKG_MANAGER; Sileo not auto-installed)"
    else
        sh_dev "$RPATH; dpkg --configure --pending" < /dev/null >/dev/null 2>&1 || true
        if sh_dev "$RPATH; apt-get check" < /dev/null >/dev/null 2>&1; then
            ok "apt dependencies satisfied after finishing pending dpkg triggers"
        else
            skip "skipping apt --fix-broken with LITER8_PKG_MANAGER=$PKG_MANAGER so APT does not pull unpinned org.coolstar.sileo"
        fi
    fi
elif (( CHECK_ONLY )); then
    skip "apt has unmet bootstrap dependencies; connect Wi-Fi and re-run fw finalize or 'apt --fix-broken install'"
else
    sh_dev "$RPATH; dpkg --configure --pending" < /dev/null >/dev/null 2>&1 || true
    if sh_dev "$RPATH; apt-get check" < /dev/null >/dev/null 2>&1; then
        ok "apt dependencies satisfied after finishing pending dpkg triggers"
    elif ! sh_dev "$RPATH; apt-get update -o Acquire::Retries=1" < /dev/null >/dev/null 2>&1; then
        skip "device is offline; connect Wi-Fi and run 'apt --fix-broken install' (or re-run fw finalize) before installing packages"
    else
        if sh_dev "$RPATH
            DEBIAN_FRONTEND=noninteractive apt-get install -y --no-remove --fix-broken > /tmp/.liter8-apt.log 2>&1
            rc=\$?
            tail -6 /tmp/.liter8-apt.log
            rm -f /tmp/.liter8-apt.log
            exit \$rc" < /dev/null; then
            sh_dev "$RPATH
                if [ -f '$JBROOT/Applications/Sileo.app/giveMeRoot' ]; then
                    chown root:wheel '$JBROOT/Applications/Sileo.app/giveMeRoot'
                    chmod 4755 '$JBROOT/Applications/Sileo.app/giveMeRoot'
                fi" < /dev/null >/dev/null 2>&1 || true
            if sh_dev "$RPATH; apt-get check" < /dev/null >/dev/null 2>&1; then
                ok "broken bootstrap dependencies repaired"
            else
                skip "apt dependencies still need manual review ('apt --fix-broken install')"
            fi
        else
            skip "apt could not repair dependencies without removals; run 'apt --fix-broken install' on the device to review"
        fi
    fi
fi

say "one-time System application registration"
RH_ORPHAN_APPS_CLEANED=0
if [[ "$JB_MODE" == roothide ]]; then
    rh_parse_rootless_uicache_orphans() {
        python3 -c '
import re, sys

seen = set()
line_re = re.compile(r"^[^\s/:]+\s*:\s*((?:/private)?/var/jb/Applications/.+)$")
for raw in sys.stdin.read().splitlines():
    line = raw.strip()
    if not line:
        continue
    m = line_re.match(line)
    if not m:
        continue
    path = m.group(1).strip()
    if any(ord(c) < 32 or ord(c) == 127 for c in path):
        raise SystemExit(f"invalid control character in uicache -l path: {path!r}")
    prefix = "/private/var/jb/Applications/" if path.startswith("/private/var/jb/Applications/") else "/var/jb/Applications/"
    rel = path[len(prefix):]
    parts = rel.split("/")
    if not rel or path.endswith("/") or any(p in ("", ".", "..") for p in parts) or not parts[-1].endswith(".app"):
        raise SystemExit(f"unexpected rootless uicache -l bundle path: {path!r}")
    if path not in seen:
        seen.add(path)
        print(path)
'
    }

    # Reconcile orphaned rootless LaunchServices registrations independently of
    # $REGISTRATION_MARKER and before any container-app uicache -a guard.
    if ! rh_var_jb_clean=$(sh_dev '
        if [ ! -e /var/jb ] && [ ! -L /var/jb ] && [ ! -e /private/var/jb ] && [ ! -L /private/var/jb ]; then
            echo CLEAN
        else
            echo PRESENT
        fi' < /dev/null 2>/dev/null); then
        rh_var_jb_clean=""
    fi
    rh_var_jb_clean=${rh_var_jb_clean//$'\r'/}
    if [[ "$rh_var_jb_clean" != "CLEAN" ]]; then
        if (( CHECK_ONLY )); then
            skip "INCOMPLETE: /var/jb or /private/var/jb exists on real rootfs; refusing orphan rootless app check"
            FINALIZE_INCOMPLETE=1
        else
            die "/var/jb or /private/var/jb exists on real rootfs; refusing orphan rootless app cleanup"
        fi
    else
        rh_uicache_ok=1
        if rh_uicache_list=$(sh_dev "$RPATH; '$JBROOT/usr/bin/uicache' -l" < /dev/null 2>/dev/null); then
            rh_uicache_list=${rh_uicache_list//$'\r'/}
        else
            rh_uicache_ok=0
        fi
        if (( ! rh_uicache_ok )); then
            if (( CHECK_ONLY )); then
                skip "INCOMPLETE: could not query LaunchServices apps via uicache -l"
                FINALIZE_INCOMPLETE=1
            else
                die "could not query LaunchServices apps via uicache -l"
            fi
        else
            rh_orphan_parse_ok=1
            if ! rh_orphan_candidates_raw=$(print -r -- "$rh_uicache_list" | rh_parse_rootless_uicache_orphans 2>/dev/null); then
                rh_orphan_parse_ok=0
                if (( CHECK_ONLY )); then
                    skip "INCOMPLETE: could not parse uicache -l output for orphaned rootless apps"
                    FINALIZE_INCOMPLETE=1
                else
                    die "failed to parse uicache -l output for orphaned rootless apps"
                fi
            fi
            if (( rh_orphan_parse_ok )); then
                rh_orphan_candidates=(${(f)rh_orphan_candidates_raw})
                rh_orphan_candidates=(${rh_orphan_candidates:#})
                rh_orphan_apps=()
                rh_orphan_disk_conflict=0
                for reg_path in "${rh_orphan_candidates[@]}"; do
                    reg_disk_state=$(sh_dev "$RPATH; if [ ! -e ${(q)reg_path} ] && [ ! -L ${(q)reg_path} ]; then echo ABSENT; else echo PRESENT; fi" < /dev/null 2>/dev/null | tr -d '\r') || reg_disk_state="ERR"
                    if [[ "$reg_disk_state" == "ABSENT" ]]; then
                        rh_orphan_apps+=("$reg_path")
                    elif [[ "$reg_disk_state" == "PRESENT" ]]; then
                        rh_orphan_disk_conflict=1
                        if (( CHECK_ONLY )); then
                            skip "INCOMPLETE: rootless LaunchServices entry $reg_path exists on disk in roothide mode"
                            FINALIZE_INCOMPLETE=1
                        else
                            die "rootless LaunchServices entry $reg_path unexpectedly exists on disk; refusing uicache -u"
                        fi
                    else
                        rh_orphan_disk_conflict=1
                        if (( CHECK_ONLY )); then
                            skip "INCOMPLETE: could not verify disk absence of $reg_path"
                            FINALIZE_INCOMPLETE=1
                        else
                            die "could not verify disk absence of $reg_path"
                        fi
                    fi
                done
                if (( ! rh_orphan_disk_conflict )); then
                    if (( ${#rh_orphan_apps} == 0 )); then
                        ok "no orphaned rootless LaunchServices apps registered"
                    elif (( CHECK_ONLY )); then
                        skip "PENDING: orphaned rootless LaunchServices app(s): ${rh_orphan_apps[*]}"
                        FINALIZE_INCOMPLETE=1
                    else
                        for reg_path in "${rh_orphan_apps[@]}"; do
                            rootfs_reg_path="/rootfs$reg_path"
                            sh_dev "$RPATH; '$JBROOT/usr/bin/uicache' -u ${(q)rootfs_reg_path}" < /dev/null \
                                || die "failed to unregister orphaned rootless app $reg_path via uicache -u"
                        done
                        rh_post_uicache_list=$(sh_dev "$RPATH; '$JBROOT/usr/bin/uicache' -l" < /dev/null 2>/dev/null) \
                            || die "could not re-verify LaunchServices apps via uicache -l after orphan cleanup"
                        rh_post_uicache_list=${rh_post_uicache_list//$'\r'/}
                        rh_remaining_raw=$(print -r -- "$rh_post_uicache_list" | rh_parse_rootless_uicache_orphans) \
                            || die "failed to parse uicache -l output during orphan cleanup verification"
                        rh_remaining=(${(f)rh_remaining_raw})
                        rh_remaining=(${rh_remaining:#})
                        (( ${#rh_remaining} == 0 )) \
                            || die "orphaned rootless LaunchServices app(s) still registered after uicache -u: ${rh_remaining[*]}"
                        RH_ORPHAN_APPS_CLEANED=1
                        ok "unregistered orphaned rootless LaunchServices app(s): ${rh_orphan_apps[*]}"
                    fi
                fi
            fi
        fi
    fi

    if sh_dev "$RPATH; [ -f '$REGISTRATION_MARKER' ]" >/dev/null 2>&1; then
        skip "System apps already registered"
    elif (( CHECK_ONLY )); then
        skip "PENDING: System applications have not been registered by Liter8"
        FINALIZE_INCOMPLETE=1
    else
        container_app=$(sh_dev "$RPATH
            find /var/containers/Bundle/Application -mindepth 2 -maxdepth 2 \
                -name '*.app' -not -path '*/.jbroot-*/*' -print -quit 2>/dev/null" | tr -d '\r')
        [[ -z "$container_app" ]] \
            || die "container app already exists at $container_app; refusing one-time uicache -a"

        sh_dev "$RPATH
            '$JBROOT/usr/bin/uicache' -a &&
            touch '$REGISTRATION_MARKER' && chmod 0644 '$REGISTRATION_MARKER'" \
            || die "System application registration failed"
        ok "System applications registered; completion marker written"
    fi

    if want_sileo; then
        if sh_dev "$RPATH; [ -f '$SILEO_REG_MARKER' ]" >/dev/null 2>&1; then
            skip "Sileo.app already registered with Procursus uicache"
        elif (( CHECK_ONLY )); then
            skip "PENDING: $JBROOT/Applications/Sileo.app has not been registered with uicache -p"
            FINALIZE_INCOMPLETE=1
        else
            sh_dev "$RPATH
                [ -d '$JBROOT/Applications/Sileo.app' ] &&
                '$JBROOT/usr/bin/uicache' -p '$JBROOT/Applications/Sileo.app' &&
                touch '$SILEO_REG_MARKER' && chmod 0644 '$SILEO_REG_MARKER'" \
                || die "Sileo.app registration via uicache -p failed"
            ok "Sileo.app registered via uicache -p"
        fi
    fi
else
    if sh_dev "$RPATH; [ -f '$REGISTRATION_MARKER' ]" >/dev/null 2>&1; then
        skip "already completed"
    elif (( CHECK_ONLY )); then
        skip "PENDING: System applications have not been registered by Liter8"
        FINALIZE_INCOMPLETE=1
    else
        # A rebuild is proven for the fresh beta-4 System-app population, but it is
        # unsafe after user/container bundles exist. Refuse instead of guessing.
        container_app=$(sh_dev "$RPATH
            find /var/containers/Bundle/Application -mindepth 2 -maxdepth 2 \
                -name '*.app' -print -quit 2>/dev/null" | tr -d '\r')
        [[ -z "$container_app" ]] \
            || die "container app already exists at $container_app; refusing one-time uicache -a"

        sh_dev "$RPATH
            /var/jb/usr/bin/uicache -a &&
            touch '$REGISTRATION_MARKER' && chmod 0644 '$REGISTRATION_MARKER'" \
            || die "System application registration failed"
        ok "System applications registered; completion marker written"
    fi
fi

if want_irisin; then
    if sh_dev "$RPATH; [ -f '$IRISIN_REG_MARKER' ]" >/dev/null 2>&1; then
        skip "$IRISIN_APP already registered with uicache"
    elif (( CHECK_ONLY )); then
        skip "PENDING: $JBROOT/Applications/$IRISIN_APP has not been registered with uicache -p"
        FINALIZE_INCOMPLETE=1
    else
        sh_dev "$RPATH
            [ -d '$JBROOT/Applications/$IRISIN_APP' ] &&
            '$JBROOT/usr/bin/uicache' -p '$JBROOT/Applications/$IRISIN_APP' &&
            touch '$IRISIN_REG_MARKER' && chown 0:0 '$IRISIN_REG_MARKER' && chmod 0644 '$IRISIN_REG_MARKER'" \
            || die "$IRISIN_APP registration via uicache -p failed"
        ok "$IRISIN_APP registered via uicache -p"
    fi
fi

say "setuid binaries and /private/var mount"
cur_mounts=$(sh_dev '/sbin/mount' < /dev/null 2>/dev/null || true)
var_mount_line=$(print -r -- "$cur_mounts" | grep -E ' on /private/var \(' | head -n 1 || true)
if [[ -z "$var_mount_line" ]]; then
    if (( CHECK_ONLY )); then
        skip "INCOMPLETE: could not read /private/var mount flags from /sbin/mount"
        FINALIZE_INCOMPLETE=1
    else
        skip "WARNING: could not read /private/var mount flags from /sbin/mount"
    fi
elif print -r -- "$var_mount_line" | grep -qE '[(, ]nosuid([, )]|$)'; then
    if (( CHECK_ONLY )); then
        skip "PENDING: /private/var is mounted nosuid ($var_mount_line); run without --check or '/usr/local/bin/l8boot suid'"
        FINALIZE_INCOMPLETE=1
    elif sh_dev '[ -x /usr/local/bin/l8boot ]' < /dev/null >/dev/null 2>&1; then
        l8boot_suid_out=$(sh_dev '/usr/local/bin/l8boot suid 2>&1' < /dev/null || true)
        [[ -n "$l8boot_suid_out" ]] && print -r -- "${l8boot_suid_out//$'\r'/}" | sed 's/^/        /'
        after_mounts=$(sh_dev '/sbin/mount' < /dev/null 2>/dev/null || true)
        after_var_line=$(print -r -- "$after_mounts" | grep -E ' on /private/var \(' | head -n 1 || true)
        if [[ -n "$after_var_line" ]] && print -r -- "$after_var_line" | grep -qE '[(, ]nosuid([, )]|$)'; then
            skip "WARNING: /private/var remains mounted nosuid after 'l8boot suid' (apfs.kext may reject remount on this build); continuing without aborting finalize"
        else
            ok "/private/var remounted without nosuid"
        fi
    else
        skip "WARNING: /private/var is mounted nosuid, and /usr/local/bin/l8boot is missing or not executable; re-provision jbtools"
    fi
else
    ok "/private/var mounted without nosuid"
fi

if [[ "$JB_MODE" == roothide ]]; then
    SETUID_JBROOT="$JBROOT"
    GIVEMEROOT_PATH="$JBROOT/Applications/Sileo.app/giveMeRoot"
    RO_GIVEMEROOT=""
else
    SETUID_JBROOT="/private/var/jb"
    GIVEMEROOT_PATH="/Applications/Sileo.app/giveMeRoot"
    RO_GIVEMEROOT="$GIVEMEROOT_PATH"
fi

setuid_probe=$(sh_dev "$RPATH
    REPAIR=$(( 1 - CHECK_ONLY ))
    RO_GMR='$RO_GIVEMEROOT'
    for p in '$SETUID_JBROOT/usr/bin/sudo' \\
             '$SETUID_JBROOT/usr/bin/su' \\
             '$SETUID_JBROOT/usr/bin/passwd' \\
             '$SETUID_JBROOT/usr/bin/login' \\
             '$SETUID_JBROOT/usr/bin/chpass' \\
             '$SETUID_JBROOT/usr/bin/newgrp' \\
             '$SETUID_JBROOT/usr/bin/quota' \\
             '$SETUID_JBROOT/usr/sbin/shshd' \\
             '$GIVEMEROOT_PATH'; do
        if [ -L \"\$p\" ]; then
            echo \"FAULT:\$p(symlink)\"
            continue
        fi
        if [ ! -e \"\$p\" ]; then
            echo \"ABSENT:\$p\"
            continue
        fi
        if [ ! -f \"\$p\" ]; then
            echo \"FAULT:\$p(not-regular)\"
            continue
        fi
        set -- \$(ls -ln \"\$p\" 2>/dev/null) || { echo \"FAULT:\$p(stat-err)\"; continue; }
        m=\${1%[.+@]}
        if [ -n \"\$RO_GMR\" ] && [ \"\$p\" = \"\$RO_GMR\" ]; then
            if [ \"\$m\" = '-rwsr-xr-x' ] && [ \"\$3\" = 0 ] && { [ \"\$4\" = 0 ] || [ \"\$4\" = 80 ]; }; then
                echo \"OK:\$p\"
            else
                echo \"FAULT:\$p(\$m uid=\${3:-?}:\${4:-?},read-only-system-rerun-provision)\"
            fi
            continue
        fi
        if [ \"\$m\" = '-rwsr-xr-x' ] && [ \"\$3\" = 0 ] && [ \"\$4\" = 0 ]; then
            echo \"OK:\$p\"
        elif [ \"\$m\" = '-rwsr-xr-x' ] && [ \"\$3\" = 0 ] && [ \"\$REPAIR\" -eq 0 ]; then
            echo \"OK:\$p\"
        elif [ \"\$REPAIR\" -eq 1 ]; then
            chown 0:0 \"\$p\" && chmod 4755 \"\$p\" || { echo \"FAULT:\$p(repair-failed)\"; continue; }
            set -- \$(ls -ln \"\$p\" 2>/dev/null) || { echo \"FAULT:\$p(stat-err)\"; continue; }
            m=\${1%[.+@]}
            if [ \"\$m\" = '-rwsr-xr-x' ] && [ \"\$3\" = 0 ]; then
                echo \"REPAIRED:\$p\"
            else
                echo \"FAULT:\$p(\$m uid=\${3:-?}:\${4:-?})\"
            fi
        else
            echo \"FAULT:\$p(\$m uid=\${3:-?}:\${4:-?})\"
        fi
    done
    for spec in 'f:0440:-r--r-----:$SETUID_JBROOT/etc/sudoers' \\
                'd:0750:drwxr-x---:$SETUID_JBROOT/etc/sudoers.d' \\
                'f:0644:-rw-r--r--:$SETUID_JBROOT/etc/sudoers.d/procursus'; do
        kind=\${spec%%:*}; rest=\${spec#*:}
        oct=\${rest%%:*}; rest=\${rest#*:}
        want_m=\${rest%%:*}; p=\${rest#*:}
        if [ -L \"\$p\" ]; then
            echo \"FAULT:\$p(symlink)\"
            continue
        fi
        if [ ! -e \"\$p\" ]; then
            continue
        fi
        if [ \"\$kind\" = 'd' ] && [ ! -d \"\$p\" ]; then
            echo \"FAULT:\$p(not-dir)\"
            continue
        elif [ \"\$kind\" = 'f' ] && [ ! -f \"\$p\" ]; then
            echo \"FAULT:\$p(not-regular)\"
            continue
        fi
        set -- \$(ls -ldn \"\$p\" 2>/dev/null) || { echo \"FAULT:\$p(stat-err)\"; continue; }
        m=\${1%[.+@]}
        if [ \"\$m\" = \"\$want_m\" ] && [ \"\$3\" = 0 ] && [ \"\$4\" = 0 ]; then
            echo \"OK:\$p\"
        elif [ \"\$m\" = \"\$want_m\" ] && [ \"\$3\" = 0 ] && [ \"\$REPAIR\" -eq 0 ]; then
            echo \"OK:\$p\"
        elif [ \"\$REPAIR\" -eq 1 ]; then
            chown 0:0 \"\$p\" && chmod \"\$oct\" \"\$p\" || { echo \"FAULT:\$p(repair-failed)\"; continue; }
            set -- \$(ls -ldn \"\$p\" 2>/dev/null) || { echo \"FAULT:\$p(stat-err)\"; continue; }
            m=\${1%[.+@]}
            if [ \"\$m\" = \"\$want_m\" ] && [ \"\$3\" = 0 ]; then
                echo \"REPAIRED:\$p\"
            else
                echo \"FAULT:\$p(\$m uid=\${3:-?}:\${4:-?})\"
            fi
        else
            echo \"FAULT:\$p(\$m uid=\${3:-?}:\${4:-?})\"
        fi
    done
    echo SETUID_CHECK_DONE" < /dev/null 2>/dev/null | tr -d '\r') || true

if ! print -r -- "$setuid_probe" | grep -qx 'SETUID_CHECK_DONE'; then
    if (( CHECK_ONLY )); then
        skip "INCOMPLETE: could not verify setuid binaries and sudoers permissions on device"
        FINALIZE_INCOMPLETE=1
    else
        die "could not verify setuid binaries and sudoers permissions on device"
    fi
else
    suid_faults=(${(f)"$(print -r -- "$setuid_probe" | sed -n 's/^FAULT://p')"})
    suid_faults=(${suid_faults:#})
    suid_repaired=(${(f)"$(print -r -- "$setuid_probe" | sed -n 's/^REPAIRED://p')"})
    suid_repaired=(${suid_repaired:#})
    suid_ok=(${(f)"$(print -r -- "$setuid_probe" | sed -n 's/^OK://p')"})
    suid_ok=(${suid_ok:#})
    if (( ${#suid_faults} )); then
        if (( CHECK_ONLY )); then
            skip "INCOMPLETE: setuid/sudoers permission fault(s): ${suid_faults[*]}"
            FINALIZE_INCOMPLETE=1
        else
            die "setuid/sudoers verification or repair failed: ${suid_faults[*]}"
        fi
    else
        if (( ${#suid_repaired} )); then
            ok "repaired setuid/sudoers permissions (${#suid_repaired} repaired, ${#suid_ok} already ok)"
        elif (( ${#suid_ok} )); then
            ok "verified setuid binaries and sudoers permissions (${#suid_ok} ok)"
        else
            skip "no setuid binaries or sudoers entries found to verify"
        fi
    fi
fi

say "automatic boot job"
# Report each prerequisite independently. The old all-or-nothing expression
# blamed the token and persona when only the persistent wallpaper watcher was
# absent, which hid the actual RC failure during first device validation.
boot_log_grep="/var/mobile/jbboot.log"
[[ "$JB_MODE" == roothide ]] && boot_log_grep="/rootfs/var/mobile/jbboot.log"
boot_job=$(sh_dev "$RPATH
    log=/var/mobile/jbboot.log
    log_grep=$boot_log_grep
    [ -s \"\$log\" ] && grep -q 'persona 99 created' \"\$log_grep\" && echo PERSONA_OK
    [ -s \"\$log\" ] && grep -q 'icon read token ready' \"\$log_grep\" &&
        [ -s /private/var/tmp/sbext.token ] && echo TOKEN_OK
    /bin/ps aux | grep -q '[p]fwatch' && echo WATCHER_OK" \
    2>/dev/null | tr -d '\r')
if print -r -- "$boot_job" | grep -q '^PERSONA_OK$'; then
    ok "persona 99 recorded"
else
    skip "INCOMPLETE: jbboot did not create persona 99"
    FINALIZE_INCOMPLETE=1
fi
if print -r -- "$boot_job" | grep -q '^TOKEN_OK$'; then
    ok "icon read token recorded"
else
    skip "INCOMPLETE: jbboot did not create the icon read token"
    FINALIZE_INCOMPLETE=1
fi
if print -r -- "$boot_job" | grep -q '^WATCHER_OK$'; then
    ok "PosterBoard repair watcher running"
else
    skip "INCOMPLETE: PosterBoard repair watcher is not running"
    FINALIZE_INCOMPLETE=1
fi

if [[ "$JB_MODE" == roothide ]]; then
    RH_LEAK_CHECKS="/var/jb /private/var/jb /Applications/Sileo.app /tmp/bin /tmp/usr/bin"
    want_irisin && RH_LEAK_CHECKS="$RH_LEAK_CHECKS /Applications/$IRISIN_APP"
    leak_probe=$(sh_dev "$RPATH
        for p in $RH_LEAK_CHECKS; do
            if [ -e \"\$p\" ] || [ -L \"\$p\" ]; then
                echo \"LEAK:\$p\"
            fi
        done
        echo LEAK_CHECK_OK" < /dev/null 2>/dev/null) || true
    leak_probe=${leak_probe//$'\r'/}
    if ! print -r -- "$leak_probe" | grep -q '^LEAK_CHECK_OK$'; then
        skip "INCOMPLETE: could not verify absence of forbidden non-RootHide paths"
        FINALIZE_INCOMPLETE=1
    else
        leak_paths=$(print -r -- "$leak_probe" | sed -n 's/^LEAK://p')
        if [[ -n "${leak_paths// /}" ]]; then
            skip "INCOMPLETE: forbidden non-RootHide path(s) present: ${leak_paths//$'\n'/ }"
            FINALIZE_INCOMPLETE=1
        else
            ok "no static /var/jb, /Applications/Sileo.app, or /tmp/{bin,usr/bin} paths present"
        fi
    fi
fi

# Explicit opt-in passcode stack rearm. Default finalize behavior never arms
# .liter8-localauth: an existing com.liter8.passcode.db may mean the user
# deliberately disarmed the passcode stack. --rearm-passcode overrides that
# only when requested and l8localauth.dylib is installed.
if [[ "$JB_MODE" == roothide ]]; then
    LOCALAUTH_MARKER="$JBROOT/.liter8-localauth"
else
    LOCALAUTH_MARKER="/private/var/jb/.liter8-localauth"
fi
LOCALAUTH_DYLIB="$JBROOT/usr/lib/TweakInject/l8localauth.dylib"

trusted_marker_on_device() {
    local marker_path="$1"
    sh_dev "$RPATH; m=${(q)marker_path}; [ ! -L \"\$m\" ] && [ -f \"\$m\" ] && { set -- \$(ls -ln \"\$m\"); mode=\${1%[.+@]}; case \"\$mode\" in ?????w*|????????w*) exit 1 ;; esac; [ \"\$3\" = 0 ]; }" < /dev/null >/dev/null 2>&1
}

if (( REARM_PASSCODE )); then
    say "passcode stack rearm (--rearm-passcode)"
    rearm_probe=$(sh_dev "$RPATH
        D='$LOCALAUTH_DYLIB'
        M='$LOCALAUTH_MARKER'
        if [ ! -f \"\$D\" ] || [ -L \"\$D\" ]; then echo DYLIB_MISSING; exit 0; fi
        if [ -L \"\$M\" ] || [ -d \"\$M\" ]; then echo MARKER_UNSAFE; exit 0; fi
        if [ ! -e \"\$M\" ]; then echo ABSENT; exit 0; fi
        if [ ! -f \"\$M\" ]; then echo MARKER_UNSAFE; exit 0; fi
        set -- \$(ls -ln \"\$M\" 2>/dev/null) || { echo PROBE_ERR; exit 0; }
        m=\${1%[.+@]}
        case \"\$m\" in ?????w*|????????w*) echo MARKER_UNTRUSTED; exit 0 ;; esac
        [ \"\$3\" = 0 ] && echo ARMED || echo MARKER_UNTRUSTED" < /dev/null 2>/dev/null | tr -d '\r') || rearm_probe="PROBE_ERR"
    case "$rearm_probe" in
        ARMED)
            ok "$LOCALAUTH_MARKER already armed (--rearm-passcode)"
            ;;
        ABSENT)
            if (( CHECK_ONLY )); then
                skip "PENDING: --rearm-passcode requested but $LOCALAUTH_MARKER is not armed"
                FINALIZE_INCOMPLETE=1
            else
                sh_dev "$RPATH
                    umask 022 && : > '$LOCALAUTH_MARKER' &&
                    chown -h 0:0 '$LOCALAUTH_MARKER' && chmod 0644 '$LOCALAUTH_MARKER'" < /dev/null \
                    || die "could not arm $LOCALAUTH_MARKER"
                trusted_marker_on_device "$LOCALAUTH_MARKER" \
                    || die "armed $LOCALAUTH_MARKER failed verification"
                ok "armed $LOCALAUTH_MARKER (--rearm-passcode)"
            fi
            ;;
        DYLIB_MISSING)
            if (( CHECK_ONLY )); then
                skip "PENDING: --rearm-passcode requested but $LOCALAUTH_DYLIB is not installed"
                FINALIZE_INCOMPLETE=1
            else
                skip "skipped --rearm-passcode: $LOCALAUTH_DYLIB is not installed"
            fi
            ;;
        MARKER_UNSAFE)
            if (( CHECK_ONLY )); then
                skip "INCOMPLETE: unsafe $LOCALAUTH_MARKER path for --rearm-passcode"
                FINALIZE_INCOMPLETE=1
            else
                die "unsafe $LOCALAUTH_MARKER path; refusing --rearm-passcode"
            fi
            ;;
        MARKER_UNTRUSTED)
            if (( CHECK_ONLY )); then
                skip "INCOMPLETE: $LOCALAUTH_MARKER exists but is not a root-owned 0644 regular file"
                FINALIZE_INCOMPLETE=1
            else
                die "$LOCALAUTH_MARKER exists but is not a root-owned 0644 regular file; refusing --rearm-passcode"
            fi
            ;;
        *)
            if (( CHECK_ONLY )); then
                skip "INCOMPLETE: could not verify passcode stack state for --rearm-passcode"
                FINALIZE_INCOMPLETE=1
            else
                die "could not verify passcode stack state for --rearm-passcode"
            fi
            ;;
    esac
fi

say "AssistiveTouch"
# The d79ap Home button is a haptic sensor behind the SEP, and this boot runs
# without the SEP: the button reports nothing, and a Touch ID board has no
# gesture navigation, so Setup cannot be dismissed without AssistiveTouch.
# The flag lives in the mobile user's Accessibility preferences, and cfprefsd
# caches that file, so the edit is pulled to the Mac, merged with plistlib and
# pushed back, followed by a cfprefsd and assistivetouchd restart. The
# SpringBoard restart below then surfaces the button. Removing the keys turns
# AssistiveTouch off again; that is a choice, so --check reports it rather
# than failing, and re-running finalize puts them back.
ASSISTIVE_PLIST=/var/mobile/Library/Preferences/com.apple.Accessibility.plist
ASSISTIVE_TOUCH_NEEDS_RESTART=0
if (( ! ENABLE_ASSISTIVE_TOUCH )); then
    skip "AssistiveTouch is not required for this board"
else
    ASSISTIVE_TMP=$(mktemp -d) || die "could not create a local AssistiveTouch staging directory"
    ASSISTIVE_LOCAL="$ASSISTIVE_TMP/accessibility.plist"
    # A fresh erase install may not have the file yet; an existing one must
    # parse, or the state is unexpected and the run stops instead of guessing.
    assistive_probe_remote_plist "$ASSISTIVE_PLIST"
    allow_empty=0
    if [[ "$assistive_present" == yes ]]; then
        sh_dev "[ ! -L $ASSISTIVE_PLIST ] && [ -f $ASSISTIVE_PLIST ] && cat $ASSISTIVE_PLIST" \
            > "$ASSISTIVE_LOCAL" 2>/dev/null \
            || die "could not pull $ASSISTIVE_PLIST"
    else
        : > "$ASSISTIVE_LOCAL"
        allow_empty=1
    fi
    if (( CHECK_ONLY )); then
        state=$(python3 - "$ASSISTIVE_LOCAL" <<'PY'
import plistlib, sys
try:
    with open(sys.argv[1], "rb") as fh:
        data = plistlib.load(fh)
    enabled = data.get("AssistiveTouchEnabledBySystem") is True and data.get("AssistiveTouchEnabled") is True
except Exception:
    enabled = None
print("ON" if enabled else "OFF")
PY
)
        rm -rf "$ASSISTIVE_TMP"
        ASSISTIVE_TMP=
        if [[ "$state" == ON ]]; then
            ok "on: AssistiveTouch is enabled for the mobile user"
        else
            skip "INCOMPLETE: AssistiveTouch is not enabled; run without --check"
            FINALIZE_INCOMPLETE=1
        fi
    else
        if ! python3 - "$ASSISTIVE_LOCAL" "$allow_empty" <<'PY'
import os, plistlib, sys
path, allow_empty = sys.argv[1], sys.argv[2] == "1"
try:
    with open(path, "rb") as fh:
        data = plistlib.load(fh)
except Exception as error:
    if allow_empty and os.path.getsize(path) == 0:
        data = {}
    else:
        raise SystemExit(f"unparsable Accessibility plist: {error}")
data["AssistiveTouchEnabledBySystem"] = True
data["AssistiveTouchEnabled"] = True
with open(path, "wb") as fh:
    plistlib.dump(data, fh)
with open(path, "rb") as fh:
    check = plistlib.load(fh)
assert check["AssistiveTouchEnabledBySystem"] is True
assert check["AssistiveTouchEnabled"] is True
PY
        then
            die "could not merge the AssistiveTouch keys into the pulled plist"
        fi
        assistive_push_plist_atomically "$ASSISTIVE_LOCAL" "$ASSISTIVE_PLIST"
        sh_dev "$RPATH; '$JBROOT/usr/bin/killall' cfprefsd 2>/dev/null; '$JBROOT/usr/bin/killall' assistivetouchd 2>/dev/null; :" \
            < /dev/null >/dev/null 2>&1
        ASSISTIVE_TOUCH_NEEDS_RESTART=1
        ok "on: AssistiveTouch enabled for the mobile user"
        rm -rf "$ASSISTIVE_TMP"
        ASSISTIVE_TMP=
    fi
fi

if (( CHECK_ONLY )); then
    if (( ${FINALIZE_INCOMPLETE:-0} )); then
        printf '\n    post-boot finalization is incomplete; run without --check\n'
        exit 1
    fi
    printf '\n    post-boot finalization is complete\n'
    exit 0
fi

if (( ${FINALIZE_INCOMPLETE:-0} )); then
    # d79ap cannot navigate Setup without the overlay. Persistent work above
    # may still be incomplete, but a successfully installed Accessibility
    # preference must be surfaced before returning control to the operator.
    if (( ASSISTIVE_TOUCH_NEEDS_RESTART )); then
        restart_springboard
        ASSISTIVE_TOUCH_NEEDS_RESTART=0
    fi
    die "persistent setup completed, but the automatic boot job is unhealthy"
fi

# Restart only after every persistent result has been verified. SpringBoard is
# not responsible for SSH, so the remote command should return normally while
# the UI restarts and rereads the rebuilt application database. Restart
# iconservicesagent alongside SpringBoard so systemhook.dylib loads into it.
say "SpringBoard and iconservicesagent restart"
sh_dev "$RPATH; '$JBROOT/usr/bin/killall' -9 SpringBoard && { '$JBROOT/usr/bin/killall' -9 iconservicesagent 2>/dev/null || true; }" \
    || die "could not restart SpringBoard"
ok "SpringBoard and iconservicesagent restart requested"

say "install, files, and persona daemon restart"
LSD_RESTARTED=0
if sh_dev "$RPATH; '$JBROOT/usr/bin/lhookctl' status 2>/dev/null | grep -q '^enabled'" < /dev/null >/dev/null 2>&1; then
    sh_dev "$RPATH; '$JBROOT/usr/bin/killall' -9 installd installcoordinationd appstored 2>/dev/null || true" < /dev/null
    ok "restarted installd, installcoordinationd, and appstored under lhook"
    if [[ "$JB_MODE" == roothide ]] && sh_dev "$RPATH; [ -f '$JBROOT/.liter8-roothide-hooks' ]" < /dev/null >/dev/null 2>&1; then
        sh_dev "$RPATH; '$JBROOT/usr/bin/killall' -9 lsd 2>/dev/null || true" < /dev/null
        LSD_RESTARTED=1
        ok "restarted lsd under lhook (l8roothidehooks armed)"
    fi
    if [[ "$JB_MODE" == roothide ]] && sh_dev "$RPATH; [ -f '$JBROOT/.liter8-cfprefsd-hook' ]" < /dev/null >/dev/null 2>&1; then
        sh_dev "$RPATH; '$JBROOT/usr/bin/killall' -9 cfprefsd 2>/dev/null || true" < /dev/null
        ok "restarted cfprefsd under lhook (l8cfprefshook armed)"
    fi
    if [[ "$JB_MODE" == roothide ]]; then
        FILES_MARKER="$JBROOT/.liter8-files"
    else
        FILES_MARKER="/private/var/jb/.liter8-files"
    fi
    if trusted_marker_on_device "$FILES_MARKER"; then
        sh_dev "$RPATH; '$JBROOT/usr/bin/killall' -9 fileproviderd bird com.apple.CloudDocs.iCloudDriveFileProvider BrowserEngineKit.Intermediary 2>/dev/null || true" < /dev/null
        ok "restarted fileproviderd and CloudDocs/Safari download helpers under lhook"
    fi
    if trusted_marker_on_device "$LOCALAUTH_MARKER"; then
        # finalize consumes the marker by default; it never arms one unless
        # --rearm-passcode is passed explicitly. Arming during transplant
        # happens only when the dylib is installed and com.liter8.passcode.db
        # is absent: an existing DB means the user may have deliberately
        # disarmed the passcode stack, so default re-arming here would
        # silently override that. (Note: Settings "Turn Passcode Off" calls
        # l8_passcode_store_clear(), which unlinks the DB while leaving
        # .liter8-localauth intact; disabling the tweak itself requires
        # removing <jbroot>/.liter8-localauth*.)
        # Both markers are read as root-owned, non-symlink regular files.
        sh_dev "$RPATH; '$JBROOT/usr/bin/killall' -9 coreauthd 2>/dev/null || true" < /dev/null
        ok "restarted coreauthd under lhook (l8localauth armed)"
        # The passcode UI host builds LACSUnmanagedExtractablePassword before
        # replying to coreauthd, and an already-running Preferences holds the
        # old passcode-stack code too. killall is a no-op when a process is
        # not running (both are launched on demand), so this is safe either way.
        sh_dev "$RPATH; '$JBROOT/usr/bin/killall' -9 LocalAuthenticationUIService Preferences 2>/dev/null || true" < /dev/null
        ok "restarted LocalAuthenticationUIService and Preferences under lhook (l8localauth armed)"
    fi
else
    skip "injection is disabled for this boot; installd, installcoordinationd, appstored, and fileproviderd were not restarted"
fi
if [[ "$JB_MODE" == roothide ]] && (( ${RH_ORPHAN_APPS_CLEANED:-0} )) && (( ! LSD_RESTARTED )); then
    sh_dev "$RPATH; '$JBROOT/usr/bin/killall' -9 lsd 2>/dev/null || true" < /dev/null
    ok "restarted lsd after orphaned rootless LaunchServices app cleanup"
fi

if (( WITH_SEP )); then
    say "SEP and iCloud daemon restart (--with-sep)"
    sh_dev "$RPATH; '$JBROOT/usr/bin/killall' -9 ctkd mobileactivationd akd accountsd Preferences 2>/dev/null || true" < /dev/null
    ok "restarted ctkd, mobileactivationd, akd, accountsd, and Preferences under lhook"
fi

printf '\n[+] Liter8 post-boot finalization complete\n'
