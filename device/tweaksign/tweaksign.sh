#!/bin/sh
#
# Re-sign TweakInject dylibs (and in RootHide mode, ellekit and
# PreferenceBundles Mach-Os) ad-hoc. Installed by finalize.sh to
# /var/jb/usr/libexec/liter8/tweaksign (rootless) or
# <jbroot>/usr/libexec/liter8/tweaksign (roothide), run by dpkg after every run
# that changes packages and once by finalize itself.
#
# Theos, and so most repo tweaks, signs with ldid's default flags=0x0. Measured on
# n104 24B5099f: SpringBoard refuses such a dylib and ElleKit's injector discards
# the dlopen error, so the tweak silently never loads, while a plain process loads
# the same file and the same dylib signed ad-hoc (flags=0x2) loads in SpringBoard.
# Upstream RootHide ellekit_1.2-3 also ships flags=0x0 and requires flags=0x2.
#
# Only a binary with a slice that is not ad-hoc is touched, so liter8's own
# tweaks and anything already ad-hoc stay byte-identical. A re-signed file no
# longer matches dpkg's recorded md5, so dpkg -V reports it; that is expected.
#
# --list prints the names that need signing and changes nothing. finalize.sh
# --check pipes this file over ssh to use it, so the rule exists in one place.
#
# As the dpkg hook it never exits non-zero on missing ldid or per-file signing
# issues: a failing post-invoke hook makes dpkg report an error, which would
# break apt and Sileo installs over a signing problem. --list exits 2 when ldid
# is missing, so finalize can say why.

# The boot job and dpkg can hand us a bare PATH, so do not depend on an
# external tool to find ourselves: $0 is enough, pwd is a shell builtin.
case "$0" in
    */*) SELF_DIR=${0%/*} ;;
    *)   SELF_DIR=. ;;
esac

PATH="${PATH:+$PATH:}/usr/bin:/bin:/usr/sbin:/sbin"

is_jbroot_name() {
    name=$1
    case "$name" in
        .jbroot-[0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F]) ;;
        *) return 1 ;;
    esac
    hex=${name#.jbroot-}
    [ "$hex" = "0000000000000000" ] && return 1
    b7=${hex%??????????????}; rest=${hex#??}
    b6=${rest%????????????}; rest=${rest#??}
    b5=${rest%??????????}; rest=${rest#??}
    b4=${rest%????????}; rest=${rest#??}
    b3=${rest%??????}; rest=${rest#??}
    b2=${rest%????}; rest=${rest#??}
    b1=${rest%??}
    b0=${rest#??}
    xor=$(( (0x$b7 ^ 0x$b6 ^ 0x$b5 ^ 0x$b4 ^ 0x$b3 ^ 0x$b2 ^ 0x$b1) & 0xFF ))
    [ "$xor" -eq "$((0x$b0))" ]
}

is_real_jbroot_dir() {
    d=$1
    [ -n "$d" ] && [ -d "$d" ] || return 1
    if [ -L "$d" ]; then
        # Under Procursus-roothide (e.g. dpkg hooks), roothideinit.dylib
        # virtualizes lstat(<jbroot>) as a symlink to "/".
        [ "$(readlink "$d" 2>/dev/null)" = "/" ] && [ -f "$d/.thebootstrapped" ] || return 1
    fi
    return 0
}

JBROOT=/var/jb
ROOTHIDE_MODE=0

case "${0##*/}" in
    tweaksign|tweaksign.sh)
        SCRIPT_DIR=$(cd "$SELF_DIR" 2>/dev/null && pwd -L) || {
            echo "liter8 tweaksign: cannot resolve script directory for '$0'" >&2
            exit 1
        }
        [ -n "$SCRIPT_DIR" ] || {
            echo "liter8 tweaksign: empty script directory for '$0'" >&2
            exit 1
        }
        case "$SCRIPT_DIR" in
            */usr/libexec/liter8)
                CANDIDATE=${SCRIPT_DIR%/usr/libexec/liter8}
                if [ "$CANDIDATE" = "/var/jb" ] || [ "$CANDIDATE" = "/private/var/jb" ]; then
                    JBROOT=$CANDIDATE
                    ROOTHIDE_MODE=0
                elif is_real_jbroot_dir "$CANDIDATE" \
                    && is_jbroot_name "${CANDIDATE##*/}"; then
                    JBROOT=$CANDIDATE
                    ROOTHIDE_MODE=1
                else
                    echo "liter8 tweaksign: invalid jbroot path '$CANDIDATE'" >&2
                    exit 1
                fi
                ;;
        esac
        ;;
esac

# jbroot last so a bootstrap tool is only used when the system lacks it: the
# jbroot copies are iOS binaries and are not runnable from every caller.
PATH="$PATH:$JBROOT/usr/bin:$JBROOT/bin"
DIR="$JBROOT/usr/lib/TweakInject"
LIST_ONLY=0
[ "${1:-}" = --list ] && LIST_ONLY=1

# ldid ships with the Procursus bootstrap. Without it ldid -h prints nothing and
# every dylib would look unsigned, so stop instead of guessing. The message must
# not read like success: nothing was checked and nothing was re-signed, and the
# tweaks that needed it will silently not load.
if ! command -v ldid >/dev/null 2>&1; then
    {
        echo "liter8 tweaksign: WARNING: ldid not found in $PATH"
        echo "liter8 tweaksign: WARNING: NOTHING was checked or re-signed; tweaks needing an ad-hoc signature will not load"
        echo "liter8 tweaksign: fix by installing ldid (apt install ldid) into $JBROOT/usr/bin"
    } >&2
    [ "$LIST_ONLY" = 1 ] && exit 2
    exit 0
fi

# True when ldid reports no signature or any slice whose flags lack adhoc.
needs_signing() {
    slices=$(ldid -h "$1" 2>/dev/null | grep 'CodeDirectory')
    [ -z "$slices" ] && return 0
    printf '%s\n' "$slices" | grep -qv 'adhoc'
}

# The CodeDirectory identifier, or nothing for an unsigned file.
identifier_of() {
    ldid -h "$1" 2>/dev/null | sed -n 's/^Identifier=//p' | sed -n '1p'
}

# True when $1 begins with a 64-bit or universal Mach-O magic header.
is_macho() {
    magic=$(od -A n -t x1 -N 4 "$1" 2>/dev/null | tr -d ' \n\t')
    case "$magic" in
        feedfacf|cffaedfe|cafebabe|bebafeca) return 0 ;;
    esac
    return 1
}

# Return 4-digit octal mode (e.g. 0755, 4755, 2755, 6755) for a regular file
# via `ls -ln` (portable across Darwin and Procursus without stat -f/-c drift).
file_mode_octal() {
    _fmo_line=$(ls -ln "$1" 2>/dev/null) || return 1
    set -- $_fmo_line
    _fmo_m=${1%[.+@]}
    case "$_fmo_m" in
        -?????????) ;;
        *) return 1 ;;
    esac
    _fmo_r=${_fmo_m#?}
    _fmo_u_part=${_fmo_r%??????}
    _fmo_rest=${_fmo_r#???}
    _fmo_g_part=${_fmo_rest%???}
    _fmo_o_part=${_fmo_rest#???}
    _fmo_sp=0 _fmo_u=0 _fmo_g=0 _fmo_o=0
    case "$_fmo_u_part" in r*) _fmo_u=$((_fmo_u + 4)) ;; esac
    case "$_fmo_u_part" in ?w*) _fmo_u=$((_fmo_u + 2)) ;; esac
    case "$_fmo_u_part" in
        ??x) _fmo_u=$((_fmo_u + 1)) ;;
        ??s) _fmo_u=$((_fmo_u + 1)); _fmo_sp=$((_fmo_sp + 4)) ;;
        ??S) _fmo_sp=$((_fmo_sp + 4)) ;;
    esac
    case "$_fmo_g_part" in r*) _fmo_g=$((_fmo_g + 4)) ;; esac
    case "$_fmo_g_part" in ?w*) _fmo_g=$((_fmo_g + 2)) ;; esac
    case "$_fmo_g_part" in
        ??x) _fmo_g=$((_fmo_g + 1)) ;;
        ??s) _fmo_g=$((_fmo_g + 1)); _fmo_sp=$((_fmo_sp + 2)) ;;
        ??S) _fmo_sp=$((_fmo_sp + 2)) ;;
    esac
    case "$_fmo_o_part" in r*) _fmo_o=$((_fmo_o + 4)) ;; esac
    case "$_fmo_o_part" in ?w*) _fmo_o=$((_fmo_o + 2)) ;; esac
    case "$_fmo_o_part" in
        ??x) _fmo_o=$((_fmo_o + 1)) ;;
        ??t) _fmo_o=$((_fmo_o + 1)); _fmo_sp=$((_fmo_sp + 1)) ;;
        ??T) _fmo_sp=$((_fmo_sp + 1)) ;;
    esac
    printf '%d%d%d%d\n' "$_fmo_sp" "$_fmo_u" "$_fmo_g" "$_fmo_o"
}

SUGID_LOST=0

process_macho() {
    target=$1
    label=$2
    [ -f "$target" ] && [ ! -L "$target" ] || return 0
    needs_signing "$target" || return 0

    name=${target##*/}
    if [ "$LIST_ONLY" = 1 ]; then
        echo "$label"
        return 0
    fi
    orig_mode=$(file_mode_octal "$target") || {
        echo "liter8 tweaksign: could not inspect mode of $label" >&2
        return 0
    }
    is_suid=0
    is_sgid=0
    case "$orig_mode" in [4567]???) is_suid=1 ;; esac
    case "$orig_mode" in [2367]???) is_sgid=1 ;; esac

    # Signed as a copy and renamed into place, so a process loading the tweak
    # at this moment sees either the old file or the finished one.
    tmp="$target.liter8-sign"
    rm -f "$tmp" "$tmp.xml"
    cp -p "$target" "$tmp" || { echo "liter8 tweaksign: could not copy $label" >&2; return 0; }

    # Keep the identity it was signed with: the identifier, which a designated
    # requirement can name, and any entitlements, which ldid -S without a file
    # would drop. Only an unsigned file takes its name as the identifier.
    ident=$(identifier_of "$target")
    [ -n "$ident" ] || ident=$name
    ents=$(ldid -e "$target" 2>/dev/null)
    if [ -n "$ents" ]; then
        printf '%s\n' "$ents" > "$tmp.xml"
        ldid -S"$tmp.xml" -Cadhoc -I"$ident" "$tmp"
        rc=$?
        rm -f "$tmp.xml"
    else
        ldid -S -Cadhoc -I"$ident" "$tmp"
        rc=$?
    fi

    if [ "$rc" -ne 0 ] || needs_signing "$tmp" || [ "$(identifier_of "$tmp")" != "$ident" ]; then
        echo "liter8 tweaksign: could not re-sign $label, left as it was" >&2
        rm -f "$tmp"
        return 0
    fi
    if [ "$is_suid" = 1 ] || [ "$is_sgid" = 1 ]; then
        chmod "$orig_mode" "$tmp" 2>/dev/null || true
        tmp_mode=$(file_mode_octal "$tmp" || true)
        if [ "$tmp_mode" != "$orig_mode" ] \
            || { [ "$is_suid" = 1 ] && [ ! -u "$tmp" ]; } \
            || { [ "$is_sgid" = 1 ] && [ ! -g "$tmp" ]; }; then
            echo "liter8 tweaksign: setuid/setgid mode lost on $label (expected $orig_mode, got ${tmp_mode:-unknown}), left as it was" >&2
            rm -f "$tmp"
            SUGID_LOST=1
            return 1
        fi
    fi
    if mv -f "$tmp" "$target"; then
        if [ "$is_suid" = 1 ] || [ "$is_sgid" = 1 ]; then
            final_mode=$(file_mode_octal "$target" || true)
            if [ "$final_mode" != "$orig_mode" ] \
                || { [ "$is_suid" = 1 ] && [ ! -u "$target" ]; } \
                || { [ "$is_sgid" = 1 ] && [ ! -g "$target" ]; }; then
                echo "liter8 tweaksign: setuid/setgid mode lost after install on $label (expected $orig_mode, got ${final_mode:-unknown})" >&2
                SUGID_LOST=1
                return 1
            fi
        fi
        echo "liter8 tweaksign: re-signed $label ad-hoc"
    fi
}

for dylib in "$DIR"/*.dylib; do
    if [ "$ROOTHIDE_MODE" = 1 ]; then
        process_macho "$dylib" "usr/lib/TweakInject/${dylib##*/}" || SUGID_LOST=1
    else
        process_macho "$dylib" "${dylib##*/}" || SUGID_LOST=1
    fi
done

if [ "$ROOTHIDE_MODE" = 1 ]; then
    for dylib in "$JBROOT/usr/lib/ellekit"/*.dylib; do
        process_macho "$dylib" "usr/lib/ellekit/${dylib##*/}" || SUGID_LOST=1
    done

    process_macho "$JBROOT/usr/lib/libellekit.dylib" "usr/lib/libellekit.dylib" || SUGID_LOST=1

    process_macho "$JBROOT/usr/lib/roothidepatch.dylib" "usr/lib/roothidepatch.dylib" || SUGID_LOST=1

    if [ -d "$JBROOT/usr/lib/DynamicPatches" ] && [ ! -L "$JBROOT/usr/lib/DynamicPatches" ]; then
        for dylib in "$JBROOT/usr/lib/DynamicPatches"/*.dylib; do
            process_macho "$dylib" "usr/lib/DynamicPatches/${dylib##*/}" || SUGID_LOST=1
        done
    fi

    if [ -d "$JBROOT/Library/PreferenceBundles" ] && [ ! -L "$JBROOT/Library/PreferenceBundles" ]; then
        find "$JBROOT/Library/PreferenceBundles" -type f \
            ! -name '*.liter8-sign' ! -name '*.liter8-sign.xml' | {
            sub_lost=0
            while IFS= read -r bundle_file; do
                is_macho "$bundle_file" || continue
                process_macho "$bundle_file" "${bundle_file#"$JBROOT"/}" || sub_lost=1
            done
            exit "$sub_lost"
        } || SUGID_LOST=1
    fi
fi

[ "$SUGID_LOST" = 0 ] || exit 1
exit 0
