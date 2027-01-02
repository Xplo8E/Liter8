#!/bin/bash
#
# Reconcile PosterBoard's stashed build version with a healthy on-disk data store.
#
#   ./reconcile_posterboard.sh                     report only (dry run, default)
#   ./reconcile_posterboard.sh --check             same as above
#   ./reconcile_posterboard.sh --apply             back up the plist and rewrite it
#   ./reconcile_posterboard.sh --target-dir DIR    work on a container copy
#   ./reconcile_posterboard.sh --expected-build B  build string to reconcile to
#
# Why this exists: after a hybrid userland jump the data store on disk can
# already be the current version (61) while com.apple.PosterBoard.plist still
# stashes the old build string (22H390). PosterBoard decides "migration not
# needed" from the stashed string and then starts its migration loop from a
# version directory it has already purged, so the wallpaper publisher never
# gets a data store and the Photos picker renders empty. See
# docs/research/ROUND11_POSTERBOARD_V59_V61.md sections 4, 7 and 9.
#
# What this script does NOT do: it never reads poster attribute payloads, never
# touches PRBPosterExtensionDataStore/, and never prints the container path (it
# can contain a UUID). Only the SQLite database's integrity and the two build
# version preferences are inspected.
#
# Exit codes: 0 clean, already reconciled, or applied; 1 --check found a
# mismatch; 2 preflight or verification failure (nothing was left half-written).

set -eu

VERSION_FLOOR=61
KEYS="stashedBuildVersionString SnapshotsBuildVersion"

APPLY=0
TARGET_DIR=
TARGET_EXPLICIT=0
EXPECTED_BUILD=
CONTAINERS_ROOT=${LITER8_CONTAINERS_ROOT:-/private/var/mobile/Containers/Data/Application}

MISMATCH=0

say()  { printf '\n==> %s\n' "$1"; }
ok()   { printf '    [+] %s\n' "$1"; }
skip() { printf '    [=] %s\n' "$1"; }
note() { printf '    [~] %s\n' "$1"; }
die()  { printf '    [!] %s\n' "$1" >&2; exit 2; }

usage() {
    sed -n '3,10p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --check)          APPLY=0 ;;
        --apply)          APPLY=1 ;;
        --target-dir)     [ $# -ge 2 ] || usage; TARGET_DIR=$2; TARGET_EXPLICIT=1; shift ;;
        --target-dir=*)   TARGET_DIR=${1#--target-dir=}; TARGET_EXPLICIT=1 ;;
        --expected-build) [ $# -ge 2 ] || usage; EXPECTED_BUILD=$2; shift ;;
        --expected-build=*) EXPECTED_BUILD=${1#--expected-build=} ;;
        -h|--help)        usage ;;
        *) printf 'unknown argument: %s\n' "$1" >&2; usage ;;
    esac
    shift
done

# --- helpers ---------------------------------------------------------------

# The plist is untrusted input: it must be a regular file, not a symlink, and it
# must lint cleanly before any key is read from it.
require_plist() {
    _p=$1
    [ -e "$_p" ] || die "missing $_rel"
    [ ! -L "$_p" ] || die "$_rel is a symlink, refusing to follow it"
    [ -f "$_p" ] || die "$_rel is not a regular file"
    plutil -lint "$_p" >/dev/null 2>&1 || die "$_rel does not parse as a plist"
}

has_key() {
    plutil -extract "$2" raw -o - "$1" >/dev/null 2>&1
}

read_key() {
    plutil -extract "$2" raw -o - "$1" 2>/dev/null
}

# Rewrite one key in place: never edit the live file, publish a fully verified
# copy with one rename so an interrupted run cannot leave a half-written plist.
write_key() {
    _plist=$1 _key=$2 _value=$3
    _tmp=$(mktemp "${_plist}.XXXXXX") || die "cannot create a temporary file next to $_rel"
    if ! cp -p "$_plist" "$_tmp"; then
        rm -f "$_tmp"; die "cannot copy $_rel for editing"
    fi
    if ! plutil -replace "$_key" -string "$_value" "$_tmp" >/dev/null 2>&1; then
        rm -f "$_tmp"; die "cannot set $_key in $_rel"
    fi
    if [ "$(read_key "$_tmp" "$_key" || true)" != "$_value" ]; then
        rm -f "$_tmp"; die "$_key did not verify in the edited copy of $_rel"
    fi
    if ! mv "$_tmp" "$_plist"; then
        rm -f "$_tmp"; die "cannot publish the edited $_rel"
    fi
}

# Reconcile one preferences file. The first plist must carry
# stashedBuildVersionString; a key that is absent in an optional plist stays
# absent (we never invent state PosterBoard did not have).
reconcile_plist() {
    _plist=$1 _required=$2
    _rel=${_plist#"$TARGET_DIR"/}

    if [ ! -e "$_plist" ]; then
        if [ "$_required" = 1 ]; then die "missing $_rel"; fi
        skip "$_rel absent, nothing to reconcile"
        return 0
    fi
    require_plist "$_plist"

    _pending=
    for _key in $KEYS; do
        if ! has_key "$_plist" "$_key"; then
            if [ "$_key" = stashedBuildVersionString ] && [ "$_required" = 1 ]; then
                die "$_rel has no stashedBuildVersionString"
            fi
            skip "$_key absent in $_rel, left absent"
            continue
        fi
        _cur=$(read_key "$_plist" "$_key")
        if [ "$_cur" = "$EXPECTED_BUILD" ]; then
            ok "$_key = $_cur"
            continue
        fi
        note "$_key: $_cur -> $EXPECTED_BUILD"
        _pending="$_pending $_key"
    done

    [ -n "$_pending" ] || return 0
    if [ "$APPLY" = 0 ]; then
        MISMATCH=1
        note "would update $_rel (re-run with --apply)"
        return 0
    fi

    _stamp=$(date -u +%Y%m%dT%H%M%SZ)
    _backup="$_plist.bak.$_stamp"
    _n=1
    while [ -e "$_backup" ]; do
        _backup="$_plist.bak.$_stamp.$_n"
        _n=$((_n + 1))
    done
    cp -p "$_plist" "$_backup" || die "cannot back up $_rel"
    cmp -s "$_plist" "$_backup" || die "backup of $_rel does not match the original"
    ok "backup: ${_backup#"$TARGET_DIR"/}"

    for _key in $_pending; do
        write_key "$_plist" "$_key" "$EXPECTED_BUILD"
    done

    # Read back from the published file. Any surprise restores the backup.
    for _key in $_pending; do
        if [ "$(read_key "$_plist" "$_key" || true)" != "$EXPECTED_BUILD" ]; then
            cp -p "$_backup" "$_plist"
            die "$_key did not verify after writing $_rel; restored the backup"
        fi
    done
    ok "$_rel reconciled"
}

# --- preflight -------------------------------------------------------------

command -v plutil >/dev/null 2>&1 || die "plutil is required to read and write the preferences safely"
command -v sqlite3 >/dev/null 2>&1 || die "sqlite3 is required to verify the data store before touching the preferences"

case "$EXPECTED_BUILD" in
    '') ;;
    *[[:space:]]*) die "invalid --expected-build '$EXPECTED_BUILD'" ;;
esac

if [ -z "$EXPECTED_BUILD" ]; then
    # Only on a device: on the Mac, /System is the host's macOS install and its
    # build string must never be written into a device plist.
    if [ "$TARGET_EXPLICIT" = 1 ]; then
        die "--expected-build is required with --target-dir (the host SystemVersion.plist is not the device build)"
    fi
    _sys=/System/Library/CoreServices/SystemVersion.plist
    [ -f "$_sys" ] || die "cannot read $_sys; pass --expected-build"
    EXPECTED_BUILD=$(read_key "$_sys" ProductBuildVersion) || die "no ProductBuildVersion in $_sys"
    [ -n "$EXPECTED_BUILD" ] || die "empty ProductBuildVersion in $_sys"
fi

if [ -z "$TARGET_DIR" ]; then
    # Read-only lookup of PosterBoard's own data container. The path is never
    # printed: it contains a UUID.
    _found=
    for _meta in "$CONTAINERS_ROOT"/*/.com.apple.mobile_container_manager.metadata.plist; do
        [ -f "$_meta" ] || continue
        _id=$(plutil -extract MCMMetadataIdentifier raw -o - "$_meta" 2>/dev/null || true)
        [ "$_id" = com.apple.PosterBoard ] || continue
        [ -z "$_found" ] || die "more than one com.apple.PosterBoard container; pass --target-dir"
        _found=${_meta%/.com.apple.mobile_container_manager.metadata.plist}
    done
    [ -n "$_found" ] || die "no com.apple.PosterBoard container under $CONTAINERS_ROOT"
    TARGET_DIR=$_found
    say "PosterBoard container"
else
    say "PosterBoard container (explicit --target-dir)"
fi

[ -d "$TARGET_DIR" ] || die "target container is not a directory"
[ ! -L "$TARGET_DIR" ] || die "target container is a symlink, refusing to follow it"

PLIST="$TARGET_DIR/Library/Preferences/com.apple.PosterBoard.plist"
UNPROTECTED="$TARGET_DIR/Library/Preferences/com.apple.PosterBoard.unprotectedUserDefaults.plist"
STORE_BASE="$TARGET_DIR/Library/Application Support/PRBPosterExtensionDataStore"

say "expected build: $EXPECTED_BUILD"
say "data store"
[ -d "$STORE_BASE" ] || die "missing Library/Application Support/PRBPosterExtensionDataStore"
[ ! -L "$STORE_BASE" ] || die "PRBPosterExtensionDataStore is a symlink, refusing to follow it"

HIGHEST=
for _entry in "$STORE_BASE"/*; do
    [ -d "$_entry" ] || continue
    _name=${_entry##*/}
    case "$_name" in ''|*[!0-9]*) continue ;; esac
    if [ -z "$HIGHEST" ] || [ "$_name" -gt "$HIGHEST" ]; then HIGHEST=$_name; fi
done
[ -n "$HIGHEST" ] || die "no numeric version directory in PRBPosterExtensionDataStore"
[ "$HIGHEST" -ge "$VERSION_FLOOR" ] || die "highest data store version is $HIGHEST, needs >= $VERSION_FLOOR"
ok "highest version directory: $HIGHEST"

DB="$STORE_BASE/$HIGHEST/PBFPosterExtensionDataStoreSQLiteDatabase.sqlite3"
[ -e "$DB" ] || die "missing SQLite database in version $HIGHEST"
[ ! -L "$DB" ] || die "SQLite database is a symlink, refusing to follow it"
[ -f "$DB" ] || die "SQLite database is not a regular file"
_integrity=$(sqlite3 -readonly "$DB" 'PRAGMA integrity_check;' 2>&1) || true
[ "$_integrity" = ok ] || die "integrity_check failed on version $HIGHEST: $_integrity"
ok "integrity_check: ok"

# --- preferences -----------------------------------------------------------

say "preferences"
reconcile_plist "$PLIST" 1
reconcile_plist "$UNPROTECTED" 0

if [ "$MISMATCH" = 1 ]; then
    say "mismatch: the store is healthy but the stashed build string is stale"
    printf '    next: re-run with --apply\n'
    exit 1
fi

say "already reconciled"
exit 0
