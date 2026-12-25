#!/bin/sh
# Build the minimal universal hook that launchd weak-loads before main().

set -eu
BASE="$(cd "$(dirname "$0")" && pwd)"
. "$BASE/../build_common.sh"
OUT="$BASE/lhook.dylib"

# Name the slice. Without -arch, an Intel host matches neither arm64 nor
# arm64e, so otool prints both with a header each and the second header reads
# as a dependency. See https://github.com/Xplo8E/Liter8/issues/2.
verify_deps() {
    binary=$1
    label=$2
    expected=$3
    for slice in arm64 arm64e; do
        actual=$(otool -arch "$slice" -L "$binary" | awk 'NR > 1 {print $1}')
        [ "$actual" = "$expected" ] || {
            printf '[!] %s (%s) has unexpected dependencies:\n%s\n' \
                "$label" "$slice" "$actual" >&2
            exit 1
        }
    done
}

# build_universal <name> <source> [install name]: build, merge, sign and check
# one fat binary. An install name makes it a dylib; without one it is an
# executable.
build_universal() {
    name=$1
    source=$2
    install_name=${3:-}
    for arch in arm64 arm64e; do
        extra=""
        [ -n "$install_name" ] && extra="-dynamiclib -Wl,-not_for_dyld_shared_cache -install_name $install_name"
        # extra is intentionally word-split: it is a fixed, source-controlled linker option set.
        # shellcheck disable=SC2086
        xcrun clang -arch "$arch" -miphoneos-version-min=15.0 \
            -isysroot "$SDK" -O2 -Wall -Wextra $extra \
            -o "$BASE/${name}_$arch" "$BASE/$source"
    done
    lipo -create "$BASE/${name}_arm64" "$BASE/${name}_arm64e" -output "$BASE/$name"
    rm -f "$BASE/${name}_arm64" "$BASE/${name}_arm64e"
    "$LDID" -S -Cadhoc "$BASE/$name"
    require_slices "$BASE/$name"
    require_no_entitlements "$BASE/$name"
    echo "[+] $BASE/$name ($archs)"
}

build_universal lhook.dylib lhook.c /usr/lib/lhook

interpose=$(otool -l "$OUT" | grep -c __interpose || true)
[ "$interpose" -ge 1 ] || { echo "[!] hook has no __interpose section" >&2; exit 1; }
strings -a "$OUT" | grep -q '^/var/jb/usr/lib/TweakLoader.dylib$' \
    || { echo "[!] TweakLoader payload path missing" >&2; exit 1; }
verify_deps "$OUT" lhook "/usr/lib/lhook
/usr/lib/libSystem.B.dylib"

echo "[+] $OUT ($archs, $interpose interpose section)"

build_universal systemhook.dylib systemhook_icon.c /usr/lib/systemhook.dylib
build_universal sbextissue sbextissue.c
build_universal lhookctl lhookctl.c

verify_deps "$BASE/systemhook.dylib" systemhook "/usr/lib/systemhook.dylib
/usr/lib/libSystem.B.dylib"

verify_deps "$BASE/sbextissue" sbextissue "/usr/lib/libSystem.B.dylib"
