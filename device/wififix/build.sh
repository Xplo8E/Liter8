#!/bin/sh
# Build the marker-gated AirPort credential shim for both device ABIs.
#
# The shim lives on the sealed System volume, not on Data. A restricted
# platform binary may only load a dylib from the sealed System volume: the
# same file at /var/jb/usr/lib is declined silently by dyld, with no AMFI or
# dyld message anywhere in the boot log. See the comment in
# device/userland_fixups.py.

set -eu
BASE="$(cd "$(dirname "$0")" && pwd)"
TOOLS="$BASE/../../tools"
. "$BASE/../build-common.sh"
l8_resolve_ldid "$TOOLS"
l8_resolve_ios_sdk
OUT="$BASE/l8wifi.dylib"

for arch in arm64 arm64e; do
    xcrun clang -arch "$arch" -miphoneos-version-min=15.0 \
    -isysroot "$SDK" -dynamiclib -O2 -Wall -Wextra -Werror \
    -Wl,-not_for_dyld_shared_cache -install_name /usr/lib/l8wifi.dylib \
    -framework CoreFoundation -framework Security \
    -o "$BASE/l8wifi_$arch.dylib" \
    "$BASE/l8wifi.c"
done

lipo -create "$BASE/l8wifi_arm64.dylib" "$BASE/l8wifi_arm64e.dylib" -output "$OUT"
rm -f "$BASE/l8wifi_arm64.dylib" "$BASE/l8wifi_arm64e.dylib"
"$LDID" -S -Cadhoc "$OUT"

l8_verify_fat_slices "$OUT"
for arch in arm64 arm64e; do
    interpose_size=$(otool -arch "$arch" -l "$OUT" \
        | awk '/sectname __interpose/{found=1} found && /size/{print $2; exit}')
    [ "$interpose_size" = 0x0000000000000040 ] \
        || { echo "[!] l8wifi $arch does not contain exactly four interposers" >&2; exit 1; }
done
otool -arch arm64 -L "$OUT" | grep -q '/System/Library/Frameworks/Security.framework/Security' \
    || { echo "[!] l8wifi does not link Security.framework" >&2; exit 1; }
# The shim runs inside wifid and borrows the daemon's keychain access, so it
# must not carry entitlements of its own.
[ -z "$("$LDID" -e "$OUT")" ] \
    || { echo "[!] l8wifi unexpectedly carries entitlements" >&2; exit 1; }

echo "[+] $OUT ($archs, marker-gated AirPort credential shim)"
