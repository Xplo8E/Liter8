#!/bin/sh
# Build the coreauthd-only empty SEP ratchet-state guard for both device ABIs.

set -eu
BASE="$(cd "$(dirname "$0")" && pwd)"
. "$BASE/../build_common.sh"
OUT="$BASE/l8coreauth.dylib"

for arch in arm64 arm64e; do
    xcrun clang -arch "$arch" -miphoneos-version-min=15.0 \
        -isysroot "$SDK" -dynamiclib -O2 -Wall -Wextra -Werror \
        -fno-objc-arc -Wl,-not_for_dyld_shared_cache \
        -install_name /usr/lib/l8coreauth.dylib \
        -framework Foundation \
        -o "$BASE/l8coreauth_$arch.dylib" "$BASE/l8coreauth.m"
done

lipo -create "$BASE/l8coreauth_arm64.dylib" "$BASE/l8coreauth_arm64e.dylib" -output "$OUT"
rm -f "$BASE/l8coreauth_arm64.dylib" "$BASE/l8coreauth_arm64e.dylib"
"$LDID" -S -Cadhoc "$OUT"

require_slices "$OUT"
otool -arch arm64 -L "$OUT" | grep -q '/System/Library/Frameworks/Foundation.framework/Foundation' \
    || { echo "[!] l8coreauth does not link Foundation.framework" >&2; exit 1; }
strings -a "$OUT" | grep -q '^ratchetStateFromState:$' \
    || { echo "[!] ratchet parser selector is absent" >&2; exit 1; }
strings -a "$OUT" | grep -q '^coreauthd$' \
    || { echo "[!] coreauthd process guard is absent" >&2; exit 1; }
require_no_entitlements "$OUT"

echo "[+] $OUT ($archs, coreauthd-only ratchet-state guard)"
