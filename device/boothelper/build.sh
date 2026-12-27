#!/bin/sh
# Build l8boot for the System volume (/usr/local/bin), where the com.jbboot job
# can exec it; launchd cannot exec anything under /var/jb. No entitlements.
set -eu

cd "$(dirname "$0")"
BASE=$PWD
. "$BASE/../build_common.sh"

xcrun clang -isysroot "$SDK" \
    -arch arm64 -arch arm64e -miphoneos-version-min=15.0 -O2 -Wall -Wextra -Werror \
    -I ../launchdhook l8boot.c -o l8boot
"$LDID" -Icom.liter8.l8boot -S -Cadhoc l8boot

require_slices l8boot
codesign -dv l8boot 2>&1 | grep -q 'flags=0x2(adhoc)' || { echo "[!] l8boot is not ad-hoc signed" >&2; exit 1; }
codesign -v l8boot
echo "[+] l8boot: $archs"
