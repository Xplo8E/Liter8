#!/bin/sh
set -eu

cd "$(dirname "$0")"
BASE=$PWD
. "$BASE/../build_common.sh"

xcrun clang -isysroot "$SDK" \
    -arch arm64 -arch arm64e -miphoneos-version-min=26.0 -O2 -Wall -Wextra \
    ddiwatch.c -o ddiwatch
"$LDID" -Icom.liter8.ddiwatch -Sddiwatch.entitlements -Cadhoc ddiwatch

require_slices ddiwatch
codesign -v ddiwatch
echo "[+] ddiwatch: $archs"
