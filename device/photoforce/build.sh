#!/bin/sh
set -eu

cd "$(dirname "$0")"
BASE=$PWD
. "$BASE/../build_common.sh"

xcrun clang -isysroot "$SDK" \
    -arch arm64 -arch arm64e -miphoneos-version-min=26.0 -O2 -Wall \
    -framework Foundation pfruntimeprobe.m -o pfruntimeprobe
xcrun clang -isysroot "$SDK" \
    -arch arm64 -arch arm64e -miphoneos-version-min=26.0 -O2 -Wall \
    -framework Foundation pfwatch.m -o pfwatch

for binary in pfruntimeprobe pfwatch; do
    "$LDID" -Spfruntimeprobe.ent -Cadhoc "$binary"
    require_slices "$binary"
    codesign -v "$binary"
    echo "[+] $binary: $archs"
done
