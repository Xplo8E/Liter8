#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
LDID="${LDID:-$REPO_ROOT/tools/ldid_macosx_arm64}"
if [ ! -x "$LDID" ]; then
    LDID="$(command -v ldid || true)"
fi

HOST_TEST_BIN="$SCRIPT_DIR/.test_l8usermanager"
cleanup() {
    rm -f "$HOST_TEST_BIN"
}
trap cleanup EXIT

HOST_ONLY=0
if [ "${1:-}" = "--host-test-only" ]; then
    HOST_ONLY=1
fi

echo "[l8usermanager] building and running host unit tests..."
xcrun clang \
    -DLITER8_UM_TEST=1 \
    -fno-objc-arc \
    -Wall -Wextra -Werror \
    -O2 \
    -framework Foundation \
    "$SCRIPT_DIR/test_l8usermanager.m" \
    -o "$HOST_TEST_BIN"

"$HOST_TEST_BIN"

if [ "$HOST_ONLY" = "1" ]; then
    exit 0
fi

if [ ! -x "$LDID" ]; then
    echo "error: missing ldid tool at $LDID" >&2
    exit 1
fi

SDK="${LITER8_IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
if [ ! -d "$SDK" ]; then
    echo "error: iPhoneOS SDK not found at $SDK" >&2
    exit 1
fi

OUT_DYLIB="$SCRIPT_DIR/l8usermanager.dylib"
TMP_DYLIB="$SCRIPT_DIR/.l8usermanager.dylib.tmp"
rm -f "$TMP_DYLIB"

echo "[l8usermanager] building fat arm64+arm64e dylib against $SDK..."
xcrun clang \
    -isysroot "$SDK" \
    -arch arm64 -arch arm64e \
    -miphoneos-version-min=15.0 \
    -O2 \
    -fno-objc-arc \
    -Wall -Wextra -Werror \
    -dynamiclib \
    -Wl,-not_for_dyld_shared_cache \
    -install_name /usr/lib/l8usermanager.dylib \
    -framework Foundation \
    "$SCRIPT_DIR/l8usermanager.m" \
    -o "$TMP_DYLIB"

echo "[l8usermanager] ad-hoc signing with ldid (zero entitlements)..."
"$LDID" -S -Icom.liter8.l8usermanager -Cadhoc "$TMP_DYLIB"
mv -f "$TMP_DYLIB" "$OUT_DYLIB"

echo "[l8usermanager] verifying binary metadata & signatures..."
LIPO_OUT="$(lipo -info "$OUT_DYLIB")"
echo "  lipo: $LIPO_OUT"
case "$LIPO_OUT" in
    *"arm64 "*arm64e*|*"arm64e"*arm64*) ;;
    *)
        echo "error: expected fat arm64 + arm64e binary, got: $LIPO_OUT" >&2
        exit 1
        ;;
esac

INSTALL_ID="$(otool -D "$OUT_DYLIB" | tail -n 1)"
echo "  install_name: $INSTALL_ID"
if [ "$INSTALL_ID" != "/usr/lib/l8usermanager.dylib" ]; then
    echo "error: unexpected install_name: $INSTALL_ID" >&2
    exit 1
fi

for ARCH in arm64 arm64e; do
    if ! otool -arch "$ARCH" -l "$OUT_DYLIB" | grep -q "__interpose"; then
        echo "error: missing __interpose section in arch $ARCH" >&2
        exit 1
    fi
    if nm -arch "$ARCH" -u "$OUT_DYLIB" | grep -qE 'MSHookFunction|MSFindSymbol'; then
        echo "error: forbidden Substrate hook symbol in arch $ARCH" >&2
        exit 1
    fi
    UNEXPECTED_DEPS="$(otool -arch "$ARCH" -L "$OUT_DYLIB" | tail -n +2 | awk '{print $1}' | grep -vE '^(/usr/lib/l8usermanager\.dylib|/System/Library/Frameworks/Foundation\.framework/Foundation|/System/Library/Frameworks/CoreFoundation\.framework/CoreFoundation|/usr/lib/libSystem\.B\.dylib|/usr/lib/libobjc\.A\.dylib)$' || true)"
    if [ -n "$UNEXPECTED_DEPS" ]; then
        echo "error: unexpected framework/library linkage in arch $ARCH:" >&2
        printf '%s\n' "$UNEXPECTED_DEPS" >&2
        exit 1
    fi
done

CODESIGN_OUT="$(codesign -dvv "$OUT_DYLIB" 2>&1)"
if ! printf '%s\n' "$CODESIGN_OUT" | grep -q "Identifier=com.liter8.l8usermanager"; then
    echo "error: unexpected CodeDirectory Identifier in codesign output:" >&2
    printf '%s\n' "$CODESIGN_OUT" >&2
    exit 1
fi
if ! printf '%s\n' "$CODESIGN_OUT" | grep -q "adhoc"; then
    echo "error: expected adhoc signature in codesign output:" >&2
    printf '%s\n' "$CODESIGN_OUT" >&2
    exit 1
fi

ENT_OUT="$("$LDID" -e "$OUT_DYLIB" || true)"
if [ -n "$ENT_OUT" ]; then
    echo "error: expected zero entitlements, got:" >&2
    printf '%s\n' "$ENT_OUT" >&2
    exit 1
fi

echo "[l8usermanager] built and verified $OUT_DYLIB"
