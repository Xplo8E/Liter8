#!/bin/sh
# Build the coreauthd-only empty SEP ratchet-state guard for both device ABIs
# and run its host self-test.

set -eu
HOST_TEST_ONLY=0
if [ "${1:-}" = "--host-test-only" ]; then
    HOST_TEST_ONLY=1
fi
BASE="$(cd "$(dirname "$0")" && pwd)"

if [ "$(uname)" = Darwin ]; then
    SANDBOX=$(mktemp -d "${TMPDIR:-/tmp}/l8coreauth-test.XXXXXX")
    trap 'rm -rf "$SANDBOX"' EXIT
    TEST_BIN="$SANDBOX/l8coreauth-test"
    xcrun --sdk macosx clang -arch "$(uname -m)" -O2 -Wall -Wextra -Werror \
        -fno-objc-arc -DLITER8_COREAUTH_TEST -framework Foundation \
        "$BASE/l8coreauth.m" -o "$TEST_BIN"
    "$TEST_BIN"
fi

if [ "$HOST_TEST_ONLY" -eq 1 ]; then
    exit 0
fi

TOOLS="$BASE/../../tools"
LDID="$TOOLS/ldid_macosx_arm64"
"$LDID" -v 2>&1 | grep -q "Link Identity Editor" || LDID=$(command -v ldid || true)
# Command Line Tools have no iPhoneOS SDK. Point LITER8_IOS_SDK at an
# unpacked one (for example Theos's) to build without Xcode.
SDK="${LITER8_IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
[ -d "$SDK" ] || { echo "[!] iOS SDK missing: $SDK" >&2; exit 1; }
OUT="$BASE/l8coreauth.dylib"

"$LDID" -v 2>&1 | grep -q "Link Identity Editor" \
    || { echo "[!] ldid at $LDID cannot run here; brew install ldid-procursus" >&2; exit 1; }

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

archs=$(lipo -archs "$OUT")
case " $archs " in *" arm64 "*) ;; *) echo "[!] missing arm64 slice" >&2; exit 1 ;; esac
case " $archs " in *" arm64e "*) ;; *) echo "[!] missing arm64e slice" >&2; exit 1 ;; esac
otool -arch arm64 -L "$OUT" | grep -q '/System/Library/Frameworks/Foundation.framework/Foundation' \
    || { echo "[!] l8coreauth does not link Foundation.framework" >&2; exit 1; }
for sel in 'ratchetStateFromState:' 'watchdogPackFromState:' 'gracePeriodStateFromState:' 'timerConfigurationFromState:'; do
    strings -a "$OUT" | grep -q "^${sel}$" \
        || { echo "[!] parser selector $sel is absent" >&2; exit 1; }
done
strings -a "$OUT" | grep -q '^coreauthd$' \
    || { echo "[!] coreauthd process guard is absent" >&2; exit 1; }
[ -z "$("$LDID" -e "$OUT")" ] \
    || { echo "[!] l8coreauth unexpectedly carries entitlements" >&2; exit 1; }
codesign -v "$OUT" \
    || { echo "[!] l8coreauth signature verification failed" >&2; exit 1; }
ents=$(codesign -d --entitlements - "$OUT" 2>/dev/null)
if [ -n "$ents" ]; then
    echo "[!] l8coreauth unexpectedly carries entitlements" >&2
    exit 1
fi

echo "[+] $OUT ($archs, coreauthd-only ratchet-state guard)"
