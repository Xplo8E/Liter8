#!/bin/sh
# Build l8cfprefshook.dylib (marker-gated, PPL-safe-aware RootHide cfprefsd
# preference-redirection hook) and run its host self-tests.
# Universal arm64+arm64e, -fno-objc-arc, ad-hoc flags=0x2, zero entitlements,
# zero Foundation/UIKit/libellekit/jbserver link-time dependencies.
set -eu
cd "$(dirname "$0")"

HOST_TEST_ONLY=0
case "${1:-}" in
    "") ;;
    --host-test-only) HOST_TEST_ONLY=1 ;;
    *) echo "Usage: $0 [--host-test-only]" >&2; exit 2 ;;
esac

SANDBOX=$(mktemp -d "${TMPDIR:-/tmp}/l8cfprefshook-build.XXXXXX")
trap 'rm -rf "$SANDBOX" l8cfprefshook_arm64.dylib l8cfprefshook_arm64e.dylib' EXIT

# Validate filter plist strictly: valid XML targeting ONLY cfprefsd.
plutil -lint l8cfprefshook.plist >/dev/null
if grep -q 'com\.apple\.Foundation' l8cfprefshook.plist; then
    echo "[!] l8cfprefshook.plist must not target com.apple.Foundation" >&2
    exit 1
fi
python3 - <<'PY'
import plistlib, sys

with open("l8cfprefshook.plist", "rb") as fh:
    data = plistlib.load(fh)
expected = {"Filter": {"Executables": ["cfprefsd"]}}
if data != expected:
    sys.stderr.write(f"[!] l8cfprefshook.plist must equal {expected!r}, got {data!r}\n")
    sys.exit(1)
PY

# Host self-tests (LITER8_CFPREFSHOOK_TEST)
if command -v xcrun >/dev/null 2>&1 && [ "$(uname)" = Darwin ]; then
    TEST_APPS="$SANDBOX/t_apps"
    TEST_BIN="$SANDBOX/l8cfprefshook-test"
    xcrun clang -DLITER8_CFPREFSHOOK_TEST \
        -DL8_JBROOT_SKIP_UID_CHECK \
        -DLHOOK_APPS_PREFIX="\"$TEST_APPS\"" \
        -DL8_JBROOT_APPS_DIR="\"$TEST_APPS\"" \
        -fno-objc-arc -Wall -Wextra -Werror -O2 \
        -I../common -I../launchdhook \
        -framework CoreFoundation -lobjc \
        l8cfprefshook.m -o "$TEST_BIN"
    "$TEST_BIN"
fi

if [ "$HOST_TEST_ONLY" -eq 1 ]; then
    exit 0
fi

LDID=../../tools/ldid_macosx_arm64
"$LDID" -v > "$SANDBOX/ldid.txt" 2>&1 || true
if ! grep -q "Link Identity Editor" "$SANDBOX/ldid.txt"; then
    LDID=$(command -v ldid || true)
    [ -n "$LDID" ] || { echo "[!] ldid not found" >&2; exit 1; }
fi

SDK="${LITER8_IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
[ -d "$SDK" ] || { echo "[!] iOS SDK missing: $SDK" >&2; exit 1; }

JB_MODE="${LITER8_JB_MODE-roothide}"
case "$JB_MODE" in
    roothide) INSTALL_NAME="@rpath/l8cfprefshook.dylib" ;;
    *) echo "[!] l8cfprefshook is RootHide-only (got LITER8_JB_MODE=$JB_MODE)" >&2; exit 1 ;;
esac

for arch in arm64 arm64e; do
    xcrun clang -isysroot "$SDK" -arch "$arch" \
        -miphoneos-version-min=15.0 -O2 -fno-objc-arc -Wall -Wextra -Werror \
        -dynamiclib -Wl,-not_for_dyld_shared_cache \
        -install_name "$INSTALL_NAME" \
        -I../common -I../launchdhook \
        -framework CoreFoundation -lobjc \
        l8cfprefshook.m -o "l8cfprefshook_$arch.dylib"
done

lipo -create l8cfprefshook_arm64.dylib l8cfprefshook_arm64e.dylib -output l8cfprefshook.dylib
rm -f l8cfprefshook_arm64.dylib l8cfprefshook_arm64e.dylib

"$LDID" -S -Icom.liter8.l8cfprefshook -Cadhoc l8cfprefshook.dylib

archs=$(lipo -archs l8cfprefshook.dylib)
case " $archs " in *" arm64 "*) ;; *) echo "[!] missing arm64 slice" >&2; exit 1 ;; esac
case " $archs " in *" arm64e "*) ;; *) echo "[!] missing arm64e slice" >&2; exit 1 ;; esac

for arch in arm64 arm64e; do
    install_name=$(otool -arch "$arch" -D l8cfprefshook.dylib | tail -n 1)
    [ "$install_name" = "$INSTALL_NAME" ] \
        || { echo "[!] unexpected install_name ($arch): $install_name" >&2; exit 1; }
    if otool -arch "$arch" -L l8cfprefshook.dylib | grep -qE '/Foundation\.framework|UIKit|CoreServices|MobileCoreServices|FrontBoard|SpringBoard|ellekit|CydiaSubstrate|libroothide'; then
        echo "[!] l8cfprefshook.dylib ($arch) links forbidden framework/library" >&2
        exit 1
    fi
    if otool -arch "$arch" -l l8cfprefshook.dylib | grep -q '__interpose'; then
        echo "[!] l8cfprefshook.dylib ($arch) unexpectedly contains __interpose" >&2
        exit 1
    fi
    if nm -arch "$arch" -m l8cfprefshook.dylib | grep -q 'dynamically looked up'; then
        echo "[!] l8cfprefshook.dylib ($arch) has undefined dynamic_lookup symbols" >&2
        exit 1
    fi
done

strings -a l8cfprefshook.dylib > "$SANDBOX/strings.txt"
for forbidden in LITER8_CFPREFSHOOK_TEST mock_orig_triplet; do
    if grep -q "$forbidden" "$SANDBOX/strings.txt"; then
        echo "[!] production dylib contains forbidden test string: $forbidden" >&2
        exit 1
    fi
done

[ -z "$("$LDID" -e l8cfprefshook.dylib)" ] \
    || { echo "[!] l8cfprefshook.dylib carries entitlements" >&2; exit 1; }
codesign -dv l8cfprefshook.dylib > "$SANDBOX/cs.txt" 2>&1
grep -q 'flags=0x2(adhoc)' "$SANDBOX/cs.txt" \
    || { echo "[!] l8cfprefshook.dylib is not ad-hoc signed" >&2; exit 1; }
codesign -v l8cfprefshook.dylib

echo "[+] l8cfprefshook.dylib ($archs)  $(wc -c < l8cfprefshook.dylib | tr -d ' ') bytes"
