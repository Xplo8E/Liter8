#!/bin/sh
# Build l8roothidehooks.dylib (pure-ObjC, PPL-safe RootHide SpringBoard + lsd
# hiding hooks) and run its host self-tests. Universal arm64+arm64e,
# -fno-objc-arc, ad-hoc flags=0x2, zero entitlements, zero __interpose.
set -eu
cd "$(dirname "$0")"

HOST_TEST_ONLY=0
case "${1:-}" in
    "") ;;
    --host-test-only) HOST_TEST_ONLY=1 ;;
    *) echo "Usage: $0 [--host-test-only]" >&2; exit 2 ;;
esac

SANDBOX=$(mktemp -d "${TMPDIR:-/tmp}/l8roothidehooks-build.XXXXXX")
trap 'rm -rf "$SANDBOX" l8roothidehooks_arm64.dylib l8roothidehooks_arm64e.dylib' EXIT

# Validate filter plist strictly: valid XML targeting ONLY SpringBoard and lsd.
plutil -lint l8roothidehooks.plist >/dev/null
if grep -q 'com\.apple\.Foundation' l8roothidehooks.plist; then
    echo "[!] l8roothidehooks.plist must not target com.apple.Foundation" >&2
    exit 1
fi
python3 - <<'PY'
import plistlib, sys

with open("l8roothidehooks.plist", "rb") as fh:
    data = plistlib.load(fh)
expected = {"Filter": {"Executables": ["SpringBoard", "lsd"]}}
if data != expected:
    sys.stderr.write(f"[!] l8roothidehooks.plist must equal {expected!r}, got {data!r}\n")
    sys.exit(1)
PY

# Host self-tests (LITER8_ROOTHIDEHOOKS_TEST)
if command -v xcrun >/dev/null 2>&1 && [ "$(uname)" = Darwin ]; then
    TEST_APPS="$SANDBOX/t_apps"
    TEST_BIN="$SANDBOX/l8roothidehooks-test"
    xcrun clang -DLITER8_ROOTHIDEHOOKS_TEST \
        -DL8_JBROOT_SKIP_UID_CHECK \
        -DLHOOK_APPS_PREFIX="\"$TEST_APPS\"" \
        -DL8_JBROOT_APPS_DIR="\"$TEST_APPS\"" \
        -DL8_RH_CLS_SNAP='"L8MockXBSnapshotContainerIdentity"' \
        -DL8_RH_CLS_APP_LIB='"L8MockFBSApplicationLibrary"' \
        -DL8_RH_CLS_SYS_SVC='"L8MockFBSystemService"' \
        -DL8_RH_CLS_BS_CONN='"L8MockBSServiceConnection"' \
        -DL8_RH_CLS_LS_WS='"L8MockLSApplicationWorkspace"' \
        -DL8_RH_CLS_LS_PROXY='"L8MockLSApplicationProxy"' \
        -DL8_RH_CLS_URL_OV='"L8MockLSURLOverride"' \
        -DL8_RH_CLS_CAN_OPEN='"L8MockLSCanOpenURLManager"' \
        -DL8_RH_CLS_OPEN_CLIENT='"L8MockLSDOpenClient"' \
        -DL8_RH_CLS_QUERY_CTX='"L8MockLSQueryContext"' \
        -DL8_RH_CLS_PI_UNITS='"L8MockLSPlugInQueryWithUnits"' \
        -DL8_RH_CLS_PI_IDENT='"L8MockLSPlugInQueryWithIdentifier"' \
        -DL8_RH_CLS_PI_QDICT='"L8MockLSPlugInQueryWithQueryDictionary"' \
        -DL8_RH_CLS_PI_ALL='"L8MockLSPlugInQueryAllUnits"' \
        -fno-objc-arc -Wall -Wextra -Werror -O2 \
        -I../common -I../launchdhook \
        -framework Foundation l8roothidehooks.m -o "$TEST_BIN"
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
    rootless) INSTALL_NAME="/var/jb/usr/lib/TweakInject/l8roothidehooks.dylib" ;;
    roothide) INSTALL_NAME="@rpath/l8roothidehooks.dylib" ;;
    *) echo "[!] invalid LITER8_JB_MODE: $JB_MODE (expected rootless or roothide)" >&2; exit 1 ;;
esac

for arch in arm64 arm64e; do
    xcrun clang -isysroot "$SDK" -arch "$arch" \
        -miphoneos-version-min=15.0 -O2 -fno-objc-arc -Wall -Wextra -Werror \
        -dynamiclib -Wl,-not_for_dyld_shared_cache \
        -install_name "$INSTALL_NAME" \
        -I../common -I../launchdhook \
        -framework Foundation \
        l8roothidehooks.m -o "l8roothidehooks_$arch.dylib"
done

lipo -create l8roothidehooks_arm64.dylib l8roothidehooks_arm64e.dylib -output l8roothidehooks.dylib
rm -f l8roothidehooks_arm64.dylib l8roothidehooks_arm64e.dylib

"$LDID" -S -Icom.liter8.l8roothidehooks -Cadhoc l8roothidehooks.dylib

archs=$(lipo -archs l8roothidehooks.dylib)
case " $archs " in *" arm64 "*) ;; *) echo "[!] missing arm64 slice" >&2; exit 1 ;; esac
case " $archs " in *" arm64e "*) ;; *) echo "[!] missing arm64e slice" >&2; exit 1 ;; esac

for arch in arm64 arm64e; do
    install_name=$(otool -arch "$arch" -D l8roothidehooks.dylib | tail -n 1)
    [ "$install_name" = "$INSTALL_NAME" ] \
        || { echo "[!] unexpected install_name ($arch): $install_name" >&2; exit 1; }
    if otool -arch "$arch" -L l8roothidehooks.dylib | grep -qE 'UIKit|CoreServices|MobileCoreServices|FrontBoard|SpringBoard'; then
        echo "[!] l8roothidehooks.dylib ($arch) links forbidden framework" >&2
        exit 1
    fi
    if otool -arch "$arch" -l l8roothidehooks.dylib | grep -q '__interpose'; then
        echo "[!] l8roothidehooks.dylib ($arch) unexpectedly contains __interpose" >&2
        exit 1
    fi
    if nm -arch "$arch" -m l8roothidehooks.dylib | grep -q 'dynamically looked up'; then
        echo "[!] l8roothidehooks.dylib ($arch) has undefined dynamic_lookup symbols" >&2
        exit 1
    fi
done

strings -a l8roothidehooks.dylib > "$SANDBOX/strings.txt"
for forbidden in LITER8_ROOTHIDEHOOKS_TEST L8MockBSServiceConnection L8MockLSDOpenClient L8MockLSQueryContext L8MockLSPlugInQueryWithUnits; do
    if grep -q "$forbidden" "$SANDBOX/strings.txt"; then
        echo "[!] production dylib contains forbidden test string: $forbidden" >&2
        exit 1
    fi
done

[ -z "$("$LDID" -e l8roothidehooks.dylib)" ] \
    || { echo "[!] l8roothidehooks.dylib carries entitlements" >&2; exit 1; }
codesign -dv l8roothidehooks.dylib > "$SANDBOX/cs.txt" 2>&1
grep -q 'flags=0x2(adhoc)' "$SANDBOX/cs.txt" \
    || { echo "[!] l8roothidehooks.dylib is not ad-hoc signed" >&2; exit 1; }
codesign -v l8roothidehooks.dylib

echo "[+] l8roothidehooks.dylib ($archs)  $(wc -c < l8roothidehooks.dylib | tr -d ' ') bytes"
