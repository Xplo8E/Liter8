#!/bin/sh
# Build l8rebootui.dylib (Preferences-only Settings > General "Userspace Reboot"
# row) and run its host self-tests. Fat arm64+arm64e, -fno-objc-arc, ad-hoc
# signed, zero entitlements, and no framework linkage beyond Foundation/libSystem.
set -eu

BASE=$(cd "$(dirname "$0")" && pwd)
cd "$BASE"

HOST_TEST_ONLY=0
case "${1:-}" in
    "") ;;
    --host-test-only) HOST_TEST_ONLY=1 ;;
    *) echo "[!] unknown argument: $1" >&2; exit 2 ;;
esac

SANDBOX=$(mktemp -d "${TMPDIR:-/tmp}/l8rebootui-build.XXXXXX")
trap 'rm -rf "$SANDBOX" l8rebootui_arm64.dylib l8rebootui_arm64e.dylib' EXIT

# Validate filter plist strictly: valid XML plist targeting ONLY Preferences.
plutil -lint l8rebootui.plist >/dev/null
if grep -q 'com\.apple\.Foundation' l8rebootui.plist; then
    echo "[!] l8rebootui.plist must not target com.apple.Foundation" >&2
    exit 1
fi
python3 - <<'PY'
import plistlib, sys

with open("l8rebootui.plist", "rb") as fh:
    data = plistlib.load(fh)
expected = {"Filter": {"Executables": ["Preferences"]}}
if data != expected:
    sys.stderr.write(f"[!] l8rebootui.plist must equal {expected!r}, got {data!r}\n")
    sys.exit(1)
PY

# Host self-tests (LITER8_REBOOTUI_TEST) — runs before iPhoneOS SDK resolution
# so CLT-only hosts can run `make integration` without Xcode or mutating dylibs.
if command -v xcrun >/dev/null 2>&1 && [ "$(uname)" = Darwin ]; then
    TEST_BIN="$SANDBOX/l8rebootui-test"
    xcrun clang -DLITER8_REBOOTUI_TEST -DL8_JBROOT_SKIP_UID_CHECK -DLHOOK_JETSAM_SKIP_UID_CHECK \
        -I "$BASE/../common" -I "$BASE/../launchdhook" \
        -fno-objc-arc -Wall -Wextra -Werror -O2 \
        -framework Foundation l8rebootui.m -o "$TEST_BIN"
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
    "$LDID" -v > "$SANDBOX/ldid.txt" 2>&1 || true
    grep -q "Link Identity Editor" "$SANDBOX/ldid.txt" \
        || { echo "[!] ldid at $LDID unusable" >&2; exit 1; }
fi

SDK="${LITER8_IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
[ -d "$SDK" ] || { echo "[!] iOS SDK missing: $SDK" >&2; exit 1; }

JB_MODE="${LITER8_JB_MODE-rootless}"
case "$JB_MODE" in
    rootless) INSTALL_NAME="/var/jb/usr/lib/TweakInject/l8rebootui.dylib" ;;
    roothide) INSTALL_NAME="@rpath/l8rebootui.dylib" ;;
    *) echo "[!] invalid LITER8_JB_MODE: $JB_MODE (expected rootless or roothide)" >&2; exit 1 ;;
esac

# Device fat dylib (arm64 + arm64e)
for arch in arm64 arm64e; do
    xcrun clang -isysroot "$SDK" -arch "$arch" \
        -I "$BASE/../common" -I "$BASE/../launchdhook" \
        -miphoneos-version-min=15.0 -O2 -fno-objc-arc -Wall -Wextra -Werror \
        -dynamiclib -Wl,-not_for_dyld_shared_cache \
        -install_name "$INSTALL_NAME" \
        -framework Foundation \
        l8rebootui.m -o "l8rebootui_$arch.dylib"
done

lipo -create l8rebootui_arm64.dylib l8rebootui_arm64e.dylib -output l8rebootui.dylib
rm -f l8rebootui_arm64.dylib l8rebootui_arm64e.dylib

"$LDID" -S -Icom.liter8.l8rebootui -Cadhoc l8rebootui.dylib

archs=$(lipo -archs l8rebootui.dylib)
case " $archs " in *" arm64 "*) ;; *) echo "[!] missing arm64 slice" >&2; exit 1 ;; esac
case " $archs " in *" arm64e "*) ;; *) echo "[!] missing arm64e slice" >&2; exit 1 ;; esac

for arch in arm64 arm64e; do
    otool -arch "$arch" -D l8rebootui.dylib > "$SANDBOX/install_name_$arch.txt"
    install_name=$(tail -n 1 "$SANDBOX/install_name_$arch.txt")
    [ "$install_name" = "$INSTALL_NAME" ] \
        || { echo "[!] unexpected install_name ($arch): $install_name (expected $INSTALL_NAME)" >&2; exit 1; }

    otool -arch "$arch" -L l8rebootui.dylib > "$SANDBOX/otool_L_$arch.txt"
    if ! grep -q '/System/Library/Frameworks/Foundation\.framework/Foundation' "$SANDBOX/otool_L_$arch.txt"; then
        echo "[!] l8rebootui.dylib ($arch) does not link Foundation.framework" >&2
        exit 1
    fi
    if grep -qE 'UIKit|Preferences|GeneralSettingsUI|PreferencesUI|LocalAuthentication' "$SANDBOX/otool_L_$arch.txt"; then
        echo "[!] l8rebootui.dylib ($arch) unexpectedly links forbidden UI/Preferences frameworks" >&2
        exit 1
    fi

    nm -arch "$arch" -m l8rebootui.dylib > "$SANDBOX/nm_$arch.txt"
    if grep -q 'dynamically looked up' "$SANDBOX/nm_$arch.txt"; then
        echo "[!] l8rebootui.dylib ($arch) contains undefined dynamic_lookup symbols" >&2
        exit 1
    fi

    otool -arch "$arch" -l l8rebootui.dylib > "$SANDBOX/otool_l_$arch.txt"
    if grep -q '__interpose' "$SANDBOX/otool_l_$arch.txt"; then
        echo "[!] l8rebootui.dylib ($arch) unexpectedly contains __interpose" >&2
        exit 1
    fi
done

strings -a l8rebootui.dylib > "$SANDBOX/strings.txt"
if grep -qE 'L8_REBOOTUI_REQUEST_PATH|LITER8_REBOOTUI_JETSAM_(REQUEST|CONFIG)_PATH' "$SANDBOX/strings.txt"; then
    echo "[!] production dylib contains forbidden test path override string" >&2
    exit 1
fi

[ -z "$("$LDID" -e l8rebootui.dylib)" ] \
    || { echo "[!] l8rebootui.dylib carries entitlements" >&2; exit 1; }
for arch in arm64 arm64e; do
    lipo -thin "$arch" l8rebootui.dylib -output "$SANDBOX/l8rebootui.$arch.dylib"
    [ -z "$("$LDID" -e "$SANDBOX/l8rebootui.$arch.dylib")" ] \
        || { echo "[!] l8rebootui.dylib ($arch) carries entitlements" >&2; exit 1; }
done
codesign -d --entitlements :- l8rebootui.dylib > "$SANDBOX/entitlements.txt" 2>/dev/null || true
if grep -qE 'get-task-allow|task_for_pid-allow' "$SANDBOX/entitlements.txt"; then
    echo "[!] l8rebootui.dylib carries forbidden entitlements" >&2
    exit 1
fi
codesign -dv l8rebootui.dylib > "$SANDBOX/codesign.txt" 2>&1
if ! grep -q 'flags=0x2(adhoc)' "$SANDBOX/codesign.txt"; then
    echo "[!] l8rebootui.dylib is not ad-hoc signed" >&2
    exit 1
fi
if ! grep -q 'Identifier=com.liter8.l8rebootui' "$SANDBOX/codesign.txt"; then
    echo "[!] l8rebootui.dylib missing Identifier=com.liter8.l8rebootui" >&2
    exit 1
fi
codesign -v l8rebootui.dylib

echo "[+] l8rebootui.dylib ($archs)  $(wc -c < l8rebootui.dylib | tr -d ' ') bytes"
