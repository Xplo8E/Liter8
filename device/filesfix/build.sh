#!/bin/sh
# Build l8files.dylib, the scoped FileProvider / UserManagement personal-persona
# fallback for SEP-less / ephemeral-storage boots, plus run its host self-test.
# Fat arm64+arm64e, -fno-objc-arc, pure method_setImplementation (no MSHookFunction,
# no __interpose), ad-hoc signed, and zero entitlements.
set -eu
cd "$(dirname "$0")"

HOST_TEST_ONLY=0
if [ "${1:-}" = "--host-test-only" ]; then
    HOST_TEST_ONLY=1
elif [ "${1:-}" != "" ]; then
    echo "Usage: $0 [--host-test-only]" >&2
    exit 2
fi

SANDBOX=$(mktemp -d "${TMPDIR:-/tmp}/l8files-build.XXXXXX")
trap 'rm -rf "$SANDBOX" l8files_arm64.dylib l8files_arm64e.dylib' EXIT

plutil -lint l8files.plist >/dev/null
if grep -q 'com\.apple\.Foundation' l8files.plist; then
    echo "[!] l8files.plist must not target com.apple.Foundation" >&2
    exit 1
fi
for proc in fileproviderd LocalStorageFileProvider Files Downloads \
    com.apple.DocumentManagerCore.Downloads com.apple.DocumentManagerCore.Rename \
    SaveToFiles com.apple.DocumentManager.Service MobileSafari; do
    if ! grep -q "<string>$proc</string>" l8files.plist; then
        echo "[!] l8files.plist missing target executable: $proc" >&2
        exit 1
    fi
done

JB_MODE="${LITER8_JB_MODE-rootless}"
case "$JB_MODE" in
    rootless) INSTALL_NAME="/var/jb/usr/lib/TweakInject/l8files.dylib" ;;
    roothide) INSTALL_NAME="@rpath/l8files.dylib" ;;
    *) echo "[!] invalid LITER8_JB_MODE: $JB_MODE (expected rootless or roothide)" >&2; exit 1 ;;
esac

# Self-test on the host first (runs before iPhoneOS SDK resolution so CLT-only
# hosts can execute --host-test-only without Xcode).
if command -v xcrun >/dev/null 2>&1 && [ "$(uname)" = Darwin ]; then
    TEST_BIN="$SANDBOX/l8files-test"
    xcrun clang -DLITER8_FILES_TEST -fno-objc-arc -Wall -Wextra -Werror -O2 \
        -framework Foundation test_l8files.m -o "$TEST_BIN"
    L8_FILES_MARKER_PATH="$SANDBOX/marker" "$TEST_BIN"
fi

if [ "$HOST_TEST_ONLY" -eq 1 ]; then
    exit 0
fi

LDID=../../tools/ldid_macosx_arm64
"$LDID" -v > "$SANDBOX/ldid.txt" 2>&1 || true
if ! grep -q "Link Identity Editor" "$SANDBOX/ldid.txt"; then
    LDID=$(command -v ldid || true)
    [ -n "$LDID" ] || { echo "[!] ldid not found; install ldid-procursus" >&2; exit 1; }
    "$LDID" -v > "$SANDBOX/ldid.txt" 2>&1 || true
    grep -q "Link Identity Editor" "$SANDBOX/ldid.txt" \
        || { echo "[!] ldid at $LDID unusable" >&2; exit 1; }
fi

# Command Line Tools have no iPhoneOS SDK. Point LITER8_IOS_SDK at an
# unpacked one (for example Theos's) to build without Xcode.
SDK="${LITER8_IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
[ -d "$SDK" ] || { echo "[!] iOS SDK missing: $SDK" >&2; exit 1; }

for arch in arm64 arm64e; do
    xcrun clang -isysroot "$SDK" -arch "$arch" \
        -miphoneos-version-min=15.0 -O2 -fno-objc-arc -Wall -Wextra -Werror \
        -dynamiclib -Wl,-not_for_dyld_shared_cache \
        -install_name "$INSTALL_NAME" \
        -framework Foundation l8files.m -o "l8files_$arch.dylib"
done

lipo -create l8files_arm64.dylib l8files_arm64e.dylib -output l8files.dylib
rm -f l8files_arm64.dylib l8files_arm64e.dylib

"$LDID" -S -Icom.liter8.l8files -Cadhoc l8files.dylib

archs=$(lipo -archs l8files.dylib)
case " $archs " in *" arm64 "*)  ;; *) echo "[!] missing arm64 slice"  >&2; exit 1 ;; esac
case " $archs " in *" arm64e "*) ;; *) echo "[!] missing arm64e slice" >&2; exit 1 ;; esac

for arch in arm64 arm64e; do
    otool -arch "$arch" -D l8files.dylib > "$SANDBOX/install_name_$arch.txt"
    install_name=$(tail -n 1 "$SANDBOX/install_name_$arch.txt")
    [ "$install_name" = "$INSTALL_NAME" ] \
        || { echo "[!] unexpected install_name ($arch): $install_name (expected $INSTALL_NAME)" >&2; exit 1; }

    otool -arch "$arch" -L l8files.dylib > "$SANDBOX/otool_L_$arch.txt"
    if ! grep -q '/System/Library/Frameworks/Foundation\.framework/Foundation' "$SANDBOX/otool_L_$arch.txt"; then
        echo "[!] l8files.dylib ($arch) does not link Foundation.framework" >&2
        exit 1
    fi
    if grep -qE 'UserManagement|FileProvider|DocumentManager|SafariServices|InstalledContentLibrary' "$SANDBOX/otool_L_$arch.txt"; then
        echo "[!] l8files.dylib ($arch) unexpectedly links private/target frameworks" >&2
        exit 1
    fi

    otool -arch "$arch" -l l8files.dylib > "$SANDBOX/otool_l_$arch.txt"
    if grep -q '__interpose' "$SANDBOX/otool_l_$arch.txt"; then
        echo "[!] l8files.dylib ($arch) unexpectedly contains __interpose" >&2
        exit 1
    fi

    nm -arch "$arch" -m l8files.dylib > "$SANDBOX/nm_$arch.txt"
    if grep -q 'dynamically looked up' "$SANDBOX/nm_$arch.txt"; then
        echo "[!] l8files.dylib ($arch) contains undefined dynamic_lookup symbols" >&2
        exit 1
    fi
done

strings -a l8files.dylib > "$SANDBOX/strings.txt"
for forbidden in LITER8_FILES_TEST L8_FILES_MARKER_PATH L8_FILES_TEST_PROGNAME L8_FILES_TEST_EUID L8_FILES_FALLBACK_HOME L8TestPersonaAttributes; do
    if grep -q "$forbidden" "$SANDBOX/strings.txt"; then
        echo "[!] production dylib contains forbidden test/debug string: $forbidden" >&2
        exit 1
    fi
done

[ -z "$("$LDID" -e l8files.dylib)" ] \
    || { echo "[!] l8files.dylib unexpectedly carries entitlements" >&2; exit 1; }
for arch in arm64 arm64e; do
    lipo -thin "$arch" l8files.dylib -output "$SANDBOX/l8files.$arch.dylib"
    [ -z "$("$LDID" -e "$SANDBOX/l8files.$arch.dylib")" ] \
        || { echo "[!] l8files.dylib ($arch) carries entitlements" >&2; exit 1; }
done
codesign -d --entitlements :- l8files.dylib > "$SANDBOX/entitlements.txt" 2>/dev/null || true
if grep -qE 'get-task-allow|task_for_pid-allow' "$SANDBOX/entitlements.txt"; then
    echo "[!] l8files.dylib carries forbidden entitlements" >&2
    exit 1
fi
codesign -dv l8files.dylib > "$SANDBOX/codesign.txt" 2>&1
if ! grep -q 'flags=0x2(adhoc)' "$SANDBOX/codesign.txt"; then
    echo "[!] l8files.dylib is not ad-hoc signed" >&2
    exit 1
fi
if ! grep -q 'Identifier=com.liter8.l8files' "$SANDBOX/codesign.txt"; then
    echo "[!] l8files.dylib missing Identifier=com.liter8.l8files" >&2
    exit 1
fi
codesign -v l8files.dylib

echo "[+] l8files.dylib  $(wc -c < l8files.dylib | tr -d ' ') bytes ($archs, $INSTALL_NAME)"
