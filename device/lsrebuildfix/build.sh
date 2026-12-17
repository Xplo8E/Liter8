#!/bin/sh
# Build l8lsrebuild.dylib, the LaunchServices rebuild preservation shim for
# trollstorehelper and TrollStoreLite, plus run its host self-test.
# Universal arm64+arm64e, -fno-objc-arc, ad-hoc signed, zero entitlements.
set -eu
cd "$(dirname "$0")"

HOST_TEST_ONLY=0
if [ "${1:-}" = "--host-test-only" ]; then
    HOST_TEST_ONLY=1
elif [ "${1:-}" != "" ]; then
    echo "Usage: $0 [--host-test-only]" >&2
    exit 2
fi

SANDBOX=$(mktemp -d "${TMPDIR:-/tmp}/l8lsrebuild-build.XXXXXX")
trap 'rm -rf "$SANDBOX"' EXIT

JB_MODE="${LITER8_JB_MODE-rootless}"
case "$JB_MODE" in
    rootless) INSTALL_NAME="/var/jb/usr/lib/TweakInject/l8lsrebuild.dylib" ;;
    roothide) INSTALL_NAME="@rpath/l8lsrebuild.dylib" ;;
    *) echo "[!] invalid LITER8_JB_MODE: $JB_MODE (expected rootless or roothide)" >&2; exit 1 ;;
esac

# Validate filter plist strictly.
plutil -lint l8lsrebuild.plist >/dev/null
if grep -q 'com\.apple\.Foundation' l8lsrebuild.plist; then
    echo "[!] l8lsrebuild.plist must not target com.apple.Foundation" >&2
    exit 1
fi
for proc in trollstorehelper TrollStoreLite; do
    if ! grep -q "<string>$proc</string>" l8lsrebuild.plist; then
        echo "[!] l8lsrebuild.plist missing target executable: $proc" >&2
        exit 1
    fi
done

# Host self-test first (runs before iPhoneOS SDK resolution so CLT-only
# hosts can run --host-test-only without Xcode).
if command -v xcrun >/dev/null 2>&1 && [ "$(uname)" = Darwin ]; then
    mkdir -p "$SANDBOX/Applications" "$SANDBOX/jb/Applications" "$SANDBOX/jb/usr/bin"
    TEST_BIN="$SANDBOX/l8lsrebuild-test"
    xcrun clang -DLITER8_LSREBUILD_TEST \
        -DL8_LSREBUILD_MARKER="\"$SANDBOX/marker\"" \
        -DL8_LSREBUILD_OWNER="getuid()" \
        -DL8_LSWORKSPACE_CLASS='"L8TestLSApplicationWorkspace"' \
        -DL8_SYSTEM_APPS_DIR="\"$SANDBOX/Applications\"" \
        -DL8_JB_APPS_DIR="\"$SANDBOX/jb/Applications\"" \
        -DL8_UICACHE_PATH="\"$SANDBOX/jb/usr/bin/uicache\"" \
        -fno-objc-arc -Wall -Wextra -Werror -O2 \
        -framework Foundation l8lsrebuild.m -o "$TEST_BIN"
    "$TEST_BIN"
fi

if [ "$HOST_TEST_ONLY" -eq 1 ]; then
    exit 0
fi

# Command Line Tools have no iPhoneOS SDK. Point LITER8_IOS_SDK at an
# unpacked one (for example Theos's) to build without Xcode.
SDK="${LITER8_IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
[ -d "$SDK" ] || { echo "[!] iOS SDK missing: $SDK" >&2; exit 1; }

xcrun clang -isysroot "$SDK" -arch arm64 -arch arm64e \
    -miphoneos-version-min=15.0 -O2 -fno-objc-arc -Wall -Wextra -Werror \
    -dynamiclib -Wl,-not_for_dyld_shared_cache \
    -install_name "$INSTALL_NAME" \
    -framework Foundation l8lsrebuild.m -o l8lsrebuild.dylib

codesign -f -s - -i com.liter8.l8lsrebuild l8lsrebuild.dylib

lipo_info=$(lipo -info l8lsrebuild.dylib)
archs=$(lipo -archs l8lsrebuild.dylib)
case " $archs " in *" arm64 "*)  ;; *) echo "[!] missing arm64 slice"  >&2; exit 1 ;; esac
case " $archs " in *" arm64e "*) ;; *) echo "[!] missing arm64e slice" >&2; exit 1 ;; esac

for arch in arm64 arm64e; do
    install_name=$(otool -arch "$arch" -D l8lsrebuild.dylib | tail -n 1)
    [ "$install_name" = "$INSTALL_NAME" ] \
        || { echo "[!] unexpected install_name ($arch): $install_name (expected $INSTALL_NAME)" >&2; exit 1; }
    if otool -arch "$arch" -L l8lsrebuild.dylib | grep -qE 'CoreServices|MobileCoreServices'; then
        echo "[!] l8lsrebuild.dylib ($arch) unexpectedly links CoreServices/MobileCoreServices" >&2
        exit 1
    fi
    if otool -arch "$arch" -l l8lsrebuild.dylib | grep -q '__interpose'; then
        echo "[!] l8lsrebuild.dylib ($arch) unexpectedly contains __interpose" >&2
        exit 1
    fi
    if nm -arch "$arch" -m l8lsrebuild.dylib | grep -q 'dynamically looked up'; then
        echo "[!] l8lsrebuild.dylib ($arch) contains undefined dynamic_lookup symbols" >&2
        exit 1
    fi
done

strings -a l8lsrebuild.dylib > "$SANDBOX/strings.txt"
for forbidden in LITER8_LSREBUILD_TEST L8TestLSApplicationWorkspace L8_TEST_UICACHE_LOG; do
    if grep -q "$forbidden" "$SANDBOX/strings.txt"; then
        echo "[!] production dylib contains forbidden test string: $forbidden" >&2
        exit 1
    fi
done

ents=$(codesign -d --entitlements :- l8lsrebuild.dylib 2>/dev/null || true)
[ -z "$ents" ] \
    || { echo "[!] l8lsrebuild.dylib unexpectedly carries entitlements" >&2; exit 1; }
if printf '%s\n' "$ents" | grep -q get-task-allow; then
    echo "[!] l8lsrebuild.dylib carries get-task-allow, AMFI will kill it" >&2
    exit 1
fi
codesign -dv l8lsrebuild.dylib 2>&1 | grep -q 'flags=0x2(adhoc)' \
    || { echo "[!] l8lsrebuild.dylib is not ad-hoc signed" >&2; exit 1; }
codesign -v l8lsrebuild.dylib

echo "[+] l8lsrebuild.dylib  $lipo_info  ($(wc -c < l8lsrebuild.dylib | tr -d ' ') bytes)"
