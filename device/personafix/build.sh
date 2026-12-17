#!/bin/sh
# Build l8persona.dylib, the install-path persona fallback for the SEP-less
# boot, plus run its host self-test. Ad-hoc signed; no get-task-allow (AMFI
# SIGKILLs an ad-hoc binary carrying it). No entitlement: it swizzles one
# Objective-C method inside installd and installcoordinationd.
set -e
cd "$(dirname "$0")"

HOST_TEST_ONLY=0
if [ "${1:-}" = "--host-test-only" ]; then
    HOST_TEST_ONLY=1
elif [ "${1:-}" != "" ]; then
    echo "Usage: $0 [--host-test-only]" >&2
    exit 2
fi

plutil -lint l8persona.plist >/dev/null
for proc in installd installcoordinationd appstored; do
    if ! grep -q "<string>$proc</string>" l8persona.plist; then
        echo "[!] l8persona.plist missing target executable: $proc" >&2
        exit 1
    fi
done

JB_MODE="${LITER8_JB_MODE-rootless}"
case "$JB_MODE" in
    rootless) INSTALL_NAME="/var/jb/usr/lib/TweakInject/l8persona.dylib" ;;
    roothide) INSTALL_NAME="@rpath/l8persona.dylib" ;;
    *) echo "[!] invalid LITER8_JB_MODE: $JB_MODE (expected rootless or roothide)" >&2; exit 1 ;;
esac

# Self-test on the host first, with stand-in classes: macOS ships its own
# InstalledContentLibrary with classes of the same names, so the test names its
# own. The marker owner becomes the invoking user so the test needs no root.
if command -v clang >/dev/null 2>&1 && [ "$(uname)" = Darwin ]; then
    # mktemp -d, not -u: -u only picks a name, so between that and the test
    # writing the marker non-atomically anyone else on the host could put a
    # symlink there and have this truncate whatever it points at. A private
    # directory removes the race rather than narrowing it.
    marker_dir="$(mktemp -d "${TMPDIR:-/tmp}/l8persona-marker.XXXXXX")"
    marker="$marker_dir/marker"
    xcrun clang -DLITER8_PERSONA_TEST -DL8_PERSONA_MARKER="\"$marker\"" \
        -DL8_PERSONA_OWNER="getuid()" -DL8_IDENTITY_CLASS='"L8TestAppIdentity"' \
        -DL8_USERMGMT_CLASS='"L8TestUserManagement"' \
        -DL8_PRIMARY_SYMBOL='"L8TestPrimaryPersona"' \
        -framework Foundation l8persona.m -o .l8persona-test
    ./.l8persona-test
    rm -f .l8persona-test
    rm -rf "$marker_dir"
fi

if [ "$HOST_TEST_ONLY" -eq 1 ]; then
    exit 0
fi

LDID=../../tools/ldid_macosx_arm64
"$LDID" -v 2>&1 | grep -q "Link Identity Editor" || LDID=$(command -v ldid || true)
# Command Line Tools have no iPhoneOS SDK. Point LITER8_IOS_SDK at an
# unpacked one (for example Theos's) to build without Xcode.
SDK="${LITER8_IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
[ -d "$SDK" ] || { echo "[!] iOS SDK missing: $SDK" >&2; exit 1; }

xcrun clang -isysroot "$SDK" -arch arm64 -arch arm64e \
    -miphoneos-version-min=15.0 -O2 -Wall -Wextra -dynamiclib \
    -Wl,-not_for_dyld_shared_cache -install_name "$INSTALL_NAME" \
    -framework Foundation l8persona.m -o l8persona.dylib
# The filter reaches only installd and installcoordinationd, but the tweak still
# links nothing beyond Foundation: MIAppIdentity is resolved by name at runtime.
otool -L l8persona.dylib | grep -q InstalledContentLibrary \
    && { echo "[!] l8persona links InstalledContentLibrary" >&2; exit 1; }
install_name=$(otool -arch arm64 -D l8persona.dylib | tail -n 1)
[ "$install_name" = "$INSTALL_NAME" ] \
    || { echo "[!] unexpected install_name: $install_name (expected $INSTALL_NAME)" >&2; exit 1; }
"$LDID" -S -Icom.liter8.l8persona -Cadhoc l8persona.dylib
codesign -d --entitlements :- l8persona.dylib 2>/dev/null | grep -q get-task-allow \
    && { echo "[!] l8persona carries get-task-allow, AMFI will kill it"; exit 1; }
echo "[+] l8persona.dylib  $(wc -c < l8persona.dylib | tr -d ' ') bytes"
