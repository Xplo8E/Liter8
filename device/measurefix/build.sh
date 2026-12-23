#!/bin/sh
# Build l8measure.dylib (marker-gated failure-observed Measure engine-5 fallback) and
# run its host self-tests. Fat arm64+arm64e, -fno-objc-arc, method swizzles only
# (no MSHookFunction, no __interpose), ad-hoc signed, and zero entitlements.
set -eu
cd "$(dirname "$0")"

HOST_TEST_ONLY=0
if [ "${1:-}" = "--host-test-only" ]; then
    HOST_TEST_ONLY=1
elif [ "${1:-}" != "" ]; then
    echo "Usage: $0 [--host-test-only]" >&2
    exit 2
fi

SANDBOX=$(mktemp -d "${TMPDIR:-/tmp}/l8measure-build.XXXXXX")
trap 'rm -rf "$SANDBOX" l8measure_arm64.dylib l8measure_arm64e.dylib' EXIT

# The filter must name exactly one bundle: Measure, by its real identifier
# (read from Measure.app/Info.plist on 24B156: com.apple.measure).
plutil -lint l8measure.plist >/dev/null
python3 - <<'PY'
import plistlib, sys

with open("l8measure.plist", "rb") as fh:
    data = plistlib.load(fh)
expected = {"Filter": {"Bundles": ["com.apple.measure"]}}
if data != expected:
    sys.stderr.write(f"[!] l8measure.plist must equal {expected!r}, got {data!r}\n")
    sys.exit(1)
PY

# Host self-tests (LITER8_MEASURE_TEST) - runs before iPhoneOS SDK resolution
# so CLT-only hosts can run --host-test-only. The marker lives in the sandbox
# and is created with each trust state by the test itself.
if command -v xcrun >/dev/null 2>&1 && [ "$(uname)" = Darwin ]; then
    TEST_BIN="$SANDBOX/l8measure-test"
    xcrun clang -DLITER8_MEASURE_TEST \
        -DL8_MEASURE_MARKER="\"$SANDBOX/marker\"" \
        -fno-objc-arc -Wall -Wextra -Werror -O2 \
        -I../common -framework Foundation test_l8measure.m -o "$TEST_BIN"
    "$TEST_BIN"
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

JB_MODE="${LITER8_JB_MODE-rootless}"
case "$JB_MODE" in
    rootless) INSTALL_NAME="/var/jb/usr/lib/TweakInject/l8measure.dylib" ;;
    roothide) INSTALL_NAME="@rpath/l8measure.dylib" ;;
    *) echo "[!] invalid LITER8_JB_MODE: $JB_MODE (expected rootless or roothide)" >&2; exit 1 ;;
esac

for arch in arm64 arm64e; do
    xcrun clang -isysroot "$SDK" -arch "$arch" \
        -miphoneos-version-min=15.0 -O2 -fno-objc-arc -Wall -Wextra -Werror \
        -dynamiclib -Wl,-not_for_dyld_shared_cache \
        -install_name "$INSTALL_NAME" \
        -I../common -framework Foundation l8measure.m -o "l8measure_$arch.dylib"
done

lipo -create l8measure_arm64.dylib l8measure_arm64e.dylib -output l8measure.dylib
rm -f l8measure_arm64.dylib l8measure_arm64e.dylib

"$LDID" -S -Icom.liter8.l8measure -Cadhoc l8measure.dylib

archs=$(lipo -archs l8measure.dylib)
case " $archs " in *" arm64 "*)  ;; *) echo "[!] missing arm64 slice"  >&2; exit 1 ;; esac
case " $archs " in *" arm64e "*) ;; *) echo "[!] missing arm64e slice" >&2; exit 1 ;; esac

for arch in arm64 arm64e; do
    otool -arch "$arch" -D l8measure.dylib > "$SANDBOX/install_name_$arch.txt"
    install_name=$(tail -n 1 "$SANDBOX/install_name_$arch.txt")
    [ "$install_name" = "$INSTALL_NAME" ] \
        || { echo "[!] unexpected install_name ($arch): $install_name (expected $INSTALL_NAME)" >&2; exit 1; }

    otool -arch "$arch" -L l8measure.dylib > "$SANDBOX/otool_L_$arch.txt"
    if grep -qE 'SceneIntelligence|ARKit|Espresso|ANEServices|AppleNeuralEngine' "$SANDBOX/otool_L_$arch.txt"; then
        echo "[!] l8measure.dylib ($arch) unexpectedly links target frameworks" >&2
        exit 1
    fi
    otool -arch "$arch" -l l8measure.dylib > "$SANDBOX/otool_l_$arch.txt"
    if grep -q '__interpose' "$SANDBOX/otool_l_$arch.txt"; then
        echo "[!] l8measure.dylib ($arch) unexpectedly contains __interpose" >&2
        exit 1
    fi
    nm -arch "$arch" -m l8measure.dylib > "$SANDBOX/nm_$arch.txt"
    if grep -q 'dynamically looked up' "$SANDBOX/nm_$arch.txt"; then
        echo "[!] l8measure.dylib ($arch) contains undefined dynamic_lookup symbols" >&2
        exit 1
    fi
done

strings -a l8measure.dylib > "$SANDBOX/strings.txt"
for forbidden in LITER8_MEASURE_TEST L8_MEASURE_MARKER L8TestSceneUnderstanding L8TestNetworkEspresso; do
    if grep -q "$forbidden" "$SANDBOX/strings.txt"; then
        echo "[!] production dylib contains forbidden test/debug string: $forbidden" >&2
        exit 1
    fi
done

[ -z "$("$LDID" -e l8measure.dylib)" ] \
    || { echo "[!] l8measure.dylib carries entitlements" >&2; exit 1; }
codesign -dv l8measure.dylib > "$SANDBOX/codesign.txt" 2>&1
grep -q 'flags=0x2(adhoc)' "$SANDBOX/codesign.txt" \
    || { echo "[!] l8measure.dylib is not ad-hoc signed" >&2; exit 1; }
grep -q 'Identifier=com.liter8.l8measure' "$SANDBOX/codesign.txt" \
    || { echo "[!] l8measure.dylib missing Identifier=com.liter8.l8measure" >&2; exit 1; }
codesign -v l8measure.dylib

echo "[+] l8measure.dylib ($archs, $INSTALL_NAME, $(wc -c < l8measure.dylib | tr -d ' ') bytes)"
