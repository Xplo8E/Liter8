#!/bin/sh
# Build l8hybrid27.dylib (marker-gated, PPL-safe iOS 27 userland on A12
# 22H390 compatibility interposer) and run its host self-tests.
# Fat arm64+arm64e, pure C (no Foundation/ObjC), __DATA,__interpose only,
# ad-hoc signed, and zero entitlements.
set -eu

cd "$(dirname "$0")"

HOST_TEST_ONLY=0
if [ "${1:-}" = "--host-test-only" ]; then
    HOST_TEST_ONLY=1
elif [ "${1:-}" != "" ]; then
    echo "Usage: $0 [--host-test-only]" >&2
    exit 2
fi

SANDBOX=$(mktemp -d "${TMPDIR:-/tmp}/l8hybrid27-build.XXXXXX")
trap 'rm -rf "$SANDBOX" l8hybrid27_arm64.dylib l8hybrid27_arm64e.dylib' EXIT

# Host self-tests (LITER8_HYBRID27_TEST) — runs before iPhoneOS SDK resolution
# so CLT-only hosts can run --host-test-only without Xcode or mutating dylibs.
if command -v xcrun >/dev/null 2>&1 && [ "$(uname)" = Darwin ]; then
    TEST_BIN="$SANDBOX/l8hybrid27-test"
    xcrun clang -DLITER8_HYBRID27_TEST -Wall -Wextra -Werror -O2 \
        l8hybrid27.c -o "$TEST_BIN"
    LITER8_HYBRID27_MARKER_PATH="$SANDBOX/marker" \
    LITER8_HYBRID27_PRODUCT_PATH="$SANDBOX/product" \
    LITER8_HYBRID27_AVE_DONOR_PATH="$SANDBOX/ave-donor" \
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
        || { echo "[!] ldid at $LDID cannot run here" >&2; exit 1; }
fi

# Command Line Tools have no iPhoneOS SDK. Point LITER8_IOS_SDK at an
# unpacked one (for example Theos's) to build without Xcode.
SDK="${LITER8_IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
[ -d "$SDK" ] || { echo "[!] iOS SDK missing: $SDK" >&2; exit 1; }

INSTALL_NAME="/usr/lib/l8hybrid27.dylib"

for arch in arm64 arm64e; do
    xcrun clang -isysroot "$SDK" -arch "$arch" \
        -miphoneos-version-min=15.0 -O2 -Wall -Wextra -Werror \
        -dynamiclib -Wl,-not_for_dyld_shared_cache \
        -install_name "$INSTALL_NAME" \
        -framework IOKit \
        l8hybrid27.c -o "l8hybrid27_$arch.dylib"
done

lipo -create l8hybrid27_arm64.dylib l8hybrid27_arm64e.dylib -output l8hybrid27.dylib
rm -f l8hybrid27_arm64.dylib l8hybrid27_arm64e.dylib

"$LDID" -S -Icom.liter8.l8hybrid27 -Cadhoc l8hybrid27.dylib

archs=$(lipo -archs l8hybrid27.dylib)
case " $archs " in *" arm64 "*)  ;; *) echo "[!] missing arm64 slice"  >&2; exit 1 ;; esac
case " $archs " in *" arm64e "*) ;; *) echo "[!] missing arm64e slice" >&2; exit 1 ;; esac

for arch in arm64 arm64e; do
    otool -arch "$arch" -D l8hybrid27.dylib > "$SANDBOX/install_name_$arch.txt"
    install_name=$(tail -n 1 "$SANDBOX/install_name_$arch.txt")
    [ "$install_name" = "$INSTALL_NAME" ] \
        || { echo "[!] unexpected install_name ($arch): $install_name (expected $INSTALL_NAME)" >&2; exit 1; }

    interpose_size=$(otool -arch "$arch" -l l8hybrid27.dylib \
        | awk '/sectname __interpose/{found=1} found && /size/{print $2; exit}')
    [ "$interpose_size" = "0x0000000000000050" ] \
        || { echo "[!] l8hybrid27 ($arch) expected 5 interposers (0x50 bytes), got ${interpose_size:-none}" >&2; exit 1; }

    otool -arch "$arch" -L l8hybrid27.dylib > "$SANDBOX/otool_L_$arch.txt"
    if ! grep -q '/System/Library/Frameworks/IOKit\.framework/' "$SANDBOX/otool_L_$arch.txt"; then
        echo "[!] l8hybrid27.dylib ($arch) does not link IOKit.framework" >&2
        exit 1
    fi
    if grep -qE 'Foundation|UIKit|CoreFoundation|libobjc|AppleKeyStore|Security' "$SANDBOX/otool_L_$arch.txt"; then
        echo "[!] l8hybrid27.dylib ($arch) unexpectedly links ObjC/CF/private frameworks" >&2
        exit 1
    fi

    nm -arch "$arch" -m l8hybrid27.dylib > "$SANDBOX/nm_$arch.txt"
    if grep -q 'dynamically looked up' "$SANDBOX/nm_$arch.txt"; then
        echo "[!] l8hybrid27.dylib ($arch) contains undefined dynamic_lookup symbols" >&2
        exit 1
    fi
done

strings -a l8hybrid27.dylib > "$SANDBOX/strings.txt"
for forbidden in LITER8_HYBRID27_TEST LITER8_HYBRID27_MARKER_PATH LITER8_HYBRID27_SYS_MARKER_PATH LITER8_HYBRID27_PRODUCT_PATH LITER8_HYBRID27_AVE_DONOR_PATH l8_test_stock_; do
    if grep -q "$forbidden" "$SANDBOX/strings.txt"; then
        echo "[!] production dylib contains forbidden test string: $forbidden" >&2
        exit 1
    fi
done

[ -z "$("$LDID" -e l8hybrid27.dylib)" ] \
    || { echo "[!] l8hybrid27.dylib unexpectedly carries entitlements" >&2; exit 1; }
for arch in arm64 arm64e; do
    lipo -thin "$arch" l8hybrid27.dylib -output "$SANDBOX/l8hybrid27.$arch.dylib"
    [ -z "$("$LDID" -e "$SANDBOX/l8hybrid27.$arch.dylib")" ] \
        || { echo "[!] l8hybrid27.dylib ($arch) carries entitlements" >&2; exit 1; }
done
codesign -d --entitlements :- l8hybrid27.dylib > "$SANDBOX/entitlements.txt" 2>/dev/null || true
if grep -qE 'get-task-allow|task_for_pid-allow' "$SANDBOX/entitlements.txt"; then
    echo "[!] l8hybrid27.dylib carries forbidden entitlements" >&2
    exit 1
fi
codesign -dv l8hybrid27.dylib > "$SANDBOX/codesign.txt" 2>&1
if ! grep -q 'flags=0x2(adhoc)' "$SANDBOX/codesign.txt"; then
    echo "[!] l8hybrid27.dylib is not ad-hoc signed" >&2
    exit 1
fi
if ! grep -q 'Identifier=com.liter8.l8hybrid27' "$SANDBOX/codesign.txt"; then
    echo "[!] l8hybrid27.dylib missing Identifier=com.liter8.l8hybrid27" >&2
    exit 1
fi
codesign -v l8hybrid27.dylib

echo "[+] l8hybrid27.dylib ($archs, $INSTALL_NAME, $(wc -c < l8hybrid27.dylib | tr -d ' ') bytes)"
