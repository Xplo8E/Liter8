#!/bin/sh
# Build l8ctkd.dylib (hardware SEPOS keybag provider for stock ctkd) and the
# l8sepbag helper, running the host self-test first. Fat arm64+arm64e, ad-hoc
# signed, zero entitlements, and no linkage to CryptoTokenKit or AppleKeyStore.
set -eu

BASE="$(cd "$(dirname "$0")" && pwd)"
TOOLS="$BASE/../../tools"
LDID="$TOOLS/ldid_macosx_arm64"
"$LDID" -v 2>&1 | grep -q "Link Identity Editor" || LDID=$(command -v ldid || true)
"$LDID" -v 2>&1 | grep -q "Link Identity Editor" \
    || { echo "[!] ldid not found; install ldid-procursus" >&2; exit 1; }

SDK="${LITER8_IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
[ -d "$SDK" ] || { echo "[!] iOS SDK missing: $SDK" >&2; exit 1; }

JB_MODE="${LITER8_JB_MODE-rootless}"
case "$JB_MODE" in
    rootless) INSTALL_NAME="/var/jb/usr/lib/TweakInject/l8ctkd.dylib" ;;
    roothide) INSTALL_NAME="@rpath/l8ctkd.dylib" ;;
    *) echo "[!] invalid LITER8_JB_MODE: $JB_MODE (expected rootless or roothide)" >&2; exit 1 ;;
esac

OUT="$BASE/l8ctkd.dylib"
HELPER="$BASE/l8sepbag"
trap 'rm -f "$BASE/l8ctkd_arm64.dylib" "$BASE/l8ctkd_arm64e.dylib" "$BASE/l8sepbag_arm64" "$BASE/l8sepbag_arm64e"' EXIT

( cd "$BASE" && ./build-host-test.sh )

plutil -lint "$BASE/l8ctkd.plist" >/dev/null \
    || { echo "[!] l8ctkd.plist failed plutil lint" >&2; exit 1; }

for arch in arm64 arm64e; do
    xcrun clang -isysroot "$SDK" -arch "$arch" \
        -miphoneos-version-min=15.0 -O2 -fno-objc-arc -Wall -Wextra -Werror \
        -dynamiclib -Wl,-not_for_dyld_shared_cache \
        -install_name "$INSTALL_NAME" \
        -framework Foundation \
        -o "$BASE/l8ctkd_$arch.dylib" "$BASE/l8ctkd.m"

    xcrun clang -isysroot "$SDK" -arch "$arch" \
        -miphoneos-version-min=15.0 -O2 -Wall -Wextra -Werror \
        -o "$BASE/l8sepbag_$arch" "$BASE/l8sepbag.c"
done

lipo -create "$BASE/l8ctkd_arm64.dylib" "$BASE/l8ctkd_arm64e.dylib" -output "$OUT"
rm -f "$BASE/l8ctkd_arm64.dylib" "$BASE/l8ctkd_arm64e.dylib"
"$LDID" -S -Icom.liter8.l8ctkd -Cadhoc "$OUT"

lipo -create "$BASE/l8sepbag_arm64" "$BASE/l8sepbag_arm64e" -output "$HELPER"
rm -f "$BASE/l8sepbag_arm64" "$BASE/l8sepbag_arm64e"
"$LDID" -S"$BASE/l8sepbag.entitlements" -Icom.liter8.l8sepbag -Cadhoc "$HELPER"

for bin in "$OUT" "$HELPER"; do
    archs=$(lipo -archs "$bin")
    case " $archs " in *" arm64 "*)  ;; *) echo "[!] $bin missing arm64"  >&2; exit 1 ;; esac
    case " $archs " in *" arm64e "*) ;; *) echo "[!] $bin missing arm64e" >&2; exit 1 ;; esac
    if [ "$bin" = "$OUT" ]; then
        [ -z "$("$LDID" -e "$bin")" ] \
            || { echo "[!] $bin unexpectedly carries entitlements" >&2; exit 1; }
    else
        "$LDID" -e "$bin" | grep -q 'com.apple.private.security.storage.AppBundles' \
            || { echo "[!] $bin missing AppBundles entitlement" >&2; exit 1; }
    fi
    codesign -dv "$bin" 2>&1 | grep -q 'flags=0x2(adhoc)' \
        || { echo "[!] $bin is not ad-hoc signed" >&2; exit 1; }
    codesign -v "$bin" \
        || { echo "[!] $bin code signature failed verification" >&2; exit 1; }
done

install_name=$(otool -arch arm64 -D "$OUT" | tail -n 1)
[ "$install_name" = "$INSTALL_NAME" ] \
    || { echo "[!] unexpected install_name: $install_name (expected $INSTALL_NAME)" >&2; exit 1; }

for arch in arm64 arm64e; do
    if otool -arch "$arch" -L "$OUT" | grep -qE 'CryptoTokenKit|AppleKeyStore'; then
        echo "[!] $arch unexpectedly links CryptoTokenKit or AppleKeyStore" >&2
        exit 1
    fi
    if nm -arch "$arch" -m "$OUT" | grep -q 'dynamically looked up'; then
        echo "[!] $arch contains undefined dynamic_lookup symbols" >&2
        exit 1
    fi
done

echo "[+] $OUT + $HELPER ($archs, hardware SEPOS ctkd keybag provider)"
