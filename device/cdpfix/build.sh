#!/bin/sh
# Build l8cdp.dylib, the client-side CDPContext / AASignInFlowController
# lock-assertion opt-out tweak, and run its host self-test first.
# Fat arm64+arm64e, compiled with -fno-objc-arc, ad-hoc signed, zero
# entitlements, and no linkage to CoreCDP or AppleAccount.
set -eu

BASE="$(cd "$(dirname "$0")" && pwd)"
TOOLS="$BASE/../../tools"
LDID="$TOOLS/ldid_macosx_arm64"
"$LDID" -v 2>&1 | grep -q "Link Identity Editor" || LDID=$(command -v ldid || true)
"$LDID" -v 2>&1 | grep -q "Link Identity Editor" \
    || { echo "[!] ldid not found; install ldid-procursus" >&2; exit 1; }

SDK="${LITER8_IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
[ -d "$SDK" ] || { echo "[!] iOS SDK missing: $SDK" >&2; exit 1; }

JB_MODE="${LITER8_JB_MODE:-rootless}"
case "$JB_MODE" in
    rootless) INSTALL_NAME="/var/jb/usr/lib/TweakInject/l8cdp.dylib" ;;
    roothide) INSTALL_NAME="@rpath/l8cdp.dylib" ;;
    *) echo "[!] invalid LITER8_JB_MODE: $JB_MODE (expected rootless or roothide)" >&2; exit 1 ;;
esac

OUT="$BASE/l8cdp.dylib"
trap 'rm -f "$BASE/l8cdp_arm64.dylib" "$BASE/l8cdp_arm64e.dylib"' EXIT

( cd "$BASE" && ./build-host-test.sh )

plutil -lint "$BASE/l8cdp.plist" >/dev/null \
    || { echo "[!] l8cdp.plist failed plutil lint" >&2; exit 1; }

for arch in arm64 arm64e; do
    xcrun clang -isysroot "$SDK" -arch "$arch" \
        -miphoneos-version-min=15.0 -O2 -fno-objc-arc -Wall -Wextra -Werror \
        -dynamiclib -Wl,-not_for_dyld_shared_cache \
        -install_name "$INSTALL_NAME" \
        -framework Foundation \
        -o "$BASE/l8cdp_$arch.dylib" "$BASE/l8cdp.m"
done

lipo -create "$BASE/l8cdp_arm64.dylib" "$BASE/l8cdp_arm64e.dylib" -output "$OUT"
rm -f "$BASE/l8cdp_arm64.dylib" "$BASE/l8cdp_arm64e.dylib"

"$LDID" -S -Icom.liter8.l8cdp -Cadhoc "$OUT"

archs=$(lipo -archs "$OUT")
case " $archs " in *" arm64 "*)  ;; *) echo "[!] missing arm64 slice"  >&2; exit 1 ;; esac
case " $archs " in *" arm64e "*) ;; *) echo "[!] missing arm64e slice" >&2; exit 1 ;; esac

install_name=$(otool -arch arm64 -D "$OUT" | tail -n 1)
[ "$install_name" = "$INSTALL_NAME" ] \
    || { echo "[!] unexpected install_name: $install_name (expected $INSTALL_NAME)" >&2; exit 1; }

for arch in arm64 arm64e; do
    if otool -arch "$arch" -L "$OUT" | grep -qE 'CoreCDP|AppleAccount'; then
        echo "[!] $arch unexpectedly links CoreCDP or AppleAccount" >&2
        exit 1
    fi
    if nm -arch "$arch" -m "$OUT" | grep -q 'dynamically looked up'; then
        echo "[!] $arch contains undefined dynamic_lookup symbols" >&2
        exit 1
    fi
done

[ -z "$("$LDID" -e "$OUT")" ] \
    || { echo "[!] l8cdp.dylib unexpectedly carries entitlements" >&2; exit 1; }
codesign -dv "$OUT" 2>&1 | grep -q 'flags=0x2(adhoc)' \
    || { echo "[!] l8cdp.dylib is not ad-hoc signed" >&2; exit 1; }
codesign -v "$OUT" \
    || { echo "[!] l8cdp.dylib code signature failed verification" >&2; exit 1; }

echo "[+] $OUT ($archs, CDPContext/AASignInFlowController lock-assertion opt-out)"
