#!/bin/sh
# Build l8act.dylib (opt-in real Apple activation override for mobileactivationd
# on --with-sep boots), running the host self-test first. Fat arm64+arm64e,
# ad-hoc signed, zero entitlements.
set -eu

BASE="$(cd "$(dirname "$0")" && pwd)"
TOOLS="$BASE/../../tools"
LDID="$TOOLS/ldid_macosx_arm64"
"$LDID" -v 2>&1 | grep -q "Link Identity Editor" || LDID=$(command -v ldid || true)
"$LDID" -v 2>&1 | grep -q "Link Identity Editor" \
    || { echo "[!] ldid not found; install ldid-procursus" >&2; exit 1; }

SDK="${LITER8_IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
[ -d "$SDK" ] || { echo "[!] iOS SDK missing: $SDK" >&2; exit 1; }

OUT="$BASE/l8act.dylib"
trap 'rm -f "$BASE/l8act_arm64.dylib" "$BASE/l8act_arm64e.dylib"' EXIT

( cd "$BASE" && ./build-host-test.sh )

plutil -lint "$BASE/l8act.plist" >/dev/null \
    || { echo "[!] l8act.plist failed plutil lint" >&2; exit 1; }

for arch in arm64 arm64e; do
    xcrun clang -isysroot "$SDK" -arch "$arch" \
        -miphoneos-version-min=15.0 -O2 -fno-objc-arc -Wall -Wextra -Werror \
        -dynamiclib -Wl,-not_for_dyld_shared_cache \
        -install_name /var/jb/usr/lib/TweakInject/l8act.dylib \
        -framework Foundation \
        -o "$BASE/l8act_$arch.dylib" "$BASE/l8act.m"
done

lipo -create "$BASE/l8act_arm64.dylib" "$BASE/l8act_arm64e.dylib" -output "$OUT"
rm -f "$BASE/l8act_arm64.dylib" "$BASE/l8act_arm64e.dylib"

"$LDID" -S -Icom.liter8.l8act -Cadhoc "$OUT"

archs=$(lipo -archs "$OUT")
case " $archs " in *" arm64 "*)  ;; *) echo "[!] missing arm64 slice"  >&2; exit 1 ;; esac
case " $archs " in *" arm64e "*) ;; *) echo "[!] missing arm64e slice" >&2; exit 1 ;; esac

install_name=$(otool -arch arm64 -D "$OUT" | tail -n 1)
[ "$install_name" = "/var/jb/usr/lib/TweakInject/l8act.dylib" ] \
    || { echo "[!] unexpected install_name: $install_name" >&2; exit 1; }

for arch in arm64 arm64e; do
    if nm -arch "$arch" -m "$OUT" | grep -q 'dynamically looked up'; then
        echo "[!] $arch contains undefined dynamic_lookup symbols" >&2
        exit 1
    fi
done

[ -z "$("$LDID" -e "$OUT")" ] \
    || { echo "[!] l8act.dylib unexpectedly carries entitlements" >&2; exit 1; }
codesign -dv "$OUT" 2>&1 | grep -q 'flags=0x2(adhoc)' \
    || { echo "[!] l8act.dylib is not ad-hoc signed" >&2; exit 1; }
codesign -v "$OUT" \
    || { echo "[!] l8act.dylib code signature failed verification" >&2; exit 1; }

echo "[+] $OUT ($archs, mobileactivationd opt-in real activation override)"
