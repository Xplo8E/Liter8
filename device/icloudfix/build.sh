#!/bin/sh
# Build l8icloud.dylib, the akd/accountsd GrandSlam akpu -> cku keychain
# interposer, and run its host self-test first. Fat arm64+arm64e, ad-hoc signed,
# zero entitlements, no MSHookFunction, and no -Wl,-undefined,dynamic_lookup.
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
    rootless) INSTALL_NAME="/var/jb/usr/lib/TweakInject/l8icloud.dylib" ;;
    roothide) INSTALL_NAME="@rpath/l8icloud.dylib" ;;
    *) echo "[!] invalid LITER8_JB_MODE: $JB_MODE (expected rootless or roothide)" >&2; exit 1 ;;
esac

OUT="$BASE/l8icloud.dylib"
trap 'rm -f "$BASE/l8icloud_arm64.dylib" "$BASE/l8icloud_arm64e.dylib"' EXIT

# 1. Host self-test first: all 3 gate layers, rewrites, query preservation, NULL handling.
( cd "$BASE" && ./build-host-test.sh )

# 2. Validate TweakInject filter plist.
plutil -lint "$BASE/l8icloud.plist" >/dev/null \
    || { echo "[!] l8icloud.plist failed plutil lint" >&2; exit 1; }

# 3. Build fat arm64 + arm64e dylib linking Security & CoreFoundation normally.
for arch in arm64 arm64e; do
    xcrun clang -isysroot "$SDK" -arch "$arch" \
        -miphoneos-version-min=15.0 -O2 -Wall -Wextra -Werror \
        -dynamiclib -Wl,-not_for_dyld_shared_cache \
        -install_name "$INSTALL_NAME" \
        -framework CoreFoundation -framework Security -lobjc \
        -o "$BASE/l8icloud_$arch.dylib" "$BASE/l8icloud.m"
done

lipo -create "$BASE/l8icloud_arm64.dylib" "$BASE/l8icloud_arm64e.dylib" \
    -output "$OUT"
rm -f "$BASE/l8icloud_arm64.dylib" "$BASE/l8icloud_arm64e.dylib"

# 4. Ad-hoc sign with zero entitlements.
"$LDID" -S -Icom.liter8.l8icloud -Cadhoc "$OUT"

# 5. Verify slices, install name, __interpose section, framework linkage, and signature.
archs=$(lipo -archs "$OUT")
case " $archs " in *" arm64 "*)  ;; *) echo "[!] missing arm64 slice"  >&2; exit 1 ;; esac
case " $archs " in *" arm64e "*) ;; *) echo "[!] missing arm64e slice" >&2; exit 1 ;; esac

install_name=$(otool -arch arm64 -D "$OUT" | tail -n 1)
[ "$install_name" = "$INSTALL_NAME" ] \
    || { echo "[!] unexpected install_name: $install_name (expected $INSTALL_NAME)" >&2; exit 1; }

for arch in arm64 arm64e; do
    interpose_size=$(otool -arch "$arch" -l "$OUT" \
        | awk '/sectname __interpose/{found=1} found && /size/{print $2; exit}')
    [ "$interpose_size" = "0x0000000000000020" ] \
        || { echo "[!] $arch __interpose size is $interpose_size, expected 0x0000000000000020 (2 entries)" >&2; exit 1; }

    otool -arch "$arch" -L "$OUT" | grep -q '/System/Library/Frameworks/Security.framework/Security' \
        || { echo "[!] $arch does not link Security.framework" >&2; exit 1; }
    otool -arch "$arch" -L "$OUT" | grep -q '/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation' \
        || { echo "[!] $arch does not link CoreFoundation.framework" >&2; exit 1; }

    if nm -arch "$arch" -m "$OUT" | grep -q 'dynamically looked up'; then
        echo "[!] $arch contains undefined dynamic_lookup symbols" >&2
        exit 1
    fi
    if otool -arch "$arch" -Iv "$OUT" 2>/dev/null | grep -qi 'dynamic_lookup'; then
        echo "[!] $arch indirect symbols reference dynamic_lookup" >&2
        exit 1
    fi
    nm -arch "$arch" -m "$OUT" | grep -q 'external _SecItemAdd (from Security)' \
        || { echo "[!] $arch _SecItemAdd is not bound from Security" >&2; exit 1; }
    nm -arch "$arch" -m "$OUT" | grep -q 'external _SecItemUpdate (from Security)' \
        || { echo "[!] $arch _SecItemUpdate is not bound from Security" >&2; exit 1; }
done

[ -z "$("$LDID" -e "$OUT")" ] \
    || { echo "[!] l8icloud.dylib unexpectedly carries entitlements" >&2; exit 1; }
codesign -dv "$OUT" 2>&1 | grep -q 'flags=0x2(adhoc)' \
    || { echo "[!] l8icloud.dylib is not ad-hoc signed" >&2; exit 1; }
codesign -v "$OUT" \
    || { echo "[!] l8icloud.dylib code signature failed verification" >&2; exit 1; }

echo "[+] $OUT ($archs, akd/accountsd GrandSlam akpu->cku interposer)"
