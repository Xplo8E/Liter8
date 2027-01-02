#!/bin/sh
# Build the minimal universal hook that launchd weak-loads before main(), plus
# its slot-A icon hook, sandbox token issuer, and session/blacklist controller.

set -eu
BASE="$(cd "$(dirname "$0")" && pwd)"
OUT_DIR="${LITER8_OUT_DIR:-$BASE}"
mkdir -p "$OUT_DIR"
TOOLS="$BASE/../../tools"
# The bundled ldid links only system libraries, so a Homebrew upgrade
# cannot break it, and its output is byte-identical. It is arm64 only,
# so fall back to PATH where it cannot run, such as an Intel Mac.
# See https://github.com/Xplo8E/Liter8/issues/2.
LDID="$TOOLS/ldid_macosx_arm64"
"$LDID" -v 2>&1 | grep -q "Link Identity Editor" || LDID=$(command -v ldid || true)
# Command Line Tools have no iPhoneOS SDK. Point LITER8_IOS_SDK at an
# unpacked one (for example Theos's) to build without Xcode.
SDK="${LITER8_IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
[ -d "$SDK" ] || { echo "[!] iOS SDK missing: $SDK" >&2; exit 1; }
OUT="$OUT_DIR/lhook.dylib"

# -x passes for an arm64 binary on an Intel Mac, so check that it runs and
# identifies itself. ldid -v exits non-zero even when it works.
"$LDID" -v 2>&1 | grep -q "Link Identity Editor" \
    || { echo "[!] ldid at $LDID cannot run here; brew install ldid-procursus" >&2; exit 1; }

# Name the slice. Without -arch, an Intel host matches neither arm64 nor
# arm64e, so otool prints both with a header each and the second header reads
# as a dependency. See https://github.com/Xplo8E/Liter8/issues/2.
verify_deps() {
    binary=$1
    label=$2
    expected=$3
    for slice in arm64 arm64e; do
        actual=$(otool -arch "$slice" -L "$binary" | awk 'NR > 1 {print $1}')
        [ "$actual" = "$expected" ] || {
            printf '[!] %s (%s) has unexpected dependencies:\n%s\n' \
                "$label" "$slice" "$actual" >&2
            exit 1
        }
    done
}

verify_adhoc_no_ent() {
    binary=$1
    label=$2
    archs=$(lipo -archs "$binary")
    case " $archs " in *" arm64 "*) ;; *) echo "[!] $label lacks arm64" >&2; exit 1 ;; esac
    case " $archs " in *" arm64e "*) ;; *) echo "[!] $label lacks arm64e" >&2; exit 1 ;; esac
    [ -z "$("$LDID" -e "$binary")" ] \
        || { echo "[!] $label unexpectedly carries entitlements" >&2; exit 1; }
    codesign -dv "$binary" 2>&1 | grep -q 'flags=0x2(adhoc)' \
        || { echo "[!] $label is not ad-hoc signed (flags=0x2)" >&2; exit 1; }
    codesign -v "$binary" \
        || { echo "[!] $label codesign verification failed" >&2; exit 1; }
}

for arch in arm64 arm64e; do
    xcrun clang -arch "$arch" -miphoneos-version-min=15.0 \
        -isysroot "$SDK" -dynamiclib -O2 -Wall -Wextra -Werror \
        -I "$BASE/../common" -I "$BASE" \
        -Wl,-not_for_dyld_shared_cache -install_name /usr/lib/lhook \
        -o "$OUT_DIR/lhook_$arch.dylib" "$BASE/lhook.c"
done

lipo -create "$OUT_DIR/lhook_arm64.dylib" "$OUT_DIR/lhook_arm64e.dylib" -output "$OUT"
rm -f "$OUT_DIR/lhook_arm64.dylib" "$OUT_DIR/lhook_arm64e.dylib"
"$LDID" -S -Cadhoc "$OUT"

verify_adhoc_no_ent "$OUT" lhook
archs=$(lipo -archs "$OUT")

interpose=$(otool -l "$OUT" | grep -c __interpose || true)
[ "$interpose" -ge 1 ] || { echo "[!] hook has no __interpose section" >&2; exit 1; }
strings -a "$OUT" | grep -q '/usr/lib/TweakLoader.dylib$' \
    || { echo "[!] TweakLoader payload path missing" >&2; exit 1; }
verify_deps "$OUT" lhook "/usr/lib/lhook
/usr/lib/libSystem.B.dylib"

echo "[+] $OUT ($archs, $interpose interpose section)"

build_universal() {
    name=$1
    source=$2
    kind=$3
    ent_plist=${4:-}
    for arch in arm64 arm64e; do
        extra=""
        [ "$kind" = dylib ] && extra="-dynamiclib -Wl,-not_for_dyld_shared_cache -install_name /usr/lib/systemhook.dylib"
        # extra is intentionally word-split: it is a fixed, source-controlled linker option set.
        # shellcheck disable=SC2086
        xcrun clang -arch "$arch" -miphoneos-version-min=15.0 \
            -isysroot "$SDK" -O2 -Wall -Wextra -Werror \
            -I "$BASE/../common" -I "$BASE" $extra \
            -o "$OUT_DIR/${name}_$arch" "$BASE/$source"
    done
    lipo -create "$OUT_DIR/${name}_arm64" "$OUT_DIR/${name}_arm64e" -output "$OUT_DIR/$name"
    rm -f "$OUT_DIR/${name}_arm64" "$OUT_DIR/${name}_arm64e"
    if [ -n "$ent_plist" ]; then
        "$LDID" -S"$ent_plist" -Cadhoc "$OUT_DIR/$name"
        archs=$(lipo -archs "$OUT_DIR/$name")
        case " $archs " in *" arm64 "*) ;; *) echo "[!] $name lacks arm64" >&2; exit 1 ;; esac
        case " $archs " in *" arm64e "*) ;; *) echo "[!] $name lacks arm64e" >&2; exit 1 ;; esac
        "$LDID" -e "$OUT_DIR/$name" | grep -q 'com.apple.private.security.storage.AppBundles' \
            || { echo "[!] $name missing AppBundles entitlement" >&2; exit 1; }
        codesign -dv "$OUT_DIR/$name" 2>&1 | grep -q 'flags=0x2(adhoc)' \
            || { echo "[!] $name is not ad-hoc signed (flags=0x2)" >&2; exit 1; }
        codesign -v "$OUT_DIR/$name" \
            || { echo "[!] $name codesign verification failed" >&2; exit 1; }
    else
        "$LDID" -S -Cadhoc "$OUT_DIR/$name"
        verify_adhoc_no_ent "$OUT_DIR/$name" "$name"
    fi
    archs=$(lipo -archs "$OUT_DIR/$name")
    echo "[+] $OUT_DIR/$name ($archs)"
}

build_universal systemhook.dylib systemhook_icon.c dylib
build_universal sbextissue sbextissue.c executable
build_universal lhookctl lhookctl.c executable "$BASE/lhookctl.entitlements"

verify_deps "$OUT_DIR/systemhook.dylib" systemhook "/usr/lib/systemhook.dylib
/usr/lib/libSystem.B.dylib"

verify_deps "$OUT_DIR/sbextissue" sbextissue "/usr/lib/libSystem.B.dylib"
verify_deps "$OUT_DIR/lhookctl" lhookctl "/usr/lib/libSystem.B.dylib"
