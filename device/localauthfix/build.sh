#!/bin/sh
# Build l8localauth.dylib (scoped domestic software passcode + SEP-less fallback)
# and run its host self-tests. Fat arm64+arm64e, -fno-objc-arc, ad-hoc signed,
# zero entitlements, and no framework linkage beyond Foundation/libSystem.
set -eu

cd "$(dirname "$0")"

HOST_TEST_ONLY=0
if [ "${1:-}" = "--host-test-only" ]; then
    HOST_TEST_ONLY=1
fi

SANDBOX=$(mktemp -d "${TMPDIR:-/tmp}/l8localauth-build.XXXXXX")
trap 'rm -rf "$SANDBOX" l8localauth_arm64.dylib l8localauth_arm64e.dylib' EXIT

# Validate filter plist strictly
plutil -lint l8localauth.plist >/dev/null
if grep -q 'com\.apple\.Foundation' l8localauth.plist; then
    echo "[!] l8localauth.plist must not target com.apple.Foundation" >&2
    exit 1
fi
python3 - <<'PY'
import plistlib, sys

with open("l8localauth.plist", "rb") as fh:
    data = plistlib.load(fh)
expected = {
    "Filter": {
        "Executables": [
            "SpringBoard",
            "Preferences",
            "coreauthd",
            "LocalAuthenticationUIService",
        ]
    }
}
if data != expected:
    sys.stderr.write(f"[!] l8localauth.plist must equal {expected!r}, got {data!r}\n")
    sys.exit(1)
PY

SRCS="l8localauth.m l8_acm.m l8_acmpool.m l8_acmdaemon.m l8_passcodematch.m l8_springboard.m l8_acm_core.c l8_passcode_store.c"

# Host self-tests (LITER8_LOCALAUTH_TEST) — runs before iPhoneOS SDK resolution
# so CLT-only hosts can run `make integration` without Xcode or mutating dylibs.
if command -v xcrun >/dev/null 2>&1 && [ "$(uname)" = Darwin ]; then
    TEST_BIN="$SANDBOX/l8localauth-test"
    xcrun clang -DLITER8_LOCALAUTH_TEST -fno-objc-arc -Wall -Wextra -Werror -O2 \
        -framework Foundation -framework LocalAuthentication \
        $SRCS -o "$TEST_BIN"
    L8_LOCALAUTH_MARKER_PATH="$SANDBOX/marker" \
    L8_PASSCODE_STORE_PATH="$SANDBOX/com.liter8.passcode.db" \
    L8_ACM_MASTER_PATH="$SANDBOX/l8acm.master" \
        "$TEST_BIN"

    SANDBOX_REAL="$(cd "$SANDBOX" && pwd -P)"
    RL_JBROOT="$SANDBOX_REAL/var/jb"
    RH_APPS="$SANDBOX_REAL/apps"
    RH_JBROOT="$RH_APPS/.jbroot-A1B2C3D4E5F60710"
    RL_DYLIB="$RL_JBROOT/usr/lib/TweakInject/l8localauth.dylib"
    RH_DYLIB="$RH_JBROOT/usr/lib/TweakInject/l8localauth.dylib"
    mkdir -p "$(dirname "$RL_DYLIB")" "$(dirname "$RH_DYLIB")"
    ACM_TEST_BIN="$SANDBOX_REAL/l8acm-path-test"
    xcrun clang -DLITER8_LOCALAUTH_TEST -DL8_ACM_TEST_DYLIB \
        -DL8_JBROOT_VAR_JB_PATH="\"$RL_JBROOT\"" \
        -DL8_JBROOT_APPS_DIR="\"$RH_APPS\"" \
        -fno-objc-arc -Wall -Wextra -Werror -O2 -dynamiclib \
        -framework Foundation \
        l8_acm.m l8_acm_core.c test_l8_acm.m -o "$RL_DYLIB"
    cp "$RL_DYLIB" "$RH_DYLIB"
    xcrun clang -fno-objc-arc -Wall -Wextra -Werror -O2 \
        -framework Foundation \
        test_l8_acm.m -o "$ACM_TEST_BIN"
    "$ACM_TEST_BIN" rootless "$RL_DYLIB" "$RL_JBROOT" "$SANDBOX_REAL"
    "$ACM_TEST_BIN" roothide "$RH_DYLIB" "$RH_JBROOT" "$SANDBOX_REAL"
fi

if [ "$HOST_TEST_ONLY" -eq 1 ]; then
    exit 0
fi

LDID=../../tools/ldid_macosx_arm64
"$LDID" -v > "$SANDBOX/ldid.txt" 2>&1 || true
if ! grep -q "Link Identity Editor" "$SANDBOX/ldid.txt"; then
    LDID=$(command -v ldid || true)
    [ -n "$LDID" ] || { echo "[!] ldid not found" >&2; exit 1; }
    "$LDID" -v > "$SANDBOX/ldid.txt" 2>&1 || true
    grep -q "Link Identity Editor" "$SANDBOX/ldid.txt" \
        || { echo "[!] ldid at $LDID unusable" >&2; exit 1; }
fi

SDK="${LITER8_IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
[ -d "$SDK" ] || { echo "[!] iOS SDK missing: $SDK" >&2; exit 1; }

JB_MODE="${LITER8_JB_MODE-rootless}"
case "$JB_MODE" in
    rootless) INSTALL_NAME="/var/jb/usr/lib/TweakInject/l8localauth.dylib" ;;
    roothide) INSTALL_NAME="@rpath/l8localauth.dylib" ;;
    *) echo "[!] invalid LITER8_JB_MODE: $JB_MODE (expected rootless or roothide)" >&2; exit 1 ;;
esac

# Device fat dylib (arm64 + arm64e)
for arch in arm64 arm64e; do
    xcrun clang -isysroot "$SDK" -arch "$arch" \
        -miphoneos-version-min=15.0 -O2 -fno-objc-arc -Wall -Wextra -Werror \
        -dynamiclib -Wl,-not_for_dyld_shared_cache \
        -install_name "$INSTALL_NAME" \
        -framework Foundation \
        $SRCS -o "l8localauth_$arch.dylib"
done

lipo -create l8localauth_arm64.dylib l8localauth_arm64e.dylib -output l8localauth.dylib
rm -f l8localauth_arm64.dylib l8localauth_arm64e.dylib

"$LDID" -S -Icom.liter8.l8localauth -Cadhoc l8localauth.dylib

archs=$(lipo -archs l8localauth.dylib)
case " $archs " in *" arm64 "*) ;; *) echo "[!] missing arm64 slice" >&2; exit 1 ;; esac
case " $archs " in *" arm64e "*) ;; *) echo "[!] missing arm64e slice" >&2; exit 1 ;; esac

otool -arch arm64 -D l8localauth.dylib > "$SANDBOX/install_name.txt"
install_name=$(tail -n 1 "$SANDBOX/install_name.txt")
[ "$install_name" = "$INSTALL_NAME" ] \
    || { echo "[!] unexpected install_name: $install_name (expected $INSTALL_NAME)" >&2; exit 1; }

for arch in arm64 arm64e; do
    otool -arch "$arch" -L l8localauth.dylib > "$SANDBOX/otool_$arch.txt"
    if grep -qE 'LocalAuthentication|SpringBoard|ManagedConfiguration|Preferences' "$SANDBOX/otool_$arch.txt"; then
        echo "[!] l8localauth.dylib ($arch) unexpectedly links target frameworks" >&2
        exit 1
    fi
    nm -arch "$arch" -m l8localauth.dylib > "$SANDBOX/nm_$arch.txt"
    if grep -q 'dynamically looked up' "$SANDBOX/nm_$arch.txt"; then
        echo "[!] l8localauth.dylib ($arch) contains undefined dynamic_lookup symbols" >&2
        exit 1
    fi
done

strings -a l8localauth.dylib > "$SANDBOX/strings.txt"
for forbidden in NSZombieEnabled L8_PASSCODE_STORE_PATH L8_LOCALAUTH_MARKER_PATH L8_ACM_MASTER_PATH L8_ACM_LEGACY_PATH; do
    if grep -q "$forbidden" "$SANDBOX/strings.txt"; then
        echo "[!] production dylib contains forbidden test/debug string: $forbidden" >&2
        exit 1
    fi
done

[ -z "$("$LDID" -e l8localauth.dylib)" ] \
    || { echo "[!] l8localauth.dylib carries entitlements" >&2; exit 1; }
codesign -d --entitlements :- l8localauth.dylib > "$SANDBOX/entitlements.txt" 2>/dev/null || true
if grep -q get-task-allow "$SANDBOX/entitlements.txt"; then
    echo "[!] l8localauth.dylib carries get-task-allow, AMFI will kill it" >&2
    exit 1
fi
codesign -dv l8localauth.dylib > "$SANDBOX/codesign.txt" 2>&1
if ! grep -q 'flags=0x2(adhoc)' "$SANDBOX/codesign.txt"; then
    echo "[!] l8localauth.dylib is not ad-hoc signed" >&2
    exit 1
fi
codesign -v l8localauth.dylib

echo "[+] l8localauth.dylib ($archs)  $(wc -c < l8localauth.dylib | tr -d ' ') bytes"
