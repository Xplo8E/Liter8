# Shared POSIX sh helpers for device/*/build.sh scripts.
#
# Usage (from a device/<subdir>/build.sh after cd'ing to its own directory):
#   . "$(cd "$(dirname "$0")/.." && pwd)/build-common.sh"

l8_resolve_ldid() {
    _l8_tools="${1:-../../tools}"
    LDID="$_l8_tools/ldid_macosx_arm64"
    "$LDID" -v 2>&1 | grep -q "Link Identity Editor" || LDID=$(command -v ldid || true)
    [ -n "$LDID" ] && "$LDID" -v 2>&1 | grep -q "Link Identity Editor" \
        || { echo "[!] ldid not found or cannot run; install ldid-procursus" >&2; exit 1; }
}

l8_resolve_ios_sdk() {
    # Command Line Tools have no iPhoneOS SDK. Point LITER8_IOS_SDK at an
    # unpacked one (for example Theos's) to build without Xcode.
    SDK="${LITER8_IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
    [ -d "$SDK" ] || { echo "[!] iOS SDK missing: $SDK" >&2; exit 1; }
}

l8_tweak_install_name() {
    _l8_name=$1
    JB_MODE="${LITER8_JB_MODE-rootless}"
    case "$JB_MODE" in
        rootless) INSTALL_NAME="/var/jb/usr/lib/TweakInject/$_l8_name" ;;
        roothide) INSTALL_NAME="@rpath/$_l8_name" ;;
        *) echo "[!] invalid LITER8_JB_MODE: $JB_MODE (expected rootless or roothide)" >&2; exit 1 ;;
    esac
}

l8_verify_fat_slices() {
    _l8_bin=$1
    _l8_archs=$(lipo -archs "$_l8_bin")
    case " $_l8_archs " in *" arm64 "*)  ;; *) echo "[!] $_l8_bin missing arm64 slice"  >&2; exit 1 ;; esac
    case " $_l8_archs " in *" arm64e "*) ;; *) echo "[!] $_l8_bin missing arm64e slice" >&2; exit 1 ;; esac
    archs=$_l8_archs
}
