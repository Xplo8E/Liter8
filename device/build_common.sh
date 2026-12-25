# shellcheck shell=sh
# Shared by every device/*/build.sh: signer and SDK selection, plus the slice
# and entitlement checks. Sourced, never run.
#
# The caller sets BASE to its own absolute directory first, because POSIX sh
# gives a sourced file the caller's $0 and no path of its own.
#
# Sets LDID and SDK. Either one missing stops the build.

# The bundled ldid links only system libraries, so a Homebrew upgrade
# cannot break it, and its output is byte-identical. It is arm64 only,
# so fall back to PATH where it cannot run, such as an Intel Mac.
# See https://github.com/Xplo8E/Liter8/issues/2.
LDID="$BASE/../../tools/ldid_macosx_arm64"
"$LDID" -v 2>&1 | grep -q "Link Identity Editor" || LDID=$(command -v ldid || true)
# -x passes for an arm64 binary on an Intel Mac, so check that it runs and
# identifies itself. ldid -v exits non-zero even when it works.
"$LDID" -v 2>&1 | grep -q "Link Identity Editor" \
    || { echo "[!] ldid at $LDID cannot run here; brew install ldid-procursus" >&2; exit 1; }

# Command Line Tools have no iPhoneOS SDK. Point LITER8_IOS_SDK at an
# unpacked one (for example Theos's) to build without Xcode.
SDK="${LITER8_IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
[ -d "$SDK" ] || { echo "[!] iOS SDK missing: $SDK" >&2; exit 1; }

# require_slices <binary>: stop unless it carries both device ABIs. Leaves the
# slice list in $archs for the caller's closing message.
require_slices() {
    archs=$(lipo -archs "$1")
    case " $archs " in *" arm64 "*) ;; *) echo "[!] ${1##*/} missing arm64 slice" >&2; exit 1 ;; esac
    case " $archs " in *" arm64e "*) ;; *) echo "[!] ${1##*/} missing arm64e slice" >&2; exit 1 ;; esac
}

# require_no_entitlements <binary>: stop if signing left any entitlement on it.
require_no_entitlements() {
    [ -z "$("$LDID" -e "$1")" ] \
        || { echo "[!] ${1##*/} unexpectedly carries entitlements" >&2; exit 1; }
}
