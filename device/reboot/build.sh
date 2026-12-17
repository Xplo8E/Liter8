#!/bin/sh
# Build l8reboot for the System volume (/usr/local/bin), signed ad-hoc with
# the private userspace-reboot, platform-application, no-container, AppBundles,
# and AppDataContainers entitlements.
set -eu

cd "$(dirname "$0")"

LDID=../../tools/ldid_macosx_arm64
"$LDID" -v 2>&1 | grep -q "Link Identity Editor" || LDID=$(command -v ldid || true)
[ -n "$LDID" ] && "$LDID" -v 2>&1 | grep -q "Link Identity Editor" \
    || { echo "[!] ldid missing or cannot run: $LDID" >&2; exit 1; }
# Command Line Tools have no iPhoneOS SDK. Point LITER8_IOS_SDK at an
# unpacked one (for example Theos's) to build without Xcode.
SDK="${LITER8_IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
[ -d "$SDK" ] || { echo "[!] iOS SDK missing: $SDK" >&2; exit 1; }
[ -f l8reboot.entitlements ] || { echo "[!] l8reboot.entitlements missing" >&2; exit 1; }
plutil -lint l8reboot.entitlements >/dev/null \
    || { echo "[!] l8reboot.entitlements failed plutil lint" >&2; exit 1; }

xcrun clang -isysroot "$SDK" \
    -arch arm64 -arch arm64e -miphoneos-version-min=15.0 -O2 -Wall -Wextra -Werror \
    -I ../launchdhook l8reboot.c -o l8reboot
"$LDID" -Icom.liter8.l8reboot -Sl8reboot.entitlements -Cadhoc l8reboot

archs=$(lipo -archs l8reboot)
case " $archs " in *" arm64 "*) ;; *) echo "[!] l8reboot missing arm64" >&2; exit 1 ;; esac
case " $archs " in *" arm64e "*) ;; *) echo "[!] l8reboot missing arm64e" >&2; exit 1 ;; esac

cs_info=$(codesign -dv l8reboot 2>&1)
printf '%s\n' "$cs_info" | grep -q 'flags=0x2(adhoc)' \
    || { echo "[!] l8reboot is not ad-hoc signed" >&2; exit 1; }
printf '%s\n' "$cs_info" | grep -q '^Identifier=com\.liter8\.l8reboot$' \
    || { echo "[!] l8reboot missing expected identifier" >&2; exit 1; }
codesign -v l8reboot

for arch in arm64 arm64e; do
    if otool -arch "$arch" -l l8reboot | grep -q '__interpose'; then
        echo "[!] l8reboot ($arch) unexpectedly contains __interpose" >&2
        exit 1
    fi
    slice_tmp=$(mktemp "${TMPDIR:-/tmp}/l8reboot-${arch}.XXXXXX")
    trap 'rm -f "$slice_tmp"' EXIT
    lipo -thin "$arch" l8reboot -output "$slice_tmp"
    slice_ents=$("$LDID" -e "$slice_tmp")
    slice_compact=$(printf '%s' "$slice_ents" | tr -d ' \t\r\n')
    for key in \
        com.apple.private.xpc.launchd.userspace-reboot \
        platform-application \
        com.apple.private.security.no-container \
        com.apple.private.security.storage.AppBundles \
        com.apple.private.security.storage.AppDataContainers; do
        printf '%s' "$slice_compact" | grep -qF "<key>${key}</key><true/>" \
            || { echo "[!] l8reboot ($arch) missing ${key} entitlement" >&2; exit 1; }
    done
    for forbidden in get-task-allow task_for_pid-allow com.apple.private.security.no-sandbox; do
        if printf '%s\n' "$slice_ents" | grep -qF "$forbidden"; then
            echo "[!] l8reboot ($arch) unexpectedly carries $forbidden" >&2
            exit 1
        fi
    done
    rm -f "$slice_tmp"
    trap - EXIT
done

echo "[+] l8reboot: $archs"
