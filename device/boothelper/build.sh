#!/bin/sh
# Build l8boot for the System volume (/usr/local/bin), where the com.jbboot job
# can exec it; launchd cannot exec anything under /var/jb. Signed ad-hoc with
# platform-application, no-container, AppBundles, and AppDataContainers.
set -eu

cd "$(dirname "$0")"
. ../build-common.sh

l8_resolve_ldid
l8_resolve_ios_sdk
[ -f l8boot.entitlements ] || { echo "[!] l8boot.entitlements missing" >&2; exit 1; }
plutil -lint l8boot.entitlements >/dev/null \
    || { echo "[!] l8boot.entitlements failed plutil lint" >&2; exit 1; }

xcrun clang -isysroot "$SDK" \
    -arch arm64 -arch arm64e -miphoneos-version-min=15.0 -O2 -Wall -Wextra -Werror \
    -I ../launchdhook l8boot.c -o l8boot
"$LDID" -Icom.liter8.l8boot -Sl8boot.entitlements -Cadhoc l8boot

l8_verify_fat_slices l8boot

cs_info=$(codesign -dv l8boot 2>&1)
printf '%s\n' "$cs_info" | grep -q 'flags=0x2(adhoc)' \
    || { echo "[!] l8boot is not ad-hoc signed" >&2; exit 1; }
printf '%s\n' "$cs_info" | grep -q '^Identifier=com\.liter8\.l8boot$' \
    || { echo "[!] l8boot missing expected identifier" >&2; exit 1; }
codesign -v l8boot

for arch in arm64 arm64e; do
    if otool -arch "$arch" -l l8boot | grep -q '__interpose'; then
        echo "[!] l8boot ($arch) unexpectedly contains __interpose" >&2
        exit 1
    fi
    slice_tmp=$(mktemp "${TMPDIR:-/tmp}/l8boot-${arch}.XXXXXX")
    trap 'rm -f "$slice_tmp"' EXIT
    lipo -thin "$arch" l8boot -output "$slice_tmp"
    slice_ents=$("$LDID" -e "$slice_tmp")
    slice_compact=$(printf '%s' "$slice_ents" | tr -d ' \t\r\n')
    for key in \
        platform-application \
        com.apple.private.security.no-container \
        com.apple.private.security.storage.AppBundles \
        com.apple.private.security.storage.AppDataContainers; do
        printf '%s' "$slice_compact" | grep -qF "<key>${key}</key><true/>" \
            || { echo "[!] l8boot ($arch) missing ${key} entitlement" >&2; exit 1; }
    done
    for forbidden in get-task-allow task_for_pid-allow com.apple.private.security.no-sandbox; do
        if printf '%s\n' "$slice_ents" | grep -qF "$forbidden"; then
            echo "[!] l8boot ($arch) unexpectedly carries $forbidden" >&2
            exit 1
        fi
    done
    rm -f "$slice_tmp"
    trap - EXIT
done

echo "[+] l8boot: $archs"
