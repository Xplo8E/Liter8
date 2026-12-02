#!/bin/sh
# Build l8trustd.dylib, the user-domain trust store interposer for trustd on
# the SEP-less boot, and run its self-test first. Ad-hoc signed; no
# get-task-allow (AMFI SIGKILLs an ad-hoc binary carrying it). No
# entitlement: it only interposes one os_variant answer inside its own
# process. Not an ElleKit tweak: trustd is in lhook's compiled-in kHardDeny
# list, so the dylib is delivered by provision as an LC_LOAD_WEAK_DYLIB on
# trustd itself (patch_trustd_for_truststore in sshrd_provision.sh), which
# is why the install name is /usr/lib and there is no TweakInject plist.
set -e
cd "$(dirname "$0")"
LDID=../../tools/ldid_macosx_arm64
"$LDID" -v 2>&1 | grep -q "Link Identity Editor" || LDID=$(command -v ldid || true)
# Command Line Tools have no iPhoneOS SDK. Point LITER8_IOS_SDK at an
# unpacked one (for example Theos's) to build without Xcode.
SDK="${LITER8_IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
[ -d "$SDK" ] || { echo "[!] iOS SDK missing: $SDK" >&2; exit 1; }

# Self-test on the host first: the scope guards (real answer, procname,
# subsystem, marker ownership and modes). The sandbox marker path and the
# fake os_variant flag let the unprivileged test exercise the flip path.
# The sandbox is a fresh mktemp directory, not a fixed shared path: on a
# multi-user host a pre-created /tmp/l8td-sandbox with a symlinked marker
# would have the test's put_marker() truncate the symlink target, and
# fetch_payloads builds this by default.
if command -v clang >/dev/null 2>&1 && [ "$(uname)" = Darwin ]; then
    SANDBOX=$(mktemp -d "${TMPDIR:-/tmp}/l8td-sandbox.XXXXXX")
    trap 'rm -rf "$SANDBOX" .l8trustd-test' EXIT
    xcrun clang -DLITER8_TRUSTD_TEST \
        -DLITER8_TRUSTD_MARKER="\"$SANDBOX/marker\"" \
        l8trustd.m -o .l8trustd-test
    ./.l8trustd-test
fi

xcrun clang -isysroot "$SDK" -arch arm64 -arch arm64e \
    -miphoneos-version-min=15.0 -O2 -Wall -Wextra -dynamiclib \
    -Wl,-not_for_dyld_shared_cache -install_name /usr/lib/l8trustd.dylib \
    l8trustd.m -o l8trustd.dylib
# The interpose section is the whole mechanism; a build without it would
# load into trustd and do nothing, which is the silent no-op trap.
otool -l l8trustd.dylib | grep -q __interpose \
    || { echo "[!] l8trustd.dylib has no __interpose section" >&2; exit 1; }
"$LDID" -S -Cadhoc l8trustd.dylib
codesign -d --entitlements :- l8trustd.dylib 2>/dev/null | grep -q get-task-allow \
    && { echo "[!] l8trustd.dylib carries get-task-allow, AMFI will kill it"; exit 1; }
echo "[+] l8trustd.dylib  $(wc -c < l8trustd.dylib | tr -d ' ') bytes"
