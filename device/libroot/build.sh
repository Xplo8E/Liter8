#!/bin/sh
# Build universal arm64+arm64e libroot.dylib compatibility shim for RootHide
# (@loader_path/.jbroot/usr/lib/libroot.dylib, ad-hoc flags=0x2, zero entitlements)
# and run host dlopen + ABI self-tests.
set -eu
cd "$(dirname "$0")"

HOST_TEST_ONLY=0
case "${1:-}" in
    "") ;;
    --host-test-only) HOST_TEST_ONLY=1 ;;
    *) echo "Usage: $0 [--host-test-only]" >&2; exit 2 ;;
esac

SANDBOX=$(mktemp -d "${TMPDIR:-/tmp}/l8libroot-build.XXXXXX")
trap 'rm -rf "$SANDBOX" libroot_arm64.dylib libroot_arm64e.dylib' EXIT

# Host dlopen self-test inside a synthetic .jbroot-<16HEX>/usr/lib/ tree
if command -v xcrun >/dev/null 2>&1 && [ "$(uname)" = Darwin ]; then
    python3 - "$SANDBOX" <<'PY'
import pathlib, subprocess, sys

sandbox = pathlib.Path(sys.argv[1]).resolve()
apps = sandbox / "apps"
jbroot = apps / ".jbroot-A1B2C3D4E5F60710"
usr_lib = jbroot / "usr/lib"
usr_lib.mkdir(parents=True)
var_jb = sandbox / "var/jb"
var_jb.parent.mkdir(parents=True)

dylib = usr_lib / "libroot.dylib"
subprocess.run([
    "xcrun", "clang", "-std=c99", "-Wall", "-Wextra", "-Werror", "-O2",
    "-dynamiclib",
    "-DL8_JBROOT_SKIP_UID_CHECK",
    f'-DL8_JBROOT_APPS_DIR="{apps}"',
    f'-DL8_JBROOT_VAR_JB_PATH="{var_jb}"',
    "-I", str(pathlib.Path("../common").resolve()),
    "libroot.c", "-o", str(dylib),
], check=True)

harness = sandbox / "test_libroot.c"
harness.write_text(f'''
#include <dlfcn.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef const char *(*str_fn)(void);
typedef char *(*path_fn)(const char *, char *);

static int fail = 0;
static void check(const char *label, int cond) {{
    printf("  %-58s %s\\n", label, cond ? "ok" : "FAIL");
    if (!cond) fail++;
}}

int main(void) {{
    void *h = dlopen("{dylib}", RTLD_NOW);
    check("dlopen libroot.dylib from .jbroot/usr/lib", h != NULL);
    if (!h) return 1;

    str_fn get_root = (str_fn)dlsym(h, "libroot_get_root_prefix");
    str_fn get_jb = (str_fn)dlsym(h, "libroot_get_jbroot_prefix");
    str_fn get_uuid = (str_fn)dlsym(h, "libroot_get_boot_uuid");
    str_fn dyn_jb = (str_fn)dlsym(h, "libroot_dyn_get_jbroot_prefix");
    path_fn jb_path = (path_fn)dlsym(h, "libroot_dyn_jbroot_path");
    path_fn rf_path = (path_fn)dlsym(h, "libroot_dyn_rootfs_path");

    check("all public symbols exported",
          get_root && get_jb && get_uuid && dyn_jb && jb_path && rf_path);
    check("root prefix is empty string", strcmp(get_root(), "") == 0);
    check("jbroot prefix discovered via dladdr",
          strcmp(get_jb(), "{jbroot}") == 0 && strcmp(dyn_jb(), "{jbroot}") == 0);

    const char *uuid = get_uuid();
    check("boot UUID non-empty", uuid != NULL && strlen(uuid) >= 36);

    char buf[PATH_MAX];
    char *p1 = jb_path("/etc/hosts", buf);
    check("libroot_dyn_jbroot_path joins cleanly",
          p1 == buf && strcmp(buf, "{jbroot}/etc/hosts") == 0);

    char *p2 = jb_path("{jbroot}/usr/bin/apt", NULL);
    check("libroot_dyn_jbroot_path is idempotent on prefixed path",
          p2 != NULL && strcmp(p2, "{jbroot}/usr/bin/apt") == 0);
    free(p2);

    check("libroot_dyn_jbroot_path rejects traversal",
          jb_path("/../etc/passwd", buf) == NULL);

    char *r1 = rf_path("{jbroot}/usr/bin/dpkg", buf);
    check("libroot_dyn_rootfs_path strips jbroot prefix",
          r1 == buf && strcmp(buf, "/usr/bin/dpkg") == 0);

    char *r2 = rf_path("/System/Library", buf);
    check("libroot_dyn_rootfs_path preserves non-jbroot path",
          r2 == buf && strcmp(buf, "/System/Library") == 0);

    dlclose(h);
    if (fail) return 1;
    printf("PASS: all libroot host self-tests passed\\n");
    return 0;
}}
''')
bin_path = sandbox / "test_libroot"
subprocess.run(["xcrun", "clang", "-std=c99", "-Wall", "-Wextra", "-Werror", str(harness), "-o", str(bin_path)], check=True)
subprocess.run([str(bin_path)], check=True)
PY
fi

if [ "$HOST_TEST_ONLY" -eq 1 ]; then
    exit 0
fi

LDID=../../tools/ldid_macosx_arm64
"$LDID" -v > "$SANDBOX/ldid.txt" 2>&1 || true
if ! grep -q "Link Identity Editor" "$SANDBOX/ldid.txt"; then
    LDID=$(command -v ldid || true)
    [ -n "$LDID" ] || { echo "[!] ldid not found" >&2; exit 1; }
fi

SDK="${LITER8_IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
[ -d "$SDK" ] || { echo "[!] iOS SDK missing: $SDK" >&2; exit 1; }

INSTALL_NAME="@loader_path/.jbroot/usr/lib/libroot.dylib"

for arch in arm64 arm64e; do
    xcrun clang -isysroot "$SDK" -arch "$arch" \
        -miphoneos-version-min=15.0 -std=c99 -O2 -Wall -Wextra -Werror \
        -dynamiclib -Wl,-not_for_dyld_shared_cache \
        -install_name "$INSTALL_NAME" \
        -I../common \
        libroot.c -o "libroot_$arch.dylib"
done

lipo -create libroot_arm64.dylib libroot_arm64e.dylib -output libroot.dylib
rm -f libroot_arm64.dylib libroot_arm64e.dylib

"$LDID" -S -Icom.liter8.libroot -Cadhoc libroot.dylib

archs=$(lipo -archs libroot.dylib)
case " $archs " in *" arm64 "*) ;; *) echo "[!] missing arm64 slice" >&2; exit 1 ;; esac
case " $archs " in *" arm64e "*) ;; *) echo "[!] missing arm64e slice" >&2; exit 1 ;; esac

for arch in arm64 arm64e; do
    got_name=$(otool -arch "$arch" -D libroot.dylib | tail -n 1)
    [ "$got_name" = "$INSTALL_NAME" ] \
        || { echo "[!] unexpected install_name ($arch): $got_name" >&2; exit 1; }
    if otool -arch "$arch" -L libroot.dylib | grep -qE 'Foundation|CoreFoundation|UIKit'; then
        echo "[!] libroot.dylib ($arch) must remain pure C (no Foundation/CF/UIKit)" >&2
        exit 1
    fi
done

[ -z "$("$LDID" -e libroot.dylib)" ] \
    || { echo "[!] libroot.dylib carries entitlements" >&2; exit 1; }
codesign -dv libroot.dylib > "$SANDBOX/cs.txt" 2>&1
grep -q 'flags=0x2(adhoc)' "$SANDBOX/cs.txt" \
    || { echo "[!] libroot.dylib is not ad-hoc signed" >&2; exit 1; }
codesign -v libroot.dylib

echo "[+] libroot.dylib ($archs)  $(wc -c < libroot.dylib | tr -d ' ') bytes"
