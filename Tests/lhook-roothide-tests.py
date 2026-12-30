#!/usr/bin/env python3
"""Host and iPhoneOS SDK tests for RootHide launchdhook components.

Exercises:
- device/launchdhook/lhook_blacklist.h (bundle extraction, XML + bplist00
  CFBundleIdentifier parsing, corruption/oversize guards, roothide.blacklist
  matching, permissions/UID/mtime-cache guards)
- device/launchdhook/lhook_session.h (lhook_session_enabled_at / write_at)
- device/launchdhook/lhookctl.c (enable/disable/status + blacklist + jetsam CLI)
- device/launchdhook/lhook_jetsam.h (multiplier read/write/reset guards)
- device/launchdhook/lhook.c (kHardDeny, dynamic jbroot, blacklist filtering,
  env stripping, transient __LHOOK_ROOT & DYLD_INSERT_LIBRARIES self-cleanup)
- device/launchdhook/build.sh into a temporary output directory (iPhoneOS SDK
  arm64 + arm64e, flags=0x2(adhoc), zero entitlements, __interpose, no CF/Foundation)
"""
import os
import pathlib
import plistlib
import shutil
import struct
import subprocess
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
LAUNCHDHOOK_DIR = ROOT / "device/launchdhook"
COMMON_DIR = ROOT / "device/common"
TOOLS_LDID = ROOT / "tools/ldid_macosx_arm64"
BUILD_SH = LAUNCHDHOOK_DIR / "build.sh"

TEST_JBRAND = "A1B2C3D4E5F60710"
TEST_JBROOT_NAME = f".jbroot-{TEST_JBRAND}"
TEST_UUID_1 = "12345678-1234-5678-9ABC-DEF012345678"
TEST_UUID_2 = "ABCDEF01-2345-6789-ABCD-EF0123456789"
TEST_UUID_3 = "22222222-3333-4444-5555-666666666666"


def run_checked(cmd: list[str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    res = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if res.returncode != 0:
        raise AssertionError(
            f"COMMAND FAILED ({res.returncode}): {' '.join(cmd)}\n"
            f"--- stdout ---\n{res.stdout}\n--- stderr ---\n{res.stderr}"
        )
    return res


def c_str(val: str) -> str:
    return '"' + val.replace("\\", "\\\\").replace('"', '\\"') + '"'


def build_utf16be_bplist(key: str, val: str, *, key_utf16: bool = False) -> bytes:
    """Build a minimal valid bplist00 with a UTF-16BE string value."""
    def encode_ascii(s: str) -> bytes:
        b = s.encode("ascii")
        if len(b) < 15:
            return bytes([0x50 | len(b)]) + b
        return bytes([0x5F, 0x10, len(b)]) + b

    def encode_utf16(s: str) -> bytes:
        b = s.encode("utf-16-be")
        nunits = len(b) // 2
        if nunits < 15:
            return bytes([0x60 | nunits]) + b
        return bytes([0x6F, 0x10, nunits]) + b

    key_obj = encode_utf16(key) if key_utf16 else encode_ascii(key)
    val_obj = encode_utf16(val)
    dict_obj = bytes([0xD1, 0x01, 0x02])  # 1 entry: key ref 1, val ref 2

    body = bytearray(b"bplist00")
    off0 = len(body)
    body.extend(dict_obj)
    off1 = len(body)
    body.extend(key_obj)
    off2 = len(body)
    body.extend(val_obj)

    offset_table_offset = len(body)
    offsets = [off0, off1, off2]
    # 2-byte offsets when needed, or 1-byte if <256
    offset_int_size = 1 if max(offsets) < 256 else 2
    for off in offsets:
        body.extend(off.to_bytes(offset_int_size, "big"))

    trailer = struct.pack(
        ">6xBBQQQ",
        offset_int_size,
        1,  # object_ref_size
        3,  # num_objects
        0,  # top_object
        offset_table_offset,
    )
    body.extend(trailer)
    return bytes(body)


BLACKLIST_HARNESS_C = r"""
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "lhook_blacklist.h"

static int failures = 0;

static void check(const char *what, int cond) {
    printf("%-68s %s\n", what, cond ? "ok" : "FAIL");
    if (!cond) failures++;
}

static void write_bytes(const char *path, const unsigned char *data, size_t len) {
    FILE *f = fopen(path, "wb");
    if (!f) {
        fprintf(stderr, "fopen(%s) failed: %s\n", path, strerror(errno));
        failures++;
        return;
    }
    if (len > 0 && fwrite(data, 1, len, f) != len) {
        fprintf(stderr, "fwrite(%s) failed\n", path);
        failures++;
    }
    fclose(f);
}

static void test_extract_app_bundle(void) {
    char bundle[512];
    char appname[256];
    int rc;

    rc = lhook_extract_app_bundle(
        "/var/containers/Bundle/Application/" TEST_UUID_1 "/MyBank.app/MyBank",
        bundle, sizeof(bundle), appname, sizeof(appname));
    check("extract /var app bundle",
          rc == 0 &&
          strcmp(bundle, "/var/containers/Bundle/Application/" TEST_UUID_1 "/MyBank.app") == 0 &&
          strcmp(appname, "MyBank.app") == 0);

    rc = lhook_extract_app_bundle(
        "/private/var/containers/Bundle/Application/" TEST_UUID_1 "/MyBank.app/PlugIns/Ext.appex/Ext",
        bundle, sizeof(bundle), appname, sizeof(appname));
    check("extract /private/var .appex resolves parent .app",
          rc == 0 &&
          strcmp(bundle, "/private/var/containers/Bundle/Application/" TEST_UUID_1 "/MyBank.app") == 0 &&
          strcmp(appname, "MyBank.app") == 0);

    rc = lhook_extract_app_bundle(
        TEST_APPS_DIR "/" TEST_UUID_1 "/TempApp.app/TempApp",
        bundle, sizeof(bundle), appname, sizeof(appname));
    check("extract overridden LHOOK_APPS_PREFIX app bundle",
          rc == 0 &&
          strcmp(bundle, TEST_APPS_DIR "/" TEST_UUID_1 "/TempApp.app") == 0 &&
          strcmp(appname, "TempApp.app") == 0);

    rc = lhook_extract_app_bundle(
        "/private/var/containers/Bundle/Application/.jbroot-" TEST_JBRAND "/Applications/Sileo.app/Sileo",
        bundle, sizeof(bundle), appname, sizeof(appname));
    check("reject 24-char .jbroot-<16HEX> path", rc == -1);

    rc = lhook_extract_app_bundle(
        "/var/containers/Bundle/Application/not-a-36-char-uuid/MyBank.app/MyBank",
        bundle, sizeof(bundle), appname, sizeof(appname));
    check("reject non-UUID path", rc == -1);

    rc = lhook_extract_app_bundle(
        "/var/containers/Bundle/Application/12345678-1234-5678-9ABC-DEF01234567G/MyBank.app/MyBank",
        bundle, sizeof(bundle), appname, sizeof(appname));
    check("reject non-hex UUID char", rc == -1);

    rc = lhook_extract_app_bundle(
        "/var/containers/Bundle/Application/" TEST_UUID_1 "/.app/Hidden",
        bundle, sizeof(bundle), appname, sizeof(appname));
    check("reject empty .app stem", rc == -1);

    rc = lhook_extract_app_bundle(
        "/var/containers/Bundle/Application/" TEST_UUID_1 "/MyBank.app",
        bundle, sizeof(bundle), appname, sizeof(appname));
    check("reject bundle path with no executable component", rc == -1);

    rc = lhook_extract_app_bundle(
        "/var/containers/Bundle/Application/" TEST_UUID_1 "/MyBank.app/../Other",
        bundle, sizeof(bundle), appname, sizeof(appname));
    check("reject .. traversal component", rc == -1);

    rc = lhook_extract_app_bundle(
        "/var/containers/Bundle/Application/" TEST_UUID_1 "/MyBank.app/MyBank",
        bundle, 8, appname, sizeof(appname));
    check("reject undersized bundle_out", rc == -1);
}

static void test_read_bundle_id(void) {
    char id[256];
    int rc;

    rc = lhook_read_bundle_id(TEST_BUNDLE_XML, id, sizeof(id));
    check("read XML Info.plist CFBundleIdentifier",
          rc == 0 && strcmp(id, "com.example.xmlbank") == 0);

    rc = lhook_read_bundle_id(TEST_BUNDLE_BPLIST, id, sizeof(id));
    check("read binary bplist00 CFBundleIdentifier",
          rc == 0 && strcmp(id, "com.example.bplistbank") == 0);

    rc = lhook_read_bundle_id(TEST_BUNDLE_LARGE_BPLIST, id, sizeof(id));
    check("read 300-key binary bplist00 (2-byte refs + 0xDF dict)",
          rc == 0 && strcmp(id, "com.example.largebplist") == 0);

    rc = lhook_read_bundle_id(TEST_BUNDLE_UTF16, id, sizeof(id));
    check("read UTF-16BE bplist00 value",
          rc == 0 && strcmp(id, "com.example.utf16bank") == 0);

    rc = lhook_read_bundle_id(TEST_BUNDLE_UTF16_KEY, id, sizeof(id));
    check("read UTF-16BE key + UTF-16BE value",
          rc == 0 && strcmp(id, "com.example.utf16key") == 0);

    rc = lhook_read_bundle_id(TEST_BUNDLE_UNICODE, id, sizeof(id));
    check("read non-ASCII Unicode UTF-16BE bplist00",
          rc == 0 && strcmp(id, "com.example.b\xc3\xa4nk") == 0);

    rc = lhook_read_bundle_id(TEST_BUNDLE_MISSING_KEY, id, sizeof(id));
    check("missing CFBundleIdentifier returns -1", rc == -1);

    rc = lhook_read_bundle_id(TEST_BUNDLE_NONSTRING, id, sizeof(id));
    check("non-string CFBundleIdentifier returns -1", rc == -1);

    rc = lhook_read_bundle_id(TEST_BUNDLE_OVERSIZED, id, sizeof(id));
    check("oversized (>256KB) Info.plist returns -1", rc == -1);

    rc = lhook_read_bundle_id(TEST_BUNDLE_SYMLINK, id, sizeof(id));
    check("symlinked Info.plist returns -1", rc == -1);

    /* Corrupted / truncated bplist00 cases */
    for (int i = 0; i < 12; i++) {
        char dir[512];
        snprintf(dir, sizeof(dir), "%s/corrupt_%d.app", TEST_WORK_DIR, i);
        rc = lhook_read_bundle_id(dir, id, sizeof(id));
        char label[96];
        snprintf(label, sizeof(label), "corrupt bplist00 case %d returns -1", i);
        check(label, rc == -1);
    }

    rc = lhook_read_bundle_id(TEST_BUNDLE_TRUNC_XML, id, sizeof(id));
    check("truncated XML Info.plist returns -1", rc == -1);

    /* undersized output buffer */
    rc = lhook_read_bundle_id(TEST_BUNDLE_XML, id, 4);
    check("undersized id_out returns -1", rc == -1);
}

static void test_blacklist_matching(void) {
    const char *jb = TEST_JBROOT_PATH;
    const char *bl = TEST_BL_PATH;

    /* Absent blacklist -> 0 */
    unlink(bl);
    check("absent roothide.blacklist returns 0",
          lhook_is_blacklisted(TEST_EXEC_XML, jb) == 0);

    const char *rules =
        "# Comment line\n"
        "   # Indented comment\n"
        "\n"
        "  com.example.xmlbank  \r\n"
        "com.example.bplistbank\n"
        "NameMatch.app\n"
        "/usr/local/bin/exact_blocked_tool\n";
    write_bytes(bl, (const unsigned char *)rules, strlen(rules));
    check("chmod 0644 blacklist", chmod(bl, 0644) == 0);

    check("match CFBundleIdentifier (XML app)",
          lhook_is_blacklisted(TEST_EXEC_XML, jb) == 1);
    check("match CFBundleIdentifier (XML appex)",
          lhook_is_blacklisted(TEST_EXEC_XML_EXT, jb) == 1);
    check("match CFBundleIdentifier (bplist00 app)",
          lhook_is_blacklisted(TEST_EXEC_BPLIST, jb) == 1);
    check("match Foo.app basename (main binary)",
          lhook_is_blacklisted(TEST_EXEC_NAMEMATCH, jb) == 1);
    check("match Foo.app basename (.appex)",
          lhook_is_blacklisted(TEST_EXEC_NAMEMATCH_EXT, jb) == 1);
    check("match exact /path/to/bin",
          lhook_is_blacklisted("/usr/local/bin/exact_blocked_tool", jb) == 1);
    check("non-blacklisted app returns 0",
          lhook_is_blacklisted(TEST_EXEC_ALLOWED, jb) == 0);
    check("non-blacklisted tool returns 0",
          lhook_is_blacklisted("/usr/local/bin/other_tool", jb) == 0);
    check("comment string does not match",
          lhook_is_blacklisted("Comment", jb) == 0);

    /* Reject group-writable */
    check("chmod 0664 blacklist", chmod(bl, 0664) == 0);
    check("group-writable blacklist rejected -> returns 0",
          lhook_is_blacklisted(TEST_EXEC_XML, jb) == 0);

    /* Reject world-writable */
    check("chmod 0646 blacklist", chmod(bl, 0646) == 0);
    check("world-writable blacklist rejected -> returns 0",
          lhook_is_blacklisted(TEST_EXEC_XML, jb) == 0);

    /* Restore 0644 and verify reload after mtime/content change */
    check("chmod 0644 blacklist again", chmod(bl, 0644) == 0);
    check("restored 0644 blacklist matches again",
          lhook_is_blacklisted(TEST_EXEC_XML, jb) == 1);

    /* Replace atomically with different rules to verify cache invalidation */
    char tmp_bl[512];
    snprintf(tmp_bl, sizeof(tmp_bl), "%s.new", bl);
    const char *rules2 = "com.example.allowedbank\n";
    write_bytes(tmp_bl, (const unsigned char *)rules2, strlen(rules2));
    check("chmod 0644 rules2", chmod(tmp_bl, 0644) == 0);
    check("rename rules2", rename(tmp_bl, bl) == 0);
    check("cache invalidates: previously blocked XML app now allowed",
          lhook_is_blacklisted(TEST_EXEC_XML, jb) == 0);
    check("cache invalidates: newly blocked app now blocked",
          lhook_is_blacklisted(TEST_EXEC_ALLOWED, jb) == 1);

    /* Symlink blacklist must be rejected */
    unlink(bl);
    check("symlink blacklist", symlink(TEST_SYMLINK_TARGET, bl) == 0);
    check("symlinked blacklist rejected -> returns 0",
          lhook_is_blacklisted(TEST_EXEC_ALLOWED, jb) == 0);
    unlink(bl);

    /* Oversized (>64KB) blacklist must be rejected */
    unsigned char *big = (unsigned char *)malloc(66000);
    memset(big, 'a', 66000);
    memcpy(big, "com.example.xmlbank\n", 20);
    write_bytes(bl, big, 66000);
    free(big);
    chmod(bl, 0644);
    check("oversized (>64KB) blacklist rejected -> returns 0",
          lhook_is_blacklisted(TEST_EXEC_XML, jb) == 0);
    unlink(bl);
}

int main(void) {
    test_extract_app_bundle();
    test_read_bundle_id();
    test_blacklist_matching();
    if (failures > 0) {
        fprintf(stderr, "\n%d FAILURES\n", failures);
        return 1;
    }
    return 0;
}
"""


UID_BLACKLIST_C = r"""
#include <stdio.h>
#include "lhook_blacklist.h"

int main(void) {
    /* Running unprivileged, blacklist owned by getuid() != 0 must be rejected. */
    if (lhook_is_blacklisted(TEST_EXEC_XML, TEST_JBROOT_PATH) != 0) {
        fprintf(stderr, "expected non-root blacklist file to be rejected\n");
        return 1;
    }
    return 0;
}
"""


SESSION_HARNESS_C = r"""
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "lhook_session.h"

int main(void) {
    const char *p = TEST_SESSION_PATH;
    unlink(p);
    if (lhook_session_enabled_at(p) != 0) return 1;
    if (lhook_session_write_at(NULL) != -1) return 2;
    if (lhook_session_write_at("") != -1) return 3;
    if (lhook_session_write_at(p) != 0) return 4;
    struct stat st;
    if (lstat(p, &st) != 0 || !S_ISREG(st.st_mode) || (st.st_mode & 0777) != 0644) return 5;
    if (lhook_session_enabled_at(p) != 1) return 6;
    unlink(p);
    if (symlink("/etc/hosts", p) == 0) {
        if (lhook_session_enabled_at(p) != 0) return 7;
        unlink(p);
    }
    return 0;
}
"""


LHOOK_HARNESS_C = r"""
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define LHOOK_NO_CONSTRUCTOR 1
#include "lhook.c"

static int failures = 0;
static void check(const char *what, int cond) {
    printf("%-68s %s\n", what, cond ? "ok" : "FAIL");
    if (!cond) failures++;
}

static int find_env(char *const env[], const char *prefix) {
    size_t len = strlen(prefix);
    for (int i = 0; env && env[i]; i++) {
        if (strncmp(env[i], prefix, len) == 0) return i;
    }
    return -1;
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;

    if (strcmp(argv[1], "spawn") == 0) {
        char jbroot[L8_JBROOT_SCRATCH_MAX];
        int is_rh = -1;
        check("lhook_get_jbroot discovers roothide root",
              lhook_get_jbroot(jbroot, sizeof(jbroot), &is_rh) == 0 &&
              is_rh == 1 && strcmp(jbroot, TEST_JBROOT_PATH) == 0);

        /* All 19 kHardDeny daemons must stay denied even without lhook.deny */
        const char *hard[] = {
            "/sbin/launchd", "/usr/libexec/amfid", "/usr/libexec/trustd",
            "/usr/libexec/securityd", "/usr/libexec/configd", "/usr/sbin/notifyd",
            "/usr/libexec/logd", "/usr/libexec/opendirectoryd", "/usr/libexec/keybagd",
            "/usr/libexec/watchdogd", "/usr/libexec/usermanagerd", "/usr/libexec/GSSCred",
            "/usr/libexec/lskdd", "/usr/libexec/fairplaydeviceidentityd",
            "/usr/libexec/adid", "/usr/sbin/absd",
            "/System/Library/Frameworks/AudioToolbox.framework/XPCServices/AudioConverterService.xpc/AudioConverterService",
            "/usr/local/bin/dropbear", "/usr/sbin/sshd",
        };
        for (size_t i = 0; i < sizeof(hard) / sizeof(hard[0]); i++) {
            check("hard-denied daemon denied", denied_at(hard[i], jbroot) == 1);
        }
        check("NULL path denied", denied_at(NULL, jbroot) == 1);
        check("blacklisted app denied", denied_at(TEST_EXEC_BLOCKED, jbroot) == 1);
        check("allowed app allowed", denied_at(TEST_EXEC_ALLOWED, jbroot) == 0);

        /* Full env stripping on denied/blacklisted spawn */
        char *dirty_env[] = {
            "PATH=/usr/bin",
            "DYLD_INSERT_LIBRARIES=/usr/lib/lhook:/usr/lib/systemhook.dylib:/usr/lib/thirdparty.dylib",
            "LITER8_SANDBOX_READ_TOKEN=tok_r",
            "LITER8_SANDBOX_EXEC_TOKEN=tok_x",
            "__LHOOK_ROOT=" TEST_JBROOT_PATH,
            "_SafeMode=1",
            "_MSSafeMode=1",
            NULL,
        };
        struct child_env stripped = {0};
        check("make_child_env(inject=0) succeeds",
              make_child_env(dirty_env, 0, jbroot, &stripped) == 0);
        int idx_ins = find_env(stripped.values, "DYLD_INSERT_LIBRARIES=");
        check("strip preserves third-party DYLD_INSERT_LIBRARIES only",
              idx_ins >= 0 && strcmp(stripped.values[idx_ins], "DYLD_INSERT_LIBRARIES=/usr/lib/thirdparty.dylib") == 0);
        check("strip removes LITER8_SANDBOX_READ_TOKEN",
              find_env(stripped.values, "LITER8_SANDBOX_READ_TOKEN=") == -1);
        check("strip removes LITER8_SANDBOX_EXEC_TOKEN",
              find_env(stripped.values, "LITER8_SANDBOX_EXEC_TOKEN=") == -1);
        check("strip removes __LHOOK_ROOT",
              find_env(stripped.values, "__LHOOK_ROOT=") == -1);
        check("strip removes _SafeMode",
              find_env(stripped.values, "_SafeMode=") == -1);
        check("strip removes _MSSafeMode",
              find_env(stripped.values, "_MSSafeMode=") == -1);
        check("strip preserves unrelated PATH",
              find_env(stripped.values, "PATH=/usr/bin") >= 0);
        free_child_env(&stripped);

        /* Sole our-library DYLD_INSERT_LIBRARIES unsets variable completely */
        char *sole_env[] = {
            "DYLD_INSERT_LIBRARIES=/usr/lib/lhook:/usr/lib/systemhook.dylib",
            "__LHOOK_ROOT=" TEST_JBROOT_PATH,
            NULL,
        };
        struct child_env stripped2 = {0};
        check("make_child_env(inject=0) sole-our libs",
              make_child_env(sole_env, 0, jbroot, &stripped2) == 0);
        check("sole-our DYLD_INSERT_LIBRARIES removed completely",
              find_env(stripped2.values, "DYLD_INSERT_LIBRARIES=") == -1);
        free_child_env(&stripped2);

        /* Allowed spawn injects kSelf, kIcons (if present), __LHOOK_ROOT, and preserves/re-mints tokens */
        char *clean_env[] = {
            "PATH=/usr/bin",
            NULL,
        };
        struct child_env injected = {0};
        check("make_child_env(inject=1) succeeds",
              make_child_env(clean_env, 1, jbroot, &injected) == 0);
        int inj_ins = find_env(injected.values, "DYLD_INSERT_LIBRARIES=");
        check("inject prepends kSelf and kIcons",
              inj_ins >= 0 &&
              strcmp(injected.values[inj_ins], "DYLD_INSERT_LIBRARIES=" LHOOK_SELF_PATH ":" LHOOK_PAYLOAD_A) == 0);
        int inj_root = find_env(injected.values, "__LHOOK_ROOT=");
        check("inject sets __LHOOK_ROOT=<jbroot>",
              inj_root >= 0 && strcmp(injected.values[inj_root], "__LHOOK_ROOT=" TEST_JBROOT_PATH) == 0);
        free_child_env(&injected);

        return failures ? 1 : 0;
    }

    if (strcmp(argv[1], "child_cleanup") == 0) {
        typedef char *(*real_issue_t)(const char *, const char *, uint32_t);
        real_issue_t real_issue = (real_issue_t)dlsym(RTLD_DEFAULT, "sandbox_extension_issue_file");
        char *real_read = real_issue ? real_issue("com.apple.app-sandbox.read", TEST_JBROOT_PATH, 0) : NULL;
        char *real_exec = real_issue ? real_issue("com.apple.sandbox.executable", TEST_JBROOT_PATH, 0) : NULL;
        const char *tok_r = (real_read && *real_read) ? real_read : "fake-read-tok";
        const char *tok_x = (real_exec && *real_exec) ? real_exec : "fake-exec-tok";

        /* Simulate child process launched with transient injection env vars */
        setenv("__LHOOK_ROOT", TEST_JBROOT_PATH, 1);
        setenv("LITER8_SANDBOX_READ_TOKEN", tok_r, 1);
        setenv("LITER8_SANDBOX_EXEC_TOKEN", tok_x, 1);
        setenv("DYLD_INSERT_LIBRARIES", LHOOK_SELF_PATH ":" LHOOK_PAYLOAD_A ":/usr/lib/third.dylib", 1);

        (void)liter8_load_tweaks();

        check("liter8_jbroot_path() retained validated jbroot in memory",
              liter8_jbroot_path() != NULL && strcmp(liter8_jbroot_path(), TEST_JBROOT_PATH) == 0);
        check("child cleanup unset __LHOOK_ROOT", getenv("__LHOOK_ROOT") == NULL);
        check("child cleanup unset LITER8_SANDBOX_READ_TOKEN", getenv("LITER8_SANDBOX_READ_TOKEN") == NULL);
        check("child cleanup unset LITER8_SANDBOX_EXEC_TOKEN", getenv("LITER8_SANDBOX_EXEC_TOKEN") == NULL);
        const char *ins = getenv("DYLD_INSERT_LIBRARIES");
        check("child cleanup stripped lhook/systemhook, kept third.dylib",
              ins != NULL && strcmp(ins, "/usr/lib/third.dylib") == 0);

        /* When parent had only our libs, DYLD_INSERT_LIBRARIES is unset completely */
        setenv("DYLD_INSERT_LIBRARIES", LHOOK_SELF_PATH, 1);
        scrub_child_env(TEST_JBROOT_PATH);
        check("child cleanup unsets DYLD_INSERT_LIBRARIES when empty",
              getenv("DYLD_INSERT_LIBRARIES") == NULL);

        /* Allowed child spawned from scrubbed parent gets READ + EXEC tokens */
        char *empty_env[] = { "PATH=/usr/bin", NULL };
        struct child_env grand = {0};
        check("make_child_env from scrubbed parent succeeds",
              make_child_env(empty_env, 1, TEST_JBROOT_PATH, &grand) == 0);
        int tr = find_env(grand.values, "LITER8_SANDBOX_READ_TOKEN=");
        int tx = find_env(grand.values, "LITER8_SANDBOX_EXEC_TOKEN=");
        check("allowed child receives READ token",
              tr >= 0 && strchr(grand.values[tr], ';') != NULL);
        check("allowed child receives EXEC token",
              tx >= 0 && strchr(grand.values[tx], ';') != NULL);
        free_child_env(&grand);

        /* Blacklisted child spawned from scrubbed parent does NOT receive tokens */
        struct child_env grand_bl = {0};
        check("make_child_env(inject=0) from scrubbed parent succeeds",
              make_child_env(empty_env, 0, TEST_JBROOT_PATH, &grand_bl) == 0);
        check("blacklisted child gets NO READ token",
              find_env(grand_bl.values, "LITER8_SANDBOX_READ_TOKEN=") == -1);
        check("blacklisted child gets NO EXEC token",
              find_env(grand_bl.values, "LITER8_SANDBOX_EXEC_TOKEN=") == -1);
        check("blacklisted child gets NO __LHOOK_ROOT",
              find_env(grand_bl.values, "__LHOOK_ROOT=") == -1);
        free_child_env(&grand_bl);
        free(real_read);
        free(real_exec);

        return failures ? 1 : 0;
    }

    if (strcmp(argv[1], "saved_token_fallback") == 0) {
        /* Simulate sandboxed descendant (xpcproxy) where sandbox_extension_issue_file
         * is denied, forcing fallback to g_saved_tokens captured before scrub. */
        setenv("__LHOOK_ROOT", TEST_JBROOT_PATH, 1);
        setenv("LITER8_SANDBOX_READ_TOKEN", "saved-read;token", 1);
        setenv("LITER8_SANDBOX_EXEC_TOKEN", "saved-exec;token", 1);
        save_child_tokens();
        scrub_child_env(TEST_JBROOT_PATH);
        check("saved_token_fallback scrubbed env tokens",
              getenv("LITER8_SANDBOX_READ_TOKEN") == NULL &&
              getenv("LITER8_SANDBOX_EXEC_TOKEN") == NULL &&
              getenv("__LHOOK_ROOT") == NULL);

        char *empty_env[] = { "PATH=/usr/bin", NULL };
        struct child_env grand = {0};
        check("make_child_env fallback succeeds",
              make_child_env(empty_env, 1, TEST_JBROOT_PATH, &grand) == 0);
        int tr = find_env(grand.values, "LITER8_SANDBOX_READ_TOKEN=");
        int tx = find_env(grand.values, "LITER8_SANDBOX_EXEC_TOKEN=");
        check("fallback propagates saved READ token",
              tr >= 0 && strcmp(grand.values[tr], "LITER8_SANDBOX_READ_TOKEN=saved-read;token") == 0);
        check("fallback propagates saved EXEC token",
              tx >= 0 && strcmp(grand.values[tx], "LITER8_SANDBOX_EXEC_TOKEN=saved-exec;token") == 0);
        free_child_env(&grand);
        return failures ? 1 : 0;
    }

    if (strcmp(argv[1], "mixed_fail") == 0) {
        char jbroot[L8_JBROOT_SCRATCH_MAX];
        int is_rh = -1;
        errno = 0;
        check("mixed rootless + roothide fails closed with EEXIST",
              lhook_get_jbroot(jbroot, sizeof(jbroot), &is_rh) == -1 && errno == EEXIST);
        return failures ? 1 : 0;
    }

    return 2;
}
"""


def make_xml_plist(bundle_id: str | None, *, nested_dict: bool = True, nonstring: bool = False) -> bytes:
    nested = ""
    if nested_dict:
        nested = (
            "<key>NSAppTransportSecurity</key>\n"
            "<dict><key>NSAllowsArbitraryLoads</key><true/></dict>\n"
        )
    if bundle_id is None:
        entry = "<key>CFBundleName</key><string>NoIdApp</string>\n"
    elif nonstring:
        entry = "<key>CFBundleIdentifier</key><integer>123</integer>\n"
    else:
        entry = f"<!-- <key>CFBundleIdentifier</key><string>com.fake.comment</string> -->\n<key>CFBundleIdentifier</key>\n  <string> {bundle_id} </string>\n"
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0">\n'
        '<dict>\n'
        f'{nested}{entry}'
        '</dict>\n'
        '</plist>\n'
    ).encode("utf-8")


def create_app_bundle(bundle_dir: pathlib.Path, exec_name: str, info_plist_bytes: bytes | None) -> pathlib.Path:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    if info_plist_bytes is not None:
        (bundle_dir / "Info.plist").write_bytes(info_plist_bytes)
    exe = bundle_dir / exec_name
    exe.write_bytes(b"\xfe\xed\xfa\xcf")
    return exe


def test_blacklist_and_session(work: pathlib.Path) -> None:
    apps_dir = work / "apps"
    var_jb = work / "var/jb"
    jbroot = apps_dir / TEST_JBROOT_NAME
    (jbroot / "etc").mkdir(parents=True)
    apps_dir.mkdir(parents=True, exist_ok=True)
    var_jb.parent.mkdir(parents=True, exist_ok=True)

    # Create synthetic app bundles
    xml_bundle = apps_dir / TEST_UUID_1 / "XmlBank.app"
    exec_xml = create_app_bundle(xml_bundle, "XmlBank", make_xml_plist("com.example.xmlbank"))
    exec_xml_ext = xml_bundle / "PlugIns/Widget.appex/Widget"
    exec_xml_ext.parent.mkdir(parents=True, exist_ok=True)
    exec_xml_ext.write_bytes(b"")

    bp_bundle = apps_dir / TEST_UUID_2 / "BpBank.app"
    bp_bytes = plistlib.dumps(
        {
            "CFBundleName": "BpBank",
            "NestedDict": {"CFBundleIdentifier": "com.nested.ignore"},
            "CFBundleIdentifier": "com.example.bplistbank",
            "LSRequiresIPhoneOS": True,
        },
        fmt=plistlib.FMT_BINARY,
    )
    exec_bp = create_app_bundle(bp_bundle, "BpBank", bp_bytes)

    utf16_bundle = work / "utf16.app"
    create_app_bundle(utf16_bundle, "U16", build_utf16be_bplist("CFBundleIdentifier", "com.example.utf16bank"))

    utf16_key_bundle = work / "utf16key.app"
    create_app_bundle(utf16_key_bundle, "U16K", build_utf16be_bplist("CFBundleIdentifier", "com.example.utf16key", key_utf16=True))

    unicode_bundle = work / "unicode.app"
    create_app_bundle(
        unicode_bundle,
        "Uni",
        plistlib.dumps({"CFBundleIdentifier": "com.example.bänk"}, fmt=plistlib.FMT_BINARY),
    )

    large_bp_bundle = work / "large_bp.app"
    large_dict = {f"ExtraKey{i:03d}": f"Value{i:03d}" for i in range(300)}
    large_dict["CFBundleIdentifier"] = "com.example.largebplist"
    create_app_bundle(large_bp_bundle, "LBP", plistlib.dumps(large_dict, fmt=plistlib.FMT_BINARY))

    missing_key_bundle = work / "missing_key.app"
    create_app_bundle(missing_key_bundle, "MK", plistlib.dumps({"CFBundleName": "OnlyName"}, fmt=plistlib.FMT_BINARY))

    nonstring_bundle = work / "nonstring.app"
    create_app_bundle(nonstring_bundle, "NS", make_xml_plist("ignored", nonstring=True))

    oversized_bundle = work / "oversized.app"
    create_app_bundle(oversized_bundle, "Big", b"A" * (256 * 1024 + 1))

    symlink_bundle = work / "symlink.app"
    symlink_bundle.mkdir(parents=True)
    (symlink_bundle / "Info.plist").symlink_to(xml_bundle / "Info.plist")

    trunc_xml_bundle = work / "trunc_xml.app"
    create_app_bundle(
        trunc_xml_bundle,
        "TX",
        b'<?xml version="1.0"?><plist><dict><key>CFBundleIdentifier</key><string>com.unterminated',
    )

    namematch_bundle = apps_dir / TEST_UUID_3 / "NameMatch.app"
    exec_namematch = create_app_bundle(namematch_bundle, "NameMatch", make_xml_plist("com.example.namematch"))
    exec_namematch_ext = namematch_bundle / "PlugIns/Share.appex/Share"
    exec_namematch_ext.parent.mkdir(parents=True, exist_ok=True)
    exec_namematch_ext.write_bytes(b"")

    allowed_bundle = apps_dir / "33333333-4444-5555-6666-777777777777" / "Allowed.app"
    exec_allowed = create_app_bundle(allowed_bundle, "Allowed", make_xml_plist("com.example.allowedbank"))

    # Corrupted bplist00 cases
    base_bp = build_utf16be_bplist("CFBundleIdentifier", "com.example.ok")
    corrupt_cases = [
        b"bplist00" + b"\x00" * 10,  # < 40 bytes
        b"notplist" + base_bp[8:],  # bad magic
        base_bp[:-32] + b"\x00" * 6 + bytes([0, 1]) + base_bp[-24:],  # offset_int_size=0
        base_bp[:-32] + b"\x00" * 6 + bytes([9, 1]) + base_bp[-24:],  # offset_int_size=9
        base_bp[:-32] + b"\x00" * 6 + bytes([1, 0]) + base_bp[-24:],  # object_ref_size=0
        base_bp[:-24] + struct.pack(">QQQ", 3, 99, len(base_bp) - 35),  # top_object >= num_objects
        base_bp[:-8] + struct.pack(">Q", len(base_bp) - 10),  # offset_table_offset overlaps trailer
        base_bp[:-8] + struct.pack(">Q", 2),  # offset_table_offset < 8
        # root object offset points out of bounds
        b"bplist00" + bytes([0xD1, 0x01, 0x02, 0x51, ord("a"), 0x51, ord("b"), 99, 11, 13]) + struct.pack(">6xBBQQQ", 1, 1, 3, 0, 15),
        # key_ref out of bounds (>= num_objects)
        b"bplist00" + bytes([0xD1, 0x05, 0x01, 0x51, ord("a"), 8, 11]) + struct.pack(">6xBBQQQ", 1, 1, 2, 0, 13),
        # 0x5F length integer overflowing offset_table_offset
        b"bplist00" + bytes([0xD1, 0x01, 0x02, 0x5F, 0x10, 0x12]) + b"CFBundleIdentifier" + bytes([0x5F, 0x11, 0x7F, 0xFF, 8, 11, 29]) + struct.pack(">6xBBQQQ", 1, 1, 3, 0, 35),
        # root object is array (0xA0) instead of dict
        b"bplist00" + bytes([0xA0, 8]) + struct.pack(">6xBBQQQ", 1, 1, 1, 0, 9),
    ]
    assert len(corrupt_cases) == 12
    for idx, payload in enumerate(corrupt_cases):
        create_app_bundle(work / f"corrupt_{idx}.app", "Bin", payload)

    symlink_target = work / "bl_symlink_target"
    symlink_target.write_text("com.example.xmlbank\n")

    bl_c = work / "test_blacklist.c"
    bl_c.write_text(BLACKLIST_HARNESS_C)
    bl_bin = work / "test_blacklist"
    bl_path = jbroot / "etc/roothide.blacklist"

    flags = [
        "-std=c99", "-Wall", "-Wextra", "-Werror",
        "-fsanitize=address,undefined",
        "-I", str(LAUNCHDHOOK_DIR),
        "-I", str(COMMON_DIR),
        "-DL8_JBROOT_SKIP_UID_CHECK",
        f"-DLHOOK_APPS_PREFIX={c_str(str(apps_dir))}",
        f"-DTEST_JBRAND={c_str(TEST_JBRAND)}",
        f"-DTEST_UUID_1={c_str(TEST_UUID_1)}",
        f"-DTEST_APPS_DIR={c_str(str(apps_dir))}",
        f"-DTEST_WORK_DIR={c_str(str(work))}",
        f"-DTEST_JBROOT_PATH={c_str(str(jbroot))}",
        f"-DTEST_BL_PATH={c_str(str(bl_path))}",
        f"-DTEST_SYMLINK_TARGET={c_str(str(symlink_target))}",
        f"-DTEST_BUNDLE_XML={c_str(str(xml_bundle))}",
        f"-DTEST_BUNDLE_BPLIST={c_str(str(bp_bundle))}",
        f"-DTEST_BUNDLE_LARGE_BPLIST={c_str(str(large_bp_bundle))}",
        f"-DTEST_BUNDLE_UTF16={c_str(str(utf16_bundle))}",
        f"-DTEST_BUNDLE_UTF16_KEY={c_str(str(utf16_key_bundle))}",
        f"-DTEST_BUNDLE_UNICODE={c_str(str(unicode_bundle))}",
        f"-DTEST_BUNDLE_MISSING_KEY={c_str(str(missing_key_bundle))}",
        f"-DTEST_BUNDLE_NONSTRING={c_str(str(nonstring_bundle))}",
        f"-DTEST_BUNDLE_OVERSIZED={c_str(str(oversized_bundle))}",
        f"-DTEST_BUNDLE_SYMLINK={c_str(str(symlink_bundle))}",
        f"-DTEST_BUNDLE_TRUNC_XML={c_str(str(trunc_xml_bundle))}",
        f"-DTEST_EXEC_XML={c_str(str(exec_xml))}",
        f"-DTEST_EXEC_XML_EXT={c_str(str(exec_xml_ext))}",
        f"-DTEST_EXEC_BPLIST={c_str(str(exec_bp))}",
        f"-DTEST_EXEC_NAMEMATCH={c_str(str(exec_namematch))}",
        f"-DTEST_EXEC_NAMEMATCH_EXT={c_str(str(exec_namematch_ext))}",
        f"-DTEST_EXEC_ALLOWED={c_str(str(exec_allowed))}",
    ]
    run_checked(["xcrun", "clang", *flags, str(bl_c), "-o", str(bl_bin)])
    res = run_checked([str(bl_bin)])
    print(res.stdout, end="")

    # Non-root blacklist rejection check when compiled WITHOUT skip-UID macro
    if os.geteuid() != 0:
        bl_path.write_text("com.example.xmlbank\n")
        bl_path.chmod(0o644)
        uid_c = work / "uid_bl.c"
        uid_c.write_text(UID_BLACKLIST_C)
        uid_bin = work / "uid_bl"
        uid_flags = [
            "-std=c99", "-Wall", "-Wextra", "-Werror",
            "-I", str(LAUNCHDHOOK_DIR), "-I", str(COMMON_DIR),
            f"-DLHOOK_APPS_PREFIX={c_str(str(apps_dir))}",
            f"-DTEST_EXEC_XML={c_str(str(exec_xml))}",
            f"-DTEST_JBROOT_PATH={c_str(str(jbroot))}",
        ]
        run_checked(["xcrun", "clang", *uid_flags, str(uid_c), "-o", str(uid_bin)])
        run_checked([str(uid_bin)])
        bl_path.unlink()
        print("non-root blacklist rejection                                         ok")

    # Session helper tests (lhook_session_enabled_at / lhook_session_write_at)
    sess_c = work / "test_session.c"
    sess_c.write_text(SESSION_HARNESS_C)
    sess_bin = work / "test_session"
    sess_path = jbroot / ".lhook_enabled"
    run_checked([
        "xcrun", "clang", "-std=c99", "-Wall", "-Wextra", "-Werror",
        "-DLHOOK_SESSION_SKIP_UID_CHECK",
        "-I", str(LAUNCHDHOOK_DIR),
        f"-DTEST_SESSION_PATH={c_str(str(sess_path))}",
        str(sess_c), "-o", str(sess_bin),
    ])
    run_checked([str(sess_bin)])
    print("lhook_session_enabled_at / write_at                                  ok")


def test_lhookctl_roothide(work: pathlib.Path) -> None:
    apps_dir = work / "ctl_apps"
    var_jb = work / "ctl_var/jb"
    jbroot = apps_dir / TEST_JBROOT_NAME
    jbroot.mkdir(parents=True)
    var_jb.parent.mkdir(parents=True)

    ctl_bin = work / "lhookctl"
    flags = [
        "-std=c99", "-Wall", "-Wextra", "-Werror",
        "-I", str(LAUNCHDHOOK_DIR),
        "-I", str(COMMON_DIR),
        "-DL8_JBROOT_SKIP_UID_CHECK",
        f"-DL8_JBROOT_APPS_DIR={c_str(str(apps_dir))}",
        f"-DL8_JBROOT_VAR_JB_PATH={c_str(str(var_jb))}",
        f"-DLHOOK_APPS_PREFIX={c_str(str(apps_dir))}",
    ]
    run_checked(["xcrun", "clang", *flags, str(LAUNCHDHOOK_DIR / "lhookctl.c"), "-o", str(ctl_bin)])

    # Initial status: disabled + roothide + jbroot
    st0 = run_checked([str(ctl_bin), "status"])
    assert "disabled" in st0.stdout and "roothide" in st0.stdout and TEST_JBROOT_NAME in st0.stdout, st0.stdout

    # Enable / status / disable
    run_checked([str(ctl_bin), "enable"])
    enable_file = jbroot / ".lhook_enabled"
    assert enable_file.is_file() and len(enable_file.read_bytes()) == 36
    assert (enable_file.stat().st_mode & 0o777) == 0o644
    st1 = run_checked([str(ctl_bin), "status"])
    assert "enabled" in st1.stdout and "roothide" in st1.stdout, st1.stdout
    run_checked([str(ctl_bin), "disable"])
    assert not enable_file.exists()
    st2 = run_checked([str(ctl_bin), "status"])
    assert "disabled" in st2.stdout, st2.stdout

    # Blacklist CLI: empty list, add, duplicate add, list, check, remove
    ls0 = run_checked([str(ctl_bin), "blacklist", "list"])
    assert ls0.stdout.strip() == ""

    run_checked([str(ctl_bin), "blacklist", "add", "com.example.bank"])
    run_checked([str(ctl_bin), "blacklist", "add", "com.example.bank"])  # duplicate -> idempotent
    run_checked([str(ctl_bin), "blacklist", "add", "MyBank.app"])
    run_checked([str(ctl_bin), "blacklist", "add", "/usr/bin/target"])

    ls1 = run_checked([str(ctl_bin), "blacklist", "list"])
    lines = ls1.stdout.splitlines()
    assert lines == ["com.example.bank", "MyBank.app", "/usr/bin/target"], lines

    assert subprocess.run([str(ctl_bin), "blacklist", "check", "com.example.bank"]).returncode == 0
    assert subprocess.run([str(ctl_bin), "blacklist", "check", "MyBank.app"]).returncode == 0
    assert subprocess.run([str(ctl_bin), "blacklist", "check", "/usr/bin/target"]).returncode == 0
    assert subprocess.run([str(ctl_bin), "blacklist", "check", "com.example.notlisted"]).returncode == 1

    # Also test checking by app bundle path resolving via Info.plist!
    app_bundle = apps_dir / TEST_UUID_1 / "BankUI.app"
    exe = create_app_bundle(app_bundle, "BankUI", make_xml_plist("com.example.bank"))
    assert subprocess.run([str(ctl_bin), "blacklist", "check", str(exe)]).returncode == 0

    run_checked([str(ctl_bin), "blacklist", "remove", "MyBank.app"])
    assert subprocess.run([str(ctl_bin), "blacklist", "check", "MyBank.app"]).returncode == 1
    ls2 = run_checked([str(ctl_bin), "blacklist", "list"])
    assert ls2.stdout.splitlines() == ["com.example.bank", "/usr/bin/target"], ls2.stdout

    # Idempotent remove on absent entry
    run_checked([str(ctl_bin), "blacklist", "remove", "MyBank.app"])

    # Reject newline / control-char / whitespace / comment / empty injection
    bl_file = jbroot / "etc/roothide.blacklist"
    before = bl_file.read_bytes()
    for bad in ["", "a\nb", "a\rb", "a\tb", "bad space", "#comment", "x\x1by"]:
        for sub in ("add", "remove", "check"):
            r = subprocess.run([str(ctl_bin), "blacklist", sub, bad], capture_output=True, text=True)
            assert r.returncode != 0, f"expected rejection for {sub} {bad!r}"
    assert bl_file.read_bytes() == before

    # Mixed-mode conflict (/var/jb + .jbroot-*) must fail closed
    var_jb.mkdir()
    for args in (["status"], ["enable"], ["blacklist", "list"]):
        r = subprocess.run([str(ctl_bin), *args], capture_output=True, text=True)
        assert r.returncode != 0, f"mixed mode should fail closed for {args}"
    shutil.rmtree(jbroot)

    # Rootless-only mode on same lhookctl binary
    st_rl0 = run_checked([str(ctl_bin), "status"])
    assert "disabled" in st_rl0.stdout and "rootless" in st_rl0.stdout, st_rl0.stdout
    run_checked([str(ctl_bin), "enable"])
    assert (var_jb / ".lhook_enabled").is_file()
    st_rl1 = run_checked([str(ctl_bin), "status"])
    assert "enabled" in st_rl1.stdout and "rootless" in st_rl1.stdout, st_rl1.stdout
    run_checked([str(ctl_bin), "disable"])
    assert not (var_jb / ".lhook_enabled").exists()
    print("lhookctl roothide + rootless status/enable/disable/blacklist   ok")


def test_lhookctl_jetsam(work: pathlib.Path) -> None:
    apps_dir = work / "jetsam_apps"
    var_jb = work / "jetsam_var/jb"
    jbroot = apps_dir / TEST_JBROOT_NAME
    jbroot.mkdir(parents=True)
    var_jb.parent.mkdir(parents=True)

    ctl_bin = work / "lhookctl_jetsam"
    flags = [
        "-std=c99", "-Wall", "-Wextra", "-Werror",
        "-I", str(LAUNCHDHOOK_DIR),
        "-I", str(COMMON_DIR),
        "-DL8_JBROOT_SKIP_UID_CHECK",
        f"-DL8_JBROOT_APPS_DIR={c_str(str(apps_dir))}",
        f"-DL8_JBROOT_VAR_JB_PATH={c_str(str(var_jb))}",
        f"-DLHOOK_APPS_PREFIX={c_str(str(apps_dir))}",
    ]
    run_checked(["xcrun", "clang", *flags, str(LAUNCHDHOOK_DIR / "lhookctl.c"), "-o", str(ctl_bin)])

    def run_rc(args: list[str], expected: int) -> subprocess.CompletedProcess:
        r = subprocess.run([str(ctl_bin), *args], capture_output=True, text=True)
        assert r.returncode == expected, (
            f"lhookctl {' '.join(args)} -> {r.returncode}, want {expected}\n"
            f"--- stdout ---\n{r.stdout}\n--- stderr ---\n{r.stderr}"
        )
        return r

    def exercise_root() -> None:
        cfg = jbroot / "etc/lhook.jetsam"

        # Absent file -> default 1, exit 0; plain status shows the same line
        r = run_rc(["jetsam", "status"], 0)
        assert "multiplier=1 (default)" in r.stdout, r.stdout
        st = run_rc(["status"], 0).stdout
        assert "jetsam: multiplier=1 (default)" in st, st

        # set 3 creates etc/, writes exactly "3\n" 0644 and is reported as a file value
        r = run_rc(["jetsam", "set", "3"], 0)
        assert "jetsam multiplier: 3" in r.stdout, r.stdout
        assert cfg.read_bytes() == b"3\n", cfg.read_bytes()
        assert (cfg.stat().st_mode & 0o777) == 0o644, oct(cfg.stat().st_mode)
        assert not cfg.is_symlink()
        r = run_rc(["jetsam", "status"], 0)
        assert "multiplier=3 (file:" in r.stdout and str(cfg) in r.stdout, r.stdout
        assert "jetsam: multiplier=3 (file:" in run_rc(["status"], 0).stdout

        # set 1 overwrites idempotently
        run_rc(["jetsam", "set", "1"], 0)
        assert cfg.read_bytes() == b"1\n", cfg.read_bytes()
        assert "multiplier=1 (file:" in run_rc(["jetsam", "status"], 0).stdout

        # Strict argument validation: nothing is written on rejection
        for bad in (["0"], ["6"], ["2x"], ["abc"], [""], ["3", "extra"]):
            run_rc(["jetsam", "set", *bad], 2)
            assert cfg.read_bytes() == b"1\n", f"rejected set {bad} modified the file"
        run_rc(["jetsam"], 2)
        run_rc(["jetsam", "bogus"], 2)
        run_rc(["jetsam", "status", "extra"], 2)
        run_rc(["jetsam", "reset", "extra"], 2)

        # reset removes the file and is idempotent on ENOENT
        run_rc(["jetsam", "reset"], 0)
        assert not cfg.exists()
        run_rc(["jetsam", "reset"], 0)
        assert not cfg.exists()

        # Corrupt contents -> invalid, safe fallback to 1, nonzero for `jetsam status`
        cfg.parent.mkdir(parents=True, exist_ok=True)
        for payload in (b"9\n", b"0\n", b"abc\n"):
            cfg.write_bytes(payload)
            r = run_rc(["jetsam", "status"], 1)
            assert "multiplier=1 (invalid:" in r.stdout, r.stdout
            # `lhookctl status` reports the same but still exits 0
            assert "multiplier=1 (invalid:" in run_rc(["status"], 0).stdout
        cfg.unlink()

        # Oversize config is rejected, not parsed
        cfg.write_bytes(b"3" * (1024 * 1024))
        assert "multiplier=1 (invalid:" in run_rc(["jetsam", "status"], 1).stdout
        cfg.unlink()

        # Symlinked config is never followed
        target = work / "jetsam_target"
        target.write_bytes(b"3\n")
        cfg.symlink_to(target)
        assert "multiplier=1 (invalid:" in run_rc(["jetsam", "status"], 1).stdout
        cfg.unlink()
        assert target.read_bytes() == b"3\n"

        # Symlinked etc/ -> set fails cleanly and never writes through the link
        shutil.rmtree(jbroot / "etc")
        real_etc = work / "jetsam_real_etc"
        real_etc.mkdir()
        (jbroot / "etc").symlink_to(real_etc, target_is_directory=True)
        run_rc(["jetsam", "set", "3"], 1)
        assert not (real_etc / "lhook.jetsam").exists()
        (jbroot / "etc").unlink()

    # RootHide layout
    exercise_root()

    # Mixed-mode conflict (/var/jb + .jbroot-*) must fail closed for every subcommand
    var_jb.mkdir()
    for args in (["jetsam", "status"], ["jetsam", "set", "3"], ["jetsam", "reset"]):
        run_rc(args, 1)
    var_jb.rmdir()

    # Rootless layout on the same binary
    shutil.rmtree(jbroot)
    var_jb.mkdir()
    cfg_rl = var_jb / "etc/lhook.jetsam"
    assert "multiplier=1 (default)" in run_rc(["jetsam", "status"], 0).stdout
    assert "jetsam: multiplier=1 (default)" in run_rc(["status"], 0).stdout
    run_rc(["jetsam", "set", "5"], 0)
    assert cfg_rl.read_bytes() == b"5\n", cfg_rl.read_bytes()
    assert (cfg_rl.stat().st_mode & 0o777) == 0o644
    assert "multiplier=5 (file:" in run_rc(["jetsam", "status"], 0).stdout
    run_rc(["jetsam", "reset"], 0)
    assert not cfg_rl.exists()
    run_rc(["jetsam", "reset"], 0)

    # Static LHOOK_ENABLE_PATH build skips jbroot discovery and suppresses jetsam line in status.
    static_bin = work / "lhookctl_jetsam_static"
    static_enable = work / "static_enable"
    run_checked([
        "xcrun", "clang", "-std=c99", "-Wall", "-Wextra", "-Werror",
        "-I", str(LAUNCHDHOOK_DIR), "-I", str(COMMON_DIR),
        f"-DLHOOK_ENABLE_PATH={c_str(str(static_enable))}",
        str(LAUNCHDHOOK_DIR / "lhookctl.c"), "-o", str(static_bin),
    ])
    rs = subprocess.run([str(static_bin), "status"], capture_output=True, text=True)
    assert rs.returncode == 0, rs.stderr
    assert "jetsam:" not in rs.stdout, rs.stdout
    print("lhookctl jetsam status/set/reset guards (roothide+rootless)     ok")


def test_lhook_c_host(work: pathlib.Path) -> None:
    apps_dir = work / "lh_apps"
    var_jb = work / "lh_var/jb"
    jbroot = apps_dir / TEST_JBROOT_NAME
    (jbroot / "etc").mkdir(parents=True)
    (jbroot / "usr/lib").mkdir(parents=True)
    var_jb.parent.mkdir(parents=True)

    # Create mock payloads so file_exists(kIcons) and file_exists(loader) succeed
    mock_self = work / "usr_lib_lhook"
    mock_icons = work / "usr_lib_systemhook.dylib"
    mock_self.write_bytes(b"")
    mock_icons.write_bytes(b"")
    (jbroot / "usr/lib/TweakLoader.dylib").write_bytes(b"")

    blocked_bundle = apps_dir / TEST_UUID_1 / "Blocked.app"
    exec_blocked = create_app_bundle(blocked_bundle, "Blocked", make_xml_plist("com.example.blocked"))
    allowed_bundle = apps_dir / TEST_UUID_2 / "Allowed.app"
    exec_allowed = create_app_bundle(allowed_bundle, "Allowed", make_xml_plist("com.example.allowed"))

    (jbroot / "etc/roothide.blacklist").write_text("com.example.blocked\n")
    (jbroot / "etc/roothide.blacklist").chmod(0o644)

    lh_c = work / "test_lhook.c"
    lh_c.write_text(LHOOK_HARNESS_C)
    lh_bin = work / "test_lhook"
    flags = [
        "-std=c99", "-Wall", "-Wextra", "-Werror",
        "-Wno-unused-function",
        "-I", str(LAUNCHDHOOK_DIR),
        "-I", str(COMMON_DIR),
        "-DL8_JBROOT_SKIP_UID_CHECK",
        f"-DL8_JBROOT_APPS_DIR={c_str(str(apps_dir))}",
        f"-DL8_JBROOT_VAR_JB_PATH={c_str(str(var_jb))}",
        f"-DLHOOK_APPS_PREFIX={c_str(str(apps_dir))}",
        f"-DLHOOK_SELF_PATH={c_str(str(mock_self))}",
        f"-DLHOOK_PAYLOAD_A={c_str(str(mock_icons))}",
        f"-DTEST_JBROOT_PATH={c_str(str(jbroot))}",
        f"-DTEST_EXEC_BLOCKED={c_str(str(exec_blocked))}",
        f"-DTEST_EXEC_ALLOWED={c_str(str(exec_allowed))}",
    ]
    run_checked(["xcrun", "clang", *flags, str(lh_c), "-o", str(lh_bin)])

    res1 = run_checked([str(lh_bin), "spawn"])
    print(res1.stdout, end="")
    res2 = run_checked([str(lh_bin), "child_cleanup"])
    print(res2.stdout, end="")

    var_jb.mkdir()
    res3 = run_checked([str(lh_bin), "mixed_fail"])
    print(res3.stdout, end="")
    var_jb.rmdir()

    # Fallback binary overriding sandbox_extension_issue_file -> NULL (sandboxed parent)
    fb_c = work / "test_lhook_fb.c"
    fb_c.write_text(
        '#include <stdint.h>\n'
        'char *sandbox_extension_issue_file(const char *cls, const char *p, uint32_t f) {\n'
        '    (void)cls; (void)p; (void)f; return (char *)0;\n'
        '}\n'
        + LHOOK_HARNESS_C
    )
    fb_bin = work / "test_lhook_fb"
    run_checked(["xcrun", "clang", *flags, str(fb_c), "-o", str(fb_bin)])
    res4 = run_checked([str(fb_bin), "saved_token_fallback"])
    print(res4.stdout, end="")


def test_sbext_and_systemhook_icon(work: pathlib.Path) -> None:
    apps_dir = work / "icon_apps"
    var_jb = work / "icon_var/jb"
    jbroot = apps_dir / TEST_JBROOT_NAME
    jbroot.mkdir(parents=True)
    var_jb.parent.mkdir(parents=True)

    mailbox = work / "sbext.token"
    result_file = work / "sbext.result"

    sbext_bin = work / "sbextissue"
    sbext_flags = [
        "-std=c99", "-Wall", "-Wextra", "-Werror",
        "-I", str(LAUNCHDHOOK_DIR), "-I", str(COMMON_DIR),
        "-DL8_JBROOT_SKIP_UID_CHECK",
        f"-DL8_JBROOT_APPS_DIR={c_str(str(apps_dir))}",
        f"-DL8_JBROOT_VAR_JB_PATH={c_str(str(var_jb))}",
        f"-DSBEXTISSUE_MAILBOX={c_str(str(mailbox))}",
    ]
    run_checked(["xcrun", "clang", *sbext_flags, str(LAUNCHDHOOK_DIR / "sbextissue.c"), "-o", str(sbext_bin)])
    run_checked([str(sbext_bin)])
    tok = mailbox.read_text()
    assert ";" in tok and TEST_JBROOT_NAME.lower() in tok.lower(), tok

    # Host test for systemhook_icon.c:
    # Case 1: __LHOOK_ROOT set in env -> consumed & unset, verified without leaking .jbroot name to result
    icon_host_c = work / "icon_host.c"
    icon_host_c.write_text(
        '#include <stdio.h>\n'
        '#include <stdlib.h>\n'
        'int main(void) {\n'
        '    if (getenv("__LHOOK_ROOT") != NULL) return 10;\n'
        '    return 0;\n'
        '}\n'
    )
    icon_bin1 = work / "icon_bin1"
    icon_flags = [
        "-std=c99", "-Wall", "-Wextra", "-Werror",
        "-I", str(LAUNCHDHOOK_DIR), "-I", str(COMMON_DIR),
        "-DL8_JBROOT_SKIP_UID_CHECK",
        f"-DL8_JBROOT_APPS_DIR={c_str(str(apps_dir))}",
        f"-DL8_JBROOT_VAR_JB_PATH={c_str(str(var_jb))}",
        '-DSYSTEMHOOK_ICON_TARGET="icon_bin1"',
        f"-DSYSTEMHOOK_ICON_MAILBOX={c_str(str(mailbox))}",
        f"-DSYSTEMHOOK_ICON_RESULT={c_str(str(result_file))}",
    ]
    run_checked([
        "xcrun", "clang", *icon_flags,
        str(LAUNCHDHOOK_DIR / "systemhook_icon.c"), str(icon_host_c),
        "-o", str(icon_bin1),
    ])
    env1 = os.environ.copy()
    env1["__LHOOK_ROOT"] = str(jbroot)
    run_checked([str(icon_bin1)], env=env1)
    res1_txt = result_file.read_text()
    assert "consume OK, roothide jbroot verified readable" in res1_txt, res1_txt
    assert TEST_JBROOT_NAME not in res1_txt, res1_txt

    # Case 2: __LHOOK_ROOT already scrubbed, resolved via dlsym(RTLD_DEFAULT, "liter8_jbroot_path")
    result_file.unlink()
    icon_host2_c = work / "icon_host2.c"
    icon_host2_c.write_text(
        f'const char *liter8_jbroot_path(void) {{ return {c_str(str(jbroot))}; }}\n'
        'int main(void) { return 0; }\n'
    )
    icon_bin2 = work / "icon_bin2"
    icon_flags2 = [
        "-std=c99", "-Wall", "-Wextra", "-Werror",
        "-I", str(LAUNCHDHOOK_DIR), "-I", str(COMMON_DIR),
        "-DL8_JBROOT_SKIP_UID_CHECK",
        f"-DL8_JBROOT_APPS_DIR={c_str(str(apps_dir))}",
        f"-DL8_JBROOT_VAR_JB_PATH={c_str(str(var_jb))}",
        '-DSYSTEMHOOK_ICON_TARGET="icon_bin2"',
        f"-DSYSTEMHOOK_ICON_MAILBOX={c_str(str(mailbox))}",
        f"-DSYSTEMHOOK_ICON_RESULT={c_str(str(result_file))}",
    ]
    run_checked([
        "xcrun", "clang", *icon_flags2,
        str(LAUNCHDHOOK_DIR / "systemhook_icon.c"), str(icon_host2_c),
        "-o", str(icon_bin2),
    ])
    run_checked([str(icon_bin2)])
    res2_txt = result_file.read_text()
    assert "consume OK, roothide jbroot verified readable" in res2_txt, res2_txt

    # Mixed-mode conflict -> sbextissue unlinks stale mailbox and exits non-zero
    var_jb.mkdir()
    r_mix = subprocess.run([str(sbext_bin)], capture_output=True, text=True)
    assert r_mix.returncode != 0 and not mailbox.exists()
    var_jb.rmdir()
    print("sbextissue & systemhook_icon dynamic jbroot + stealth result   ok")


def test_ios_sdk_build(work: pathlib.Path) -> None:
    sdk_probe = subprocess.run(
        ["xcrun", "--sdk", "iphoneos", "--show-sdk-path"],
        capture_output=True, text=True,
    )
    if sdk_probe.returncode != 0 or not sdk_probe.stdout.strip():
        raise AssertionError("iPhoneOS SDK required to test device/launchdhook/build.sh")

    out_dir = work / "ios_build"
    out_dir.mkdir(parents=True)
    env = os.environ.copy()
    env["LITER8_OUT_DIR"] = str(out_dir)
    res = run_checked(["sh", str(BUILD_SH)], env=env)
    print(res.stdout, end="")

    for name in ("lhook.dylib", "systemhook.dylib", "sbextissue", "lhookctl"):
        artifact = out_dir / name
        assert artifact.is_file(), f"missing built artifact {artifact}"
        archs = run_checked(["lipo", "-archs", str(artifact)]).stdout.split()
        assert "arm64" in archs and "arm64e" in archs, f"{name} archs={archs}"

        cs = subprocess.run(["codesign", "-dv", str(artifact)], capture_output=True, text=True)
        cs_text = cs.stdout + cs.stderr
        assert "flags=0x2(adhoc)" in cs_text, f"{name} missing flags=0x2(adhoc):\n{cs_text}"
        run_checked(["codesign", "-v", str(artifact)])

        if TOOLS_LDID.exists():
            ents = run_checked([str(TOOLS_LDID), "-e", str(artifact)]).stdout.strip()
            if name == "lhookctl":
                assert "com.apple.private.security.storage.AppBundles" in ents, (
                    f"{name} missing AppBundles entitlement: {ents}"
                )
            else:
                assert ents == "", f"{name} unexpectedly carries entitlements: {ents}"

    lhook = out_dir / "lhook.dylib"
    for slice_arch in ("arm64", "arm64e"):
        ot_load = run_checked(["otool", "-arch", slice_arch, "-l", str(lhook)]).stdout
        assert "__interpose" in ot_load, f"lhook.dylib ({slice_arch}) missing __interpose"
        ot_libs = run_checked(["otool", "-arch", slice_arch, "-L", str(lhook)]).stdout
        assert "CoreFoundation" not in ot_libs and "Foundation" not in ot_libs, (
            f"lhook.dylib ({slice_arch}) must not link Foundation/CoreFoundation:\n{ot_libs}"
        )
        assert "/usr/lib/libSystem.B.dylib" in ot_libs

    strings_out = run_checked(["strings", "-a", str(lhook)]).stdout
    assert "/usr/lib/TweakLoader.dylib" in strings_out
    assert "/var/jb/usr/lib/TweakLoader.dylib" not in strings_out

    hdr_check = work / "hdr_check.m"
    hdr_check.write_text('#include "lhook_session.h"\n#include "lhook_blacklist.h"\nint main(void) { return lhook_session_enabled(); }\n')
    sdk = sdk_probe.stdout.strip()
    run_checked([
        "xcrun", "--sdk", "iphoneos", "clang",
        "-isysroot", sdk, "-arch", "arm64", "-arch", "arm64e",
        "-miphoneos-version-min=15.0", "-x", "objective-c", "-fno-objc-arc",
        "-Wall", "-Wextra", "-Werror", "-fsyntax-only",
        "-I", str(LAUNCHDHOOK_DIR), "-I", str(COMMON_DIR),
        str(hdr_check),
    ])
    print("iPhoneOS SDK launchdhook build.sh (arm64+arm64e, flags=0x2, no ent, __interpose, pure C) ok")


def test_phase2_rhcfg_grants_safemode_roothideinit(work: pathlib.Path) -> None:
    """Exercise RootHideConfig.plist (XML + bplist00), whitelist mode,
    3rd AppGroup RW Seatbelt grant, _SafeMode/.safe_mode, and canonical
    roothideinit.dylib preload ordering before TweakLoader.dylib."""
    apps_dir = work / "p2_apps"
    ag_dir = work / "p2_appgroup"
    var_jb = work / "p2_var/jb"
    jbroot = apps_dir / TEST_JBROOT_NAME
    sec = ag_dir / TEST_JBROOT_NAME
    (jbroot / "etc").mkdir(parents=True)
    (jbroot / "usr/lib").mkdir(parents=True)
    (jbroot / "var/mobile/Library/RootHide").mkdir(parents=True)
    sec.mkdir(parents=True)
    var_jb.parent.mkdir(parents=True)

    # Create XML & bplist app bundles
    bank_app = apps_dir / TEST_UUID_1 / "BankP2.app"
    bank_exe = create_app_bundle(bank_app, "BankP2", make_xml_plist("com.example.p2bank"))
    clean_app = apps_dir / TEST_UUID_2 / "CleanP2.app"
    clean_exe = create_app_bundle(clean_app, "CleanP2", make_xml_plist("com.example.p2clean"))
    sileo_app = apps_dir / TEST_UUID_3 / "SileoP2.app"
    sileo_exe = create_app_bundle(sileo_app, "SileoP2", make_xml_plist("org.coolstar.SileoStore"))
    irisin_app = apps_dir / TEST_UUID_3 / "IrisinP2.app"
    irisin_exe = create_app_bundle(irisin_app, "IrisinP2", make_xml_plist("wiki.qaq.irisin"))

    # Build lhookctl and test blacklist mode + RootHideConfig.plist sync
    ctl_bin = work / "lhookctl_p2"
    ctl_flags = [
        "-std=c99", "-Wall", "-Wextra", "-Werror",
        "-I", str(LAUNCHDHOOK_DIR), "-I", str(COMMON_DIR),
        "-DL8_JBROOT_SKIP_UID_CHECK",
        f"-DL8_JBROOT_APPS_DIR={c_str(str(apps_dir))}",
        f"-DL8_JBROOT_APPGROUP_DIR={c_str(str(ag_dir))}",
        f"-DL8_JBROOT_VAR_JB_PATH={c_str(str(var_jb))}",
        f"-DLHOOK_APPS_PREFIX={c_str(str(apps_dir))}",
    ]
    run_checked(["xcrun", "clang", *ctl_flags, str(LAUNCHDHOOK_DIR / "lhookctl.c"), "-o", str(ctl_bin)])

    # Default mode is blacklist; status prints appgroup dual-container + blacklist summary
    assert run_checked([str(ctl_bin), "blacklist", "mode"]).stdout.strip() == "blacklist"
    st = run_checked([str(ctl_bin), "status"]).stdout
    assert "appgroup:" in st and TEST_JBROOT_NAME in st and "blacklist: mode=blacklist" in st, st

    # Adding bundle ID syncs into RootHideConfig.plist
    run_checked([str(ctl_bin), "blacklist", "add", "com.example.p2bank"])
    cfg_path = jbroot / "var/mobile/Library/RootHide/RootHideConfig.plist"
    assert cfg_path.is_file()
    cfg = plistlib.loads(cfg_path.read_bytes())
    assert cfg["appconfig"].get("com.example.p2bank") is True, cfg
    assert subprocess.run([str(ctl_bin), "blacklist", "check", str(bank_exe)]).returncode == 0
    assert subprocess.run([str(ctl_bin), "blacklist", "check", str(clean_exe)]).returncode == 1

    # Switch to whitelist mode: unlisted non-Apple app is auto-blacklisted,
    # builtin exempt Sileo and Irisin are NOT blacklisted, explicit false allows app!
    assert run_checked([str(ctl_bin), "blacklist", "mode", "whitelist"]).stdout.strip() == "whitelist"
    assert subprocess.run([str(ctl_bin), "blacklist", "check", str(clean_exe)]).returncode == 0
    assert subprocess.run([str(ctl_bin), "blacklist", "check", str(sileo_exe)]).returncode == 1
    assert subprocess.run([str(ctl_bin), "blacklist", "check", str(irisin_exe)]).returncode == 1
    run_checked([str(ctl_bin), "blacklist", "remove", "com.example.p2clean"])
    assert subprocess.run([str(ctl_bin), "blacklist", "check", str(clean_exe)]).returncode == 1

    # Also test binary plist (FMT_BINARY) RootHideConfig.plist parsing!
    bplist_cfg = {
        "blacklistDisabled": False,
        "settings": {"whitelistMode": False},
        "appconfig": {"com.example.p2clean": True, "com.example.p2bank": False},
    }
    cfg_path.write_bytes(plistlib.dumps(bplist_cfg, fmt=plistlib.FMT_BINARY))
    (jbroot / "etc/roothide.blacklist").unlink()
    assert subprocess.run([str(ctl_bin), "blacklist", "check", str(clean_exe)]).returncode == 0
    assert subprocess.run([str(ctl_bin), "blacklist", "check", str(bank_exe)]).returncode == 1

    # blacklistDisabled=True disables RootHideConfig.plist enforcement
    assert run_checked([str(ctl_bin), "blacklist", "mode", "off"]).stdout.strip() == "off"
    assert subprocess.run([str(ctl_bin), "blacklist", "check", str(clean_exe)]).returncode == 1

    # Build tiny real dylibs for roothideinit.dylib & TweakLoader.dylib to prove
    # canonical preload order and _SafeMode / .safe_mode suppression + 3rd RW grant!
    order_log = work / "dlopen_order.log"
    rh_init_c = work / "rh_init.c"
    rh_init_c.write_text(
        '#include <stdio.h>\n'
        f'__attribute__((constructor)) static void c(void) {{\n'
        f'    FILE *f = fopen({c_str(str(order_log))}, "a");\n'
        '    if (f) { fputs("roothideinit\\n", f); fclose(f); }\n'
        '}\n'
    )
    loader_c = work / "loader.c"
    loader_c.write_text(
        '#include <stdio.h>\n'
        f'__attribute__((constructor)) static void c(void) {{\n'
        f'    FILE *f = fopen({c_str(str(order_log))}, "a");\n'
        '    if (f) { fputs("TweakLoader\\n", f); fclose(f); }\n'
        '}\n'
    )
    run_checked(["xcrun", "clang", "-dynamiclib", str(rh_init_c), "-o", str(jbroot / "usr/lib/roothideinit.dylib")])
    run_checked(["xcrun", "clang", "-dynamiclib", str(loader_c), "-o", str(jbroot / "usr/lib/TweakLoader.dylib")])

    mock_self = work / "p2_lhook"
    mock_icons = work / "p2_systemhook.dylib"
    mock_self.write_bytes(b"")
    mock_icons.write_bytes(b"")

    p2_driver = work / "p2_lhook_driver.c"
    p2_driver.write_text(r"""
#define LHOOK_NO_CONSTRUCTOR 1
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lhook.c"

static int find_pref(char *const env[], const char *prefix) {
    size_t n = strlen(prefix);
    for (int i = 0; env && env[i]; i++) {
        if (strncmp(env[i], prefix, n) == 0) return i;
    }
    return -1;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    char enable[L8_JBROOT_SCRATCH_MAX];
    l8_jbroot_join(enable, sizeof(enable), TEST_JBROOT_PATH, ".lhook_enabled");
    if (lhook_session_write_at(enable) != 0) return 3;

    if (strcmp(argv[1], "rw_grant") == 0) {
        char *clean_env[] = { "PATH=/usr/bin", NULL };
        struct child_env inj = {0};
        if (make_child_env(clean_env, 1, TEST_JBROOT_PATH, &inj) != 0) return 4;
        int rw_idx = find_pref(inj.values, "LITER8_SANDBOX_DATA_RW_TOKEN=");
        if (rw_idx < 0 || !strchr(inj.values[rw_idx], ';')) {
            fprintf(stderr, "missing RW grant token\n");
            return 5;
        }
        free_child_env(&inj);

        /* Rootless must NOT mint LITER8_SANDBOX_DATA_RW_TOKEN */
        struct child_env rl = {0};
        if (make_child_env(clean_env, 1, TEST_VAR_JB_PATH, &rl) != 0) return 6;
        if (find_pref(rl.values, "LITER8_SANDBOX_DATA_RW_TOKEN=") != -1) {
            fprintf(stderr, "unexpected RW grant token in rootless mode\n");
            return 7;
        }
        free_child_env(&rl);
        return 0;
    }

    if (strcmp(argv[1], "safemode_env") == 0) {
        setenv("_SafeMode", "1", 1);
        setenv("__LHOOK_ROOT", TEST_JBROOT_PATH, 1);
        int rc = liter8_load_tweaks();
        if (rc != 0) return 10;
        if (getenv("_SafeMode") != NULL) return 11;
        return 0;
    }

    if (strcmp(argv[1], "load_order") == 0) {
        setenv("__LHOOK_ROOT", TEST_JBROOT_PATH, 1);
        int rc = liter8_load_tweaks();
        return (rc == 1) ? 0 : 20;
    }

    return 2;
}
""")
    p2_bin = work / "p2_lhook_driver"
    p2_flags = [
        "-std=c99", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
        "-I", str(LAUNCHDHOOK_DIR), "-I", str(COMMON_DIR),
        "-DL8_JBROOT_SKIP_UID_CHECK",
        f"-DL8_JBROOT_APPS_DIR={c_str(str(apps_dir))}",
        f"-DL8_JBROOT_APPGROUP_DIR={c_str(str(ag_dir))}",
        f"-DL8_JBROOT_VAR_JB_PATH={c_str(str(var_jb))}",
        f"-DLHOOK_APPS_PREFIX={c_str(str(apps_dir))}",
        f"-DLHOOK_SELF_PATH={c_str(str(mock_self))}",
        f"-DLHOOK_PAYLOAD_A={c_str(str(mock_icons))}",
        f"-DTEST_JBROOT_PATH={c_str(str(jbroot))}",
        f"-DTEST_VAR_JB_PATH={c_str(str(var_jb))}",
    ]
    run_checked(["xcrun", "clang", *p2_flags, str(p2_driver), "-o", str(p2_bin)])

    # Create rootless TweakLoader dummy so rootless branch exercises grant loop
    (var_jb / "usr/lib").mkdir(parents=True)
    (var_jb / "usr/lib/TweakLoader.dylib").write_bytes(b"")
    run_checked([str(p2_bin), "rw_grant"])
    shutil.rmtree(var_jb)

    # _SafeMode=1 suppresses TweakLoader & roothideinit and strips _SafeMode
    run_checked([str(p2_bin), "safemode_env"])
    assert not order_log.exists(), "safe mode must not dlopen TweakLoader"

    # .safe_mode file suppresses loading
    (jbroot / ".safe_mode").write_text("")
    assert subprocess.run([str(p2_bin), "load_order"]).returncode != 0
    assert not order_log.exists(), ".safe_mode file must suppress TweakLoader"
    (jbroot / ".safe_mode").unlink()

    # Normal load: roothideinit.dylib MUST be dlopened BEFORE TweakLoader.dylib!
    run_checked([str(p2_bin), "load_order"])
    loaded = order_log.read_text().splitlines()
    assert loaded == ["roothideinit", "TweakLoader"], f"unexpected dlopen order: {loaded}"
    print("Phase 2 RootHideConfig.plist + RW grant + SafeMode + roothideinit ok")


def test_round6_isolation_scoping(work: pathlib.Path) -> None:
    """Exercise Round 6 isolation guards:
    - kIcons (systemhook.dylib) scoped strictly to iconservicesagent
    - add_hybrid27 excluded from containerized <UUID>/*.app & PlugIns/*.appex
    - add_hybrid27 preserved for boot-critical daemons on DISABLE_TWEAKS=1,
      dropped for non-boot-critical targets on DISABLE_TWEAKS=1
    - whitelistMode fails closed on missing/malformed Info.plist
    - write_to(..., 0600) creates and tightens pre-existing 0644 lhook.log
    """
    iso = work / "iso"
    apps_dir = iso / "apps"
    ag_dir = iso / "appgroup"
    var_jb = iso / "var_jb"
    jbroot = apps_dir / ".jbroot-A1B2C3D4E5F60710"
    (jbroot / "usr/lib").mkdir(parents=True)
    (jbroot / "etc").mkdir(parents=True)
    (jbroot / "var/mobile/Library/RootHide").mkdir(parents=True)
    ag_dir.mkdir(parents=True)
    (jbroot / "usr/lib/TweakLoader.dylib").write_bytes(b"")

    mock_self = iso / "lhook"
    mock_icons = iso / "systemhook.dylib"
    mock_h27 = iso / "l8hybrid27.dylib"
    pid1_marker = iso / "h27_pid1_marker"
    for p in (mock_self, mock_icons, mock_h27):
        p.write_bytes(b"")
        p.chmod(0o755)
    pid1_marker.write_text("1\n")
    pid1_marker.chmod(0o644)

    bad_uuid = "11111111-2222-3333-4444-555555555555"
    bad_app = apps_dir / bad_uuid / "Unreadable.app"
    bad_app.mkdir(parents=True)
    bad_exe = bad_app / "Unreadable"
    bad_exe.write_bytes(b"")
    bad_ext = bad_app / "PlugIns/Share.appex/Share"
    bad_ext.parent.mkdir(parents=True)
    bad_ext.write_bytes(b"")
    # Malformed Info.plist
    (bad_app / "Info.plist").write_text("not-a-valid-plist")

    good_uuid = "66666666-7777-8888-9999-AAAAAAAAAAAA"
    good_app = apps_dir / good_uuid / "Allowed.app"
    good_app.mkdir(parents=True)
    good_exe = good_app / "Allowed"
    good_exe.write_bytes(b"")
    (good_app / "Info.plist").write_bytes(
        plistlib.dumps({"CFBundleIdentifier": "com.example.allowed"}, fmt=plistlib.FMT_XML)
    )

    cfg_path = jbroot / "var/mobile/Library/RootHide/RootHideConfig.plist"
    log_0600 = iso / "lhook_0600.log"
    log_0600.write_text("old\n")
    log_0600.chmod(0o644)
    log_0644 = iso / "lhook_0644.log"

    driver = iso / "iso_driver.c"
    driver.write_text(r"""
#define LHOOK_NO_CONSTRUCTOR 1
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include "lhook.c"

static char g_captured[4096];
static int g_has_ins = 0;
static int g_has_root = 0;
static int g_has_tokens = 0;

static int capture_spawn(pid_t *pid, const char *path,
                         const posix_spawn_file_actions_t *a,
                         const posix_spawnattr_t *attr,
                         char *const argv[], char *const envp[]) {
    (void)pid; (void)path; (void)a; (void)attr; (void)argv;
    g_captured[0] = '\0';
    g_has_ins = 0;
    g_has_root = 0;
    g_has_tokens = 0;
    for (int i = 0; envp && envp[i]; i++) {
        if (strncmp(envp[i], "DYLD_INSERT_LIBRARIES=", 22) == 0) {
            snprintf(g_captured, sizeof(g_captured), "%s", envp[i] + 22);
            g_has_ins = 1;
        } else if (strncmp(envp[i], "__LHOOK_ROOT=", 13) == 0) {
            g_has_root = 1;
        } else if (strncmp(envp[i], "LITER8_SANDBOX_", 15) == 0) {
            g_has_tokens = 1;
        }
    }
    return 0;
}

static int fail_count = 0;
static void check(const char *label, int cond) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s (ins=%s has=%d)\n", label, g_captured, g_has_ins);
        fail_count++;
    }
}

int main(void) {
    char enable[L8_JBROOT_SCRATCH_MAX];
    l8_jbroot_join(enable, sizeof(enable), TEST_JBROOT_PATH, ".lhook_enabled");
    if (lhook_session_write_at(enable) != 0) return 3;

    /* 1. whitelistMode=true fails closed on malformed/missing Info.plist */
    check("whitelistMode fails closed on malformed Info.plist",
          lhook_is_blacklisted(TEST_BAD_EXE, TEST_JBROOT_PATH) == 1);
    check("whitelistMode fails closed on appex with malformed Info.plist",
          lhook_is_blacklisted(TEST_BAD_EXT, TEST_JBROOT_PATH) == 1);
    check("whitelistMode allows explicitly opted-in app",
          lhook_is_blacklisted(TEST_GOOD_EXE, TEST_JBROOT_PATH) == 0);

    pid_t pid = 0;
    char *argv_dummy[] = { "proc", NULL };
    char *clean_env[] = { "PATH=/usr/bin", NULL };
    char *dt_env[] = { "PATH=/usr/bin", "DISABLE_TWEAKS=1", NULL };

    /* 2. kIcons (systemhook.dylib) scoped strictly to iconservicesagent */
    spawn_common(capture_spawn, &pid, "/System/Library/CoreServices/iconservicesagent", NULL, NULL, argv_dummy, clean_env);
    check("iconservicesagent receives kSelf:kIcons:kHybrid27",
          g_has_ins && strcmp(g_captured, LHOOK_SELF_PATH ":" LHOOK_PAYLOAD_A ":" LHOOK_HYBRID27_PATH) == 0);

    spawn_common(capture_spawn, &pid, "/System/Library/CoreServices/SpringBoard.app/SpringBoard", NULL, NULL, argv_dummy, clean_env);
    check("SpringBoard omits kIcons (gets kSelf:kHybrid27)",
          g_has_ins && strcmp(g_captured, LHOOK_SELF_PATH ":" LHOOK_HYBRID27_PATH) == 0);

    spawn_common(capture_spawn, &pid, "/usr/libexec/backboardd", NULL, NULL, argv_dummy, clean_env);
    check("backboardd omits kIcons (gets kSelf:kHybrid27)",
          g_has_ins && strcmp(g_captured, LHOOK_SELF_PATH ":" LHOOK_HYBRID27_PATH) == 0);

    /* 3. Opted-in containerized app omits both kIcons and kHybrid27 (kSelf only) */
    spawn_common(capture_spawn, &pid, TEST_GOOD_EXE, NULL, NULL, argv_dummy, clean_env);
    check("opted-in <UUID>/*.app omits kIcons and kHybrid27",
          g_has_ins && strcmp(g_captured, LHOOK_SELF_PATH) == 0);

    /* Malformed containerized app under whitelistMode gets zero injection */
    spawn_common(capture_spawn, &pid, TEST_BAD_EXE, NULL, NULL, argv_dummy, clean_env);
    check("unreadable <UUID>/*.app under whitelistMode gets zero DYLD_INSERT_LIBRARIES",
          !g_has_ins);

    /* 4. DISABLE_TWEAKS=1 preserves l8hybrid27.dylib only for boot-critical daemons */
    const char *const critical[] = {
        "/usr/libexec/backboardd",
        "/usr/libexec/audiomxd",
        "/usr/libexec/hapticd",
        "/usr/libexec/videocodecd",
        "/usr/libexec/mediaplaybackd",
        "/usr/libexec/replayd",
        "/usr/libexec/cameracaptured",
    };
    for (size_t i = 0; i < sizeof(critical) / sizeof(critical[0]); i++) {
        spawn_common(capture_spawn, &pid, critical[i], NULL, NULL, argv_dummy, dt_env);
        check(critical[i], g_has_ins && strcmp(g_captured, LHOOK_HYBRID27_PATH) == 0);
    }

    spawn_common(capture_spawn, &pid, "/usr/libexec/somehelper", NULL, NULL, argv_dummy, dt_env);
    check("DISABLE_TWEAKS=1 drops kHybrid27 for non-boot-critical helper", !g_has_ins);

    spawn_common(capture_spawn, &pid, "/Applications/IrisinChild.app/IrisinChild", NULL, NULL, argv_dummy, dt_env);
    check("DISABLE_TWEAKS=1 drops kHybrid27 for non-boot-critical app", !g_has_ins);

    /* 4b. xpcproxy with DISABLE_TWEAKS=1 co-inserts kSelf:kHybrid27 (no kIcons, no root, no tokens) */
    spawn_common(capture_spawn, &pid, "/usr/libexec/xpcproxy", NULL, NULL, argv_dummy, dt_env);
    check("DISABLE_TWEAKS=1 xpcproxy gets kSelf:kHybrid27 without root/tokens",
          g_has_ins && strcmp(g_captured, LHOOK_SELF_PATH ":" LHOOK_HYBRID27_PATH) == 0 &&
          !g_has_root && !g_has_tokens);

    /* 4c. Early-boot (session OFF, pid1 marker ON): xpcproxy propagates kSelf:kHybrid27;
     * boot-critical daemons receive kHybrid27; containerized apps get nothing. */
    unlink(enable);
    spawn_common(capture_spawn, &pid, "/usr/libexec/xpcproxy", NULL, NULL, argv_dummy, clean_env);
    check("early-boot xpcproxy gets kSelf:kHybrid27 without kIcons/root/tokens",
          g_has_ins && strcmp(g_captured, LHOOK_SELF_PATH ":" LHOOK_HYBRID27_PATH) == 0 &&
          !g_has_root && !g_has_tokens);

    for (size_t i = 0; i < sizeof(critical) / sizeof(critical[0]); i++) {
        spawn_common(capture_spawn, &pid, critical[i], NULL, NULL, argv_dummy, clean_env);
        check(critical[i], g_has_ins && strcmp(g_captured, LHOOK_HYBRID27_PATH) == 0 &&
              !g_has_root && !g_has_tokens);
    }

    spawn_common(capture_spawn, &pid, TEST_GOOD_EXE, NULL, NULL, argv_dummy, clean_env);
    check("early-boot xpcproxy strips/omits everything on containerized app",
          !g_has_ins && !g_has_root && !g_has_tokens);

    spawn_common(capture_spawn, &pid, TEST_BAD_EXE, NULL, NULL, argv_dummy, clean_env);
    check("early-boot xpcproxy strips/omits everything on unreadable containerized app",
          !g_has_ins && !g_has_root && !g_has_tokens);

    unlink(LHOOK_HYBRID27_PID1_MARKER_PATH);
    spawn_common(capture_spawn, &pid, "/usr/libexec/xpcproxy", NULL, NULL, argv_dummy, clean_env);
    check("session OFF + no pid1 marker leaves xpcproxy untouched", !g_has_ins);

    /* 5. write_to(..., 0600) tightens pre-existing 0644 file; 0644 stays 0644 */
    check("write_to 0600 succeeds", write_to(TEST_LOG_0600, "new\n", 4, 0600) == 1);
    struct stat st;
    check("write_to 0600 tightened mode to 0600",
          stat(TEST_LOG_0600, &st) == 0 && (st.st_mode & 0777) == 0600);
    check("write_to 0644 succeeds", write_to(TEST_LOG_0644, "dbg\n", 4, 0644) == 1);
    check("write_to 0644 preserves mode 0644",
          stat(TEST_LOG_0644, &st) == 0 && (st.st_mode & 0777) == 0644);

    return fail_count ? 1 : 0;
}
""")
    cfg_path.write_bytes(plistlib.dumps({
        "blacklistDisabled": False,
        "settings": {"whitelistMode": True},
        "appconfig": {"com.example.allowed": False},
    }, fmt=plistlib.FMT_XML))

    driver_bin = iso / "iso_driver"
    flags = [
        "-std=c99", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
        "-I", str(LAUNCHDHOOK_DIR), "-I", str(COMMON_DIR),
        "-DL8_JBROOT_SKIP_UID_CHECK",
        f"-DL8_JBROOT_APPS_DIR={c_str(str(apps_dir))}",
        f"-DL8_JBROOT_APPGROUP_DIR={c_str(str(ag_dir))}",
        f"-DL8_JBROOT_VAR_JB_PATH={c_str(str(var_jb))}",
        f"-DLHOOK_APPS_PREFIX={c_str(str(apps_dir))}",
        f"-DLHOOK_SELF_PATH={c_str(str(mock_self))}",
        f"-DLHOOK_PAYLOAD_A={c_str(str(mock_icons))}",
        f"-DLHOOK_HYBRID27_PATH={c_str(str(mock_h27))}",
        f"-DLHOOK_HYBRID27_PID1_MARKER_PATH={c_str(str(pid1_marker))}",
        f"-DTEST_JBROOT_PATH={c_str(str(jbroot))}",
        f"-DTEST_BAD_EXE={c_str(str(bad_exe))}",
        f"-DTEST_BAD_EXT={c_str(str(bad_ext))}",
        f"-DTEST_GOOD_EXE={c_str(str(good_exe))}",
        f"-DTEST_LOG_0600={c_str(str(log_0600))}",
        f"-DTEST_LOG_0644={c_str(str(log_0644))}",
    ]
    run_checked(["xcrun", "clang", *flags, str(driver), "-o", str(driver_bin)])
    run_checked([str(driver_bin)])

    # Also verify blacklist mode & blacklistDisabled=true still return 0 on unreadable plist
    cfg_path.write_bytes(plistlib.dumps({
        "blacklistDisabled": False,
        "settings": {"whitelistMode": False},
        "appconfig": {"com.example.other": True},
    }, fmt=plistlib.FMT_XML))
    bl_driver = iso / "bl_driver.c"
    bl_driver.write_text(r"""
#include <stdio.h>
#include "lhook_blacklist.h"
int main(void) {
    return lhook_is_blacklisted(TEST_BAD_EXE, TEST_JBROOT_PATH) == 0 ? 0 : 1;
}
""")
    bl_bin = iso / "bl_driver"
    run_checked(["xcrun", "clang", *flags, str(bl_driver), "-o", str(bl_bin)])
    run_checked([str(bl_bin)])

    cfg_path.write_bytes(plistlib.dumps({
        "blacklistDisabled": True,
        "settings": {"whitelistMode": True},
        "appconfig": {},
    }, fmt=plistlib.FMT_XML))
    run_checked([str(bl_bin)])
    print("Round 6 isolation scoping (kIcons, hybrid27, whitelist fail-closed, 0600 log) ok")


def test_deny_merge_and_hot_path_caches(work: pathlib.Path) -> None:
    """Verify GSSCred is in kHardDeny, etc/lhook.deny is strictly additive over
    kDefaultDeny, etc/lhook.deny and secondary AppGroup caches invalidate on
    change and fail closed, and sandbox_extension_issue_file is resolved once
    via dlsym."""
    def make_jbrand(high7: int) -> str:
        csum = 0
        for shift in range(8, 64, 8):
            csum ^= (high7 >> shift) & 0xFF
        val = (high7 & ~0xFF) | csum
        return f".jbroot-{val:016X}"

    foreign_name = make_jbrand(0x1122334455667700)
    base = work / "deny_cache"
    apps_dir = base / "apps"
    ag_dir = base / "appgroup"
    var_jb = base / "var_jb"
    jbroot = apps_dir / TEST_JBROOT_NAME
    (jbroot / "etc").mkdir(parents=True)
    (jbroot / "usr/lib").mkdir(parents=True)
    (jbroot / "var").mkdir(parents=True)
    (jbroot / "usr/lib/TweakLoader.dylib").write_bytes(b"")
    var_jb.parent.mkdir(parents=True, exist_ok=True)

    mock_self = base / "lhook"
    mock_icons = base / "systemhook.dylib"
    mock_self.write_bytes(b"")
    mock_icons.write_bytes(b"")
    allowed_bin = base / "allowed_tool"
    allowed_bin.write_bytes(b"")
    symlink_target = base / "deny_symlink_target"
    symlink_target.write_text("custom_sym\n")

    deny_path = jbroot / "etc/lhook.deny"
    sec_dir = ag_dir / TEST_JBROOT_NAME
    foreign_dir = ag_dir / foreign_name

    # Source check: routine ElleKit loaded message is os_log_debug, real errors stay os_log_error.
    lhook_src = (LAUNCHDHOOK_DIR / "lhook.c").read_text(encoding="utf-8")
    assert 'os_log_debug(OS_LOG_DEFAULT, "Liter8: ElleKit loaded' in lhook_src
    assert 'os_log_error(OS_LOG_DEFAULT, "Liter8: ElleKit loaded' not in lhook_src
    assert 'os_log_error(OS_LOG_DEFAULT, "Liter8: ElleKit load failed' in lhook_src
    assert 'os_log_error(OS_LOG_DEFAULT, "Liter8: roothideinit load failed' in lhook_src

    driver = base / "deny_cache_driver.c"
    driver.write_text(r"""
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

static int g_issue_dlsym_calls = 0;
static void *counting_dlsym(void *handle, const char *sym) {
    if (sym && strcmp(sym, "sandbox_extension_issue_file") == 0) {
        g_issue_dlsym_calls++;
    }
    return dlsym(handle, sym);
}

#define dlsym counting_dlsym
#define LHOOK_NO_CONSTRUCTOR 1
#include "lhook.c"
#undef dlsym

static int failures = 0;
static void check(const char *what, int cond) {
    printf("%-68s %s\n", what, cond ? "ok" : "FAIL");
    if (!cond) failures++;
}

static void write_text(const char *path, const char *text) {
    FILE *f = fopen(path, "wb");
    if (!f) {
        fprintf(stderr, "fopen(%s) failed: %s\n", path, strerror(errno));
        failures++;
        return;
    }
    size_t len = strlen(text);
    if (len > 0 && fwrite(text, 1, len, f) != len) {
        failures++;
    }
    fclose(f);
}

static void bump_mtime(const char *path, time_t sec) {
    struct timeval tv[2] = { { sec, 0 }, { sec, 0 } };
    if (utimes(path, tv) != 0) {
        fprintf(stderr, "utimes(%s) failed: %s\n", path, strerror(errno));
        failures++;
    }
}

static void test_deny_and_cache(void) {
    const char *jb = TEST_JBROOT_PATH;
    const char *dp = TEST_DENY_PATH;
    const char *defaults[] = {
        "/usr/libexec/GSSCred",
        "/usr/libexec/fairplayd",
        "/usr/libexec/fairplayd.H2",
        "/usr/libexec/diskarbitrationd",
        "/usr/sbin/syslogd",
        "/usr/libexec/usbmuxd",
        "/usr/libexec/aslmanager",
        "/usr/libexec/logd_helper",
        "/usr/libexec/mobile_obliterator",
        "/usr/libexec/restored_external",
        "/usr/libexec/irisind",
        "/usr/libexec/irisin-install",
        "/usr/bin/irisin-cli",
    };

    /* (a) GSSCred and FairPlay/hardened audio daemons must be unconditionally in kHardDeny */
    const char *r7_hard[] = {
        "GSSCred", "lskdd", "fairplaydeviceidentityd",
        "adid", "absd", "AudioConverterService",
    };
    const char *r7_hard_paths[] = {
        "/System/Library/Frameworks/GSS.framework/Helpers/GSSCred",
        "/usr/libexec/lskdd",
        "/usr/libexec/fairplaydeviceidentityd",
        "/usr/libexec/adid",
        "/usr/sbin/absd",
        "/System/Library/Frameworks/AudioToolbox.framework/XPCServices/AudioConverterService.xpc/AudioConverterService",
    };
    for (size_t i = 0; i < sizeof(r7_hard) / sizeof(r7_hard[0]); i++) {
        check("R7 daemon is present in kHardDeny", name_in(kHardDeny, r7_hard[i]) == 1);
    }

    /* Without etc/lhook.deny, GSSCred and all kDefaultDeny daemons stay denied. */
    unlink(dp);
    for (size_t i = 0; i < sizeof(defaults) / sizeof(defaults[0]); i++) {
        check("default denied without etc/lhook.deny", denied_at(defaults[i], jb) == 1);
    }
    check("allowed tool permitted without etc/lhook.deny", denied_at(TEST_ALLOWED_BIN, jb) == 0);

    /* (b) Live-incident reproducer: etc/lhook.deny lists ONLY custom entries. */
    write_text(dp, "irisind\nirisin-install\nirisin-cli\n");
    chmod(dp, 0644);
    for (size_t i = 0; i < sizeof(defaults) / sizeof(defaults[0]); i++) {
        check("default stays denied with custom-only etc/lhook.deny",
              denied_at(defaults[i], jb) == 1);
    }
    check("custom-only etc/lhook.deny does not block allowed tool",
          denied_at(TEST_ALLOWED_BIN, jb) == 0);

    /* (c) Additive merge + cache population + mtime/inode invalidation */
    write_text(dp, "custom_one\n");
    chmod(dp, 0644);
    bump_mtime(dp, 1700000010);
    check("custom_one denied via etc/lhook.deny", denied_at("/usr/bin/custom_one", jb) == 1);
    check("g_deny_cache populated (valid=1, count=1)",
          g_deny_cache.valid == 1 && g_deny_cache.count == 1);
    char *first_raw = g_deny_cache.raw;
    ino_t first_ino = g_deny_cache.ino;
    check("repeated lookup hits g_deny_cache without realloc",
          denied_at("/usr/bin/custom_one", jb) == 1 && g_deny_cache.raw == first_raw);
    check("GSSCred still denied with custom_one-only etc/lhook.deny",
          denied_at("/usr/libexec/GSSCred", jb) == 1);
    for (size_t i = 0; i < sizeof(r7_hard_paths) / sizeof(r7_hard_paths[0]); i++) {
        check("R7 kHardDeny daemon stays denied with custom_one-only etc/lhook.deny",
              denied_at(r7_hard_paths[i], jb) == 1);
    }
    check("fairplayd.H2 still denied with custom_one-only etc/lhook.deny",
          denied_at("/usr/libexec/fairplayd.H2", jb) == 1);

    /* Same-size in-place rewrite with changed mtime must invalidate cache. */
    write_text(dp, "custom_two\n");
    bump_mtime(dp, 1700000020);
    check("mtime change invalidates old custom_one entry",
          denied_at("/usr/bin/custom_one", jb) == 0);
    check("mtime change loads new custom_two entry",
          denied_at("/usr/bin/custom_two", jb) == 1);

    /* Atomic rename replacement must invalidate cache. */
    char tmp_dp[512];
    snprintf(tmp_dp, sizeof(tmp_dp), "%s.tmp", dp);
    write_text(tmp_dp, "custom_six\n");
    chmod(tmp_dp, 0644);
    check("rename custom_six deny file", rename(tmp_dp, dp) == 0);
    check("rename invalidates old custom_two entry",
          denied_at("/usr/bin/custom_two", jb) == 0);
    check("rename loads new custom_six entry",
          denied_at("/usr/bin/custom_six", jb) == 1 && g_deny_cache.ino != first_ino);

    /* Long comment (>300 chars) ending in a process name must NOT deny it. */
    char long_comment[400];
    memset(long_comment, 'x', 320);
    long_comment[0] = '#';
    long_comment[1] = ' ';
    memcpy(long_comment + 320, " comment_tail_proc\nreal_custom\n", 32);
    write_text(dp, long_comment);
    bump_mtime(dp, 1700000030);
    check("long comment tail does not deny comment_tail_proc",
          denied_at("/usr/bin/comment_tail_proc", jb) == 0);
    check("entry after long comment still denied",
          denied_at("/usr/bin/real_custom", jb) == 1);

    /* Empty file caches count=0 while keeping defaults/GSSCred denied. */
    write_text(dp, "");
    bump_mtime(dp, 1700000040);
    check("empty etc/lhook.deny clears real_custom and caches count=0",
          denied_at("/usr/bin/real_custom", jb) == 0 &&
          g_deny_cache.valid == 1 && g_deny_cache.count == 0);
    check("empty etc/lhook.deny still denies GSSCred",
          denied_at("/usr/libexec/GSSCred", jb) == 1);

    /* Deleting etc/lhook.deny clears cache and preserves default denies. */
    write_text(dp, "temp_drop\n");
    bump_mtime(dp, 1700000050);
    check("temp_drop denied before unlink", denied_at("/usr/bin/temp_drop", jb) == 1);
    unlink(dp);
    check("unlink clears g_deny_cache and allows temp_drop",
          denied_at("/usr/bin/temp_drop", jb) == 0 && g_deny_cache.valid == 0);
    check("unlink preserves GSSCred and diskarbitrationd deny",
          denied_at("/usr/libexec/GSSCred", jb) == 1 &&
          denied_at("/usr/libexec/diskarbitrationd", jb) == 1);

    /* Symlink, oversized (>64KB), and NUL-containing deny files return -1 & clear cache. */
    check("symlink etc/lhook.deny", symlink(TEST_SYMLINK_TARGET, dp) == 0);
    check("symlink etc/lhook.deny rejected and cache cleared",
          denied_by_file_at("custom_sym", dp) == -1 && g_deny_cache.valid == 0);
    check("defaults still denied with symlink etc/lhook.deny",
          denied_at("/usr/libexec/GSSCred", jb) == 1 &&
          denied_at("/usr/libexec/usbmuxd", jb) == 1);
    unlink(dp);

    unsigned char *big = (unsigned char *)malloc(LHOOK_DENY_MAX_BYTES + 16u);
    memset(big, 'a', LHOOK_DENY_MAX_BYTES + 16u);
    FILE *bf = fopen(dp, "wb");
    if (bf) {
        fwrite(big, 1, LHOOK_DENY_MAX_BYTES + 16u, bf);
        fclose(bf);
    }
    free(big);
    check("oversized etc/lhook.deny rejected and cache cleared",
          denied_by_file_at("anything", dp) == -1 && g_deny_cache.valid == 0);
    unlink(dp);

    int nf = open(dp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (nf >= 0) {
        const char nulbuf[] = "ok_name\0bad";
        (void)write(nf, nulbuf, sizeof(nulbuf));
        close(nf);
    }
    check("NUL-containing etc/lhook.deny rejected and cache cleared",
          denied_by_file_at("ok_name", dp) == -1 && g_deny_cache.valid == 0);
    unlink(dp);
}

static void test_secondary_and_dlsym_cache(void) {
    const char *jb = TEST_JBROOT_PATH;
    char rw[L8_JBROOT_SCRATCH_MAX];
    char expect_var[L8_JBROOT_SCRATCH_MAX];
    l8_jbroot_join(expect_var, sizeof(expect_var), jb, "var");

    /* AppGroup directory initially missing -> ENOENT cached (dir_exists=0), falls back to <jbroot>/var. */
    check("missing AppGroup falls back to <jbroot>/var",
          resolve_roothide_rw_target(jb, rw, sizeof(rw)) == 0 &&
          strcmp(rw, expect_var) == 0 &&
          g_sec_cache.valid == 1 && g_sec_cache.dir_exists == 0 &&
          g_sec_cache.found_secondary == 0);

    /* Creating AppGroup without secondary .jbroot-* invalidates negative cache. */
    check("mkdir AppGroup", mkdir(TEST_AG_DIR, 0755) == 0);
    check("empty AppGroup still falls back and caches dir_exists=1",
          resolve_roothide_rw_target(jb, rw, sizeof(rw)) == 0 &&
          strcmp(rw, expect_var) == 0 &&
          g_sec_cache.valid == 1 && g_sec_cache.dir_exists == 1 &&
          g_sec_cache.found_secondary == 0);

    /* Adding matching secondary container invalidates cache and returns secondary path. */
    check("mkdir matching secondary", mkdir(TEST_SEC_DIR, 0755) == 0);
    bump_mtime(TEST_AG_DIR, 1700000100);
    check("matching secondary discovered and cached",
          resolve_roothide_rw_target(jb, rw, sizeof(rw)) == 0 &&
          strcmp(rw, TEST_SEC_DIR) == 0 &&
          g_sec_cache.valid == 1 && g_sec_cache.found_secondary == 1);
    ino_t cached_ino = g_sec_cache.target_ino;
    check("repeated secondary lookup keeps cache",
          resolve_roothide_rw_target(jb, rw, sizeof(rw)) == 0 &&
          strcmp(rw, TEST_SEC_DIR) == 0 && g_sec_cache.target_ino == cached_ino);

    /* Adding foreign valid .jbroot-* invalidates cache and fails closed (EEXIST). */
    check("mkdir foreign secondary", mkdir(TEST_FOREIGN_DIR, 0755) == 0);
    bump_mtime(TEST_AG_DIR, 1700000110);
    errno = 0;
    check("foreign .jbroot-* fails closed with EEXIST and clears cache",
          resolve_roothide_rw_target(jb, rw, sizeof(rw)) == -1 &&
          errno == EEXIST && g_sec_cache.valid == 0);

    /* Removing foreign .jbroot-* recovers cleanly. */
    check("rmdir foreign secondary", rmdir(TEST_FOREIGN_DIR) == 0);
    bump_mtime(TEST_AG_DIR, 1700000120);
    check("secondary lookup recovers after foreign removal",
          resolve_roothide_rw_target(jb, rw, sizeof(rw)) == 0 &&
          strcmp(rw, TEST_SEC_DIR) == 0 && g_sec_cache.valid == 1);

    /* Replacing matching secondary with a symlink fails closed. */
    check("rmdir matching secondary", rmdir(TEST_SEC_DIR) == 0);
    check("symlink matching secondary", symlink(expect_var, TEST_SEC_DIR) == 0);
    bump_mtime(TEST_AG_DIR, 1700000130);
    check("symlinked secondary fails closed and clears cache",
          resolve_roothide_rw_target(jb, rw, sizeof(rw)) == -1 &&
          g_sec_cache.valid == 0);
    unlink(TEST_SEC_DIR);
    check("recreate matching secondary", mkdir(TEST_SEC_DIR, 0755) == 0);
    bump_mtime(TEST_AG_DIR, 1700000140);

    /* dlsym("sandbox_extension_issue_file") resolved exactly once across multiple spawns. */
    char *clean_env[] = { "PATH=/usr/bin", NULL };
    struct child_env c1 = {0}, c2 = {0}, c3 = {0};
    check("make_child_env #1 succeeds", make_child_env(clean_env, 1, jb, &c1) == 0);
    check("make_child_env #2 succeeds", make_child_env(clean_env, 1, jb, &c2) == 0);
    check("make_child_env #3 succeeds", make_child_env(clean_env, 1, jb, &c3) == 0);
    check("dlsym(sandbox_extension_issue_file) called exactly once",
          g_issue_dlsym_calls == 1);
    free_child_env(&c1);
    free_child_env(&c2);
    free_child_env(&c3);
}

int main(void) {
    test_deny_and_cache();
    test_secondary_and_dlsym_cache();
    if (failures > 0) {
        fprintf(stderr, "\n%d FAILURES\n", failures);
        return 1;
    }
    return 0;
}
""")
    driver_bin = base / "deny_cache_driver"
    flags = [
        "-std=c99", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
        "-fsanitize=address,undefined",
        "-I", str(LAUNCHDHOOK_DIR), "-I", str(COMMON_DIR),
        "-DL8_JBROOT_SKIP_UID_CHECK",
        f"-DL8_JBROOT_APPS_DIR={c_str(str(apps_dir))}",
        f"-DL8_JBROOT_APPGROUP_DIR={c_str(str(ag_dir))}",
        f"-DL8_JBROOT_VAR_JB_PATH={c_str(str(var_jb))}",
        f"-DLHOOK_APPS_PREFIX={c_str(str(apps_dir))}",
        f"-DLHOOK_SELF_PATH={c_str(str(mock_self))}",
        f"-DLHOOK_PAYLOAD_A={c_str(str(mock_icons))}",
        f"-DTEST_JBROOT_PATH={c_str(str(jbroot))}",
        f"-DTEST_DENY_PATH={c_str(str(deny_path))}",
        f"-DTEST_ALLOWED_BIN={c_str(str(allowed_bin))}",
        f"-DTEST_SYMLINK_TARGET={c_str(str(symlink_target))}",
        f"-DTEST_AG_DIR={c_str(str(ag_dir))}",
        f"-DTEST_SEC_DIR={c_str(str(sec_dir))}",
        f"-DTEST_FOREIGN_DIR={c_str(str(foreign_dir))}",
    ]
    run_checked(["xcrun", "clang", *flags, str(driver), "-o", str(driver_bin)])
    res = run_checked([str(driver_bin)])
    print(res.stdout, end="")
    print("GSSCred kHardDeny + additive lhook.deny + hot-path caches            ok")


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="l8-lhook-roothide-") as work_str:
        work = pathlib.Path(work_str).resolve()
        test_blacklist_and_session(work)
        test_lhookctl_roothide(work)
        test_lhookctl_jetsam(work)
        test_lhook_c_host(work)
        test_phase2_rhcfg_grants_safemode_roothideinit(work)
        test_round6_isolation_scoping(work)
        test_deny_merge_and_hot_path_caches(work)
        test_sbext_and_systemhook_icon(work)
        test_ios_sdk_build(work)
    print("PASS: all lhook RootHide tests and iPhoneOS SDK checks passed")


if __name__ == "__main__":
    main()
