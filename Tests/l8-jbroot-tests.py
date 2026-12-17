#!/usr/bin/env python3
"""Host unit tests and iPhoneOS SDK syntax checks for device/common/l8_jbroot.h.

Exercises pure-C99 jbrand checksum/name validation, path validation, dual-mode
runtime discovery (rootless /var/jb vs roothide .jbroot-<16HEX>), dladdr()-based
DSO discovery via real dlopen() of a temporary .dylib, UID enforcement, and
safe path joining.
"""
import os
import pathlib
import shutil
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
COMMON_DIR = ROOT / "device/common"
HEADER = COMMON_DIR / "l8_jbroot.h"

DYLIB_SRC = r"""
int l8_test_dso_symbol(void) {
    return 42;
}
"""

HARNESS_C = r"""
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dlfcn.h>
#include <sys/stat.h>

#include "l8_jbroot.h"

static int failures = 0;

static void check(const char *what, int cond) {
    printf("%-64s %s\n", what, cond ? "ok" : "FAIL");
    if (!cond) {
        failures++;
    }
}

static void test_constants(void) {
    int signed_len = 24;
    check("L8_JBROOT_PREFIX is .jbroot-", strcmp(L8_JBROOT_PREFIX, ".jbroot-") == 0);
    check("L8_JBROOT_PREFIX_LEN is 8", L8_JBROOT_PREFIX_LEN == 8);
    check("L8_JBROOT_HEX_LEN is 16", L8_JBROOT_HEX_LEN == 16);
    check("L8_JBROOT_NAME_LEN is 24", signed_len == L8_JBROOT_NAME_LEN);
    check("L8_JBROOT_PATH_MAX is 256", L8_JBROOT_PATH_MAX == 256);
    check("L8_JBROOT_ENV_ROOT is __LHOOK_ROOT", strcmp(L8_JBROOT_ENV_ROOT, "__LHOOK_ROOT") == 0);
}

static void test_jbrand_and_names(void) {
    check("checksum(0) == 0", l8_jbrand_checksum(0ULL) == 0);
    check("is_valid(0) == 0", l8_jbrand_is_valid(0ULL) == 0);

    check("checksum(0x0000000000000101) == 0x01",
          l8_jbrand_checksum(0x0000000000000101ULL) == 0x01);
    check("is_valid(0x0000000000000101) == 1",
          l8_jbrand_is_valid(0x0000000000000101ULL) == 1);

    /* Non-zero value whose XOR checksum byte is 0x00 must still be valid. */
    check("checksum(0x1122334455667700) == 0x00",
          l8_jbrand_checksum(0x1122334455667700ULL) == 0x00);
    check("is_valid(0x1122334455667700) == 1",
          l8_jbrand_is_valid(0x1122334455667700ULL) == 1);

    /* 0xA1 ^ 0xB2 ^ 0xC3 ^ 0xD4 ^ 0xE5 ^ 0xF6 ^ 0x07 == 0x10 */
    check("checksum(0xA1B2C3D4E5F60710) == 0x10",
          l8_jbrand_checksum(0xA1B2C3D4E5F60710ULL) == 0x10);
    check("is_valid(0xA1B2C3D4E5F60710) == 1",
          l8_jbrand_is_valid(0xA1B2C3D4E5F60710ULL) == 1);
    check("is_valid bad low byte rejected",
          l8_jbrand_is_valid(0xA1B2C3D4E5F60711ULL) == 0);
    check("is_valid bad high bit rejected",
          l8_jbrand_is_valid(0xA1B2C3D4E5F61710ULL) == 0);

    uint64_t parsed = 0;
    check("valid uppercase name accepted",
          l8_jbroot_is_valid_name(".jbroot-A1B2C3D4E5F60710", &parsed) == 1 &&
          parsed == 0xA1B2C3D4E5F60710ULL);
    check("valid name with NULL out_jbrand",
          l8_jbroot_is_valid_name(".jbroot-1122334455667700", NULL) == 1);

    parsed = 0xDEADBEEFULL;
    check("NULL name rejected without clobbering out",
          l8_jbroot_is_valid_name(NULL, &parsed) == 0 && parsed == 0xDEADBEEFULL);
    check("empty name rejected", l8_jbroot_is_valid_name("", &parsed) == 0);
    check("short prefix rejected", l8_jbroot_is_valid_name(".jb", &parsed) == 0);
    check("all-zero jbrand name rejected",
          l8_jbroot_is_valid_name(".jbroot-0000000000000000", &parsed) == 0);
    check("lowercase hex rejected (start)",
          l8_jbroot_is_valid_name(".jbroot-a1B2C3D4E5F60710", &parsed) == 0);
    check("lowercase hex rejected (end)",
          l8_jbroot_is_valid_name(".jbroot-A1B2C3D4E5F6071a", &parsed) == 0);
    check("too short (23 chars) rejected",
          l8_jbroot_is_valid_name(".jbroot-A1B2C3D4E5F6071", &parsed) == 0);
    check("too long (25 chars) rejected",
          l8_jbroot_is_valid_name(".jbroot-A1B2C3D4E5F607100", &parsed) == 0);
    check("bad prefix rejected",
          l8_jbroot_is_valid_name(".jbboot-A1B2C3D4E5F60710", &parsed) == 0);
    check("traversal prefix rejected",
          l8_jbroot_is_valid_name("../.jbroot-A1B2C3D4E5F60710", &parsed) == 0);
    check("non-hex char rejected",
          l8_jbroot_is_valid_name(".jbroot-G1B2C3D4E5F60710", &parsed) == 0);
    check("bad checksum name rejected",
          l8_jbroot_is_valid_name(".jbroot-A1B2C3D4E5F60711", &parsed) == 0);
}

static void test_is_valid_path(void) {
    int is_rh = -1;

    check("NULL path rejected", l8_jbroot_is_valid_path(NULL, &is_rh) == 0 && is_rh == -1);
    check("overridden var/jb accepted",
          l8_jbroot_is_valid_path(L8_JBROOT_VAR_JB_PATH, &is_rh) == 1 && is_rh == 0);
    is_rh = -1;
    check("/var/jb accepted",
          l8_jbroot_is_valid_path("/var/jb", &is_rh) == 1 && is_rh == 0);
    is_rh = -1;
    check("/private/var/jb accepted",
          l8_jbroot_is_valid_path("/private/var/jb", &is_rh) == 1 && is_rh == 0);
    check("/var/jb with NULL out_is_roothide",
          l8_jbroot_is_valid_path("/var/jb", NULL) == 1);

    is_rh = -1;
    check("overridden apps/.jbroot-<valid> accepted",
          l8_jbroot_is_valid_path(L8_JBROOT_APPS_DIR "/.jbroot-A1B2C3D4E5F60710", &is_rh) == 1 &&
          is_rh == 1);
    is_rh = -1;
    check("default /private/var/containers/.../.jbroot-<valid> accepted",
          l8_jbroot_is_valid_path("/private/var/containers/Bundle/Application/.jbroot-A1B2C3D4E5F60710", &is_rh) == 1 &&
          is_rh == 1);
    is_rh = -1;
    check("default /var/containers/.../.jbroot-<valid> accepted",
          l8_jbroot_is_valid_path("/var/containers/Bundle/Application/.jbroot-A1B2C3D4E5F60710", &is_rh) == 1 &&
          is_rh == 1);

    check("trailing slash on /var/jb rejected",
          l8_jbroot_is_valid_path("/var/jb/", &is_rh) == 0);
    check("trailing slash on .jbroot rejected",
          l8_jbroot_is_valid_path(L8_JBROOT_APPS_DIR "/.jbroot-A1B2C3D4E5F60710/", &is_rh) == 0);
    check("subpath on .jbroot rejected",
          l8_jbroot_is_valid_path(L8_JBROOT_APPS_DIR "/.jbroot-A1B2C3D4E5F60710/usr", &is_rh) == 0);
    check("double slash before .jbroot rejected",
          l8_jbroot_is_valid_path(L8_JBROOT_APPS_DIR "//.jbroot-A1B2C3D4E5F60710", &is_rh) == 0);
    check("arbitrary /tmp/.jbroot rejected",
          l8_jbroot_is_valid_path("/tmp/.jbroot-A1B2C3D4E5F60710", &is_rh) == 0);
    check("bad checksum path rejected",
          l8_jbroot_is_valid_path(L8_JBROOT_APPS_DIR "/.jbroot-A1B2C3D4E5F60711", &is_rh) == 0);
    check("lowercase path rejected",
          l8_jbroot_is_valid_path(L8_JBROOT_APPS_DIR "/.jbroot-a1b2c3d4e5f60710", &is_rh) == 0);
}

static void test_discover(void) {
    char buf[1024];
    int is_rh = -1;
    int rc;

    const char *jb1 = L8_JBROOT_APPS_DIR "/.jbroot-A1B2C3D4E5F60710";
    const char *jb2 = L8_JBROOT_APPS_DIR "/.jbroot-1122334455667700";
    const char *bad_cksum = L8_JBROOT_APPS_DIR "/.jbroot-A1B2C3D4E5F60711";
    const char *lower_name = L8_JBROOT_APPS_DIR "/.jbroot-aabbccddeeff0011";
    const char *uuid_dir = L8_JBROOT_APPS_DIR "/12345678-1234-1234-1234-1234567890AB";
    const char *file_entry = L8_JBROOT_APPS_DIR "/.jbroot-0000000000000101";

    /* Argument validation */
    errno = 0;
    check("discover NULL buf fails EINVAL",
          l8_jbroot_discover(NULL, sizeof(buf), &is_rh) == -1 && errno == EINVAL);
    errno = 0;
    check("discover 0 size fails EINVAL",
          l8_jbroot_discover(buf, 0, &is_rh) == -1 && errno == EINVAL);

    /* 1. Neither present -> ENOENT */
    errno = 0;
    rc = l8_jbroot_discover(buf, sizeof(buf), &is_rh);
    check("discover neither -> -1/ENOENT", rc == -1 && errno == ENOENT);

    /* 2. Ignored entries alone -> still ENOENT */
    check("mkdir uuid_dir", mkdir(uuid_dir, 0755) == 0);
    check("mkdir bad_cksum", mkdir(bad_cksum, 0755) == 0);
    check("mkdir lower_name", mkdir(lower_name, 0755) == 0);
    FILE *fp = fopen(file_entry, "w");
    check("create file_entry", fp != NULL);
    if (fp) fclose(fp);
    errno = 0;
    rc = l8_jbroot_discover(buf, sizeof(buf), &is_rh);
    check("discover ignores UUID, bad checksum, lowercase, regular file -> ENOENT",
          rc == -1 && errno == ENOENT);

    /* 3. Symlinked .jbroot-<valid> alone -> rejected (ENOENT) */
    unlink(file_entry);
    check("mkdir symlink target", mkdir(L8_JBROOT_TEST_SYMLINK_TARGET, 0755) == 0);
    check("symlink jb1", symlink(L8_JBROOT_TEST_SYMLINK_TARGET, jb1) == 0);
    errno = 0;
    rc = l8_jbroot_discover(buf, sizeof(buf), &is_rh);
    check("discover symlinked .jbroot rejected -> ENOENT",
          rc == -1 && errno == ENOENT);
    unlink(jb1);

    /* 4. Symlinked var/jb alone -> rejected (ENOENT) */
    check("symlink var/jb", symlink(L8_JBROOT_TEST_SYMLINK_TARGET, L8_JBROOT_VAR_JB_PATH) == 0);
    errno = 0;
    rc = l8_jbroot_discover(buf, sizeof(buf), &is_rh);
    check("discover symlinked var/jb rejected -> ENOENT",
          rc == -1 && errno == ENOENT);
    unlink(L8_JBROOT_VAR_JB_PATH);

    /* 5. Rootless only */
    check("mkdir var/jb", mkdir(L8_JBROOT_VAR_JB_PATH, 0755) == 0);
    is_rh = -1;
    rc = l8_jbroot_discover(buf, sizeof(buf), &is_rh);
    check("discover rootless only succeeds with is_roothide=0",
          rc == 0 && is_rh == 0 && strcmp(buf, L8_JBROOT_VAR_JB_PATH) == 0);

    /* 6. Mixed rootless + roothide -> EEXIST fail-closed */
    check("mkdir jb1", mkdir(jb1, 0755) == 0);
    errno = 0;
    rc = l8_jbroot_discover(buf, sizeof(buf), &is_rh);
    check("discover mixed rootless+roothide -> -1/EEXIST",
          rc == -1 && errno == EEXIST);

    /* 7. RootHide only (with ignored UUID, bad_cksum, lowercase still present) */
    check("rmdir var/jb", rmdir(L8_JBROOT_VAR_JB_PATH) == 0);
    is_rh = -1;
    rc = l8_jbroot_discover(buf, sizeof(buf), &is_rh);
    check("discover roothide only succeeds with is_roothide=1",
          rc == 0 && is_rh == 1 && strcmp(buf, jb1) == 0);

    /* Exact buffer boundary and 1-byte short overflow */
    size_t need = strlen(jb1) + 1;
    errno = 0;
    check("discover short buffer -> -1/ENAMETOOLONG",
          l8_jbroot_discover(buf, need - 1, &is_rh) == -1 && errno == ENAMETOOLONG);
    check("discover exact buffer -> 0",
          l8_jbroot_discover(buf, need, &is_rh) == 0 && strcmp(buf, jb1) == 0);
    check("discover NULL out_is_roothide works",
          l8_jbroot_discover(buf, sizeof(buf), NULL) == 0);

    /* 8. Two valid .jbroot-* dirs -> EEXIST fail-closed */
    check("mkdir jb2", mkdir(jb2, 0755) == 0);
    errno = 0;
    rc = l8_jbroot_discover(buf, sizeof(buf), &is_rh);
    check("discover two valid .jbroot dirs -> -1/EEXIST",
          rc == -1 && errno == EEXIST);

    rmdir(jb2);
    rmdir(jb1);
    rmdir(bad_cksum);
    rmdir(lower_name);
    rmdir(uuid_dir);
    rmdir(L8_JBROOT_TEST_SYMLINK_TARGET);
}

static int dummy_main_fn(void) {
    return 1;
}

static void test_from_dso(void) {
    char buf[1024];
    int is_rh = -1;
    int rc;

    /* NULL / bad inputs */
    errno = 0;
    check("from_dso NULL addr -> -1/EINVAL",
          l8_jbroot_from_dso(NULL, buf, sizeof(buf), &is_rh) == -1 && errno == EINVAL);
    errno = 0;
    check("from_dso NULL buf -> -1/EINVAL",
          l8_jbroot_from_dso((const void *)&dummy_main_fn, NULL, sizeof(buf), &is_rh) == -1 &&
          errno == EINVAL);
    errno = 0;
    check("from_dso main binary addr rejected",
          l8_jbroot_from_dso((const void *)&dummy_main_fn, buf, sizeof(buf), &is_rh) == -1);

    /* Real dlopen inside roothide TweakInject */
    void *h_rh = dlopen(L8_JBROOT_TEST_DYLIB_RH, RTLD_NOW | RTLD_LOCAL);
    void *sym_rh = h_rh ? dlsym(h_rh, "l8_test_dso_symbol") : NULL;
    check("dlopen roothide TweakInject dylib succeeded", h_rh != NULL && sym_rh != NULL);
    is_rh = -1;
    rc = l8_jbroot_from_dso(sym_rh, buf, sizeof(buf), &is_rh);
    check("from_dso roothide TweakInject resolves jbroot",
          rc == 0 && is_rh == 1 && strcmp(buf, L8_JBROOT_TEST_RH_ROOT) == 0);

    size_t need_rh = strlen(L8_JBROOT_TEST_RH_ROOT) + 1;
    errno = 0;
    check("from_dso short buf -> -1/ENAMETOOLONG",
          l8_jbroot_from_dso(sym_rh, buf, need_rh - 1, &is_rh) == -1 && errno == ENAMETOOLONG);
    if (h_rh) dlclose(h_rh);

    /* Real dlopen inside roothide ellekit */
    void *h_ek = dlopen(L8_JBROOT_TEST_DYLIB_EK, RTLD_NOW | RTLD_LOCAL);
    void *sym_ek = h_ek ? dlsym(h_ek, "l8_test_dso_symbol") : NULL;
    check("dlopen roothide ellekit dylib succeeded", h_ek != NULL && sym_ek != NULL);
    is_rh = -1;
    rc = l8_jbroot_from_dso(sym_ek, buf, sizeof(buf), &is_rh);
    check("from_dso roothide ellekit resolves jbroot",
          rc == 0 && is_rh == 1 && strcmp(buf, L8_JBROOT_TEST_RH_ROOT) == 0);
    if (h_ek) dlclose(h_ek);

    /* Real dlopen inside roothide usr/lib */
    void *h_lib = dlopen(L8_JBROOT_TEST_DYLIB_LIB, RTLD_NOW | RTLD_LOCAL);
    void *sym_lib = h_lib ? dlsym(h_lib, "l8_test_dso_symbol") : NULL;
    check("dlopen roothide usr/lib dylib succeeded", h_lib != NULL && sym_lib != NULL);
    is_rh = -1;
    rc = l8_jbroot_from_dso(sym_lib, buf, sizeof(buf), &is_rh);
    check("from_dso roothide usr/lib resolves jbroot",
          rc == 0 && is_rh == 1 && strcmp(buf, L8_JBROOT_TEST_RH_ROOT) == 0);
    if (h_lib) dlclose(h_lib);

    /* Real dlopen inside rootless var/jb/usr/lib/TweakInject */
    void *h_rl = dlopen(L8_JBROOT_TEST_DYLIB_RL, RTLD_NOW | RTLD_LOCAL);
    void *sym_rl = h_rl ? dlsym(h_rl, "l8_test_dso_symbol") : NULL;
    check("dlopen rootless TweakInject dylib succeeded", h_rl != NULL && sym_rl != NULL);
    is_rh = -1;
    rc = l8_jbroot_from_dso(sym_rl, buf, sizeof(buf), &is_rh);
    check("from_dso rootless resolves var/jb with is_roothide=0",
          rc == 0 && is_rh == 0 && strcmp(buf, L8_JBROOT_VAR_JB_PATH) == 0);
    if (h_rl) dlclose(h_rl);

    /* Real dlopen outside any valid jbroot */
    void *h_out = dlopen(L8_JBROOT_TEST_DYLIB_OUTSIDE, RTLD_NOW | RTLD_LOCAL);
    void *sym_out = h_out ? dlsym(h_out, "l8_test_dso_symbol") : NULL;
    check("dlopen outside dylib succeeded", h_out != NULL && sym_out != NULL);
    rc = l8_jbroot_from_dso(sym_out, buf, sizeof(buf), &is_rh);
    check("from_dso rejects non-jbroot path", rc == -1);
    if (h_out) dlclose(h_out);

    /* Real dlopen inside bad-checksum .jbroot-* */
    void *h_bad = dlopen(L8_JBROOT_TEST_DYLIB_BAD, RTLD_NOW | RTLD_LOCAL);
    void *sym_bad = h_bad ? dlsym(h_bad, "l8_test_dso_symbol") : NULL;
    check("dlopen bad-checksum dylib succeeded", h_bad != NULL && sym_bad != NULL);
    rc = l8_jbroot_from_dso(sym_bad, buf, sizeof(buf), &is_rh);
    check("from_dso rejects bad-checksum jbroot", rc == -1);
    if (h_bad) dlclose(h_bad);
}

static void test_join(void) {
    char buf[128];

    check("join normal relative path",
          l8_jbroot_join(buf, sizeof(buf), "/var/jb", "usr/bin/l8reboot") == 0 &&
          strcmp(buf, "/var/jb/usr/bin/l8reboot") == 0);
    check("join strips leading slash",
          l8_jbroot_join(buf, sizeof(buf), "/var/jb", "/usr/bin/l8reboot") == 0 &&
          strcmp(buf, "/var/jb/usr/bin/l8reboot") == 0);
    check("join strips multiple leading slashes and trailing jbroot slash",
          l8_jbroot_join(buf, sizeof(buf), "/var/jb/", "///etc/lhook.deny") == 0 &&
          strcmp(buf, "/var/jb/etc/lhook.deny") == 0);
    check("join empty rel_path yields clean jbroot",
          l8_jbroot_join(buf, sizeof(buf), "/var/jb/", "") == 0 &&
          strcmp(buf, "/var/jb") == 0);
    check("join '/' rel_path yields clean jbroot",
          l8_jbroot_join(buf, sizeof(buf), "/var/jb", "/") == 0 &&
          strcmp(buf, "/var/jb") == 0);
    check("join allows '..' inside filename",
          l8_jbroot_join(buf, sizeof(buf), "/var/jb", "etc/foo..bar/.hidden") == 0 &&
          strcmp(buf, "/var/jb/etc/foo..bar/.hidden") == 0);

    /* In-place alias out_buf == jbroot */
    strcpy(buf, "/var/jb");
    check("join in-place out_buf == jbroot",
          l8_jbroot_join(buf, sizeof(buf), buf, "/usr/bin/l8reboot") == 0 &&
          strcmp(buf, "/var/jb/usr/bin/l8reboot") == 0);

    /* Traversal rejections */
    errno = 0;
    check("join '..' rejected EINVAL",
          l8_jbroot_join(buf, sizeof(buf), "/var/jb", "..") == -1 && errno == EINVAL);
    errno = 0;
    check("join '../etc' rejected EINVAL",
          l8_jbroot_join(buf, sizeof(buf), "/var/jb", "../etc") == -1 && errno == EINVAL);
    errno = 0;
    check("join 'usr/../etc' rejected EINVAL",
          l8_jbroot_join(buf, sizeof(buf), "/var/jb", "usr/../etc") == -1 && errno == EINVAL);
    errno = 0;
    check("join 'usr/..' rejected EINVAL",
          l8_jbroot_join(buf, sizeof(buf), "/var/jb", "usr/..") == -1 && errno == EINVAL);
    errno = 0;
    check("join '/../etc' rejected EINVAL",
          l8_jbroot_join(buf, sizeof(buf), "/var/jb", "/../etc") == -1 && errno == EINVAL);
    errno = 0;
    check("join '..' inside jbroot rejected EINVAL",
          l8_jbroot_join(buf, sizeof(buf), "/var/../jb", "usr/bin") == -1 && errno == EINVAL);

    /* Null / empty args */
    errno = 0;
    check("join NULL out_buf -> EINVAL",
          l8_jbroot_join(NULL, sizeof(buf), "/var/jb", "usr") == -1 && errno == EINVAL);
    errno = 0;
    check("join NULL jbroot -> EINVAL",
          l8_jbroot_join(buf, sizeof(buf), NULL, "usr") == -1 && errno == EINVAL);
    errno = 0;
    check("join empty jbroot -> EINVAL",
          l8_jbroot_join(buf, sizeof(buf), "", "usr") == -1 && errno == EINVAL);
    errno = 0;
    check("join NULL rel_path -> EINVAL",
          l8_jbroot_join(buf, sizeof(buf), "/var/jb", NULL) == -1 && errno == EINVAL);

    /* Overflow boundaries */
    char small[16];
    /* "/var/jb/usr/bin" is 15 chars + NUL = 16 bytes */
    errno = 0;
    check("join 1 byte short -> ENAMETOOLONG",
          l8_jbroot_join(small, 15, "/var/jb", "usr/bin") == -1 && errno == ENAMETOOLONG);
    check("join exact buffer -> 0",
          l8_jbroot_join(small, 16, "/var/jb", "usr/bin") == 0 &&
          strcmp(small, "/var/jb/usr/bin") == 0);
}

static void test_secondary_appgroup(void) {
    char base[64];
    char sec[512];

    check("basename extracts .jbroot-<16HEX>",
          l8_jbroot_basename(L8_JBROOT_TEST_RH_ROOT, base, sizeof(base)) == 0 &&
          strcmp(base, ".jbroot-A1B2C3D4E5F60710") == 0);
    errno = 0;
    check("basename rejects rootless /var/jb",
          l8_jbroot_basename(L8_JBROOT_VAR_JB_PATH, base, sizeof(base)) == -1 && errno == EINVAL);

    check("secondary_path computes matching AppGroup path",
          l8_jbroot_secondary_path(L8_JBROOT_TEST_RH_ROOT, sec, sizeof(sec)) == 0 &&
          strcmp(sec, L8_JBROOT_APPGROUP_DIR "/.jbroot-A1B2C3D4E5F60710") == 0);
    errno = 0;
    check("secondary_path rejects rootless path",
          l8_jbroot_secondary_path(L8_JBROOT_VAR_JB_PATH, sec, sizeof(sec)) == -1 && errno == EINVAL);

    /* Absent AppGroup dir -> ENOENT (single-container fallback) */
    errno = 0;
    check("discover_secondary absent dir -> ENOENT",
          l8_jbroot_discover_secondary(L8_JBROOT_TEST_RH_ROOT, sec, sizeof(sec)) == -1 && errno == ENOENT);

    mkdir(L8_JBROOT_APPGROUP_DIR, 0755);
    errno = 0;
    check("discover_secondary empty AppGroup -> ENOENT",
          l8_jbroot_discover_secondary(L8_JBROOT_TEST_RH_ROOT, sec, sizeof(sec)) == -1 && errno == ENOENT);

    /* Symlink secondary -> fails closed EEXIST */
    symlink(L8_JBROOT_TEST_SYMLINK_TARGET, L8_JBROOT_APPGROUP_DIR "/.jbroot-A1B2C3D4E5F60710");
    errno = 0;
    check("discover_secondary rejects symlink with EEXIST",
          l8_jbroot_discover_secondary(L8_JBROOT_TEST_RH_ROOT, sec, sizeof(sec)) == -1 && errno == EEXIST);
    unlink(L8_JBROOT_APPGROUP_DIR "/.jbroot-A1B2C3D4E5F60710");

    /* Real matching directory -> succeeds */
    mkdir(L8_JBROOT_APPGROUP_DIR "/.jbroot-A1B2C3D4E5F60710", 0755);
    check("discover_secondary finds matching AppGroup dir",
          l8_jbroot_discover_secondary(L8_JBROOT_TEST_RH_ROOT, sec, sizeof(sec)) == 0 &&
          strcmp(sec, L8_JBROOT_APPGROUP_DIR "/.jbroot-A1B2C3D4E5F60710") == 0);

    /* Foreign valid .jbroot-* alongside matching -> fails closed EEXIST */
    mkdir(L8_JBROOT_APPGROUP_DIR "/.jbroot-0000000000000101", 0755);
    errno = 0;
    check("discover_secondary fails closed on foreign .jbroot-*",
          l8_jbroot_discover_secondary(L8_JBROOT_TEST_RH_ROOT, sec, sizeof(sec)) == -1 && errno == EEXIST);
    rmdir(L8_JBROOT_APPGROUP_DIR "/.jbroot-0000000000000101");
    rmdir(L8_JBROOT_APPGROUP_DIR "/.jbroot-A1B2C3D4E5F60710");
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <unit|discover|dso>\n", argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "unit") == 0) {
        test_constants();
        test_jbrand_and_names();
        test_is_valid_path();
        test_join();
    } else if (strcmp(argv[1], "discover") == 0) {
        test_discover();
    } else if (strcmp(argv[1], "dso") == 0) {
        test_from_dso();
    } else if (strcmp(argv[1], "secondary") == 0) {
        test_secondary_appgroup();
    } else {
        fprintf(stderr, "unknown mode: %s\n", argv[1]);
        return 2;
    }

    if (failures > 0) {
        fprintf(stderr, "\n%d FAILURES\n", failures);
        return 1;
    }
    return 0;
}
"""

UID_CHECK_C = r"""
#include <errno.h>
#include <stdio.h>
#include "l8_jbroot.h"

int main(void) {
    char buf[512];
    int is_rh = -1;
    errno = 0;
    int rc = l8_jbroot_discover(buf, sizeof(buf), &is_rh);
    if (rc != -1 || errno != ENOENT) {
        fprintf(stderr, "expected non-root .jbroot to be rejected (rc=%d errno=%d)\n", rc, errno);
        return 1;
    }
    return 0;
}
"""

DEFAULTS_CHECK_C = r"""
#include <string.h>
#include "l8_jbroot.h"

int main(void) {
    if (strcmp(L8_JBROOT_VAR_JB_PATH, "/private/var/jb") != 0) return 1;
    if (strcmp(L8_JBROOT_APPS_DIR, "/private/var/containers/Bundle/Application") != 0) return 2;
    return 0;
}
"""

UNUSED_FN_CHECK_C = r"""
#include "l8_jbroot.h"

int main(void) {
    return l8_jbrand_is_valid(0x0000000000000101ULL) ? 0 : 1;
}
"""

MISSING_APPS_DIR_CHECK_C = r"""
#include <string.h>
#include "l8_jbroot.h"

int main(void) {
    char buf[512];
    int is_rh = -1;
    if (l8_jbroot_discover(buf, sizeof(buf), &is_rh) != 0) return 1;
    if (is_rh != 0) return 2;
    if (strcmp(buf, L8_JBROOT_VAR_JB_PATH) != 0) return 3;
    return 0;
}
"""


def run_checked(cmd: list[str]) -> None:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise SystemExit(
            f"COMMAND FAILED ({res.returncode}): {' '.join(cmd)}\n"
            f"--- stdout ---\n{res.stdout}\n--- stderr ---\n{res.stderr}"
        )
    if res.stdout:
        print(res.stdout, end="")


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="l8-jbroot-") as work_str:
        work_raw = pathlib.Path(work_str)
        work = work_raw.resolve()
        apps_dir = work / "apps"
        appgroup_dir = work / "appgroup"
        var_jb = work / "var" / "jb"
        symlink_target = work / "symlink-target"

        rh_valid_root = apps_dir / ".jbroot-A1B2C3D4E5F60710"
        rh_bad_root = apps_dir / ".jbroot-A1B2C3D4E5F60711"
        outside_root = work / "outside"

        dylib_rh = rh_valid_root / "usr/lib/TweakInject/test.dylib"
        dylib_ek = rh_valid_root / "usr/lib/ellekit/libtest.dylib"
        dylib_lib = rh_valid_root / "usr/lib/libtest.dylib"
        dylib_rl = var_jb / "usr/lib/TweakInject/test.dylib"
        dylib_out = outside_root / "usr/lib/TweakInject/test.dylib"
        dylib_bad = rh_bad_root / "usr/lib/TweakInject/test.dylib"

        harness_c = work / "harness.c"
        harness_c.write_text(HARNESS_C)
        harness_bin = work / "harness"

        flags = [
            "-std=c99",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-I", str(COMMON_DIR),
            "-DL8_JBROOT_SKIP_UID_CHECK",
            f'-DL8_JBROOT_APPS_DIR="{apps_dir}"',
            f'-DL8_JBROOT_APPGROUP_DIR="{appgroup_dir}"',
            f'-DL8_JBROOT_VAR_JB_PATH="{var_jb}"',
            f'-DL8_JBROOT_TEST_SYMLINK_TARGET="{symlink_target}"',
            f'-DL8_JBROOT_TEST_RH_ROOT="{rh_valid_root}"',
            f'-DL8_JBROOT_TEST_DYLIB_RH="{dylib_rh}"',
            f'-DL8_JBROOT_TEST_DYLIB_EK="{dylib_ek}"',
            f'-DL8_JBROOT_TEST_DYLIB_LIB="{dylib_lib}"',
            f'-DL8_JBROOT_TEST_DYLIB_RL="{dylib_rl}"',
            f'-DL8_JBROOT_TEST_DYLIB_OUTSIDE="{dylib_out}"',
            f'-DL8_JBROOT_TEST_DYLIB_BAD="{dylib_bad}"',
        ]
        # Compile harness first so missing header fails immediately at compile time.
        run_checked(["xcrun", "clang", *flags, str(harness_c), "-o", str(harness_bin)])

        # Phase 1: Pure unit tests (constants, jbrand, name/path validation, join)
        run_checked([str(harness_bin), "unit"])

        # Phase 2: Discovery tests on a clean apps_dir / var parent
        apps_dir.mkdir(parents=True)
        var_jb.parent.mkdir(parents=True)
        run_checked([str(harness_bin), "discover"])
        run_checked([str(harness_bin), "secondary"])

        # Phase 3: Real dlopen() + dladdr() tests
        dylib_c = work / "test_dso.c"
        dylib_c.write_text(DYLIB_SRC)
        dylib_base = work / "test.dylib"
        run_checked([
            "xcrun", "clang", "-std=c99", "-Wall", "-Wextra", "-Werror",
            "-dynamiclib", str(dylib_c), "-o", str(dylib_base),
        ])
        dylib_bytes = dylib_base.read_bytes()
        for p in (dylib_rh, dylib_ek, dylib_lib, dylib_rl, dylib_out, dylib_bad):
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(dylib_bytes)
        run_checked([str(harness_bin), "dso"])

        # Phase 3b: Darwin /var <-> /private/var alias resilience in from_dso
        if work_raw != work:
            raw_apps = work_raw / "apps"
            raw_dylib = raw_apps / ".jbroot-A1B2C3D4E5F60710/usr/lib/TweakInject/test.dylib"
            alias_c = work / "alias_dso.c"
            alias_c.write_text(r"""
#include <dlfcn.h>
#include <string.h>
#include "l8_jbroot.h"
int main(void) {
    void *h = dlopen(L8_JBROOT_TEST_RAW_DYLIB, RTLD_NOW | RTLD_LOCAL);
    void *sym = h ? dlsym(h, "l8_test_dso_symbol") : NULL;
    char buf[1024];
    int is_rh = -1;
    if (!sym) return 1;
    if (l8_jbroot_from_dso(sym, buf, sizeof(buf), &is_rh) != 0) return 2;
    if (is_rh != 1) return 3;
    dlclose(h);
    return 0;
}
""")
            alias_bin = work / "alias_dso"
            run_checked([
                "xcrun", "clang", "-std=c99", "-Wall", "-Wextra", "-Werror",
                "-I", str(COMMON_DIR),
                f'-DL8_JBROOT_APPS_DIR="{raw_apps}"',
                f'-DL8_JBROOT_VAR_JB_PATH="{work_raw / "var" / "jb"}"',
                f'-DL8_JBROOT_TEST_RAW_DYLIB="{raw_dylib}"',
                str(alias_c), "-o", str(alias_bin),
            ])
            run_checked([str(alias_bin)])

        # Phase 4: Default macro check & unused static-inline check
        defaults_c = work / "defaults.c"
        defaults_c.write_text(DEFAULTS_CHECK_C)
        defaults_bin = work / "defaults"
        run_checked([
            "xcrun", "clang", "-std=c99", "-Wall", "-Wextra", "-Werror",
            "-I", str(COMMON_DIR), str(defaults_c), "-o", str(defaults_bin),
        ])
        run_checked([str(defaults_bin)])

        unused_c = work / "unused.c"
        unused_c.write_text(UNUSED_FN_CHECK_C)
        unused_bin = work / "unused"
        run_checked([
            "xcrun", "clang", "-std=c99", "-Wall", "-Wextra", "-Werror",
            "-I", str(COMMON_DIR), str(unused_c), "-o", str(unused_bin),
        ])
        run_checked([str(unused_bin)])

        # Phase 5: Rootless discovery when APPS_DIR does not exist at all
        shutil.rmtree(apps_dir)
        var_jb.mkdir(parents=True, exist_ok=True)
        missing_apps_c = work / "missing_apps.c"
        missing_apps_c.write_text(MISSING_APPS_DIR_CHECK_C)
        missing_apps_bin = work / "missing_apps"
        run_checked([
            "xcrun", "clang", "-std=c99", "-Wall", "-Wextra", "-Werror",
            "-I", str(COMMON_DIR),
            f'-DL8_JBROOT_APPS_DIR="{work / "nonexistent-apps"}"',
            f'-DL8_JBROOT_VAR_JB_PATH="{var_jb}"',
            str(missing_apps_c), "-o", str(missing_apps_bin),
        ])
        run_checked([str(missing_apps_bin)])
        shutil.rmtree(var_jb)

        # Phase 6: UID == 0 enforcement (without L8_JBROOT_SKIP_UID_CHECK) on unprivileged host
        if os.geteuid() != 0:
            apps_dir.mkdir(parents=True, exist_ok=True)
            rh_valid_root.mkdir(parents=True, exist_ok=True)
            uid_c = work / "uid_check.c"
            uid_c.write_text(UID_CHECK_C)
            uid_bin = work / "uid_check"
            run_checked([
                "xcrun", "clang", "-std=c99", "-Wall", "-Wextra", "-Werror",
                "-I", str(COMMON_DIR),
                f'-DL8_JBROOT_APPS_DIR="{apps_dir}"',
                f'-DL8_JBROOT_VAR_JB_PATH="{var_jb}"',
                str(uid_c), "-o", str(uid_bin),
            ])
            run_checked([str(uid_bin)])

        # Phase 7: Objective-C header compatibility check on host
        objc_m = work / "objc_check.m"
        objc_m.write_text(UNUSED_FN_CHECK_C)
        run_checked([
            "xcrun", "clang", "-x", "objective-c", "-fno-objc-arc",
            "-Wall", "-Wextra", "-Werror", "-fsyntax-only",
            "-I", str(COMMON_DIR), str(objc_m),
        ])

        # Phase 8: iPhoneOS SDK universal syntax check (arm64 + arm64e), if SDK is present
        sdk_probe = subprocess.run(
            ["xcrun", "--sdk", "iphoneos", "--show-sdk-path"],
            capture_output=True, text=True,
        )
        if sdk_probe.returncode == 0 and sdk_probe.stdout.strip():
            sdk = sdk_probe.stdout.strip()
            run_checked([
                "xcrun", "--sdk", "iphoneos", "clang",
                "-isysroot", sdk, "-arch", "arm64", "-arch", "arm64e",
                "-miphoneos-version-min=15.0", "-std=c99",
                "-Wall", "-Wextra", "-Werror", "-fsyntax-only",
                "-I", str(COMMON_DIR), str(defaults_c),
            ])
            run_checked([
                "xcrun", "--sdk", "iphoneos", "clang",
                "-isysroot", sdk, "-arch", "arm64", "-arch", "arm64e",
                "-miphoneos-version-min=15.0", "-x", "objective-c", "-fno-objc-arc",
                "-Wall", "-Wextra", "-Werror", "-fsyntax-only",
                "-I", str(COMMON_DIR), str(objc_m),
            ])
            print(f"iPhoneOS SDK syntax check (arm64 + arm64e, C99 + ObjC) ok ({sdk})")
        else:
            print("iPhoneOS SDK not present; skipping cross-compile syntax check")

    print("PASS: all l8_jbroot.h host tests and SDK syntax checks passed")


if __name__ == "__main__":
    main()
