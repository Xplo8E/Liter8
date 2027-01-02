#!/bin/sh
# Host self-test for l8ctkd.dylib: verifies target process gating, marker and
# bag file trust checks (lstat/O_NOFOLLOW/mode/size), caching, ephemeral
# fallback only on ENOENT, unlock-failure fallthrough, runtime marker removal,
# and idempotent double-swizzle.
#
# Compile and execution exit codes are never masked by pipelines.
set -eu

BASE="$(cd "$(dirname "$0")" && pwd)"
SANDBOX=$(mktemp -d "${TMPDIR:-/tmp}/l8ctkd-test.XXXXXX")
trap 'rm -rf "$SANDBOX"' EXIT

TEST_SRC="$SANDBOX/host_test_main.m"
TEST_BIN="$SANDBOX/l8ctkd-host-test"
MARKER="$SANDBOX/marker"
BAG="$SANDBOX/l8sepbag.kb"

cat > "$TEST_SRC" <<'EOF'
#import <Foundation/Foundation.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "l8ctkd.m"

static int g_failures = 0;
static int g_orig_calls = 0;
static int g_load_calls = 0;
static int g_create_calls = 0;
static int g_unlock_calls = 0;
static int g_load_rc = 0;
static int g_create_rc = 0;
static int g_unlock_rc = 0;
static int32_t g_next_handle = 1;
static int g_last_loaded_len = 0;

static void check(const char *name, bool cond)
{
    printf("%-66s %s\n", name, cond ? "ok" : "FAIL");
    if (!cond) {
        g_failures++;
    }
}

static void reset_state(void)
{
    pthread_mutex_lock(&g_lock);
    g_bag_handle = -1;
    pthread_mutex_unlock(&g_lock);
    g_orig_calls = 0;
    g_load_calls = 0;
    g_create_calls = 0;
    g_unlock_calls = 0;
    g_load_rc = 0;
    g_create_rc = 0;
    g_unlock_rc = 0;
    g_next_handle = 1;
    g_last_loaded_len = 0;
}

static void write_file(const char *path, const char *bytes, size_t len, mode_t mode)
{
    unlink(path);
    rmdir(path);
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) {
        perror("fopen");
        exit(1);
    }
    if (len > 0 && fwrite(bytes, 1, len, fp) != len) {
        perror("fwrite");
        exit(1);
    }
    fclose(fp);
    if (chmod(path, mode) != 0) {
        perror("chmod");
        exit(1);
    }
}

static int stub_load_bag(const void *buf, int len, int32_t *out_handle)
{
    (void)buf;
    g_load_calls++;
    g_last_loaded_len = len;
    if (g_load_rc == 0 && out_handle != NULL) {
        *out_handle = g_next_handle;
    }
    return g_load_rc;
}

static int stub_create_bag(const void *pass, int len, int32_t type, int32_t *out_handle)
{
    (void)pass; (void)len; (void)type;
    g_create_calls++;
    if (g_create_rc == 0 && out_handle != NULL) {
        *out_handle = g_next_handle;
    }
    return g_create_rc;
}

static int stub_unlock_bag(int32_t handle, const void *pass, int len)
{
    (void)handle; (void)pass; (void)len;
    g_unlock_calls++;
    return g_unlock_rc;
}

@interface L8TestTKLocalSEPKey : NSObject
+ (int32_t)keybagHandleForceSystemSession:(BOOL)forceSystemSession;
@end

@implementation L8TestTKLocalSEPKey
+ (int32_t)keybagHandleForceSystemSession:(BOOL)forceSystemSession
{
    (void)forceSystemSession;
    g_orig_calls++;
    return 0;
}
@end

int main(void)
{
    @autoreleasepool {
        l8ctkd_test_load_bag = stub_load_bag;
        l8ctkd_test_create_bag = stub_create_bag;
        l8ctkd_test_unlock_bag = stub_unlock_bag;

        check("swizzle installs on target class", l8ctkd_install_swizzle());
        check("double-swizzle is idempotent", l8ctkd_install_swizzle());

        /* 1. Marker absent -> stock pass-through, never touches AKS. */
        unlink(L8CTKD_MARKER_PATH);
        unlink(L8CTKD_BAG_PATH);
        l8ctkd_test_progname = "ctkd";
        reset_state();
        int32_t h = [L8TestTKLocalSEPKey keybagHandleForceSystemSession:NO];
        check("marker absent: returns stock 0 without calling AKS",
              h == 0 && g_orig_calls == 1 && g_load_calls == 0 &&
              g_create_calls == 0 && g_unlock_calls == 0);

        /* 2. Unsafe markers rejected. */
        write_file(L8CTKD_MARKER_PATH, "", 0, 0666);
        reset_state();
        h = [L8TestTKLocalSEPKey keybagHandleForceSystemSession:NO];
        check("world-writable marker rejected", h == 0 && g_orig_calls == 1 && g_create_calls == 0);

        unlink(L8CTKD_MARKER_PATH);
        write_file(L8CTKD_MARKER_PATH ".real", "", 0, 0600);
        symlink(L8CTKD_MARKER_PATH ".real", L8CTKD_MARKER_PATH);
        reset_state();
        h = [L8TestTKLocalSEPKey keybagHandleForceSystemSession:NO];
        check("symlink marker rejected", h == 0 && g_orig_calls == 1 && g_create_calls == 0);
        unlink(L8CTKD_MARKER_PATH);
        unlink(L8CTKD_MARKER_PATH ".real");

        /* 3. Wrong process -> stock pass-through. */
        write_file(L8CTKD_MARKER_PATH, "", 0, 0600);
        write_file(L8CTKD_BAG_PATH, "SEPBAGDATA", 10, 0644);
        l8ctkd_test_progname = "securityd";
        reset_state();
        h = [L8TestTKLocalSEPKey keybagHandleForceSystemSession:NO];
        check("non-target securityd: stock pass-through",
              h == 0 && g_orig_calls == 1 && g_load_calls == 0);

        /* 4. Active marker + trusted bag file -> load, unlock, cache handle. */
        l8ctkd_test_progname = "ctkd";
        reset_state();
        g_next_handle = 1;
        h = [L8TestTKLocalSEPKey keybagHandleForceSystemSession:NO];
        int32_t h2 = [L8TestTKLocalSEPKey keybagHandleForceSystemSession:YES];
        check("trusted bag: loaded + unlocked once, cached across calls",
              h == 1 && h2 == 1 && g_orig_calls == 0 &&
              g_load_calls == 1 && g_last_loaded_len == 10 &&
              g_create_calls == 0 && g_unlock_calls == 1);

        /* 5. Removing marker immediately reverts to stock even with cached handle. */
        unlink(L8CTKD_MARKER_PATH);
        h = [L8TestTKLocalSEPKey keybagHandleForceSystemSession:NO];
        check("marker deleted: immediate stock pass-through without restart",
              h == 0 && g_orig_calls == 1);

        /* 6. Untrusted bag file (world-writable or symlink) fails closed (no create_bag!). */
        write_file(L8CTKD_MARKER_PATH, "", 0, 0600);
        write_file(L8CTKD_BAG_PATH, "BAD", 3, 0666);
        reset_state();
        h = [L8TestTKLocalSEPKey keybagHandleForceSystemSession:NO];
        check("world-writable bag fails closed without fallback create",
              h == 0 && g_orig_calls == 1 && g_load_calls == 0 && g_create_calls == 0);

        unlink(L8CTKD_BAG_PATH);
        write_file(L8CTKD_BAG_PATH ".target", "SYM", 3, 0644);
        symlink(L8CTKD_BAG_PATH ".target", L8CTKD_BAG_PATH);
        reset_state();
        h = [L8TestTKLocalSEPKey keybagHandleForceSystemSession:NO];
        check("symlink bag fails closed without fallback create",
              h == 0 && g_orig_calls == 1 && g_load_calls == 0 && g_create_calls == 0);
        unlink(L8CTKD_BAG_PATH);
        unlink(L8CTKD_BAG_PATH ".target");

        /* 7. Missing bag (ENOENT) -> ephemeral aks_create_bag + unlock. */
        reset_state();
        g_next_handle = 2;
        h = [L8TestTKLocalSEPKey keybagHandleForceSystemSession:NO];
        check("missing bag ENOENT: falls back to aks_create_bag + unlock",
              h == 2 && g_orig_calls == 0 && g_load_calls == 0 &&
              g_create_calls == 1 && g_unlock_calls == 1);

        /* 8. Unlock failure -> does not cache handle, falls through to stock. */
        reset_state();
        g_next_handle = 3;
        g_unlock_rc = -1;
        h = [L8TestTKLocalSEPKey keybagHandleForceSystemSession:NO];
        check("aks_unlock_bag failure: does not cache, falls through to stock",
              h == 0 && g_orig_calls == 1 && g_bag_handle == -1);
    }

    if (g_failures != 0) {
        printf("\nFAIL: %d l8ctkd host test(s) failed\n", g_failures);
        return 1;
    }
    printf("\nPASS: all l8ctkd host tests passed\n");
    return 0;
}
EOF

xcrun clang -arch "$(uname -m)" \
    -fno-objc-arc -Wall -Wextra -Werror \
    -I"$BASE" \
    -DLITER8_CTKD_TEST \
    -DL8CTKD_TARGET_CLASS="\"L8TestTKLocalSEPKey\"" \
    -DL8CTKD_MARKER_PATH="\"$MARKER\"" \
    -DL8CTKD_BAG_PATH="\"$BAG\"" \
    -framework Foundation \
    "$TEST_SRC" -o "$TEST_BIN"

"$TEST_BIN"
