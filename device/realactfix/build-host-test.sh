#!/bin/sh
# Host self-test for l8act.dylib: verifies target process gating, marker
# lstat/permission checks, active override (YES -> NO), immediate stock
# pass-through when marker is absent/deleted, and idempotent double-swizzle.
#
# Compile and execution exit codes are never masked by pipelines.
set -eu

BASE="$(cd "$(dirname "$0")" && pwd)"
SANDBOX=$(mktemp -d "${TMPDIR:-/tmp}/l8act-test.XXXXXX")
trap 'rm -rf "$SANDBOX"' EXIT

TEST_SRC="$SANDBOX/host_test_main.m"
TEST_BIN="$SANDBOX/l8act-host-test"
MARKER="$SANDBOX/marker"

cat > "$TEST_SRC" <<'EOF'
#import <Foundation/Foundation.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include "l8act.m"

static int g_failures = 0;
static int g_orig_calls = 0;
static BOOL g_orig_return = YES;

static void check(const char *name, bool cond)
{
    printf("%-66s %s\n", name, cond ? "ok" : "FAIL");
    if (!cond) {
        g_failures++;
    }
}

static void create_marker(const char *path, mode_t mode)
{
    unlink(path);
    rmdir(path);
    FILE *fp = fopen(path, "w");
    if (fp == NULL) {
        perror("fopen");
        exit(1);
    }
    fclose(fp);
    if (chmod(path, mode) != 0) {
        perror("chmod");
        exit(1);
    }
}

@interface DeviceType : NSObject
- (BOOL)should_hactivate;
@end

@implementation DeviceType
- (BOOL)should_hactivate
{
    g_orig_calls++;
    return g_orig_return;
}
@end

int main(void)
{
    @autoreleasepool {
        check("swizzle installs on DeviceType", l8act_install_swizzle());
        check("double-swizzle is idempotent", l8act_install_swizzle());

        DeviceType *dt = [[DeviceType alloc] init];

        /* 1. Marker absent -> stock pass-through. */
        unlink(L8ACT_MARKER_PATH);
        l8act_test_progname = "mobileactivationd";
        g_orig_calls = 0;
        g_orig_return = YES;
        check("marker absent: forwards original YES",
              [dt should_hactivate] == YES && g_orig_calls == 1);

        /* 2. Unsafe markers rejected. */
        create_marker(L8ACT_MARKER_PATH, 0666);
        g_orig_calls = 0;
        check("world-writable marker (0666) rejected",
              [dt should_hactivate] == YES && g_orig_calls == 1);

        create_marker(L8ACT_MARKER_PATH, 0620);
        g_orig_calls = 0;
        check("group-writable marker (0620) rejected",
              [dt should_hactivate] == YES && g_orig_calls == 1);

        unlink(L8ACT_MARKER_PATH);
        mkdir(L8ACT_MARKER_PATH, 0700);
        g_orig_calls = 0;
        check("directory marker rejected",
              [dt should_hactivate] == YES && g_orig_calls == 1);
        rmdir(L8ACT_MARKER_PATH);

        create_marker(L8ACT_MARKER_PATH ".target", 0600);
        symlink(L8ACT_MARKER_PATH ".target", L8ACT_MARKER_PATH);
        g_orig_calls = 0;
        check("symlink marker rejected by lstat",
              [dt should_hactivate] == YES && g_orig_calls == 1);
        unlink(L8ACT_MARKER_PATH);
        unlink(L8ACT_MARKER_PATH ".target");

        /* 3. Non-target process -> stock pass-through. */
        create_marker(L8ACT_MARKER_PATH, 0600);
        l8act_test_progname = "SpringBoard";
        g_orig_calls = 0;
        check("non-target SpringBoard: forwards original YES",
              [dt should_hactivate] == YES && g_orig_calls == 1);

        l8act_test_progname = NULL;
        g_orig_calls = 0;
        check("NULL progname: forwards original YES",
              [dt should_hactivate] == YES && g_orig_calls == 1);

        /* 4. Target process + valid marker -> returns NO without calling original. */
        l8act_test_progname = "mobileactivationd";
        g_orig_calls = 0;
        check("mobileactivationd + valid marker: returns NO",
              [dt should_hactivate] == NO && g_orig_calls == 0);

        /* 5. Marker removed -> immediately reverts to original. */
        unlink(L8ACT_MARKER_PATH);
        g_orig_calls = 0;
        check("marker deleted: immediate revert to original YES",
              [dt should_hactivate] == YES && g_orig_calls == 1);

        [dt release];
    }

    if (g_failures != 0) {
        printf("\nFAIL: %d l8act host test(s) failed\n", g_failures);
        return 1;
    }
    printf("\nPASS: all l8act host tests passed\n");
    return 0;
}
EOF

xcrun clang -arch "$(uname -m)" \
    -fno-objc-arc -Wall -Wextra -Werror \
    -I"$BASE" \
    -DLITER8_ACT_TEST \
    -DL8ACT_MARKER_PATH="\"$MARKER\"" \
    -framework Foundation \
    "$TEST_SRC" -o "$TEST_BIN"

"$TEST_BIN"
