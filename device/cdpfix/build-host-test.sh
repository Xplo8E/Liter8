#!/bin/sh
# Host self-test for l8cdp.dylib: verifies target process gating, marker
# lstat/permission checks, CDPContext getter + copy + NSSecureCoding wire
# serialization, AASignInFlowController getter, immediate revert on marker
# removal, and idempotent double-install.
#
# Compile and execution exit codes are never masked by pipelines.
set -eu

BASE="$(cd "$(dirname "$0")" && pwd)"
SANDBOX=$(mktemp -d "${TMPDIR:-/tmp}/l8cdp-test.XXXXXX")
trap 'rm -rf "$SANDBOX"' EXIT

TEST_SRC="$SANDBOX/host_test_main.m"
TEST_BIN="$SANDBOX/l8cdp-host-test"
VARJB_MARKER="$SANDBOX/varjb-marker"
USRLIB_MARKER="$SANDBOX/usrlib-marker"

cat > "$TEST_SRC" <<'EOF'
#import <Foundation/Foundation.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>


/* Stands in for objc_addLoadImageFunc so the test can count re-arms. Must be
 * defined before l8cdp.m is included, or the tweak compiles against the real
 * symbol and the counter never runs. */
struct mach_header;
static int g_rearm_count = 0;
static void test_add_load_image_func(void (*func)(const struct mach_header *header))
{
    (void)func;
    g_rearm_count++;
}
#define objc_addLoadImageFunc test_add_load_image_func

#include "l8cdp.m"
#undef objc_addLoadImageFunc

static int g_failures = 0;

static void check(const char *name, bool cond)
{
    printf("%-66s %s\n", name, cond ? "ok" : "FAIL");
    if (!cond) {
        g_failures++;
    }
}

static void create_marker(const char *path, mode_t mode)
{
    FILE *fp = fopen(path, "w");
    if (fp == NULL) {
        perror("fopen marker");
        exit(1);
    }
    fclose(fp);
    if (chmod(path, mode) != 0) {
        perror("chmod marker");
        exit(1);
    }
}

static void clear_markers(void)
{
    unlink(L8CDP_MARKER_VARJB);
    unlink(L8CDP_MARKER_USRLIB);
    rmdir(L8CDP_MARKER_VARJB);
    rmdir(L8CDP_MARKER_USRLIB);
}

/* Synthetic CDPContext matching iOS 18 behavior: copyWithZone: deliberately
 * drops __ignoreLockAssertErrors, while encodeWithCoder: serializes the raw
 * ivar directly. */
@interface CDPContext : NSObject <NSSecureCoding, NSCopying> {
@public
    BOOL __ignoreLockAssertErrors;
}
- (BOOL)_ignoreLockAssertErrors;
- (void)set_ignoreLockAssertErrors:(BOOL)value;
@end

@implementation CDPContext
+ (BOOL)supportsSecureCoding { return YES; }
- (BOOL)_ignoreLockAssertErrors { return __ignoreLockAssertErrors; }
- (void)set_ignoreLockAssertErrors:(BOOL)value { __ignoreLockAssertErrors = value; }
- (id)copyWithZone:(NSZone *)zone
{
    CDPContext *copy = [[[self class] allocWithZone:zone] init];
    copy->__ignoreLockAssertErrors = NO;
    return copy;
}
- (void)encodeWithCoder:(NSCoder *)coder
{
    [coder encodeBool:__ignoreLockAssertErrors forKey:@"_ignoreLockAssertErrors"];
}
- (instancetype)initWithCoder:(NSCoder *)coder
{
    self = [super init];
    if (self) {
        __ignoreLockAssertErrors = [coder decodeBoolForKey:@"_ignoreLockAssertErrors"];
    }
    return self;
}
@end

@interface AASignInFlowController : NSObject {
@public
    BOOL _ignoreLockAssertErrors;
}
- (BOOL)ignoreLockAssertErrors;
@end

@implementation AASignInFlowController
- (BOOL)ignoreLockAssertErrors { return _ignoreLockAssertErrors; }
@end

int main(void)
{
    @autoreleasepool {
        l8cdp_test_progname = "Preferences";
        clear_markers();

        l8cdp_install_if_ready();
        check("install hooks both CDPContext and AASignInFlowController",
              atomic_load(&g_hooked_cdp) && atomic_load(&g_hooked_aa) &&
              g_orig_cdp_ignore_lock != NULL && g_orig_cdp_encode != NULL &&
              g_orig_aa_ignore_lock != NULL);

        /* Double-install must be idempotent and never recurse. */
        l8cdp_install_if_ready();

        /* A deferred install that hooked only one target must re-arm: the
         * second class can arrive in an image loaded after the one that woke
         * the callback, and nothing else would retry it. AASignInFlowController
         * is made to look absent here, as it is when its framework has not
         * been dlopen'd yet. */
        atomic_store(&g_all_hooked, false);
        atomic_store(&g_hooked_aa, false);
        l8cdp_test_absent_class = "AASignInFlowController";
        g_rearm_count = 0;
        deferred_install(NULL);
        check("partial install re-arms the image callback",
              g_rearm_count == 1 && !atomic_load(&g_hooked_aa) &&
              !atomic_load(&g_all_hooked));

        /* The class finally appears in a later image. */
        l8cdp_test_absent_class = NULL;
        deferred_install(NULL);
        check("later image installs the missing hook and stops re-arming",
              atomic_load(&g_hooked_aa) && atomic_load(&g_all_hooked) &&
              g_rearm_count == 1);

        CDPContext *ctx = [[CDPContext alloc] init];
        AASignInFlowController *flow = [[AASignInFlowController alloc] init];

        /* 1. Marker absent -> stock pass-through. */
        check("marker absent: CDPContext _ignoreLockAssertErrors is NO",
              ![ctx _ignoreLockAssertErrors]);
        check("marker absent: AASignInFlowController ignoreLockAssertErrors is NO",
              ![flow ignoreLockAssertErrors]);
        NSError *err = nil;
        NSData *wireOff = [NSKeyedArchiver archivedDataWithRootObject:ctx
                                                requiringSecureCoding:YES
                                                                error:&err];
        CDPContext *decOff = [NSKeyedUnarchiver unarchivedObjectOfClass:[CDPContext class]
                                                               fromData:wireOff
                                                                  error:&err];
        check("marker absent: archived wire ivar remains NO",
              decOff != nil && !decOff->__ignoreLockAssertErrors);

        /* 2. Unsafe markers rejected -> stock pass-through. */
        create_marker(L8CDP_MARKER_VARJB, 0666);
        check("world-writable marker (0666) rejected",
              ![ctx _ignoreLockAssertErrors]);
        create_marker(L8CDP_MARKER_VARJB, 0620);
        check("group-writable marker (0620) rejected",
              ![ctx _ignoreLockAssertErrors]);
        create_marker(L8CDP_MARKER_VARJB, 0602);
        check("other-writable marker (0602) rejected",
              ![ctx _ignoreLockAssertErrors]);
        clear_markers();
        mkdir(L8CDP_MARKER_VARJB, 0700);
        check("directory marker rejected",
              ![ctx _ignoreLockAssertErrors]);
        rmdir(L8CDP_MARKER_VARJB);
        create_marker(L8CDP_MARKER_VARJB ".target", 0600);
        symlink(L8CDP_MARKER_VARJB ".target", L8CDP_MARKER_VARJB);
        check("symlink marker rejected by lstat",
              ![ctx _ignoreLockAssertErrors]);
        unlink(L8CDP_MARKER_VARJB);
        unlink(L8CDP_MARKER_VARJB ".target");

        /* 3. Non-target process -> stock pass-through even with valid marker. */
        create_marker(L8CDP_MARKER_VARJB, 0600);
        l8cdp_test_progname = "SpringBoard";
        check("non-target SpringBoard: CDPContext untouched",
              ![ctx _ignoreLockAssertErrors]);
        check("non-target SpringBoard: AASignInFlowController untouched",
              ![flow ignoreLockAssertErrors]);
        l8cdp_test_progname = NULL;
        check("NULL progname: CDPContext untouched",
              ![ctx _ignoreLockAssertErrors]);

        /* 4. Target processes + valid marker -> YES and XPC wire ivar YES after copy. */
        const char *targets[] = { "Preferences", "Setup", "akd", "accountsd" };
        for (size_t i = 0; i < 4; i++) {
            l8cdp_test_progname = targets[i];
            CDPContext *fresh = [[CDPContext alloc] init];
            CDPContext *copied = [fresh copy];
            check("target process: getter YES",
                  [copied _ignoreLockAssertErrors] && [flow ignoreLockAssertErrors]);
            NSData *wireOn = [NSKeyedArchiver archivedDataWithRootObject:copied
                                                   requiringSecureCoding:YES
                                                                   error:&err];
            /* Remove marker BEFORE decoding to verify the raw wire ivar itself is YES. */
            clear_markers();
            CDPContext *decOn = [NSKeyedUnarchiver unarchivedObjectOfClass:[CDPContext class]
                                                                  fromData:wireOn
                                                                     error:&err];
            check("target process: copied CDPContext encodes wire ivar YES",
                  decOn != nil && decOn->__ignoreLockAssertErrors == YES);
            create_marker(L8CDP_MARKER_VARJB, 0600);
            [copied release];
            [fresh release];
        }

        /* 5. /usr/lib fallback marker works when /var/jb marker absent. */
        clear_markers();
        create_marker(L8CDP_MARKER_USRLIB, 0644);
        l8cdp_test_progname = "Preferences";
        check("/usr/lib fallback marker enables hook",
              [ctx _ignoreLockAssertErrors] && [flow ignoreLockAssertErrors]);

        /* 6. Removing marker immediately reverts all hooks to stock behavior. */
        clear_markers();
        CDPContext *stockCtx = [[CDPContext alloc] init];
        check("marker deleted: immediate revert to stock NO",
              ![stockCtx _ignoreLockAssertErrors] && ![flow ignoreLockAssertErrors]);
        stockCtx->__ignoreLockAssertErrors = YES;
        check("marker deleted: stock YES value still forwarded",
              [stockCtx _ignoreLockAssertErrors]);
        [stockCtx release];

        [flow release];
        [ctx release];
    }

    if (g_failures != 0) {
        printf("\nFAIL: %d l8cdp host test(s) failed\n", g_failures);
        return 1;
    }
    printf("\nPASS: all l8cdp host tests passed\n");
    return 0;
}
EOF

xcrun clang -arch "$(uname -m)" \
    -fno-objc-arc -Wall -Wextra -Werror \
    -I"$BASE" \
    -DLITER8_CDP_TEST \
    -DL8CDP_MARKER_VARJB="\"$VARJB_MARKER\"" \
    -DL8CDP_MARKER_USRLIB="\"$USRLIB_MARKER\"" \
    -framework Foundation \
    "$TEST_SRC" -o "$TEST_BIN"

"$TEST_BIN"
