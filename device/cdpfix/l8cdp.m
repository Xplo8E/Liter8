/*
 * l8cdp.dylib — client-side CDPContext / AASignInFlowController lock-assertion
 * opt-out for tethered --with-sep iOS 18 boots without a device keybag slot 0.
 *
 * On --with-sep boots with /chosen/ephemeral-storage=1, keybag slot 0 is
 * unloaded, so cdpd's MKBDeviceLockAssertion call fails with EINVAL (POSIX 22)
 * and CDPDStateMachine aborts SignInValidateCDP with CDPStateError -5300.
 * cdpd runs under Protobox, which denies sandbox_extension_consume, so it
 * cannot dlopen Data-volume tweaks; however, CDPContext natively carries an
 * NSSecureCoding-serialized `_ignoreLockAssertErrors` flag that cdpd honors.
 *
 * Because -[CDPContext copyWithZone:] does not copy `__ignoreLockAssertErrors`
 * (measured on iOS 18.7.12 / 22H390), hooking only AASignInFlowController is
 * insufficient. This tweak therefore hooks:
 *   - -[CDPContext _ignoreLockAssertErrors]
 *   - -[CDPContext encodeWithCoder:]  (sets _ignoreLockAssertErrors=YES right
 *     before XPC encoding when active)
 *   - -[AASignInFlowController ignoreLockAssertErrors]
 *
 * Safety & pass-through invariants:
 *   1. Process-scoped to Preferences, Setup, akd, accountsd (both in
 *      l8cdp.plist and via getprogname()).
 *   2. Gated on every call by a root-owned, non-group/world-writable regular
 *      file at <jbroot>/.liter8-icloud (resolved via l8_jbroot_from_dso(),
 *      fallback /private/var/jb/.liter8-icloud) or /usr/lib/.liter8-icloud
 *      (checked via lstat). Removing the marker immediately restores 100%
 *      stock behavior without restart.
 *   3. Compiled with -fno-objc-arc so the objc_addLoadImageFunc callback is
 *      pure C and never invokes objc_retain/objc_release while libobjc holds
 *      its runtime lock (avoiding recursive os_unfair_lock abort on lazy
 *      dlopen of CoreCDP.framework / AppleAccount.framework in Preferences).
 *   4. Never links CoreCDP or AppleAccount; validates method arity and type
 *      encodings before swizzling and is idempotent across repeated calls.
 */

#import <Foundation/Foundation.h>
#import <mach-o/loader.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <dispatch/dispatch.h>
#include <os/log.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../common/l8_jbroot.h"

#ifndef LITER8_CDP_TEST
extern void objc_addLoadImageFunc(void (*func)(const struct mach_header *header));
#endif

#define L8CDP_DEFAULT_MARKER_PATH "/private/var/jb/.liter8-icloud"

#ifndef L8CDP_MARKER_USRLIB
#define L8CDP_MARKER_USRLIB "/usr/lib/.liter8-icloud"
#endif

#ifdef LITER8_CDP_TEST
static const char *l8cdp_test_progname = NULL;
#define getprogname() l8cdp_test_progname
/* Lets the host test make one class appear only in a later image, which is the
 * situation the deferred install has to survive. */
static const char *l8cdp_test_absent_class = NULL;
static Class l8cdp_test_lookup(const char *name)
{
    if (l8cdp_test_absent_class != NULL &&
        strcmp(name, l8cdp_test_absent_class) == 0) {
        return Nil;
    }
    return objc_lookUpClass(name);
}
#define objc_lookUpClass(name) l8cdp_test_lookup(name)
#endif

static atomic_bool g_hooked_cdp;
static atomic_bool g_hooked_aa;
/* Set only when both targets are hooked, so a partial install stays visible. */
static atomic_bool g_all_hooked;
/* One outstanding objc_addLoadImageFunc registration at most: a registration
 * replays every already-loaded matching image, so re-registering on each
 * deferred install would multiply the pending blocks. Cleared by the callback
 * before it dispatches, so the next incomplete install re-arms once. */
static atomic_bool g_image_callback_armed;
static dispatch_queue_t g_install_queue = NULL;

static BOOL (*g_orig_cdp_ignore_lock)(id, SEL) = NULL;
static void (*g_orig_cdp_encode)(id, SEL, id) = NULL;
static BOOL (*g_orig_aa_ignore_lock)(id, SEL) = NULL;

static bool l8cdp_is_target_process(void)
{
    const char *prog = getprogname();
    if (prog == NULL) {
        return false;
    }
    return strcmp(prog, "Preferences") == 0 ||
           strcmp(prog, "Setup") == 0 ||
           strcmp(prog, "akd") == 0 ||
           strcmp(prog, "accountsd") == 0;
}

static bool l8cdp_marker_ok(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) {
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        return false;
    }
#ifdef LITER8_CDP_TEST
    if (st.st_uid != 0 && st.st_uid != geteuid()) {
        return false;
    }
#else
    if (st.st_uid != 0) {
        return false;
    }
#endif
    return (st.st_mode & (S_IWGRP | S_IWOTH)) == 0;
}

static const char *l8cdp_marker_jb_path(void)
{
#ifdef L8CDP_MARKER_VARJB
    return L8CDP_MARKER_VARJB;
#else
    static char s_marker[L8_JBROOT_SCRATCH_MAX];
    static dispatch_once_t s_once;
    dispatch_once(&s_once, ^{
        char jbroot[L8_JBROOT_SCRATCH_MAX];
        if (l8_jbroot_from_dso((const void *)&l8cdp_marker_jb_path, jbroot,
                               sizeof(jbroot), NULL) != 0 ||
            l8_jbroot_join(s_marker, sizeof(s_marker), jbroot,
                           ".liter8-icloud") != 0) {
            snprintf(s_marker, sizeof(s_marker), "%s",
                     L8CDP_DEFAULT_MARKER_PATH);
        }
    });
    return s_marker;
#endif
}

static bool l8cdp_marker_enabled(void)
{
    return l8cdp_marker_ok(l8cdp_marker_jb_path()) ||
           l8cdp_marker_ok(L8CDP_MARKER_USRLIB);
}

static bool l8cdp_is_bool_getter(Method m)
{
    if (m == NULL || method_getNumberOfArguments(m) != 2) {
        return false;
    }
    char ret[16] = {0};
    method_getReturnType(m, ret, sizeof(ret));
    return ret[0] == 'B' || ret[0] == 'c';
}

static bool l8cdp_is_encode_with_coder(Method m)
{
    if (m == NULL || method_getNumberOfArguments(m) != 3) {
        return false;
    }
    char ret[16] = {0};
    char arg[16] = {0};
    method_getReturnType(m, ret, sizeof(ret));
    method_getArgumentType(m, 2, arg, sizeof(arg));
    return ret[0] == 'v' && arg[0] == '@';
}

static BOOL l8_cdp_ignoreLockAssertErrors(id self, SEL _cmd)
{
    if (l8cdp_is_target_process() && l8cdp_marker_enabled()) {
        return YES;
    }
    return g_orig_cdp_ignore_lock != NULL
               ? g_orig_cdp_ignore_lock(self, _cmd)
               : NO;
}

static void l8_cdp_encodeWithCoder(id self, SEL _cmd, id coder)
{
    if (l8cdp_is_target_process() && l8cdp_marker_enabled()) {
        SEL setSel = sel_registerName("set_ignoreLockAssertErrors:");
        if ([self respondsToSelector:setSel]) {
            ((void (*)(id, SEL, BOOL))objc_msgSend)(self, setSel, YES);
        }
    }
    if (g_orig_cdp_encode != NULL) {
        g_orig_cdp_encode(self, _cmd, coder);
    }
}

static BOOL l8_aa_ignoreLockAssertErrors(id self, SEL _cmd)
{
    if (l8cdp_is_target_process() && l8cdp_marker_enabled()) {
        return YES;
    }
    return g_orig_aa_ignore_lock != NULL
               ? g_orig_aa_ignore_lock(self, _cmd)
               : NO;
}

static void l8cdp_install_if_ready(void)
{
    if (!atomic_load(&g_hooked_cdp)) {
        Class cls = objc_lookUpClass("CDPContext");
        if (cls != Nil) {
            bool expected = false;
            if (atomic_compare_exchange_strong(&g_hooked_cdp, &expected, true)) {
                int mask = 0;
                Method m1 = class_getInstanceMethod(
                    cls, sel_registerName("_ignoreLockAssertErrors"));
                if (l8cdp_is_bool_getter(m1)) {
                    IMP orig = method_getImplementation(m1);
                    if (orig != (IMP)l8_cdp_ignoreLockAssertErrors) {
                        g_orig_cdp_ignore_lock = (BOOL (*)(id, SEL))orig;
                        method_setImplementation(
                            m1, (IMP)l8_cdp_ignoreLockAssertErrors);
                        mask |= 1;
                    }
                }
                Method m2 = class_getInstanceMethod(
                    cls, sel_registerName("encodeWithCoder:"));
                if (l8cdp_is_encode_with_coder(m2)) {
                    IMP orig = method_getImplementation(m2);
                    if (orig != (IMP)l8_cdp_encodeWithCoder) {
                        g_orig_cdp_encode = (void (*)(id, SEL, id))orig;
                        method_setImplementation(m2, (IMP)l8_cdp_encodeWithCoder);
                        mask |= 2;
                    }
                }
                os_log(OS_LOG_DEFAULT,
                       "l8cdp: hooked CDPContext (mask=0x%x) in %{public}s pid=%d marker=%d",
                       mask, getprogname() ? getprogname() : "?", getpid(),
                       l8cdp_marker_enabled() ? 1 : 0);
            }
        }
    }

    if (!atomic_load(&g_hooked_aa)) {
        Class cls = objc_lookUpClass("AASignInFlowController");
        if (cls != Nil) {
            bool expected = false;
            if (atomic_compare_exchange_strong(&g_hooked_aa, &expected, true)) {
                int mask = 0;
                Method m = class_getInstanceMethod(
                    cls, sel_registerName("ignoreLockAssertErrors"));
                if (l8cdp_is_bool_getter(m)) {
                    IMP orig = method_getImplementation(m);
                    if (orig != (IMP)l8_aa_ignoreLockAssertErrors) {
                        g_orig_aa_ignore_lock = (BOOL (*)(id, SEL))orig;
                        method_setImplementation(
                            m, (IMP)l8_aa_ignoreLockAssertErrors);
                        mask |= 1;
                    }
                }
                os_log(OS_LOG_DEFAULT,
                       "l8cdp: hooked AASignInFlowController (mask=0x%x) in %{public}s pid=%d marker=%d",
                       mask, getprogname() ? getprogname() : "?", getpid(),
                       l8cdp_marker_enabled() ? 1 : 0);
            }
        }
    }

    if (atomic_load(&g_hooked_cdp) && atomic_load(&g_hooked_aa)) {
        atomic_store(&g_all_hooked, true);
    }
}

static bool is_target_image(const struct mach_header *header)
{
    if (header == NULL || header->magic != MH_MAGIC_64) {
        return false;
    }
    const struct load_command *cmd =
        (const struct load_command *)((const char *)header +
                                      sizeof(struct mach_header_64));
    for (uint32_t i = 0; i < header->ncmds; i++) {
        if (cmd->cmd == LC_ID_DYLIB) {
            const struct dylib_command *dl = (const struct dylib_command *)cmd;
            const char *name = (const char *)cmd + dl->dylib.name.offset;
            return strstr(name, "/CoreCDP.framework/") != NULL ||
                   strstr(name, "/AppleAccount.framework/") != NULL;
        }
        cmd = (const struct load_command *)((const char *)cmd + cmd->cmdsize);
    }
    return false;
}

static void deferred_install(void *ctx);

/* Pure C, compiled with -fno-objc-arc: never calls into libobjc while the
 * runtime lock is held during map_images_nolock. */
static void on_image_loaded(const struct mach_header *header)
{
    atomic_store(&g_image_callback_armed, false);
    if (!is_target_image(header)) {
        return;
    }
    if (atomic_load(&g_all_hooked)) {
        return;
    }
    if (g_install_queue != NULL) {
        dispatch_async_f(g_install_queue, NULL, deferred_install);
    }
}

/**
 * Re-arms the image callback while any hook target is still missing.
 *
 * Without this a first attempt that hooked one class and missed the other went
 * quiet: the missing class arriving in a later image re-entered a callback that
 * had already spent its one chance. Arming happens here and not in
 * on_image_loaded, which runs under libobjc's runtime lock. A redundant
 * registration costs one atomic load per image, so it needs no deduplication.
 */
static void l8cdp_rearm_if_incomplete(void)
{
    if (atomic_load(&g_all_hooked)) {
        return;
    }
    bool expected = false;
    if (!atomic_compare_exchange_strong(&g_image_callback_armed, &expected, true)) {
        return;
    }
    objc_addLoadImageFunc(on_image_loaded);
}

static void deferred_install(void *ctx)
{
    (void)ctx;
    @autoreleasepool {
        l8cdp_install_if_ready();
        l8cdp_rearm_if_incomplete();
    }
}

#ifndef LITER8_CDP_TEST
__attribute__((constructor))
static void l8cdp_init(void)
{
    if (!l8cdp_is_target_process()) {
        return;
    }
    @autoreleasepool {
        g_install_queue = dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0);
        l8cdp_install_if_ready();
        l8cdp_rearm_if_incomplete();
        os_log(OS_LOG_DEFAULT,
               "l8cdp: init in %{public}s pid=%d cdp=%d aa=%d marker=%d",
               getprogname() ? getprogname() : "?", getpid(),
               atomic_load(&g_hooked_cdp) ? 1 : 0,
               atomic_load(&g_hooked_aa) ? 1 : 0,
               l8cdp_marker_enabled() ? 1 : 0);
    }
}
#endif
