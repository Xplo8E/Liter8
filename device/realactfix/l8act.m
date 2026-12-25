/*
 * l8act.dylib — opt-in real Apple activation (albert.apple.com) override for
 * mobileactivationd on tethered --with-sep boots.
 *
 * Provisioning patches mobileactivationd so SEP-less boots hactivate locally.
 * On --with-sep boots where live hardware SEPOS and stock ctkd (with l8ctkd)
 * provide genuine hardware SIK attestation, setting the root-owned opt-in
 * marker /private/var/jb/.liter8-real-activate makes -[DeviceType should_hactivate]
 * return NO so mobileactivationd completes real Apple activation over Wi-Fi,
 * issuing a genuine activation_record.plist, FairPlay IC-Info.sisv (required
 * for AAAbsintheSigner / iCloud sign-in), and APNs DeviceCertificate.
 *
 * Safety & pass-through invariants:
 *   1. Process-scoped strictly to "mobileactivationd" (both l8act.plist and
 *      getprogname()).
 *   2. Gated on every call by a root-owned, non-group/world-writable regular
 *      file at <jbroot>/.liter8-real-activate (resolved via l8_jbroot_from_dso(),
 *      fallback /private/var/jb/.liter8-real-activate, checked via lstat).
 *      When the marker is absent or removed, every call forwards untouched to
 *      the original should_hactivate implementation.
 *   3. Validates method arity and return type encoding before swizzling and is
 *      idempotent across repeated calls.
 */

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <dispatch/dispatch.h>
#include <os/log.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../common/l8_jbroot.h"

#define L8ACT_DEFAULT_MARKER_PATH "/private/var/jb/.liter8-real-activate"

#ifdef LITER8_ACT_TEST
static const char *l8act_test_progname = NULL;
#define getprogname() l8act_test_progname
#endif

static BOOL (*g_orig_should_hactivate)(id, SEL) = NULL;

static bool l8act_is_target_process(void)
{
    const char *prog = getprogname();
    return prog != NULL && strcmp(prog, "mobileactivationd") == 0;
}

static const char *l8act_marker_path(void)
{
#ifdef L8ACT_MARKER_PATH
    return L8ACT_MARKER_PATH;
#else
    static char s_marker[L8_JBROOT_SCRATCH_MAX];
    static dispatch_once_t s_once;
    dispatch_once(&s_once, ^{
        char jbroot[L8_JBROOT_SCRATCH_MAX];
        if (l8_jbroot_from_dso((const void *)&l8act_marker_path, jbroot,
                               sizeof(jbroot), NULL) != 0 ||
            l8_jbroot_join(s_marker, sizeof(s_marker), jbroot,
                           ".liter8-real-activate") != 0) {
            snprintf(s_marker, sizeof(s_marker), "%s",
                     L8ACT_DEFAULT_MARKER_PATH);
        }
    });
    return s_marker;
#endif
}

static bool l8act_marker_enabled(void)
{
    struct stat st;
    if (lstat(l8act_marker_path(), &st) != 0) {
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        return false;
    }
#ifdef LITER8_ACT_TEST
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

static BOOL l8_should_hactivate(id self, SEL _cmd)
{
    if (l8act_is_target_process() && l8act_marker_enabled()) {
        return NO;
    }
    if (g_orig_should_hactivate != NULL) {
        return g_orig_should_hactivate(self, _cmd);
    }
    return NO;
}

static bool l8act_method_matches(Method m)
{
    if (m == NULL || method_getNumberOfArguments(m) != 2) {
        return false;
    }
    char ret[16] = {0};
    method_getReturnType(m, ret, sizeof(ret));
    return ret[0] == 'B' || ret[0] == 'c';
}

static bool l8act_install_swizzle(void)
{
    Class cls = objc_lookUpClass("DeviceType");
    if (cls == Nil) {
        return false;
    }
    Method m = class_getInstanceMethod(cls, sel_registerName("should_hactivate"));
    if (!l8act_method_matches(m)) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8act: DeviceType should_hactivate missing or unexpected signature");
        return false;
    }
    IMP cur = method_getImplementation(m);
    if (cur == (IMP)l8_should_hactivate) {
        return true;
    }
    g_orig_should_hactivate = (BOOL (*)(id, SEL))cur;
    method_setImplementation(m, (IMP)l8_should_hactivate);
    return true;
}

#ifndef LITER8_ACT_TEST
__attribute__((constructor))
static void l8act_init(void)
{
    if (!l8act_is_target_process()) {
        return;
    }
    @autoreleasepool {
        bool hooked = l8act_install_swizzle();
        os_log(OS_LOG_DEFAULT,
               "l8act: hooked=%d in mobileactivationd (pid=%d, marker=%d)",
               hooked ? 1 : 0, getpid(), l8act_marker_enabled() ? 1 : 0);
    }
}
#endif
