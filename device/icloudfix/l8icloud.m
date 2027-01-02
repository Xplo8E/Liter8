/*
 * l8icloud.dylib — akd/accountsd GrandSlam akpu -> cku keychain interposer.
 *
 * On tethered DFU-booted devices where the SEP passcode seed is locked or no
 * passcode is set, akd -> accountsd fails to persist GrandSlam tokens during
 * Apple ID / iCloud sign-in: requests carrying kSecAttrAccessControl or
 * kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly (akpu, class 12) fail with
 * -25293 (errSecAuthFailed) in securityd, causing PersistGrandslamTokens to
 * abort with global sign-out (Code=13).
 *
 * This interposer uses dyld __DATA,__interpose on SecItemAdd and
 * SecItemUpdate (no MSHookFunction, no -Wl,-undefined,dynamic_lookup) and
 * enforces a strict 3-layer gate:
 *
 *   1. Target process: getprogname() must be "akd" or "accountsd".
 *   2. Enable marker: <jbroot>/.liter8-icloud (resolved via
 *      l8_jbroot_from_dso(), fallback /private/var/jb/.liter8-icloud) or
 *      /usr/lib/.liter8-icloud must exist as a regular file via lstat, owned
 *      by uid 0 (or geteuid() in host tests), with no group/other write bits ((st_mode & (S_IWGRP | S_IWOTH)) == 0).
 *      Checked on every gated call so deleting the marker restores 100%
 *      stock behavior immediately without restart.
 *   3. Narrow rewrite predicate: only allocates a temporary mutable copy when
 *      attributes (SecItemAdd) or attributesToUpdate (SecItemUpdate)
 *      contains kSecAttrAccessControl OR has kSecAttrAccessible equal to
 *      kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly. When matched, removes
 *      kSecAttrAccessControl, sets kSecAttrAccessible to
 *      kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly (cku), forwards the
 *      temporary copy to the real Security.framework call, and releases it.
 *      All other calls (NULL dict, non-dict, non-akpu accessibility, no
 *      access control) forward the original pointer untouched.
 *
 * Self-test support: compile with -DLITER8_ICLOUD_TEST and override
 * L8ICLOUD_MARKER_VARJB / L8ICLOUD_MARKER_USRLIB to exercise every gate and
 * rewrite path on macOS without dyld interposition.
 */

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <objc/runtime.h>
#include <os/log.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../common/l8_jbroot.h"

#ifndef DYLD_INTERPOSE
#define DYLD_INTERPOSE(_replacement, _replacee)                                      \
    __attribute__((used)) static struct {                                            \
        const void *replacement;                                                     \
        const void *replacee;                                                        \
    } _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = {      \
        (const void *)(unsigned long)&_replacement,                                  \
        (const void *)(unsigned long)&_replacee                                      \
    };
#endif

#define L8ICLOUD_DEFAULT_MARKER_PATH "/private/var/jb/.liter8-icloud"

#ifndef L8ICLOUD_MARKER_USRLIB
#define L8ICLOUD_MARKER_USRLIB "/usr/lib/.liter8-icloud"
#endif

#ifdef LITER8_ICLOUD_TEST
static const char *l8icloud_test_progname = NULL;
#define getprogname() l8icloud_test_progname

static OSStatus (*l8icloud_test_SecItemAdd)(CFDictionaryRef attributes,
                                            CFTypeRef *result) = NULL;
static OSStatus (*l8icloud_test_SecItemUpdate)(
    CFDictionaryRef query, CFDictionaryRef attributesToUpdate) = NULL;

static OSStatus l8icloud_forward_SecItemAdd(CFDictionaryRef attributes,
                                            CFTypeRef *result)
{
    if (l8icloud_test_SecItemAdd != NULL) {
        return l8icloud_test_SecItemAdd(attributes, result);
    }
    return SecItemAdd(attributes, result);
}

static OSStatus l8icloud_forward_SecItemUpdate(
    CFDictionaryRef query, CFDictionaryRef attributesToUpdate)
{
    if (l8icloud_test_SecItemUpdate != NULL) {
        return l8icloud_test_SecItemUpdate(query, attributesToUpdate);
    }
    return SecItemUpdate(query, attributesToUpdate);
}
#else
static inline OSStatus l8icloud_forward_SecItemAdd(
    CFDictionaryRef attributes, CFTypeRef *result)
{
    return SecItemAdd(attributes, result);
}

static inline OSStatus l8icloud_forward_SecItemUpdate(
    CFDictionaryRef query, CFDictionaryRef attributesToUpdate)
{
    return SecItemUpdate(query, attributesToUpdate);
}
#endif

/* ------------------------------------------------------------------ */
/* Gates                                                               */
/* ------------------------------------------------------------------ */

static bool l8icloud_is_target_process(void)
{
    const char *prog = getprogname();
    if (prog == NULL) {
        return false;
    }
    return strcmp(prog, "akd") == 0 || strcmp(prog, "accountsd") == 0;
}

static bool l8icloud_marker_ok(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) {
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        return false;
    }
#ifdef LITER8_ICLOUD_TEST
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

#ifdef L8ICLOUD_MARKER_VARJB
static const char *l8icloud_marker_jb_path(void)
{
    return L8ICLOUD_MARKER_VARJB;
}
#else
static char g_l8icloud_marker_jb[L8_JBROOT_SCRATCH_MAX];
static pthread_once_t g_l8icloud_marker_once = PTHREAD_ONCE_INIT;

static void l8icloud_init_marker_jb(void)
{
    char jbroot[L8_JBROOT_SCRATCH_MAX];
    if (l8_jbroot_from_dso((const void *)&l8icloud_init_marker_jb, jbroot,
                           sizeof(jbroot), NULL) != 0 ||
        l8_jbroot_join(g_l8icloud_marker_jb, sizeof(g_l8icloud_marker_jb),
                       jbroot, ".liter8-icloud") != 0) {
        snprintf(g_l8icloud_marker_jb, sizeof(g_l8icloud_marker_jb), "%s",
                 L8ICLOUD_DEFAULT_MARKER_PATH);
    }
}

static const char *l8icloud_marker_jb_path(void)
{
    pthread_once(&g_l8icloud_marker_once, l8icloud_init_marker_jb);
    return g_l8icloud_marker_jb;
}
#endif

static bool l8icloud_marker_enabled(void)
{
    return l8icloud_marker_ok(l8icloud_marker_jb_path()) ||
           l8icloud_marker_ok(L8ICLOUD_MARKER_USRLIB);
}

static bool l8icloud_needs_rewrite(CFDictionaryRef dict)
{
    if (dict == NULL || CFGetTypeID(dict) != CFDictionaryGetTypeID()) {
        return false;
    }
    if (CFDictionaryContainsKey(dict, kSecAttrAccessControl)) {
        return true;
    }
    CFTypeRef accessible = CFDictionaryGetValue(dict, kSecAttrAccessible);
    return accessible != NULL &&
           CFEqual(accessible, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly);
}

static CFMutableDictionaryRef l8icloud_copy_rewritten_attributes(
    CFDictionaryRef dict)
{
    if (!l8icloud_needs_rewrite(dict)) {
        return NULL;
    }
    CFMutableDictionaryRef copy =
        CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, dict);
    if (copy == NULL) {
        return NULL;
    }
    CFDictionaryRemoveValue(copy, kSecAttrAccessControl);
    CFDictionarySetValue(copy, kSecAttrAccessible,
                         kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
    return copy;
}

/* ------------------------------------------------------------------ */
/* Interposers                                                         */
/* ------------------------------------------------------------------ */

static OSStatus l8_SecItemAdd(CFDictionaryRef attributes, CFTypeRef *result)
{
    if (!l8icloud_is_target_process() || !l8icloud_marker_enabled()) {
        return l8icloud_forward_SecItemAdd(attributes, result);
    }

    CFMutableDictionaryRef rewritten =
        l8icloud_copy_rewritten_attributes(attributes);
    if (rewritten == NULL) {
        return l8icloud_forward_SecItemAdd(attributes, result);
    }

    const char *prog = getprogname();
    os_log(OS_LOG_DEFAULT,
           "l8icloud: SecItemAdd akpu/access-control -> cku in %{public}s (pid %d)",
           prog != NULL ? prog : "(unknown)", getpid());
    OSStatus status = l8icloud_forward_SecItemAdd(rewritten, result);
    CFRelease(rewritten);
    return status;
}

static OSStatus l8_SecItemUpdate(CFDictionaryRef query,
                                 CFDictionaryRef attributesToUpdate)
{
    if (!l8icloud_is_target_process() || !l8icloud_marker_enabled()) {
        return l8icloud_forward_SecItemUpdate(query, attributesToUpdate);
    }

    CFMutableDictionaryRef rewritten =
        l8icloud_copy_rewritten_attributes(attributesToUpdate);
    if (rewritten == NULL) {
        return l8icloud_forward_SecItemUpdate(query, attributesToUpdate);
    }

    const char *prog = getprogname();
    os_log(OS_LOG_DEFAULT,
           "l8icloud: SecItemUpdate akpu/access-control -> cku in %{public}s (pid %d)",
           prog != NULL ? prog : "(unknown)", getpid());
    OSStatus status = l8icloud_forward_SecItemUpdate(query, rewritten);
    CFRelease(rewritten);
    return status;
}

typedef void (*acd_set_item_fn)(id, SEL, id, id, id, id, id, BOOL, BOOL, id, id *);
static acd_set_item_fn g_orig_acd_set_item = NULL;

static void l8_acd_set_item(id self, SEL _cmd, id item, id serviceName,
                            id username, id accessGroup, id accessibility,
                            BOOL syncable, BOOL requiresTouchID, id options,
                            id *error)
{
    if (l8icloud_is_target_process() && l8icloud_marker_enabled()) {
        BOOL changed = NO;
        if (requiresTouchID) {
            requiresTouchID = NO;
            changed = YES;
        }
        if (accessibility != nil &&
            CFEqual((__bridge CFTypeRef)accessibility,
                    kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly)) {
            accessibility = (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
            changed = YES;
        }
        if (changed) {
            os_log(OS_LOG_DEFAULT,
                   "l8icloud: ACDKeychainManager downgraded requiresTouchID/akpu -> cku (pid %d)",
                   getpid());
        }
    }
    if (g_orig_acd_set_item != NULL) {
        g_orig_acd_set_item(self, _cmd, item, serviceName, username,
                            accessGroup, accessibility, syncable,
                            requiresTouchID, options, error);
    }
}

static bool l8icloud_is_obj_type(const char *t)
{
    return t != NULL && t[0] == '@' && t[1] != '?';
}

static bool l8icloud_is_bool_type(const char *t)
{
    return t != NULL && (t[0] == 'B' || t[0] == 'c') && t[1] == '\0';
}

static bool l8icloud_acd_method_matches(Method m)
{
    if (m == NULL || method_getNumberOfArguments(m) != 11) {
        return false;
    }
    char ret[16] = {0};
    method_getReturnType(m, ret, sizeof(ret));
    if (ret[0] != 'v' || ret[1] != '\0') {
        return false;
    }
    char arg[32] = {0};
    method_getArgumentType(m, 0, arg, sizeof(arg));
    if (!l8icloud_is_obj_type(arg)) {
        return false;
    }
    memset(arg, 0, sizeof(arg));
    method_getArgumentType(m, 1, arg, sizeof(arg));
    if (arg[0] != ':' || arg[1] != '\0') {
        return false;
    }
    static const unsigned kObjArgs[] = {2, 3, 4, 5, 6, 9};
    for (size_t i = 0; i < sizeof(kObjArgs) / sizeof(kObjArgs[0]); i++) {
        memset(arg, 0, sizeof(arg));
        method_getArgumentType(m, kObjArgs[i], arg, sizeof(arg));
        if (!l8icloud_is_obj_type(arg)) {
            return false;
        }
    }
    static const unsigned kBoolArgs[] = {7, 8};
    for (size_t i = 0; i < sizeof(kBoolArgs) / sizeof(kBoolArgs[0]); i++) {
        memset(arg, 0, sizeof(arg));
        method_getArgumentType(m, kBoolArgs[i], arg, sizeof(arg));
        if (!l8icloud_is_bool_type(arg)) {
            return false;
        }
    }
    memset(arg, 0, sizeof(arg));
    method_getArgumentType(m, 10, arg, sizeof(arg));
    return arg[0] == '^' && arg[1] == '@' && arg[2] != '?';
}

static BOOL l8icloud_install_acd_swizzle_for_class(Class cls)
{
    if (cls == Nil) {
        return NO;
    }
    SEL sel = sel_registerName(
        "_setItem:forServiceName:username:accessGroup:accessibility:syncable:requiresTouchID:options:error:");
    Method m = class_getClassMethod(cls, sel);
    if (!l8icloud_acd_method_matches(m)) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8icloud: +[ACDKeychainManager _setItem:...] missing or unexpected signature (pid %d)",
                     getpid());
        return NO;
    }
    IMP cur = method_getImplementation(m);
    if (cur == (IMP)l8_acd_set_item) {
        return YES;
    }
    g_orig_acd_set_item = (acd_set_item_fn)cur;
    method_setImplementation(m, (IMP)l8_acd_set_item);
    os_log(OS_LOG_DEFAULT,
           "l8icloud: swizzled +[ACDKeychainManager _setItem:...] (pid %d)",
           getpid());
    return YES;
}

static BOOL l8icloud_install_acd_swizzle(void)
{
    return l8icloud_install_acd_swizzle_for_class(
        objc_getClass("ACDKeychainManager"));
}

#ifndef LITER8_ICLOUD_TEST
__attribute__((constructor))
static void l8icloud_loaded(void)
{
    if (!l8icloud_is_target_process()) {
        return;
    }
    const char *prog = getprogname();
    (void)l8icloud_install_acd_swizzle();
    os_log(OS_LOG_DEFAULT,
           "l8icloud: GrandSlam akpu->cku shim loaded in %{public}s (%{public}s, pid %d)",
           prog != NULL ? prog : "(unknown)",
           l8icloud_marker_enabled() ? "enabled" : "marker absent, dormant",
           getpid());
}

DYLD_INTERPOSE(l8_SecItemAdd, SecItemAdd)
DYLD_INTERPOSE(l8_SecItemUpdate, SecItemUpdate)
#endif
