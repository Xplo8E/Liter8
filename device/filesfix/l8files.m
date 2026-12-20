/*
 * l8files.dylib - scoped UserManagement + FileProvider personal-persona
 * fallback for SEP-less / ephemeral-storage boots.
 *
 * When DeviceTree sets /chosen/ephemeral-storage=1, keybagd and usermanagerd
 * skip initializing a UserManagement Personal persona (UMUserPersonaType = 0),
 * leaving only System (99) and Default (199) entries in persona.kb:
 *   - fileproviderd fails persona lookup/domain registration
 *     (+[UMUserPersonaAttributes personaAttributesForPersonaType:0] -> nil).
 *   - LocalStorageFileProvider.appex traps (brk #0x1) when
 *     +[NSURL(FPAdditions) fp_personaSharedDirectory] returns nil.
 *   - MobileSafari downloads (Downloads.xpc) and Files.app cannot resolve or
 *     enumerate "On My iPhone" domains and stall/crash on tab switches.
 *
 * Scope and safety:
 *   - PPL/TXM-safe: pure Objective-C method_setImplementation ONLY (never
 *     MSHookFunction, never __DATA,__interpose, zero hardcoded offsets, and
 *     zero framework linkage beyond Foundation).
 *   - Process-scoped strictly to fileproviderd, LocalStorageFileProvider,
 *     Files, Downloads, com.apple.DocumentManagerCore.Downloads,
 *     com.apple.DocumentManagerCore.Rename, SaveToFiles,
 *     com.apple.DocumentManager.Service, and MobileSafari (both in
 *     l8files.plist and at runtime via getprogname()).
 *   - Fail-closed marker guard: dormant stock pass-through unless
 *     <jbroot>/.liter8-files (resolved via l8_jbroot_from_dso() +
 *     l8_jbroot_join(), fallback /private/var/jb/.liter8-files) exists via
 *     lstat as a regular file owned by uid 0 (uid 0 or geteuid() only under
 *     LITER8_FILES_TEST) and not group/other writable ((st_mode & 0022) == 0).
 *   - Stock pass-through guard: queries genuine
 *     +[UMUserPersonaAttributes personaAttributesForPersonaType:0] before any
 *     swizzling; if non-nil with non-empty userPersonaUniqueString, logs once
 *     and performs ZERO swizzling.
 *   - Every method is validated for exact argument count plus return and
 *     argument Objective-C type encodings before method_setImplementation.
 *   - Compiled with -fno-objc-arc so the objc_addLoadImageFunc callback runs
 *     pure C without touching libobjc while the runtime lock is held.
 */

#import <Foundation/Foundation.h>
#import <mach-o/loader.h>
#import <objc/message.h>
#import <objc/runtime.h>

#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <os/log.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../common/l8_jbroot.h"

#if !defined(LITER8_FILES_TEST) && !defined(OBJC_ADDLOADIMAGEFUNC_DEFINED)
extern void objc_addLoadImageFunc(void (*func)(const struct mach_header *header));
#endif

#define L8_FILES_DEFAULT_MARKER "/private/var/jb/.liter8-files"
#define L8_FILES_DEFAULT_FALLBACK_HOME @"/private/var/mobile"
#define L8_FILES_FALLBACK_UUID @"FEEDEEEE-DDDD-CCCC-BBBB-550000000000"
#define L8_FILES_PERSONA_INFO_V2 2U
#define L8_FILES_PERSONA_DEFAULT 5
#define L8_FILES_FALLBACK_UID 501U

struct l8files_kpersona_info_v2 {
    uint32_t persona_info_version;
    uid_t persona_id;
    int32_t persona_type;
    gid_t persona_gid;
    uint32_t persona_ngroups;
    gid_t persona_groups[16];
    uid_t persona_gmuid;
    char persona_name[256];
    uid_t persona_uid;
};
_Static_assert(sizeof(struct l8files_kpersona_info_v2) == 348,
               "kpersona_info V2 layout must match XNU PERSONA_INFO_V2 (348 bytes)");

typedef int (*l8files_kpersona_find_by_type_fn)(int persona_type, uid_t *id, size_t *idlen);
typedef int (*l8files_kpersona_info_fn)(uid_t id, struct l8files_kpersona_info_v2 *info);

#ifndef L8_FILES_ATTRS_CLASS
#define L8_FILES_ATTRS_CLASS "UMUserPersonaAttributes"
#endif
#ifndef L8_FILES_PERSONA_CLASS
#define L8_FILES_PERSONA_CLASS "UMUserPersona"
#endif
#ifndef L8_FILES_MANAGER_CLASS
#define L8_FILES_MANAGER_CLASS "UMUserManager"
#endif
#ifndef L8_FILES_URL_CLASS
#define L8_FILES_URL_CLASS "NSURL"
#endif
#ifndef L8_FILES_HOST_CONFIG_CLASS
#define L8_FILES_HOST_CONFIG_CLASS "_EXHostConfiguration"
#endif

#define L8FILES_LOAD_IMP(var) \
    ((IMP)__atomic_load_n((void *const *)&(var), __ATOMIC_ACQUIRE))

static pthread_mutex_t gInstallLock = PTHREAD_MUTEX_INITIALIZER;

static atomic_bool gGenuineChecked = ATOMIC_VAR_INIT(false);
static atomic_bool gGenuinePresent = ATOMIC_VAR_INIT(false);
static atomic_bool gLoggedGenuine = ATOMIC_VAR_INIT(false);
static atomic_bool gLoggedInvalidBase = ATOMIC_VAR_INIT(false);
static atomic_bool gLoggedSynth = ATOMIC_VAR_INIT(false);
static atomic_bool gLoggedFpDir = ATOMIC_VAR_INIT(false);
static atomic_bool gLoggedDropLaunchPersona = ATOMIC_VAR_INIT(false);
static atomic_bool gAllResolved = ATOMIC_VAR_INIT(false);
/* One outstanding objc_addLoadImageFunc registration at most: a registration
 * replays every already-loaded matching image, so re-registering on each
 * deferred install would multiply the pending blocks. Cleared by the callback
 * before it dispatches, so the next incomplete install re-arms once. */
static atomic_bool gImageCallbackArmed = ATOMIC_VAR_INIT(false);

static bool gAttemptedAttrs = false;
static bool gAttemptedManager = false;
static bool gAttemptedPersona = false;
static bool gAttemptedFpSharedDir = false;
static bool gAttemptedFpHomeDir = false;
static bool gAttemptedHostConfig = false;

static IMP gOrigPersonaAttrsForType = NULL;
static IMP gOrigPersonaAttrsForTypeWithErr = NULL;
static IMP gOrigPersonaAttrsForUnique = NULL;
static IMP gOrigPersonaAttrsForUniqueWithErr = NULL;
static IMP gOrigListAllPersonas = NULL;
static IMP gOrigListAllPersonasWithErr = NULL;
static IMP gOrigIsPersonalPersona = NULL;
static IMP gOrigIsDefaultPersona = NULL;
static IMP gOrigIsEnterprisePersona = NULL;
static IMP gOrigIsSystemPersona = NULL;
static IMP gOrigIsGuestPersona = NULL;
static IMP gOrigIsDataSeparatedPersona = NULL;
static IMP gOrigUserPersonaUniqueString = NULL;
static IMP gOrigUserPersonaType = NULL;
static IMP gOrigCopyPersonaCtx = NULL;
static IMP gOrigGeneratePersonaUnique = NULL;
static IMP gOrigGeneratePersonaIdentity = NULL;
static IMP gOrigRestorePersonaCtx = NULL;
static IMP gOrigCreateBgPersonaUnique = NULL;
static IMP gOrigCreateBgPersonaIdentity = NULL;
static IMP gOrigFpSharedDir = NULL;
static IMP gOrigFpHomeDir = NULL;
static IMP gOrigSetLaunchPersona = NULL;

#define L8_FILES_SAVED_CTX_CAP 16
typedef struct {
    uintptr_t ctxTag;
    uint32_t savedDepth;
} L8FilesSavedCtxEntry;

static _Thread_local bool t_in_attrs_hook = false;
static _Thread_local bool t_in_fp_hook = false;
static _Thread_local bool t_in_mgr_hook = false;
static _Thread_local bool t_in_persona_hook = false;
static _Thread_local bool t_in_adopt_hook = false;
static _Thread_local uint32_t t_adopted_synthetic_depth = 0;
static _Thread_local L8FilesSavedCtxEntry t_saved_ctx_stack[L8_FILES_SAVED_CTX_CAP];
static _Thread_local size_t t_saved_ctx_len = 0;

@interface L8FilesSyntheticPersonaContext : NSObject <NSCopying>
- (void)contextAdopt;
@end

@implementation L8FilesSyntheticPersonaContext
- (id)copyWithZone:(NSZone *)zone {
    (void)zone;
    return [self retain];
}
- (void)contextAdopt {
}
@end

#ifdef LITER8_FILES_TEST
static const char *gTestAttrsClass = L8_FILES_ATTRS_CLASS;
static const char *gTestPersonaClass = L8_FILES_PERSONA_CLASS;
static const char *gTestManagerClass = L8_FILES_MANAGER_CLASS;
static const char *gTestURLClass = L8_FILES_URL_CLASS;
static const char *gTestHostConfigClass = L8_FILES_HOST_CONFIG_CLASS;
static l8files_kpersona_find_by_type_fn gTestKPersonaFindByTypeFn = NULL;
static l8files_kpersona_info_fn gTestKPersonaInfoFn = NULL;

#define L8_FILES_TEST_SWAP_CAP 32
typedef struct {
    Method method;
    IMP *origSlot;
    IMP replacement;
} L8FilesTestSwapRecord;

static L8FilesTestSwapRecord gTestSwaps[L8_FILES_TEST_SWAP_CAP];
static int l8files_test_arm_count = 0;
static size_t gTestSwapCount = 0;

static const char *l8files_attrs_class_name(void) { return gTestAttrsClass; }
static const char *l8files_persona_class_name(void) { return gTestPersonaClass; }
static const char *l8files_manager_class_name(void) { return gTestManagerClass; }
static const char *l8files_url_class_name(void) { return gTestURLClass; }
static const char *l8files_host_config_class_name(void) { return gTestHostConfigClass; }
#else
static const char *l8files_attrs_class_name(void) { return L8_FILES_ATTRS_CLASS; }
static const char *l8files_persona_class_name(void) { return L8_FILES_PERSONA_CLASS; }
static const char *l8files_manager_class_name(void) { return L8_FILES_MANAGER_CLASS; }
static const char *l8files_url_class_name(void) { return L8_FILES_URL_CLASS; }
static const char *l8files_host_config_class_name(void) { return L8_FILES_HOST_CONFIG_CLASS; }
#endif

static const char *l8files_progname(void) {
#ifdef LITER8_FILES_TEST
    const char *env = getenv("L8_FILES_TEST_PROGNAME");
    if (env != NULL && env[0] != '\0') {
        return env;
    }
#endif
    return getprogname();
}

static bool l8files_is_allowed_process(void) {
    const char *prog = l8files_progname();
    if (prog == NULL || prog[0] == '\0') {
        return false;
    }
    /*
     * Hard denylist: core boot, container, persona, signing, and UI-shell
     * daemons that manage or rely on real persona/container state must never
     * receive a synthetic Personal persona.
     */
    static const char *const kDenied[] = {
        "launchd",
        "usermanagerd",
        "containermanagerd",
        "keybagd",
        "securityd",
        "trustd",
        "amfid",
        "SpringBoard",
        "backboardd",
        "installd",
        "installcoordinationd",
        "appstored",
        "coreauthd",
        "ctkd",
        "mobileactivationd",
        "lockdownd",
        "remotepairingdeviced",
        "CommCenter",
        "lsd",
        "cfprefsd",
        "dropbear",
        "sshd",
    };
    for (size_t i = 0; i < sizeof(kDenied) / sizeof(kDenied[0]); i++) {
        if (strcmp(prog, kDenied[i]) == 0) {
            return false;
        }
    }
    static const char *const kAllowed[] = {
        "fileproviderd",
        "LocalStorageFileProvider",
        "Files",
        "Downloads",
        "com.apple.DocumentManagerCore.Downloads",
        "com.apple.DocumentManagerCore.Rename",
        "SaveToFiles",
        "com.apple.DocumentManager.Service",
        "MobileSafari",
        "BrowserEngineKit.Intermediary",
        "bird",
        "cloudd",
        "com.apple.CloudDocs.iCloudDriveFileProvider",
        "com.apple.CloudDocs.MobileDocumentsFileProviderUI",
    };
    for (size_t i = 0; i < sizeof(kAllowed) / sizeof(kAllowed[0]); i++) {
        if (strcmp(prog, kAllowed[i]) == 0) {
            return true;
        }
    }
#ifndef LITER8_FILES_TEST
    /*
     * Framework-scoped fallback: guard strictly to com.apple.* bundles so
     * third-party apps that link FileProvider/CloudDocs/DocumentManager/
     * BrowserEngineKit never activate l8files.
     */
    NSString *bundleID = [[NSBundle mainBundle] bundleIdentifier];
    if (bundleID != nil && [bundleID hasPrefix:@"com.apple."] &&
        (objc_getClass("FPItem") != Nil ||
         objc_getClass("BRContainer") != Nil ||
         objc_getClass("DOCDownloadImportManager") != Nil ||
         objc_getClass("BEDownloadMonitor") != Nil)) {
        return true;
    }
#endif
    return false;
}

static const char *l8files_marker_path(void) {
#ifdef LITER8_FILES_TEST
    const char *env = getenv("L8_FILES_MARKER_PATH");
    if (env != NULL && env[0] != '\0') {
        return env;
    }
#endif
    static char s_marker[L8_JBROOT_SCRATCH_MAX];
    static dispatch_once_t s_once;
    dispatch_once(&s_once, ^{
        char jbroot[L8_JBROOT_SCRATCH_MAX];
        if (l8_jbroot_from_dso((const void *)&l8files_marker_path, jbroot,
                               sizeof(jbroot), NULL) != 0 ||
            l8_jbroot_join(s_marker, sizeof(s_marker), jbroot,
                           ".liter8-files") != 0) {
            snprintf(s_marker, sizeof(s_marker), "%s", L8_FILES_DEFAULT_MARKER);
        }
    });
    return s_marker;
}

static BOOL l8files_marker_enabled(void) {
    const char *path = l8files_marker_path();
    if (path == NULL || path[0] == '\0') {
        return NO;
    }
    struct stat st;
    if (lstat(path, &st) != 0) {
        return NO;
    }
    if (!S_ISREG(st.st_mode)) {
        return NO;
    }
    if ((st.st_mode & 0022) != 0) {
        return NO;
    }
#ifdef LITER8_FILES_TEST
    return st.st_uid == 0 || st.st_uid == geteuid();
#else
    return st.st_uid == 0;
#endif
}

static uid_t l8files_effective_euid(void) {
#ifdef LITER8_FILES_TEST
    const char *env = getenv("L8_FILES_TEST_EUID");
    if (env != NULL && env[0] >= '0' && env[0] <= '9') {
        char *end = NULL;
        errno = 0;
        unsigned long val = strtoul(env, &end, 10);
        if (errno == 0 && end != env && *end == '\0' && val <= (unsigned long)UINT32_MAX) {
            return (uid_t)val;
        }
    }
#endif
    return geteuid();
}

static NSString *l8files_fallback_home_path(void) {
#ifdef LITER8_FILES_TEST
    const char *env = getenv("L8_FILES_FALLBACK_HOME");
    if (env != NULL && env[0] != '\0') {
        return [NSString stringWithUTF8String:env];
    }
#endif
    return L8_FILES_DEFAULT_FALLBACK_HOME;
}

static bool l8files_is_int_encoding(const char *t) {
    return t != NULL && t[1] == '\0' &&
           (t[0] == 'Q' || t[0] == 'q' || t[0] == 'I' || t[0] == 'i');
}

static bool l8files_is_bool_encoding(const char *t) {
    return t != NULL && t[1] == '\0' && (t[0] == 'B' || t[0] == 'c');
}

static bool l8files_is_obj_encoding(const char *t) {
    return t != NULL && strcmp(t, "@") == 0;
}

static bool l8files_is_sel_encoding(const char *t) {
    return t != NULL && strcmp(t, ":") == 0;
}

static bool l8files_is_obj_ptr_encoding(const char *t) {
    return t != NULL && strcmp(t, "^@") == 0;
}

static bool l8files_check_method_header(Method m, unsigned expectedArity,
                                        char *outRet, size_t outRetSize) {
    if (m == NULL || method_getTypeEncoding(m) == NULL) {
        return false;
    }
    if (method_getNumberOfArguments(m) != expectedArity) {
        return false;
    }
    char arg0[64] = {0};
    char arg1[64] = {0};
    method_getReturnType(m, outRet, outRetSize);
    method_getArgumentType(m, 0, arg0, sizeof(arg0));
    method_getArgumentType(m, 1, arg1, sizeof(arg1));
    return l8files_is_obj_encoding(arg0) && l8files_is_sel_encoding(arg1);
}

static bool l8files_validate_attrs_for_type(Method m, char *outIntChar) {
    char ret[64] = {0};
    char arg2[64] = {0};
    if (!l8files_check_method_header(m, 3, ret, sizeof(ret)) ||
        !l8files_is_obj_encoding(ret)) {
        return false;
    }
    method_getArgumentType(m, 2, arg2, sizeof(arg2));
    if (!l8files_is_int_encoding(arg2)) {
        return false;
    }
    if (outIntChar != NULL) {
        *outIntChar = arg2[0];
    }
    return true;
}

static bool l8files_validate_attrs_for_type_err(Method m, char *outIntChar) {
    char ret[64] = {0};
    char arg2[64] = {0};
    char arg3[64] = {0};
    if (!l8files_check_method_header(m, 4, ret, sizeof(ret)) ||
        !l8files_is_obj_encoding(ret)) {
        return false;
    }
    method_getArgumentType(m, 2, arg2, sizeof(arg2));
    method_getArgumentType(m, 3, arg3, sizeof(arg3));
    if (!l8files_is_int_encoding(arg2) || !l8files_is_obj_ptr_encoding(arg3)) {
        return false;
    }
    if (outIntChar != NULL) {
        *outIntChar = arg2[0];
    }
    return true;
}

static bool l8files_validate_is_personal(Method m, char *outRetChar) {
    char ret[64] = {0};
    if (!l8files_check_method_header(m, 2, ret, sizeof(ret)) ||
        !l8files_is_bool_encoding(ret)) {
        return false;
    }
    if (outRetChar != NULL) {
        *outRetChar = ret[0];
    }
    return true;
}

static bool l8files_validate_url_class_getter(Method m) {
    char ret[64] = {0};
    return l8files_check_method_header(m, 2, ret, sizeof(ret)) &&
           l8files_is_obj_encoding(ret);
}

static bool l8files_validate_obj_arg(Method m) {
    char ret[64] = {0};
    char arg2[64] = {0};
    if (!l8files_check_method_header(m, 3, ret, sizeof(ret)) ||
        !l8files_is_obj_encoding(ret)) {
        return false;
    }
    method_getArgumentType(m, 2, arg2, sizeof(arg2));
    return l8files_is_obj_encoding(arg2);
}

static bool l8files_validate_err_arg(Method m) {
    char ret[64] = {0};
    char arg2[64] = {0};
    if (!l8files_check_method_header(m, 3, ret, sizeof(ret)) ||
        !l8files_is_obj_encoding(ret)) {
        return false;
    }
    method_getArgumentType(m, 2, arg2, sizeof(arg2));
    return l8files_is_obj_ptr_encoding(arg2);
}

static bool l8files_validate_obj_err_args(Method m) {
    char ret[64] = {0};
    char arg2[64] = {0};
    char arg3[64] = {0};
    if (!l8files_check_method_header(m, 4, ret, sizeof(ret)) ||
        !l8files_is_obj_encoding(ret)) {
        return false;
    }
    method_getArgumentType(m, 2, arg2, sizeof(arg2));
    method_getArgumentType(m, 3, arg3, sizeof(arg3));
    return l8files_is_obj_encoding(arg2) && l8files_is_obj_ptr_encoding(arg3);
}

static bool l8files_validate_int_getter(Method m, char *outRetChar) {
    char ret[64] = {0};
    if (!l8files_check_method_header(m, 2, ret, sizeof(ret)) ||
        !l8files_is_int_encoding(ret)) {
        return false;
    }
    if (outRetChar != NULL) {
        *outRetChar = ret[0];
    }
    return true;
}

static NSString *l8files_string_property(id obj, const char *selName) {
    if (obj == nil || selName == NULL) {
        return nil;
    }
    SEL sel = sel_registerName(selName);
    if (![obj respondsToSelector:sel]) {
        return nil;
    }
    Method m = class_getInstanceMethod(object_getClass(obj), sel);
    char ret[64] = {0};
    if (!l8files_check_method_header(m, 2, ret, sizeof(ret)) ||
        !l8files_is_obj_encoding(ret)) {
        return nil;
    }
    id val = ((id (*)(id, SEL))objc_msgSend)(obj, sel);
    return [val isKindOfClass:[NSString class]] ? (NSString *)val : nil;
}

static BOOL l8files_bool_property(id obj, const char *selName) {
    if (obj == nil || selName == NULL) {
        return NO;
    }
    SEL sel = sel_registerName(selName);
    if (![obj respondsToSelector:sel]) {
        return NO;
    }
    Method m = class_getInstanceMethod(object_getClass(obj), sel);
    char ret[64] = {0};
    if (!l8files_validate_is_personal(m, &ret[0])) {
        return NO;
    }
    if (ret[0] == 'B') {
        return ((BOOL (*)(id, SEL))objc_msgSend)(obj, sel);
    }
    return ((signed char (*)(id, SEL))objc_msgSend)(obj, sel) != 0;
}

static bool l8files_validate_void_obj_arg(Method m) {
    char ret[64] = {0};
    char arg2[64] = {0};
    if (!l8files_check_method_header(m, 3, ret, sizeof(ret)) ||
        strcmp(ret, "v") != 0) {
        return false;
    }
    method_getArgumentType(m, 2, arg2, sizeof(arg2));
    return l8files_is_obj_encoding(arg2);
}

static void l8files_call_obj_setter(id obj, const char *selName, id value) {
    if (obj == nil || selName == NULL) {
        return;
    }
    SEL sel = sel_registerName(selName);
    if (![obj respondsToSelector:sel]) {
        return;
    }
    Method m = class_getInstanceMethod(object_getClass(obj), sel);
    if (!l8files_validate_void_obj_arg(m)) {
        return;
    }
    ((void (*)(id, SEL, id))objc_msgSend)(obj, sel, value);
}

static void l8files_call_int_setter(id obj, const char *selName, unsigned long long value) {
    if (obj == nil || selName == NULL) {
        return;
    }
    SEL sel = sel_registerName(selName);
    if (![obj respondsToSelector:sel]) {
        return;
    }
    Method m = class_getInstanceMethod(object_getClass(obj), sel);
    char ret[64] = {0};
    char arg2[64] = {0};
    if (!l8files_check_method_header(m, 3, ret, sizeof(ret)) ||
        strcmp(ret, "v") != 0) {
        return;
    }
    method_getArgumentType(m, 2, arg2, sizeof(arg2));
    if (!l8files_is_int_encoding(arg2)) {
        return;
    }
    switch (arg2[0]) {
        case 'Q':
            ((void (*)(id, SEL, unsigned long long))objc_msgSend)(obj, sel, value);
            break;
        case 'q':
            ((void (*)(id, SEL, long long))objc_msgSend)(obj, sel, (long long)value);
            break;
        case 'I':
            ((void (*)(id, SEL, unsigned int))objc_msgSend)(obj, sel, (unsigned int)value);
            break;
        case 'i':
            ((void (*)(id, SEL, int))objc_msgSend)(obj, sel, (int)value);
            break;
        default:
            break;
    }
}

static void l8files_call_bool_setter(id obj, const char *selName, BOOL value) {
    if (obj == nil || selName == NULL) {
        return;
    }
    SEL sel = sel_registerName(selName);
    if (![obj respondsToSelector:sel]) {
        return;
    }
    Method m = class_getInstanceMethod(object_getClass(obj), sel);
    char ret[64] = {0};
    char arg2[64] = {0};
    if (!l8files_check_method_header(m, 3, ret, sizeof(ret)) ||
        strcmp(ret, "v") != 0) {
        return;
    }
    method_getArgumentType(m, 2, arg2, sizeof(arg2));
    if (!l8files_is_bool_encoding(arg2)) {
        return;
    }
    if (arg2[0] == 'B') {
        ((void (*)(id, SEL, BOOL))objc_msgSend)(obj, sel, value);
    } else {
        ((void (*)(id, SEL, signed char))objc_msgSend)(obj, sel, (signed char)(value ? 1 : 0));
    }
}

static id l8files_current_persona(void) {
    Class mgrCls = objc_lookUpClass(l8files_manager_class_name());
    if (mgrCls == Nil) {
        return nil;
    }
    SEL sharedSel = sel_registerName("sharedManager");
    if (![mgrCls respondsToSelector:sharedSel]) {
        return nil;
    }
    Method mShared = class_getClassMethod(mgrCls, sharedSel);
    char ret[64] = {0};
    if (!l8files_check_method_header(mShared, 2, ret, sizeof(ret)) ||
        !l8files_is_obj_encoding(ret)) {
        return nil;
    }
    id mgr = ((id (*)(id, SEL))objc_msgSend)((id)mgrCls, sharedSel);
    if (mgr == nil) {
        return nil;
    }
    SEL curSel = sel_registerName("currentPersona");
    if (![mgr respondsToSelector:curSel]) {
        return nil;
    }
    Method mCur = class_getInstanceMethod(object_getClass(mgr), curSel);
    if (!l8files_check_method_header(mCur, 2, ret, sizeof(ret)) ||
        !l8files_is_obj_encoding(ret)) {
        return nil;
    }
    return ((id (*)(id, SEL))objc_msgSend)(mgr, curSel);
}

static BOOL l8files_raw_bool_flag(id obj, const char *selName, IMP origImp) {
    if (obj == nil || selName == NULL) {
        return NO;
    }
    SEL sel = sel_registerName(selName);
    if (![obj respondsToSelector:sel]) {
        return NO;
    }
    Method m = class_getInstanceMethod(object_getClass(obj), sel);
    char retChar = '\0';
    if (!l8files_validate_is_personal(m, &retChar)) {
        return NO;
    }
    IMP fn = origImp != NULL ? origImp : method_getImplementation(m);
    if (fn == NULL) {
        return NO;
    }
    if (retChar == 'B') {
        return ((BOOL (*)(id, SEL))fn)(obj, sel);
    }
    return ((signed char (*)(id, SEL))fn)(obj, sel) != 0;
}

static BOOL l8files_persona_is_genuine_specialized(id persona) {
    if (persona == nil) {
        return NO;
    }
    return l8files_raw_bool_flag(persona, "isEnterprisePersona",
                                 L8FILES_LOAD_IMP(gOrigIsEnterprisePersona)) ||
           l8files_raw_bool_flag(persona, "isGuestPersona",
                                 L8FILES_LOAD_IMP(gOrigIsGuestPersona)) ||
           l8files_raw_bool_flag(persona, "isSystemPersona",
                                 L8FILES_LOAD_IMP(gOrigIsSystemPersona)) ||
           l8files_raw_bool_flag(persona, "isDataSeparatedPersona",
                                 L8FILES_LOAD_IMP(gOrigIsDataSeparatedPersona));
}

static NSString *l8files_raw_persona_unique_string(id persona) {
    if (persona == nil) {
        return nil;
    }
    SEL sel = sel_registerName("userPersonaUniqueString");
    if (![persona respondsToSelector:sel]) {
        return nil;
    }
    Method m = class_getInstanceMethod(object_getClass(persona), sel);
    char ret[64] = {0};
    if (!l8files_check_method_header(m, 2, ret, sizeof(ret)) ||
        !l8files_is_obj_encoding(ret)) {
        return nil;
    }
    IMP origImp = L8FILES_LOAD_IMP(gOrigUserPersonaUniqueString);
    IMP fn = origImp != NULL ? origImp : method_getImplementation(m);
    id val = fn != NULL ? ((id (*)(id, SEL))fn)(persona, sel) : nil;
    return [val isKindOfClass:[NSString class]] ? (NSString *)val : nil;
}

static NSString *l8files_kernel_default_persona_uuid(void) {
    l8files_kpersona_find_by_type_fn findByType = NULL;
    l8files_kpersona_info_fn getInfo = NULL;
#ifdef LITER8_FILES_TEST
    findByType = gTestKPersonaFindByTypeFn;
    getInfo = gTestKPersonaInfoFn;
#else
    findByType = (l8files_kpersona_find_by_type_fn)dlsym(RTLD_DEFAULT, "kpersona_find_by_type");
    getInfo = (l8files_kpersona_info_fn)dlsym(RTLD_DEFAULT, "kpersona_info");
#endif
    if (findByType == NULL || getInfo == NULL) {
        return nil;
    }

    uid_t ids[16];
    memset(ids, 0, sizeof(ids));
    size_t idlen = sizeof(ids) / sizeof(ids[0]);
    int rc = findByType(L8_FILES_PERSONA_DEFAULT, ids, &idlen);
    if (rc <= 0 || idlen == 0) {
        return nil;
    }
    size_t count = (size_t)rc;
    if (count > idlen) {
        count = idlen;
    }
    if (count > sizeof(ids) / sizeof(ids[0])) {
        count = sizeof(ids) / sizeof(ids[0]);
    }

    uid_t effUid = l8files_effective_euid();
    uid_t wantUid = (effUid != 0) ? effUid : L8_FILES_FALLBACK_UID;

    for (size_t i = 0; i < count; i++) {
        struct l8files_kpersona_info_v2 info;
        memset(&info, 0, sizeof(info));
        info.persona_info_version = L8_FILES_PERSONA_INFO_V2;
        if (getInfo(ids[i], &info) != 0) {
            continue;
        }
        if (info.persona_type != L8_FILES_PERSONA_DEFAULT ||
            info.persona_uid != wantUid) {
            continue;
        }
        info.persona_name[sizeof(info.persona_name) - 1] = '\0';
        if (info.persona_name[0] == '\0') {
            continue;
        }
        NSString *name = [[NSString alloc] initWithUTF8String:info.persona_name];
        if (name == nil) {
            continue;
        }
        NSUUID *parsed = [[NSUUID alloc] initWithUUIDString:name];
        if (parsed != nil) {
            NSString *canon = [[[parsed UUIDString] copy] autorelease];
            [parsed release];
            [name release];
            return canon;
        }
        [name release];
    }
    return nil;
}

static NSString *l8files_active_fallback_uuid(void) {
    NSString *kernelUUID = l8files_kernel_default_persona_uuid();
    if (kernelUUID != nil && [kernelUUID length] > 0) {
        return kernelUUID;
    }
    return L8_FILES_FALLBACK_UUID;
}

static BOOL l8files_is_fallback_uuid_string(id uniqueObj) {
    if (uniqueObj == nil || ![uniqueObj isKindOfClass:[NSString class]]) {
        return NO;
    }
    NSString *str = (NSString *)uniqueObj;
    if ([str caseInsensitiveCompare:L8_FILES_FALLBACK_UUID] == NSOrderedSame) {
        return YES;
    }
    NSString *kernelUUID = l8files_kernel_default_persona_uuid();
    return kernelUUID != nil && [str caseInsensitiveCompare:kernelUUID] == NSOrderedSame;
}

static NSString *l8files_resolved_persona_unique_string(void) {
    if (t_adopted_synthetic_depth > 0) {
        return l8files_active_fallback_uuid();
    }
    id persona = l8files_current_persona();
    if (persona != nil && !l8files_persona_is_genuine_specialized(persona)) {
        NSString *unique = l8files_raw_persona_unique_string(persona);
        if (unique != nil && [unique length] > 0) {
            return unique;
        }
    }
    return l8files_active_fallback_uuid();
}

static id l8files_synthesize_persona_attrs_ex(id selfOrClass, NSString *forcedUnique,
                                              BOOL markDefault) {
    Class allocCls = (selfOrClass != nil && class_isMetaClass(object_getClass(selfOrClass)))
                         ? (Class)selfOrClass
                         : objc_lookUpClass(l8files_attrs_class_name());
    if (allocCls == Nil) {
        return nil;
    }
    id attrs = [allocCls new];
    if (attrs == nil) {
        return nil;
    }

    NSString *unique = (forcedUnique != nil && [forcedUnique length] > 0)
                           ? forcedUnique
                           : l8files_resolved_persona_unique_string();
    l8files_call_obj_setter(attrs, "setUserPersonaUniqueString:", unique);
    l8files_call_int_setter(attrs, "setUserPersonaType:", 0);
    l8files_call_bool_setter(attrs, "setIsPersonalPersona:", YES);
    if (markDefault) {
        l8files_call_bool_setter(attrs, "setIsDefaultPersona:", YES);
    }

    NSString *home = l8files_fallback_home_path();
    if (home != nil && [home length] > 0) {
        NSURL *layoutURL = [[NSURL alloc] initFileURLWithPath:home isDirectory:YES];
        if (layoutURL != nil) {
            l8files_call_obj_setter(attrs, "setPersonaLayoutPathURL:", layoutURL);
            [layoutURL release];
        }
    }

    if (!atomic_exchange(&gLoggedSynth, true)) {
        const char *prog = l8files_progname();
        os_log(OS_LOG_DEFAULT,
               "l8files: synthesized personal persona attributes in %{public}s (pid %d)",
               prog != NULL ? prog : "?", getpid());
    }
    return [attrs autorelease];
}

static id l8files_synthesize_persona_attrs(id selfOrClass) {
    return l8files_synthesize_persona_attrs_ex(selfOrClass, nil, YES);
}

static id l8files_finish_attrs_for_type(id self, id orig, bool isTypeZero) {
    if (!isTypeZero || orig != nil) {
        return orig;
    }
    return l8files_synthesize_persona_attrs(self);
}

static id l8files_finish_attrs_for_type_err(id self, id orig, bool isTypeZero,
                                            NSError *nativeErr, NSError **outError) {
    if (!isTypeZero || orig != nil) {
        if (outError != NULL) {
            *outError = nativeErr;
        }
        return orig;
    }
    id synth = l8files_synthesize_persona_attrs(self);
    if (synth != nil) {
        if (outError != NULL) {
            *outError = nil;
        }
        return synth;
    }
    if (outError != NULL) {
        *outError = nativeErr;
    }
    return nil;
}

#define L8FILES_DEFINE_ATTRS_TYPE_WRAPPER(SUFFIX, CTYPE)                                       \
    static id l8_personaAttrsForType_##SUFFIX(id self, SEL _cmd, CTYPE type) {                 \
        typedef id (*Fn)(id, SEL, CTYPE);                                                      \
        Fn origFn = (Fn)L8FILES_LOAD_IMP(gOrigPersonaAttrsForType);                            \
        if (!l8files_is_allowed_process() || !l8files_marker_enabled() || t_in_attrs_hook) {   \
            return origFn(self, _cmd, type);                                                   \
        }                                                                                      \
        t_in_attrs_hook = true;                                                                \
        id orig = origFn(self, _cmd, type);                                                    \
        id res = l8files_finish_attrs_for_type(self, orig, (type == 0));                       \
        t_in_attrs_hook = false;                                                               \
        return res;                                                                            \
    }

#define L8FILES_DEFINE_ATTRS_TYPE_ERR_WRAPPER(SUFFIX, CTYPE)                                   \
    static id l8_personaAttrsForTypeWithErr_##SUFFIX(id self, SEL _cmd, CTYPE type,            \
                                                     NSError **error) {                        \
        typedef id (*Fn)(id, SEL, CTYPE, NSError **);                                          \
        Fn origFn = (Fn)L8FILES_LOAD_IMP(gOrigPersonaAttrsForTypeWithErr);                     \
        if (!l8files_is_allowed_process() || !l8files_marker_enabled() || t_in_attrs_hook) {   \
            return origFn(self, _cmd, type, error);                                            \
        }                                                                                      \
        t_in_attrs_hook = true;                                                                \
        NSError *nativeErr = nil;                                                              \
        id orig = origFn(self, _cmd, type, error != NULL ? &nativeErr : NULL);                 \
        id res = l8files_finish_attrs_for_type_err(self, orig, (type == 0), nativeErr, error); \
        t_in_attrs_hook = false;                                                               \
        return res;                                                                            \
    }

L8FILES_DEFINE_ATTRS_TYPE_WRAPPER(Q, unsigned long long)
L8FILES_DEFINE_ATTRS_TYPE_WRAPPER(q, long long)
L8FILES_DEFINE_ATTRS_TYPE_WRAPPER(I, unsigned int)
L8FILES_DEFINE_ATTRS_TYPE_WRAPPER(i, int)

L8FILES_DEFINE_ATTRS_TYPE_ERR_WRAPPER(Q, unsigned long long)
L8FILES_DEFINE_ATTRS_TYPE_ERR_WRAPPER(q, long long)
L8FILES_DEFINE_ATTRS_TYPE_ERR_WRAPPER(I, unsigned int)
L8FILES_DEFINE_ATTRS_TYPE_ERR_WRAPPER(i, int)

static IMP l8files_attrs_wrapper_for_char(char c) {
    switch (c) {
        case 'Q': return (IMP)l8_personaAttrsForType_Q;
        case 'q': return (IMP)l8_personaAttrsForType_q;
        case 'I': return (IMP)l8_personaAttrsForType_I;
        case 'i': return (IMP)l8_personaAttrsForType_i;
        default:  return NULL;
    }
}

static IMP l8files_attrs_err_wrapper_for_char(char c) {
    switch (c) {
        case 'Q': return (IMP)l8_personaAttrsForTypeWithErr_Q;
        case 'q': return (IMP)l8_personaAttrsForTypeWithErr_q;
        case 'I': return (IMP)l8_personaAttrsForTypeWithErr_I;
        case 'i': return (IMP)l8_personaAttrsForTypeWithErr_i;
        default:  return NULL;
    }
}

static id l8files_finish_attrs_for_unique(id self, id orig, id uniqueString, NSError **error,
                                          bool hasErrorPtr) {
    if (orig != nil || t_in_attrs_hook) {
        return orig;
    }
    if (atomic_load(&gGenuinePresent) ||
        !l8files_is_allowed_process() || !l8files_marker_enabled()) {
        return nil;
    }
    if (!l8files_is_fallback_uuid_string(uniqueString)) {
        return nil;
    }
    t_in_attrs_hook = true;
    id synth = l8files_synthesize_persona_attrs_ex(self, (NSString *)uniqueString, YES);
    t_in_attrs_hook = false;
    if (synth != nil && hasErrorPtr && error != NULL) {
        *error = nil;
    }
    return synth;
}

static id l8_personaAttrsForUnique(id self, SEL _cmd, id uniqueString) {
    typedef id (*Fn)(id, SEL, id);
    Fn origFn = (Fn)L8FILES_LOAD_IMP(gOrigPersonaAttrsForUnique);
    id orig = origFn(self, _cmd, uniqueString);
    return l8files_finish_attrs_for_unique(self, orig, uniqueString, NULL, false);
}

static id l8_personaAttrsForUniqueWithError(id self, SEL _cmd, id uniqueString, NSError **error) {
    typedef id (*Fn)(id, SEL, id, NSError **);
    Fn origFn = (Fn)L8FILES_LOAD_IMP(gOrigPersonaAttrsForUniqueWithErr);
    id orig = origFn(self, _cmd, uniqueString, error);
    return l8files_finish_attrs_for_unique(self, orig, uniqueString, error, true);
}

static id l8files_finish_list_personas(id orig, NSError **error, bool hasErrorPtr) {
    if (atomic_load(&gGenuinePresent) ||
        !l8files_is_allowed_process() || !l8files_marker_enabled()) {
        return orig;
    }

    NSArray *arr = (orig != nil && [orig isKindOfClass:[NSArray class]]) ? (NSArray *)orig : nil;
    BOOL hasPersonal = NO;
    BOOL hasDefault = NO;
    for (id item in arr) {
        if (l8files_bool_property(item, "isPersonalPersona")) {
            NSString *u = l8files_string_property(item, "userPersonaUniqueString");
            if (u != nil && [u length] > 0) {
                hasPersonal = YES;
            }
        }
        if (l8files_bool_property(item, "isDefaultPersona")) {
            NSString *u = l8files_string_property(item, "userPersonaUniqueString");
            if (u != nil && [u length] > 0) {
                hasDefault = YES;
            }
        }
    }
    if (hasPersonal) {
        return orig;
    }

    t_in_attrs_hook = true;
    id synth = l8files_synthesize_persona_attrs_ex(nil, nil, !hasDefault);
    t_in_attrs_hook = false;
    if (synth == nil) {
        return orig;
    }
    if (hasErrorPtr && error != NULL) {
        *error = nil;
    }
    if (arr != nil && [arr count] > 0) {
        return [arr arrayByAddingObject:synth];
    }
    return [[[NSArray alloc] initWithObjects:&synth count:1] autorelease];
}

static id l8_listAllPersonaWithAttributes(id self, SEL _cmd) {
    typedef id (*Fn)(id, SEL);
    Fn origFn = (Fn)L8FILES_LOAD_IMP(gOrigListAllPersonas);
    if (t_in_mgr_hook) {
        return origFn(self, _cmd);
    }
    t_in_mgr_hook = true;
    id orig = origFn(self, _cmd);
    t_in_mgr_hook = false;
    return l8files_finish_list_personas(orig, NULL, false);
}

static id l8_listAllPersonaAttributesWithError(id self, SEL _cmd, NSError **error) {
    typedef id (*Fn)(id, SEL, NSError **);
    Fn origFn = (Fn)L8FILES_LOAD_IMP(gOrigListAllPersonasWithErr);
    if (t_in_mgr_hook) {
        return origFn(self, _cmd, error);
    }
    t_in_mgr_hook = true;
    id orig = origFn(self, _cmd, error);
    t_in_mgr_hook = false;
    return l8files_finish_list_personas(orig, error, true);
}

static BOOL l8files_is_personal_persona_fallback(id self, BOOL orig) {
    if (t_adopted_synthetic_depth > 0) {
        return YES;
    }
    if (orig) {
        return YES;
    }
    if (self == nil) {
        return NO;
    }
    if (l8files_persona_is_genuine_specialized(self)) {
        return NO;
    }
    return YES;
}

static BOOL l8files_is_default_persona_fallback(id self, BOOL orig) {
    if (t_adopted_synthetic_depth > 0) {
        return YES;
    }
    if (orig) {
        return YES;
    }
    if (self == nil) {
        return NO;
    }
    if (l8files_persona_is_genuine_specialized(self)) {
        return NO;
    }
    return YES;
}

#define L8FILES_DEFINE_BOOL_GETTER(name, origSlot, helperExpr)                  \
static BOOL name##_B(id self, SEL _cmd) {                                       \
    typedef BOOL (*Fn)(id, SEL);                                                \
    Fn origFn = (Fn)L8FILES_LOAD_IMP(origSlot);                                 \
    BOOL orig = origFn(self, _cmd);                                             \
    if (atomic_load(&gGenuinePresent) || t_in_persona_hook ||                   \
        !l8files_is_allowed_process() || !l8files_marker_enabled()) {           \
        return orig;                                                            \
    }                                                                           \
    t_in_persona_hook = true;                                                   \
    BOOL res = (helperExpr);                                                    \
    t_in_persona_hook = false;                                                  \
    return res;                                                                 \
}                                                                               \
static signed char name##_c(id self, SEL _cmd) {                                \
    typedef signed char (*Fn)(id, SEL);                                         \
    Fn origFn = (Fn)L8FILES_LOAD_IMP(origSlot);                                 \
    signed char origSigned = origFn(self, _cmd);                                \
    BOOL orig = (origSigned != 0);                                              \
    if (atomic_load(&gGenuinePresent) || t_in_persona_hook ||                   \
        !l8files_is_allowed_process() || !l8files_marker_enabled()) {           \
        return origSigned;                                                      \
    }                                                                           \
    t_in_persona_hook = true;                                                   \
    BOOL res = (helperExpr);                                                    \
    t_in_persona_hook = false;                                                  \
    return res ? 1 : 0;                                                         \
}

L8FILES_DEFINE_BOOL_GETTER(l8_isPersonalPersona, gOrigIsPersonalPersona,
                           l8files_is_personal_persona_fallback(self, orig))
L8FILES_DEFINE_BOOL_GETTER(l8_isDefaultPersona, gOrigIsDefaultPersona,
                           l8files_is_default_persona_fallback(self, orig))
L8FILES_DEFINE_BOOL_GETTER(l8_isEnterprisePersona, gOrigIsEnterprisePersona,
                           (t_adopted_synthetic_depth > 0) ? NO : orig)
L8FILES_DEFINE_BOOL_GETTER(l8_isSystemPersona, gOrigIsSystemPersona,
                           (t_adopted_synthetic_depth > 0) ? NO : orig)
L8FILES_DEFINE_BOOL_GETTER(l8_isGuestPersona, gOrigIsGuestPersona,
                           (t_adopted_synthetic_depth > 0) ? NO : orig)
L8FILES_DEFINE_BOOL_GETTER(l8_isDataSeparatedPersona, gOrigIsDataSeparatedPersona,
                           (t_adopted_synthetic_depth > 0) ? NO : orig)

static id l8_userPersonaUniqueString(id self, SEL _cmd) {
    typedef id (*Fn)(id, SEL);
    Fn origFn = (Fn)L8FILES_LOAD_IMP(gOrigUserPersonaUniqueString);
    id orig = origFn(self, _cmd);
    if (atomic_load(&gGenuinePresent) || t_in_persona_hook ||
        !l8files_is_allowed_process() || !l8files_marker_enabled()) {
        return orig;
    }
    if (t_adopted_synthetic_depth > 0) {
        return l8files_active_fallback_uuid();
    }
    if (t_in_attrs_hook) {
        return orig;
    }
    if (orig != nil && [orig isKindOfClass:[NSString class]] && [(NSString *)orig length] > 0) {
        return orig;
    }
    t_in_persona_hook = true;
    BOOL specialized = l8files_persona_is_genuine_specialized(self);
    t_in_persona_hook = false;
    if (specialized) {
        return orig;
    }
    return l8files_active_fallback_uuid();
}

static unsigned long long l8files_user_persona_type_eval(id self, unsigned long long orig) {
    if (t_adopted_synthetic_depth > 0) {
        return 0ULL;
    }
    if (orig == 0ULL || self == nil) {
        return orig;
    }
    if (l8files_persona_is_genuine_specialized(self)) {
        return orig;
    }
    NSString *rawUnique = l8files_raw_persona_unique_string(self);
    if (orig == 1000ULL || rawUnique == nil || [rawUnique length] == 0) {
        return 0ULL;
    }
    return orig;
}

#define L8FILES_DEFINE_INT_GETTER(suffix, retType)                              \
static retType l8_userPersonaType_##suffix(id self, SEL _cmd) {                 \
    typedef retType (*Fn)(id, SEL);                                             \
    Fn origFn = (Fn)L8FILES_LOAD_IMP(gOrigUserPersonaType);                     \
    retType orig = origFn(self, _cmd);                                          \
    if (atomic_load(&gGenuinePresent) || t_in_persona_hook ||                   \
        !l8files_is_allowed_process() || !l8files_marker_enabled()) {           \
        return orig;                                                            \
    }                                                                           \
    t_in_persona_hook = true;                                                   \
    unsigned long long res = l8files_user_persona_type_eval(                    \
        self, (unsigned long long)orig);                                        \
    t_in_persona_hook = false;                                                  \
    return (retType)res;                                                        \
}

L8FILES_DEFINE_INT_GETTER(Q, unsigned long long)
L8FILES_DEFINE_INT_GETTER(q, long long)
L8FILES_DEFINE_INT_GETTER(I, unsigned int)
L8FILES_DEFINE_INT_GETTER(i, int)

static void l8files_push_saved_ctx(id ctx) {
    if (ctx == nil) {
        return;
    }
    if (t_saved_ctx_len == L8_FILES_SAVED_CTX_CAP) {
        memmove(&t_saved_ctx_stack[0], &t_saved_ctx_stack[1],
                (L8_FILES_SAVED_CTX_CAP - 1) * sizeof(t_saved_ctx_stack[0]));
        t_saved_ctx_len = L8_FILES_SAVED_CTX_CAP - 1;
    }
    t_saved_ctx_stack[t_saved_ctx_len].ctxTag = (uintptr_t)ctx;
    t_saved_ctx_stack[t_saved_ctx_len].savedDepth = t_adopted_synthetic_depth;
    t_saved_ctx_len++;
}

static void l8files_pop_saved_ctx(id ctx) {
    if (ctx == nil || t_saved_ctx_len == 0) {
        return;
    }
    uintptr_t tag = (uintptr_t)ctx;
    for (size_t i = t_saved_ctx_len; i > 0; i--) {
        if (t_saved_ctx_stack[i - 1].ctxTag == tag) {
            t_adopted_synthetic_depth = t_saved_ctx_stack[i - 1].savedDepth;
            t_saved_ctx_len = i - 1;
            return;
        }
    }
}

static id l8_copyCurrentPersonaContextWithError(id self, SEL _cmd, NSError **error) {
    typedef id (*Fn)(id, SEL, NSError **);
    Fn origFn = (Fn)L8FILES_LOAD_IMP(gOrigCopyPersonaCtx);
    id orig = origFn(self, _cmd, error);
    if (atomic_load(&gGenuinePresent) ||
        !l8files_is_allowed_process() || !l8files_marker_enabled()) {
        return orig;
    }
    id ctx = orig;
    if (ctx == nil) {
        ctx = [L8FilesSyntheticPersonaContext new];
        if (ctx != nil && error != NULL) {
            *error = nil;
        }
    }
    l8files_push_saved_ctx(ctx);
    return ctx;
}

static id l8_restorePersonaWithSavedPersonaContext(id self, SEL _cmd, id ctx) {
    l8files_pop_saved_ctx(ctx);
    if (ctx != nil && [ctx isKindOfClass:[L8FilesSyntheticPersonaContext class]]) {
        return nil;
    }
    typedef id (*Fn)(id, SEL, id);
    Fn origFn = (Fn)L8FILES_LOAD_IMP(gOrigRestorePersonaCtx);
    return origFn(self, _cmd, ctx);
}

static id l8files_adopt_persona_common(id self, SEL _cmd, id str, IMP *origSlot) {
    typedef id (*Fn)(id, SEL, id);
    Fn origFn = (Fn)L8FILES_LOAD_IMP(*origSlot);
    if (atomic_load(&gGenuinePresent) || t_in_adopt_hook ||
        !l8files_is_allowed_process() || !l8files_marker_enabled()) {
        return origFn(self, _cmd, str);
    }
    if (l8files_is_fallback_uuid_string(str)) {
        if (t_adopted_synthetic_depth < UINT32_MAX) {
            t_adopted_synthetic_depth++;
        }
        return nil;
    }
    t_in_adopt_hook = true;
    id err = origFn(self, _cmd, str);
    t_in_adopt_hook = false;
    if (err == nil) {
        t_adopted_synthetic_depth = 0;
    }
    return err;
}

static id l8_generatePersonaUnique(id self, SEL _cmd, id str) {
    return l8files_adopt_persona_common(self, _cmd, str, &gOrigGeneratePersonaUnique);
}

static id l8_generatePersonaIdentity(id self, SEL _cmd, id str) {
    return l8files_adopt_persona_common(self, _cmd, str, &gOrigGeneratePersonaIdentity);
}

static id l8_createBgPersonaUnique(id self, SEL _cmd, id str) {
    return l8files_adopt_persona_common(self, _cmd, str, &gOrigCreateBgPersonaUnique);
}

static id l8_createBgPersonaIdentity(id self, SEL _cmd, id str) {
    return l8files_adopt_persona_common(self, _cmd, str, &gOrigCreateBgPersonaIdentity);
}

static id l8files_fp_dir_common(id self, SEL _cmd, IMP origIMP) {
    typedef id (*Fn)(id, SEL);
    Fn origFn = (Fn)origIMP;
    if (!l8files_is_allowed_process() || !l8files_marker_enabled() || t_in_fp_hook) {
        return origFn(self, _cmd);
    }
    t_in_fp_hook = true;
    id orig = origFn(self, _cmd);
    id res = orig;
    if (res == nil && l8files_effective_euid() != 0) {
        id persona = l8files_current_persona();
        BOOL enterprise = l8files_bool_property(persona, "isEnterprisePersona");
        BOOL dataSeparated = l8files_bool_property(persona, "isDataSeparatedPersona");
        if (!enterprise && !dataSeparated) {
            NSString *home = l8files_fallback_home_path();
            if (home != nil && [home length] > 0) {
                res = [NSURL fileURLWithPath:home isDirectory:YES];
                if (res != nil && !atomic_exchange(&gLoggedFpDir, true)) {
                    const char *prog = l8files_progname();
                    os_log(OS_LOG_DEFAULT,
                           "l8files: FileProvider directory fallback active in %{public}s (pid %d)",
                           prog != NULL ? prog : "?", getpid());
                }
            }
        }
    }
    t_in_fp_hook = false;
    return res;
}

static id l8_fp_personaSharedDirectory(id self, SEL _cmd) {
    return l8files_fp_dir_common(self, _cmd, L8FILES_LOAD_IMP(gOrigFpSharedDir));
}

static id l8_fp_homeDirectory(id self, SEL _cmd) {
    return l8files_fp_dir_common(self, _cmd, L8FILES_LOAD_IMP(gOrigFpHomeDir));
}

/*
 * Pre-usermanagerd-patch ExtensionKit compatibility in fileproviderd: when
 * runningboardd sees UserManagement return nil for type 0 during init,
 * RBPersonaManager._personasSupported is NO and RBLaunchdJobManager rejects any
 * ExtensionKit launch carrying a non-nil personaString with POSIX EINVAL
 * ("could not get persona values for overlay"). Omitting a fallback launchPersona
 * (mirroring FPDExtensionSession's nil launchPersona path on isSharedIPad) lets
 * LocalStorageFileProvider launch cleanly while fp_* directory fallbacks resolve
 * the mobile container. Dormant whenever gGenuinePresent is true or non-fallback.
 */
static void l8_setLaunchPersona(id self, SEL _cmd, id persona) {
    typedef void (*Fn)(id, SEL, id);
    Fn origFn = (Fn)L8FILES_LOAD_IMP(gOrigSetLaunchPersona);
    const char *prog = l8files_progname();
    if (atomic_load(&gGenuinePresent) || prog == NULL ||
        strcmp(prog, "fileproviderd") != 0 || !l8files_marker_enabled()) {
        origFn(self, _cmd, persona);
        return;
    }
    if (persona == nil) {
        origFn(self, _cmd, nil);
        return;
    }
    id personaUnique = l8files_string_property(persona, "personaUniqueString");
    if (l8files_is_fallback_uuid_string(personaUnique)) {
        if (!atomic_exchange(&gLoggedDropLaunchPersona, true)) {
            os_log(OS_LOG_DEFAULT,
                   "l8files: omitting fallback launchPersona on _EXHostConfiguration in fileproviderd (pid %d)",
                   getpid());
        }
        origFn(self, _cmd, nil);
        return;
    }
    origFn(self, _cmd, persona);
}

static void l8files_swap_method(Method m, IMP replacement, IMP *outOriginal) {
    IMP current = method_getImplementation(m);
    if (current == replacement) {
        return;
    }
    __atomic_store_n((void **)outOriginal, (void *)current, __ATOMIC_RELEASE);
    IMP prev = method_setImplementation(m, replacement);
    if (prev != NULL && prev != current && prev != replacement) {
        __atomic_store_n((void **)outOriginal, (void *)prev, __ATOMIC_RELEASE);
    }
#ifdef LITER8_FILES_TEST
    if (gTestSwapCount < L8_FILES_TEST_SWAP_CAP) {
        gTestSwaps[gTestSwapCount].method = m;
        gTestSwaps[gTestSwapCount].origSlot = outOriginal;
        gTestSwaps[gTestSwapCount].replacement = replacement;
        gTestSwapCount++;
    }
#endif
}

typedef enum {
    L8_SIG_OBJ_GETTER = 0,
    L8_SIG_OBJ_ARG = 1,
    L8_SIG_ERR_PTR = 2,
    L8_SIG_OBJ_ERR_PTR = 3,
} L8FilesObjSigKind;

static bool l8files_install_obj_method(Class cls, bool isMeta, const char *selName,
                                       L8FilesObjSigKind sigKind, IMP replacement,
                                       IMP *outOriginal) {
    if (cls == Nil) {
        return false;
    }
    SEL sel = sel_registerName(selName);
    Method m = isMeta ? class_getClassMethod(cls, sel) : class_getInstanceMethod(cls, sel);
    if (m == NULL) {
        return false;
    }
    bool valid = false;
    switch (sigKind) {
        case L8_SIG_OBJ_GETTER:  valid = l8files_validate_url_class_getter(m); break;
        case L8_SIG_OBJ_ARG:     valid = l8files_validate_obj_arg(m); break;
        case L8_SIG_ERR_PTR:     valid = l8files_validate_err_arg(m); break;
        case L8_SIG_OBJ_ERR_PTR: valid = l8files_validate_obj_err_args(m); break;
    }
    if (!valid) {
        const char *enc = method_getTypeEncoding(m);
        os_log_error(OS_LOG_DEFAULT,
                     "l8files: %{public}s%{public}s rejected encoding %{public}s",
                     isMeta ? "+" : "-", selName, enc != NULL ? enc : "(null)");
        return false;
    }
    l8files_swap_method(m, replacement, outOriginal);
    return true;
}

static bool l8files_install_bool_method(Class cls, const char *selName,
                                        IMP repB, IMP repC, IMP *outOriginal) {
    if (cls == Nil) {
        return false;
    }
    SEL sel = sel_registerName(selName);
    Method m = class_getInstanceMethod(cls, sel);
    if (m == NULL) {
        return false;
    }
    char retChar = '\0';
    if (!l8files_validate_is_personal(m, &retChar)) {
        const char *enc = method_getTypeEncoding(m);
        os_log_error(OS_LOG_DEFAULT,
                     "l8files: -[UMUserPersona %{public}s] rejected encoding %{public}s",
                     selName, enc != NULL ? enc : "(null)");
        return false;
    }
    IMP rep = (retChar == 'B') ? repB : repC;
    l8files_swap_method(m, rep, outOriginal);
    return true;
}

static id l8files_invoke_genuine_attrs_zero(Class attrsCls, Method m, char intChar) {
    SEL sel = sel_registerName("personaAttributesForPersonaType:");
    IMP imp = method_getImplementation(m);
    switch (intChar) {
        case 'Q':
            return ((id (*)(id, SEL, unsigned long long))imp)((id)attrsCls, sel, 0ULL);
        case 'q':
            return ((id (*)(id, SEL, long long))imp)((id)attrsCls, sel, 0LL);
        case 'I':
            return ((id (*)(id, SEL, unsigned int))imp)((id)attrsCls, sel, 0U);
        case 'i':
            return ((id (*)(id, SEL, int))imp)((id)attrsCls, sel, 0);
        default:
            return nil;
    }
}

/* Arming lives on the install queue, not in l8files_image_loaded, which runs
 * under libobjc's runtime lock: a class that only appeared in a later image
 * would otherwise never be retried. */
#ifndef LITER8_FILES_TEST
static void l8files_image_loaded(const struct mach_header *header);
#endif
__attribute__((unused))
static void l8files_rearm_if_incomplete(void) {
    if (atomic_load(&gAllResolved)) {
        return;
    }
    bool expected = false;
    if (!atomic_compare_exchange_strong(&gImageCallbackArmed, &expected, true)) {
        return;
    }
#ifdef LITER8_FILES_TEST
    /* The host build has no dyld to call back; the counter is the evidence. */
    l8files_test_arm_count++;
#else
    objc_addLoadImageFunc(l8files_image_loaded);
#endif
}

static BOOL l8files_install_if_ready(void) {
    if (!l8files_is_allowed_process()) {
        return NO;
    }

    pthread_mutex_lock(&gInstallLock);

    if (atomic_load(&gGenuinePresent)) {
        pthread_mutex_unlock(&gInstallLock);
        return YES;
    }

    Class attrsCls = objc_lookUpClass(l8files_attrs_class_name());
    if (attrsCls == Nil) {
        pthread_mutex_unlock(&gInstallLock);
        return NO;
    }

    SEL attrsSel = sel_registerName("personaAttributesForPersonaType:");
    Method mAttrs = class_getClassMethod(attrsCls, attrsSel);
    char attrsArgChar = '\0';

    if (!atomic_load(&gGenuineChecked)) {
        if (!l8files_validate_attrs_for_type(mAttrs, &attrsArgChar)) {
            if (!atomic_exchange(&gLoggedInvalidBase, true)) {
                const char *enc = mAttrs != NULL ? method_getTypeEncoding(mAttrs) : NULL;
                os_log_error(OS_LOG_DEFAULT,
                             "l8files: +[UMUserPersonaAttributes personaAttributesForPersonaType:] "
                             "missing or encoding mismatch (%{public}s); performing zero swizzling",
                             enc != NULL ? enc : "(null)");
            }
            gAttemptedAttrs = true;
            pthread_mutex_unlock(&gInstallLock);
            return NO;
        }

        id genuine = l8files_invoke_genuine_attrs_zero(attrsCls, mAttrs, attrsArgChar);
        NSString *genuineUnique = l8files_string_property(genuine, "userPersonaUniqueString");
        if (genuine != nil && genuineUnique != nil && [genuineUnique length] > 0) {
            atomic_store(&gGenuinePresent, true);
            atomic_store(&gGenuineChecked, true);
            atomic_store(&gAllResolved, true);
            if (!atomic_exchange(&gLoggedGenuine, true)) {
                const char *prog = l8files_progname();
                os_log(OS_LOG_DEFAULT,
                       "l8files: genuine personal persona present; stock pass-through in %{public}s (pid %d)",
                       prog != NULL ? prog : "?", getpid());
            }
            pthread_mutex_unlock(&gInstallLock);
            return YES;
        }

        atomic_store(&gGenuinePresent, false);
        atomic_store(&gGenuineChecked, true);
    }

    unsigned int installedMask = 0;

    if (!gAttemptedAttrs) {
        if (l8files_validate_attrs_for_type(mAttrs, &attrsArgChar)) {
            IMP rep = l8files_attrs_wrapper_for_char(attrsArgChar);
            if (rep != NULL) {
                l8files_swap_method(mAttrs, rep, &gOrigPersonaAttrsForType);
                installedMask |= (1U << 0);
            }
        } else {
            const char *enc = mAttrs != NULL ? method_getTypeEncoding(mAttrs) : NULL;
            os_log_error(OS_LOG_DEFAULT,
                         "l8files: +[UMUserPersonaAttributes personaAttributesForPersonaType:] "
                         "rejected encoding %{public}s",
                         enc != NULL ? enc : "(null)");
        }

        SEL attrsErrSel = sel_registerName("personaAttributesForPersonaType:withError:");
        Method mAttrsErr = class_getClassMethod(attrsCls, attrsErrSel);
        char attrsErrArgChar = '\0';
        if (l8files_validate_attrs_for_type_err(mAttrsErr, &attrsErrArgChar)) {
            IMP rep = l8files_attrs_err_wrapper_for_char(attrsErrArgChar);
            if (rep != NULL) {
                l8files_swap_method(mAttrsErr, rep, &gOrigPersonaAttrsForTypeWithErr);
                installedMask |= (1U << 1);
            }
        } else {
            const char *enc = mAttrsErr != NULL ? method_getTypeEncoding(mAttrsErr) : NULL;
            os_log_error(OS_LOG_DEFAULT,
                         "l8files: +[UMUserPersonaAttributes personaAttributesForPersonaType:withError:] "
                         "rejected encoding %{public}s",
                         enc != NULL ? enc : "(null)");
        }

        if (l8files_install_obj_method(attrsCls, true,
                                       "personaAttributesForPersonaUniqueString:",
                                       L8_SIG_OBJ_ARG, (IMP)l8_personaAttrsForUnique,
                                       &gOrigPersonaAttrsForUnique)) {
            installedMask |= (1U << 2);
        }
        if (l8files_install_obj_method(attrsCls, true,
                                       "personaAttributesForPersonaUniqueString:withError:",
                                       L8_SIG_OBJ_ERR_PTR, (IMP)l8_personaAttrsForUniqueWithError,
                                       &gOrigPersonaAttrsForUniqueWithErr)) {
            installedMask |= (1U << 3);
        }

        gAttemptedAttrs = true;
    }

    Class managerCls = objc_lookUpClass(l8files_manager_class_name());
    if (managerCls != Nil && !gAttemptedManager) {
        if (l8files_install_obj_method(managerCls, false,
                                       "listAllPersonaWithAttributes",
                                       L8_SIG_OBJ_GETTER, (IMP)l8_listAllPersonaWithAttributes,
                                       &gOrigListAllPersonas)) {
            installedMask |= (1U << 4);
        }
        if (l8files_install_obj_method(managerCls, false,
                                       "listAllPersonaAttributesWithError:",
                                       L8_SIG_ERR_PTR, (IMP)l8_listAllPersonaAttributesWithError,
                                       &gOrigListAllPersonasWithErr)) {
            installedMask |= (1U << 5);
        }
        gAttemptedManager = true;
    }

    Class personaCls = objc_lookUpClass(l8files_persona_class_name());
    if (personaCls != Nil && !gAttemptedPersona) {
        if (l8files_install_bool_method(personaCls, "isPersonalPersona",
                                        (IMP)l8_isPersonalPersona_B, (IMP)l8_isPersonalPersona_c,
                                        &gOrigIsPersonalPersona)) {
            installedMask |= (1U << 6);
        }
        if (l8files_install_bool_method(personaCls, "isDefaultPersona",
                                        (IMP)l8_isDefaultPersona_B, (IMP)l8_isDefaultPersona_c,
                                        &gOrigIsDefaultPersona)) {
            installedMask |= (1U << 7);
        }
        if (l8files_install_bool_method(personaCls, "isEnterprisePersona",
                                        (IMP)l8_isEnterprisePersona_B, (IMP)l8_isEnterprisePersona_c,
                                        &gOrigIsEnterprisePersona)) {
            installedMask |= (1U << 8);
        }
        if (l8files_install_bool_method(personaCls, "isSystemPersona",
                                        (IMP)l8_isSystemPersona_B, (IMP)l8_isSystemPersona_c,
                                        &gOrigIsSystemPersona)) {
            installedMask |= (1U << 9);
        }
        if (l8files_install_bool_method(personaCls, "isGuestPersona",
                                        (IMP)l8_isGuestPersona_B, (IMP)l8_isGuestPersona_c,
                                        &gOrigIsGuestPersona)) {
            installedMask |= (1U << 10);
        }
        if (l8files_install_bool_method(personaCls, "isDataSeparatedPersona",
                                        (IMP)l8_isDataSeparatedPersona_B,
                                        (IMP)l8_isDataSeparatedPersona_c,
                                        &gOrigIsDataSeparatedPersona)) {
            installedMask |= (1U << 11);
        }
        if (l8files_install_obj_method(personaCls, false,
                                       "userPersonaUniqueString",
                                       L8_SIG_OBJ_GETTER, (IMP)l8_userPersonaUniqueString,
                                       &gOrigUserPersonaUniqueString)) {
            installedMask |= (1U << 12);
        }

        Method mType = class_getInstanceMethod(personaCls, sel_registerName("userPersonaType"));
        if (mType != NULL) {
            char intChar = '\0';
            if (l8files_validate_int_getter(mType, &intChar)) {
                IMP typeRep = NULL;
                switch (intChar) {
                    case 'Q': typeRep = (IMP)l8_userPersonaType_Q; break;
                    case 'q': typeRep = (IMP)l8_userPersonaType_q; break;
                    case 'I': typeRep = (IMP)l8_userPersonaType_I; break;
                    case 'i': typeRep = (IMP)l8_userPersonaType_i; break;
                    default: break;
                }
                if (typeRep != NULL) {
                    l8files_swap_method(mType, typeRep, &gOrigUserPersonaType);
                    installedMask |= (1U << 13);
                }
            } else {
                const char *enc = method_getTypeEncoding(mType);
                os_log_error(OS_LOG_DEFAULT,
                             "l8files: -[UMUserPersona userPersonaType] rejected encoding %{public}s",
                             enc != NULL ? enc : "(null)");
            }
        }

        if (l8files_install_obj_method(personaCls, false,
                                       "copyCurrentPersonaContextWithError:",
                                       L8_SIG_ERR_PTR, (IMP)l8_copyCurrentPersonaContextWithError,
                                       &gOrigCopyPersonaCtx)) {
            installedMask |= (1U << 14);
        }
        if (l8files_install_obj_method(personaCls, false,
                                       "generateAndRestorePersonaContextWithPersonaUniqueString:",
                                       L8_SIG_OBJ_ARG, (IMP)l8_generatePersonaUnique,
                                       &gOrigGeneratePersonaUnique)) {
            installedMask |= (1U << 15);
        }
        if (l8files_install_obj_method(personaCls, false,
                                       "generateAndRestorePersonaContextWithIdentityString:",
                                       L8_SIG_OBJ_ARG, (IMP)l8_generatePersonaIdentity,
                                       &gOrigGeneratePersonaIdentity)) {
            installedMask |= (1U << 16);
        }
        if (l8files_install_obj_method(personaCls, false,
                                       "restorePersonaWithSavedPersonaContext:",
                                       L8_SIG_OBJ_ARG, (IMP)l8_restorePersonaWithSavedPersonaContext,
                                       &gOrigRestorePersonaCtx)) {
            installedMask |= (1U << 17);
        }
        if (l8files_install_obj_method(personaCls, false,
                                       "createPersonaContextForBackgroundProcessingWithPersonaUniqueString:",
                                       L8_SIG_OBJ_ARG, (IMP)l8_createBgPersonaUnique,
                                       &gOrigCreateBgPersonaUnique)) {
            installedMask |= (1U << 18);
        }
        if (l8files_install_obj_method(personaCls, false,
                                       "createPersonaContextForBackgroundProcessingWithIdentityString:",
                                       L8_SIG_OBJ_ARG, (IMP)l8_createBgPersonaIdentity,
                                       &gOrigCreateBgPersonaIdentity)) {
            installedMask |= (1U << 19);
        }
        gAttemptedPersona = true;
    }

    Class urlCls = objc_lookUpClass(l8files_url_class_name());
    if (urlCls != Nil) {
        if (!gAttemptedFpSharedDir) {
            SEL sharedDirSel = sel_registerName("fp_personaSharedDirectory");
            Method mSharedDir = class_getClassMethod(urlCls, sharedDirSel);
            if (mSharedDir != NULL) {
                if (l8files_validate_url_class_getter(mSharedDir)) {
                    l8files_swap_method(mSharedDir, (IMP)l8_fp_personaSharedDirectory,
                                        &gOrigFpSharedDir);
                    installedMask |= (1U << 20);
                } else {
                    const char *enc = method_getTypeEncoding(mSharedDir);
                    os_log_error(OS_LOG_DEFAULT,
                                 "l8files: +[NSURL fp_personaSharedDirectory] rejected encoding %{public}s",
                                 enc != NULL ? enc : "(null)");
                }
                gAttemptedFpSharedDir = true;
            }
        }

        if (!gAttemptedFpHomeDir) {
            SEL homeDirSel = sel_registerName("fp_homeDirectory");
            Method mHomeDir = class_getClassMethod(urlCls, homeDirSel);
            if (mHomeDir != NULL) {
                if (l8files_validate_url_class_getter(mHomeDir)) {
                    l8files_swap_method(mHomeDir, (IMP)l8_fp_homeDirectory,
                                        &gOrigFpHomeDir);
                    installedMask |= (1U << 21);
                } else {
                    const char *enc = method_getTypeEncoding(mHomeDir);
                    os_log_error(OS_LOG_DEFAULT,
                                 "l8files: +[NSURL fp_homeDirectory] rejected encoding %{public}s",
                                 enc != NULL ? enc : "(null)");
                }
                gAttemptedFpHomeDir = true;
            }
        }
    }

    const char *progNow = l8files_progname();
    bool isFileProviderD = (progNow != NULL && strcmp(progNow, "fileproviderd") == 0);
    if (isFileProviderD && !gAttemptedHostConfig) {
        Class hostConfigCls = objc_lookUpClass(l8files_host_config_class_name());
        if (hostConfigCls != Nil) {
            SEL setLaunchPersonaSel = sel_registerName("setLaunchPersona:");
            Method mSetLP = class_getInstanceMethod(hostConfigCls, setLaunchPersonaSel);
            if (mSetLP != NULL) {
                if (l8files_validate_void_obj_arg(mSetLP)) {
                    l8files_swap_method(mSetLP, (IMP)l8_setLaunchPersona,
                                        &gOrigSetLaunchPersona);
                    installedMask |= (1U << 22);
                } else {
                    const char *enc = method_getTypeEncoding(mSetLP);
                    os_log_error(OS_LOG_DEFAULT,
                                 "l8files: -[_EXHostConfiguration setLaunchPersona:] rejected encoding %{public}s",
                                 enc != NULL ? enc : "(null)");
                }
                gAttemptedHostConfig = true;
            }
        }
    }

    if (installedMask != 0) {
        const char *prog = l8files_progname();
        os_log(OS_LOG_DEFAULT,
               "l8files: installed hooks (mask=0x%x) in %{public}s (pid %d, marker=%d)",
               installedMask, prog != NULL ? prog : "?", getpid(),
               l8files_marker_enabled() ? 1 : 0);
    }

    BOOL allDone = gAttemptedAttrs && gAttemptedManager && gAttemptedPersona &&
                   gAttemptedFpSharedDir && gAttemptedFpHomeDir &&
                   (!isFileProviderD || gAttemptedHostConfig);
    if (allDone) {
        atomic_store(&gAllResolved, true);
    }
    pthread_mutex_unlock(&gInstallLock);
    return allDone;
}

#ifdef LITER8_FILES_TEST
static void l8files_restore_swizzled(Method m, IMP replacement, IMP orig) {
    if (m != NULL && orig != NULL && method_getImplementation(m) == replacement) {
        method_setImplementation(m, orig);
    }
}

static void l8files_reset_for_test(void) {
    pthread_mutex_lock(&gInstallLock);
    for (size_t i = gTestSwapCount; i > 0; i--) {
        L8FilesTestSwapRecord *rec = &gTestSwaps[i - 1];
        if (rec->origSlot != NULL) {
            l8files_restore_swizzled(rec->method, rec->replacement, *(rec->origSlot));
            *(rec->origSlot) = NULL;
        }
    }
    gTestSwapCount = 0;

    gOrigPersonaAttrsForType = NULL;
    gOrigPersonaAttrsForTypeWithErr = NULL;
    gOrigPersonaAttrsForUnique = NULL;
    gOrigPersonaAttrsForUniqueWithErr = NULL;
    gOrigListAllPersonas = NULL;
    gOrigListAllPersonasWithErr = NULL;
    gOrigIsPersonalPersona = NULL;
    gOrigIsDefaultPersona = NULL;
    gOrigIsEnterprisePersona = NULL;
    gOrigIsSystemPersona = NULL;
    gOrigIsGuestPersona = NULL;
    gOrigIsDataSeparatedPersona = NULL;
    gOrigUserPersonaUniqueString = NULL;
    gOrigUserPersonaType = NULL;
    gOrigCopyPersonaCtx = NULL;
    gOrigGeneratePersonaUnique = NULL;
    gOrigGeneratePersonaIdentity = NULL;
    gOrigRestorePersonaCtx = NULL;
    gOrigCreateBgPersonaUnique = NULL;
    gOrigCreateBgPersonaIdentity = NULL;
    gOrigFpSharedDir = NULL;
    gOrigFpHomeDir = NULL;
    gOrigSetLaunchPersona = NULL;

    gAttemptedAttrs = false;
    gAttemptedManager = false;
    gAttemptedPersona = false;
    gAttemptedFpSharedDir = false;
    gAttemptedFpHomeDir = false;
    gAttemptedHostConfig = false;

    t_in_attrs_hook = false;
    t_in_fp_hook = false;
    t_in_mgr_hook = false;
    t_in_persona_hook = false;
    t_in_adopt_hook = false;
    t_adopted_synthetic_depth = 0;
    t_saved_ctx_len = 0;

    atomic_store(&gGenuineChecked, false);
    atomic_store(&gGenuinePresent, false);
    atomic_store(&gLoggedGenuine, false);
    atomic_store(&gLoggedInvalidBase, false);
    atomic_store(&gLoggedSynth, false);
    atomic_store(&gLoggedFpDir, false);
    atomic_store(&gLoggedDropLaunchPersona, false);
    atomic_store(&gAllResolved, false);

    gTestAttrsClass = L8_FILES_ATTRS_CLASS;
    gTestPersonaClass = L8_FILES_PERSONA_CLASS;
    gTestManagerClass = L8_FILES_MANAGER_CLASS;
    gTestURLClass = L8_FILES_URL_CLASS;
    gTestHostConfigClass = L8_FILES_HOST_CONFIG_CLASS;
    gTestKPersonaFindByTypeFn = NULL;
    gTestKPersonaInfoFn = NULL;
    pthread_mutex_unlock(&gInstallLock);
}

static void l8files_set_test_classes(const char *attrs, const char *persona,
                                     const char *manager, const char *url) {
    pthread_mutex_lock(&gInstallLock);
    gTestAttrsClass = attrs != NULL ? attrs : L8_FILES_ATTRS_CLASS;
    gTestPersonaClass = persona != NULL ? persona : L8_FILES_PERSONA_CLASS;
    gTestManagerClass = manager != NULL ? manager : L8_FILES_MANAGER_CLASS;
    gTestURLClass = url != NULL ? url : L8_FILES_URL_CLASS;
    pthread_mutex_unlock(&gInstallLock);
}

static void l8files_set_test_host_config_class(const char *hostConfig) {
    pthread_mutex_lock(&gInstallLock);
    gTestHostConfigClass = hostConfig != NULL ? hostConfig : L8_FILES_HOST_CONFIG_CLASS;
    pthread_mutex_unlock(&gInstallLock);
}
#endif

#ifndef LITER8_FILES_TEST
static dispatch_queue_t gInstallQueue = NULL;

/* Pure C bounds-checked Mach-O parsing: the objc_addLoadImageFunc callback
 * runs while libobjc holds its internal runtime lock and must never touch ObjC. */
static bool l8files_is_target_image(const struct mach_header *header) {
    if (header == NULL || header->magic != MH_MAGIC_64) {
        return false;
    }
    const uint8_t *cmds_start =
        (const uint8_t *)header + sizeof(struct mach_header_64);
    const uint8_t *cmds_end = cmds_start + header->sizeofcmds;
    const struct load_command *command = (const struct load_command *)cmds_start;
    for (uint32_t i = 0; i < header->ncmds; i++) {
        if ((const uint8_t *)command + sizeof(struct load_command) > cmds_end) {
            return false;
        }
        if (command->cmdsize < sizeof(struct load_command) ||
            (const uint8_t *)command + command->cmdsize > cmds_end) {
            return false;
        }
        if (command->cmd == LC_ID_DYLIB &&
            command->cmdsize >= sizeof(struct dylib_command)) {
            const struct dylib_command *dylib = (const struct dylib_command *)command;
            uint32_t off = dylib->dylib.name.offset;
            if (off < command->cmdsize) {
                const char *name = (const char *)command + off;
                size_t rem = command->cmdsize - off;
                if (strnlen(name, rem) < rem) {
                    return strstr(name, "/UserManagement.framework/") != NULL ||
                           strstr(name, "/FileProvider.framework/") != NULL ||
                           strstr(name, "/ExtensionFoundation.framework/") != NULL ||
                           strstr(name, "/FileProviderDaemon.framework/") != NULL;
                }
            }
            return false;
        }
        command = (const struct load_command *)((const char *)command + command->cmdsize);
    }
    return false;
}

static void l8files_image_loaded(const struct mach_header *header);

static void l8files_deferred_install(void *context) {
    (void)context;
    @autoreleasepool {
        (void)l8files_install_if_ready();
        l8files_rearm_if_incomplete();
    }
}

static void l8files_image_loaded(const struct mach_header *header) {
    atomic_store(&gImageCallbackArmed, false);
    if (atomic_load(&gAllResolved) || !l8files_is_target_image(header)) {
        return;
    }
    dispatch_queue_t q = gInstallQueue;
    if (q != NULL) {
        dispatch_async_f(q, NULL, l8files_deferred_install);
    }
}

__attribute__((constructor))
static void l8files_init(void) {
    if (!l8files_is_allowed_process()) {
        return;
    }
    @autoreleasepool {
        gInstallQueue = dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0);
        (void)l8files_install_if_ready();
        l8files_rearm_if_incomplete();
    }
}
#endif
