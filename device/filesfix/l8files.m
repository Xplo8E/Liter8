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
 *     Files, Downloads, and MobileSafari (both in l8files.plist and at runtime
 *     via getprogname()).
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

#define L8FILES_LOAD_IMP(var) \
    ((IMP)__atomic_load_n((void *const *)&(var), __ATOMIC_ACQUIRE))

static pthread_mutex_t gInstallLock = PTHREAD_MUTEX_INITIALIZER;

static atomic_bool gGenuineChecked = ATOMIC_VAR_INIT(false);
static atomic_bool gGenuinePresent = ATOMIC_VAR_INIT(false);
static atomic_bool gLoggedGenuine = ATOMIC_VAR_INIT(false);
static atomic_bool gLoggedInvalidBase = ATOMIC_VAR_INIT(false);
static atomic_bool gLoggedSynth = ATOMIC_VAR_INIT(false);
static atomic_bool gLoggedFpDir = ATOMIC_VAR_INIT(false);
static atomic_bool gAllResolved = ATOMIC_VAR_INIT(false);

static bool gAttemptedAttrs = false;
static bool gAttemptedPersona = false;
static bool gAttemptedFpSharedDir = false;
static bool gAttemptedFpHomeDir = false;

static IMP gOrigPersonaAttrsForType = NULL;
static IMP gOrigPersonaAttrsForTypeWithErr = NULL;
static IMP gOrigIsPersonalPersona = NULL;
static IMP gOrigFpSharedDir = NULL;
static IMP gOrigFpHomeDir = NULL;

static _Thread_local bool t_in_attrs_hook = false;
static _Thread_local bool t_in_fp_hook = false;

#ifdef LITER8_FILES_TEST
static const char *gTestAttrsClass = L8_FILES_ATTRS_CLASS;
static const char *gTestPersonaClass = L8_FILES_PERSONA_CLASS;
static const char *gTestManagerClass = L8_FILES_MANAGER_CLASS;
static const char *gTestURLClass = L8_FILES_URL_CLASS;

static Method gSwizzledAttrsMethod = NULL;
static IMP gSwizzledAttrsReplacement = NULL;
static Method gSwizzledAttrsErrMethod = NULL;
static IMP gSwizzledAttrsErrReplacement = NULL;
static Method gSwizzledPersonalMethod = NULL;
static IMP gSwizzledPersonalReplacement = NULL;
static Method gSwizzledFpSharedMethod = NULL;
static IMP gSwizzledFpSharedReplacement = NULL;
static Method gSwizzledFpHomeMethod = NULL;
static IMP gSwizzledFpHomeReplacement = NULL;

static const char *l8files_attrs_class_name(void) { return gTestAttrsClass; }
static const char *l8files_persona_class_name(void) { return gTestPersonaClass; }
static const char *l8files_manager_class_name(void) { return gTestManagerClass; }
static const char *l8files_url_class_name(void) { return gTestURLClass; }
#else
static const char *l8files_attrs_class_name(void) { return L8_FILES_ATTRS_CLASS; }
static const char *l8files_persona_class_name(void) { return L8_FILES_PERSONA_CLASS; }
static const char *l8files_manager_class_name(void) { return L8_FILES_MANAGER_CLASS; }
static const char *l8files_url_class_name(void) { return L8_FILES_URL_CLASS; }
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
    static const char *const kAllowed[] = {
        "fileproviderd",
        "LocalStorageFileProvider",
        "Files",
        "Downloads",
        "MobileSafari",
    };
    for (size_t i = 0; i < sizeof(kAllowed) / sizeof(kAllowed[0]); i++) {
        if (strcmp(prog, kAllowed[i]) == 0) {
            return true;
        }
    }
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

static void l8files_call_obj_setter(id obj, const char *selName, id value) {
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
    if (!l8files_is_obj_encoding(arg2)) {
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

static NSString *l8files_resolved_persona_unique_string(void) {
    id persona = l8files_current_persona();
    NSString *unique = l8files_string_property(persona, "userPersonaUniqueString");
    if (unique != nil && [unique length] > 0) {
        return unique;
    }
    return L8_FILES_FALLBACK_UUID;
}

static id l8files_synthesize_persona_attrs(id selfOrClass) {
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

    NSString *unique = l8files_resolved_persona_unique_string();
    l8files_call_obj_setter(attrs, "setUserPersonaUniqueString:", unique);
    l8files_call_int_setter(attrs, "setUserPersonaType:", 0);
    l8files_call_bool_setter(attrs, "setIsPersonalPersona:", YES);

    NSString *home = l8files_fallback_home_path();
    if (home != nil && [home length] > 0) {
        NSURL *layoutURL = [NSURL fileURLWithPath:home isDirectory:YES];
        if (layoutURL != nil) {
            l8files_call_obj_setter(attrs, "setPersonaLayoutPathURL:", layoutURL);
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

static BOOL l8files_is_personal_persona_fallback(id self, BOOL orig) {
    if (orig) {
        return YES;
    }
    if (self == nil) {
        return NO;
    }
    if (l8files_bool_property(self, "isEnterprisePersona") ||
        l8files_bool_property(self, "isGuestPersona") ||
        l8files_bool_property(self, "isSystemPersona")) {
        return NO;
    }
    return YES;
}

static BOOL l8_isPersonalPersona_B(id self, SEL _cmd) {
    typedef BOOL (*Fn)(id, SEL);
    Fn origFn = (Fn)L8FILES_LOAD_IMP(gOrigIsPersonalPersona);
    BOOL orig = origFn(self, _cmd);
    if (!l8files_is_allowed_process() || !l8files_marker_enabled()) {
        return orig;
    }
    return l8files_is_personal_persona_fallback(self, orig);
}

static signed char l8_isPersonalPersona_c(id self, SEL _cmd) {
    typedef signed char (*Fn)(id, SEL);
    Fn origFn = (Fn)L8FILES_LOAD_IMP(gOrigIsPersonalPersona);
    signed char orig = origFn(self, _cmd);
    if (!l8files_is_allowed_process() || !l8files_marker_enabled()) {
        return orig;
    }
    return l8files_is_personal_persona_fallback(self, orig != 0) ? 1 : 0;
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

static void l8files_swap_method(Method m, IMP replacement, IMP *outOriginal
#ifdef LITER8_FILES_TEST
                                , Method *outSwizzledMethod, IMP *outSwizzledReplacement
#endif
) {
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
    if (outSwizzledMethod != NULL) *outSwizzledMethod = m;
    if (outSwizzledReplacement != NULL) *outSwizzledReplacement = replacement;
#endif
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

    int installedMask = 0;

    if (!gAttemptedAttrs) {
        if (l8files_validate_attrs_for_type(mAttrs, &attrsArgChar)) {
            IMP rep = l8files_attrs_wrapper_for_char(attrsArgChar);
            if (rep != NULL) {
                l8files_swap_method(mAttrs, rep, &gOrigPersonaAttrsForType
#ifdef LITER8_FILES_TEST
                                    , &gSwizzledAttrsMethod, &gSwizzledAttrsReplacement
#endif
                );
                installedMask |= 1;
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
                l8files_swap_method(mAttrsErr, rep, &gOrigPersonaAttrsForTypeWithErr
#ifdef LITER8_FILES_TEST
                                    , &gSwizzledAttrsErrMethod, &gSwizzledAttrsErrReplacement
#endif
                );
                installedMask |= 2;
            }
        } else {
            const char *enc = mAttrsErr != NULL ? method_getTypeEncoding(mAttrsErr) : NULL;
            os_log_error(OS_LOG_DEFAULT,
                         "l8files: +[UMUserPersonaAttributes personaAttributesForPersonaType:withError:] "
                         "rejected encoding %{public}s",
                         enc != NULL ? enc : "(null)");
        }

        gAttemptedAttrs = true;
    }

    Class personaCls = objc_lookUpClass(l8files_persona_class_name());
    if (personaCls != Nil && !gAttemptedPersona) {
        SEL personalSel = sel_registerName("isPersonalPersona");
        Method mPersonal = class_getInstanceMethod(personaCls, personalSel);
        char retChar = '\0';
        if (l8files_validate_is_personal(mPersonal, &retChar)) {
            IMP rep = (retChar == 'B') ? (IMP)l8_isPersonalPersona_B
                                       : (IMP)l8_isPersonalPersona_c;
            l8files_swap_method(mPersonal, rep, &gOrigIsPersonalPersona
#ifdef LITER8_FILES_TEST
                                , &gSwizzledPersonalMethod, &gSwizzledPersonalReplacement
#endif
            );
            installedMask |= 4;
        } else {
            const char *enc = mPersonal != NULL ? method_getTypeEncoding(mPersonal) : NULL;
            os_log_error(OS_LOG_DEFAULT,
                         "l8files: -[UMUserPersona isPersonalPersona] rejected encoding %{public}s",
                         enc != NULL ? enc : "(null)");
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
                                        &gOrigFpSharedDir
#ifdef LITER8_FILES_TEST
                                        , &gSwizzledFpSharedMethod, &gSwizzledFpSharedReplacement
#endif
                    );
                    installedMask |= 8;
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
                                        &gOrigFpHomeDir
#ifdef LITER8_FILES_TEST
                                        , &gSwizzledFpHomeMethod, &gSwizzledFpHomeReplacement
#endif
                    );
                    installedMask |= 16;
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

    if (installedMask != 0) {
        const char *prog = l8files_progname();
        os_log(OS_LOG_DEFAULT,
               "l8files: installed hooks (mask=0x%x) in %{public}s (pid %d, marker=%d)",
               installedMask, prog != NULL ? prog : "?", getpid(),
               l8files_marker_enabled() ? 1 : 0);
    }

    BOOL allDone = gAttemptedAttrs && gAttemptedPersona &&
                   gAttemptedFpSharedDir && gAttemptedFpHomeDir;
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
    l8files_restore_swizzled(gSwizzledAttrsMethod, gSwizzledAttrsReplacement,
                             gOrigPersonaAttrsForType);
    l8files_restore_swizzled(gSwizzledAttrsErrMethod, gSwizzledAttrsErrReplacement,
                             gOrigPersonaAttrsForTypeWithErr);
    l8files_restore_swizzled(gSwizzledPersonalMethod, gSwizzledPersonalReplacement,
                             gOrigIsPersonalPersona);
    l8files_restore_swizzled(gSwizzledFpSharedMethod, gSwizzledFpSharedReplacement,
                             gOrigFpSharedDir);
    l8files_restore_swizzled(gSwizzledFpHomeMethod, gSwizzledFpHomeReplacement,
                             gOrigFpHomeDir);

    gSwizzledAttrsMethod = NULL;
    gSwizzledAttrsReplacement = NULL;
    gSwizzledAttrsErrMethod = NULL;
    gSwizzledAttrsErrReplacement = NULL;
    gSwizzledPersonalMethod = NULL;
    gSwizzledPersonalReplacement = NULL;
    gSwizzledFpSharedMethod = NULL;
    gSwizzledFpSharedReplacement = NULL;
    gSwizzledFpHomeMethod = NULL;
    gSwizzledFpHomeReplacement = NULL;

    gOrigPersonaAttrsForType = NULL;
    gOrigPersonaAttrsForTypeWithErr = NULL;
    gOrigIsPersonalPersona = NULL;
    gOrigFpSharedDir = NULL;
    gOrigFpHomeDir = NULL;

    gAttemptedAttrs = false;
    gAttemptedPersona = false;
    gAttemptedFpSharedDir = false;
    gAttemptedFpHomeDir = false;

    atomic_store(&gGenuineChecked, false);
    atomic_store(&gGenuinePresent, false);
    atomic_store(&gLoggedGenuine, false);
    atomic_store(&gLoggedInvalidBase, false);
    atomic_store(&gLoggedSynth, false);
    atomic_store(&gLoggedFpDir, false);
    atomic_store(&gAllResolved, false);

    gTestAttrsClass = L8_FILES_ATTRS_CLASS;
    gTestPersonaClass = L8_FILES_PERSONA_CLASS;
    gTestManagerClass = L8_FILES_MANAGER_CLASS;
    gTestURLClass = L8_FILES_URL_CLASS;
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
                           strstr(name, "/FileProvider.framework/") != NULL;
                }
            }
            return false;
        }
        command = (const struct load_command *)((const char *)command + command->cmdsize);
    }
    return false;
}

static void l8files_deferred_install(void *context) {
    (void)context;
    @autoreleasepool {
        (void)l8files_install_if_ready();
    }
}

static void l8files_image_loaded(const struct mach_header *header) {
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
        if (!l8files_install_if_ready()) {
            objc_addLoadImageFunc(l8files_image_loaded);
        }
    }
}
#endif
