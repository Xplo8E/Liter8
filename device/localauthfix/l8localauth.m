/*
 * l8localauth.dylib - scoped domestic software passcode and SEP-less fallback.
 *
 * Scoped strictly to SpringBoard, Preferences, and coreauthd (via
 * l8localauth.plist and runtime getprogname() guards). Remains 100% dormant
 * unless /private/var/jb/.liter8-localauth exists as a root-owned regular
 * file not writable by group or others.
 */
#define __STDC_WANT_LIB_EXT1__ 1
#import <Foundation/Foundation.h>
#import <objc/message.h>
#import <objc/runtime.h>

#import "l8_hooking.h"
#import "l8_acm_core.h"
#import "l8_passcode_store.h"

#include <dispatch/dispatch.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <notify.h>
#include <os/log.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

extern const char *_Block_signature(void *aBlock);

#ifndef LITER8_LOCALAUTH_TEST
extern void objc_addLoadImageFunc(void (*func)(const struct mach_header *header));
#endif

pthread_mutex_t gL8SwizzleLock = PTHREAD_MUTEX_INITIALIZER;

#ifdef LITER8_LOCALAUTH_TEST
static const char *gL8TestProgname = NULL;
void l8_set_test_progname(const char *name) {
    gL8TestProgname = name;
}
const char *l8_progname(void) {
    return gL8TestProgname != NULL ? gL8TestProgname : getprogname();
}
#else
const char *l8_progname(void) {
    return getprogname();
}
#endif

static NSString *const kL8LADomain = @"com.apple.LocalAuthentication";
static const NSInteger kL8PasscodeNotSet = -5;
static const NSInteger kL8ACMNoCredential = -3;
static const NSInteger kL8PolicyDeviceOwnerAuth = 2;
static const NSInteger kL8PolicyDeviceOwnerAuthWithBiometrics = 1;
static const NSInteger kL8PolicyStockholm = 1004;
static const NSInteger kL8OptionNotInteractive = 1000;
static const NSInteger kL8OptionPasscodeScreenStyle = 1033;
static const NSInteger kL8OptionCheckOnly = 1096;
static const NSInteger kL8EventPasscode = 2;
static const NSInteger kL8ErrorNotInteractive = -1004;
static const NSInteger kL8ErrorInternal = -1000;
static const NSInteger kL8ErrorBiometryNotEnrolled = -7;

typedef void (^PolicyReply)(id result, NSError *error);
typedef void (^AccessReply)(BOOL success, NSError *error);
typedef void (*EvaluateIMP)(id, SEL, NSInteger, NSDictionary *, PolicyReply);
typedef id (*EvaluateSyncIMP)(id, SEL, NSInteger, NSDictionary *, NSError **);
typedef BOOL (*CanEvaluateIMP)(id, SEL, NSInteger, NSError **);
typedef void (*AccessIMP)(id, SEL, CFTypeRef, NSInteger, NSString *, AccessReply);
typedef void (*AccessOptionsIMP)(id, SEL, CFTypeRef, NSInteger, NSDictionary *, PolicyReply);
typedef id (*AccessSyncIMP)(id, SEL, CFTypeRef, NSInteger, NSDictionary *, NSError **);

static IMP gOriginalEvaluate;
static IMP gOriginalEvaluateSync;
static IMP gOriginalCanEvaluate;
static IMP gOriginalAccess;
static IMP gOriginalAccessOptions;
static IMP gOriginalAccessSync;

static IMP gOriginalUserHelperPasscodeSet;
static IMP gOriginalHelperPasscodeSet;
static IMP gOriginalHelperVerifyPasscode;
static IMP gOriginalHelperPasscodeType;
static IMP gOriginalHelperPasscodeScreenStyle;
static IMP gOriginalDaemonEvaluatePolicy;

static IMP gOriginalMCAdapterHasPasscode;
static IMP gOriginalMCAdapterPasscodeType;
static IMP gOriginalMCAdapterCanChangePasscode;
static IMP gOriginalMCAdapterCanRemovePasscode;
static IMP gOriginalMCAdapterChangePasscode;
static IMP gOriginalMCAdapterChangePasscodeSkip;
static IMP gOriginalMCAdapterChangePasscode2Arg;
static IMP gOriginalMCAdapterVerifyReqErr;
static IMP gOriginalMCAdapterVerifyReqBool;
static IMP gOriginalMCAdapterVerifyReqNoArg;

static IMP gOriginalLAAdapterCanRemovePasscode;
static IMP gOriginalCDPAdapterReportChange;

static IMP gOriginalMKBAdapterVerifyErr;
static IMP gOriginalMKBAdapterVerifyBool;
static IMP gOriginalMKBAdapterVerifyCtxErr;
static IMP gOriginalMKBAdapterVerifyCtxBool;
static IMP gOriginalMKBAdapterVerifyUserCtxErr;
static IMP gOriginalMKBAdapterVerifyUserCtxBool;
static IMP gOriginalMKBAdapterVerifyOptsErr;
static IMP gOriginalMKBAdapterVerifyOptsBool;
static IMP gOriginalMKBAdapterVerifyCtxOptsErr;
static IMP gOriginalMKBAdapterVerifyCtxOptsBool;
static IMP gOriginalMKBAdapterIsLockedOut;
static IMP gOriginalMKBAdapterIsLockedOutForUser;
static IMP gOriginalMKBAdapterBackoffTimeout;
static IMP gOriginalMKBAdapterBackoffTimeoutForUser;
static IMP gOriginalMKBAdapterFailedAttempts;
static IMP gOriginalMKBAdapterFailedAttemptsForUser;

static IMP gOriginalCurrentServiceHasPasscode;
static IMP gOriginalCurrentServicePasscodeType;

static IMP gOriginalMCIsPasscodeSet;
static IMP gOriginalMCUnlockScreenType;
static IMP gOriginalMCUnlockScreenTypeSimple;
static IMP gOriginalMCUnlockScreenTypeUser;
static IMP gOriginalMCConstraints;
static IMP gOriginalMCConstraintsCtx;
static IMP gOriginalMCChangeFromTo;
static IMP gOriginalMCChangeFromToSkip;
static IMP gOriginalMCChangeCtxSkip;
static IMP gOriginalMCChangeCtx;

static IMP gOriginalAuthDTOAuthorize;
static IMP gOriginalAuthDTOPasscodeChange;
static IMP gOriginalAuthDTOPasscodeRemoval;
static IMP gOriginalAuthDTOPasscodeVerification;
static IMP gOriginalAuthDTOPasscodeRecovery;
static IMP gOriginalAuthDTOOperation;

static IMP gOriginalDTOFeatureEnabled;
static IMP gOriginalDTOFeatureAvailable;
static IMP gOriginalDTOStrictModeEnabled;
static IMP gOriginalDTOArmRequest3;
static IMP gOriginalDTOArmRequest4;

static IMP gOriginalSEPParserRatchetState;
static IMP gOriginalSEPParserWatchdogPack;
static IMP gOriginalSEPParserGracePeriod;
static IMP gOriginalSEPParserTimerConfig;

static IMP gOriginalDevicePINLengthInt;
static IMP gOriginalDevicePINLengthLong;
static IMP gOriginalDevicePINIsNumeric;
static IMP gOriginalDevicePINSimplePIN;

static atomic_bool gLAFInstalled = ATOMIC_VAR_INIT(false);

#ifndef L8_LA_CONTEXT_CLASS
#define L8_LA_CONTEXT_CLASS "LAContext"
#endif

/* --- LAContext SEP-less ACM -3 -> -5 translation (only when unset) --- */

static BOOL is_sep_less_acm_failure(NSError *error) {
    if (error == nil || error.code != -1000 || ![error.domain isEqualToString:kL8LADomain]) {
        return NO;
    }
    id detail = error.userInfo[NSDebugDescriptionErrorKey];
    if (![detail isKindOfClass:[NSString class]]) return NO;
    NSString *text = (NSString *)detail;
    if (![text containsString:@"ACM verification"]) return NO;
    NSRange marker = [text rangeOfString:@"failed: "];
    if (marker.location == NSNotFound) return NO;
    NSScanner *scanner =
        [NSScanner scannerWithString:[text substringFromIndex:NSMaxRange(marker)]];
    NSInteger status = 0;
    return [scanner scanInteger:&status] && status == kL8ACMNoCredential;
}

static NSError *translated(NSError *error) {
    if (!is_sep_less_acm_failure(error)) return error;
    return [NSError errorWithDomain:kL8LADomain code:kL8PasscodeNotSet userInfo:nil];
}

static BOOL l8_should_translate_lacontext(void) {
    return l8_is_allowed_process() && l8_marker_enabled() &&
           !l8_passcode_store_is_set();
}

static void l8_evaluate(id self, SEL sel, NSInteger policy,
                        NSDictionary *options, PolicyReply reply) {
    EvaluateIMP orig = (EvaluateIMP)L8_LOAD_IMP(gOriginalEvaluate);
    if (reply == nil || !l8_should_translate_lacontext()) {
        orig(self, sel, policy, options, reply);
        return;
    }
    orig(self, sel, policy, options, ^(id result, NSError *error) {
        reply(result, result != nil ? error : translated(error));
    });
}

static id l8_evaluateSync(id self, SEL sel, NSInteger policy,
                          NSDictionary *options, NSError **error) {
    EvaluateSyncIMP orig = (EvaluateSyncIMP)L8_LOAD_IMP(gOriginalEvaluateSync);
    if (!l8_should_translate_lacontext()) return orig(self, sel, policy, options, error);
    NSError *native = nil;
    id result = orig(self, sel, policy, options, error ? &native : NULL);
    if (error) *error = result != nil ? native : translated(native);
    return result;
}

static BOOL l8_canEvaluate(id self, SEL sel, NSInteger policy, NSError **error) {
    CanEvaluateIMP orig = (CanEvaluateIMP)L8_LOAD_IMP(gOriginalCanEvaluate);
    if (!l8_should_translate_lacontext()) return orig(self, sel, policy, error);
    NSError *native = nil;
    BOOL ok = orig(self, sel, policy, error ? &native : NULL);
    if (error) *error = ok ? native : translated(native);
    return ok;
}

static void l8_access(id self, SEL sel, CFTypeRef accessControl, NSInteger operation,
                      NSString *reason, AccessReply reply) {
    AccessIMP orig = (AccessIMP)L8_LOAD_IMP(gOriginalAccess);
    if (reply == nil || !l8_should_translate_lacontext()) {
        orig(self, sel, accessControl, operation, reason, reply);
        return;
    }
    orig(self, sel, accessControl, operation, reason, ^(BOOL success, NSError *error) {
        reply(success, success ? error : translated(error));
    });
}

static void l8_accessOptions(id self, SEL sel, CFTypeRef accessControl, NSInteger operation,
                             NSDictionary *options, PolicyReply reply) {
    AccessOptionsIMP orig = (AccessOptionsIMP)L8_LOAD_IMP(gOriginalAccessOptions);
    if (reply == nil || !l8_should_translate_lacontext()) {
        orig(self, sel, accessControl, operation, options, reply);
        return;
    }
    orig(self, sel, accessControl, operation, options, ^(id result, NSError *error) {
        reply(result, result != nil ? error : translated(error));
    });
}

static id l8_accessSync(id self, SEL sel, CFTypeRef accessControl, NSInteger operation,
                        NSDictionary *options, NSError **error) {
    AccessSyncIMP orig = (AccessSyncIMP)L8_LOAD_IMP(gOriginalAccessSync);
    if (!l8_should_translate_lacontext()) {
        return orig(self, sel, accessControl, operation, options, error);
    }
    NSError *native = nil;
    id result = orig(self, sel, accessControl, operation, options, error ? &native : NULL);
    if (error) *error = result != nil ? native : translated(native);
    return result;
}

/* --- LACPasscodeHelper / LACPasscodeUserHelper --- */

static BOOL l8_passcode_set_replacement(id self, SEL sel, unsigned int userId, id *error,
                                        IMP original) {
    if (!l8_is_allowed_process() || !l8_marker_enabled()) {
        return ((BOOL (*)(id, SEL, unsigned int, id *))original)(self, sel, userId, error);
    }
    if (l8_passcode_store_is_set()) {
        if (error != NULL) *error = nil;
        return YES;
    }
    if (error != NULL) {
        *error = l8_make_lac_error(kL8PasscodeNotSet, @"Passcode not set.");
    }
    return NO;
}

static BOOL l8_userHelperPasscodeSet(id self, SEL sel, unsigned int userId, id *error) {
    return l8_passcode_set_replacement(self, sel, userId, error,
                                       L8_LOAD_IMP(gOriginalUserHelperPasscodeSet));
}

static BOOL l8_coreauthd_domestic_passcode_active(void) {
    return (l8_is_coreauthd_process() || l8_is_localauthui_process()) &&
           l8_marker_enabled() && l8_passcode_store_is_set();
}

static long l8_helperPasscodeType(id self, SEL sel) {
    if (l8_coreauthd_domestic_passcode_active()) {
        uint32_t ptype = 0;
        if (l8_passcode_store_get_meta(&ptype, NULL, NULL, NULL) == L8_PC_OK) {
            /* Verified against 24B156 -[LACManagedConfiguration passcodeType]:
             *   0=none, 1=simple-4, 2=simple-6, 3=custom numeric, 4=alphanumeric */
            switch (ptype) {
                case L8_PC_TYPE_SIMPLE_4:
                    return 1;
                case L8_PC_TYPE_SIMPLE_6:
                    return 2;
                case L8_PC_TYPE_CUSTOM_NUMERIC:
                    return 3;
                case L8_PC_TYPE_CUSTOM_ALPHANUMERIC:
                    return 4;
                default:
                    break;
            }
        }
    }
    IMP orig = L8_LOAD_IMP(gOriginalHelperPasscodeType);
    return orig != NULL ? ((long (*)(id, SEL))orig)(self, sel) : 0;
}

static long l8_helperPasscodeScreenStyle(id self, SEL sel, long policy,
                                         id options, BOOL darkInterface) {
    if (l8_coreauthd_domestic_passcode_active()) {
        if (options != nil && [options isKindOfClass:[NSDictionary class]]) {
            id explicitStyle = [(NSDictionary *)options
                objectForKey:[NSNumber numberWithInteger:kL8OptionPasscodeScreenStyle]];
            if (explicitStyle != nil &&
                [explicitStyle isKindOfClass:[NSNumber class]]) {
                return (long)[(NSNumber *)explicitStyle integerValue];
            }
        }
        /* Matches 24B156 LACPasscodeHelper passcodeScreenStyleWithPolicy:options:darkInterface:
         * (Light=0, Dark=1; Stockholm=1004 inverts darkInterface). */
        BOOL isStockholm = (policy == kL8PolicyStockholm);
        return ((darkInterface ? YES : NO) != isStockholm) ? 1 : 0;
    }
    IMP orig = L8_LOAD_IMP(gOriginalHelperPasscodeScreenStyle);
    return orig != NULL
               ? ((long (*)(id, SEL, long, id, BOOL))orig)(self, sel, policy, options,
                                                           darkInterface)
               : 0;
}

static int l8_verify_passcode_arg(id passcodeArg, uint32_t *outRemaining);

static long l8_helperVerifyPasscode(id self, SEL sel, id request) {
    if (!l8_coreauthd_domestic_passcode_active()) {
        IMP orig = L8_LOAD_IMP(gOriginalHelperVerifyPasscode);
        return orig != NULL ? ((long (*)(id, SEL, id))orig)(self, sel, request) : 3;
    }
    /* Return enum verified against 24B156 -[MechanismPasscode enterPassphrase:reply:]:
     *   0 = success (actionSuccess)
     *   1 = wrong passcode (actionFailure)
     *   2 = locked out / backoff (actionFailureWithBackoffResult)
     *   3 = internal error (LACErrorCodeInternal) */
    uint32_t rem = 0;
    int rc = l8_verify_passcode_arg(request, &rem);
    switch (rc) {
        case L8_PC_OK:
            return 0;
        case L8_PC_WRONG:
            return rem > 0 ? 2 : 1;
        case L8_PC_LOCKED_OUT:
            return 2;
        case L8_PC_NOT_SET:
        case L8_PC_ERR:
        default:
            return 3;
    }
}

/* --- ContextPluginACM evaluatePolicy (coreauthd only) --- */

static BOOL l8_dict_bool_option(id options, NSInteger key) {
    if (options == nil || ![options isKindOfClass:[NSDictionary class]]) return NO;
    id val = [(NSDictionary *)options
        objectForKey:[NSNumber numberWithInteger:key]];
    if (val == nil || ![val respondsToSelector:@selector(boolValue)]) return NO;
    return [val boolValue];
}

static NSDictionary *l8_request_options(id request) {
    SEL optsSel = sel_registerName("options");
    if (request == nil || ![request respondsToSelector:optsSel]) return nil;
    id reqOpts = ((id (*)(id, SEL))objc_msgSend)(request, optsSel);
    return [reqOpts isKindOfClass:[NSDictionary class]] ? (NSDictionary *)reqOpts : nil;
}

static NSDictionary *l8_merged_options(id options, NSDictionary *reqOpts) {
    NSDictionary *callOpts = [options isKindOfClass:[NSDictionary class]]
                                 ? (NSDictionary *)options
                                 : nil;
    if (callOpts == nil && reqOpts == nil) return @{};
    if (callOpts == nil) return reqOpts;
    if (reqOpts == nil) return callOpts;
    NSMutableDictionary *merged = [NSMutableDictionary dictionaryWithDictionary:reqOpts];
    [merged addEntriesFromDictionary:callOpts];
    return merged;
}

static id l8_get_object_ivar(id obj, const char *ivarName) {
    if (obj == nil || ivarName == NULL) return nil;
    Ivar iv = class_getInstanceVariable(object_getClass(obj), ivarName);
    if (iv == NULL) return nil;
    const char *enc = ivar_getTypeEncoding(iv);
    if (enc == NULL || enc[0] != '@') return nil;
    return object_getIvar(obj, iv);
}

/* Interactive = a UI delegate is present and the caller did not ask for
 * interactionNotAllowed. canEvaluatePolicy: sends 1000=1; evaluatePolicy:
 * with interactionNotAllowed=YES sends 1000=1 too (via request.options). */
static BOOL l8_daemon_request_is_interactive(id options, id uiDelegate,
                                             NSDictionary *reqOpts) {
    return uiDelegate != nil &&
           !l8_dict_bool_option(options, kL8OptionNotInteractive) &&
           !l8_dict_bool_option(reqOpts, kL8OptionNotInteractive);
}

/* Policy 1 (biometrics) has no domestic Face ID enrollment: keybag slot 0 is
 * unloaded, so ACM fails with -3. Fail closed as not-enrolled (-7) so clients
 * offer the passcode instead of reporting an ACM error (-1000). Applies to the
 * canEvaluatePolicy: probe and to non-interactive callers; an interactive
 * request keeps the stock path (which still fails closed at -1000 / -3). */
static BOOL l8_daemon_biometry_unavailable_reply(long policy, id options,
                                                 id uiDelegate, id request) {
    if (policy != kL8PolicyDeviceOwnerAuthWithBiometrics) return NO;
    return !l8_daemon_request_is_interactive(options, uiDelegate,
                                             l8_request_options(request));
}

static void l8_daemon_evaluatePolicy(id self, SEL sel, long policy, id options,
                                     id uiDelegate, id request, id reply) {
    IMP orig = L8_LOAD_IMP(gOriginalDaemonEvaluatePolicy);
    if (l8_coreauthd_domestic_passcode_active() && reply != nil &&
        l8_daemon_biometry_unavailable_reply(policy, options, uiDelegate,
                                             request)) {
        ((void (^)(id, id))reply)(
            nil, l8_make_lac_error(kL8ErrorBiometryNotEnrolled,
                                   @"Biometry is not enrolled."));
        return;
    }
    if (!l8_coreauthd_domestic_passcode_active() || reply == nil ||
        policy != kL8PolicyDeviceOwnerAuth) {
        if (orig != NULL) {
            ((void (*)(id, SEL, long, id, id, id, id))orig)(
                self, sel, policy, options, uiDelegate, request, reply);
        }
        return;
    }

    NSDictionary *reqOpts = l8_request_options(request);
    BOOL notInteractive = l8_dict_bool_option(options, kL8OptionNotInteractive) ||
                          l8_dict_bool_option(reqOpts, kL8OptionNotInteractive);
    /* Verified in 24B156 -[LAContext canEvaluatePolicy:error:] (keys 1000=1,
     * 1096=1) vs evaluatePolicy: with interactionNotAllowed=YES (only 1000=1,
     * via request.options, no 1096). Require 1096 so non-interactive
     * evaluatePolicy:2 fails closed with LAErrorNotInteractive (-1004). */
    BOOL checkOnly = l8_dict_bool_option(options, kL8OptionCheckOnly) ||
                     l8_dict_bool_option(reqOpts, kL8OptionCheckOnly);

    /* Check-only alone does not mean preflight: evaluatePolicy: carries the
     * caller's options too (observed live: 1096=1 with 2="reason", no 1000),
     * and answering that with @{} is silent authentication. Only
     * canEvaluatePolicy: (1000=1 plus 1096=1) is a preflight. */
    if (checkOnly && notInteractive) {
        /* Preflight (canEvaluatePolicy:2) succeeds with an empty result dict
         * without touching hardware ACM (which fails with -1000 / ACM -3 when
         * keybag slot 0 is unloaded). */
        ((void (^)(id, id))reply)(@{}, nil);
        return;
    }

    /* Interactive evaluatePolicy: carries no per-call uiDelegate unless the
     * client registered one; coreauthd still builds its built-in mechanism UI
     * for nil. Only an explicit interactionNotAllowed request is non-interactive. */
    if (notInteractive) {
        ((void (^)(id, id))reply)(
            nil, l8_make_lac_error(kL8ErrorNotInteractive, @"User interaction required."));
        return;
    }

    id mechMgr = l8_get_object_ivar(self, "_mechanismManager");
    id authMgr = l8_get_object_ivar(self, "_authenticationManager");
    Class recordCls = objc_lookUpClass("ACMContextRecord");
    SEL acmContextSel = sel_registerName("acmContext");
    SEL initRecSel = sel_registerName("initWithACMContext:contextExternalizer:");
    SEL loadMechSel = sel_registerName("loadMechanism:initParams:request:error:");
    SEL buildUiSel = sel_registerName(
        "_buildUiForMechanism:policy:internalInfo:uiDelegate:request:error:");
    SEL authReqSel = sel_registerName(
        "authenticateForRequest:uiDelegate:mechanism:reply:");

    if (mechMgr == nil || authMgr == nil || recordCls == Nil ||
        ![self respondsToSelector:acmContextSel] ||
        ![recordCls instancesRespondToSelector:initRecSel] ||
        ![mechMgr respondsToSelector:loadMechSel] ||
        ![mechMgr respondsToSelector:buildUiSel] ||
        ![authMgr respondsToSelector:authReqSel]) {
        if (orig != NULL) {
            ((void (*)(id, SEL, long, id, id, id, id))orig)(
                self, sel, policy, options, uiDelegate, request, reply);
        } else {
            ((void (^)(id, id))reply)(
                nil, l8_make_lac_error(kL8ErrorInternal,
                                       @"Passcode mechanism wiring unavailable."));
        }
        return;
    }

    void *acmHandle = ((void *(*)(id, SEL))objc_msgSend)(self, acmContextSel);
    if (acmHandle == NULL) {
        if (orig != NULL) {
            ((void (*)(id, SEL, long, id, id, id, id))orig)(
                self, sel, policy, options, uiDelegate, request, reply);
        } else {
            ((void (^)(id, id))reply)(
                nil, l8_make_lac_error(kL8ErrorInternal, @"ACM context unavailable."));
        }
        return;
    }

    unsigned int uid = 501u;
    SEL clientSel = sel_registerName("client");
    SEL uidSel = sel_registerName("userId");
    if (request != nil && [request respondsToSelector:clientSel]) {
        id client = ((id (*)(id, SEL))objc_msgSend)(request, clientSel);
        if (client != nil && [client respondsToSelector:uidSel]) {
            uid = ((unsigned int (*)(id, SEL))objc_msgSend)(client, uidSel);
        }
    }

    id record = ((id (*)(id, SEL, void *, id))objc_msgSend)(
        [recordCls alloc], initRecSel, acmHandle, self);
    if (record == nil) {
        ((void (^)(id, id))reply)(
            nil, l8_make_lac_error(kL8ErrorInternal,
                                   @"Failed to initialize ACMContextRecord."));
        return;
    }

    NSDictionary *params = @{
        @"AcmContextRecord": record,
        @"UserId": [NSNumber numberWithUnsignedInt:uid],
    };
    /* MechanismUI forwards internalInfo over XPC to LocalAuthenticationUIService,
     * so it must contain only XPC/NSCoding-safe values. The ACMContextRecord is
     * carried only in loadMechanism's initParams. */
    NSDictionary *internalInfo = @{
        @"UserId": [NSNumber numberWithUnsignedInt:uid],
        @"Options": l8_merged_options(options, reqOpts),
    };
    [record release];

    NSError *mechErr = nil;
    id passcodeMech = ((id (*)(id, SEL, long, id, id, NSError **))objc_msgSend)(
        mechMgr, loadMechSel, (long)kL8EventPasscode, params, request, &mechErr);
    if (passcodeMech == nil) {
        ((void (^)(id, id))reply)(
            nil, mechErr != nil
                     ? mechErr
                     : l8_make_lac_error(kL8ErrorInternal,
                                         @"Passcode mechanism unavailable."));
        return;
    }

    NSError *uiErr = nil;
    id uiMech = ((id (*)(id, SEL, id, long, id, id, id, NSError **))objc_msgSend)(
        mechMgr, buildUiSel, passcodeMech, policy, internalInfo, uiDelegate, request, &uiErr);
    if (uiMech == nil) {
        ((void (^)(id, id))reply)(
            nil, uiErr != nil
                     ? uiErr
                     : l8_make_lac_error(kL8ErrorInternal,
                                         @"Passcode UI mechanism unavailable."));
        return;
    }

    ((void (*)(id, SEL, id, id, id, id))objc_msgSend)(
        authMgr, authReqSel, request, uiDelegate, uiMech, reply);
}

static BOOL l8_helperPasscodeSet(id self, SEL sel, unsigned int userId, id *error) {
    return l8_passcode_set_replacement(self, sel, userId, error,
                                       L8_LOAD_IMP(gOriginalHelperPasscodeSet));
}

/* --- Passcode extraction & classification helpers for Preferences --- */

static NSError *l8_pref_error(NSInteger code, NSString *desc) {
    return [NSError errorWithDomain:@"com.liter8.passcode"
                               code:code
                           userInfo:desc != nil ? @{NSLocalizedDescriptionKey: desc} : nil];
}

static BOOL l8_copy_string_utf8(NSString *s, char *buf, size_t cap, size_t *outLen) {
    if (s == nil || buf == NULL || cap == 0 || outLen == NULL) return NO;
    NSUInteger charLen = [s length];
    if (charLen == 0) {
        *outLen = 0;
        return YES;
    }
    NSUInteger used = 0;
    NSRange rem = NSMakeRange(0, charLen);
    BOOL ok = [s getBytes:buf
                maxLength:cap
               usedLength:&used
                 encoding:NSUTF8StringEncoding
                  options:0
                    range:NSMakeRange(0, charLen)
           remainingRange:&rem];
    if (!ok || rem.length != 0) {
        memset_s(buf, cap, 0, cap);
        *outLen = 0;
        return NO;
    }
    *outLen = (size_t)used;
    return YES;
}

static BOOL l8_copy_data_bytes(NSData *d, char *buf, size_t cap, size_t *outLen) {
    if (d == nil || buf == NULL || cap == 0 || outLen == NULL) return NO;
    NSUInteger len = [d length];
    if (len > cap) return NO;
    if (len > 0) memcpy(buf, [d bytes], len);
    *outLen = (size_t)len;
    return YES;
}

static void l8_infer_passcode_meta(id arg, const char *buf, size_t len,
                                   uint32_t *outType, uint32_t *outPinLen) {
    if (outType == NULL || outPinLen == NULL) return;
    bool allDigits = (len > 0);
    for (size_t i = 0; i < len; i++) {
        if (buf[i] < '0' || buf[i] > '9') {
            allDigits = false;
            break;
        }
    }
    if (!allDigits) {
        *outType = L8_PC_TYPE_CUSTOM_ALPHANUMERIC;
        *outPinLen = 0;
        return;
    }

    BOOL fixed = YES;
    SEL typeSel = sel_registerName("type");
    if (arg != nil && [arg respondsToSelector:typeSel]) {
        id ptypeObj = ((id (*)(id, SEL))objc_msgSend)(arg, typeSel);
        if (ptypeObj != nil) {
            SEL fixedSel = sel_registerName("hasFixedLength");
            if ([ptypeObj respondsToSelector:fixedSel]) {
                fixed = ((BOOL (*)(id, SEL))objc_msgSend)(ptypeObj, fixedSel);
            }
        }
    }

    if (!fixed) {
        *outType = L8_PC_TYPE_CUSTOM_NUMERIC;
        *outPinLen = 0;
    } else if (len == 6) {
        *outType = L8_PC_TYPE_SIMPLE_6;
        *outPinLen = 6;
    } else if (len == 4) {
        *outType = L8_PC_TYPE_SIMPLE_4;
        *outPinLen = 4;
    } else {
        *outType = L8_PC_TYPE_CUSTOM_NUMERIC;
        *outPinLen = 0;
    }
}

static BOOL l8_extract_passcode(id arg, char *buf, size_t cap, size_t *outLen,
                                uint32_t *outType, uint32_t *outPinLen) {
    if (buf == NULL || cap == 0 || outLen == NULL) return NO;
    *outLen = 0;
    if (outType != NULL) *outType = L8_PC_TYPE_SIMPLE_6;
    if (outPinLen != NULL) *outPinLen = 0;
    if (arg == nil) return YES;

    BOOL extracted = NO;
    BOOL sawNilPasscodeWrapper = NO;
    if ([arg isKindOfClass:[NSString class]]) {
        extracted = l8_copy_string_utf8((NSString *)arg, buf, cap, outLen);
    } else if ([arg isKindOfClass:[NSData class]]) {
        extracted = l8_copy_data_bytes((NSData *)arg, buf, cap, outLen);
    } else {
        SEL passcodeSel = sel_registerName("passcode");
        if (!extracted && [arg respondsToSelector:passcodeSel]) {
            id p = ((id (*)(id, SEL))objc_msgSend)(arg, passcodeSel);
            if (p == nil) {
                sawNilPasscodeWrapper = YES;
            } else {
                if ([p isKindOfClass:[NSString class]]) {
                    extracted = l8_copy_string_utf8((NSString *)p, buf, cap, outLen);
                } else if ([p isKindOfClass:[NSData class]]) {
                    extracted = l8_copy_data_bytes((NSData *)p, buf, cap, outLen);
                } else {
                    if ([p respondsToSelector:sel_registerName("data:")]) {
                        NSError *err = nil;
                        id d = ((id (*)(id, SEL, id *))objc_msgSend)(
                            p, sel_registerName("data:"), &err);
                        if ([d isKindOfClass:[NSData class]]) {
                            extracted = l8_copy_data_bytes((NSData *)d, buf, cap, outLen);
                        }
                    }
                    if (!extracted && [p respondsToSelector:sel_registerName("data")]) {
                        id d = ((id (*)(id, SEL))objc_msgSend)(p, sel_registerName("data"));
                        if ([d isKindOfClass:[NSData class]]) {
                            extracted = l8_copy_data_bytes((NSData *)d, buf, cap, outLen);
                        }
                    }
                }
            }
        }
        SEL passcodeDataSel = sel_registerName("passcodeData");
        if (!extracted && [arg respondsToSelector:passcodeDataSel]) {
            id d = ((id (*)(id, SEL))objc_msgSend)(arg, passcodeDataSel);
            if (d == nil) {
                sawNilPasscodeWrapper = YES;
            } else if ([d isKindOfClass:[NSData class]]) {
                extracted = l8_copy_data_bytes((NSData *)d, buf, cap, outLen);
            }
        }
        SEL dataErrSel = sel_registerName("data:");
        if (!extracted && [arg respondsToSelector:dataErrSel]) {
            NSError *err = nil;
            id d = ((id (*)(id, SEL, id *))objc_msgSend)(arg, dataErrSel, &err);
            if ([d isKindOfClass:[NSData class]]) {
                extracted = l8_copy_data_bytes((NSData *)d, buf, cap, outLen);
            }
        }
        SEL dataSel = sel_registerName("data");
        if (!extracted && [arg respondsToSelector:dataSel]) {
            id d = ((id (*)(id, SEL))objc_msgSend)(arg, dataSel);
            if ([d isKindOfClass:[NSData class]]) {
                extracted = l8_copy_data_bytes((NSData *)d, buf, cap, outLen);
            }
        }
        /* Last-resort ivar scan for LACSExtractablePassword /
         * LACSUnmanagedExtractablePassword wrapped inside Apple's LAPSPasscode
         * without invoking failing C-level ACM paths. */
        if (!extracted) {
            Class cls = object_getClass(arg);
            Class extCls = objc_lookUpClass("LACSExtractablePassword");
            Class unmanagedCls = objc_lookUpClass("LACSUnmanagedExtractablePassword");
            while (cls != Nil && cls != [NSObject class]) {
                unsigned int count = 0;
                Ivar *ivars = class_copyIvarList(cls, &count);
                for (unsigned int i = 0; i < count && !extracted; i++) {
                    const char *enc = ivar_getTypeEncoding(ivars[i]);
                    if (enc != NULL && enc[0] == '@') {
                        id val = object_getIvar(arg, ivars[i]);
                        if (val != nil && ((extCls != Nil && [val isKindOfClass:extCls]) ||
                                           (unmanagedCls != Nil &&
                                            [val isKindOfClass:unmanagedCls]))) {
                            NSError *err = nil;
                            id d = ((id (*)(id, SEL, id *))objc_msgSend)(
                                val, sel_registerName("data:"), &err);
                            if ([d isKindOfClass:[NSData class]]) {
                                extracted = l8_copy_data_bytes((NSData *)d, buf, cap, outLen);
                            }
                        }
                    }
                }
                free(ivars);
                cls = class_getSuperclass(cls);
            }
        }
        if (!extracted && sawNilPasscodeWrapper) {
            *outLen = 0;
            extracted = YES;
        }
    }

    if (extracted && *outLen > 0) {
        l8_infer_passcode_meta(arg, buf, *outLen, outType, outPinLen);
    }
    return extracted;
}

static BOOL l8_handle_passcode_change(id oldArg, id newArg, id *outError) {
    char oldBuf[L8_PC_MAX_LEN];
    char newBuf[L8_PC_MAX_LEN];
    size_t oldLen = 0, newLen = 0;
    uint32_t newType = L8_PC_TYPE_SIMPLE_6, newPinLen = 0;

    BOOL oldOk = l8_extract_passcode(oldArg, oldBuf, sizeof(oldBuf), &oldLen, NULL, NULL);
    BOOL newOk = l8_extract_passcode(newArg, newBuf, sizeof(newBuf), &newLen, &newType, &newPinLen);

    if (!oldOk || !newOk) {
        memset_s(oldBuf, sizeof(oldBuf), 0, sizeof(oldBuf));
        memset_s(newBuf, sizeof(newBuf), 0, sizeof(newBuf));
        if (outError != NULL) *outError = l8_pref_error(-1, @"Failed to read passcode input.");
        return NO;
    }

    BOOL result = NO;
    if (newLen > 0) {
        /* Set or Change passcode */
        if (oldLen > 0) {
            uint32_t rem = 0;
            int vrc = l8_passcode_store_verify(oldBuf, oldLen, (int64_t)time(NULL), &rem);
            if (vrc != L8_PC_OK) {
                if (outError != NULL) {
                    *outError = l8_pref_error(
                        vrc == L8_PC_LOCKED_OUT ? -2 : -1,
                        vrc == L8_PC_LOCKED_OUT
                            ? [NSString stringWithFormat:@"Locked out for %u seconds.", rem]
                            : @"Current passcode is incorrect.");
                }
                goto cleanup;
            }
        } else if (l8_passcode_store_is_set()) {
            if (outError != NULL) {
                *outError = l8_pref_error(-1, @"Current passcode is required.");
            }
            goto cleanup;
        }

        if (l8_passcode_store_set(newBuf, newLen, newType, newPinLen) != L8_PC_OK) {
            if (outError != NULL) *outError = l8_pref_error(-1, @"Failed to store passcode.");
            goto cleanup;
        }
        notify_post("com.liter8.passcode.changed");
        if (outError != NULL) *outError = nil;
        result = YES;
    } else {
        /* Turn passcode off */
        if (l8_passcode_store_is_set()) {
            if (oldLen == 0) {
                if (outError != NULL) {
                    *outError = l8_pref_error(-1, @"Current passcode is required.");
                }
                goto cleanup;
            }
            uint32_t rem = 0;
            int vrc = l8_passcode_store_verify(oldBuf, oldLen, (int64_t)time(NULL), &rem);
            if (vrc != L8_PC_OK) {
                if (outError != NULL) {
                    *outError = l8_pref_error(
                        vrc == L8_PC_LOCKED_OUT ? -2 : -1,
                        vrc == L8_PC_LOCKED_OUT
                            ? [NSString stringWithFormat:@"Locked out for %u seconds.", rem]
                            : @"Current passcode is incorrect.");
                }
                goto cleanup;
            }
        }
        if (l8_passcode_store_clear() != L8_PC_OK) {
            if (outError != NULL) *outError = l8_pref_error(-1, @"Failed to clear passcode.");
            goto cleanup;
        }
        notify_post("com.liter8.passcode.changed");
        if (outError != NULL) *outError = nil;
        result = YES;
    }

cleanup:
    memset_s(oldBuf, sizeof(oldBuf), 0, sizeof(oldBuf));
    memset_s(newBuf, sizeof(newBuf), 0, sizeof(newBuf));
    return result;
}

static int l8_verify_passcode_arg(id passcodeArg, uint32_t *outRemaining) {
    char buf[L8_PC_MAX_LEN];
    size_t len = 0;
    if (!l8_extract_passcode(passcodeArg, buf, sizeof(buf), &len, NULL, NULL) || len == 0) {
        memset_s(buf, sizeof(buf), 0, sizeof(buf));
        return L8_PC_ERR;
    }
    int rc = l8_passcode_store_verify(buf, len, (int64_t)time(NULL), outRemaining);
    memset_s(buf, sizeof(buf), 0, sizeof(buf));
    return rc;
}

/* --- LAPSPasscodeType / LACPasscode (iOS 27) helper --- */

#ifdef LITER8_LOCALAUTH_TEST
static BOOL gL8TestForceLACPasscode = NO;
static const char *gL8TestLAContextClass = L8_LA_CONTEXT_CLASS;
#undef L8_LA_CONTEXT_CLASS
#define L8_LA_CONTEXT_CLASS gL8TestLAContextClass
#endif

static id l8_laps_passcode_type_from_store(void) {
    Class typeCls = Nil;
#ifdef LITER8_LOCALAUTH_TEST
    if (!gL8TestForceLACPasscode) {
        typeCls = objc_lookUpClass("LAPSPasscodeType");
    }
#else
    typeCls = objc_lookUpClass("LAPSPasscodeType");
#endif
    if (typeCls == Nil) {
        /* iOS 27 (24B156) removed LAPSPasscodeType and moved it to LACPasscode
         * in LocalAuthenticationCore with identical factory selectors. */
        typeCls = objc_lookUpClass("LACPasscode");
    }
    if (typeCls == Nil) return nil;
    uint32_t ptype = 0;
    const char *selName = "noneType";
    if (l8_passcode_store_get_meta(&ptype, NULL, NULL, NULL) == L8_PC_OK) {
        switch (ptype) {
            case L8_PC_TYPE_SIMPLE_4:
                selName = "numericFourDigitsType";
                break;
            case L8_PC_TYPE_SIMPLE_6:
                selName = "numericSixDigitsType";
                break;
            case L8_PC_TYPE_CUSTOM_NUMERIC:
                selName = "numericCustomDigitsType";
                break;
            case L8_PC_TYPE_CUSTOM_ALPHANUMERIC:
                selName = "alphanumericType";
                break;
            default:
                selName = "numericSixDigitsType";
                break;
        }
    }
    SEL factory = sel_registerName(selName);
    if (((BOOL (*)(id, SEL, SEL))objc_msgSend)((id)typeCls, sel_registerName("respondsToSelector:"),
                                               factory)) {
        return ((id (*)(id, SEL))objc_msgSend)((id)typeCls, factory);
    }
    return nil;
}

/* --- LAPSPasscodePersistenceMCAdapter --- */

static BOOL l8_mcAdapter_hasPasscode(id self, SEL sel) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((BOOL (*)(id, SEL))L8_LOAD_IMP(gOriginalMCAdapterHasPasscode))(self, sel);
    }
    return l8_passcode_store_is_set() ? YES : NO;
}

static id l8_mcAdapter_passcodeType(id self, SEL sel) {
    if (l8_is_preferences_process() && l8_marker_enabled()) {
        id ptype = l8_laps_passcode_type_from_store();
        if (ptype != nil) return ptype;
    }
    return ((id (*)(id, SEL))L8_LOAD_IMP(gOriginalMCAdapterPasscodeType))(self, sel);
}

static BOOL l8_mcAdapter_canChangePasscode(id self, SEL sel) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((BOOL (*)(id, SEL))L8_LOAD_IMP(gOriginalMCAdapterCanChangePasscode))(self, sel);
    }
    return YES;
}

static BOOL l8_mcAdapter_canRemovePasscode(id self, SEL sel, id *error) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((BOOL (*)(id, SEL, id *))L8_LOAD_IMP(gOriginalMCAdapterCanRemovePasscode))(
            self, sel, error);
    }
    if (error != NULL) *error = nil;
    return YES;
}

/* --- LAPSPasscodePersistenceLAAdapter & LAPSPasscodePersistenceCDPAdapter --- */

static BOOL l8_laAdapter_canRemovePasscode(id self, SEL sel, id *error) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((BOOL (*)(id, SEL, id *))L8_LOAD_IMP(gOriginalLAAdapterCanRemovePasscode))(
            self, sel, error);
    }
    /* Stock queries biometric enrollment via ACM and fails with Code=8 / ACM -3
     * ("Face ID Is Set Up") on stubbed-ACM boots, blocking Turn Passcode Off. */
    if (error != NULL) *error = nil;
    return YES;
}

static void l8_invoke_authorizer_completion(id completion);

static void l8_cdpAdapter_reportChange(id self, SEL sel, id passcode, id passcodeType,
                                       id completion) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        ((void (*)(id, SEL, id, id, id))L8_LOAD_IMP(gOriginalCDPAdapterReportChange))(
            self, sel, passcode, passcodeType, completion);
        return;
    }
    /* Keep domestic passcode changes strictly local so --with-sep iCloud / CoreCDP
     * recovery secrets are never mutated or errored out by cdpd. */
    l8_invoke_authorizer_completion(completion);
}

static BOOL l8_mcAdapter_changePasscode(id self, SEL sel, id oldPass, id newPass,
                                          BOOL enableRecovery, id *error) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((BOOL (*)(id, SEL, id, id, BOOL, id *))
                L8_LOAD_IMP(gOriginalMCAdapterChangePasscode))(
            self, sel, oldPass, newPass, enableRecovery, error);
    }
    return l8_handle_passcode_change(oldPass, newPass, error);
}

static BOOL l8_mcAdapter_changePasscodeSkip(id self, SEL sel, id oldPass, id newPass,
                                              BOOL skipRecovery, id *error) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((BOOL (*)(id, SEL, id, id, BOOL, id *))
                L8_LOAD_IMP(gOriginalMCAdapterChangePasscodeSkip))(
            self, sel, oldPass, newPass, skipRecovery, error);
    }
    return l8_handle_passcode_change(oldPass, newPass, error);
}

static BOOL l8_mcAdapter_changePasscode2Arg(id self, SEL sel, id oldPass, id newPass, id *error) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((BOOL (*)(id, SEL, id, id, id *))
                L8_LOAD_IMP(gOriginalMCAdapterChangePasscode2Arg))(
            self, sel, oldPass, newPass, error);
    }
    return l8_handle_passcode_change(oldPass, newPass, error);
}

static BOOL l8_mcAdapter_verifyReqErr(id self, SEL sel, id passcode, id *error) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((BOOL (*)(id, SEL, id, id *))
                L8_LOAD_IMP(gOriginalMCAdapterVerifyReqErr))(self, sel, passcode, error);
    }
    char buf[L8_PC_MAX_LEN];
    size_t len = 0;
    BOOL ok = l8_extract_passcode(passcode, buf, sizeof(buf), &len, NULL, NULL) && len > 0;
    memset_s(buf, sizeof(buf), 0, sizeof(buf));
    if (!ok) {
        if (error != NULL) *error = l8_pref_error(-1, @"Passcode cannot be empty.");
        return NO;
    }
    if (error != NULL) *error = nil;
    return YES;
}

static BOOL l8_mcAdapter_verifyReqBool(id self, SEL sel, id passcode) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((BOOL (*)(id, SEL, id))L8_LOAD_IMP(gOriginalMCAdapterVerifyReqBool))(
            self, sel, passcode);
    }
    char buf[L8_PC_MAX_LEN];
    size_t len = 0;
    BOOL ok = l8_extract_passcode(passcode, buf, sizeof(buf), &len, NULL, NULL) && len > 0;
    memset_s(buf, sizeof(buf), 0, sizeof(buf));
    return ok;
}

static id l8_mcAdapter_verifyReqObj(id self, SEL sel, id passcode) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((id (*)(id, SEL, id))L8_LOAD_IMP(gOriginalMCAdapterVerifyReqNoArg))(
            self, sel, passcode);
    }
    char buf[L8_PC_MAX_LEN];
    size_t len = 0;
    BOOL ok = l8_extract_passcode(passcode, buf, sizeof(buf), &len, NULL, NULL) && len > 0;
    memset_s(buf, sizeof(buf), 0, sizeof(buf));
    return ok ? nil : l8_pref_error(-1, @"Passcode cannot be empty.");
}

/* --- LAPSPasscodePersistenceMKBAdapter --- */

static id l8_mkbAdapter_verifyErr(id self, SEL sel, id passcode) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((id (*)(id, SEL, id))L8_LOAD_IMP(gOriginalMKBAdapterVerifyErr))(
            self, sel, passcode);
    }
    uint32_t rem = 0;
    int rc = l8_verify_passcode_arg(passcode, &rem);
    if (rc == L8_PC_OK) return nil;
    return l8_pref_error(rc == L8_PC_LOCKED_OUT ? -2 : -1,
                         rc == L8_PC_LOCKED_OUT ? @"Passcode locked out." : @"Invalid passcode.");
}

static BOOL l8_mkbAdapter_verifyBool(id self, SEL sel, id passcode) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((BOOL (*)(id, SEL, id))L8_LOAD_IMP(gOriginalMKBAdapterVerifyBool))(
            self, sel, passcode);
    }
    return l8_verify_passcode_arg(passcode, NULL) == L8_PC_OK ? YES : NO;
}

static id l8_mkbAdapter_verifyCtxErr(id self, SEL sel, id passcode, id contextRef) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((id (*)(id, SEL, id, id))L8_LOAD_IMP(gOriginalMKBAdapterVerifyCtxErr))(
            self, sel, passcode, contextRef);
    }
    uint32_t rem = 0;
    int rc = l8_verify_passcode_arg(passcode, &rem);
    if (rc == L8_PC_OK) return nil;
    return l8_pref_error(rc == L8_PC_LOCKED_OUT ? -2 : -1,
                         rc == L8_PC_LOCKED_OUT ? @"Passcode locked out." : @"Invalid passcode.");
}

static BOOL l8_mkbAdapter_verifyCtxBool(id self, SEL sel, id passcode, id contextRef) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((BOOL (*)(id, SEL, id, id))L8_LOAD_IMP(gOriginalMKBAdapterVerifyCtxBool))(
            self, sel, passcode, contextRef);
    }
    return l8_verify_passcode_arg(passcode, NULL) == L8_PC_OK ? YES : NO;
}

static id l8_mkbAdapter_verifyUserCtxErr(id self, SEL sel, id passcode, id userId, id contextRef) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((id (*)(id, SEL, id, id, id))L8_LOAD_IMP(gOriginalMKBAdapterVerifyUserCtxErr))(
            self, sel, passcode, userId, contextRef);
    }
    uint32_t rem = 0;
    int rc = l8_verify_passcode_arg(passcode, &rem);
    if (rc == L8_PC_OK) return nil;
    return l8_pref_error(rc == L8_PC_LOCKED_OUT ? -2 : -1,
                         rc == L8_PC_LOCKED_OUT ? @"Passcode locked out." : @"Invalid passcode.");
}

static BOOL l8_mkbAdapter_verifyUserCtxBool(id self, SEL sel, id passcode, id userId, id contextRef) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((BOOL (*)(id, SEL, id, id, id))L8_LOAD_IMP(gOriginalMKBAdapterVerifyUserCtxBool))(
            self, sel, passcode, userId, contextRef);
    }
    return l8_verify_passcode_arg(passcode, NULL) == L8_PC_OK ? YES : NO;
}

static id l8_mkbAdapter_verifyOptsErr(id self, SEL sel, id passcode, id options) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((id (*)(id, SEL, id, id))L8_LOAD_IMP(gOriginalMKBAdapterVerifyOptsErr))(
            self, sel, passcode, options);
    }
    uint32_t rem = 0;
    int rc = l8_verify_passcode_arg(passcode, &rem);
    if (rc == L8_PC_OK) return nil;
    return l8_pref_error(rc == L8_PC_LOCKED_OUT ? -2 : -1,
                         rc == L8_PC_LOCKED_OUT ? @"Passcode locked out." : @"Invalid passcode.");
}

static BOOL l8_mkbAdapter_verifyOptsBool(id self, SEL sel, id passcode, id options) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((BOOL (*)(id, SEL, id, id))L8_LOAD_IMP(gOriginalMKBAdapterVerifyOptsBool))(
            self, sel, passcode, options);
    }
    return l8_verify_passcode_arg(passcode, NULL) == L8_PC_OK ? YES : NO;
}

static id l8_mkbAdapter_verifyCtxOptsErr(id self, SEL sel, id passcode, id contextRef, id options) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((id (*)(id, SEL, id, id, id))L8_LOAD_IMP(gOriginalMKBAdapterVerifyCtxOptsErr))(
            self, sel, passcode, contextRef, options);
    }
    uint32_t rem = 0;
    int rc = l8_verify_passcode_arg(passcode, &rem);
    if (rc == L8_PC_OK) return nil;
    return l8_pref_error(rc == L8_PC_LOCKED_OUT ? -2 : -1,
                         rc == L8_PC_LOCKED_OUT ? @"Passcode locked out." : @"Invalid passcode.");
}

static BOOL l8_mkbAdapter_verifyCtxOptsBool(id self, SEL sel, id passcode, id contextRef, id options) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((BOOL (*)(id, SEL, id, id, id))L8_LOAD_IMP(gOriginalMKBAdapterVerifyCtxOptsBool))(
            self, sel, passcode, contextRef, options);
    }
    return l8_verify_passcode_arg(passcode, NULL) == L8_PC_OK ? YES : NO;
}

static int64_t l8_pref_remaining_backoff_seconds(void) {
    int64_t lockout_until = 0;
    if (l8_passcode_store_get_meta(NULL, NULL, NULL, &lockout_until) != L8_PC_OK ||
        lockout_until <= 0) {
        return 0;
    }
    int64_t now = (int64_t)time(NULL);
    return lockout_until > now ? (lockout_until - now) : 0;
}

static BOOL l8_mkbAdapter_isLockedOut(id self, SEL sel) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((BOOL (*)(id, SEL))L8_LOAD_IMP(gOriginalMKBAdapterIsLockedOut))(self, sel);
    }
    return l8_pref_remaining_backoff_seconds() > 0 ? YES : NO;
}

static BOOL l8_mkbAdapter_isLockedOutForUser(id self, SEL sel, id userId) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((BOOL (*)(id, SEL, id))L8_LOAD_IMP(gOriginalMKBAdapterIsLockedOutForUser))(
            self, sel, userId);
    }
    return l8_pref_remaining_backoff_seconds() > 0 ? YES : NO;
}

static id l8_mkbAdapter_backoffTimeout(id self, SEL sel) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((id (*)(id, SEL))L8_LOAD_IMP(gOriginalMKBAdapterBackoffTimeout))(self, sel);
    }
    return [NSNumber numberWithLongLong:l8_pref_remaining_backoff_seconds()];
}

static id l8_mkbAdapter_backoffTimeoutForUser(id self, SEL sel, id userId) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((id (*)(id, SEL, id))L8_LOAD_IMP(gOriginalMKBAdapterBackoffTimeoutForUser))(
            self, sel, userId);
    }
    return [NSNumber numberWithLongLong:l8_pref_remaining_backoff_seconds()];
}

static id l8_mkbAdapter_failedAttempts(id self, SEL sel) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((id (*)(id, SEL))L8_LOAD_IMP(gOriginalMKBAdapterFailedAttempts))(self, sel);
    }
    uint32_t failed = 0;
    if (l8_passcode_store_get_meta(NULL, NULL, &failed, NULL) != L8_PC_OK) failed = 0;
    return [NSNumber numberWithUnsignedInt:failed];
}

static id l8_mkbAdapter_failedAttemptsForUser(id self, SEL sel, id userId) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((id (*)(id, SEL, id))L8_LOAD_IMP(gOriginalMKBAdapterFailedAttemptsForUser))(
            self, sel, userId);
    }
    uint32_t failed = 0;
    if (l8_passcode_store_get_meta(NULL, NULL, &failed, NULL) != L8_PC_OK) failed = 0;
    return [NSNumber numberWithUnsignedInt:failed];
}

/* --- LAPSCurrentPasscodeService --- */

static BOOL l8_currentPasscodeService_hasPasscode(id self, SEL sel) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((BOOL (*)(id, SEL))L8_LOAD_IMP(gOriginalCurrentServiceHasPasscode))(self, sel);
    }
    return l8_passcode_store_is_set() ? YES : NO;
}

static id l8_currentPasscodeService_passcodeType(id self, SEL sel) {
    if (l8_is_preferences_process() && l8_marker_enabled()) {
        id ptype = l8_laps_passcode_type_from_store();
        if (ptype != nil) return ptype;
    }
    return ((id (*)(id, SEL))L8_LOAD_IMP(gOriginalCurrentServicePasscodeType))(self, sel);
}

/* --- MCProfileConnection --- */

static BOOL l8_mc_is_ui_process(void) {
    return l8_is_preferences_process() || l8_is_springboard_process();
}

static BOOL l8_mc_isPasscodeSet(id self, SEL sel) {
    if (!l8_mc_is_ui_process() || !l8_marker_enabled()) {
        return ((BOOL (*)(id, SEL))L8_LOAD_IMP(gOriginalMCIsPasscodeSet))(self, sel);
    }
    return l8_passcode_store_is_set() ? YES : NO;
}

/* Verified live on 22H390:
 *   4-digit simple  -> screen=0, simple=0
 *   6-digit simple  -> screen=0, simple=1
 *   custom numeric  -> screen=1, simple=-1
 *   alphanumeric    -> screen=2, simple=-1 */
static BOOL l8_mc_screen_type_from_store(int *outScreen, int *outSimple) {
    uint32_t ptype = 0;
    if (l8_passcode_store_get_meta(&ptype, NULL, NULL, NULL) != L8_PC_OK) {
        return NO;
    }
    switch (ptype) {
        case L8_PC_TYPE_SIMPLE_4:
            if (outScreen) *outScreen = 0;
            if (outSimple) *outSimple = 0;
            return YES;
        case L8_PC_TYPE_SIMPLE_6:
            if (outScreen) *outScreen = 0;
            if (outSimple) *outSimple = 1;
            return YES;
        case L8_PC_TYPE_CUSTOM_NUMERIC:
            if (outScreen) *outScreen = 1;
            if (outSimple) *outSimple = -1;
            return YES;
        case L8_PC_TYPE_CUSTOM_ALPHANUMERIC:
            if (outScreen) *outScreen = 2;
            if (outSimple) *outSimple = -1;
            return YES;
        default:
            return NO;
    }
}

static int l8_mc_unlockScreenType(id self, SEL sel) {
    int screen = 0;
    if (l8_mc_is_ui_process() && l8_marker_enabled() &&
        l8_mc_screen_type_from_store(&screen, NULL)) {
        return screen;
    }
    return ((int (*)(id, SEL))L8_LOAD_IMP(gOriginalMCUnlockScreenType))(self, sel);
}

static int l8_mc_unlockScreenTypeSimple(id self, SEL sel, int *outSimple) {
    int screen = 0, simple = -1;
    if (l8_mc_is_ui_process() && l8_marker_enabled() &&
        l8_mc_screen_type_from_store(&screen, &simple)) {
        if (outSimple != NULL) *outSimple = simple;
        return screen;
    }
    return ((int (*)(id, SEL, int *))L8_LOAD_IMP(gOriginalMCUnlockScreenTypeSimple))(
        self, sel, outSimple);
}

static int l8_mc_unlockScreenTypeUser(id self, SEL sel, id user, int *outSimple) {
    int screen = 0, simple = -1;
    if (l8_mc_is_ui_process() && l8_marker_enabled() &&
        l8_mc_screen_type_from_store(&screen, &simple)) {
        if (outSimple != NULL) *outSimple = simple;
        return screen;
    }
    return ((int (*)(id, SEL, id, int *))L8_LOAD_IMP(gOriginalMCUnlockScreenTypeUser))(
        self, sel, user, outSimple);
}

static BOOL l8_mc_constraints_common(id passcodeOrCtx, id *outError) {
    char buf[L8_PC_MAX_LEN];
    size_t len = 0;
    BOOL ok = l8_extract_passcode(passcodeOrCtx, buf, sizeof(buf), &len, NULL, NULL) && len > 0;
    memset_s(buf, sizeof(buf), 0, sizeof(buf));
    if (!ok) {
        if (outError != NULL) *outError = l8_pref_error(-1, @"Passcode cannot be empty.");
        return NO;
    }
    if (outError != NULL) *outError = nil;
    return YES;
}

static BOOL l8_mc_constraints(id self, SEL sel, id passcode, id *outError) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((BOOL (*)(id, SEL, id, id *))L8_LOAD_IMP(gOriginalMCConstraints))(
            self, sel, passcode, outError);
    }
    return l8_mc_constraints_common(passcode, outError);
}

static BOOL l8_mc_constraintsCtx(id self, SEL sel, id passcodeCtx, id *outError) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((BOOL (*)(id, SEL, id, id *))L8_LOAD_IMP(gOriginalMCConstraintsCtx))(
            self, sel, passcodeCtx, outError);
    }
    return l8_mc_constraints_common(passcodeCtx, outError);
}

static BOOL l8_mc_changeFromTo(id self, SEL sel, id oldP, id newP, id *outError) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((BOOL (*)(id, SEL, id, id, id *))L8_LOAD_IMP(gOriginalMCChangeFromTo))(
            self, sel, oldP, newP, outError);
    }
    return l8_handle_passcode_change(oldP, newP, outError);
}

static BOOL l8_mc_changeFromToSkip(id self, SEL sel, id oldP, id newP,
                                   BOOL skipRecovery, id *outError) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((BOOL (*)(id, SEL, id, id, BOOL, id *))
                L8_LOAD_IMP(gOriginalMCChangeFromToSkip))(
            self, sel, oldP, newP, skipRecovery, outError);
    }
    return l8_handle_passcode_change(oldP, newP, outError);
}

static BOOL l8_mc_changeCtxSkip(id self, SEL sel, id oldCtx, id newCtx,
                                  BOOL skipRecovery, id *outError) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((BOOL (*)(id, SEL, id, id, BOOL, id *))
                L8_LOAD_IMP(gOriginalMCChangeCtxSkip))(
            self, sel, oldCtx, newCtx, skipRecovery, outError);
    }
    return l8_handle_passcode_change(oldCtx, newCtx, outError);
}

static BOOL l8_mc_changeCtx(id self, SEL sel, id oldCtx, id newCtx, id *outError) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        return ((BOOL (*)(id, SEL, id, id, id *))L8_LOAD_IMP(gOriginalMCChangeCtx))(
            self, sel, oldCtx, newCtx, outError);
    }
    return l8_handle_passcode_change(oldCtx, newCtx, outError);
}

/* --- LAPSPasscodeChangeAuthorizerDTOAdapter --- */

static void l8_invoke_authorizer_completion(id completion) {
    if (completion == nil) return;
    const char *sig = _Block_signature((void *)completion);
    if (sig != NULL) {
        NSMethodSignature *ms = [NSMethodSignature signatureWithObjCTypes:sig];
        if (ms != nil && [ms numberOfArguments] == 3) {
            const char *arg1 = [ms getArgumentTypeAtIndex:1];
            if (arg1 != NULL && (arg1[0] == 'B' || arg1[0] == 'c')) {
                ((void (^)(BOOL, id))completion)(YES, nil);
                return;
            }
            ((void (^)(id, id))completion)(nil, nil);
            return;
        }
    }
    ((void (^)(id))completion)(nil);
}

static void l8_auth_dto_authorize(id self, SEL sel, id completion) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        ((void (*)(id, SEL, id))L8_LOAD_IMP(gOriginalAuthDTOAuthorize))(
            self, sel, completion);
        return;
    }
    l8_invoke_authorizer_completion(completion);
}

static void l8_auth_dto_passcodeChange(id self, SEL sel, id completion) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        ((void (*)(id, SEL, id))L8_LOAD_IMP(gOriginalAuthDTOPasscodeChange))(
            self, sel, completion);
        return;
    }
    l8_invoke_authorizer_completion(completion);
}

static void l8_auth_dto_passcodeRemoval(id self, SEL sel, id completion) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        ((void (*)(id, SEL, id))L8_LOAD_IMP(gOriginalAuthDTOPasscodeRemoval))(
            self, sel, completion);
        return;
    }
    l8_invoke_authorizer_completion(completion);
}

static void l8_auth_dto_passcodeVerification(id self, SEL sel, id completion) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        ((void (*)(id, SEL, id))L8_LOAD_IMP(gOriginalAuthDTOPasscodeVerification))(
            self, sel, completion);
        return;
    }
    l8_invoke_authorizer_completion(completion);
}

static void l8_auth_dto_passcodeRecovery(id self, SEL sel, id completion) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        ((void (*)(id, SEL, id))L8_LOAD_IMP(gOriginalAuthDTOPasscodeRecovery))(
            self, sel, completion);
        return;
    }
    l8_invoke_authorizer_completion(completion);
}

static void l8_auth_dto_operation(id self, SEL sel, id identifier, id options, id completion) {
    if (!l8_is_preferences_process() || !l8_marker_enabled()) {
        ((void (*)(id, SEL, id, id, id))L8_LOAD_IMP(gOriginalAuthDTOOperation))(
            self, sel, identifier, options, completion);
        return;
    }
    l8_invoke_authorizer_completion(completion);
}

/* --- LACDTORatchetSEPStateParser short-state guard (coreauthd only) ---
 * Mirrors device/coreauthfix/l8coreauth.m inside TweakInject so already-booted
 * devices whose sealed System /usr/lib/l8coreauth.dylib predates the
 * gracePeriodStateFromState: fix do not SIGSEGV at 0x120 when armed. */

enum { kL8RatchetStateBytes = 0x14b };

static NSData *l8_pad_sep_ratchet_state(NSData *state) {
    if (state != nil && ![state isKindOfClass:[NSData class]]) return state;
    NSUInteger length = state.length;
    if (length >= kL8RatchetStateBytes) return state;
    NSMutableData *padded = [NSMutableData dataWithLength:kL8RatchetStateBytes];
    if (padded == nil) return state;
    if (length > 0 && state.bytes != NULL) {
        memcpy(padded.mutableBytes, state.bytes, length);
    }
    return padded;
}

static id l8_sep_parser_dispatch(id self, SEL sel, NSData *state, IMP original) {
    if (original == NULL) return nil;
    NSData *arg = (l8_is_coreauthd_process() && l8_marker_enabled())
                      ? l8_pad_sep_ratchet_state(state)
                      : state;
    return ((id (*)(id, SEL, NSData *))original)(self, sel, arg);
}

static id l8_sep_parser_ratchet(id self, SEL sel, NSData *state) {
    return l8_sep_parser_dispatch(self, sel, state, L8_LOAD_IMP(gOriginalSEPParserRatchetState));
}

static id l8_sep_parser_watchdog(id self, SEL sel, NSData *state) {
    return l8_sep_parser_dispatch(self, sel, state, L8_LOAD_IMP(gOriginalSEPParserWatchdogPack));
}

static id l8_sep_parser_grace(id self, SEL sel, NSData *state) {
    return l8_sep_parser_dispatch(self, sel, state, L8_LOAD_IMP(gOriginalSEPParserGracePeriod));
}

static id l8_sep_parser_timer(id self, SEL sel, NSData *state) {
    return l8_sep_parser_dispatch(self, sel, state, L8_LOAD_IMP(gOriginalSEPParserTimerConfig));
}

/* --- LACDTORatchetManager --- */

static void l8_dto_armRequest3(id self, SEL sel, id context, id options, id completion) {
    if ((!l8_is_preferences_process() && !l8_is_coreauthd_process()) ||
        !l8_marker_enabled()) {
        ((void (*)(id, SEL, id, id, id))L8_LOAD_IMP(gOriginalDTOArmRequest3))(
            self, sel, context, options, completion);
        return;
    }
    if (completion != nil) {
        ((void (^)(id, id))completion)(nil, nil);
    }
}

static void l8_dto_armRequest4(id self, SEL sel, id identifier, id context,
                               id options, id completion) {
    if ((!l8_is_preferences_process() && !l8_is_coreauthd_process()) ||
        !l8_marker_enabled()) {
        ((void (*)(id, SEL, id, id, id, id))L8_LOAD_IMP(gOriginalDTOArmRequest4))(
            self, sel, identifier, context, options, completion);
        return;
    }
    if (completion != nil) {
        ((void (^)(id, id))completion)(nil, nil);
    }
}

static BOOL l8_dto_ratchet_no(id self, SEL sel) {
    const char *name = sel_getName(sel);
    IMP original = L8_LOAD_IMP(gOriginalDTOFeatureEnabled);
    if (strcmp(name, "isFeatureAvailable") == 0) {
        original = L8_LOAD_IMP(gOriginalDTOFeatureAvailable);
    } else if (strcmp(name, "isFeatureStrictModeEnabled") == 0) {
        original = L8_LOAD_IMP(gOriginalDTOStrictModeEnabled);
    }
    if ((!l8_is_preferences_process() && !l8_is_coreauthd_process()) ||
        !l8_marker_enabled()) {
        return ((BOOL (*)(id, SEL))original)(self, sel);
    }
    return NO;
}

/* --- DevicePINController (legacy fallback) --- */

static int l8_devicePIN_pinLengthInt(id self, SEL sel) {
    uint32_t ptype = 0, plen = 0;
    if (l8_is_preferences_process() && l8_marker_enabled() &&
        l8_passcode_store_get_meta(&ptype, &plen, NULL, NULL) == L8_PC_OK) {
        if (ptype == L8_PC_TYPE_SIMPLE_6) return plen > 0 ? (int)plen : 6;
        if (ptype == L8_PC_TYPE_SIMPLE_4) return plen > 0 ? (int)plen : 4;
        return (int)plen;
    }
    return ((int (*)(id, SEL))L8_LOAD_IMP(gOriginalDevicePINLengthInt))(self, sel);
}

static long l8_devicePIN_pinLengthLong(id self, SEL sel) {
    uint32_t ptype = 0, plen = 0;
    if (l8_is_preferences_process() && l8_marker_enabled() &&
        l8_passcode_store_get_meta(&ptype, &plen, NULL, NULL) == L8_PC_OK) {
        if (ptype == L8_PC_TYPE_SIMPLE_6) return plen > 0 ? (long)plen : 6L;
        if (ptype == L8_PC_TYPE_SIMPLE_4) return plen > 0 ? (long)plen : 4L;
        return (long)plen;
    }
    return ((long (*)(id, SEL))L8_LOAD_IMP(gOriginalDevicePINLengthLong))(self, sel);
}

static BOOL l8_devicePIN_isNumeric(id self, SEL sel) {
    uint32_t ptype = 0;
    if (l8_is_preferences_process() && l8_marker_enabled() &&
        l8_passcode_store_get_meta(&ptype, NULL, NULL, NULL) == L8_PC_OK) {
        return ptype != L8_PC_TYPE_CUSTOM_ALPHANUMERIC ? YES : NO;
    }
    return ((BOOL (*)(id, SEL))L8_LOAD_IMP(gOriginalDevicePINIsNumeric))(self, sel);
}

static BOOL l8_devicePIN_simplePIN(id self, SEL sel) {
    uint32_t ptype = 0;
    if (l8_is_preferences_process() && l8_marker_enabled() &&
        l8_passcode_store_get_meta(&ptype, NULL, NULL, NULL) == L8_PC_OK) {
        return (ptype == L8_PC_TYPE_SIMPLE_6 || ptype == L8_PC_TYPE_SIMPLE_4) ? YES : NO;
    }
    return ((BOOL (*)(id, SEL))L8_LOAD_IMP(gOriginalDevicePINSimplePIN))(self, sel);
}

/* --- Installation helpers (all dispatch_once / CAS guarded) --- */

static void install_if_ready(void) {
    if (!l8_is_allowed_process()) return;

    static const char *const kBoolGetter[] = {"B@:", "c@:"};
    static const char *const kPasscodeSetEnc[] = {
        "B@:I^@", "c@:I^@", "B@:i^@", "c@:i^@",
    };
    static const char *const kObjErrBool[] = {"B@:@^@", "c@:@^@"};
    static const char *const kTwoObjErrBool[] = {"B@:@@^@", "c@:@@^@"};
    static const char *const kChangeSkipEnc[] = {
        "B@:@@B^@", "B@:@@c^@", "c@:@@B^@", "c@:@@c^@",
    };

    /* LACPasscodeUserHelper / LACPasscodeHelper */
    Class userHelper = objc_lookUpClass("LACPasscodeUserHelper");
    if (userHelper != Nil) {
        static dispatch_once_t once;
        dispatch_once(&once, ^{
            (void)l8_swap_any(
                class_getInstanceMethod(userHelper, sel_registerName("isPasscodeSetForUser:error:")),
                "LACPasscodeUserHelper isPasscodeSetForUser:error:", 4,
                kPasscodeSetEnc, 4, (IMP)l8_userHelperPasscodeSet,
                &gOriginalUserHelperPasscodeSet);
        });
    }

    Class helper = objc_lookUpClass("LACPasscodeHelper");
    if (helper != Nil) {
        static dispatch_once_t once;
        dispatch_once(&once, ^{
            (void)l8_swap_any(
                class_getInstanceMethod(helper, sel_registerName("isPasscodeSetForUser:error:")),
                "LACPasscodeHelper isPasscodeSetForUser:error:", 4,
                kPasscodeSetEnc, 4, (IMP)l8_helperPasscodeSet,
                &gOriginalHelperPasscodeSet);
        });
        if (l8_is_coreauthd_process() || l8_is_localauthui_process()) {
            static dispatch_once_t coreauthOnce;
            dispatch_once(&coreauthOnce, ^{
                static const char *const kScreenStyleEnc[] = {"q@:q@B", "q@:q@c"};
                (void)l8_swap_exact(
                    class_getInstanceMethod(helper, sel_registerName("verifyPasscode:")),
                    "LACPasscodeHelper verifyPasscode:", 3, "q@:@",
                    (IMP)l8_helperVerifyPasscode, &gOriginalHelperVerifyPasscode);
                (void)l8_swap_exact(
                    class_getInstanceMethod(helper, sel_registerName("passcodeType")),
                    "LACPasscodeHelper passcodeType", 2, "q@:",
                    (IMP)l8_helperPasscodeType, &gOriginalHelperPasscodeType);
                (void)l8_swap_any(
                    class_getInstanceMethod(
                        helper,
                        sel_registerName("passcodeScreenStyleWithPolicy:options:darkInterface:")),
                    "LACPasscodeHelper passcodeScreenStyleWithPolicy:options:darkInterface:",
                    5, kScreenStyleEnc, 2, (IMP)l8_helperPasscodeScreenStyle,
                    &gOriginalHelperPasscodeScreenStyle);
            });
        }
    }

    /* ContextPluginACM evaluatePolicy: (coreauthd only) */
    if (l8_is_coreauthd_process()) {
        Class acmPlugin = objc_lookUpClass("ContextPluginACM");
        if (acmPlugin != Nil) {
            static dispatch_once_t once;
            dispatch_once(&once, ^{
                static const char *const kEvalEnc[] = {"v@:q@@@@?", "v@:q@@@@"};
                (void)l8_swap_any(
                    class_getInstanceMethod(
                        acmPlugin,
                        sel_registerName("evaluatePolicy:options:uiDelegate:request:reply:")),
                    "ContextPluginACM evaluatePolicy:options:uiDelegate:request:reply:",
                    7, kEvalEnc, 2, (IMP)l8_daemon_evaluatePolicy,
                    &gOriginalDaemonEvaluatePolicy);
            });
        }
    }

    /* LACDTORatchetManager (Preferences & coreauthd) */
    if (l8_is_preferences_process() || l8_is_coreauthd_process()) {
        Class dtoRatchet = objc_lookUpClass("LACDTORatchetManager");
        if (dtoRatchet != Nil) {
            static dispatch_once_t once;
            dispatch_once(&once, ^{
                static const char *const kArm3Enc[] = {"v@:@@@?", "v@:@@@"};
                static const char *const kArm4Enc[] = {"v@:@@@@?", "v@:@@@@"};
                (void)l8_swap_any(
                    class_getInstanceMethod(dtoRatchet, sel_registerName("isFeatureEnabled")),
                    "LACDTORatchetManager isFeatureEnabled", 2, kBoolGetter, 2,
                    (IMP)l8_dto_ratchet_no, &gOriginalDTOFeatureEnabled);
                (void)l8_swap_any(
                    class_getInstanceMethod(dtoRatchet, sel_registerName("isFeatureAvailable")),
                    "LACDTORatchetManager isFeatureAvailable", 2, kBoolGetter, 2,
                    (IMP)l8_dto_ratchet_no, &gOriginalDTOFeatureAvailable);
                (void)l8_swap_any(
                    class_getInstanceMethod(dtoRatchet, sel_registerName("isFeatureStrictModeEnabled")),
                    "LACDTORatchetManager isFeatureStrictModeEnabled", 2, kBoolGetter, 2,
                    (IMP)l8_dto_ratchet_no, &gOriginalDTOStrictModeEnabled);
                (void)l8_swap_any(
                    class_getInstanceMethod(
                        dtoRatchet, sel_registerName("performArmRequestWithContext:options:completion:")),
                    "LACDTORatchetManager performArmRequestWithContext:options:completion:",
                    5, kArm3Enc, 2, (IMP)l8_dto_armRequest3, &gOriginalDTOArmRequest3);
                (void)l8_swap_any(
                    class_getInstanceMethod(
                        dtoRatchet, sel_registerName("performArmRequestWithIdentifier:context:options:completion:")),
                    "LACDTORatchetManager performArmRequestWithIdentifier:context:options:completion:",
                    6, kArm4Enc, 2, (IMP)l8_dto_armRequest4, &gOriginalDTOArmRequest4);
            });
        }
    }

    /* LACDTORatchetSEPStateParser short-state guard (coreauthd only) */
    if (l8_is_coreauthd_process()) {
        Class sepParser = objc_lookUpClass("LACDTORatchetSEPStateParser");
        if (sepParser != Nil) {
            static dispatch_once_t once;
            dispatch_once(&once, ^{
                (void)l8_swap_exact(
                    class_getInstanceMethod(sepParser, sel_registerName("ratchetStateFromState:")),
                    "LACDTORatchetSEPStateParser ratchetStateFromState:", 3, "@@:@",
                    (IMP)l8_sep_parser_ratchet, &gOriginalSEPParserRatchetState);
                (void)l8_swap_exact(
                    class_getInstanceMethod(sepParser, sel_registerName("watchdogPackFromState:")),
                    "LACDTORatchetSEPStateParser watchdogPackFromState:", 3, "@@:@",
                    (IMP)l8_sep_parser_watchdog, &gOriginalSEPParserWatchdogPack);
                (void)l8_swap_exact(
                    class_getInstanceMethod(sepParser, sel_registerName("gracePeriodStateFromState:")),
                    "LACDTORatchetSEPStateParser gracePeriodStateFromState:", 3, "@@:@",
                    (IMP)l8_sep_parser_grace, &gOriginalSEPParserGracePeriod);
                (void)l8_swap_exact(
                    class_getInstanceMethod(sepParser, sel_registerName("timerConfigurationFromState:")),
                    "LACDTORatchetSEPStateParser timerConfigurationFromState:", 3, "@@:@",
                    (IMP)l8_sep_parser_timer, &gOriginalSEPParserTimerConfig);
            });
        }
    }

    /* MCProfileConnection UI queries (Preferences & SpringBoard) */
    if (l8_mc_is_ui_process()) {
        Class mc = objc_lookUpClass("MCProfileConnection");
        if (mc != Nil) {
            static dispatch_once_t once;
            dispatch_once(&once, ^{
                static const char *const kIntGetter[] = {"i@:", "I@:"};
                static const char *const kUnlockSimpleEnc[] = {"i@:^i", "I@:^i", "i@:^I"};
                static const char *const kUnlockUserEnc[] = {"i@:@^i", "I@:@^i", "i@:@^I"};
                (void)l8_swap_any(
                    class_getInstanceMethod(mc, sel_registerName("isPasscodeSet")),
                    "MCProfileConnection isPasscodeSet", 2, kBoolGetter, 2,
                    (IMP)l8_mc_isPasscodeSet, &gOriginalMCIsPasscodeSet);
                (void)l8_swap_any(
                    class_getInstanceMethod(mc, sel_registerName("unlockScreenType")),
                    "MCProfileConnection unlockScreenType", 2, kIntGetter, 2,
                    (IMP)l8_mc_unlockScreenType, &gOriginalMCUnlockScreenType);
                (void)l8_swap_any(
                    class_getInstanceMethod(mc, sel_registerName("unlockScreenTypeWithOutSimplePasscodeType:")),
                    "MCProfileConnection unlockScreenTypeWithOutSimplePasscodeType:",
                    3, kUnlockSimpleEnc, 3, (IMP)l8_mc_unlockScreenTypeSimple,
                    &gOriginalMCUnlockScreenTypeSimple);
                (void)l8_swap_any(
                    class_getInstanceMethod(mc, sel_registerName("unlockScreenTypeForUser:outSimplePasscodeType:")),
                    "MCProfileConnection unlockScreenTypeForUser:outSimplePasscodeType:",
                    4, kUnlockUserEnc, 3, (IMP)l8_mc_unlockScreenTypeUser,
                    &gOriginalMCUnlockScreenTypeUser);
            });
        }
    }

    /* Preferences-only Settings hooks */
    if (l8_is_preferences_process()) {
        static const char *const kErrPtrBool[] = {"B@:^@", "c@:^@"};
        Class mcAdapter = objc_lookUpClass("LAPSPasscodePersistenceMCAdapter");
        if (mcAdapter != Nil) {
            static dispatch_once_t once;
            dispatch_once(&once, ^{
                (void)l8_swap_any(
                    class_getInstanceMethod(mcAdapter, sel_registerName("hasPasscode")),
                    "LAPSPasscodePersistenceMCAdapter hasPasscode", 2, kBoolGetter, 2,
                    (IMP)l8_mcAdapter_hasPasscode, &gOriginalMCAdapterHasPasscode);
                (void)l8_swap_exact(
                    class_getInstanceMethod(mcAdapter, sel_registerName("passcodeType")),
                    "LAPSPasscodePersistenceMCAdapter passcodeType", 2, "@@:",
                    (IMP)l8_mcAdapter_passcodeType, &gOriginalMCAdapterPasscodeType);
                (void)l8_swap_any(
                    class_getInstanceMethod(mcAdapter, sel_registerName("canChangePasscode")),
                    "LAPSPasscodePersistenceMCAdapter canChangePasscode", 2, kBoolGetter, 2,
                    (IMP)l8_mcAdapter_canChangePasscode, &gOriginalMCAdapterCanChangePasscode);
                (void)l8_swap_any(
                    class_getInstanceMethod(mcAdapter, sel_registerName("canRemovePasscode:")),
                    "LAPSPasscodePersistenceMCAdapter canRemovePasscode:", 3, kErrPtrBool, 2,
                    (IMP)l8_mcAdapter_canRemovePasscode, &gOriginalMCAdapterCanRemovePasscode);
                (void)l8_swap_any(
                    class_getInstanceMethod(mcAdapter, sel_registerName("changePasscode:to:enableRecovery:error:")),
                    "LAPSPasscodePersistenceMCAdapter changePasscode:to:enableRecovery:error:",
                    6, kChangeSkipEnc, 4, (IMP)l8_mcAdapter_changePasscode,
                    &gOriginalMCAdapterChangePasscode);
                (void)l8_swap_any(
                    class_getInstanceMethod(mcAdapter, sel_registerName("changePasscode:to:skipRecovery:error:")),
                    "LAPSPasscodePersistenceMCAdapter changePasscode:to:skipRecovery:error:",
                    6, kChangeSkipEnc, 4, (IMP)l8_mcAdapter_changePasscodeSkip,
                    &gOriginalMCAdapterChangePasscodeSkip);
                (void)l8_swap_any(
                    class_getInstanceMethod(mcAdapter, sel_registerName("changePasscode:to:error:")),
                    "LAPSPasscodePersistenceMCAdapter changePasscode:to:error:",
                    5, kTwoObjErrBool, 2, (IMP)l8_mcAdapter_changePasscode2Arg,
                    &gOriginalMCAdapterChangePasscode2Arg);
                (void)l8_swap_any(
                    class_getInstanceMethod(mcAdapter, sel_registerName("verifyNewPasscodeMeetsPlatformRequirements:error:")),
                    "LAPSPasscodePersistenceMCAdapter verifyNewPasscodeMeetsPlatformRequirements:error:",
                    4, kObjErrBool, 2, (IMP)l8_mcAdapter_verifyReqErr,
                    &gOriginalMCAdapterVerifyReqErr);
                Method vr = class_getInstanceMethod(
                    mcAdapter, sel_registerName("verifyNewPasscodeMeetsPlatformRequirements:"));
                static const char *const kBoolObj[] = {"B@:@", "c@:@"};
                if (!l8_swap_exact(vr, "LAPSPasscodePersistenceMCAdapter verifyNewPasscodeMeetsPlatformRequirements:",
                                   3, "@@:@", (IMP)l8_mcAdapter_verifyReqObj, &gOriginalMCAdapterVerifyReqNoArg)) {
                    (void)l8_swap_any(vr, "LAPSPasscodePersistenceMCAdapter verifyNewPasscodeMeetsPlatformRequirements:",
                                      3, kBoolObj, 2, (IMP)l8_mcAdapter_verifyReqBool, &gOriginalMCAdapterVerifyReqBool);
                }
            });
        }

        Class laAdapter = objc_lookUpClass("LAPSPasscodePersistenceLAAdapter");
        if (laAdapter != Nil) {
            static dispatch_once_t once;
            dispatch_once(&once, ^{
                (void)l8_swap_any(
                    class_getInstanceMethod(laAdapter, sel_registerName("canRemovePasscode:")),
                    "LAPSPasscodePersistenceLAAdapter canRemovePasscode:", 3, kErrPtrBool, 2,
                    (IMP)l8_laAdapter_canRemovePasscode, &gOriginalLAAdapterCanRemovePasscode);
            });
        }

        Class cdpAdapter = objc_lookUpClass("LAPSPasscodePersistenceCDPAdapter");
        if (cdpAdapter != Nil) {
            static dispatch_once_t once;
            dispatch_once(&once, ^{
                static const char *const kCDPReportEnc[] = {"v@:@@@?", "v@:@@@"};
                (void)l8_swap_any(
                    class_getInstanceMethod(
                        cdpAdapter, sel_registerName("reportPasscodeDidChangeTo:passcodeType:completion:")),
                    "LAPSPasscodePersistenceCDPAdapter reportPasscodeDidChangeTo:passcodeType:completion:",
                    5, kCDPReportEnc, 2, (IMP)l8_cdpAdapter_reportChange, &gOriginalCDPAdapterReportChange);
            });
        }

        Class mkbAdapter = objc_lookUpClass("LAPSPasscodePersistenceMKBAdapter");
        if (mkbAdapter != Nil) {
            static dispatch_once_t once;
            dispatch_once(&once, ^{
                static const char *const kBoolObj[] = {"B@:@", "c@:@"};
                static const char *const kBoolObj2[] = {"B@:@@", "c@:@@"};
                static const char *const kBoolObj3[] = {"B@:@@@", "c@:@@@"};
                Method v1 = class_getInstanceMethod(mkbAdapter, sel_registerName("verifyPasscode:"));
                if (!l8_swap_exact(v1, "LAPSPasscodePersistenceMKBAdapter verifyPasscode:",
                                   3, "@@:@", (IMP)l8_mkbAdapter_verifyErr, &gOriginalMKBAdapterVerifyErr)) {
                    (void)l8_swap_any(v1, "LAPSPasscodePersistenceMKBAdapter verifyPasscode:",
                                      3, kBoolObj, 2, (IMP)l8_mkbAdapter_verifyBool, &gOriginalMKBAdapterVerifyBool);
                }
                Method vCtx = class_getInstanceMethod(mkbAdapter, sel_registerName("verifyPasscode:contextRef:"));
                if (!l8_swap_exact(vCtx, "LAPSPasscodePersistenceMKBAdapter verifyPasscode:contextRef:",
                                   4, "@@:@@", (IMP)l8_mkbAdapter_verifyCtxErr, &gOriginalMKBAdapterVerifyCtxErr)) {
                    (void)l8_swap_any(vCtx, "LAPSPasscodePersistenceMKBAdapter verifyPasscode:contextRef:",
                                      4, kBoolObj2, 2, (IMP)l8_mkbAdapter_verifyCtxBool, &gOriginalMKBAdapterVerifyCtxBool);
                }
                Method vUserCtx = class_getInstanceMethod(mkbAdapter, sel_registerName("verifyPasscode:userId:contextRef:"));
                if (!l8_swap_exact(vUserCtx, "LAPSPasscodePersistenceMKBAdapter verifyPasscode:userId:contextRef:",
                                   5, "@@:@@@", (IMP)l8_mkbAdapter_verifyUserCtxErr, &gOriginalMKBAdapterVerifyUserCtxErr)) {
                    (void)l8_swap_any(vUserCtx, "LAPSPasscodePersistenceMKBAdapter verifyPasscode:userId:contextRef:",
                                      5, kBoolObj3, 2, (IMP)l8_mkbAdapter_verifyUserCtxBool, &gOriginalMKBAdapterVerifyUserCtxBool);
                }
                Method v2 = class_getInstanceMethod(mkbAdapter, sel_registerName("_verifyPasscode:options:"));
                if (!l8_swap_exact(v2, "LAPSPasscodePersistenceMKBAdapter _verifyPasscode:options:",
                                   4, "@@:@@", (IMP)l8_mkbAdapter_verifyOptsErr, &gOriginalMKBAdapterVerifyOptsErr)) {
                    (void)l8_swap_any(v2, "LAPSPasscodePersistenceMKBAdapter _verifyPasscode:options:",
                                      4, kBoolObj2, 2, (IMP)l8_mkbAdapter_verifyOptsBool, &gOriginalMKBAdapterVerifyOptsBool);
                }
                Method vCtxOpts = class_getInstanceMethod(mkbAdapter, sel_registerName("_verifyPasscode:contextRef:options:"));
                if (!l8_swap_exact(vCtxOpts, "LAPSPasscodePersistenceMKBAdapter _verifyPasscode:contextRef:options:",
                                   5, "@@:@@@", (IMP)l8_mkbAdapter_verifyCtxOptsErr, &gOriginalMKBAdapterVerifyCtxOptsErr)) {
                    (void)l8_swap_any(vCtxOpts, "LAPSPasscodePersistenceMKBAdapter _verifyPasscode:contextRef:options:",
                                      5, kBoolObj3, 2, (IMP)l8_mkbAdapter_verifyCtxOptsBool, &gOriginalMKBAdapterVerifyCtxOptsBool);
                }
                (void)l8_swap_any(
                    class_getInstanceMethod(mkbAdapter, sel_registerName("isPasscodeLockedOut")),
                    "LAPSPasscodePersistenceMKBAdapter isPasscodeLockedOut", 2, kBoolGetter, 2,
                    (IMP)l8_mkbAdapter_isLockedOut, &gOriginalMKBAdapterIsLockedOut);
                (void)l8_swap_any(
                    class_getInstanceMethod(mkbAdapter, sel_registerName("isPasscodeLockedOutForUserId:")),
                    "LAPSPasscodePersistenceMKBAdapter isPasscodeLockedOutForUserId:", 3, kBoolObj, 2,
                    (IMP)l8_mkbAdapter_isLockedOutForUser, &gOriginalMKBAdapterIsLockedOutForUser);
                (void)l8_swap_exact(
                    class_getInstanceMethod(mkbAdapter, sel_registerName("backoffTimeout")),
                    "LAPSPasscodePersistenceMKBAdapter backoffTimeout", 2, "@@:",
                    (IMP)l8_mkbAdapter_backoffTimeout, &gOriginalMKBAdapterBackoffTimeout);
                (void)l8_swap_exact(
                    class_getInstanceMethod(mkbAdapter, sel_registerName("backoffTimeoutForUserId:")),
                    "LAPSPasscodePersistenceMKBAdapter backoffTimeoutForUserId:", 3, "@@:@",
                    (IMP)l8_mkbAdapter_backoffTimeoutForUser, &gOriginalMKBAdapterBackoffTimeoutForUser);
                (void)l8_swap_exact(
                    class_getInstanceMethod(mkbAdapter, sel_registerName("failedPasscodeAttempts")),
                    "LAPSPasscodePersistenceMKBAdapter failedPasscodeAttempts", 2, "@@:",
                    (IMP)l8_mkbAdapter_failedAttempts, &gOriginalMKBAdapterFailedAttempts);
                (void)l8_swap_exact(
                    class_getInstanceMethod(mkbAdapter, sel_registerName("failedPasscodeAttemptsForUserId:")),
                    "LAPSPasscodePersistenceMKBAdapter failedPasscodeAttemptsForUserId:", 3, "@@:@",
                    (IMP)l8_mkbAdapter_failedAttemptsForUser, &gOriginalMKBAdapterFailedAttemptsForUser);
            });
        }

        Class curService = objc_lookUpClass("LAPSCurrentPasscodeService");
        if (curService != Nil) {
            static dispatch_once_t once;
            dispatch_once(&once, ^{
                (void)l8_swap_any(
                    class_getInstanceMethod(curService, sel_registerName("hasPasscode")),
                    "LAPSCurrentPasscodeService hasPasscode", 2, kBoolGetter, 2,
                    (IMP)l8_currentPasscodeService_hasPasscode,
                    &gOriginalCurrentServiceHasPasscode);
                (void)l8_swap_exact(
                    class_getInstanceMethod(curService, sel_registerName("passcodeType")),
                    "LAPSCurrentPasscodeService passcodeType", 2, "@@:",
                    (IMP)l8_currentPasscodeService_passcodeType,
                    &gOriginalCurrentServicePasscodeType);
            });
        }

        Class authDTO = objc_lookUpClass("LAPSPasscodeChangeAuthorizerDTOAdapter");
        if (authDTO != Nil) {
            static dispatch_once_t once;
            dispatch_once(&once, ^{
                static const char *const kBlk1[] = {"v@:@?", "v@:@"};
                static const char *const kBlk3[] = {"v@:@@@?", "v@:@@@"};
                (void)l8_swap_any(
                    class_getInstanceMethod(authDTO, sel_registerName("authorizeWithCompletion:")),
                    "LAPSPasscodeChangeAuthorizerDTOAdapter authorizeWithCompletion:",
                    3, kBlk1, 2, (IMP)l8_auth_dto_authorize, &gOriginalAuthDTOAuthorize);
                (void)l8_swap_any(
                    class_getInstanceMethod(authDTO, sel_registerName("_authorizePasscodeChangeWithCompletion:")),
                    "LAPSPasscodeChangeAuthorizerDTOAdapter _authorizePasscodeChangeWithCompletion:",
                    3, kBlk1, 2, (IMP)l8_auth_dto_passcodeChange, &gOriginalAuthDTOPasscodeChange);
                (void)l8_swap_any(
                    class_getInstanceMethod(authDTO, sel_registerName("_authorizePasscodeRemovalWithCompletion:")),
                    "LAPSPasscodeChangeAuthorizerDTOAdapter _authorizePasscodeRemovalWithCompletion:",
                    3, kBlk1, 2, (IMP)l8_auth_dto_passcodeRemoval, &gOriginalAuthDTOPasscodeRemoval);
                (void)l8_swap_any(
                    class_getInstanceMethod(authDTO, sel_registerName("_authorizePasscodeVerificationWithCompletion:")),
                    "LAPSPasscodeChangeAuthorizerDTOAdapter _authorizePasscodeVerificationWithCompletion:",
                    3, kBlk1, 2, (IMP)l8_auth_dto_passcodeVerification, &gOriginalAuthDTOPasscodeVerification);
                (void)l8_swap_any(
                    class_getInstanceMethod(authDTO, sel_registerName("_authorizePasscodeRecoveryWithCompletion:")),
                    "LAPSPasscodeChangeAuthorizerDTOAdapter _authorizePasscodeRecoveryWithCompletion:",
                    3, kBlk1, 2, (IMP)l8_auth_dto_passcodeRecovery, &gOriginalAuthDTOPasscodeRecovery);
                (void)l8_swap_any(
                    class_getInstanceMethod(authDTO, sel_registerName("_authorizeOperationWithIdentifier:options:completion:")),
                    "LAPSPasscodeChangeAuthorizerDTOAdapter _authorizeOperationWithIdentifier:options:completion:",
                    5, kBlk3, 2, (IMP)l8_auth_dto_operation, &gOriginalAuthDTOOperation);
            });
        }

        Class mc = objc_lookUpClass("MCProfileConnection");
        if (mc != Nil) {
            static dispatch_once_t once;
            dispatch_once(&once, ^{
                (void)l8_swap_any(
                    class_getInstanceMethod(mc, sel_registerName("passcode:meetsCurrentConstraintsOutError:")),
                    "MCProfileConnection passcode:meetsCurrentConstraintsOutError:",
                    4, kObjErrBool, 2, (IMP)l8_mc_constraints, &gOriginalMCConstraints);
                (void)l8_swap_any(
                    class_getInstanceMethod(mc, sel_registerName("passcodeContext:meetsCurrentConstraintsOutError:")),
                    "MCProfileConnection passcodeContext:meetsCurrentConstraintsOutError:",
                    4, kObjErrBool, 2, (IMP)l8_mc_constraintsCtx, &gOriginalMCConstraintsCtx);
                (void)l8_swap_any(
                    class_getInstanceMethod(mc, sel_registerName("changePasscodeFrom:to:outError:")),
                    "MCProfileConnection changePasscodeFrom:to:outError:",
                    5, kTwoObjErrBool, 2, (IMP)l8_mc_changeFromTo, &gOriginalMCChangeFromTo);
                (void)l8_swap_any(
                    class_getInstanceMethod(mc, sel_registerName("changePasscodeFrom:to:skipRecovery:outError:")),
                    "MCProfileConnection changePasscodeFrom:to:skipRecovery:outError:",
                    6, kChangeSkipEnc, 4, (IMP)l8_mc_changeFromToSkip, &gOriginalMCChangeFromToSkip);
                (void)l8_swap_any(
                    class_getInstanceMethod(
                        mc, sel_registerName("changePasscodeWithOldPasscodeContext:newPasscodeContext:skipRecovery:outError:")),
                    "MCProfileConnection changePasscodeWithOldPasscodeContext:newPasscodeContext:skipRecovery:outError:",
                    6, kChangeSkipEnc, 4, (IMP)l8_mc_changeCtxSkip, &gOriginalMCChangeCtxSkip);
                (void)l8_swap_any(
                    class_getInstanceMethod(
                        mc, sel_registerName("changePasscodeWithOldPasscodeContext:newPasscodeContext:outError:")),
                    "MCProfileConnection changePasscodeWithOldPasscodeContext:newPasscodeContext:outError:",
                    5, kTwoObjErrBool, 2, (IMP)l8_mc_changeCtx, &gOriginalMCChangeCtx);
            });
        }

        Class pinCtrl = objc_lookUpClass("DevicePINController");
        if (pinCtrl != Nil) {
            static dispatch_once_t once;
            dispatch_once(&once, ^{
                static const char *const kInt[] = {"i@:", "I@:"};
                static const char *const kLong[] = {"q@:", "Q@:"};
                Method lenM = class_getInstanceMethod(pinCtrl, sel_registerName("pinLength"));
                if (!l8_swap_any(lenM, "DevicePINController pinLength", 2, kInt, 2,
                                 (IMP)l8_devicePIN_pinLengthInt, &gOriginalDevicePINLengthInt)) {
                    (void)l8_swap_any(lenM, "DevicePINController pinLength", 2, kLong, 2,
                                      (IMP)l8_devicePIN_pinLengthLong, &gOriginalDevicePINLengthLong);
                }
                (void)l8_swap_any(
                    class_getInstanceMethod(pinCtrl, sel_registerName("isNumericPIN")),
                    "DevicePINController isNumericPIN", 2, kBoolGetter, 2,
                    (IMP)l8_devicePIN_isNumeric, &gOriginalDevicePINIsNumeric);
                (void)l8_swap_any(
                    class_getInstanceMethod(pinCtrl, sel_registerName("simplePIN")),
                    "DevicePINController simplePIN", 2, kBoolGetter, 2,
                    (IMP)l8_devicePIN_simplePIN, &gOriginalDevicePINSimplePIN);
            });
        }
    }

    /* Supporting sections */
    l8_acm_install_if_ready();
    l8_acmpool_install_if_ready();
    l8_acmdaemon_install_if_ready();
    l8_passcodematch_install_if_ready();
    l8_springboard_install_if_ready();

    /* LAContext hooks. The flag is set after the swaps, never reserved before
     * them: latching it here meant a missing LAContext selector disabled these
     * hooks for the whole process, since nothing ran the install twice. */
    if (!atomic_load(&gLAFInstalled)) {
        Class cls = objc_lookUpClass(L8_LA_CONTEXT_CLASS);
        if (cls != Nil) {
            {
                (void)l8_swap_exact(
                    class_getInstanceMethod(cls, sel_registerName("evaluatePolicy:options:reply:")),
                    "LAContext evaluatePolicy:options:reply:", 5, "v@:q@@?",
                    (IMP)l8_evaluate, &gOriginalEvaluate);
                (void)l8_swap_exact(
                    class_getInstanceMethod(cls, sel_registerName("evaluatePolicy:options:error:")),
                    "LAContext evaluatePolicy:options:error:", 5, "@@:q@^@",
                    (IMP)l8_evaluateSync, &gOriginalEvaluateSync);
                (void)l8_swap_any(
                    class_getInstanceMethod(cls, sel_registerName("canEvaluatePolicy:error:")),
                    "LAContext canEvaluatePolicy:error:", 4, (const char *const[]){"B@:q^@", "c@:q^@"},
                    2, (IMP)l8_canEvaluate, &gOriginalCanEvaluate);
                (void)l8_swap_exact(
                    class_getInstanceMethod(cls, sel_registerName("evaluateAccessControl:operation:localizedReason:reply:")),
                    "LAContext evaluateAccessControl:operation:localizedReason:reply:", 6,
                    "v@:^{__SecAccessControl=}q@@?", (IMP)l8_access, &gOriginalAccess);
                (void)l8_swap_exact(
                    class_getInstanceMethod(cls, sel_registerName("evaluateAccessControl:operation:options:reply:")),
                    "LAContext evaluateAccessControl:operation:options:reply:", 6,
                    "v@:^{__SecAccessControl=}q@@?", (IMP)l8_accessOptions, &gOriginalAccessOptions);
                (void)l8_swap_exact(
                    class_getInstanceMethod(cls, sel_registerName("evaluateAccessControl:operation:options:error:")),
                    "LAContext evaluateAccessControl:operation:options:error:", 6,
                    "@@:^{__SecAccessControl=}q@^@", (IMP)l8_accessSync, &gOriginalAccessSync);
                if (gOriginalEvaluate != NULL && gOriginalEvaluateSync != NULL &&
                    gOriginalCanEvaluate != NULL && gOriginalAccess != NULL &&
                    gOriginalAccessOptions != NULL && gOriginalAccessSync != NULL) {
                    atomic_store(&gLAFInstalled, true);
                }
            }
        }
    }
}

/* Pure Mach-O memory inspection: runs inside objc_addLoadImageFunc with libobjc's
 * runtime lock held, so it MUST NOT make any ObjC runtime calls. */
static BOOL is_watched_image(const struct mach_header *header) {
    if (header == NULL || header->magic != MH_MAGIC_64) return NO;
    /* MH_BUNDLE plugins (e.g. ModuleACM.bundle, MechPasscode.bundle) have no
     * LC_ID_DYLIB load command. In coreauthd, trigger deferred_install() on any
     * dynamically loaded MH_BUNDLE so ContextPluginACM hooks install reliably. */
    if (header->filetype == MH_BUNDLE && l8_is_coreauthd_process()) {
        return YES;
    }
    const struct load_command *command =
        (const struct load_command *)((const char *)header + sizeof(struct mach_header_64));
    for (uint32_t i = 0; i < header->ncmds; i++) {
        if (command->cmd == LC_ID_DYLIB) {
            const struct dylib_command *dylib = (const struct dylib_command *)command;
            const char *name = (const char *)command + dylib->dylib.name.offset;
            return strstr(name, "/LocalAuthentication") != NULL ||
                   strstr(name, "/SpringBoardFoundation.framework/") != NULL ||
                   strstr(name, "/SpringBoardUIServices.framework/") != NULL ||
                   strstr(name, "/SpringBoard.framework/") != NULL ||
                   strstr(name, "/PreferencesUI.framework/") != NULL ||
                   strstr(name, "/Preferences.framework/") != NULL ||
                   strstr(name, "/PasscodeAndBiometricsSettings.framework/") != NULL ||
                   strstr(name, "/ManagedConfiguration.framework/") != NULL ||
                   strstr(name, "/ModuleACM.bundle/") != NULL;
        }
        command = (const struct load_command *)((const char *)command + command->cmdsize);
    }
    return NO;
}

#ifndef LITER8_LOCALAUTH_TEST
static dispatch_queue_t gL8InstallQueue = NULL;

static void deferred_install(void *context) {
    (void)context;
    @autoreleasepool {
        install_if_ready();
    }
}

static void image_loaded(const struct mach_header *header) {
    if (!is_watched_image(header)) return;
    if (gL8InstallQueue != NULL) {
        dispatch_async_f(gL8InstallQueue, NULL, deferred_install);
    }
}

__attribute__((constructor))
static void install(void) {
    if (!l8_is_allowed_process()) return;
    @autoreleasepool {
        gL8InstallQueue = dispatch_queue_create("com.liter8.localauth.install",
                                                DISPATCH_QUEUE_SERIAL);
        install_if_ready();
        objc_addLoadImageFunc(image_loaded);
    }
}

#else

#import <LocalAuthentication/LocalAuthentication.h>
#include <fcntl.h>
#include <unistd.h>

extern void l8_springboard_reset_for_test(void);
extern bool l8_springboard_is_unlocked_for_test(void);

static int gTestFailures = 0;

static void check(const char *label, bool cond) {
    if (!cond) {
        printf("FAIL: %s\n", label);
        gTestFailures++;
    }
}

static void create_regular_file(const char *path, mode_t mode, const void *bytes, size_t len) {
    unlink(path);
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) {
        perror("open");
        exit(1);
    }
    if (len > 0 && bytes != NULL) {
        ssize_t w = write(fd, bytes, len);
        (void)w;
    }
    fchmod(fd, mode);
    close(fd);
}

/* --- Mock classes for Settings (Preferences) & SpringBoard tests --- */

@interface L8TestDummyType : NSObject
@property (nonatomic, assign) BOOL hasFixedLength;
@end
@implementation L8TestDummyType
@end

@interface LAPSPasscode : NSObject {
@public
    NSData *_data;
    id _type;
}
- (instancetype)initWithPasscode:(NSString *)passcode type:(id)type;
- (instancetype)initWithLocalizedPasscode:(NSString *)passcode type:(id)type;
- (id)type;
- (NSData *)data;
@end
@implementation LAPSPasscode
- (instancetype)initWithPasscode:(NSString *)passcode type:(id)type {
    self = [super init];
    if (self) {
        _data = [[passcode dataUsingEncoding:NSUTF8StringEncoding] copy];
        _type = [type retain];
    }
    return self;
}
- (instancetype)initWithLocalizedPasscode:(NSString *)passcode type:(id)type {
    return [self initWithPasscode:passcode type:type];
}
- (id)type { return _type; }
- (NSData *)data { return _data; }
- (BOOL)isEqual:(id)other {
    /* Deliberately return NO on pointer mismatch so the test proves
     * l8_passcodematch's isEqual: hook performs the HMAC comparison. */
    return self == other;
}
- (void)dealloc {
    [_data release];
    [_type release];
    [super dealloc];
}
@end

@interface MCPasscodeContext : NSObject
@property (nonatomic, copy) NSString *passcode;
@end
@implementation MCPasscodeContext
- (void)dealloc {
    [_passcode release];
    [super dealloc];
}
@end

@interface LAPSPasscodeType : NSObject
@property (nonatomic, assign) long identifier;
+ (instancetype)noneType;
+ (instancetype)numericFourDigitsType;
+ (instancetype)numericSixDigitsType;
+ (instancetype)numericCustomDigitsType;
+ (instancetype)alphanumericType;
@end
@implementation LAPSPasscodeType
+ (instancetype)l8_typeWithId:(long)ident {
    LAPSPasscodeType *t = [[[self alloc] init] autorelease];
    t.identifier = ident;
    return t;
}
+ (instancetype)noneType { return [self l8_typeWithId:0]; }
+ (instancetype)numericFourDigitsType { return [self l8_typeWithId:1]; }
+ (instancetype)numericSixDigitsType { return [self l8_typeWithId:2]; }
+ (instancetype)numericCustomDigitsType { return [self l8_typeWithId:3]; }
+ (instancetype)alphanumericType { return [self l8_typeWithId:4]; }
@end

@interface MCProfileConnection : NSObject
@property (nonatomic, assign) BOOL stockPasscodeSet;
@property (nonatomic, assign) BOOL stockChangeCalled;
- (BOOL)isPasscodeSet;
- (int)unlockScreenType;
- (int)unlockScreenTypeWithOutSimplePasscodeType:(int *)outSimple;
- (BOOL)passcode:(NSString *)passcode meetsCurrentConstraintsOutError:(NSError **)err;
- (BOOL)passcodeContext:(id)ctx meetsCurrentConstraintsOutError:(NSError **)err;
- (BOOL)changePasscodeFrom:(NSString *)oldP to:(NSString *)newP outError:(NSError **)err;
- (BOOL)changePasscodeFrom:(NSString *)oldP to:(NSString *)newP skipRecovery:(BOOL)skip outError:(NSError **)err;
- (BOOL)changePasscodeWithOldPasscodeContext:(id)oldCtx newPasscodeContext:(id)newCtx skipRecovery:(BOOL)skip outError:(NSError **)err;
@end
@implementation MCProfileConnection
- (BOOL)isPasscodeSet { return _stockPasscodeSet; }
- (int)unlockScreenType { return 2; }
- (int)unlockScreenTypeWithOutSimplePasscodeType:(int *)outSimple {
    if (outSimple) *outSimple = -1;
    return 2;
}
- (BOOL)passcode:(NSString *)passcode meetsCurrentConstraintsOutError:(NSError **)err {
    (void)passcode;
    if (err) *err = [NSError errorWithDomain:@"MC" code:-1 userInfo:nil];
    return NO;
}
- (BOOL)passcodeContext:(id)ctx meetsCurrentConstraintsOutError:(NSError **)err {
    (void)ctx;
    if (err) *err = [NSError errorWithDomain:@"MC" code:-1 userInfo:nil];
    return NO;
}
- (BOOL)changePasscodeFrom:(NSString *)oldP to:(NSString *)newP outError:(NSError **)err {
    (void)oldP; (void)newP;
    _stockChangeCalled = YES;
    if (err) *err = [NSError errorWithDomain:@"MC" code:-1 userInfo:nil];
    return NO;
}
- (BOOL)changePasscodeFrom:(NSString *)oldP to:(NSString *)newP skipRecovery:(BOOL)skip outError:(NSError **)err {
    (void)oldP; (void)newP; (void)skip;
    _stockChangeCalled = YES;
    if (err) *err = [NSError errorWithDomain:@"MC" code:-1 userInfo:nil];
    return NO;
}
- (BOOL)changePasscodeWithOldPasscodeContext:(id)oldCtx newPasscodeContext:(id)newCtx skipRecovery:(BOOL)skip outError:(NSError **)err {
    (void)oldCtx; (void)newCtx; (void)skip;
    _stockChangeCalled = YES;
    if (err) *err = [NSError errorWithDomain:@"MC" code:-1 userInfo:nil];
    return NO;
}
@end

@interface LAPSPasscodePersistenceMCAdapter : NSObject
@property (nonatomic, assign) BOOL stockHasPasscode;
@property (nonatomic, assign) BOOL stockChangeCalled;
- (BOOL)hasPasscode;
- (id)passcodeType;
- (BOOL)canChangePasscode;
- (BOOL)canRemovePasscode:(NSError **)err;
- (BOOL)changePasscode:(id)oldP to:(id)newP enableRecovery:(BOOL)rec error:(NSError **)err;
@end
@implementation LAPSPasscodePersistenceMCAdapter
- (BOOL)hasPasscode { return _stockHasPasscode; }
- (id)passcodeType { return [LAPSPasscodeType noneType]; }
- (BOOL)canChangePasscode { return NO; }
- (BOOL)canRemovePasscode:(NSError **)err {
    if (err) *err = [NSError errorWithDomain:@"MC" code:-1 userInfo:nil];
    return NO;
}
- (BOOL)changePasscode:(id)oldP to:(id)newP enableRecovery:(BOOL)rec error:(NSError **)err {
    (void)oldP; (void)newP; (void)rec;
    _stockChangeCalled = YES;
    if (err) *err = [NSError errorWithDomain:@"LAPS" code:-1 userInfo:nil];
    return NO;
}
@end

@interface LAPSPasscodePersistenceLAAdapter : NSObject
- (BOOL)canRemovePasscode:(NSError **)err;
@end
@implementation LAPSPasscodePersistenceLAAdapter
- (BOOL)canRemovePasscode:(NSError **)err {
    if (err) *err = [NSError errorWithDomain:@"com.apple.LocalAuthentication.LAPSErrorDomain" code:8 userInfo:nil];
    return NO;
}
@end

@interface LAPSPasscodePersistenceCDPAdapter : NSObject
@property (nonatomic, assign) BOOL stockReportCalled;
- (void)reportPasscodeDidChangeTo:(id)passcode passcodeType:(id)ptype completion:(void (^)(NSError *))completion;
@end
@implementation LAPSPasscodePersistenceCDPAdapter
- (void)reportPasscodeDidChangeTo:(id)passcode passcodeType:(id)ptype completion:(void (^)(NSError *))completion {
    (void)passcode; (void)ptype;
    _stockReportCalled = YES;
    if (completion) completion([NSError errorWithDomain:@"CDP" code:-5000 userInfo:nil]);
}
@end

@interface LAPSPasscodePersistenceMKBAdapter : NSObject
@property (nonatomic, assign) BOOL stockVerifyCalled;
- (NSError *)verifyPasscode:(id)passcode;
- (NSError *)verifyPasscode:(id)passcode contextRef:(id)contextRef;
- (NSError *)verifyPasscode:(id)passcode userId:(id)userId contextRef:(id)contextRef;
- (NSError *)_verifyPasscode:(id)passcode options:(id)options;
- (NSError *)_verifyPasscode:(id)passcode contextRef:(id)contextRef options:(id)options;
- (BOOL)isPasscodeLockedOut;
- (BOOL)isPasscodeLockedOutForUserId:(id)userId;
- (NSNumber *)backoffTimeout;
- (NSNumber *)backoffTimeoutForUserId:(id)userId;
- (NSNumber *)failedPasscodeAttempts;
- (NSNumber *)failedPasscodeAttemptsForUserId:(id)userId;
@end
@implementation LAPSPasscodePersistenceMKBAdapter
- (NSError *)verifyPasscode:(id)passcode {
    (void)passcode;
    _stockVerifyCalled = YES;
    return [NSError errorWithDomain:@"MKB" code:-1 userInfo:nil];
}
- (NSError *)verifyPasscode:(id)passcode contextRef:(id)contextRef {
    (void)passcode; (void)contextRef;
    _stockVerifyCalled = YES;
    return [NSError errorWithDomain:@"MKB" code:-1 userInfo:nil];
}
- (NSError *)verifyPasscode:(id)passcode userId:(id)userId contextRef:(id)contextRef {
    (void)passcode; (void)userId; (void)contextRef;
    _stockVerifyCalled = YES;
    return [NSError errorWithDomain:@"MKB" code:-1 userInfo:nil];
}
- (NSError *)_verifyPasscode:(id)passcode options:(id)options {
    (void)passcode; (void)options;
    _stockVerifyCalled = YES;
    return [NSError errorWithDomain:@"MKB" code:-1 userInfo:nil];
}
- (NSError *)_verifyPasscode:(id)passcode contextRef:(id)contextRef options:(id)options {
    (void)passcode; (void)contextRef; (void)options;
    _stockVerifyCalled = YES;
    return [NSError errorWithDomain:@"MKB" code:-1 userInfo:nil];
}
- (BOOL)isPasscodeLockedOut { return YES; }
- (BOOL)isPasscodeLockedOutForUserId:(id)userId { (void)userId; return YES; }
- (NSNumber *)backoffTimeout { return @999; }
- (NSNumber *)backoffTimeoutForUserId:(id)userId { (void)userId; return @999; }
- (NSNumber *)failedPasscodeAttempts { return @99; }
- (NSNumber *)failedPasscodeAttemptsForUserId:(id)userId { (void)userId; return @99; }
@end

@interface LAPSCurrentPasscodeService : NSObject
@property (nonatomic, assign) BOOL stockHasPasscode;
- (BOOL)hasPasscode;
- (id)passcodeType;
@end
@implementation LAPSCurrentPasscodeService
- (BOOL)hasPasscode { return _stockHasPasscode; }
- (id)passcodeType { return [LAPSPasscodeType noneType]; }
@end

@interface LAPSPasscodeChangeAuthorizerDTOAdapter : NSObject
@property (nonatomic, assign) BOOL stockAuthCalled;
- (void)authorizeWithCompletion:(void (^)(NSError *))completion;
- (void)_authorizePasscodeChangeWithCompletion:(void (^)(NSError *))completion;
- (void)_authorizePasscodeRemovalWithCompletion:(void (^)(NSError *))completion;
- (void)_authorizeOperationWithIdentifier:(NSString *)ident options:(NSDictionary *)opts completion:(void (^)(NSError *))completion;
@end
@implementation LAPSPasscodeChangeAuthorizerDTOAdapter
- (void)authorizeWithCompletion:(void (^)(NSError *))completion {
    _stockAuthCalled = YES;
    if (completion) completion([NSError errorWithDomain:@"DTO" code:-3 userInfo:nil]);
}
- (void)_authorizePasscodeChangeWithCompletion:(void (^)(NSError *))completion {
    _stockAuthCalled = YES;
    if (completion) completion([NSError errorWithDomain:@"DTO" code:-3 userInfo:nil]);
}
- (void)_authorizePasscodeRemovalWithCompletion:(void (^)(NSError *))completion {
    _stockAuthCalled = YES;
    if (completion) completion([NSError errorWithDomain:@"DTO" code:-3 userInfo:nil]);
}
- (void)_authorizeOperationWithIdentifier:(NSString *)ident options:(NSDictionary *)opts completion:(void (^)(NSError *))completion {
    (void)ident; (void)opts;
    _stockAuthCalled = YES;
    if (completion) completion([NSError errorWithDomain:@"DTO" code:-3 userInfo:nil]);
}
@end

@interface LACDTORatchetSEPStateParser : NSObject
@property (nonatomic, assign) NSUInteger lastLen;
- (id)gracePeriodStateFromState:(NSData *)state;
- (id)timerConfigurationFromState:(NSData *)state;
@end
@implementation LACDTORatchetSEPStateParser
- (id)gracePeriodStateFromState:(NSData *)state {
    _lastLen = state.length;
    return @"grace";
}
- (id)timerConfigurationFromState:(NSData *)state {
    _lastLen = state.length;
    return @"timer";
}
@end

@interface LACDTORatchetManager : NSObject
@property (nonatomic, assign) BOOL stockArmCalled;
- (BOOL)isFeatureEnabled;
- (BOOL)isFeatureAvailable;
- (BOOL)isFeatureStrictModeEnabled;
- (void)performArmRequestWithIdentifier:(id)ident context:(id)ctx options:(id)opts completion:(void (^)(id, NSError *))completion;
- (void)performArmRequestWithContext:(id)ctx options:(id)opts completion:(void (^)(id, NSError *))completion;
@end
@implementation LACDTORatchetManager
- (BOOL)isFeatureEnabled { return YES; }
- (BOOL)isFeatureAvailable { return YES; }
- (BOOL)isFeatureStrictModeEnabled { return YES; }
- (void)performArmRequestWithIdentifier:(id)ident context:(id)ctx options:(id)opts completion:(void (^)(id, NSError *))completion {
    (void)ident; (void)ctx; (void)opts;
    _stockArmCalled = YES;
    if (completion) completion(nil, [NSError errorWithDomain:@"DTO" code:-3 userInfo:nil]);
}
- (void)performArmRequestWithContext:(id)ctx options:(id)opts completion:(void (^)(id, NSError *))completion {
    (void)ctx; (void)opts;
    _stockArmCalled = YES;
    if (completion) completion(nil, [NSError errorWithDomain:@"DTO" code:-3 userInfo:nil]);
}
@end

@interface DevicePINController : NSObject
- (int)pinLength;
- (BOOL)isNumericPIN;
- (BOOL)simplePIN;
@end
@implementation DevicePINController
- (int)pinLength { return 4; }
- (BOOL)isNumericPIN { return NO; }
- (BOOL)simplePIN { return NO; }
@end

@interface SBFMobileKeyBagUnlockOptions : NSObject
@property (nonatomic, copy) NSData *passcode;
@end
@implementation SBFMobileKeyBagUnlockOptions
- (void)dealloc {
    [_passcode release];
    [super dealloc];
}
@end

@interface SBFMobileKeyBag : NSObject
@property (nonatomic, assign) BOOL stockHasPasscode;
- (BOOL)unlockWithOptions:(id)options error:(NSError **)error;
- (BOOL)unlockWithPasscode:(NSString *)passcode error:(NSError **)error;
- (BOOL)verifyWithOptions:(id)options error:(NSError **)error;
- (BOOL)hasPasscodeSet;
- (void)lockSkippingGracePeriod:(BOOL)skip;
@end
@implementation SBFMobileKeyBag
- (BOOL)unlockWithOptions:(id)options error:(NSError **)error {
    (void)options;
    if (error) *error = nil;
    return YES;
}
- (BOOL)unlockWithPasscode:(NSString *)passcode error:(NSError **)error {
    (void)passcode;
    if (error) *error = nil;
    return YES;
}
- (BOOL)verifyWithOptions:(id)options error:(NSError **)error {
    (void)options;
    if (error) *error = nil;
    return YES;
}
- (BOOL)hasPasscodeSet { return _stockHasPasscode; }
- (void)lockSkippingGracePeriod:(BOOL)skip { (void)skip; }
@end

@interface SBFMobileKeyBagState : NSObject
- (long)lockState;
- (BOOL)isEffectivelyLocked;
- (double)backOffTime;
- (unsigned long)failedAttemptCount;
- (BOOL)permanentlyBlocked;
- (BOOL)isPermanentlyBlocked;
- (BOOL)shouldWipe;
@end
@implementation SBFMobileKeyBagState
- (long)lockState { return 0; }
- (BOOL)isEffectivelyLocked { return NO; }
- (double)backOffTime { return 0.0; }
- (unsigned long)failedAttemptCount { return 0; }
- (BOOL)permanentlyBlocked { return NO; }
- (BOOL)isPermanentlyBlocked { return NO; }
- (BOOL)shouldWipe { return NO; }
@end

@interface SBFUserAuthenticationController : NSObject
@property (nonatomic, assign) BOOL stockAuth;
@property (nonatomic, assign) BOOL shouldRevokeNow;
- (BOOL)isAuthenticated;
- (BOOL)isAuthenticatedCached;
- (BOOL)_isUserAuthenticated;
- (BOOL)hasPasscodeSet;
- (BOOL)_performNilPasscodeCheck;
- (BOOL)_shouldRevokeAuthenticationNow;
- (void)revokeAuthenticationImmediatelyForPublicReason:(NSString *)reason;
- (void)revokeAuthenticationIfNecessaryForPublicReason:(NSString *)reason;
- (void)revokeAuthenticationImmediatelyIfNecessaryForPublicReason:(NSString *)reason;
@end
@implementation SBFUserAuthenticationController
- (instancetype)init {
    self = [super init];
    if (self) {
        _stockAuth = YES;
        _shouldRevokeNow = YES;
    }
    return self;
}
- (BOOL)isAuthenticated { return _stockAuth; }
- (BOOL)isAuthenticatedCached { return _stockAuth; }
- (BOOL)_isUserAuthenticated { return _stockAuth; }
- (BOOL)hasPasscodeSet { return NO; }
- (BOOL)_performNilPasscodeCheck { return YES; }
- (BOOL)_shouldRevokeAuthenticationNow { return _shouldRevokeNow; }
- (void)revokeAuthenticationImmediatelyForPublicReason:(NSString *)reason { (void)reason; }
- (void)revokeAuthenticationIfNecessaryForPublicReason:(NSString *)reason { (void)reason; }
- (void)revokeAuthenticationImmediatelyIfNecessaryForPublicReason:(NSString *)reason { (void)reason; }
@end

@interface SBFDeviceLockOutController : NSObject
- (BOOL)isTemporarilyBlocked;
- (BOOL)isPermanentlyBlocked;
- (BOOL)isBlocked;
- (BOOL)isLockedOut;
- (double)timeIntervalUntilUnblockedSinceReferenceDate;
@end
@implementation SBFDeviceLockOutController
- (BOOL)isTemporarilyBlocked { return NO; }
- (BOOL)isPermanentlyBlocked { return NO; }
- (BOOL)isBlocked { return NO; }
- (BOOL)isLockedOut { return NO; }
- (double)timeIntervalUntilUnblockedSinceReferenceDate { return 0.0; }
@end

@interface SBBacklightController : NSObject
@property (nonatomic, assign) int fadeCalls;
- (void)_startFadeOutAnimationFromLockSource:(int)source;
@end
@implementation SBBacklightController
- (void)_startFadeOutAnimationFromLockSource:(int)source { (void)source; _fadeCalls++; }
@end

@interface SBLockScreenManager : NSObject
@property (nonatomic, assign) int lockCalls;
- (BOOL)lockUIFromSource:(int)source withOptions:(id)options;
- (void)lockUIFromSource:(int)source withOptions:(id)options completion:(void (^)(void))completion;
- (void)_setUILocked:(BOOL)locked;
@end
@implementation SBLockScreenManager
- (BOOL)lockUIFromSource:(int)source withOptions:(id)options {
    (void)source; (void)options;
    _lockCalls++;
    return YES;
}
- (void)lockUIFromSource:(int)source withOptions:(id)options completion:(void (^)(void))completion {
    (void)source; (void)options;
    _lockCalls++;
    if (completion) completion();
}
- (void)_setUILocked:(BOOL)locked { (void)locked; }
@end

@interface SBUIPasscodeLockViewFactory : NSObject
+ (id)passcodeLockViewForStyle:(int)style;
+ (id)lightPasscodeLockViewForStyle:(int)style;
+ (id)passcodeLockViewForUsersCurrentStyle;
+ (id)lightPasscodeLockViewForUsersCurrentStyle;
+ (id)installTonightPasscodeLockViewForUsersCurrentStyle;
@end
@implementation SBUIPasscodeLockViewFactory
+ (id)passcodeLockViewForStyle:(int)style { return @(style); }
+ (id)lightPasscodeLockViewForStyle:(int)style { return @(100 + style); }
+ (id)passcodeLockViewForUsersCurrentStyle { return @(-1); }
+ (id)lightPasscodeLockViewForUsersCurrentStyle { return @(-2); }
+ (id)installTonightPasscodeLockViewForUsersCurrentStyle { return @(-3); }
@end

static IMP gL8SwapTestForwardOriginal;
/* Stock stand-ins for the LAContext test class: the tweak's own IMPs would make
 * l8_swap_any treat the method as already swapped and record no original. */
static void l8_test_stock_reply(id self, SEL _cmd, NSInteger policy, id options, id reply) {
    (void)self; (void)_cmd; (void)policy; (void)options; (void)reply;
}
static id l8_test_stock_sync(id self, SEL _cmd, NSInteger policy, id options, NSError **error) {
    (void)self; (void)_cmd; (void)policy; (void)options; (void)error;
    return nil;
}
static BOOL l8_test_stock_can(id self, SEL _cmd, NSInteger policy, NSError **error) {
    (void)self; (void)_cmd; (void)policy; (void)error;
    return NO;
}
static void l8_test_stock_access(id self, SEL _cmd, id control, NSInteger op, id reason, id reply) {
    (void)self; (void)_cmd; (void)control; (void)op; (void)reason; (void)reply;
}
static void l8_test_stock_access_opts(id self, SEL _cmd, id control, NSInteger op, id options, id reply) {
    (void)self; (void)_cmd; (void)control; (void)op; (void)options; (void)reply;
}
static id l8_test_stock_access_sync(id self, SEL _cmd, id control, NSInteger op, id options, NSError **error) {
    (void)self; (void)_cmd; (void)control; (void)op; (void)options; (void)error;
    return nil;
}

static BOOL l8_swap_test_forward(id self, SEL _cmd) { (void)self; (void)_cmd; return YES; }
static BOOL l8_swap_test_hook(id self, SEL _cmd) {
    return ((BOOL (*)(id, SEL))gL8SwapTestForwardOriginal)(self, _cmd);
}

static void test_pbkdf2_store(void) {
    const char *envStorePath = l8_passcode_store_is_set() ? NULL : getenv("L8_PASSCODE_STORE_PATH");
    check("store path env set for test", envStorePath != NULL && envStorePath[0] != '\0');
    char storePath[1024] = {0};
    if (envStorePath != NULL) {
        snprintf(storePath, sizeof(storePath), "%s", envStorePath);
    }
    l8_passcode_store_clear();

    check("store initially unset", !l8_passcode_store_is_set());
    uint32_t ptype = 99, plen = 99, failed = 99;
    int64_t lockout = 99;
    check("get_meta when unset returns L8_PC_NOT_SET",
          l8_passcode_store_get_meta(&ptype, &plen, &failed, &lockout) == L8_PC_NOT_SET);
    uint32_t rem = 99;
    check("verify when unset returns L8_PC_NOT_SET",
          l8_passcode_store_verify("123456", 6, 1000, &rem) == L8_PC_NOT_SET);
    check("clear when unset is idempotent", l8_passcode_store_clear() == L8_PC_OK);

    check("reject invalid set inputs",
          l8_passcode_store_set(NULL, 6, 0, 6) == L8_PC_ERR &&
          l8_passcode_store_set("123456", 0, 0, 6) == L8_PC_ERR &&
          l8_passcode_store_set("123456", 6, 4, 6) == L8_PC_ERR);

    check("set 6-digit passcode",
          l8_passcode_store_set("123456", 6, L8_PC_TYPE_SIMPLE_6, 6) == L8_PC_OK);
    check("store reports is_set", l8_passcode_store_is_set());

    struct stat st;
    check("store file is 96 bytes and 0600",
          lstat(storePath, &st) == 0 && S_ISREG(st.st_mode) &&
          st.st_size == 96 && (st.st_mode & 0777) == 0600);

    FILE *fp = fopen(storePath, "rb");
    uint8_t disk[96] = {0};
    check("read raw 96-byte record", fp != NULL && fread(disk, 1, 96, fp) == 96);
    if (fp) fclose(fp);
    check("record magic is L8PC and plaintext absent",
          memcmp(disk, "L8PC", 4) == 0 && memmem(disk, 96, "123456", 6) == NULL);

    check("get_meta reports initial values",
          l8_passcode_store_get_meta(&ptype, &plen, &failed, &lockout) == L8_PC_OK &&
          ptype == L8_PC_TYPE_SIMPLE_6 && plen == 6 && failed == 0 && lockout == 0);

    check("verify right passcode",
          l8_passcode_store_verify("123456", 6, 1000, &rem) == L8_PC_OK && rem == 0);

    /* 4 free wrong attempts (attempts 1..4) -> backoff 0 */
    for (uint32_t i = 1; i <= 4; i++) {
        check("wrong attempt 1..4 free",
              l8_passcode_store_verify("000000", 6, 1000, &rem) == L8_PC_WRONG && rem == 0);
    }
    /* Attempt 5 triggers 5s backoff */
    check("5th wrong attempt triggers 5s backoff",
          l8_passcode_store_verify("000000", 6, 1000, &rem) == L8_PC_WRONG && rem == 5);
    /* Locked out even with correct passcode */
    check("locked out at t=1002 even with right passcode",
          l8_passcode_store_verify("123456", 6, 1002, &rem) == L8_PC_LOCKED_OUT && rem == 3);
    /* Attempt 6 at t=1005 -> 15s */
    check("6th wrong attempt triggers 15s backoff",
          l8_passcode_store_verify("000000", 6, 1005, &rem) == L8_PC_WRONG && rem == 15);
    check("locked out at t=1010",
          l8_passcode_store_verify("123456", 6, 1010, &rem) == L8_PC_LOCKED_OUT && rem == 10);
    /* Attempt 7 at t=1020 -> 30s */
    check("7th wrong attempt triggers 30s backoff",
          l8_passcode_store_verify("000000", 6, 1020, &rem) == L8_PC_WRONG && rem == 30);
    /* Attempt 8 at t=1050 -> 60s */
    check("8th wrong attempt triggers 60s backoff",
          l8_passcode_store_verify("000000", 6, 1050, &rem) == L8_PC_WRONG && rem == 60);
    /* Attempt 9 at t=1110 -> capped at 60s */
    check("9th wrong attempt stays capped at 60s",
          l8_passcode_store_verify("000000", 6, 1110, &rem) == L8_PC_WRONG && rem == 60);
    /* Valid attempt after 60s resets failed_attempts and lockout */
    check("valid verify after backoff resets counters",
          l8_passcode_store_verify("123456", 6, 1170, &rem) == L8_PC_OK && rem == 0 &&
          l8_passcode_store_get_meta(&ptype, &plen, &failed, &lockout) == L8_PC_OK &&
          failed == 0 && lockout == 0);

    /* Alphanumeric UTF-8 passcode round-trip */
    const char *alpha = "p@ss🔑word";
    check("alphanumeric UTF-8 passcode set/verify",
          l8_passcode_store_set(alpha, strlen(alpha), L8_PC_TYPE_CUSTOM_ALPHANUMERIC, 0) == L8_PC_OK &&
          l8_passcode_store_verify(alpha, strlen(alpha), 1200, &rem) == L8_PC_OK &&
          l8_passcode_store_verify("p@ss🔑wor", strlen("p@ss🔑wor"), 1200, &rem) == L8_PC_WRONG &&
          l8_passcode_store_set("123456", 6, L8_PC_TYPE_SIMPLE_6, 6) == L8_PC_OK);

    /* Corrupt/truncated/oversized/symlink/bad-perms checks */
    create_regular_file(storePath, 0600, disk, 95);
    check("truncated 95-byte file rejected",
          !l8_passcode_store_is_set() &&
          l8_passcode_store_get_meta(&ptype, &plen, &failed, &lockout) == L8_PC_ERR &&
          l8_passcode_store_verify("123456", 6, 2000, &rem) == L8_PC_ERR);

    uint8_t oversized[97] = {0};
    memcpy(oversized, disk, 96);
    create_regular_file(storePath, 0600, oversized, 97);
    check("oversized 97-byte file rejected",
          !l8_passcode_store_is_set() &&
          l8_passcode_store_get_meta(&ptype, &plen, &failed, &lockout) == L8_PC_ERR);

    uint8_t badMagic[96];
    memcpy(badMagic, disk, 96);
    badMagic[0] = 'X';
    create_regular_file(storePath, 0600, badMagic, 96);
    check("corrupt magic rejected", !l8_passcode_store_is_set());

    uint8_t badVer[96];
    memcpy(badVer, disk, 96);
    ((l8_passcode_record_t *)badVer)->version = 2;
    create_regular_file(storePath, 0600, badVer, 96);
    check("bad version rejected", !l8_passcode_store_is_set());

    uint8_t badIter[96];
    memcpy(badIter, disk, 96);
    ((l8_passcode_record_t *)badIter)->iterations = 1;
    create_regular_file(storePath, 0600, badIter, 96);
    check("downgraded iterations rejected", !l8_passcode_store_is_set());

    char targetPath[1024];
    snprintf(targetPath, sizeof(targetPath), "%s.target", storePath);
    create_regular_file(targetPath, 0600, disk, 96);
    unlink(storePath);
    check("symlink creation", symlink(targetPath, storePath) == 0);
    check("symlink store rejected on read and set",
          !l8_passcode_store_is_set() &&
          l8_passcode_store_verify("123456", 6, 2000, &rem) == L8_PC_ERR &&
          l8_passcode_store_set("123456", 6, 0, 6) == L8_PC_ERR);
    unlink(storePath);
    unlink(targetPath);

    create_regular_file(storePath, 0660, disk, 96);
    check("group-writable 0660 store rejected", !l8_passcode_store_is_set());
    create_regular_file(storePath, 0602, disk, 96);
    check("world-writable 0602 store rejected", !l8_passcode_store_is_set());

    check("store clear removes file", l8_passcode_store_clear() == L8_PC_OK && !l8_passcode_store_is_set());

    /* Nested parent directory creation under var/mobile/Library/Preferences */
    char sandboxDir[1024] = {0};
    const char *lastSlash = strrchr(storePath, '/');
    if (lastSlash != NULL && lastSlash > storePath) {
        size_t slen = (size_t)(lastSlash - storePath);
        if (slen < sizeof(sandboxDir)) {
            memcpy(sandboxDir, storePath, slen);
            sandboxDir[slen] = '\0';
        }
    }
    check("sandbox dir extracted for nested store tests", sandboxDir[0] != '\0');

    char nestedDb[1200];
    snprintf(nestedDb, sizeof(nestedDb),
             "%s/nested/var/mobile/Library/Preferences/com.liter8.passcode.db", sandboxDir);
    unsetenv("L8_PASSCODE_LEGACY_PATH");
    setenv("L8_PASSCODE_STORE_PATH", nestedDb, 1);
    check("set creates nested var/mobile/Library/Preferences dirs",
          l8_passcode_store_set("654321", 6, L8_PC_TYPE_SIMPLE_6, 6) == L8_PC_OK &&
          l8_passcode_store_verify("654321", 6, 3000, &rem) == L8_PC_OK);

    const char *subDirs[] = {
        "nested",
        "nested/var",
        "nested/var/mobile",
        "nested/var/mobile/Library",
        "nested/var/mobile/Library/Preferences",
    };
    for (size_t i = 0; i < sizeof(subDirs) / sizeof(subDirs[0]); i++) {
        char dpath[1200];
        snprintf(dpath, sizeof(dpath), "%s/%s", sandboxDir, subDirs[i]);
        check("created parent dir is 0755 directory",
              lstat(dpath, &st) == 0 && S_ISDIR(st.st_mode) && (st.st_mode & 0777) == 0755);
    }
    check("nested DB file is 0600 regular file",
          lstat(nestedDb, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0600);
    check("nested clear removes DB", l8_passcode_store_clear() == L8_PC_OK && !l8_passcode_store_is_set());

    /* Fail closed when a parent component is a regular file or var/mobile symlink */
    char blockedFile[1200], blockedDb[1280];
    snprintf(blockedFile, sizeof(blockedFile), "%s/blocked_parent", sandboxDir);
    create_regular_file(blockedFile, 0600, "x", 1);
    snprintf(blockedDb, sizeof(blockedDb),
             "%s/var/mobile/Library/Preferences/com.liter8.passcode.db", blockedFile);
    setenv("L8_PASSCODE_STORE_PATH", blockedDb, 1);
    check("set fails closed when parent component is a file",
          l8_passcode_store_set("654321", 6, L8_PC_TYPE_SIMPLE_6, 6) == L8_PC_ERR);

    char symRoot[1200], symVar[1220], symMobile[1240], symLib[1260], symDb[1320];
    snprintf(symRoot, sizeof(symRoot), "%s/sym_parent", sandboxDir);
    snprintf(symVar, sizeof(symVar), "%s/var", symRoot);
    snprintf(symMobile, sizeof(symMobile), "%s/mobile", symVar);
    snprintf(symLib, sizeof(symLib), "%s/Library", symMobile);
    mkdir(symRoot, 0755);
    mkdir(symVar, 0755);
    mkdir(symMobile, 0755);
    check("parent symlink setup", symlink(sandboxDir, symLib) == 0);
    snprintf(symDb, sizeof(symDb), "%s/Preferences/com.liter8.passcode.db", symLib);
    setenv("L8_PASSCODE_STORE_PATH", symDb, 1);
    check("set rejects symlink under var/mobile",
          l8_passcode_store_set("654321", 6, L8_PC_TYPE_SIMPLE_6, 6) == L8_PC_ERR);
    unlink(symLib);

    /* Legacy fallback, coreauthd sandbox-skip, migration, shadowing, and dual-unlink clear */
    char migDir[1200], migPrimary[1280], migLegacy[1280];
    snprintf(migDir, sizeof(migDir), "%s/mig", sandboxDir);
    mkdir(migDir, 0755);
    snprintf(migPrimary, sizeof(migPrimary),
             "%s/primary/var/mobile/Library/Preferences/com.liter8.passcode.db", migDir);
    snprintf(migLegacy, sizeof(migLegacy), "%s/legacy.passcode.db", migDir);

    setenv("L8_PASSCODE_STORE_PATH", migLegacy, 1);
    unsetenv("L8_PASSCODE_LEGACY_PATH");
    check("seed legacy DB",
          l8_passcode_store_set("2468", 4, L8_PC_TYPE_SIMPLE_4, 4) == L8_PC_OK);

    setenv("L8_PASSCODE_STORE_PATH", migPrimary, 1);
    setenv("L8_PASSCODE_LEGACY_PATH", migLegacy, 1);

    l8_set_test_progname("coreauthd");
    check("coreauthd skips legacy fallback when primary absent",
          !l8_passcode_store_is_set() &&
          l8_passcode_store_get_meta(&ptype, &plen, &failed, &lockout) == L8_PC_NOT_SET &&
          l8_passcode_store_verify("2468", 4, 3000, &rem) == L8_PC_NOT_SET);

    l8_set_test_progname("SpringBoard");
    check("SpringBoard reads legacy fallback when primary absent",
          l8_passcode_store_is_set() &&
          l8_passcode_store_get_meta(&ptype, &plen, &failed, &lockout) == L8_PC_OK &&
          ptype == L8_PC_TYPE_SIMPLE_4 && plen == 4 && failed == 0);

    check("wrong verify migrates legacy DB to primary and unlinks legacy",
          l8_passcode_store_verify("0000", 4, 3000, &rem) == L8_PC_WRONG &&
          lstat(migPrimary, &st) == 0 &&
          (lstat(migLegacy, &st) != 0 && errno == ENOENT));

    l8_set_test_progname("coreauthd");
    check("coreauthd observes migrated DB with failed_attempts == 1",
          l8_passcode_store_is_set() &&
          l8_passcode_store_get_meta(&ptype, &plen, &failed, &lockout) == L8_PC_OK &&
          failed == 1);
    l8_set_test_progname("SpringBoard");
    check("valid verify on migrated DB resets failed_attempts",
          l8_passcode_store_verify("2468", 4, 3000, &rem) == L8_PC_OK &&
          l8_passcode_store_get_meta(&ptype, &plen, &failed, &lockout) == L8_PC_OK &&
          failed == 0);
    l8_passcode_store_clear();

    if (geteuid() != 0) {
        char roDir[1240], roPrimary[1280];
        snprintf(roDir, sizeof(roDir), "%s/ro_dir", migDir);
        mkdir(roDir, 0755);
        snprintf(roPrimary, sizeof(roPrimary), "%s/com.liter8.passcode.db", roDir);

        setenv("L8_PASSCODE_STORE_PATH", migLegacy, 1);
        unsetenv("L8_PASSCODE_LEGACY_PATH");
        check("re-seed legacy DB for read-only primary writeback test",
              l8_passcode_store_set("2468", 4, L8_PC_TYPE_SIMPLE_4, 4) == L8_PC_OK);

        chmod(roDir, 0555);
        setenv("L8_PASSCODE_STORE_PATH", roPrimary, 1);
        setenv("L8_PASSCODE_LEGACY_PATH", migLegacy, 1);
        check("wrong verify falls back to legacy writeback when primary dir unwritable",
              l8_passcode_store_verify("0000", 4, 3000, &rem) == L8_PC_WRONG &&
              lstat(migLegacy, &st) == 0 &&
              l8_passcode_store_get_meta(&ptype, &plen, &failed, &lockout) == L8_PC_OK &&
              failed == 1);

        chmod(roDir, 0755);
        check("valid verify migrates and resets legacy once primary dir writable",
              l8_passcode_store_verify("2468", 4, 3000, &rem) == L8_PC_OK &&
              lstat(roPrimary, &st) == 0 &&
              (lstat(migLegacy, &st) != 0 && errno == ENOENT) &&
              l8_passcode_store_get_meta(&ptype, &plen, &failed, &lockout) == L8_PC_OK &&
              failed == 0);
        l8_passcode_store_clear();
    }

    /* Shadowing and dual-unlink clear */
    setenv("L8_PASSCODE_STORE_PATH", migLegacy, 1);
    unsetenv("L8_PASSCODE_LEGACY_PATH");
    check("create legacy for shadow test",
          l8_passcode_store_set("222222", 6, L8_PC_TYPE_SIMPLE_6, 6) == L8_PC_OK);
    setenv("L8_PASSCODE_STORE_PATH", migPrimary, 1);
    setenv("L8_PASSCODE_LEGACY_PATH", migLegacy, 1);
    check("create primary for shadow test",
          l8_passcode_store_set("111111", 6, L8_PC_TYPE_SIMPLE_6, 6) == L8_PC_OK);
    check("primary shadows legacy on verify",
          l8_passcode_store_verify("111111", 6, 3000, &rem) == L8_PC_OK &&
          l8_passcode_store_verify("222222", 6, 3000, &rem) == L8_PC_WRONG);

    create_regular_file(migPrimary, 0600, disk, 95);
    check("corrupt primary fails closed without falling back to valid legacy",
          !l8_passcode_store_is_set() &&
          l8_passcode_store_get_meta(&ptype, &plen, &failed, &lockout) == L8_PC_ERR);

    check("clear unlinks both primary and legacy",
          l8_passcode_store_clear() == L8_PC_OK &&
          lstat(migPrimary, &st) != 0 && errno == ENOENT &&
          lstat(migLegacy, &st) != 0 && errno == ENOENT &&
          !l8_passcode_store_is_set());

    l8_set_test_progname(NULL);
    unsetenv("L8_PASSCODE_LEGACY_PATH");
    setenv("L8_PASSCODE_STORE_PATH", storePath, 1);
}

static void test_dormancy_and_core(void) {
    const char *markerPath = l8_marker_path();
    unlink(markerPath);
    rmdir(markerPath);

    check("NSZombieEnabled is never set", getenv("NSZombieEnabled") == NULL);
    check("marker absent -> l8_marker_enabled NO", !l8_marker_enabled());

    /* Marker security checks */
    create_regular_file(markerPath, 0666, NULL, 0);
    check("marker 0666 rejected", !l8_marker_enabled());
    create_regular_file(markerPath, 0620, NULL, 0);
    check("marker 0620 rejected", !l8_marker_enabled());
    create_regular_file(markerPath, 0602, NULL, 0);
    check("marker 0602 rejected", !l8_marker_enabled());
    unlink(markerPath);

    mkdir(markerPath, 0700);
    check("directory marker rejected", !l8_marker_enabled());
    rmdir(markerPath);

    char mTarget[1024];
    snprintf(mTarget, sizeof(mTarget), "%s.target", markerPath);
    create_regular_file(mTarget, 0600, NULL, 0);
    check("symlink marker creation", symlink(mTarget, markerPath) == 0);
    check("symlink marker rejected", !l8_marker_enabled());
    unlink(markerPath);
    unlink(mTarget);

    /* Process scoping */
    create_regular_file(markerPath, 0600, NULL, 0);
    check("valid marker 0600 accepted", l8_marker_enabled());
    const char *denied[] = {"Sileo", "akd", "accountsd", "ctkd", "mobileactivationd", "Setup"};
    for (size_t i = 0; i < sizeof(denied) / sizeof(denied[0]); i++) {
        l8_set_test_progname(denied[i]);
        check("non-target process excluded", !l8_is_allowed_process());
    }
    l8_set_test_progname("Preferences");
    check("Preferences allowed", l8_is_allowed_process() && l8_is_preferences_process());
    l8_set_test_progname("SpringBoard");
    check("SpringBoard allowed", l8_is_allowed_process() && l8_is_springboard_process());
    l8_set_test_progname("coreauthd");
    check("coreauthd allowed", l8_is_allowed_process() && l8_is_coreauthd_process());
    unlink(markerPath);

    /* LAContext error translation logic */
    NSError *acm = [NSError errorWithDomain:kL8LADomain code:-1000
        userInfo:@{NSDebugDescriptionErrorKey: @"ACM verification of Oslo on ACMContext 0 failed: -3"}];
    NSError *near = [NSError errorWithDomain:kL8LADomain code:-1000
        userInfo:@{NSDebugDescriptionErrorKey: @"ACM verification of Oslo on ACMContext 0 failed: -30"}];
    NSError *cancel = [NSError errorWithDomain:kL8LADomain code:-2 userInfo:nil];
    check("ACM -3 translates to -5", translated(acm).code == kL8PasscodeNotSet);
    check("ACM -30 untouched", translated(near) == near);
    check("cancel untouched", translated(cancel) == cancel);
    check("idempotent translation", translated(translated(acm)).code == kL8PasscodeNotSet);

    /* Swizzle idempotency test */
    Class synthetic = objc_allocateClassPair([NSObject class], "L8SwapTestIdemp", 0);
    class_addMethod(synthetic, sel_registerName("hasPasscode"),
                    (IMP)l8_swap_test_forward, "B@:");
    objc_registerClassPair(synthetic);
    Method probe = class_getInstanceMethod(synthetic, sel_registerName("hasPasscode"));
    IMP saved = NULL;
    static const char *const kBoolEnc[] = {"B@:", "c@:"};
    check("first swap ok",
          l8_swap_any(probe, "L8SwapTestIdemp hasPasscode", 2, kBoolEnc, 2,
                      (IMP)l8_swap_test_hook, &saved) &&
          saved == (IMP)l8_swap_test_forward);
    gL8SwapTestForwardOriginal = saved;
    check("second swap idempotent",
          l8_swap_any(probe, "L8SwapTestIdemp hasPasscode", 2, kBoolEnc, 2,
                      (IMP)l8_swap_test_hook, &saved) &&
          saved == (IMP)l8_swap_test_forward);
    id probeObj = [[synthetic alloc] init];
    check("swizzled forward returns YES",
          ((BOOL (*)(id, SEL))objc_msgSend)(probeObj, sel_registerName("hasPasscode")));
    [probeObj release];

    /* l8_acm_core tests including overflow guard */
    uint8_t master[L8_ACM_MASTER_LEN];
    for (int i = 0; i < L8_ACM_MASTER_LEN; i++) master[i] = (uint8_t)(i * 7 + 1);
    uint8_t *blob = NULL, *plain = NULL;
    size_t blobLen = 0, plainLen = 0;
    const char *seed = "seed-1234";
    const char *ctx = "\x01\x02\x03\x04";
    const char *secret = "the passcode credential bytes";
    check("acm_core encode ok",
          l8_acm_core_encode(master, seed, 9, ctx, 4, secret, strlen(secret),
                             &blob, &blobLen) == 0);
    check("acm_core decode ok",
          l8_acm_core_decode(master, seed, 9, ctx, 4, blob, blobLen,
                             &plain, &plainLen) == 0 &&
          plainLen == strlen(secret) && memcmp(plain, secret, plainLen) == 0);
    free(plain);
    plain = NULL;
    blob[blobLen - 1] ^= 0x40;
    check("acm_core tamper rejected",
          l8_acm_core_decode(master, seed, 9, ctx, 4, blob, blobLen,
                             &plain, &plainLen) == -3);
    free(blob);
    check("acm_core overflow guard",
          l8_acm_core_encode(master, seed, SIZE_MAX, ctx, 1, secret, 1,
                             &blob, &blobLen) == -1 &&
          l8_acm_core_encode(master, seed, 1, ctx, 1, secret, SIZE_MAX,
                             &blob, &blobLen) == -1);
}

static void test_settings_flow(void) {
    const char *markerPath = l8_marker_path();
    l8_passcode_store_clear();
    unlink(markerPath);

    l8_set_test_progname("Preferences");
    install_if_ready();
    check("l8_passcodematch installed", l8_passcodematch_installed());

    MCProfileConnection *mc = [[MCProfileConnection alloc] init];
    mc.stockPasscodeSet = YES; /* simulates fail-closed stock daemon */
    LAPSPasscodePersistenceMCAdapter *mcAdapter = [[LAPSPasscodePersistenceMCAdapter alloc] init];
    mcAdapter.stockHasPasscode = YES;
    LAPSPasscodePersistenceLAAdapter *laAdapter = [[LAPSPasscodePersistenceLAAdapter alloc] init];
    LAPSPasscodePersistenceCDPAdapter *cdpAdapter = [[LAPSPasscodePersistenceCDPAdapter alloc] init];
    LAPSPasscodePersistenceMKBAdapter *mkbAdapter = [[LAPSPasscodePersistenceMKBAdapter alloc] init];
    LAPSCurrentPasscodeService *curSvc = [[LAPSCurrentPasscodeService alloc] init];
    curSvc.stockHasPasscode = YES;
    LAPSPasscodeChangeAuthorizerDTOAdapter *dtoAuth = [[LAPSPasscodeChangeAuthorizerDTOAdapter alloc] init];
    LACDTORatchetManager *ratchet = [[LACDTORatchetManager alloc] init];
    DevicePINController *pinCtrl = [[DevicePINController alloc] init];

    /* Dormant when marker absent -> 100% stock pass-through */
    check("dormant: MCProfileConnection isPasscodeSet forwards stock YES", [mc isPasscodeSet]);
    check("dormant: MCAdapter hasPasscode forwards stock YES", [mcAdapter hasPasscode]);
    check("dormant: CurrentService hasPasscode forwards stock YES", [curSvc hasPasscode]);
    check("dormant: LACDTORatchetManager isFeatureEnabled forwards YES", [ratchet isFeatureEnabled]);
    NSError *err = nil;
    check("dormant: LAAdapter canRemovePasscode forwards stock NO",
          ![laAdapter canRemovePasscode:&err] && err != nil);
    __block BOOL dormantCdpErr = NO;
    [cdpAdapter reportPasscodeDidChangeTo:nil passcodeType:nil completion:^(NSError *e) {
        dormantCdpErr = (e != nil);
    }];
    check("dormant: CDPAdapter reportPasscodeDidChangeTo forwards stock",
          dormantCdpErr && cdpAdapter.stockReportCalled);
    cdpAdapter.stockReportCalled = NO;
    check("dormant: MCAdapter change forwards stock NO",
          ![mcAdapter changePasscode:nil to:@"123456" enableRecovery:NO error:&err] &&
          mcAdapter.stockChangeCalled);
    mcAdapter.stockChangeCalled = NO;
    check("dormant: MKBAdapter 24B156 verify/lockout selectors forward stock",
          [mkbAdapter verifyPasscode:@"123456" contextRef:nil] != nil &&
          mkbAdapter.stockVerifyCalled &&
          [mkbAdapter isPasscodeLockedOutForUserId:@501] &&
          [[mkbAdapter backoffTimeoutForUserId:@501] longLongValue] == 999 &&
          [[mkbAdapter failedPasscodeAttemptsForUserId:@501] unsignedIntValue] == 99);
    mkbAdapter.stockVerifyCalled = NO;
    check("dormant: MKBAdapter 24B156 userId/contextRef verify forwards stock",
          [mkbAdapter verifyPasscode:@"123456" userId:@501 contextRef:nil] != nil &&
          mkbAdapter.stockVerifyCalled);
    mkbAdapter.stockVerifyCalled = NO;
    check("dormant: MKBAdapter 24B156 _verifyPasscode:contextRef:options: forwards stock",
          [mkbAdapter _verifyPasscode:@"123456" contextRef:nil options:nil] != nil &&
          mkbAdapter.stockVerifyCalled);
    mkbAdapter.stockVerifyCalled = NO;

    /* Enable marker */
    create_regular_file(markerPath, 0600, NULL, 0);
    check("active unset: MC isPasscodeSet == NO", ![mc isPasscodeSet]);
    check("active unset: MCAdapter hasPasscode == NO", ![mcAdapter hasPasscode]);
    check("active unset: MCAdapter canChangePasscode == YES", [mcAdapter canChangePasscode]);
    err = nil;
    check("active unset: MCAdapter & LAAdapter canRemovePasscode == YES",
          [mcAdapter canRemovePasscode:&err] && err == nil &&
          [laAdapter canRemovePasscode:&err] && err == nil);
    check("active unset: CurrentService hasPasscode == NO", ![curSvc hasPasscode]);
    check("active unset: DTO ratchet disabled",
          ![ratchet isFeatureEnabled] && ![ratchet isFeatureAvailable] &&
          ![ratchet isFeatureStrictModeEnabled]);

    /* Both iOS 18 and iOS 27 ratchet arm requests + all authorizer entry points succeed locally */
    __block BOOL arm18Ok = NO, arm27Ok = NO, auth0Ok = NO, auth1Ok = NO, authRemOk = NO, auth2Ok = NO, cdpOk = NO;
    [ratchet performArmRequestWithIdentifier:@"id" context:@"ctx" options:nil
                                  completion:^(id res, NSError *e) {
        (void)res;
        arm18Ok = (e == nil);
    }];
    [ratchet performArmRequestWithContext:@"ctx" options:nil
                               completion:^(id res, NSError *e) {
        (void)res;
        arm27Ok = (e == nil);
    }];
    [dtoAuth authorizeWithCompletion:^(NSError *e) { auth0Ok = (e == nil); }];
    [dtoAuth _authorizePasscodeChangeWithCompletion:^(NSError *e) { auth1Ok = (e == nil); }];
    [dtoAuth _authorizePasscodeRemovalWithCompletion:^(NSError *e) { authRemOk = (e == nil); }];
    [dtoAuth _authorizeOperationWithIdentifier:@"op" options:nil
                                    completion:^(NSError *e) { auth2Ok = (e == nil); }];
    [cdpAdapter reportPasscodeDidChangeTo:nil passcodeType:nil completion:^(NSError *e) {
        cdpOk = (e == nil);
    }];
    check("DTO ratchet arm iOS 18 & 27 + authorizer + CDP isolation succeed locally",
          arm18Ok && arm27Ok && auth0Ok && auth1Ok && authRemOk && auth2Ok && cdpOk &&
          !ratchet.stockArmCalled && !dtoAuth.stockAuthCalled && !cdpAdapter.stockReportCalled);

    /* Confirm-compare HMAC test (l8_passcodematch) */
    L8TestDummyType *type6 = [[L8TestDummyType alloc] init];
    type6.hasFixedLength = YES;
    LAPSPasscode *p1 = [[LAPSPasscode alloc] initWithPasscode:@"123456" type:type6];
    LAPSPasscode *p2 = [[LAPSPasscode alloc] initWithLocalizedPasscode:@"123456" type:type6];
    LAPSPasscode *pWrong = [[LAPSPasscode alloc] initWithPasscode:@"999999" type:type6];
    check("l8_passcodematch confirm compare matches same & rejects diff",
          [p1 isEqual:p2] && ![p1 isEqual:pWrong] && ![p1 isEqual:nil] &&
          ![p1 isEqual:@"123456"]);
    unlink(markerPath);
    check("l8_passcodematch dormant when marker absent", ![p1 isEqual:p2]);
    create_regular_file(markerPath, 0600, NULL, 0);
    check("l8_passcodematch active again when marker restored", [p1 isEqual:p2]);

    /* Constraints iOS 18 & 27 */
    MCPasscodeContext *ctxNew = [[MCPasscodeContext alloc] init];
    ctxNew.passcode = @"123456";
    check("MC constraints iOS 18 & 27 pass",
          [mc passcode:@"123456" meetsCurrentConstraintsOutError:&err] && err == nil &&
          [mc passcodeContext:ctxNew meetsCurrentConstraintsOutError:&err] && err == nil);

    /* 1. Turn On */
    check("Turn On via MCAdapter succeeds",
          [mcAdapter changePasscode:nil to:p2 enableRecovery:NO error:&err] && err == nil &&
          !mcAdapter.stockChangeCalled);
    check("After Turn On: store set & UI queries YES",
          l8_passcode_store_is_set() && [mc isPasscodeSet] &&
          [mcAdapter hasPasscode] && [curSvc hasPasscode]);
    int simpleType = -99;
    check("After Turn On: MC unlockScreenType & LAPS passcodeType reflect 6-digit",
          [mc unlockScreenType] == 0 &&
          [mc unlockScreenTypeWithOutSimplePasscodeType:&simpleType] == 0 && simpleType == 1 &&
          ((LAPSPasscodeType *)[mcAdapter passcodeType]).identifier == 2 &&
          ((LAPSPasscodeType *)[curSvc passcodeType]).identifier == 2 &&
          ![mkbAdapter isPasscodeLockedOut] &&
          ![mkbAdapter isPasscodeLockedOutForUserId:@501] &&
          [[mkbAdapter backoffTimeout] longLongValue] == 0 &&
          [[mkbAdapter backoffTimeoutForUserId:@501] longLongValue] == 0 &&
          [[mkbAdapter failedPasscodeAttempts] unsignedIntValue] == 0 &&
          [[mkbAdapter failedPasscodeAttemptsForUserId:@501] unsignedIntValue] == 0);
    Class lacPasscodeCls = objc_lookUpClass("LACPasscode");
    gL8TestForceLACPasscode = YES;
    id lacSix = ((id (*)(id, SEL))objc_msgSend)((id)lacPasscodeCls, sel_registerName("numericSixDigitsType"));
    check("After Turn On: LACPasscode fallback (iOS 27) reflects 6-digit",
          lacPasscodeCls != Nil &&
          [[mcAdapter passcodeType] isKindOfClass:lacPasscodeCls] &&
          [[mcAdapter passcodeType] isEqual:lacSix] &&
          [[curSvc passcodeType] isKindOfClass:lacPasscodeCls] &&
          [[curSvc passcodeType] isEqual:lacSix]);
    gL8TestForceLACPasscode = NO;
    check("After Turn On: DevicePINController reflects 6-digit simple",
          [pinCtrl pinLength] == 6 && [pinCtrl isNumericPIN] && [pinCtrl simplePIN]);

    /* 2. Verify (iOS 18 + iOS 27 MKBAdapter selectors) */
    check("MKBAdapter verifyPasscode right -> nil",
          [mkbAdapter verifyPasscode:p2] == nil && !mkbAdapter.stockVerifyCalled);
    check("MKBAdapter verifyPasscode wrong -> NSError",
          [mkbAdapter verifyPasscode:pWrong] != nil);
    check("MKBAdapter _verifyPasscode:options: wrong -> NSError",
          [mkbAdapter _verifyPasscode:pWrong options:nil] != nil);
    check("MKBAdapter _verifyPasscode:options: right -> nil",
          [mkbAdapter _verifyPasscode:p2 options:nil] == nil);
    check("MKBAdapter 24B156 verifyPasscode:contextRef: right/wrong",
          [mkbAdapter verifyPasscode:p2 contextRef:@"ctx"] == nil &&
          [mkbAdapter verifyPasscode:pWrong contextRef:@"ctx"] != nil &&
          !mkbAdapter.stockVerifyCalled);
    check("MKBAdapter 24B156 verifyPasscode:userId:contextRef: right/wrong",
          [mkbAdapter verifyPasscode:p2 userId:@501 contextRef:@"ctx"] == nil &&
          [mkbAdapter verifyPasscode:pWrong userId:@501 contextRef:@"ctx"] != nil &&
          !mkbAdapter.stockVerifyCalled);
    check("MKBAdapter 24B156 _verifyPasscode:contextRef:options: right/wrong",
          [mkbAdapter _verifyPasscode:p2 contextRef:@"ctx" options:nil] == nil &&
          [mkbAdapter _verifyPasscode:pWrong contextRef:@"ctx" options:nil] != nil &&
          !mkbAdapter.stockVerifyCalled);
    /* Right attempt resets failed_attempts, so the single trailing wrong attempt gives count == 1. */
    check("MKBAdapter 24B156 failedPasscodeAttemptsForUserId: reflects 1 failed attempt",
          [[mkbAdapter failedPasscodeAttemptsForUserId:@501] unsignedIntValue] == 1 &&
          ![mkbAdapter isPasscodeLockedOutForUserId:@501] &&
          [[mkbAdapter backoffTimeoutForUserId:@501] longLongValue] == 0);
    /* Four more wrong attempts (total 5) trigger 5-second lockout backoff. */
    BOOL triggeredLockout = YES;
    for (int attempt = 2; attempt <= 5; attempt++) {
        triggeredLockout &= ([mkbAdapter _verifyPasscode:pWrong contextRef:@"ctx" options:nil] != nil);
    }
    check("MKBAdapter 24B156 5th wrong attempt triggers lockout for userId",
          triggeredLockout &&
          [mkbAdapter isPasscodeLockedOutForUserId:@501] &&
          [[mkbAdapter backoffTimeoutForUserId:@501] longLongValue] > 0 &&
          [[mkbAdapter failedPasscodeAttemptsForUserId:@501] unsignedIntValue] == 5);
    /* Clear lockout cleanly by rewriting the same 6-digit passcode so Change tests proceed. */
    check("Reset store after lockout test succeeds",
          l8_passcode_store_set("123456", 6, L8_PC_TYPE_SIMPLE_6, 6) == L8_PC_OK &&
          ![mkbAdapter isPasscodeLockedOutForUserId:@501]);

    /* 3. Wrong Old Reject on Change */
    L8TestDummyType *type4 = [[L8TestDummyType alloc] init];
    type4.hasFixedLength = YES;
    LAPSPasscode *p4 = [[LAPSPasscode alloc] initWithPasscode:@"2468" type:type4];
    check("Change with wrong old via MCAdapter rejected",
          ![mcAdapter changePasscode:pWrong to:p4 enableRecovery:NO error:&err] && err != nil);
    check("Change with wrong old via MCProfileConnection rejected",
          ![mc changePasscodeFrom:@"000000" to:@"2468" outError:&err] && err != nil &&
          !mc.stockChangeCalled);

    /* 4. Valid Change -> 4-digit, then iOS 27 context -> alphanumeric, then iOS 18 -> 6-digit */
    check("Change to 4-digit via MCAdapter succeeds",
          [mcAdapter changePasscode:p2 to:p4 enableRecovery:NO error:&err] && err == nil);
    gL8TestForceLACPasscode = YES;
    id lacFour = ((id (*)(id, SEL))objc_msgSend)((id)lacPasscodeCls, sel_registerName("numericFourDigitsType"));
    check("LACPasscode fallback (iOS 27) reflects 4-digit",
          [[mcAdapter passcodeType] isKindOfClass:lacPasscodeCls] &&
          [[mcAdapter passcodeType] isEqual:lacFour]);
    gL8TestForceLACPasscode = NO;
    check("DevicePINController reflects 4-digit simple",
          [pinCtrl pinLength] == 4 && [pinCtrl isNumericPIN] && [pinCtrl simplePIN]);

    MCPasscodeContext *ctxOld4 = [[MCPasscodeContext alloc] init];
    ctxOld4.passcode = @"2468";
    MCPasscodeContext *ctxAlpha = [[MCPasscodeContext alloc] init];
    ctxAlpha.passcode = @"Abc!99";
    check("Change via iOS 27 MCProfileConnection context to alphanumeric succeeds",
          [mc changePasscodeWithOldPasscodeContext:ctxOld4 newPasscodeContext:ctxAlpha
                                      skipRecovery:YES outError:&err] && err == nil);
    gL8TestForceLACPasscode = YES;
    id lacAlpha = ((id (*)(id, SEL))objc_msgSend)((id)lacPasscodeCls, sel_registerName("alphanumericType"));
    check("LACPasscode fallback (iOS 27) reflects alphanumeric",
          [[mcAdapter passcodeType] isKindOfClass:lacPasscodeCls] &&
          [[mcAdapter passcodeType] isEqual:lacAlpha]);
    gL8TestForceLACPasscode = NO;
    check("DevicePINController reflects alphanumeric",
          ![pinCtrl isNumericPIN] && ![pinCtrl simplePIN]);

    check("Change via iOS 18 MCProfileConnection back to 6-digit succeeds",
          [mc changePasscodeFrom:@"Abc!99" to:@"112233" skipRecovery:NO outError:&err] && err == nil);

    /* 5. Turn Off */
    LAPSPasscode *pNew6 = [[LAPSPasscode alloc] initWithPasscode:@"112233" type:type6];
    check("Turn Off with wrong old rejected",
          ![mcAdapter changePasscode:pWrong to:nil enableRecovery:NO error:&err] &&
          l8_passcode_store_is_set());
    check("Turn Off with nil old refused when set",
          ![mcAdapter changePasscode:nil to:nil enableRecovery:NO error:&err] &&
          l8_passcode_store_is_set());
    check("Turn Off with right old succeeds",
          [mcAdapter changePasscode:pNew6 to:nil enableRecovery:NO error:&err] &&
          !l8_passcode_store_is_set() && ![mc isPasscodeSet] && ![mcAdapter hasPasscode]);
    gL8TestForceLACPasscode = YES;
    id lacNone = ((id (*)(id, SEL))objc_msgSend)((id)lacPasscodeCls, sel_registerName("noneType"));
    check("After Turn Off: LACPasscode fallback (iOS 27) returns noneType",
          [[mcAdapter passcodeType] isKindOfClass:lacPasscodeCls] &&
          [[mcAdapter passcodeType] isEqual:lacNone] &&
          [[curSvc passcodeType] isKindOfClass:lacPasscodeCls] &&
          [[curSvc passcodeType] isEqual:lacNone]);
    gL8TestForceLACPasscode = NO;

    /* Negative encoding checks for new 24B156 MKBAdapter selectors. */
    Class badVerifyCls = objc_allocateClassPair([NSObject class], "L8BadMKBVerify24B", 0);
    IMP badVerifyOrig = imp_implementationWithBlock(^int(id s, id p, id c, id o) {
        (void)s; (void)p; (void)c; (void)o; return 7;
    });
    class_addMethod(badVerifyCls, sel_registerName("_verifyPasscode:contextRef:options:"),
                    badVerifyOrig, "i@:@@@");
    objc_registerClassPair(badVerifyCls);
    IMP badVerifySaved = NULL;
    Method badVerifyM = class_getInstanceMethod(
        badVerifyCls, sel_registerName("_verifyPasscode:contextRef:options:"));
    check("24B156 _verifyPasscode:contextRef:options: rejects wrong return encoding",
          !l8_swap_exact(badVerifyM, "bad verifyCtxOpts", 5, "@@:@@@",
                         (IMP)l8_mkbAdapter_verifyCtxOptsErr, &badVerifySaved) &&
          badVerifySaved == NULL && method_getImplementation(badVerifyM) == badVerifyOrig);

    Class badLockCls = objc_allocateClassPair([NSObject class], "L8BadMKBLock24B", 0);
    IMP badLockOrig = imp_implementationWithBlock(^id(id s, id u) {
        (void)s; (void)u; return @"stock";
    });
    class_addMethod(badLockCls, sel_registerName("isPasscodeLockedOutForUserId:"),
                    badLockOrig, "@@:@");
    objc_registerClassPair(badLockCls);
    IMP badLockSaved = NULL;
    Method badLockM = class_getInstanceMethod(
        badLockCls, sel_registerName("isPasscodeLockedOutForUserId:"));
    check("24B156 isPasscodeLockedOutForUserId: rejects wrong return encoding",
          !l8_swap_any(badLockM, "bad isLockedOutForUser", 3,
                       (const char *const[]){"B@:@", "c@:@"}, 2,
                       (IMP)l8_mkbAdapter_isLockedOutForUser, &badLockSaved) &&
          badLockSaved == NULL && method_getImplementation(badLockM) == badLockOrig);

    [pNew6 release];
    [ctxAlpha release];
    [ctxOld4 release];
    [p4 release];
    [type4 release];
    [ctxNew release];
    [pWrong release];
    [p2 release];
    [p1 release];
    [type6 release];
    [pinCtrl release];
    [ratchet release];
    [dtoAuth release];
    [curSvc release];
    [mkbAdapter release];
    [cdpAdapter release];
    [laAdapter release];
    [mcAdapter release];
    [mc release];
    unlink(markerPath);
    l8_passcode_store_clear();
}

static void test_springboard_flow(void) {
    const char *markerPath = l8_marker_path();
    create_regular_file(markerPath, 0600, NULL, 0);
    check("set passcode before SpringBoard launch",
          l8_passcode_store_set("123456", 6, L8_PC_TYPE_SIMPLE_6, 6) == L8_PC_OK);

    l8_set_test_progname("SpringBoard");
    install_if_ready();
    l8_springboard_reset_for_test();
    check("l8_springboard installed", l8_springboard_installed());

    /* Verify double-install in SpringBoard is idempotent */
    install_if_ready();

    SBFMobileKeyBag *kb = [[SBFMobileKeyBag alloc] init];
    SBFMobileKeyBagState *state = [[SBFMobileKeyBagState alloc] init];
    SBFUserAuthenticationController *auth = [[SBFUserAuthenticationController alloc] init];
    SBFDeviceLockOutController *lockOut = [[SBFDeviceLockOutController alloc] init];
    SBBacklightController *backlight = [[SBBacklightController alloc] init];
    SBLockScreenManager *lockMgr = [[SBLockScreenManager alloc] init];
    MCProfileConnection *mc = [[MCProfileConnection alloc] init];

    /* 1. Initial locked state (lockState == 2 == Locked on 22H390) */
    int sbSimple = -99;
    check("SpringBoard starts locked (lockState=2) when passcode set at launch",
          [kb hasPasscodeSet] && [mc isPasscodeSet] &&
          [mc unlockScreenTypeWithOutSimplePasscodeType:&sbSimple] == 0 && sbSimple == 1 &&
          [state lockState] == 2 && [state isEffectivelyLocked] &&
          ![auth isAuthenticated] && ![auth isAuthenticatedCached] &&
          ![auth _isUserAuthenticated] && ![auth _performNilPasscodeCheck] &&
          [auth hasPasscodeSet] &&
          ![state permanentlyBlocked] && ![state isPermanentlyBlocked] && ![state shouldWipe] &&
          ![lockOut isTemporarilyBlocked] && ![lockOut isPermanentlyBlocked] &&
          ![lockOut isBlocked] && ![lockOut isLockedOut]);

    /* 1b. Dynamic Lock Screen keypad style via SBUIPasscodeLockViewFactory (6 -> 4 -> alpha -> 6) */
    check("Factory returns 6-digit style (1) & light style (101)",
          [[SBUIPasscodeLockViewFactory passcodeLockViewForUsersCurrentStyle] intValue] == 1 &&
          [[SBUIPasscodeLockViewFactory lightPasscodeLockViewForUsersCurrentStyle] intValue] == 101 &&
          [[SBUIPasscodeLockViewFactory installTonightPasscodeLockViewForUsersCurrentStyle] intValue] == 1);
    l8_passcode_store_set("2468", 4, L8_PC_TYPE_SIMPLE_4, 4);
    check("Factory dynamically switches to 4-digit style (0) without respring",
          [[SBUIPasscodeLockViewFactory passcodeLockViewForUsersCurrentStyle] intValue] == 0 &&
          [mc unlockScreenTypeWithOutSimplePasscodeType:&sbSimple] == 0 && sbSimple == 0);
    l8_passcode_store_set("Abc!99", 6, L8_PC_TYPE_CUSTOM_ALPHANUMERIC, 0);
    check("Factory dynamically switches to alphanumeric style (3) without respring",
          [[SBUIPasscodeLockViewFactory passcodeLockViewForUsersCurrentStyle] intValue] == 3 &&
          [mc unlockScreenTypeWithOutSimplePasscodeType:&sbSimple] == 2 && sbSimple == -1);
    l8_passcode_store_set("123456", 6, L8_PC_TYPE_SIMPLE_6, 6);

    /* 2. Wrong passcode reject + backoff visibility */
    NSError *err = nil;
    for (int i = 0; i < 4; i++) {
        check("wrong unlock attempt rejected",
              ![kb unlockWithPasscode:@"000000" error:&err] && err != nil &&
              ![auth isAuthenticated]);
    }
    check("4 failures: not temporarily blocked yet",
          [state failedAttemptCount] == 4 && ![lockOut isTemporarilyBlocked]);

    SBFMobileKeyBagUnlockOptions *wrongOpts = [[SBFMobileKeyBagUnlockOptions alloc] init];
    wrongOpts.passcode = [@"000000" dataUsingEncoding:NSUTF8StringEncoding];
    check("5th wrong attempt via unlockWithOptions rejected and triggers backoff",
          ![kb unlockWithOptions:wrongOpts error:&err] &&
          [state failedAttemptCount] == 5 &&
          [state backOffTime] > 0.0 && [lockOut isTemporarilyBlocked] &&
          [lockOut isBlocked] && [lockOut isLockedOut] &&
          [lockOut timeIntervalUntilUnblockedSinceReferenceDate] > 0.0 &&
          ![state permanentlyBlocked] && ![state isPermanentlyBlocked] && ![state shouldWipe]);

    /* Reset store to clear 5s timer without sleeping in unit test */
    check("re-set passcode for clean unlock test",
          l8_passcode_store_set("123456", 6, L8_PC_TYPE_SIMPLE_6, 6) == L8_PC_OK);

    /* 2b. verifyWithOptions:error: validates without unlocking */
    SBFMobileKeyBagUnlockOptions *rightOpts = [[SBFMobileKeyBagUnlockOptions alloc] init];
    rightOpts.passcode = [@"123456" dataUsingEncoding:NSUTF8StringEncoding];
    check("verifyWithOptions validates right passcode without changing lock state",
          [kb verifyWithOptions:rightOpts error:&err] && err == nil &&
          ![auth isAuthenticated] && [state lockState] == 2);
    check("verifyWithOptions rejects wrong passcode",
          ![kb verifyWithOptions:wrongOpts error:&err] && err != nil);
    l8_passcode_store_set("123456", 6, L8_PC_TYPE_SIMPLE_6, 6);

    /* 3. Correct passcode unlock */
    check("correct unlockWithOptions succeeds",
          [kb unlockWithOptions:rightOpts error:&err] && err == nil &&
          [state lockState] == 0 && ![state isEffectivelyLocked] &&
          [auth isAuthenticated] && [auth isAuthenticatedCached] &&
          [auth _isUserAuthenticated]);

    /* 4. Backlight fade-out, lockSkippingGracePeriod:, and revokeAuth re-lock;
     * Notification Center CoverSheet presentation must NOT lock an unlocked device! */
    [backlight _startFadeOutAnimationFromLockSource:1];
    check("backlight fade re-locks device",
          backlight.fadeCalls == 1 &&
          ![auth isAuthenticated] && ![auth isAuthenticatedCached] &&
          [state lockState] == 2 && [state isEffectivelyLocked]);

    check("unlockWithPasscode succeeds",
          [kb unlockWithPasscode:@"123456" error:&err] && [auth isAuthenticated]);
    check("CoverSheet/Notification Center lockUIFromSource keeps device unlocked",
          [lockMgr lockUIFromSource:1 withOptions:nil] && lockMgr.lockCalls == 1 &&
          [auth isAuthenticated] && [state lockState] == 0);

    __block BOOL lockCompRan = NO;
    [lockMgr lockUIFromSource:1 withOptions:nil completion:^{ lockCompRan = YES; }];
    [lockMgr _setUILocked:YES];
    check("CoverSheet/Notification Center lockUIFromSource+completion & _setUILocked keep unlocked",
          lockCompRan && [auth isAuthenticated] && [state lockState] == 0);

    auth.shouldRevokeNow = NO;
    [auth revokeAuthenticationIfNecessaryForPublicReason:@"NotificationCenter"];
    [auth revokeAuthenticationImmediatelyIfNecessaryForPublicReason:@"NotificationCenter"];
    check("revokeAuthenticationIfNecessary respects _shouldRevokeAuthenticationNow == NO",
          [auth isAuthenticated] && [state lockState] == 0);
    auth.shouldRevokeNow = YES;

    [kb lockSkippingGracePeriod:YES];
    check("lockSkippingGracePeriod re-locks device",
          ![auth isAuthenticated] && [state lockState] == 2);

    check("unlock again", [kb unlockWithPasscode:@"123456" error:&err] && [auth isAuthenticated]);
    [auth revokeAuthenticationImmediatelyForPublicReason:@"test"];
    check("revokeAuthenticationImmediately re-locks", ![auth isAuthenticated]);

    check("unlock again 2", [kb unlockWithPasscode:@"123456" error:&err] && [auth isAuthenticated]);
    [auth revokeAuthenticationIfNecessaryForPublicReason:@"test"];
    check("revokeAuthenticationIfNecessary re-locks when _shouldRevokeAuthenticationNow == YES",
          ![auth isAuthenticated]);

    check("unlock again 3", [kb unlockWithPasscode:@"123456" error:&err] && [auth isAuthenticated]);
    [auth revokeAuthenticationImmediatelyIfNecessaryForPublicReason:@"test"];
    check("revokeAuthenticationImmediatelyIfNecessary re-locks when _shouldRevokeAuthenticationNow == YES",
          ![auth isAuthenticated]);

    /* 5. Emergency marker removal instant unlock (without restart!) */
    unlink(markerPath);
    check("emergency marker removal instantly unlocks & reverts to stock",
          ![kb hasPasscodeSet] && [state lockState] == 0 && ![state isEffectivelyLocked] &&
          [auth isAuthenticated] && [auth isAuthenticatedCached] && ![auth hasPasscodeSet] &&
          ![lockOut isTemporarilyBlocked] &&
          [[SBUIPasscodeLockViewFactory passcodeLockViewForUsersCurrentStyle] intValue] == -1);

    /* 6. Darwin notification reload when passcode cleared */
    create_regular_file(markerPath, 0600, NULL, 0);
    l8_springboard_reset_for_test();
    check("re-armed locked", ![auth isAuthenticated] && [state lockState] == 2);
    l8_passcode_store_clear();
    notify_post("com.liter8.passcode.changed");
    for (int i = 0; i < 50 && !l8_springboard_is_unlocked_for_test(); i++) {
        usleep(10000);
    }
    check("Darwin com.liter8.passcode.changed updates unlocked state",
          l8_springboard_is_unlocked_for_test());

    [mc release];
    [rightOpts release];
    [wrongOpts release];
    [lockMgr release];
    [backlight release];
    [lockOut release];
    [auth release];
    [state release];
    [kb release];
    unlink(markerPath);
    l8_passcode_store_clear();
}

@interface ACMContextRecord : NSObject
@property (nonatomic, assign) void *acmHandle;
@property (nonatomic, assign) id externalizer;
- (instancetype)initWithACMContext:(void *)acmContext contextExternalizer:(id)externalizer;
@end
@implementation ACMContextRecord
- (instancetype)initWithACMContext:(void *)acmContext contextExternalizer:(id)externalizer {
    self = [super init];
    if (self) {
        _acmHandle = acmContext;
        _externalizer = externalizer;
    }
    return self;
}
@end

@interface L8MockClient : NSObject
@property (nonatomic, assign) unsigned int userId;
@end
@implementation L8MockClient
@end

@interface L8MockEvalRequest : NSObject
@property (nonatomic, retain) L8MockClient *client;
@property (nonatomic, retain) NSDictionary *options;
@end
@implementation L8MockEvalRequest
- (void)dealloc {
    [_options release];
    [_client release];
    [super dealloc];
}
@end

@interface L8MockMechanismManagerACM : NSObject
@property (nonatomic, assign) BOOL failLoad;
@property (nonatomic, assign) BOOL failBuildUi;
@property (nonatomic, assign) long lastEvent;
@property (nonatomic, retain) NSDictionary *lastInitParams;
@property (nonatomic, retain) NSDictionary *lastUiInternalInfo;
@property (nonatomic, assign) long lastUiPolicy;
- (id)loadMechanism:(long)event initParams:(id)params request:(id)request error:(NSError **)error;
- (id)_buildUiForMechanism:(id)mech policy:(long)policy internalInfo:(id)info
                 uiDelegate:(id)uiDelegate request:(id)request error:(NSError **)error;
@end
@implementation L8MockMechanismManagerACM
- (id)loadMechanism:(long)event initParams:(id)params request:(id)request error:(NSError **)error {
    (void)request;
    _lastEvent = event;
    [_lastInitParams release];
    _lastInitParams = [params copy];
    if (_failLoad) {
        if (error) *error = [NSError errorWithDomain:@"MockMech" code:-10 userInfo:nil];
        return nil;
    }
    return @"mockPasscodeMech";
}
- (id)_buildUiForMechanism:(id)mech policy:(long)policy internalInfo:(id)info
                 uiDelegate:(id)uiDelegate request:(id)request error:(NSError **)error {
    (void)mech; (void)uiDelegate; (void)request;
    _lastUiPolicy = policy;
    [_lastUiInternalInfo release];
    _lastUiInternalInfo = [info copy];
    if (_failBuildUi) {
        if (error) *error = [NSError errorWithDomain:@"MockUi" code:-11 userInfo:nil];
        return nil;
    }
    return @"mockUiMech";
}
- (void)dealloc {
    [_lastUiInternalInfo release];
    [_lastInitParams release];
    [super dealloc];
}
@end

@interface L8MockAuthenticationManager : NSObject
@property (nonatomic, assign) int authCalls;
@property (nonatomic, retain) id lastMechanism;
- (void)authenticateForRequest:(id)request uiDelegate:(id)uiDelegate mechanism:(id)mechanism
                         reply:(void (^)(id, NSError *))reply;
@end
@implementation L8MockAuthenticationManager
- (void)authenticateForRequest:(id)request uiDelegate:(id)uiDelegate mechanism:(id)mechanism
                         reply:(void (^)(id, NSError *))reply {
    (void)request; (void)uiDelegate;
    _authCalls++;
    [_lastMechanism release];
    _lastMechanism = [mechanism retain];
    if (reply) reply(@{@"ok": @YES}, nil);
}
- (void)dealloc {
    [_lastMechanism release];
    [super dealloc];
}
@end

@interface ContextPluginACM : NSObject {
@public
    id _mechanismManager;
    id _authenticationManager;
    void *_acmHandle;
}
@property (nonatomic, assign) int stockEvalCalls;
@property (nonatomic, assign) int stockCredGetCalls;
@property (nonatomic, assign) long lastStockPolicy;
- (void *)acmContext;
- (void)setCredential:(id)credential type:(long)type options:(id)options
           originator:(id)originator reply:(void (^)(BOOL, NSError *))reply;
- (void)credentialOfType:(long)type originator:(id)originator
                   reply:(void (^)(id, NSError *))reply;
- (void)evaluatePolicy:(long)policy options:(id)options uiDelegate:(id)uiDelegate
               request:(id)request reply:(void (^)(id, NSError *))reply;
@end
@implementation ContextPluginACM
- (void *)acmContext { return _acmHandle; }
- (void)setCredential:(id)credential type:(long)type options:(id)options
           originator:(id)originator reply:(void (^)(BOOL, NSError *))reply {
    (void)credential; (void)type; (void)options; (void)originator;
    if (reply) reply(YES, nil);
}
- (void)credentialOfType:(long)type originator:(id)originator
                   reply:(void (^)(id, NSError *))reply {
    (void)type; (void)originator;
    _stockCredGetCalls++;
    if (reply) reply(nil, [NSError errorWithDomain:@"MockACM" code:-3 userInfo:nil]);
}
- (void)evaluatePolicy:(long)policy options:(id)options uiDelegate:(id)uiDelegate
               request:(id)request reply:(void (^)(id, NSError *))reply {
    (void)options; (void)uiDelegate; (void)request;
    _stockEvalCalls++;
    _lastStockPolicy = policy;
    if (reply) reply(nil, [NSError errorWithDomain:kL8LADomain code:-1000
        userInfo:@{NSDebugDescriptionErrorKey: @"ACM verification failed: -3"}]);
}
- (void)dealloc {
    [_mechanismManager release];
    [_authenticationManager release];
    [super dealloc];
}
@end

@interface L8MockExtractablePasscode : NSObject
@property (nonatomic, copy) NSData *dataErrResult;
@property (nonatomic, copy) NSData *dataResult;
- (NSData *)data:(NSError **)error;
- (NSData *)data;
@end
@implementation L8MockExtractablePasscode
- (NSData *)data:(NSError **)error {
    if (_dataErrResult == nil && error != NULL) {
        *error = [NSError errorWithDomain:@"MockExt" code:-1 userInfo:nil];
    }
    return _dataErrResult;
}
- (NSData *)data {
    return _dataResult;
}
- (void)dealloc {
    [_dataErrResult release];
    [_dataResult release];
    [super dealloc];
}
@end

@interface L8MockPasscodeVerifyRequest : NSObject
@property (nonatomic, retain) id passcode;
@end
@implementation L8MockPasscodeVerifyRequest
- (void)dealloc {
    [_passcode release];
    [super dealloc];
}
@end

static long l8_test_stock_verify_passcode(id self, SEL _cmd, id req) {
    (void)self; (void)_cmd; (void)req;
    return 99;
}

static long l8_test_stock_passcode_type(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return 77;
}

static long l8_test_stock_screen_style(id self, SEL _cmd, long policy, id opts, BOOL dark) {
    (void)self; (void)_cmd; (void)policy; (void)opts; (void)dark;
    return 55;
}

static void test_coreauthd_localauth_and_acm(void) {
    const char *markerPath = l8_marker_path();
    l8_passcode_store_clear();
    unlink(markerPath);

    /* Ensure LACPasscodeHelper has all 3 iOS 27 selectors with exact encodings
     * and deterministic stock sentinels before coreauthd install_if_ready(). */
    Class helperCls = objc_lookUpClass("LACPasscodeHelper");
    check("host LACPasscodeHelper present", helperCls != Nil);
    if (helperCls != Nil) {
        Method vm = class_getInstanceMethod(helperCls, sel_registerName("verifyPasscode:"));
        check("host LACPasscodeHelper verifyPasscode: has q@:@ encoding",
              vm != NULL && method_getNumberOfArguments(vm) == 3);
        if (vm != NULL) {
            char letters[64];
            check("host LACPasscodeHelper verifyPasscode: encoding letters match q@:@",
                  l8_encoding_letters(method_getTypeEncoding(vm), letters, sizeof(letters)) &&
                  strcmp(letters, "q@:@") == 0);
            method_setImplementation(vm, (IMP)l8_test_stock_verify_passcode);
        }
        if (class_getInstanceMethod(helperCls, sel_registerName("passcodeType")) == NULL) {
            class_addMethod(helperCls, sel_registerName("passcodeType"),
                            (IMP)l8_test_stock_passcode_type, "q@:");
        }
        if (class_getInstanceMethod(
                helperCls,
                sel_registerName("passcodeScreenStyleWithPolicy:options:darkInterface:")) == NULL) {
            class_addMethod(
                helperCls,
                sel_registerName("passcodeScreenStyleWithPolicy:options:darkInterface:"),
                (IMP)l8_test_stock_screen_style, "q@:q@B");
        }
    }

    l8_set_test_progname("coreauthd");
    install_if_ready();
    check("l8_acmdaemon installed", l8_acmdaemon_installed());
    check("ContextPluginACM evaluatePolicy: hooked", gOriginalDaemonEvaluatePolicy != NULL);
    check("LACPasscodeHelper verify/type/style hooked",
          gOriginalHelperVerifyPasscode != NULL &&
          gOriginalHelperPasscodeType != NULL &&
          gOriginalHelperPasscodeScreenStyle != NULL);

    /* 1. Verify l8_acmdaemon returns NSData * (not LACSecureData) over XPC reply */
    Class secureCls = NSClassFromString(@"LACSecureData");
    if (secureCls != Nil) {
        id secSample = ((id (*)(id, SEL, const void *, unsigned long))objc_msgSend)(
            (id)secureCls, sel_registerName("secureDataWithBytes:length:"),
            "abc", 3UL);
        check("LACSecureData is NSObject-only (not NSData, not NSSecureCoding)",
              secSample != nil &&
              ![secSample isKindOfClass:[NSData class]] &&
              ![secSample conformsToProtocol:@protocol(NSSecureCoding)]);
    }

    ContextPluginACM *plugin = [[ContextPluginACM alloc] init];
    L8MockMechanismManagerACM *mechMgr = [[L8MockMechanismManagerACM alloc] init];
    L8MockAuthenticationManager *authMgr = [[L8MockAuthenticationManager alloc] init];
    plugin->_mechanismManager = [mechMgr retain];
    plugin->_authenticationManager = [authMgr retain];
    int fakeHandle = 42;
    plugin->_acmHandle = &fakeHandle;

    NSData *credLong = [@"0123456789abcdef" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *credShort = [@"xy" dataUsingEncoding:NSUTF8StringEncoding];

    /* Dormant: marker absent -> stock pass-through */
    [plugin setCredential:credLong type:1 options:nil originator:nil reply:^(BOOL ok, NSError *e) {
        (void)ok; (void)e;
    }];
    __block id dormantCredObj = nil;
    __block NSError *dormantCredErr = nil;
    [plugin credentialOfType:1 originator:nil reply:^(id data, NSError *err) {
        dormantCredObj = [data retain];
        dormantCredErr = [err retain];
    }];
    check("acmdaemon dormant when marker absent",
          plugin.stockCredGetCalls == 1 && dormantCredObj == nil && dormantCredErr != nil);
    [dormantCredObj release];
    [dormantCredErr release];

    /* Armed: store long credential, overwrite with short, read back NSData * */
    create_regular_file(markerPath, 0600, NULL, 0);
    [plugin setCredential:credLong type:1 options:nil originator:nil reply:^(BOOL ok, NSError *e) {
        (void)ok; (void)e;
    }];
    __block id credObj = nil;
    __block NSError *credErr = nil;
    [plugin credentialOfType:1 originator:nil reply:^(id data, NSError *err) {
        credObj = [data retain];
        credErr = [err retain];
    }];
    NSError *archiveErr = nil;
    NSData *archived = credObj != nil
        ? [NSKeyedArchiver archivedDataWithRootObject:credObj
                                requiringSecureCoding:YES
                                                error:&archiveErr]
        : nil;
    check("acmdaemon replies with NSSecureCoding NSData matching stored bytes",
          credErr == nil && credObj != nil &&
          [credObj isKindOfClass:[NSData class]] &&
          [credObj isEqualToData:credLong] &&
          archived != nil && archiveErr == nil &&
          plugin.stockCredGetCalls == 1);
    [credObj release];
    [credErr release];

    /* Overwrite with shorter credential */
    credObj = nil;
    credErr = nil;
    [plugin setCredential:credShort type:1 options:nil originator:nil reply:^(BOOL ok, NSError *e) {
        (void)ok; (void)e;
    }];
    [plugin credentialOfType:1 originator:nil reply:^(id data, NSError *err) {
        credObj = [data retain];
        credErr = [err retain];
    }];
    check("acmdaemon overwrite with shorter credential returns exact NSData",
          credErr == nil && [credObj isKindOfClass:[NSData class]] &&
          [credObj isEqualToData:credShort]);
    [credObj release];
    [credErr release];

    /* 2. ContextPluginACM evaluatePolicy: (dormant / unset / biometry / Stockholm / preflight / interactive) */
    id helper = class_createInstance(helperCls, 0);
    check("allocate host LACPasscodeHelper instance without Swift init", helper != nil);
    L8MockEvalRequest *evalReq = [[L8MockEvalRequest alloc] init];
    L8MockClient *client = [[L8MockClient alloc] init];
    client.userId = 502u;
    evalReq.client = client;

    /* 2a. Disabled (marker absent) -> all pass through to stock */
    unlink(markerPath);
    check("set passcode for disabled check",
          l8_passcode_store_set("123456", 6, L8_PC_TYPE_SIMPLE_6, 6) == L8_PC_OK);
    __block id evalRes = nil;
    __block NSError *evalErr = nil;
    [plugin evaluatePolicy:2 options:@{@1000: @YES} uiDelegate:nil request:evalReq
                     reply:^(id r, NSError *e) { evalRes = [r retain]; evalErr = [e retain]; }];
    check("disabled: evaluatePolicy:2 preflight forwards to stock",
          plugin.stockEvalCalls == 1 && evalRes == nil && evalErr != nil && evalErr.code == -1000);
    [evalRes release]; [evalErr release]; evalRes = nil; evalErr = nil;
    check("disabled: LACPasscodeHelper verify/type/style forward to stock",
          ((long (*)(id, SEL, id))objc_msgSend)(helper, sel_registerName("verifyPasscode:"), nil) == 99 &&
          ((long (*)(id, SEL))objc_msgSend)(helper, sel_registerName("passcodeType")) == 77 &&
          ((long (*)(id, SEL, long, id, BOOL))objc_msgSend)(
              helper, sel_registerName("passcodeScreenStyleWithPolicy:options:darkInterface:"),
              2L, nil, YES) == 55);

    /* 2b. Marker enabled, passcode UNSET -> all pass through to stock */
    create_regular_file(markerPath, 0600, NULL, 0);
    l8_passcode_store_clear();
    plugin.stockEvalCalls = 0;
    [plugin evaluatePolicy:2 options:@{@1000: @YES} uiDelegate:nil request:evalReq
                     reply:^(id r, NSError *e) { evalRes = [r retain]; evalErr = [e retain]; }];
    check("unset: evaluatePolicy:2 preflight forwards to stock",
          plugin.stockEvalCalls == 1 && evalRes == nil && evalErr != nil && evalErr.code == -1000);
    [evalRes release]; [evalErr release]; evalRes = nil; evalErr = nil;
    check("unset: LACPasscodeHelper verify/type/style forward to stock",
          ((long (*)(id, SEL, id))objc_msgSend)(helper, sel_registerName("verifyPasscode:"), nil) == 99 &&
          ((long (*)(id, SEL))objc_msgSend)(helper, sel_registerName("passcodeType")) == 77 &&
          ((long (*)(id, SEL, long, id, BOOL))objc_msgSend)(
              helper, sel_registerName("passcodeScreenStyleWithPolicy:options:darkInterface:"),
              2L, nil, YES) == 55);

    /* 2c. Marker enabled, passcode SET */
    check("set 6-digit passcode for active coreauthd tests",
          l8_passcode_store_set("123456", 6, L8_PC_TYPE_SIMPLE_6, 6) == L8_PC_OK);
    plugin.stockEvalCalls = 0;

    /* policy == 1 (biometrics) stays stock fail-closed */
    [plugin evaluatePolicy:1 options:@{@1000: @YES} uiDelegate:nil request:evalReq
                     reply:^(id r, NSError *e) { evalRes = [r retain]; evalErr = [e retain]; }];
    check("active: policy 1 (WithBiometrics) fails closed with -7, no stock call",
          plugin.stockEvalCalls == 0 && evalRes == nil && evalErr != nil &&
          evalErr.code == -7);

    /* Interactive policy 1 keeps stock behavior (fails closed, not @{}) */
    [plugin evaluatePolicy:1 options:@{@2: @"reason"} uiDelegate:@"mockUIDelegate" request:evalReq
                     reply:^(id r, NSError *e) { evalRes = [r retain]; evalErr = [e retain]; }];
    check("active: policy 1 interactive forwards to stock and never succeeds",
          plugin.stockEvalCalls == 1 && evalRes == nil && evalErr != nil);
    [evalRes release]; [evalErr release]; evalRes = nil; evalErr = nil;

    plugin.stockEvalCalls = 0;

    /* policy == 1004 (Stockholm / Apple Pay) stays stock */
    [plugin evaluatePolicy:1004 options:@{@1000: @YES} uiDelegate:nil request:evalReq
                     reply:^(id r, NSError *e) { evalRes = [r retain]; evalErr = [e retain]; }];
    check("active: policy 1004 (Stockholm) forwards to stock",
          plugin.stockEvalCalls == 1 && plugin.lastStockPolicy == 1004 && evalRes == nil);
    [evalRes release]; [evalErr release]; evalRes = nil; evalErr = nil;

    /* policy == 2 preflight (@1000 = YES, @1096 = YES) succeeds with @{}, nil */
    [plugin evaluatePolicy:2 options:@{@1000: @YES, @1096: @YES} uiDelegate:nil request:evalReq
                     reply:^(id r, NSError *e) { evalRes = [r retain]; evalErr = [e retain]; }];
    check("active: policy 2 preflight (@1000=YES,@1096=YES) succeeds with @{}",
          plugin.stockEvalCalls == 1 && evalErr == nil &&
          [evalRes isKindOfClass:[NSDictionary class]]);
    [evalRes release]; [evalErr release]; evalRes = nil; evalErr = nil;

    /* Negative: policy == 2 with @1000=YES and NO @1096 must NOT bypass auth */
    [plugin evaluatePolicy:2 options:@{@1000: @YES} uiDelegate:nil request:evalReq
                     reply:^(id r, NSError *e) { evalRes = [r retain]; evalErr = [e retain]; }];
    check("active: policy 2 @1000=YES without @1096 (nil uiDelegate) returns -1004",
          plugin.stockEvalCalls == 1 && evalRes == nil && evalErr != nil && evalErr.code == -1004);
    [evalRes release]; [evalErr release]; evalRes = nil; evalErr = nil;

    [plugin evaluatePolicy:2 options:@{@1000: @YES} uiDelegate:@"mockUIDelegate" request:evalReq
                     reply:^(id r, NSError *e) { evalRes = [r retain]; evalErr = [e retain]; }];
    check("active: policy 2 @1000=YES without @1096 (with uiDelegate) returns -1004",
          plugin.stockEvalCalls == 1 && authMgr.authCalls == 0 &&
          evalRes == nil && evalErr != nil && evalErr.code == -1004);
    [evalRes release]; [evalErr release]; evalRes = nil; evalErr = nil;

    /* Negative: interactionNotAllowed=YES arrives in request.options[@1000] */
    evalReq.options = @{@1000: @YES};
    [plugin evaluatePolicy:2 options:@{} uiDelegate:@"mockUIDelegate" request:evalReq
                     reply:^(id r, NSError *e) { evalRes = [r retain]; evalErr = [e retain]; }];
    check("active: policy 2 request.options @1000=YES returns -1004",
          plugin.stockEvalCalls == 1 && authMgr.authCalls == 0 &&
          evalRes == nil && evalErr != nil && evalErr.code == -1004);
    [evalRes release]; [evalErr release]; evalRes = nil; evalErr = nil;
    evalReq.options = nil;

    /* policy == 2 interactive without uiDelegate still builds the built-in UI */
    [plugin evaluatePolicy:2 options:@{@1000: @NO} uiDelegate:nil request:evalReq
                     reply:^(id r, NSError *e) { evalRes = [r retain]; evalErr = [e retain]; }];
    check("active: policy 2 interactive with nil uiDelegate builds UI",
          plugin.stockEvalCalls == 1 && authMgr.authCalls == 1 && evalErr == nil);
    [evalRes release]; [evalErr release]; evalRes = nil; evalErr = nil;
    authMgr.authCalls = 0;

    /* Negative: @1096=YES with uiDelegate present and @1000 absent still prompts */
    [plugin evaluatePolicy:2 options:@{@1096: @YES} uiDelegate:@"mockUIDelegate" request:evalReq
                     reply:^(id r, NSError *e) { evalRes = [r retain]; evalErr = [e retain]; }];
    check("active: policy 2 @1096=YES with uiDelegate and @1000 absent still invokes UI",
          plugin.stockEvalCalls == 1 && authMgr.authCalls == 1 && evalErr == nil);
    [evalRes release]; [evalErr release]; evalRes = nil; evalErr = nil;
    authMgr.authCalls = 0;

    /* Regression: evaluatePolicy: carries 1096=1 too (live rid:53 had
     * 1096=1 and 2="reason", no 1000). It must never reply @{} silently. */
    evalReq.options = @{@2: @"interactive reason"};
    [plugin evaluatePolicy:2 options:@{@1096: @YES, @2: @"interactive reason"}
                 uiDelegate:@"mockUIDelegate" request:evalReq
                     reply:^(id r, NSError *e) { evalRes = [r retain]; evalErr = [e retain]; }];
    check("active: policy 2 @1096=YES interactive (no @1000) never replies @{}",
          plugin.stockEvalCalls == 1 && authMgr.authCalls == 1 &&
          mechMgr.lastEvent == 2 && evalRes != nil && evalErr == nil);
    [evalRes release]; [evalErr release]; evalRes = nil; evalErr = nil;
    evalReq.options = nil;
    authMgr.authCalls = 0;

    /* Same request with no uiDelegate builds the built-in UI, never @{} */
    authMgr.authCalls = 0;
    [plugin evaluatePolicy:2 options:@{@1096: @YES, @2: @"interactive reason"}
                 uiDelegate:nil request:evalReq
                     reply:^(id r, NSError *e) { evalRes = [r retain]; evalErr = [e retain]; }];
    check("active: policy 2 @1096=YES interactive with nil uiDelegate builds UI",
          plugin.stockEvalCalls == 1 && authMgr.authCalls == 1 && evalErr == nil);
    [evalRes release]; [evalErr release]; evalRes = nil; evalErr = nil;
    authMgr.authCalls = 0;

    /* 1096-only without 1000 is interactive, not the canEvaluatePolicy: preflight shape. */
    [plugin evaluatePolicy:2 options:@{@1096: @YES} uiDelegate:nil request:evalReq
                     reply:^(id r, NSError *e) { evalRes = [r retain]; evalErr = [e retain]; }];
    check("active: policy 2 @1096=YES only (nil uiDelegate) builds UI, not @{}",
          plugin.stockEvalCalls == 1 && authMgr.authCalls == 1 && evalErr == nil);
    [evalRes release]; [evalErr release]; evalRes = nil; evalErr = nil;
    authMgr.authCalls = 0;

    /* Regression: reasons-less interactive passcode request (no options at all) */
    [plugin evaluatePolicy:2 options:nil uiDelegate:@"mockUIDelegate" request:evalReq
                     reply:^(id r, NSError *e) { evalRes = [r retain]; evalErr = [e retain]; }];
    check("active: policy 2 interactive without options requires UI",
          plugin.stockEvalCalls == 1 && authMgr.authCalls == 1 && evalErr == nil);
    [evalRes release]; [evalErr release]; evalRes = nil; evalErr = nil;
    authMgr.authCalls = 0;

    /* policy == 2 interactive with uiDelegate invokes MechanismPasscode + MechanismUI + authMgr */
    evalReq.options = @{@1033: @1, @9999: @"fromReq"};
    [plugin evaluatePolicy:2 options:@{@1033: @2} uiDelegate:@"mockUIDelegate" request:evalReq
                     reply:^(id r, NSError *e) { evalRes = [r retain]; evalErr = [e retain]; }];
    ACMContextRecord *usedRec = mechMgr.lastInitParams[@"AcmContextRecord"];
    NSDictionary *uiOpts = mechMgr.lastUiInternalInfo[@"Options"];
    check("active: policy 2 interactive builds MechanismPasscode+UI and authenticates",
          plugin.stockEvalCalls == 1 && authMgr.authCalls == 1 &&
          mechMgr.lastEvent == 2 && mechMgr.lastUiPolicy == 2 &&
          [usedRec isKindOfClass:[ACMContextRecord class]] &&
          usedRec.acmHandle == &fakeHandle && usedRec.externalizer == plugin &&
          [mechMgr.lastInitParams[@"UserId"] unsignedIntValue] == 502u &&
          [uiOpts[@1033] integerValue] == 2 &&
          [uiOpts[@9999] isEqual:@"fromReq"] &&
          [authMgr.lastMechanism isEqual:@"mockUiMech"] &&
          evalErr == nil && [evalRes isKindOfClass:[NSDictionary class]]);
    evalReq.options = nil;
    [evalRes release]; [evalErr release]; evalRes = nil; evalErr = nil;

    /* Negative: loadMechanism returns nil -> error reply (no crash, no stock call) */
    mechMgr.failLoad = YES;
    [plugin evaluatePolicy:2 options:nil uiDelegate:@"mockUIDelegate" request:evalReq
                     reply:^(id r, NSError *e) { evalRes = [r retain]; evalErr = [e retain]; }];
    check("active: loadMechanism failure replies with error",
          plugin.stockEvalCalls == 1 && authMgr.authCalls == 1 &&
          evalRes == nil && evalErr != nil && evalErr.code == -10);
    [evalRes release]; [evalErr release]; evalRes = nil; evalErr = nil;
    mechMgr.failLoad = NO;

    /* Negative: _buildUiForMechanism returns nil -> error reply */
    mechMgr.failBuildUi = YES;
    [plugin evaluatePolicy:2 options:nil uiDelegate:@"mockUIDelegate" request:evalReq
                     reply:^(id r, NSError *e) { evalRes = [r retain]; evalErr = [e retain]; }];
    check("active: _buildUiForMechanism failure replies with error",
          plugin.stockEvalCalls == 1 && authMgr.authCalls == 1 &&
          evalRes == nil && evalErr != nil && evalErr.code == -11);
    [evalRes release]; [evalErr release]; evalRes = nil; evalErr = nil;
    mechMgr.failBuildUi = NO;

    /* Negative: missing acmHandle falls back safely to stock */
    plugin->_acmHandle = NULL;
    [plugin evaluatePolicy:2 options:nil uiDelegate:@"mockUIDelegate" request:evalReq
                     reply:^(id r, NSError *e) { evalRes = [r retain]; evalErr = [e retain]; }];
    check("active: NULL acmContext falls back to stock",
          plugin.stockEvalCalls == 2 && evalRes == nil && evalErr != nil);
    [evalRes release]; [evalErr release]; evalRes = nil; evalErr = nil;
    plugin->_acmHandle = &fakeHandle;

    /* 3. LACPasscodeHelper verifyPasscode:, passcodeType, passcodeScreenStyle */
    L8MockExtractablePasscode *extOk = [[L8MockExtractablePasscode alloc] init];
    extOk.dataErrResult = [@"123456" dataUsingEncoding:NSUTF8StringEncoding];
    L8MockExtractablePasscode *extFallbackData = [[L8MockExtractablePasscode alloc] init];
    extFallbackData.dataErrResult = nil;
    extFallbackData.dataResult = [@"123456" dataUsingEncoding:NSUTF8StringEncoding];
    L8MockExtractablePasscode *extWrong = [[L8MockExtractablePasscode alloc] init];
    extWrong.dataErrResult = [@"000000" dataUsingEncoding:NSUTF8StringEncoding];
    L8MockExtractablePasscode *extEmpty = [[L8MockExtractablePasscode alloc] init];
    extEmpty.dataErrResult = [NSData data];

    L8MockPasscodeVerifyRequest *vreq = [[L8MockPasscodeVerifyRequest alloc] init];
    SEL verifySel = sel_registerName("verifyPasscode:");
    SEL ptypeSel = sel_registerName("passcodeType");
    SEL styleSel = sel_registerName("passcodeScreenStyleWithPolicy:options:darkInterface:");

    vreq.passcode = extOk;
    check("LACPasscodeHelper verifyPasscode: right via data: -> 0",
          ((long (*)(id, SEL, id))objc_msgSend)(helper, verifySel, vreq) == 0);
    vreq.passcode = extFallbackData;
    check("LACPasscodeHelper verifyPasscode: right via data fallback -> 0",
          ((long (*)(id, SEL, id))objc_msgSend)(helper, verifySel, vreq) == 0);
    vreq.passcode = extEmpty;
    check("LACPasscodeHelper verifyPasscode: empty -> 3",
          ((long (*)(id, SEL, id))objc_msgSend)(helper, verifySel, vreq) == 3);
    check("LACPasscodeHelper verifyPasscode: nil request -> 3",
          ((long (*)(id, SEL, id))objc_msgSend)(helper, verifySel, nil) == 3);

    /* Attempts 1..4 -> 1 (wrong); attempt 5 -> 2 (backoff); lockout -> 2 even for right */
    vreq.passcode = extWrong;
    BOOL wrong1to4 = YES;
    for (int i = 1; i <= 4; i++) {
        wrong1to4 &= (((long (*)(id, SEL, id))objc_msgSend)(helper, verifySel, vreq) == 1);
    }
    check("LACPasscodeHelper verifyPasscode: wrong 1..4 -> 1", wrong1to4);
    check("LACPasscodeHelper verifyPasscode: wrong 5 -> 2 (backoff)",
          ((long (*)(id, SEL, id))objc_msgSend)(helper, verifySel, vreq) == 2);
    vreq.passcode = extOk;
    check("LACPasscodeHelper verifyPasscode: locked out even with right -> 2",
          ((long (*)(id, SEL, id))objc_msgSend)(helper, verifySel, vreq) == 2);

    /* passcodeType mapping for all 4 store types */
    l8_passcode_store_set("2468", 4, L8_PC_TYPE_SIMPLE_4, 4);
    check("LACPasscodeHelper passcodeType simple-4 -> 1",
          ((long (*)(id, SEL))objc_msgSend)(helper, ptypeSel) == 1);
    l8_passcode_store_set("123456", 6, L8_PC_TYPE_SIMPLE_6, 6);
    check("LACPasscodeHelper passcodeType simple-6 -> 2",
          ((long (*)(id, SEL))objc_msgSend)(helper, ptypeSel) == 2);
    l8_passcode_store_set("12345678", 8, L8_PC_TYPE_CUSTOM_NUMERIC, 0);
    check("LACPasscodeHelper passcodeType custom-numeric -> 3",
          ((long (*)(id, SEL))objc_msgSend)(helper, ptypeSel) == 3);
    l8_passcode_store_set("Abc!99", 6, L8_PC_TYPE_CUSTOM_ALPHANUMERIC, 0);
    check("LACPasscodeHelper passcodeType alphanumeric -> 4",
          ((long (*)(id, SEL))objc_msgSend)(helper, ptypeSel) == 4);

    /* passcodeScreenStyleWithPolicy:options:darkInterface: */
    check("LACPasscodeHelper screenStyle light/dark/stockholm/override",
          ((long (*)(id, SEL, long, id, BOOL))objc_msgSend)(helper, styleSel, 2L, nil, NO) == 0 &&
          ((long (*)(id, SEL, long, id, BOOL))objc_msgSend)(helper, styleSel, 2L, nil, YES) == 1 &&
          ((long (*)(id, SEL, long, id, BOOL))objc_msgSend)(helper, styleSel, 1004L, nil, NO) == 1 &&
          ((long (*)(id, SEL, long, id, BOOL))objc_msgSend)(helper, styleSel, 1004L, nil, YES) == 0 &&
          ((long (*)(id, SEL, long, id, BOOL))objc_msgSend)(helper, styleSel, 2L, @{@1033: @1}, NO) == 1);

    /* Negative encoding rejections */
    Class badCoreCls = objc_allocateClassPair([NSObject class], "L8BadCoreAuth24B", 0);
    IMP badEvalImp = imp_implementationWithBlock(^BOOL(id s, long p, id o, id u, id r, id cb) {
        (void)s; (void)p; (void)o; (void)u; (void)r; (void)cb; return NO;
    });
    IMP badVerifyImp = imp_implementationWithBlock(^int(id s, id r) {
        (void)s; (void)r; return 0;
    });
    IMP badPtypeImp = imp_implementationWithBlock(^id(id s) { (void)s; return nil; });
    IMP badStyleImp = imp_implementationWithBlock(^int(id s, long p, id o, BOOL d) {
        (void)s; (void)p; (void)o; (void)d; return 0;
    });
    class_addMethod(badCoreCls,
                    sel_registerName("evaluatePolicy:options:uiDelegate:request:reply:"),
                    badEvalImp, "B@:q@@@@?");
    class_addMethod(badCoreCls, verifySel, badVerifyImp, "i@:@");
    class_addMethod(badCoreCls, ptypeSel, badPtypeImp, "@@:");
    class_addMethod(badCoreCls, styleSel, badStyleImp, "i@:q@B");
    objc_registerClassPair(badCoreCls);
    IMP badSaved = NULL;
    check("ContextPluginACM evaluatePolicy: rejects wrong encoding",
          !l8_swap_any(class_getInstanceMethod(
                           badCoreCls,
                           sel_registerName("evaluatePolicy:options:uiDelegate:request:reply:")),
                       "bad eval", 7, (const char *const[]){"v@:q@@@@?", "v@:q@@@@"}, 2,
                       (IMP)l8_daemon_evaluatePolicy, &badSaved) && badSaved == NULL);
    check("LACPasscodeHelper verifyPasscode: rejects wrong encoding",
          !l8_swap_exact(class_getInstanceMethod(badCoreCls, verifySel),
                         "bad verify", 3, "q@:@",
                         (IMP)l8_helperVerifyPasscode, &badSaved) && badSaved == NULL);
    check("LACPasscodeHelper passcodeType rejects wrong encoding",
          !l8_swap_exact(class_getInstanceMethod(badCoreCls, ptypeSel),
                         "bad ptype", 2, "q@:",
                         (IMP)l8_helperPasscodeType, &badSaved) && badSaved == NULL);
    check("LACPasscodeHelper passcodeScreenStyle rejects wrong encoding",
          !l8_swap_any(class_getInstanceMethod(badCoreCls, styleSel),
                       "bad style", 5, (const char *const[]){"q@:q@B", "q@:q@c"}, 2,
                       (IMP)l8_helperPasscodeScreenStyle, &badSaved) && badSaved == NULL);

    [vreq release];
    [extEmpty release];
    [extWrong release];
    [extFallbackData release];
    [extOk release];
    /* Skip [helper release] because class_createInstance bypassed Swift init. */
    (void)helper;
    [client release];
    [evalReq release];
    [authMgr release];
    [mechMgr release];
    [plugin release];
    unlink(markerPath);
    l8_passcode_store_clear();
}

static void test_coreauthd_ratchet_parser_guard(void) {
    const char *markerPath = l8_marker_path();
    unlink(markerPath);
    l8_set_test_progname("coreauthd");
    install_if_ready();

    LACDTORatchetSEPStateParser *parser = [[LACDTORatchetSEPStateParser alloc] init];
    NSData *empty = [NSData data];
    NSData *full = [NSMutableData dataWithLength:0x14b];

    /* Dormant when marker absent */
    [parser gracePeriodStateFromState:empty];
    check("coreauthd parser guard dormant when marker absent", parser.lastLen == 0);

    /* Armed: short data padded to 0x14b, full data untouched */
    create_regular_file(markerPath, 0600, NULL, 0);
    [parser gracePeriodStateFromState:empty];
    check("coreauthd gracePeriodStateFromState: pads 0 -> 0x14b when armed", parser.lastLen == 0x14b);
    [parser timerConfigurationFromState:nil];
    check("coreauthd timerConfigurationFromState: pads nil -> 0x14b when armed", parser.lastLen == 0x14b);
    [parser gracePeriodStateFromState:full];
    check("coreauthd gracePeriodStateFromState: keeps 0x14b untouched", parser.lastLen == 0x14b);

    [parser release];
    unlink(markerPath);
}

/* --- initWithData:error: software seal (l8_acm.m) --- */

static SEL gLastPwSel;
static id gLastPwArg;
static int gPwCalls;

static id l8_test_pw_init(id self, SEL _cmd, id password) {
    gPwCalls++;
    gLastPwSel = _cmd;
    gLastPwArg = password;
    return self;
}

static id l8_test_stock_init(id self, SEL _cmd, id data, id *error) {
    (void)_cmd; (void)data;
    if (error != NULL) *error = [NSError errorWithDomain:@"l8test.stock" code:7 userInfo:nil];
    return self;
}

/* Stock stand-in that consumes self like the SEP-less Swift initializer. */
static id l8_test_consuming_init(id self, SEL _cmd, id data, id *error) {
    (void)_cmd; (void)data;
    [self release];
    if (error != NULL) *error = [NSError errorWithDomain:@"l8test.stock" code:9 userInfo:nil];
    return nil;
}

/* initWithPassword: stand-in that consumes self and fails, matching the
 * Swift initializer's failure contract. */
static id l8_test_pw_fail(id self, SEL _cmd, id password) {
    (void)_cmd; (void)password;
    [self release];
    return nil;
}

static void test_extractable_init(void) {
    const char *markerPath = l8_marker_path();
    unlink(markerPath);
    l8_set_test_progname("LocalAuthenticationUIService");

    NSData *good = [@"1234" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *badUtf8 = [NSData dataWithBytes:"\xff\xfe" length:2];
    NSData *empty = [NSData data];
    NSMutableData *big = [NSMutableData dataWithLength:4097];

    /* Inactive (marker absent): stock initializer handles the call. */
    NSError *err = nil;
    id obj = [[NSObject alloc] init];
    id r = l8_acm_test_init_data_error(obj, sel_registerName("initWithData:error:"), good,
                                       &err, (IMP)l8_test_pw_init, (IMP)l8_test_stock_init);
    check("inactive initWithData:error: defers to stock",
          r == obj && err != nil && err.code == 7 && gPwCalls == 0);
    [obj release];

    /* Inactive without a stock IMP: nil, no crash, and self is released per
     * Cocoa init ownership (not leaked). */
    obj = [[NSObject alloc] init];
    [obj retain];
    NSUInteger beforeRc = [obj retainCount];
    err = nil;
    r = l8_acm_test_init_data_error(obj, sel_registerName("initWithData:error:"), good,
                                    &err, (IMP)l8_test_pw_init, NULL);
    check("inactive initWithData:error: without stock IMP returns nil and releases self",
          r == nil && [obj retainCount] == beforeRc - 1);
    [obj release];

    create_regular_file(markerPath, 0600, NULL, 0);

    /* Active, valid data: builds through initWithPassword: and seals.
     * A stale error from the caller is cleared on success. */
    gPwCalls = 0;
    gLastPwSel = NULL;
    gLastPwArg = nil;
    obj = [[NSObject alloc] init];
    err = [NSError errorWithDomain:@"stale" code:1 userInfo:nil];
    r = l8_acm_test_init_data_error(obj, sel_registerName("initWithData:error:"), good,
                                    &err, (IMP)l8_test_pw_init, (IMP)l8_test_stock_init);
    check("active initWithData:error: returns self and clears error",
          r == obj && err == nil);
    check("active initWithData:error: calls initWithPassword: on self",
          gPwCalls == 1 && gLastPwSel == sel_registerName("initWithPassword:") &&
          [gLastPwArg isEqual:@"1234"]);
    check("active initWithData:error: seals for data:",
          [l8_acm_test_unseal(r) isEqualToData:good]);
    [obj release];

    /* Active with a NULL error pointer must not crash. */
    obj = [[NSObject alloc] init];
    r = l8_acm_test_init_data_error(obj, sel_registerName("initWithData:error:"), good,
                                    NULL, (IMP)l8_test_pw_init, (IMP)l8_test_stock_init);
    check("active initWithData:error: tolerates a NULL error pointer", r == obj);
    [obj release];

    /* Active, pwOrig not captured yet: stock (which has not run on self) is
     * used instead of a silent nil. */
    err = nil;
    obj = [[NSObject alloc] init];
    r = l8_acm_test_init_data_error(obj, sel_registerName("initWithData:error:"), good,
                                    &err, NULL, (IMP)l8_test_stock_init);
    check("active initWithData:error: without pwOrig falls back to stock",
          r == obj && err != nil && err.code == 7);
    [obj release];

    /* Active, stock consumes self: that path is never taken while active, so
     * the caller's object stays alive and the error is ours. */
    err = nil;
    obj = [[NSObject alloc] init];
    r = l8_acm_test_init_data_error(obj, sel_registerName("initWithData:error:"), good,
                                    &err, (IMP)l8_test_pw_init, (IMP)l8_test_consuming_init);
    check("active initWithData:error: never runs the consuming stock init",
          r == obj && err == nil);
    [obj release];

    /* Active, malformed inputs: explicit error or stock fallback, no
     * initWithPassword: call. Undecodable UTF-8 is caught after the stock
     * initializer would have consumed self, so it must not defer to stock. */
    gPwCalls = 0;
    struct { const char *name; id data; BOOL stock; } badCases[] = {
        {"non-NSData", @"not data", YES},
        {"nil data", nil, YES},
        {"empty NSData", empty, YES},
        {"undecodable UTF-8", badUtf8, NO},
    };
    for (size_t i = 0; i < sizeof(badCases) / sizeof(badCases[0]); i++) {
        err = nil;
        obj = [[NSObject alloc] init];
        if (!badCases[i].stock) {
            [obj retain];
            beforeRc = [obj retainCount];
        }
        r = l8_acm_test_init_data_error(obj, sel_registerName("initWithData:error:"),
                                        badCases[i].data, &err,
                                        (IMP)l8_test_pw_init, (IMP)l8_test_stock_init);
        char label[160];
        snprintf(label, sizeof(label), "active initWithData:error: %s",
                 badCases[i].stock ? "falls back to stock" : "fails with an explicit error");
        check(label, badCases[i].stock
                        ? (r == obj && err != nil && err.code == 7)
                        : (r == nil && err != nil && err.code == -1000 &&
                           [obj retainCount] == beforeRc - 1));
        [obj release];
    }

    /* pwOrig fails (consumes and releases self): nil with our error. */
    err = nil;
    obj = [[NSObject alloc] init];
    r = l8_acm_test_init_data_error(obj, sel_registerName("initWithData:error:"), good,
                                    &err, (IMP)l8_test_pw_fail,
                                    (IMP)l8_test_stock_init);
    check("active initWithData:error: pwOrig failure returns nil with an error",
          r == nil && err != nil && err.code == -1000);

    check("active initWithData:error: malformed input never reaches initWithPassword:",
          gPwCalls == 0);

    /* 4096 bytes is the largest sealed plaintext. */
    err = nil;
    obj = [[NSObject alloc] init];
    r = l8_acm_test_init_data_error(obj, sel_registerName("initWithData:error:"),
                                    [big subdataWithRange:NSMakeRange(0, 4096)], &err,
                                    (IMP)l8_test_pw_init, (IMP)l8_test_stock_init);
    check("active initWithData:error: 4096-byte data seals", r == obj && err == nil);
    [obj release];

    /* The stock data: getter for an unsealed object crashes on this hybrid; the
     * hook's unseal of a non-sealed object must answer nil instead. */
    obj = [[NSObject alloc] init];
    check("unseal of an object without a blob is nil", l8_acm_test_unseal(obj) == nil);
    [obj release];

    unlink(markerPath);
    l8_set_test_progname(NULL);
}

static void test_gate_and_dyld(void) {
    const char *markerPath = l8_marker_path();
    l8_passcode_store_clear();
    unlink(markerPath);
    l8_set_test_progname("Preferences");
    install_if_ready();

    BOOL found = NO, wrong = NO;
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        BOOL match = is_watched_image(_dyld_get_image_header(i));
        const char *name = _dyld_get_image_name(i);
        BOOL named = strstr(name, "/LocalAuthentication") != NULL ||
                     strstr(name, "/SpringBoardFoundation.framework/") != NULL ||
                     strstr(name, "/SpringBoardUIServices.framework/") != NULL ||
                     strstr(name, "/SpringBoard.framework/") != NULL ||
                     strstr(name, "/PreferencesUI.framework/") != NULL ||
                     strstr(name, "/Preferences.framework/") != NULL ||
                     strstr(name, "/PasscodeAndBiometricsSettings.framework/") != NULL ||
                     strstr(name, "/ManagedConfiguration.framework/") != NULL ||
                     strstr(name, "/ModuleACM.bundle/") != NULL;
        found |= match && named;
        wrong |= (match != named);
    }
    check("watched image header parser matches dyld images", found && !wrong);

    Class userHelper = NSClassFromString(@"LACPasscodeUserHelper");
    Class helper = NSClassFromString(@"LACPasscodeHelper");
    if (userHelper != Nil || helper != Nil) {
        Class gateClass = userHelper != Nil ? userHelper : helper;
        id inst = [gateClass new];
        create_regular_file(markerPath, 0600, NULL, 0);
        SEL gate = sel_registerName("isPasscodeSetForUser:error:");
        NSError *err = nil;
        BOOL set = ((BOOL (*)(id, SEL, unsigned int, NSError **))objc_msgSend)(
            inst, gate, 501u, &err);
        check("LACPasscodeHelper reports NO (-5) when store unset",
              !set && err != nil && err.code == kL8PasscodeNotSet);

        l8_passcode_store_set("123456", 6, L8_PC_TYPE_SIMPLE_6, 6);
        err = nil;
        set = ((BOOL (*)(id, SEL, unsigned int, NSError **))objc_msgSend)(
            inst, gate, 501u, &err);
        check("LACPasscodeHelper reports YES when domestic store set",
              set && err == nil);
        check("LAContext -3 -> -5 translation disabled when domestic passcode is set",
              !l8_should_translate_lacontext());

        l8_passcode_store_clear();
        check("LAContext -3 -> -5 translation active when domestic passcode is unset",
              l8_should_translate_lacontext());

        /* Even with hooks installed and valid marker, non-target processes see stock */
        MCProfileConnection *mcGate = [[MCProfileConnection alloc] init];
        mcGate.stockPasscodeSet = YES;
        SBFMobileKeyBag *kbGate = [[SBFMobileKeyBag alloc] init];
        kbGate.stockHasPasscode = NO;
        l8_passcode_store_set("123456", 6, L8_PC_TYPE_SIMPLE_6, 6);
        for (const char *const *p = (const char *const[]){"Sileo", "akd", "accountsd", "Setup", NULL};
             *p != NULL; p++) {
            l8_set_test_progname(*p);
            check("non-target runtime hooks stay 100% stock",
                  !l8_should_translate_lacontext() && [mcGate isPasscodeSet] &&
                  ![kbGate hasPasscodeSet]);
        }
        [kbGate release];
        [mcGate release];

        l8_passcode_store_clear();
        unlink(markerPath);
        check("LAContext -3 -> -5 translation disabled when marker absent",
              !l8_should_translate_lacontext());
        [inst release];
    }
    check("LAContext hooks installed",
          gOriginalEvaluate != NULL && gOriginalCanEvaluate != NULL &&
          gOriginalAccess != NULL);

    /* A LAContext that exists while a selector does not must not latch the
     * install: the deferred install has to stay able to finish it. */
    {
        /* The loop above left a non-target progname and no marker behind. */
        l8_set_test_progname("Preferences");
        create_regular_file(markerPath, 0600, NULL, 0);
        Class sparse = objc_allocateClassPair([NSObject class], "L8SparseLAContext", 0);
        class_addMethod(sparse, sel_registerName("evaluatePolicy:options:reply:"),
                        (IMP)l8_test_stock_reply, "v@:q@@?");
        objc_registerClassPair(sparse);
        gL8TestLAContextClass = "L8SparseLAContext";
        atomic_store(&gLAFInstalled, false);
        gOriginalEvaluate = NULL;
        gOriginalEvaluateSync = NULL;
        gOriginalCanEvaluate = NULL;
        gOriginalAccess = NULL;
        gOriginalAccessOptions = NULL;
        gOriginalAccessSync = NULL;
        install_if_ready();
        check("sparse LAContext does not latch the install",
              !atomic_load(&gLAFInstalled) && gOriginalEvaluate != NULL &&
                  gOriginalCanEvaluate == NULL);
        class_addMethod(sparse, sel_registerName("evaluatePolicy:options:error:"),
                        (IMP)l8_test_stock_sync, "@@:q@^@");
        class_addMethod(sparse, sel_registerName("canEvaluatePolicy:error:"),
                        (IMP)l8_test_stock_can, "B@:q^@");
        class_addMethod(sparse, sel_registerName("evaluateAccessControl:operation:localizedReason:reply:"),
                        (IMP)l8_test_stock_access, "v@:^{__SecAccessControl=}q@@?");
        class_addMethod(sparse, sel_registerName("evaluateAccessControl:operation:options:reply:"),
                        (IMP)l8_test_stock_access_opts, "v@:^{__SecAccessControl=}q@@?");
        class_addMethod(sparse, sel_registerName("evaluateAccessControl:operation:options:error:"),
                        (IMP)l8_test_stock_access_sync, "@@:^{__SecAccessControl=}q@^@");
        install_if_ready();
        check("a later install completes the LAContext hooks",
              atomic_load(&gLAFInstalled) && gOriginalCanEvaluate != NULL &&
                  gOriginalAccess != NULL && gOriginalAccessSync != NULL);
        gL8TestLAContextClass = "LAContext";
    }
}

int main(void) {
    @autoreleasepool {
        if (![kL8LADomain isEqualToString:LAErrorDomain]) return 10;
        if (kL8PasscodeNotSet != LAErrorPasscodeNotSet) return 11;

        test_pbkdf2_store();
        test_dormancy_and_core();
        test_settings_flow();
        test_springboard_flow();
        test_coreauthd_localauth_and_acm();
        test_coreauthd_ratchet_parser_guard();
        test_extractable_init();
        test_gate_and_dyld();

        if (gTestFailures != 0) {
            printf("FAIL: %d host test(s) failed\n", gTestFailures);
            return 1;
        }
        printf("PASS: all l8localauth host tests passed (store, dormancy, Settings iOS 18/27, SpringBoard, gate)\n");
        return 0;
    }
}
#endif
