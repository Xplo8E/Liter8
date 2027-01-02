/*
 * l8_springboard - SpringBoard lock-screen domestic passcode enforcement.
 *
 * Strictly scoped to SpringBoard (and host test harness). Tracks
 * gDomesticUnlocked in-process (initialized to locked at launch whenever a
 * domestic passcode is already stored, and reloaded on the
 * com.liter8.passcode.changed Darwin notification).
 *
 * Every hook dynamically checks l8_marker_enabled() && l8_passcode_store_is_set();
 * if either is false, it forwards 100% to the original IMP so removing
 * /private/var/jb/.liter8-localauth over SSH unlocks immediately.
 *
 * Verified on iPhone XS Max (iPhone11,6 / d331pap, iOS 18.7.12 / 22H390):
 *  - SBFMobileKeyBagState.lockState: 0 = Unlocked, 1 = Locking, 2 = Locked.
 *  - SBFMobileKeyBagState uses `permanentlyBlocked` (fallback `isPermanentlyBlocked`).
 *  - SBUIPasscodeLockViewFactory class methods provide dynamic keypad style
 *    (0=4-digit, 1=6-digit, 2=custom numeric, 3=alphanumeric) via pure ObjC
 *    swizzling without inline C hooks (PPL-safe on 22H390).
 */
#define __STDC_WANT_LIB_EXT1__ 1
#import "l8_hooking.h"
#import "l8_passcode_store.h"

#include <dispatch/dispatch.h>
#include <notify.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Seconds between Unix epoch (1970-01-01) and Cocoa reference date (2001-01-01). */
static const double kL8CocoaReferenceDateDelta = 978307200.0;

/* SBFMobileKeyBagState.lockState enum value for Locked (measured on 22H390). */
static const long kL8KeyBagLockStateLocked = 2L;

static _Atomic bool gDomesticUnlocked = true;
static _Atomic bool gDomesticPasscodeWasSet = false;
static atomic_bool gSpringBoardNotifyRegistered = ATOMIC_VAR_INIT(false);
static atomic_bool gSpringBoardInstalled = ATOMIC_VAR_INIT(false);
static int gSpringBoardNotifyToken = 0;

/* Originals for SBFMobileKeyBag */
static IMP gOrigMKBUnlockWithOptions;
static IMP gOrigMKBUnlockWithPasscode;
static IMP gOrigMKBVerifyWithOptions;
static IMP gOrigMKBHasPasscodeSet;
static IMP gOrigMKBLockSkipping;
static IMP gOrigMKBLockSkippingContinuity;

/* Originals for SBFMobileKeyBagState */
static IMP gOrigStateLockState64;
static IMP gOrigStateLockState32;
static IMP gOrigStateEffectivelyLocked;
static IMP gOrigStateBackOffDouble;
static IMP gOrigStateBackOffInt;
static IMP gOrigStateFailedCount64;
static IMP gOrigStateFailedCount32;
static IMP gOrigStatePermanentlyBlocked;
static IMP gOrigStateIsPermanentlyBlocked;
static IMP gOrigStateShouldWipe;

/* Originals for SBFUserAuthenticationController */
static IMP gOrigAuthIsAuthenticated;
static IMP gOrigAuthIsAuthenticatedCached;
static IMP gOrigAuthIsUserAuthenticated;
static IMP gOrigAuthHasPasscodeSet;
static IMP gOrigAuthPerformNilPasscodeCheck;
static IMP gOrigAuthRevokeImmediate;
static IMP gOrigAuthRevokeIfNecessary;
static IMP gOrigAuthRevokeImmediateIfNecessary;
static IMP gOrigAuthTimeUntilUnblocked;

/* Originals for SBFDeviceLockOutController */
static IMP gOrigLockOutTempBlocked;
static IMP gOrigLockOutPermBlocked;
static IMP gOrigLockOutIsBlocked;
static IMP gOrigLockOutIsLockedOut;
static IMP gOrigLockOutTimeUntilUnblocked;

/* Originals for SBBacklightController */
static IMP gOrigBacklightFadeOutInt;
static IMP gOrigBacklightFadeOutLong;

/* Originals for SBUIPasscodeLockViewFactory (class methods) */
static IMP gOrigFactoryCurrentStyle;
static IMP gOrigFactoryLightCurrentStyle;
static IMP gOrigFactoryInstallTonightCurrentStyle;

BOOL l8_springboard_installed(void) {
    return atomic_load(&gSpringBoardInstalled);
}

static BOOL l8_sb_active(void) {
    return l8_is_springboard_process() && l8_marker_enabled() &&
           l8_passcode_store_is_set();
}

static void l8_sb_init_state(void) {
    bool nowSet = (l8_is_springboard_process() && l8_marker_enabled() &&
                   l8_passcode_store_is_set());
    atomic_store(&gDomesticPasscodeWasSet, nowSet);
    atomic_store(&gDomesticUnlocked, nowSet ? false : true);
}

static void l8_sb_handle_passcode_changed(void) {
    bool nowSet = (l8_is_springboard_process() && l8_marker_enabled() &&
                   l8_passcode_store_is_set());
    bool wasSet = atomic_exchange(&gDomesticPasscodeWasSet, nowSet);
    if (!nowSet) {
        atomic_store(&gDomesticUnlocked, true);
    } else if (!wasSet && nowSet) {
        /* Newly enabled from Settings while unlocked; stays unlocked until lock. */
        atomic_store(&gDomesticUnlocked, true);
    }
}

#ifdef LITER8_LOCALAUTH_TEST
void l8_springboard_reset_for_test(void) {
    l8_sb_init_state();
}
bool l8_springboard_is_unlocked_for_test(void) {
    return atomic_load(&gDomesticUnlocked);
}
#endif

static void l8_sb_register_notify_once(void) {
    bool expected = false;
    if (!atomic_compare_exchange_strong(&gSpringBoardNotifyRegistered, &expected, true)) {
        return;
    }
    l8_sb_init_state();
    dispatch_queue_t q = dispatch_queue_create("com.liter8.springboard.notify",
                                               DISPATCH_QUEUE_SERIAL);
    if (q != NULL) {
        notify_register_dispatch("com.liter8.passcode.changed", &gSpringBoardNotifyToken,
                                 q, ^(int token) {
            (void)token;
            l8_sb_handle_passcode_changed();
        });
        dispatch_release(q);
    }
}

static NSError *l8_sb_error(NSInteger code, NSString *desc) {
    NSDictionary *info = desc != nil ? @{NSLocalizedDescriptionKey: desc} : nil;
    return [NSError errorWithDomain:@"com.apple.springboardfoundation.mkb"
                               code:code
                           userInfo:info];
}

static BOOL l8_sb_extract_passcode_bytes(id input, char *buf, size_t cap, size_t *outLen) {
    if (buf == NULL || cap == 0 || outLen == NULL) return NO;
    *outLen = 0;
    if (input == nil) return NO;

    id candidate = input;
    if (![candidate isKindOfClass:[NSString class]] &&
        ![candidate isKindOfClass:[NSData class]]) {
        if ([candidate isKindOfClass:[NSDictionary class]]) {
            candidate = [(NSDictionary *)candidate objectForKey:@"passcode"];
        } else {
            SEL sel = sel_registerName("passcode");
            if ([candidate respondsToSelector:sel]) {
                candidate = ((id (*)(id, SEL))objc_msgSend)(candidate, sel);
            }
        }
    }

    if (candidate == nil) return NO;

    if ([candidate isKindOfClass:[NSData class]]) {
        NSData *d = (NSData *)candidate;
        NSUInteger len = [d length];
        if (len == 0 || len > cap) return NO;
        memcpy(buf, [d bytes], len);
        *outLen = (size_t)len;
        return YES;
    }

    if ([candidate isKindOfClass:[NSString class]]) {
        NSString *s = (NSString *)candidate;
        NSUInteger charLen = [s length];
        if (charLen == 0) return NO;
        NSUInteger used = 0;
        NSRange rem = NSMakeRange(0, charLen);
        BOOL ok = [s getBytes:buf
                    maxLength:cap
                   usedLength:&used
                     encoding:NSUTF8StringEncoding
                      options:0
                        range:NSMakeRange(0, charLen)
               remainingRange:&rem];
        if (!ok || rem.length != 0 || used == 0) {
            memset_s(buf, cap, 0, cap);
            return NO;
        }
        *outLen = (size_t)used;
        return YES;
    }

    return NO;
}

static BOOL l8_sb_verify_passcode(id input, BOOL markUnlocked, id *error) {
    char buf[L8_PC_MAX_LEN];
    size_t len = 0;
    if (!l8_sb_extract_passcode_bytes(input, buf, sizeof(buf), &len)) {
        memset_s(buf, sizeof(buf), 0, sizeof(buf));
        if (error != NULL) *error = l8_sb_error(-1, @"Missing passcode.");
        return NO;
    }

    uint32_t remaining = 0;
    int rc = l8_passcode_store_verify(buf, len, (int64_t)time(NULL), &remaining);
    memset_s(buf, sizeof(buf), 0, sizeof(buf));

    if (rc == L8_PC_OK) {
        if (markUnlocked) {
            atomic_store(&gDomesticUnlocked, true);
        }
        if (error != NULL) *error = nil;
        return YES;
    }
    if (rc == L8_PC_LOCKED_OUT) {
        if (error != NULL) {
            *error = l8_sb_error(-2, [NSString stringWithFormat:
                @"Passcode locked out for %u seconds.", remaining]);
        }
        return NO;
    }
    if (error != NULL) {
        *error = l8_sb_error(-1, @"Invalid passcode.");
    }
    return NO;
}

/* --- SBFMobileKeyBag --- */

static BOOL l8_sb_mkb_unlockWithOptions(id self, SEL sel, id options, id *error) {
    if (!l8_sb_active()) {
        return ((BOOL (*)(id, SEL, id, id *))L8_LOAD_IMP(gOrigMKBUnlockWithOptions))(
            self, sel, options, error);
    }
    return l8_sb_verify_passcode(options, YES, error);
}

static BOOL l8_sb_mkb_unlockWithPasscode(id self, SEL sel, id passcode, id *error) {
    if (!l8_sb_active()) {
        return ((BOOL (*)(id, SEL, id, id *))L8_LOAD_IMP(gOrigMKBUnlockWithPasscode))(
            self, sel, passcode, error);
    }
    return l8_sb_verify_passcode(passcode, YES, error);
}

static BOOL l8_sb_mkb_verifyWithOptions(id self, SEL sel, id options, id *error) {
    if (!l8_sb_active()) {
        return ((BOOL (*)(id, SEL, id, id *))L8_LOAD_IMP(gOrigMKBVerifyWithOptions))(
            self, sel, options, error);
    }
    return l8_sb_verify_passcode(options, NO, error);
}

static BOOL l8_sb_mkb_hasPasscodeSet(id self, SEL sel) {
    if (!l8_sb_active()) {
        return ((BOOL (*)(id, SEL))L8_LOAD_IMP(gOrigMKBHasPasscodeSet))(self, sel);
    }
    return YES;
}

static void l8_sb_mkb_lockSkipping(id self, SEL sel, BOOL skipGrace) {
    if (l8_sb_active()) {
        atomic_store(&gDomesticUnlocked, false);
    }
    ((void (*)(id, SEL, BOOL))L8_LOAD_IMP(gOrigMKBLockSkipping))(self, sel, skipGrace);
}

static void l8_sb_mkb_lockSkippingContinuity(id self, SEL sel, BOOL skipGrace,
                                             BOOL endContinuity) {
    if (l8_sb_active()) {
        atomic_store(&gDomesticUnlocked, false);
    }
    ((void (*)(id, SEL, BOOL, BOOL))L8_LOAD_IMP(gOrigMKBLockSkippingContinuity))(
        self, sel, skipGrace, endContinuity);
}

/* --- SBFMobileKeyBagState --- */

static long l8_sb_state_lockState64(id self, SEL sel) {
    if (!l8_sb_active()) {
        return ((long (*)(id, SEL))L8_LOAD_IMP(gOrigStateLockState64))(self, sel);
    }
    return atomic_load(&gDomesticUnlocked) ? 0L : kL8KeyBagLockStateLocked;
}

static int l8_sb_state_lockState32(id self, SEL sel) {
    if (!l8_sb_active()) {
        return ((int (*)(id, SEL))L8_LOAD_IMP(gOrigStateLockState32))(self, sel);
    }
    return atomic_load(&gDomesticUnlocked) ? 0 : (int)kL8KeyBagLockStateLocked;
}

static BOOL l8_sb_state_isEffectivelyLocked(id self, SEL sel) {
    if (!l8_sb_active()) {
        return ((BOOL (*)(id, SEL))L8_LOAD_IMP(gOrigStateEffectivelyLocked))(self, sel);
    }
    return atomic_load(&gDomesticUnlocked) ? NO : YES;
}

static double l8_sb_current_backoff(int64_t *out_lockout_until) {
    if (out_lockout_until != NULL) *out_lockout_until = 0;
    int64_t lockout_until = 0;
    if (l8_passcode_store_get_meta(NULL, NULL, NULL, &lockout_until) != L8_PC_OK ||
        lockout_until <= 0) {
        return 0.0;
    }
    int64_t now = (int64_t)time(NULL);
    if (lockout_until <= now) {
        return 0.0;
    }
    if (out_lockout_until != NULL) *out_lockout_until = lockout_until;
    return (double)(lockout_until - now);
}

static double l8_sb_unblock_reference_time(void) {
    int64_t lockout_until = 0;
    if (l8_sb_current_backoff(&lockout_until) <= 0.0 || lockout_until <= 0) {
        return 0.0;
    }
    return (double)lockout_until - kL8CocoaReferenceDateDelta;
}

static double l8_sb_state_backOffDouble(id self, SEL sel) {
    if (!l8_sb_active()) {
        return ((double (*)(id, SEL))L8_LOAD_IMP(gOrigStateBackOffDouble))(self, sel);
    }
    return l8_sb_current_backoff(NULL);
}

static long l8_sb_state_backOffInt(id self, SEL sel) {
    if (!l8_sb_active()) {
        return ((long (*)(id, SEL))L8_LOAD_IMP(gOrigStateBackOffInt))(self, sel);
    }
    return (long)l8_sb_current_backoff(NULL);
}

static unsigned long l8_sb_state_failedCount64(id self, SEL sel) {
    if (!l8_sb_active()) {
        return ((unsigned long (*)(id, SEL))L8_LOAD_IMP(gOrigStateFailedCount64))(self, sel);
    }
    uint32_t failed = 0;
    if (l8_passcode_store_get_meta(NULL, NULL, &failed, NULL) != L8_PC_OK) return 0UL;
    return (unsigned long)failed;
}

static unsigned int l8_sb_state_failedCount32(id self, SEL sel) {
    if (!l8_sb_active()) {
        return ((unsigned int (*)(id, SEL))L8_LOAD_IMP(gOrigStateFailedCount32))(self, sel);
    }
    uint32_t failed = 0;
    if (l8_passcode_store_get_meta(NULL, NULL, &failed, NULL) != L8_PC_OK) return 0U;
    return (unsigned int)failed;
}

static BOOL l8_sb_state_permanentlyBlocked(id self, SEL sel) {
    if (!l8_sb_active()) {
        return ((BOOL (*)(id, SEL))L8_LOAD_IMP(gOrigStatePermanentlyBlocked))(self, sel);
    }
    return NO;
}

static BOOL l8_sb_state_isPermanentlyBlocked(id self, SEL sel) {
    if (!l8_sb_active()) {
        return ((BOOL (*)(id, SEL))L8_LOAD_IMP(gOrigStateIsPermanentlyBlocked))(self, sel);
    }
    return NO;
}

static BOOL l8_sb_state_shouldWipe(id self, SEL sel) {
    if (!l8_sb_active()) {
        return ((BOOL (*)(id, SEL))L8_LOAD_IMP(gOrigStateShouldWipe))(self, sel);
    }
    return NO;
}

/* --- SBFUserAuthenticationController --- */

static BOOL l8_sb_auth_isAuthenticated(id self, SEL sel) {
    if (!l8_sb_active()) {
        return ((BOOL (*)(id, SEL))L8_LOAD_IMP(gOrigAuthIsAuthenticated))(self, sel);
    }
    return atomic_load(&gDomesticUnlocked) ? YES : NO;
}

static BOOL l8_sb_auth_isAuthenticatedCached(id self, SEL sel) {
    if (!l8_sb_active()) {
        return ((BOOL (*)(id, SEL))L8_LOAD_IMP(gOrigAuthIsAuthenticatedCached))(self, sel);
    }
    return atomic_load(&gDomesticUnlocked) ? YES : NO;
}

static BOOL l8_sb_auth_isUserAuthenticated(id self, SEL sel) {
    if (!l8_sb_active()) {
        return ((BOOL (*)(id, SEL))L8_LOAD_IMP(gOrigAuthIsUserAuthenticated))(self, sel);
    }
    return atomic_load(&gDomesticUnlocked) ? YES : NO;
}

static BOOL l8_sb_auth_hasPasscodeSet(id self, SEL sel) {
    if (!l8_sb_active()) {
        return ((BOOL (*)(id, SEL))L8_LOAD_IMP(gOrigAuthHasPasscodeSet))(self, sel);
    }
    return YES;
}

static BOOL l8_sb_auth_performNilPasscodeCheck(id self, SEL sel) {
    if (!l8_sb_active()) {
        return ((BOOL (*)(id, SEL))L8_LOAD_IMP(gOrigAuthPerformNilPasscodeCheck))(self, sel);
    }
    return NO;
}

static BOOL l8_sb_auth_should_revoke_now(id self) {
    SEL sel = sel_registerName("_shouldRevokeAuthenticationNow");
    if (self != nil && [self respondsToSelector:sel]) {
        return ((BOOL (*)(id, SEL))objc_msgSend)(self, sel);
    }
    return YES;
}

static void l8_sb_auth_revokeImmediate(id self, SEL sel, id reason) {
    if (l8_sb_active()) {
        atomic_store(&gDomesticUnlocked, false);
    }
    ((void (*)(id, SEL, id))L8_LOAD_IMP(gOrigAuthRevokeImmediate))(self, sel, reason);
}

static void l8_sb_auth_revokeIfNecessary(id self, SEL sel, id reason) {
    /* Only re-lock when SpringBoard has no active keep-unlocked assertion
     * (e.g. screen sleep/Side Button, NOT pulling down Notification Center). */
    if (l8_sb_active() && l8_sb_auth_should_revoke_now(self)) {
        atomic_store(&gDomesticUnlocked, false);
    }
    ((void (*)(id, SEL, id))L8_LOAD_IMP(gOrigAuthRevokeIfNecessary))(self, sel, reason);
}

static void l8_sb_auth_revokeImmediateIfNecessary(id self, SEL sel, id reason) {
    if (l8_sb_active() && l8_sb_auth_should_revoke_now(self)) {
        atomic_store(&gDomesticUnlocked, false);
    }
    ((void (*)(id, SEL, id))L8_LOAD_IMP(gOrigAuthRevokeImmediateIfNecessary))(self, sel, reason);
}

static double l8_sb_auth_timeUntilUnblocked(id self, SEL sel) {
    if (!l8_sb_active()) {
        return ((double (*)(id, SEL))L8_LOAD_IMP(gOrigAuthTimeUntilUnblocked))(self, sel);
    }
    double untilRef = l8_sb_unblock_reference_time();
    if (untilRef > 0.0) return untilRef;
    return ((double (*)(id, SEL))L8_LOAD_IMP(gOrigAuthTimeUntilUnblocked))(self, sel);
}

/* --- SBFDeviceLockOutController --- */

static BOOL l8_sb_lockout_isTemporarilyBlocked(id self, SEL sel) {
    if (!l8_sb_active()) {
        return ((BOOL (*)(id, SEL))L8_LOAD_IMP(gOrigLockOutTempBlocked))(self, sel);
    }
    return l8_sb_current_backoff(NULL) > 0.0 ? YES : NO;
}

static BOOL l8_sb_lockout_isPermanentlyBlocked(id self, SEL sel) {
    if (!l8_sb_active()) {
        return ((BOOL (*)(id, SEL))L8_LOAD_IMP(gOrigLockOutPermBlocked))(self, sel);
    }
    return NO;
}

static BOOL l8_sb_lockout_isBlocked(id self, SEL sel) {
    if (l8_sb_active() && l8_sb_current_backoff(NULL) > 0.0) {
        return YES;
    }
    return ((BOOL (*)(id, SEL))L8_LOAD_IMP(gOrigLockOutIsBlocked))(self, sel);
}

static BOOL l8_sb_lockout_isLockedOut(id self, SEL sel) {
    if (l8_sb_active() && l8_sb_current_backoff(NULL) > 0.0) {
        return YES;
    }
    return ((BOOL (*)(id, SEL))L8_LOAD_IMP(gOrigLockOutIsLockedOut))(self, sel);
}

static double l8_sb_lockout_timeUntilUnblocked(id self, SEL sel) {
    if (l8_sb_active()) {
        double untilRef = l8_sb_unblock_reference_time();
        if (untilRef > 0.0) return untilRef;
    }
    return ((double (*)(id, SEL))L8_LOAD_IMP(gOrigLockOutTimeUntilUnblocked))(self, sel);
}

/* --- SBBacklightController --- */

static void l8_sb_backlight_fadeOutInt(id self, SEL sel, int source) {
    if (l8_sb_active()) {
        atomic_store(&gDomesticUnlocked, false);
    }
    ((void (*)(id, SEL, int))L8_LOAD_IMP(gOrigBacklightFadeOutInt))(self, sel, source);
}

static void l8_sb_backlight_fadeOutLong(id self, SEL sel, long source) {
    if (l8_sb_active()) {
        atomic_store(&gDomesticUnlocked, false);
    }
    ((void (*)(id, SEL, long))L8_LOAD_IMP(gOrigBacklightFadeOutLong))(self, sel, source);
}

/* Note: Do NOT hook SBLockScreenManager lockUIFromSource:/_setUILocked: to lock
 * gDomesticUnlocked. On iOS 18, Notification Center uses CoverSheet through
 * SBLockScreenManager while the device remains unlocked; genuine locks go
 * through SBBacklightController fade-out, SBFMobileKeyBag lockSkippingGracePeriod*,
 * and SBFUserAuthenticationController authentication revocation. */

/* --- SBUIPasscodeLockViewFactory (dynamic Lock Screen keypad style) --- */

static int l8_sb_passcode_style_from_store(void) {
    uint32_t ptype = L8_PC_TYPE_SIMPLE_6;
    if (l8_passcode_store_get_meta(&ptype, NULL, NULL, NULL) != L8_PC_OK) {
        return -1;
    }
    /* Verified live on 22H390 via SBUICurrentPasscodeStyleForUser():
     * 0 = 4-digit simple, 1 = 6-digit simple, 2 = custom numeric, 3 = alphanumeric. */
    switch (ptype) {
        case L8_PC_TYPE_SIMPLE_4:
            return 0;
        case L8_PC_TYPE_SIMPLE_6:
            return 1;
        case L8_PC_TYPE_CUSTOM_NUMERIC:
            return 2;
        case L8_PC_TYPE_CUSTOM_ALPHANUMERIC:
            return 3;
        default:
            return 1;
    }
}

static id l8_sb_factory_dispatch(id self, SEL sel, BOOL lightStyle, IMP original) {
    if (l8_sb_active()) {
        int style = l8_sb_passcode_style_from_store();
        if (style >= 0) {
            SEL styleSel = lightStyle ? sel_registerName("lightPasscodeLockViewForStyle:")
                                      : sel_registerName("passcodeLockViewForStyle:");
            if ([self respondsToSelector:styleSel]) {
                return ((id (*)(id, SEL, int))objc_msgSend)(self, styleSel, style);
            }
        }
    }
    return ((id (*)(id, SEL))original)(self, sel);
}

static id l8_sb_factory_currentStyle(id self, SEL sel) {
    return l8_sb_factory_dispatch(self, sel, NO, L8_LOAD_IMP(gOrigFactoryCurrentStyle));
}

static id l8_sb_factory_lightCurrentStyle(id self, SEL sel) {
    return l8_sb_factory_dispatch(self, sel, YES, L8_LOAD_IMP(gOrigFactoryLightCurrentStyle));
}

static id l8_sb_factory_installTonightCurrentStyle(id self, SEL sel) {
    return l8_sb_factory_dispatch(self, sel, NO,
                                  L8_LOAD_IMP(gOrigFactoryInstallTonightCurrentStyle));
}

/* --- Installation --- */

void l8_springboard_install_if_ready(void) {
    if (!l8_is_springboard_process()) return;
    l8_sb_register_notify_once();

    static const char *const kBoolGetter[] = {"B@:", "c@:"};
    static const char *const kObjGetter[] = {"@@:"};
    static const char *const kObjErrBool[] = {"B@:@^@", "c@:@^@"};
    static const char *const kInt64Getter[] = {"q@:", "Q@:"};
    static const char *const kInt32Getter[] = {"i@:", "I@:"};
    static const char *const kVoidObj[] = {"v@:@"};
    static const char *const kVoidBool[] = {"v@:B", "v@:c"};
    static const char *const kVoidBoolBool[] = {"v@:BB", "v@:cc"};

    Class mkb = objc_lookUpClass("SBFMobileKeyBag");
    if (mkb != Nil) {
        static dispatch_once_t once;
        dispatch_once(&once, ^{
            (void)l8_swap_any(class_getInstanceMethod(mkb, sel_registerName("unlockWithOptions:error:")),
                              "SBFMobileKeyBag unlockWithOptions:error:", 4, kObjErrBool, 2,
                              (IMP)l8_sb_mkb_unlockWithOptions, &gOrigMKBUnlockWithOptions);
            (void)l8_swap_any(class_getInstanceMethod(mkb, sel_registerName("unlockWithPasscode:error:")),
                              "SBFMobileKeyBag unlockWithPasscode:error:", 4, kObjErrBool, 2,
                              (IMP)l8_sb_mkb_unlockWithPasscode, &gOrigMKBUnlockWithPasscode);
            (void)l8_swap_any(class_getInstanceMethod(mkb, sel_registerName("verifyWithOptions:error:")),
                              "SBFMobileKeyBag verifyWithOptions:error:", 4, kObjErrBool, 2,
                              (IMP)l8_sb_mkb_verifyWithOptions, &gOrigMKBVerifyWithOptions);
            (void)l8_swap_any(class_getInstanceMethod(mkb, sel_registerName("hasPasscodeSet")),
                              "SBFMobileKeyBag hasPasscodeSet", 2, kBoolGetter, 2,
                              (IMP)l8_sb_mkb_hasPasscodeSet, &gOrigMKBHasPasscodeSet);
            (void)l8_swap_any(class_getInstanceMethod(mkb, sel_registerName("lockSkippingGracePeriod:")),
                              "SBFMobileKeyBag lockSkippingGracePeriod:", 3, kVoidBool, 2,
                              (IMP)l8_sb_mkb_lockSkipping, &gOrigMKBLockSkipping);
            (void)l8_swap_any(
                class_getInstanceMethod(mkb, sel_registerName("lockSkippingGracePeriod:endingContinuityUnlock:")),
                "SBFMobileKeyBag lockSkippingGracePeriod:endingContinuityUnlock:",
                4, kVoidBoolBool, 2, (IMP)l8_sb_mkb_lockSkippingContinuity,
                &gOrigMKBLockSkippingContinuity);
        });
    }

    Class state = objc_lookUpClass("SBFMobileKeyBagState");
    if (state != Nil) {
        static dispatch_once_t once;
        dispatch_once(&once, ^{
            Method lockM = class_getInstanceMethod(state, sel_registerName("lockState"));
            if (!l8_swap_any(lockM, "SBFMobileKeyBagState lockState", 2, kInt64Getter, 2,
                             (IMP)l8_sb_state_lockState64, &gOrigStateLockState64)) {
                (void)l8_swap_any(lockM, "SBFMobileKeyBagState lockState", 2, kInt32Getter, 2,
                                  (IMP)l8_sb_state_lockState32, &gOrigStateLockState32);
            }
            (void)l8_swap_any(class_getInstanceMethod(state, sel_registerName("isEffectivelyLocked")),
                              "SBFMobileKeyBagState isEffectivelyLocked", 2, kBoolGetter, 2,
                              (IMP)l8_sb_state_isEffectivelyLocked, &gOrigStateEffectivelyLocked);
            Method backOffM = class_getInstanceMethod(state, sel_registerName("backOffTime"));
            if (!l8_swap_exact(backOffM, "SBFMobileKeyBagState backOffTime", 2, "d@:",
                               (IMP)l8_sb_state_backOffDouble, &gOrigStateBackOffDouble)) {
                (void)l8_swap_any(backOffM, "SBFMobileKeyBagState backOffTime", 2, kInt64Getter, 2,
                                  (IMP)l8_sb_state_backOffInt, &gOrigStateBackOffInt);
            }
            Method failM = class_getInstanceMethod(state, sel_registerName("failedAttemptCount"));
            if (!l8_swap_any(failM, "SBFMobileKeyBagState failedAttemptCount", 2, kInt64Getter, 2,
                             (IMP)l8_sb_state_failedCount64, &gOrigStateFailedCount64)) {
                (void)l8_swap_any(failM, "SBFMobileKeyBagState failedAttemptCount", 2, kInt32Getter, 2,
                                  (IMP)l8_sb_state_failedCount32, &gOrigStateFailedCount32);
            }
            /* iOS 18.7.12 (22H390) uses `permanentlyBlocked`; keep `isPermanentlyBlocked` fallback. */
            (void)l8_swap_any(class_getInstanceMethod(state, sel_registerName("permanentlyBlocked")),
                              "SBFMobileKeyBagState permanentlyBlocked", 2, kBoolGetter, 2,
                              (IMP)l8_sb_state_permanentlyBlocked, &gOrigStatePermanentlyBlocked);
            (void)l8_swap_any(class_getInstanceMethod(state, sel_registerName("isPermanentlyBlocked")),
                              "SBFMobileKeyBagState isPermanentlyBlocked", 2, kBoolGetter, 2,
                              (IMP)l8_sb_state_isPermanentlyBlocked, &gOrigStateIsPermanentlyBlocked);
            (void)l8_swap_any(class_getInstanceMethod(state, sel_registerName("shouldWipe")),
                              "SBFMobileKeyBagState shouldWipe", 2, kBoolGetter, 2,
                              (IMP)l8_sb_state_shouldWipe, &gOrigStateShouldWipe);
        });
    }

    Class auth = objc_lookUpClass("SBFUserAuthenticationController");
    if (auth != Nil) {
        static dispatch_once_t once;
        dispatch_once(&once, ^{
            (void)l8_swap_any(class_getInstanceMethod(auth, sel_registerName("isAuthenticated")),
                              "SBFUserAuthenticationController isAuthenticated", 2, kBoolGetter, 2,
                              (IMP)l8_sb_auth_isAuthenticated, &gOrigAuthIsAuthenticated);
            (void)l8_swap_any(class_getInstanceMethod(auth, sel_registerName("isAuthenticatedCached")),
                              "SBFUserAuthenticationController isAuthenticatedCached", 2, kBoolGetter, 2,
                              (IMP)l8_sb_auth_isAuthenticatedCached, &gOrigAuthIsAuthenticatedCached);
            (void)l8_swap_any(class_getInstanceMethod(auth, sel_registerName("_isUserAuthenticated")),
                              "SBFUserAuthenticationController _isUserAuthenticated", 2, kBoolGetter, 2,
                              (IMP)l8_sb_auth_isUserAuthenticated, &gOrigAuthIsUserAuthenticated);
            (void)l8_swap_any(class_getInstanceMethod(auth, sel_registerName("hasPasscodeSet")),
                              "SBFUserAuthenticationController hasPasscodeSet", 2, kBoolGetter, 2,
                              (IMP)l8_sb_auth_hasPasscodeSet, &gOrigAuthHasPasscodeSet);
            (void)l8_swap_any(class_getInstanceMethod(auth, sel_registerName("_performNilPasscodeCheck")),
                              "SBFUserAuthenticationController _performNilPasscodeCheck", 2, kBoolGetter, 2,
                              (IMP)l8_sb_auth_performNilPasscodeCheck, &gOrigAuthPerformNilPasscodeCheck);
            (void)l8_swap_any(class_getInstanceMethod(auth, sel_registerName("revokeAuthenticationImmediatelyForPublicReason:")),
                              "SBFUserAuthenticationController revokeAuthenticationImmediatelyForPublicReason:",
                              3, kVoidObj, 1, (IMP)l8_sb_auth_revokeImmediate, &gOrigAuthRevokeImmediate);
            (void)l8_swap_any(class_getInstanceMethod(auth, sel_registerName("revokeAuthenticationIfNecessaryForPublicReason:")),
                              "SBFUserAuthenticationController revokeAuthenticationIfNecessaryForPublicReason:",
                              3, kVoidObj, 1, (IMP)l8_sb_auth_revokeIfNecessary, &gOrigAuthRevokeIfNecessary);
            (void)l8_swap_any(
                class_getInstanceMethod(auth, sel_registerName("revokeAuthenticationImmediatelyIfNecessaryForPublicReason:")),
                "SBFUserAuthenticationController revokeAuthenticationImmediatelyIfNecessaryForPublicReason:",
                3, kVoidObj, 1, (IMP)l8_sb_auth_revokeImmediateIfNecessary, &gOrigAuthRevokeImmediateIfNecessary);
            (void)l8_swap_exact(
                class_getInstanceMethod(auth, sel_registerName("_timeUntilUnblockedSinceReferenceDate")),
                "SBFUserAuthenticationController _timeUntilUnblockedSinceReferenceDate",
                2, "d@:", (IMP)l8_sb_auth_timeUntilUnblocked, &gOrigAuthTimeUntilUnblocked);
        });
    }

    Class lockOut = objc_lookUpClass("SBFDeviceLockOutController");
    if (lockOut != Nil) {
        static dispatch_once_t once;
        dispatch_once(&once, ^{
            (void)l8_swap_any(class_getInstanceMethod(lockOut, sel_registerName("isTemporarilyBlocked")),
                              "SBFDeviceLockOutController isTemporarilyBlocked", 2, kBoolGetter, 2,
                              (IMP)l8_sb_lockout_isTemporarilyBlocked, &gOrigLockOutTempBlocked);
            (void)l8_swap_any(class_getInstanceMethod(lockOut, sel_registerName("isPermanentlyBlocked")),
                              "SBFDeviceLockOutController isPermanentlyBlocked", 2, kBoolGetter, 2,
                              (IMP)l8_sb_lockout_isPermanentlyBlocked, &gOrigLockOutPermBlocked);
            (void)l8_swap_any(class_getInstanceMethod(lockOut, sel_registerName("isBlocked")),
                              "SBFDeviceLockOutController isBlocked", 2, kBoolGetter, 2,
                              (IMP)l8_sb_lockout_isBlocked, &gOrigLockOutIsBlocked);
            (void)l8_swap_any(class_getInstanceMethod(lockOut, sel_registerName("isLockedOut")),
                              "SBFDeviceLockOutController isLockedOut", 2, kBoolGetter, 2,
                              (IMP)l8_sb_lockout_isLockedOut, &gOrigLockOutIsLockedOut);
            (void)l8_swap_exact(
                class_getInstanceMethod(lockOut, sel_registerName("timeIntervalUntilUnblockedSinceReferenceDate")),
                "SBFDeviceLockOutController timeIntervalUntilUnblockedSinceReferenceDate",
                2, "d@:", (IMP)l8_sb_lockout_timeUntilUnblocked, &gOrigLockOutTimeUntilUnblocked);
        });
    }

    Class backlight = objc_lookUpClass("SBBacklightController");
    if (backlight != Nil) {
        static dispatch_once_t once;
        dispatch_once(&once, ^{
            Method m = class_getInstanceMethod(
                backlight, sel_registerName("_startFadeOutAnimationFromLockSource:"));
            static const char *const kLongSrc[] = {"v@:q", "v@:Q"};
            static const char *const kIntSrc[] = {"v@:i", "v@:I"};
            if (!l8_swap_any(m, "SBBacklightController _startFadeOutAnimationFromLockSource:",
                             3, kIntSrc, 2, (IMP)l8_sb_backlight_fadeOutInt, &gOrigBacklightFadeOutInt)) {
                (void)l8_swap_any(m, "SBBacklightController _startFadeOutAnimationFromLockSource:",
                                  3, kLongSrc, 2, (IMP)l8_sb_backlight_fadeOutLong, &gOrigBacklightFadeOutLong);
            }
        });
    }

    Class lockFactory = objc_lookUpClass("SBUIPasscodeLockViewFactory");
    if (lockFactory != Nil) {
        static dispatch_once_t once;
        dispatch_once(&once, ^{
            (void)l8_swap_any(
                class_getClassMethod(lockFactory, sel_registerName("passcodeLockViewForUsersCurrentStyle")),
                "+SBUIPasscodeLockViewFactory passcodeLockViewForUsersCurrentStyle",
                2, kObjGetter, 1, (IMP)l8_sb_factory_currentStyle, &gOrigFactoryCurrentStyle);
            (void)l8_swap_any(
                class_getClassMethod(lockFactory, sel_registerName("lightPasscodeLockViewForUsersCurrentStyle")),
                "+SBUIPasscodeLockViewFactory lightPasscodeLockViewForUsersCurrentStyle",
                2, kObjGetter, 1, (IMP)l8_sb_factory_lightCurrentStyle, &gOrigFactoryLightCurrentStyle);
            (void)l8_swap_any(
                class_getClassMethod(lockFactory, sel_registerName("installTonightPasscodeLockViewForUsersCurrentStyle")),
                "+SBUIPasscodeLockViewFactory installTonightPasscodeLockViewForUsersCurrentStyle",
                2, kObjGetter, 1, (IMP)l8_sb_factory_installTonightCurrentStyle,
                &gOrigFactoryInstallTonightCurrentStyle);
        });
    }

    if (mkb != Nil && state != Nil && auth != Nil) {
        atomic_store(&gSpringBoardInstalled, true);
    }
}
