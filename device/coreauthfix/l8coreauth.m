/*
 * l8coreauth.dylib - tolerate the empty SEP ratchet state on Liter8 boots.
 *
 * coreauthd can receive an empty or truncated NSData from ACM/SEP (observed
 * on both SEP-less iOS 27 and --with-sep iOS 18.7.12 22H390 boots).
 * LocalAuthenticationCore's LACDTORatchetSEPStateParser copies the 75-byte
 * status structure at offset 0x100 without checking NSData.length, crashing at
 * NULL + 0x120 inside _statusFromRatchetState: (reached via
 * ratchetStateFromState:, watchdogPackFromState:, and
 * gracePeriodStateFromState:).  Keep the framework's normal parser and object
 * construction intact: only malformed short or nil inputs are zero-padded to
 * the 331-byte (0x14b) layout that the parser expects.  Valid SEP state
 * (>= 0x14b bytes) passes through untouched byte-for-byte.
 *
 * The dylib is weak-loaded only by coreauthd.  The process-name check is a
 * second guard against accidental reuse from another executable.
 */

#import <Foundation/Foundation.h>
#import <objc/runtime.h>

#include <dispatch/dispatch.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

enum { kRatchetStateBytes = 0x14b };

typedef id (*RatchetStateParserIMP)(id, SEL, NSData *);

static RatchetStateParserIMP gOriginalRatchetStateFromState;
static RatchetStateParserIMP gOriginalWatchdogPackFromState;
static RatchetStateParserIMP gOriginalGracePeriodStateFromState;
static RatchetStateParserIMP gOriginalTimerConfigurationFromState;

#ifdef LITER8_COREAUTH_TEST
static const char *l8coreauth_test_progname = NULL;
#endif

static bool l8_is_coreauthd(void)
{
#ifdef LITER8_COREAUTH_TEST
    return l8coreauth_test_progname != NULL &&
           strcmp(l8coreauth_test_progname, "coreauthd") == 0;
#else
    const char *program = getprogname();
    return program != NULL && strcmp(program, "coreauthd") == 0;
#endif
}

static NSData *l8_padRatchetState(NSData *state)
{
    if (state != nil && ![state isKindOfClass:[NSData class]]) {
        return state;
    }
    NSUInteger length = state.length;
    if (length >= kRatchetStateBytes) {
        return state;
    }

    NSMutableData *padded = [NSMutableData dataWithLength:kRatchetStateBytes];
    if (padded == nil) {
        return state;
    }
    if (length != 0) {
        const void *bytes = state.bytes;
        if (bytes != NULL) {
            memcpy(padded.mutableBytes, bytes, length);
        }
    }
    syslog(LOG_NOTICE,
           "l8coreauth: padded short SEP ratchet state (%lu -> %u bytes)",
           (unsigned long)length, kRatchetStateBytes);
    return padded;
}

static id l8_ratchetStateFromState(id self, SEL command, NSData *state)
{
    RatchetStateParserIMP orig =
        __atomic_load_n(&gOriginalRatchetStateFromState, __ATOMIC_ACQUIRE);
    return orig != NULL ? orig(self, command, l8_padRatchetState(state)) : nil;
}

static id l8_watchdogPackFromState(id self, SEL command, NSData *state)
{
    RatchetStateParserIMP orig =
        __atomic_load_n(&gOriginalWatchdogPackFromState, __ATOMIC_ACQUIRE);
    return orig != NULL ? orig(self, command, l8_padRatchetState(state)) : nil;
}

static id l8_gracePeriodStateFromState(id self, SEL command, NSData *state)
{
    RatchetStateParserIMP orig =
        __atomic_load_n(&gOriginalGracePeriodStateFromState, __ATOMIC_ACQUIRE);
    return orig != NULL ? orig(self, command, l8_padRatchetState(state)) : nil;
}

static id l8_timerConfigurationFromState(id self, SEL command, NSData *state)
{
    RatchetStateParserIMP orig =
        __atomic_load_n(&gOriginalTimerConfigurationFromState, __ATOMIC_ACQUIRE);
    return orig != NULL ? orig(self, command, l8_padRatchetState(state)) : nil;
}

static bool l8_ratchet_method_signature_ok(Method method)
{
    if (method == NULL || method_getNumberOfArguments(method) != 3) {
        return false;
    }
    char returnType[32] = {0};
    char argType[32] = {0};
    method_getReturnType(method, returnType, sizeof(returnType));
    method_getArgumentType(method, 2, argType, sizeof(argType));
    return returnType[0] == '@' && returnType[1] != '?' &&
           argType[0] == '@' && argType[1] != '?';
}

static bool l8_install_parser_method(Class parser,
                                     const char *selectorName,
                                     IMP replacement,
                                     RatchetStateParserIMP *originalOut)
{
    if (parser == Nil || selectorName == NULL ||
        replacement == NULL || originalOut == NULL) {
        return false;
    }

    SEL selector = sel_registerName(selectorName);
    Method method = class_getInstanceMethod(parser, selector);
    if (method == NULL) {
        syslog(LOG_ERR,
               "l8coreauth: %s method is unavailable", selectorName);
        return false;
    }
    if (!l8_ratchet_method_signature_ok(method)) {
        syslog(LOG_ERR,
               "l8coreauth: unexpected signature on %s; leaving untouched",
               selectorName);
        return false;
    }

    IMP current = method_getImplementation(method);
    if (current == NULL) {
        syslog(LOG_ERR,
               "l8coreauth: %s has NULL implementation; leaving untouched",
               selectorName);
        return false;
    }
    if (current == replacement) {
        return true;
    }

    /* Publish the original before swapping so concurrent callers never see NULL. */
    __atomic_store_n(originalOut, (RatchetStateParserIMP)current,
                     __ATOMIC_RELEASE);
    IMP previous = method_setImplementation(method, replacement);
    if (previous == NULL) {
        __atomic_store_n(originalOut, NULL, __ATOMIC_RELEASE);
        syslog(LOG_ERR,
               "l8coreauth: could not install %s guard", selectorName);
        return false;
    }
    if (previous != current && previous != replacement) {
        __atomic_store_n(originalOut, (RatchetStateParserIMP)previous,
                         __ATOMIC_RELEASE);
    }
    return true;
}

typedef struct {
    const char *selectorName;
    IMP replacement;
    RatchetStateParserIMP *originalOut;
} RatchetParserHookSpec;

static const RatchetParserHookSpec kRatchetParserHooks[] = {
    {
        "ratchetStateFromState:",
        (IMP)l8_ratchetStateFromState,
        &gOriginalRatchetStateFromState,
    },
    {
        "watchdogPackFromState:",
        (IMP)l8_watchdogPackFromState,
        &gOriginalWatchdogPackFromState,
    },
    {
        "gracePeriodStateFromState:",
        (IMP)l8_gracePeriodStateFromState,
        &gOriginalGracePeriodStateFromState,
    },
    {
        "timerConfigurationFromState:",
        (IMP)l8_timerConfigurationFromState,
        &gOriginalTimerConfigurationFromState,
    },
};

static void install_ratchet_state_guard_once(void)
{
    Class parser = objc_lookUpClass("LACDTORatchetSEPStateParser");
    if (parser == Nil) {
        syslog(LOG_ERR,
               "l8coreauth: LACDTORatchetSEPStateParser class is unavailable");
        return;
    }

    size_t hookCount =
        sizeof(kRatchetParserHooks) / sizeof(kRatchetParserHooks[0]);
    size_t installed = 0;
    for (size_t i = 0; i < hookCount; i++) {
        if (l8_install_parser_method(parser,
                                     kRatchetParserHooks[i].selectorName,
                                     kRatchetParserHooks[i].replacement,
                                     kRatchetParserHooks[i].originalOut)) {
            installed++;
        }
    }

    if (installed > 0) {
        syslog(LOG_NOTICE,
               "l8coreauth: installed SEP ratchet-state length guard (%zu/%zu selectors)",
               installed, hookCount);
    }
}

#ifndef LITER8_COREAUTH_TEST
__attribute__((constructor))
#endif
static void install_ratchet_state_guard(void)
{
    if (!l8_is_coreauthd()) {
        return;
    }
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        install_ratchet_state_guard_once();
    });
}

#ifdef LITER8_COREAUTH_TEST
#import <objc/message.h>
#include <pthread.h>
#include <stdio.h>

static int g_test_failures = 0;

static void check(const char *label, bool cond)
{
    printf("%-68s %s\n", label, cond ? "ok" : "FAIL");
    if (!cond) {
        g_test_failures++;
    }
}

typedef struct {
    int calls;
    const void *lastPtr;
    bool sawNil;
    bool sawNSData;
    NSUInteger lastLen;
    uint8_t lastBytes[512];
} StubCapture;

static StubCapture g_cap_ratchet;
static StubCapture g_cap_watchdog;
static StubCapture g_cap_grace;
static StubCapture g_cap_timer;

static void reset_capture(StubCapture *cap)
{
    memset(cap, 0, sizeof(*cap));
}

static id record_capture(StubCapture *cap, NSData *state, NSString *tag)
{
    cap->calls++;
    cap->lastPtr = (__bridge const void *)state;
    cap->sawNil = (state == nil);
    if (state != nil && [state isKindOfClass:[NSData class]]) {
        cap->sawNSData = true;
        cap->lastLen = state.length;
        size_t copyLen = cap->lastLen < sizeof(cap->lastBytes)
                             ? (size_t)cap->lastLen
                             : sizeof(cap->lastBytes);
        if (copyLen > 0 && state.bytes != NULL) {
            memcpy(cap->lastBytes, state.bytes, copyLen);
        }
    } else {
        cap->sawNSData = false;
        cap->lastLen = 0;
    }
    return tag;
}

static id stub_orig_ratchet(id self, SEL _cmd, NSData *state)
{
    (void)self;
    (void)_cmd;
    return record_capture(&g_cap_ratchet, state, @"ratchet-ok");
}

static id stub_orig_watchdog(id self, SEL _cmd, NSData *state)
{
    (void)self;
    (void)_cmd;
    return record_capture(&g_cap_watchdog, state, @"watchdog-ok");
}

static id stub_orig_grace(id self, SEL _cmd, NSData *state)
{
    (void)self;
    (void)_cmd;
    return record_capture(&g_cap_grace, state, @"grace-ok");
}

static id stub_orig_timer(id self, SEL _cmd, NSData *state)
{
    (void)self;
    (void)_cmd;
    return record_capture(&g_cap_timer, state, @"timer-ok");
}

static bool all_zero(const uint8_t *buf, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != 0) {
            return false;
        }
    }
    return true;
}

static int g_concurrent_go = 0;

static void *concurrent_install_worker(void *arg)
{
    (void)arg;
    while (__atomic_load_n(&g_concurrent_go, __ATOMIC_ACQUIRE) == 0) {
    }
    install_ratchet_state_guard();
    return NULL;
}

static id bad_arity2(id self, SEL _cmd)
{
    (void)self; (void)_cmd;
    return @"arity2";
}

static id bad_arity4(id self, SEL _cmd, id a, id b)
{
    (void)self; (void)_cmd; (void)a; (void)b;
    return @"arity4";
}

static void bad_void_ret(id self, SEL _cmd, NSData *state)
{
    (void)self; (void)_cmd; (void)state;
}

static BOOL bad_bool_ret(id self, SEL _cmd, NSData *state)
{
    (void)self; (void)_cmd; (void)state;
    return YES;
}

static int bad_int_ret(id self, SEL _cmd, NSData *state)
{
    (void)self; (void)_cmd; (void)state;
    return 42;
}

static id bad_int_arg(id self, SEL _cmd, int val)
{
    (void)self; (void)_cmd; (void)val;
    return @"int-arg";
}

static id bad_ulong_arg(id self, SEL _cmd, NSUInteger val)
{
    (void)self; (void)_cmd; (void)val;
    return @"ulong-arg";
}

static id bad_ptr_arg(id self, SEL _cmd, void *val)
{
    (void)self; (void)_cmd; (void)val;
    return @"ptr-arg";
}

static Class make_bad_sig_class(const char *className, const char *selName,
                                IMP imp, const char *encoding)
{
    Class cls = objc_allocateClassPair([NSObject class], className, 0);
    if (cls == Nil) {
        return Nil;
    }
    if (!class_addMethod(cls, sel_registerName(selName), imp, encoding)) {
        objc_disposeClassPair(cls);
        return Nil;
    }
    objc_registerClassPair(cls);
    return cls;
}

static void verify_selector_inputs(id instance,
                                   const char *selName,
                                   StubCapture *cap,
                                   NSString *expectedTag,
                                   NSData *emptyData,
                                   NSData *short16Data,
                                   NSData *exact331Data,
                                   NSData *long400Data)
{
    SEL sel = sel_registerName(selName);
    id (*callSel)(id, SEL, NSData *) =
        (id (*)(id, SEL, NSData *))objc_msgSend;
    char label[128];

    @autoreleasepool {
        reset_capture(cap);
        id res = callSel(instance, sel, nil);
        snprintf(label, sizeof(label), "%s nil -> padded to 0x14b zero bytes", selName);
        check(label,
              cap->calls == 1 &&
              [res isEqual:expectedTag] &&
              !cap->sawNil && cap->sawNSData &&
              cap->lastLen == kRatchetStateBytes &&
              all_zero(cap->lastBytes, kRatchetStateBytes));
    }

    @autoreleasepool {
        reset_capture(cap);
        id res = callSel(instance, sel, emptyData);
        snprintf(label, sizeof(label), "%s 0-byte -> padded to 0x14b zero bytes", selName);
        check(label,
              cap->calls == 1 &&
              [res isEqual:expectedTag] &&
              cap->lastPtr != (__bridge const void *)emptyData &&
              cap->sawNSData &&
              cap->lastLen == kRatchetStateBytes &&
              all_zero(cap->lastBytes, kRatchetStateBytes));
    }

    @autoreleasepool {
        reset_capture(cap);
        id res = callSel(instance, sel, short16Data);
        bool prefixMatches =
            cap->lastLen == kRatchetStateBytes &&
            memcmp(cap->lastBytes, short16Data.bytes, 16) == 0 &&
            all_zero(cap->lastBytes + 16, kRatchetStateBytes - 16);
        snprintf(label, sizeof(label), "%s 16-byte -> prefix kept + zero-padded to 0x14b", selName);
        check(label,
              cap->calls == 1 &&
              [res isEqual:expectedTag] &&
              cap->lastPtr != (__bridge const void *)short16Data &&
              cap->sawNSData &&
              prefixMatches);
    }

    @autoreleasepool {
        reset_capture(cap);
        id res = callSel(instance, sel, exact331Data);
        bool exactMatch =
            cap->lastLen == kRatchetStateBytes &&
            memcmp(cap->lastBytes, exact331Data.bytes, kRatchetStateBytes) == 0;
        snprintf(label, sizeof(label), "%s 331-byte (0x14b) -> untouched pass-through", selName);
        check(label,
              cap->calls == 1 &&
              [res isEqual:expectedTag] &&
              cap->lastPtr == (__bridge const void *)exact331Data &&
              cap->sawNSData &&
              exactMatch);
    }

    @autoreleasepool {
        reset_capture(cap);
        id res = callSel(instance, sel, long400Data);
        bool prefixAndLenMatch =
            cap->lastLen == 400 &&
            memcmp(cap->lastBytes, long400Data.bytes, 400) == 0;
        snprintf(label, sizeof(label), "%s 400-byte -> untouched pass-through", selName);
        check(label,
              cap->calls == 1 &&
              [res isEqual:expectedTag] &&
              cap->lastPtr == (__bridge const void *)long400Data &&
              cap->sawNSData &&
              prefixAndLenMatch);
    }
}

int main(void)
{
    @autoreleasepool {
        Class parser = objc_allocateClassPair([NSObject class],
                                              "LACDTORatchetSEPStateParser", 0);
        if (parser == Nil) {
            fprintf(stderr, "FAIL: could not allocate synthetic parser class\n");
            return 1;
        }
        bool added =
            class_addMethod(parser, sel_registerName("ratchetStateFromState:"),
                            (IMP)stub_orig_ratchet, "@@:@") &&
            class_addMethod(parser, sel_registerName("watchdogPackFromState:"),
                            (IMP)stub_orig_watchdog, "@@:@") &&
            class_addMethod(parser, sel_registerName("gracePeriodStateFromState:"),
                            (IMP)stub_orig_grace, "@@:@") &&
            class_addMethod(parser, sel_registerName("timerConfigurationFromState:"),
                            (IMP)stub_orig_timer, "@@:@");
        if (!added) {
            fprintf(stderr, "FAIL: could not register parser methods\n");
            return 1;
        }
        objc_registerClassPair(parser);

        Method mRatchet = class_getInstanceMethod(
            parser, sel_registerName("ratchetStateFromState:"));
        Method mWatchdog = class_getInstanceMethod(
            parser, sel_registerName("watchdogPackFromState:"));
        Method mGrace = class_getInstanceMethod(
            parser, sel_registerName("gracePeriodStateFromState:"));
        Method mTimer = class_getInstanceMethod(
            parser, sel_registerName("timerConfigurationFromState:"));

        /* 1. Process guard: non-coreauthd callers stay untouched and do not burn dispatch_once. */
        l8coreauth_test_progname = NULL;
        install_ratchet_state_guard();
        check("NULL progname leaves all 4 selectors untouched",
              method_getImplementation(mRatchet) == (IMP)stub_orig_ratchet &&
              method_getImplementation(mWatchdog) == (IMP)stub_orig_watchdog &&
              method_getImplementation(mGrace) == (IMP)stub_orig_grace &&
              method_getImplementation(mTimer) == (IMP)stub_orig_timer &&
              gOriginalRatchetStateFromState == NULL &&
              gOriginalWatchdogPackFromState == NULL &&
              gOriginalGracePeriodStateFromState == NULL &&
              gOriginalTimerConfigurationFromState == NULL);

        l8coreauth_test_progname = "SpringBoard";
        install_ratchet_state_guard();
        check("non-target progname (SpringBoard) leaves all 4 selectors untouched",
              method_getImplementation(mRatchet) == (IMP)stub_orig_ratchet &&
              method_getImplementation(mWatchdog) == (IMP)stub_orig_watchdog &&
              method_getImplementation(mGrace) == (IMP)stub_orig_grace &&
              method_getImplementation(mTimer) == (IMP)stub_orig_timer &&
              gOriginalRatchetStateFromState == NULL &&
              gOriginalWatchdogPackFromState == NULL &&
              gOriginalGracePeriodStateFromState == NULL &&
              gOriginalTimerConfigurationFromState == NULL);

        /* 2. Concurrent dispatch_once install for coreauthd + idempotent double-install. */
        l8coreauth_test_progname = "coreauthd";
        pthread_t threads[8];
        for (size_t i = 0; i < 8; i++) {
            if (pthread_create(&threads[i], NULL, concurrent_install_worker, NULL) != 0) {
                fprintf(stderr, "FAIL: pthread_create failed\n");
                return 1;
            }
        }
        __atomic_store_n(&g_concurrent_go, 1, __ATOMIC_RELEASE);
        for (size_t i = 0; i < 8; i++) {
            pthread_join(threads[i], NULL);
        }

        check("concurrent coreauthd install hooks all 4 selectors once",
              method_getImplementation(mRatchet) == (IMP)l8_ratchetStateFromState &&
              method_getImplementation(mWatchdog) == (IMP)l8_watchdogPackFromState &&
              method_getImplementation(mGrace) == (IMP)l8_gracePeriodStateFromState &&
              method_getImplementation(mTimer) == (IMP)l8_timerConfigurationFromState &&
              gOriginalRatchetStateFromState == stub_orig_ratchet &&
              gOriginalWatchdogPackFromState == stub_orig_watchdog &&
              gOriginalGracePeriodStateFromState == stub_orig_grace &&
              gOriginalTimerConfigurationFromState == stub_orig_timer);

        /* Second guard call (dispatch_once) and direct helper re-install must stay idempotent. */
        install_ratchet_state_guard();
        bool innerIdemp =
            l8_install_parser_method(parser, "ratchetStateFromState:",
                                     (IMP)l8_ratchetStateFromState,
                                     &gOriginalRatchetStateFromState) &&
            l8_install_parser_method(parser, "watchdogPackFromState:",
                                     (IMP)l8_watchdogPackFromState,
                                     &gOriginalWatchdogPackFromState) &&
            l8_install_parser_method(parser, "gracePeriodStateFromState:",
                                     (IMP)l8_gracePeriodStateFromState,
                                     &gOriginalGracePeriodStateFromState) &&
            l8_install_parser_method(parser, "timerConfigurationFromState:",
                                     (IMP)l8_timerConfigurationFromState,
                                     &gOriginalTimerConfigurationFromState);
        check("double-install preserves true originals without recursion",
              innerIdemp &&
              gOriginalRatchetStateFromState == stub_orig_ratchet &&
              gOriginalWatchdogPackFromState == stub_orig_watchdog &&
              gOriginalGracePeriodStateFromState == stub_orig_grace &&
              gOriginalTimerConfigurationFromState == stub_orig_timer &&
              method_getImplementation(mRatchet) == (IMP)l8_ratchetStateFromState &&
              method_getImplementation(mWatchdog) == (IMP)l8_watchdogPackFromState &&
              method_getImplementation(mGrace) == (IMP)l8_gracePeriodStateFromState &&
              method_getImplementation(mTimer) == (IMP)l8_timerConfigurationFromState);

        /* 3. Verify nil, 0-byte, 16-byte, 331-byte, and 400-byte across all 3 selectors. */
        id instance = ((id (*)(id, SEL))objc_msgSend)(
            (id)parser, sel_registerName("new"));
        uint8_t buf16[16];
        for (size_t i = 0; i < sizeof(buf16); i++) {
            buf16[i] = (uint8_t)(0x10 + i);
        }
        uint8_t buf331[kRatchetStateBytes];
        for (size_t i = 0; i < sizeof(buf331); i++) {
            buf331[i] = (uint8_t)((i * 13 + 7) & 0xff);
        }
        uint8_t buf400[400];
        for (size_t i = 0; i < sizeof(buf400); i++) {
            buf400[i] = (uint8_t)((i * 29 + 3) & 0xff);
        }

        NSData *emptyData = [NSData data];
        NSData *short16Data = [NSData dataWithBytes:buf16 length:sizeof(buf16)];
        NSData *exact331Data = [NSData dataWithBytes:buf331 length:sizeof(buf331)];
        NSData *long400Data = [NSData dataWithBytes:buf400 length:sizeof(buf400)];

        verify_selector_inputs(instance, "ratchetStateFromState:", &g_cap_ratchet,
                               @"ratchet-ok", emptyData, short16Data,
                               exact331Data, long400Data);
        verify_selector_inputs(instance, "watchdogPackFromState:", &g_cap_watchdog,
                               @"watchdog-ok", emptyData, short16Data,
                               exact331Data, long400Data);
        verify_selector_inputs(instance, "gracePeriodStateFromState:", &g_cap_grace,
                               @"grace-ok", emptyData, short16Data,
                               exact331Data, long400Data);
        verify_selector_inputs(instance, "timerConfigurationFromState:", &g_cap_timer,
                               @"timer-ok", emptyData, short16Data,
                               exact331Data, long400Data);

        /* Non-NSData input passes through safely without crashing. */
        NSData *nonData = (NSData *)@"not-nsdata";
        reset_capture(&g_cap_grace);
        id nonDataRes = ((id (*)(id, SEL, NSData *))objc_msgSend)(
            instance, sel_registerName("gracePeriodStateFromState:"), nonData);
        check("non-NSData object passes through untouched",
              g_cap_grace.calls == 1 &&
              [nonDataRes isEqual:@"grace-ok"] &&
              g_cap_grace.lastPtr == (__bridge const void *)nonData);

        [instance release];

        /* 4. Signature validation must fail closed on wrong arity or non-object types. */
        struct {
            const char *label;
            const char *className;
            const char *selName;
            IMP origImp;
            const char *encoding;
        } badCases[] = {
            {"rejects arity 2 (@@:)", "L8BadArity2", "ratchetStateFromState:", (IMP)bad_arity2, "@@:"},
            {"rejects arity 4 (@@:@@)", "L8BadArity4", "ratchetStateFromState:", (IMP)bad_arity4, "@@:@@"},
            {"rejects void return (v@:@)", "L8BadVoidRet", "gracePeriodStateFromState:", (IMP)bad_void_ret, "v@:@"},
            {"rejects BOOL return (B@:@)", "L8BadBoolRet", "gracePeriodStateFromState:", (IMP)bad_bool_ret, "B@:@"},
            {"rejects int return (i@:@)", "L8BadIntRet", "watchdogPackFromState:", (IMP)bad_int_ret, "i@:@"},
            {"rejects int arg2 (@@:i)", "L8BadIntArg", "gracePeriodStateFromState:", (IMP)bad_int_arg, "@@:i"},
            {"rejects NSUInteger arg2 (@@:Q)", "L8BadULongArg", "watchdogPackFromState:", (IMP)bad_ulong_arg, "@@:Q"},
            {"rejects pointer arg2 (@@:^v)", "L8BadPtrArg", "ratchetStateFromState:", (IMP)bad_ptr_arg, "@@:^v"},
        };

        for (size_t i = 0; i < sizeof(badCases) / sizeof(badCases[0]); i++) {
            Class badCls = make_bad_sig_class(badCases[i].className,
                                              badCases[i].selName,
                                              badCases[i].origImp,
                                              badCases[i].encoding);
            RatchetStateParserIMP saved = NULL;
            Method badMethod = badCls != Nil
                ? class_getInstanceMethod(badCls, sel_registerName(badCases[i].selName))
                : NULL;
            bool ok = l8_install_parser_method(badCls, badCases[i].selName,
                                               (IMP)l8_gracePeriodStateFromState,
                                               &saved);
            check(badCases[i].label,
                  badCls != Nil && badMethod != NULL && !ok &&
                  saved == NULL &&
                  method_getImplementation(badMethod) == badCases[i].origImp);
        }

        RatchetStateParserIMP missingSaved = NULL;
        check("rejects missing selector cleanly",
              !l8_install_parser_method(parser, "nonExistentStateFromState:",
                                         (IMP)l8_gracePeriodStateFromState,
                                         &missingSaved) &&
              missingSaved == NULL);
    }

    if (g_test_failures != 0) {
        fprintf(stderr, "FAIL: %d l8coreauth host test(s) failed\n", g_test_failures);
        return 1;
    }
    printf("PASS: all l8coreauth host tests passed\n");
    return 0;
}
#endif
