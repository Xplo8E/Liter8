/*
 * Host self-test suite for device/measurefix/l8measure.m.
 * Compiled with -DLITER8_MEASURE_TEST -fno-objc-arc -Wall -Wextra -Werror.
 */

#import <Foundation/Foundation.h>
#import <objc/runtime.h>

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define L8_MEASURE_UNDERSTANDING_CLASS "L8TestSceneUnderstanding"
#define L8_MEASURE_NETWORK_CLASS       "L8TestNetworkEspresso"
#define L8_MEASURE_EXPECTED_UID        getuid()

#include "l8measure.m"

static int gFailures = 0;

static void check(const char *name, bool cond) {
    printf("%-72s %s\n", name, cond ? "ok" : "FAIL");
    if (!cond) gFailures++;
}

/* ------------------------------------------------------------ mock targets */

static int gStockMLCalls = 0;
static uint64_t gStockMLEngine = 0;
static BOOL gStockMLResult = YES;

@interface L8TestSceneUnderstanding : NSObject
- (BOOL)initMLNetworkWithComputeEngine:(uint64_t)engine;
@end

@implementation L8TestSceneUnderstanding
- (BOOL)initMLNetworkWithComputeEngine:(uint64_t)engine {
    gStockMLCalls++;
    gStockMLEngine = engine;
    return gStockMLResult;
}
@end

static int gStockCtxCalls = 0;
static BOOL gStockCtxResult = YES;
static int gContextsSeenDuringStock = -1;

@interface L8TestNetworkEspresso : NSObject {
@public
    uint64_t _engineType;
}
- (BOOL)initContext;
@end

@implementation L8TestNetworkEspresso
- (BOOL)initContext {
    gStockCtxCalls++;
    gContextsSeenDuringStock = (int)_engineType;
    return gStockCtxResult;
}
@end

/* Negative fixture: wrong _engineType encoding (BOOL instead of uint64_t). */
@interface L8TestBadIvarNetwork : NSObject {
@public
    BOOL _engineType;
}
- (BOOL)initContext;
@end

@implementation L8TestBadIvarNetwork
- (BOOL)initContext {
    return YES;
}
@end

/* 24B156 SceneIntelligence declares the engine as a signed 64-bit integer. */
static int gSignedMLCalls = 0;
static int64_t gSignedMLEngine = 0;

@interface L8TestSignedUnderstanding : NSObject
- (BOOL)initMLNetworkWithComputeEngine:(int64_t)engine;
@end

@implementation L8TestSignedUnderstanding
- (BOOL)initMLNetworkWithComputeEngine:(int64_t)engine {
    gSignedMLCalls++;
    gSignedMLEngine = engine;
    return NO;
}
@end

/* Negative fixture: wrong selector encoding (int arg instead of uint64_t). */
@interface L8TestBadSigUnderstanding : NSObject
- (BOOL)initMLNetworkWithComputeEngine:(int)engine;
@end

@implementation L8TestBadSigUnderstanding
- (BOOL)initMLNetworkWithComputeEngine:(int)engine {
    (void)engine;
    return YES;
}
@end

/* --------------------------------------------------------------- helpers */

static void reset_state(void) {
    atomic_store(&gAneInitFailed, false);
    atomic_store(&gLoggedFailure, false);
    atomic_store(&gLoggedSubstitution, false);
    atomic_store(&gHookedML, false);
    atomic_store(&gHookedCtx, false);
    gInstallOnce = 0;
    gEngineIvarOffset = -1;
    gOrigInitMLNetwork = NULL;
    gOrigInitContext = NULL;
    gStockMLCalls = gStockCtxCalls = 0;
    gStockMLEngine = 0;
    gStockMLResult = YES;
    gStockCtxResult = YES;
    gContextsSeenDuringStock = -1;
}

static const char *gMarker = NULL;

static void put_marker(void) {
    FILE *fh = fopen(gMarker, "w");
    if (fh == NULL) return;
    fclose(fh);
    chmod(gMarker, 0644);
}

static void clear_marker(void) {
    unlink(gMarker);
}

int main(void) {
    @autoreleasepool {
        gMarker = l8measure_marker_path();
        printf("# marker: %s\n", gMarker);

        L8TestSceneUnderstanding *understanding = [L8TestSceneUnderstanding new];
        L8TestNetworkEspresso *network = [L8TestNetworkEspresso new];

        /* 1. Marker absent: no swizzles, stock behavior. */
        clear_marker();
        reset_state();
        l8measure_install();
        check("marker absent: mlNetwork not hooked", gOrigInitMLNetwork == NULL);
        check("marker absent: initContext not hooked", gOrigInitContext == NULL);
        network->_engineType = L8_MEASURE_REQ_ANE;
        (void)[understanding initMLNetworkWithComputeEngine:1];
        check("marker absent: stock mlNetwork engine 1 kept",
              gStockMLCalls == 1 && gStockMLEngine == 1);
        gStockMLCalls = 0;
        (void)[network initContext];
        check("marker absent: stock initContext ivar 1 untouched",
              gStockCtxCalls == 1 && gContextsSeenDuringStock == 1);

        /* 2. Marker directory: rejected. */
        clear_marker();
        mkdir(gMarker, 0755);
        reset_state();
        l8measure_install();
        check("marker directory: no hooks",
              gOrigInitMLNetwork == NULL && gOrigInitContext == NULL);
        rmdir(gMarker);

        /* 3. Marker symlink: rejected. */
        clear_marker();
        char real[L8_JBROOT_SCRATCH_MAX];
        snprintf(real, sizeof(real), "%s.real", gMarker);
        FILE *fh = fopen(real, "w");
        if (fh != NULL) fclose(fh);
        chmod(real, 0644);
        symlink(real, gMarker);
        reset_state();
        l8measure_install();
        check("marker symlink: no hooks",
              gOrigInitMLNetwork == NULL && gOrigInitContext == NULL);
        unlink(gMarker);
        unlink(real);

        /* 4. Marker world-writable & group-writable: rejected. */
        put_marker();
        chmod(gMarker, 0666);
        reset_state();
        l8measure_install();
        check("marker world-writable: no hooks",
              gOrigInitMLNetwork == NULL && gOrigInitContext == NULL);
        chmod(gMarker, 0664);
        reset_state();
        l8measure_install();
        check("marker group-writable: no hooks",
              gOrigInitMLNetwork == NULL && gOrigInitContext == NULL);

        /* 5. Negative class/ivar/signature checks (before live hook installs). */
        reset_state();
        check("missing classes: returns false, no crash",
              !l8measure_try_hook_classes("L8NoSuchUnderstanding", "L8NoSuchNetwork"));
        check("missing classes: no orig captured",
              gOrigInitMLNetwork == NULL && gOrigInitContext == NULL);
        check("wrong ivar encoding (BOOL): initContext skipped",
              l8measure_engine_ivar_offset([L8TestBadIvarNetwork class]) == -1);
        IMP badOrig = NULL;
        check("wrong selector encoding (int): mlNetwork skipped",
              !l8measure_swap([L8TestBadSigUnderstanding class],
                              "initMLNetworkWithComputeEngine:", 3, "B@:Q",
                              (IMP)l8_initMLNetwork, &badOrig));
        badOrig = NULL;
        check("wrong selector encoding (int): still skipped with q|Q list",
              !l8measure_swap([L8TestBadSigUnderstanding class],
                              "initMLNetworkWithComputeEngine:", 3,
                              L8_MEASURE_ML_ENCODINGS,
                              (IMP)l8_initMLNetwork, &badOrig));
        check("encoding list: exact q and Q accepted, others rejected",
              l8measure_encoding_accepted("B@:q", L8_MEASURE_ML_ENCODINGS) &&
              l8measure_encoding_accepted("B@:Q", L8_MEASURE_ML_ENCODINGS) &&
              !l8measure_encoding_accepted("B@:i", L8_MEASURE_ML_ENCODINGS) &&
              !l8measure_encoding_accepted("B@:", L8_MEASURE_ML_ENCODINGS) &&
              !l8measure_encoding_accepted("B@:qQ", L8_MEASURE_ML_ENCODINGS));

        /* 24B156 signed engine signature (B@:q): hooks, and the observed
         * engine-1 failure routes the retry to engine 5. Runs on its own
         * class so later checks keep their stock fixture. */
        reset_state();
        IMP signedOrig = NULL;
        bool signedHooked = l8measure_swap([L8TestSignedUnderstanding class],
                                           "initMLNetworkWithComputeEngine:", 3,
                                           L8_MEASURE_ML_ENCODINGS,
                                           (IMP)l8_initMLNetwork, &signedOrig);
        check("signed q signature: hooked", signedHooked && signedOrig != NULL);
        if (signedHooked && signedOrig != NULL) {
            L8InitMLNetworkIMP savedOrig = gOrigInitMLNetwork;
            gOrigInitMLNetwork = (L8InitMLNetworkIMP)signedOrig;
            L8TestSignedUnderstanding *su = [[L8TestSignedUnderstanding alloc] init];
            gSignedMLCalls = 0;
            (void)[su initMLNetworkWithComputeEngine:1];
            check("signed q: first engine-1 call passes 1 through",
                  gSignedMLCalls == 1 && gSignedMLEngine == 1);
            (void)[su initMLNetworkWithComputeEngine:1];
            check("signed q: retry after failure uses engine 5",
                  gSignedMLCalls == 2 && gSignedMLEngine == 5);
            [su release];
            method_setImplementation(
                class_getInstanceMethod([L8TestSignedUnderstanding class],
                                        sel_registerName("initMLNetworkWithComputeEngine:")),
                signedOrig);
            gOrigInitMLNetwork = savedOrig;
        }
        reset_state();

        /* 6. Trusted marker: both swizzles install regardless of ANE state. */
        put_marker();
        reset_state();
        l8measure_install();
        check("marker ok: mlNetwork hooked", gOrigInitMLNetwork != NULL);
        check("marker ok: initContext hooked", gOrigInitContext != NULL);
        check("marker ok: engine ivar offset resolved dynamically",
              gEngineIvarOffset == (ptrdiff_t)ivar_getOffset(
                  class_getInstanceVariable([L8TestNetworkEspresso class], "_engineType")));
        check("install starts with failure flag false",
              !atomic_load(&gAneInitFailed) && !atomic_load(&gLoggedSubstitution));

        /* 7. First engine-1 init succeeds: engine 5 is never used. */
        gStockMLResult = YES;
        gStockMLCalls = 0;
        BOOL ok = [understanding initMLNetworkWithComputeEngine:1];
        check("first engine-1 YES: passed through raw engine 1",
              ok && gStockMLCalls == 1 && gStockMLEngine == 1);
        check("first engine-1 YES: failure flag stays false",
              !atomic_load(&gAneInitFailed));
        check("first engine-1 YES: engine 5 never used",
              !atomic_load(&gLoggedSubstitution) && gStockMLEngine != 5);
        network->_engineType = L8_MEASURE_REQ_ANE;
        gStockCtxCalls = 0;
        gContextsSeenDuringStock = -1;
        ok = [network initContext];
        check("healthy engine-1: initContext sees stock ivar 1",
              ok && gStockCtxCalls == 1 && gContextsSeenDuringStock == 1 &&
              network->_engineType == L8_MEASURE_REQ_ANE);

        /* 8. Non-1 engines pass through unchanged before any failure. */
        const uint64_t others[] = {0, 2, 5, 0x2716, 0x2717, 0x2718};
        bool untouched = true;
        for (size_t i = 0; i < sizeof(others) / sizeof(others[0]); i++) {
            gStockMLCalls = 0;
            gStockMLEngine = 0;
            (void)[understanding initMLNetworkWithComputeEngine:others[i]];
            if (gStockMLCalls != 1 || gStockMLEngine != others[i]) untouched = false;
        }
        check("other engines (incl 0,2,5,0x2717) pass through unchanged", untouched);
        check("other engines never arm the failure flag", !atomic_load(&gAneInitFailed));

        /* 9. First engine-1 init returns NO: flag arms, same call NOT retried. */
        gStockMLResult = NO;
        gStockMLCalls = 0;
        gStockMLEngine = 0;
        ok = [understanding initMLNetworkWithComputeEngine:1];
        check("first engine-1 NO: returned NO after raw engine 1 call",
              !ok && gStockMLCalls == 1 && gStockMLEngine == 1);
        check("first engine-1 NO: failure flag set", atomic_load(&gAneInitFailed));
        check("first engine-1 NO: substitution not yet used",
              !atomic_load(&gLoggedSubstitution));

        /* 10. Next engine-1 call (ARKit retry, fresh object) uses engine 5. */
        gStockMLResult = YES;
        gStockMLCalls = 0;
        gStockMLEngine = 0;
        L8TestSceneUnderstanding *fresh = [L8TestSceneUnderstanding new];
        ok = [fresh initMLNetworkWithComputeEngine:1];
        check("second engine-1 YES: engine 5 substituted",
              ok && gStockMLCalls == 1 && gStockMLEngine == 5);
        check("substitution logged once", atomic_load(&gLoggedSubstitution));
        gStockMLCalls = 0;
        ok = [fresh initMLNetworkWithComputeEngine:1];
        check("later engine-1 keeps using engine 5",
              ok && gStockMLCalls == 1 && gStockMLEngine == 5);

        /* 11. Non-1 engines stay unchanged after failure is observed. */
        bool untouchedAfter = true;
        for (size_t i = 0; i < sizeof(others) / sizeof(others[0]); i++) {
            gStockMLCalls = 0;
            gStockMLEngine = 0;
            (void)[understanding initMLNetworkWithComputeEngine:others[i]];
            if (gStockMLCalls != 1 || gStockMLEngine != others[i]) untouchedAfter = false;
        }
        check("post-failure non-1 engines pass through unchanged", untouchedAfter);

        /* 12. initContext after failure: 1 becomes 5 during stock call, kept on YES. */
        network->_engineType = 1;
        gStockCtxResult = YES;
        gStockCtxCalls = 0;
        gContextsSeenDuringStock = -1;
        BOOL ctx = [network initContext];
        check("initContext 1: stock call sees 5",
              ctx && gStockCtxCalls == 1 && gContextsSeenDuringStock == 5);
        check("initContext 1: value kept after YES",
              network->_engineType == L8_MEASURE_ENGINE_MPS);

        /* 13. initContext restores 1 when stock returns NO. */
        network->_engineType = 1;
        gStockCtxResult = NO;
        gStockCtxCalls = 0;
        gContextsSeenDuringStock = -1;
        ctx = [network initContext];
        check("initContext 1: stock call sees 5 on failure path",
              !ctx && gStockCtxCalls == 1 && gContextsSeenDuringStock == 5);
        check("initContext 1: original 1 restored on NO",
              network->_engineType == 1);

        /* 14. initContext: non-1 engines pass through untouched. */
        const uint64_t ctxOthers[] = {0, 2, 5, 0x2717};
        bool ctxUntouched = true;
        for (size_t i = 0; i < sizeof(ctxOthers) / sizeof(ctxOthers[0]); i++) {
            network->_engineType = ctxOthers[i];
            gStockCtxResult = YES;
            gStockCtxCalls = 0;
            gContextsSeenDuringStock = -1;
            (void)[network initContext];
            if (gStockCtxCalls != 1 || gContextsSeenDuringStock != (int)ctxOthers[i] ||
                network->_engineType != ctxOthers[i]) {
                ctxUntouched = false;
            }
        }
        check("initContext other engines pass through unchanged", ctxUntouched);

        /* 15. Double install is idempotent and swap rejects already-hooked with NULL orig. */
        IMP afterFirstML = method_getImplementation(
            class_getInstanceMethod([L8TestSceneUnderstanding class],
                                    sel_registerName("initMLNetworkWithComputeEngine:")));
        IMP afterFirstCtx = method_getImplementation(
            class_getInstanceMethod([L8TestNetworkEspresso class],
                                    sel_registerName("initContext")));
        l8measure_install();
        l8measure_install();
        check("double install: mlNetwork IMP unchanged",
              method_getImplementation(
                  class_getInstanceMethod([L8TestSceneUnderstanding class],
                                          sel_registerName("initMLNetworkWithComputeEngine:"))) ==
              afterFirstML);
        check("double install: initContext IMP unchanged",
              method_getImplementation(
                  class_getInstanceMethod([L8TestNetworkEspresso class],
                                          sel_registerName("initContext"))) ==
              afterFirstCtx);
        IMP nullOrig = NULL;
        check("already-hooked with NULL orig: swap returns false",
              !l8measure_swap([L8TestSceneUnderstanding class],
                              "initMLNetworkWithComputeEngine:", 3, "B@:Q",
                              (IMP)l8_initMLNetwork, &nullOrig));
        gStockMLCalls = 0;
        (void)[understanding initMLNetworkWithComputeEngine:1];
        check("double install: one stock call, 1 -> 5",
              gStockMLCalls == 1 && gStockMLEngine == 5);
    }

    if (gFailures != 0) {
        printf("\nFAIL: %d l8measure host test(s) failed\n", gFailures);
        return 1;
    }
    printf("\nPASS: all l8measure host tests passed\n");
    return 0;
}
