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
#define L8_MEASURE_EXPECTED_UID       getuid()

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
    atomic_store(&gSubstitute, false);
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

        /* 1. Marker absent: no gate passes, no swizzle, stock pass-through. */
        clear_marker();
        reset_state();
        gTestProbeInstalled = true;
        gTestProbeResult = L8AneProbeUnusable;
        l8measure_install();
        network->_engineType = L8_MEASURE_REQ_ANE;
        check("marker absent: no substitution flag", !l8measure_substituting());
        check("marker absent: mlNetwork not hooked", gOrigInitMLNetwork == NULL);
        (void)[understanding initMLNetworkWithComputeEngine:1];
        check("marker absent: stock mlNetwork engine 1 kept",
              gStockMLCalls == 1 && gStockMLEngine == 1);
        (void)[network initContext];
        check("marker absent: stock initContext ivar 1 untouched",
              gStockCtxCalls == 1 && gContextsSeenDuringStock == 1);

        /* 2. Marker directory: rejected. */
        clear_marker();
        mkdir(gMarker, 0755);
        reset_state();
        l8measure_install();
        check("marker directory: rejected", !l8measure_substituting());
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
        check("marker symlink: rejected", !l8measure_substituting());
        unlink(gMarker);
        unlink(real);

        /* 4. Marker world-writable & group-writable: rejected. */
        put_marker();
        chmod(gMarker, 0666);
        reset_state();
        l8measure_install();
        check("marker world-writable: rejected", !l8measure_substituting());
        chmod(gMarker, 0664);
        reset_state();
        l8measure_install();
        check("marker group-writable: rejected", !l8measure_substituting());

        /* 5. Trusted marker, ANE usable: fail open to stock. */
        put_marker();
        gTestProbeResult = L8AneProbeUsable;
        reset_state();
        l8measure_install();
        check("marker ok + ANE usable: no substitution", !l8measure_substituting());
        check("marker ok + ANE usable: mlNetwork not hooked", gOrigInitMLNetwork == NULL);

        /* 6. Trusted marker, ANE probe unknown: fail open to stock (no hook). */
        gTestProbeResult = L8AneProbeUnknown;
        reset_state();
        l8measure_install();
        check("marker ok + ANE unknown: no substitution", !l8measure_substituting());
        check("marker ok + ANE unknown: mlNetwork not hooked", gOrigInitMLNetwork == NULL);
        check("marker ok + ANE unknown: initContext not hooked", gOrigInitContext == NULL);

        /* 7. Negative class/ivar/signature checks (before live hook installs). */
        gTestProbeResult = L8AneProbeUnusable;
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

        /* 8. Trusted marker + ANE unusable: both swizzles install. */
        gTestProbeResult = L8AneProbeUnusable;
        reset_state();
        l8measure_install();
        check("marker ok + ANE unusable: substituting", l8measure_substituting());
        check("marker ok + ANE unusable: mlNetwork hooked", gOrigInitMLNetwork != NULL);
        check("marker ok + ANE unusable: initContext hooked", gOrigInitContext != NULL);
        check("engine ivar offset resolved dynamically",
              gEngineIvarOffset == (ptrdiff_t)ivar_getOffset(
                  class_getInstanceVariable([L8TestNetworkEspresso class], "_engineType")));

        /* 9. Caller ANE request (1) maps to 5; every other value passes through. */
        gStockMLCalls = 0;
        (void)[understanding initMLNetworkWithComputeEngine:1];
        check("engine request 1 -> 5", gStockMLCalls == 1 && gStockMLEngine == 5);
        const uint64_t others[] = {0, 2, 5, 0x2716, 0x2717, 0x2718};
        bool untouched = true;
        for (size_t i = 0; i < sizeof(others) / sizeof(others[0]); i++) {
            gStockMLCalls = 0;
            gStockMLEngine = 0;
            (void)[understanding initMLNetworkWithComputeEngine:others[i]];
            if (gStockMLCalls != 1 || gStockMLEngine != others[i]) untouched = false;
        }
        check("other engines (incl 0,2,5,0x2717) pass through unchanged", untouched);

        /* 10. initContext: _engineType == 1 becomes 5 during stock call, kept on YES. */
        network->_engineType = 1;
        gStockCtxResult = YES;
        gStockCtxCalls = 0;
        gContextsSeenDuringStock = -1;
        BOOL ctx = [network initContext];
        check("initContext 1: stock call sees 5",
              ctx && gStockCtxCalls == 1 && gContextsSeenDuringStock == 5);
        check("initContext 1: value kept after YES",
              network->_engineType == L8_MEASURE_ENGINE_MPS);

        /* 11. initContext restores 1 when stock returns NO. */
        network->_engineType = 1;
        gStockCtxResult = NO;
        gStockCtxCalls = 0;
        gContextsSeenDuringStock = -1;
        ctx = [network initContext];
        check("initContext 1: stock call sees 5 on failure path",
              !ctx && gStockCtxCalls == 1 && gContextsSeenDuringStock == 5);
        check("initContext 1: original 1 restored on NO",
              network->_engineType == 1);

        /* 12. initContext: non-1 engines pass through untouched. */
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

        /* 13. Double install is idempotent and swap rejects already-hooked with NULL orig. */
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
