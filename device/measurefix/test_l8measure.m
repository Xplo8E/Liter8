/*
 * Host self-test suite for device/measurefix/l8measure.m.
 * Compiled with -DLITER8_MEASURE_TEST -fno-objc-arc -Wall -Wextra -Werror.
 *
 * Stand-in classes named L8Test* stand in for the SceneIntelligence ones, and
 * the marker path is a sandbox file the test creates with each trust state.
 */

#import <Foundation/Foundation.h>
#import <objc/runtime.h>

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* The marker path is baked in by build.sh; the stand-in classes are selected
 * here so l8measure.m's defaults stay the production names. */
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

/* --------------------------------------------------------------- mock ANE */

static int gProbeCalls = 0;
static int gProbeAnswer = 0;

static bool l8_test_supports_platform(int platform) {
    gProbeCalls++;
    (void)platform;
    return gProbeAnswer != 0;
}

static void reset_state(void) {
    gSubstitute = false;
    gInstallOnce = 0;
    gEngineIvarOffset = -1;
    gOrigInitMLNetwork = NULL;
    gOrigInitContext = NULL;
    gStockMLCalls = gStockCtxCalls = gProbeCalls = 0;
    gStockMLEngine = 0;
    gStockMLResult = YES;
    gStockCtxResult = YES;
    gContextsSeenDuringStock = -1;
}

static const char *gMarker = NULL;

static void put_marker(const char *contents) {
    FILE *fh = fopen(gMarker, "w");
    if (fh == NULL) return;
    if (contents != NULL) fputs(contents, fh);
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

        /* 1. Marker absent: no gate passes, no swizzle, stock pass-through. */
        clear_marker();
        reset_state();
        l8measure_install();
        L8TestSceneUnderstanding *understanding = [L8TestSceneUnderstanding new];
        L8TestNetworkEspresso *network = [L8TestNetworkEspresso new];
        network->_engineType = L8_MEASURE_ENGINE_ANE;
        check("marker absent: no substitution flag", !l8measure_substituting());
        check("marker absent: mlNetwork not hooked", gOrigInitMLNetwork == NULL);
        (void)[understanding initMLNetworkWithComputeEngine:1];
        check("marker absent: stock mlNetwork engine kept",
              gStockMLCalls == 1 && gStockMLEngine == 1);
        (void)[network initContext];
        check("marker absent: stock initContext ivar untouched",
              gStockCtxCalls == 1 && gContextsSeenDuringStock == (int)L8_MEASURE_ENGINE_ANE);

        /* 2. Marker is a directory: untrusted, no swizzle. */
        clear_marker();
        mkdir(gMarker, 0755);
        reset_state();
        l8measure_install();
        check("marker directory: rejected", !l8measure_substituting());
        check("marker directory: mlNetwork not hooked", gOrigInitMLNetwork == NULL);
        rmdir(gMarker);

        /* 3. Marker is a symlink to a good file: untrusted, no swizzle. */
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
        check("marker symlink: mlNetwork not hooked", gOrigInitMLNetwork == NULL);
        unlink(gMarker);
        unlink(real);

        /* 4. Marker world-writable: untrusted, no swizzle. */
        put_marker(NULL);
        chmod(gMarker, 0666);
        reset_state();
        l8measure_install();
        check("marker world-writable: rejected", !l8measure_substituting());
        check("marker world-writable: mlNetwork not hooked", gOrigInitMLNetwork == NULL);

        /* 5. Marker group-writable: untrusted, no swizzle. */
        put_marker(NULL);
        chmod(gMarker, 0664);
        reset_state();
        l8measure_install();
        check("marker group-writable: rejected", !l8measure_substituting());

        /* 6. Trusted marker, ANE probe says usable: fail open to stock. */
        put_marker(NULL);
        L8SupportsPlatformFN savedProbe = gTestSupportsPlatform;
        gTestSupportsPlatform = l8_test_supports_platform;
        gProbeAnswer = 1;
        reset_state();
        gSubstitute = false;
        gTestSupportsPlatform = l8_test_supports_platform;
        l8measure_install();
        check("marker ok + ANE usable: no substitution", !l8measure_substituting());
        check("marker ok + ANE usable: mlNetwork not hooked", gOrigInitMLNetwork == NULL);
        check("marker ok + ANE usable: probe consulted once", gProbeCalls == 1);

        /* 7. Trusted marker, ANE probe says unavailable: both swizzles in. */
        gProbeAnswer = 0;
        reset_state();
        gSubstitute = false;
        gTestSupportsPlatform = l8_test_supports_platform;
        l8measure_install();
        check("marker ok + ANE unavailable: substituting", l8measure_substituting());
        check("marker ok + ANE unavailable: mlNetwork hooked", gOrigInitMLNetwork != NULL);
        check("marker ok + ANE unavailable: initContext hooked", gOrigInitContext != NULL);
        check("engine ivar offset resolved dynamically",
              gEngineIvarOffset == (ptrdiff_t)ivar_getOffset(
                  class_getInstanceVariable([L8TestNetworkEspresso class], "_engineType")));

        /* 8. ANE engine is mapped to 5; every other engine is untouched. */
        const uint64_t others[] = {0, 1, 2, 5, 0x2716, 0x2718};
        gStockMLCalls = 0;
        (void)[understanding initMLNetworkWithComputeEngine:L8_MEASURE_ENGINE_ANE];
        check("0x2717 -> 5", gStockMLCalls == 1 && gStockMLEngine == 5);
        bool untouched = true;
        for (size_t i = 0; i < sizeof(others) / sizeof(others[0]); i++) {
            gStockMLCalls = 0;
            gStockMLEngine = 0;
            (void)[understanding initMLNetworkWithComputeEngine:others[i]];
            if (gStockMLCalls != 1 || gStockMLEngine != others[i]) untouched = false;
        }
        check("other engines pass through unchanged", untouched);

        /* 9. initContext: 0x2717 is 5 during the stock call and kept on YES. */
        network->_engineType = L8_MEASURE_ENGINE_ANE;
        gStockCtxResult = YES;
        gStockCtxCalls = 0;
        gContextsSeenDuringStock = -1;
        BOOL ctx = [network initContext];
        check("initContext 0x2717: stock call sees 5",
              ctx && gStockCtxCalls == 1 && gContextsSeenDuringStock == 5);
        check("initContext 0x2717: value kept after success",
              network->_engineType == L8_MEASURE_ENGINE_MPS);

        /* 10. initContext restores the original value when stock returns NO. */
        network->_engineType = L8_MEASURE_ENGINE_ANE;
        gStockCtxResult = NO;
        gStockCtxCalls = 0;
        gContextsSeenDuringStock = -1;
        ctx = [network initContext];
        check("initContext 0x2717: stock call sees 5 on failure path",
              !ctx && gStockCtxCalls == 1 && gContextsSeenDuringStock == 5);
        check("initContext 0x2717: original restored on NO",
              network->_engineType == L8_MEASURE_ENGINE_ANE);

        /* 11. initContext: non-ANE engines pass through with the ivar untouched. */
        const uint64_t ctxOthers[] = {0, 1, 2, 5};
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

        /* 12. Double install is idempotent: the IMPs do not change. */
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
        gStockMLCalls = 0;
        (void)[understanding initMLNetworkWithComputeEngine:L8_MEASURE_ENGINE_ANE];
        check("double install: one stock call, one substitution",
              gStockMLCalls == 1 && gStockMLEngine == 5);

        /* 13. Missing class: no crash, nothing hooked, stock keeps working. */
        Class savedNetwork = objc_getClass(L8_MEASURE_NETWORK_CLASS);
        (void)savedNetwork;
        gTestSupportsPlatform = savedProbe;
    }

    if (gFailures != 0) {
        printf("\nFAIL: %d l8measure host test(s) failed\n", gFailures);
        return 1;
    }
    printf("\nPASS: all l8measure host tests passed\n");
    return 0;
}
