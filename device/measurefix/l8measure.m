/*
 * l8measure.dylib - marker+capability gated engine-5 (MPS/CPU) fallback for
 * the Measure app's SceneIntelligence networks on a hybrid boot.
 *
 * On an A12 hybrid boot (iOS 27 userland, 22H390 kernel/SEP) the ANE device
 * cannot be opened, so espresso_create_context(0x2717, -1) returns NULL and
 * -[SISceneUnderstanding initMLNetworkWithComputeEngine:] fails. ARKit then
 * aborts: -[ARSISemanticSegmentationTechnique _prepareOnce:] treats the nil
 * algorithm object as fatal (abort on release builds). The two engine
 * selection sites in SceneIntelligence are:
 *
 *   -[SISceneUnderstanding initMLNetworkWithComputeEngine:]  engine arg x2:
 *       1 -> 0x2717 (ANE), anything else -> 5 (MPS)
 *   -[SIBaseNetworkEspresso initContext]  _engineType ivar:
 *       0 -> 5, 1 -> 0x2717, 2 -> 0, anything else -> 5
 *
 * Note that callers request ANE with engine value 1 (NOT 0x2717). Both sites
 * are swizzled only when BOTH gates explicitly agree:
 *
 *   1. Marker gate (lstat): <jbroot>/.liter8-hybrid27 must be a regular file,
 *      root-owned, not a symlink, not group/other writable. The jbroot comes
 *      from l8_jbroot_from_dso() with l8_jbroot_discover() as the fallback,
 *      the same shared helper the other device tweaks use. If jbroot
 *      discovery fails, fail closed (no substitution).
 *   2. Capability gate (tri-state): Espresso's own
 *      Espresso::hardware::supports_platform(0x2717), resolved via dlsym.
 *      Only an explicit false result (L8AneProbeUnusable) enables
 *      substitution. True (L8AneProbeUsable) or missing/ambiguous symbol
 *      (L8AneProbeUnknown) fails open to stock.
 *
 * No board string, product type or OS version is consulted: a real A13 whose
 * ANE works gets supports_platform == true and stays byte-for-byte stock.
 *
 * Because SceneIntelligence may be loaded lazily after this tweak's
 * constructor runs, installation registers a dyld image-add callback (only
 * when the marker is armed and the probe is not already known-usable) and
 * hooks each class as soon as it becomes resident.
 *
 * Build: device/measurefix/build.sh. Install as an ElleKit tweak:
 *   <tweak-dir>/l8measure.dylib and l8measure.plist
 */

#import <Foundation/Foundation.h>
#import <objc/message.h>
#import <objc/runtime.h>

#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <mach-o/dyld.h>
#include <os/lock.h>
#include <os/log.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include "../common/l8_jbroot.h"

#define L8_MEASURE_MARKER_REL      ".liter8-hybrid27"
#define L8_MEASURE_REQ_ANE         ((uint64_t)1)
#define L8_MEASURE_PLATFORM_ANE    ((int)0x2717)
#define L8_MEASURE_ENGINE_MPS      ((uint64_t)5)
#define L8_MEASURE_SUPPORTS_PLATFORM_SYM \
    "__ZN8Espresso8hardware17supports_platformENS_8platformE"

#ifndef L8_MEASURE_EXPECTED_UID
#define L8_MEASURE_EXPECTED_UID   ((uid_t)0)
#endif
/* Overridable only so the host self-test can use stand-ins: macOS ships no
 * SceneIntelligence, and the test has to drive each gate. */
#ifndef L8_MEASURE_UNDERSTANDING_CLASS
#define L8_MEASURE_UNDERSTANDING_CLASS "SISceneUnderstanding"
#endif
#ifndef L8_MEASURE_NETWORK_CLASS
#define L8_MEASURE_NETWORK_CLASS       "SIBaseNetworkEspresso"
#endif
#ifndef L8_MEASURE_ENGINE_IVAR
#define L8_MEASURE_ENGINE_IVAR         "_engineType"
#endif

typedef BOOL (*L8InitMLNetworkIMP)(id, SEL, uint64_t);
typedef BOOL (*L8InitContextIMP)(id, SEL);
typedef bool (*L8SupportsPlatformFN)(int platform);

typedef enum {
    L8AneProbeUnknown = 0,
    L8AneProbeUsable = 1,
    L8AneProbeUnusable = 2,
} L8AneProbeResult;

static L8InitMLNetworkIMP gOrigInitMLNetwork;
static L8InitContextIMP gOrigInitContext;
static ptrdiff_t gEngineIvarOffset = -1;
static atomic_bool gHookedML;
static atomic_bool gHookedCtx;
static atomic_bool gSubstitute;
static os_unfair_lock gHookLock = OS_UNFAIR_LOCK_INIT;

#ifdef LITER8_MEASURE_TEST
/* Host seam: there is no Espresso on macOS to answer the probe. */
static bool gTestProbeInstalled;
static L8AneProbeResult gTestProbeResult;
#endif

/* ------------------------------------------------------------ marker gate */

static const char *l8measure_marker_path(void) {
#ifdef L8_MEASURE_MARKER
    return L8_MEASURE_MARKER;
#else
    static char s_marker[L8_JBROOT_SCRATCH_MAX];
    static bool s_valid;
    static dispatch_once_t s_once;
    dispatch_once(&s_once, ^{
        char jbroot[L8_JBROOT_SCRATCH_MAX];
        if (l8_jbroot_from_dso((const void *)&l8measure_marker_path, jbroot,
                               sizeof(jbroot), NULL) != 0 &&
            l8_jbroot_discover(jbroot, sizeof(jbroot), NULL) != 0) {
            s_valid = false;
            return;
        }
        if (l8_jbroot_join(s_marker, sizeof(s_marker), jbroot,
                           L8_MEASURE_MARKER_REL) != 0) {
            s_valid = false;
            return;
        }
        s_valid = true;
    });
    return s_valid ? s_marker : NULL;
#endif
}

/* Root-owned regular file, not a symlink, not group/other writable. */
static bool l8measure_marker_armed(void) {
    struct stat st;
    const char *path = l8measure_marker_path();
    if (path == NULL || path[0] == '\0' || lstat(path, &st) != 0) return false;
    return S_ISREG(st.st_mode) && st.st_uid == (uid_t)L8_MEASURE_EXPECTED_UID &&
           (st.st_mode & (S_IWGRP | S_IWOTH)) == 0;
}

/* ------------------------------------------------------- capability probe */

/* Tri-state probe: only explicit L8AneProbeUnusable enables substitution.
 * Missing Espresso symbol or ambiguous state returns L8AneProbeUnknown so we
 * fail open to stock rather than forcing MPS on a healthy ANE device. */
static L8AneProbeResult l8measure_probe_ane(void) {
#ifdef LITER8_MEASURE_TEST
    if (gTestProbeInstalled) {
        return gTestProbeResult;
    }
#endif
    L8SupportsPlatformFN fn =
        (L8SupportsPlatformFN)dlsym(RTLD_DEFAULT, L8_MEASURE_SUPPORTS_PLATFORM_SYM);
    if (fn == NULL) {
        return L8AneProbeUnknown;
    }
    return fn(L8_MEASURE_PLATFORM_ANE) ? L8AneProbeUsable : L8AneProbeUnusable;
}

#ifndef LITER8_MEASURE_TEST
static bool l8measure_decide(void) {
    if (!l8measure_marker_armed()) {
        atomic_store(&gSubstitute, false);
        return false;
    }
    L8AneProbeResult probe = l8measure_probe_ane();
    if (probe == L8AneProbeUnknown) {
        os_log_info(OS_LOG_DEFAULT,
                    "l8measure: ANE capability probe inconclusive; staying stock");
    }
    bool substitute = (probe == L8AneProbeUnusable);
    atomic_store(&gSubstitute, substitute);
    return substitute;
}
#endif

static bool l8measure_substituting(void) {
    return atomic_load(&gSubstitute);
}

/* ------------------------------------------------------------- swizzle A */

static BOOL l8_initMLNetwork(id self, SEL _cmd, uint64_t engine) {
    L8InitMLNetworkIMP orig = gOrigInitMLNetwork;
    if (orig == NULL) return NO;
    if (engine == L8_MEASURE_REQ_ANE && l8measure_substituting()) {
        return orig(self, _cmd, L8_MEASURE_ENGINE_MPS);
    }
    return orig(self, _cmd, engine);
}

/* ------------------------------------------------------------- swizzle B */

static BOOL l8_initContext(id self, SEL _cmd) {
    L8InitContextIMP orig = gOrigInitContext;
    if (orig == NULL) return NO;
    ptrdiff_t offset = gEngineIvarOffset;
    if (!l8measure_substituting() || offset < 0) {
        return orig(self, _cmd);
    }
    uint64_t *engine = (uint64_t *)((char *)(void *)self + offset);
    if (*engine != L8_MEASURE_REQ_ANE) {
        return orig(self, _cmd);
    }
    uint64_t saved = *engine;
    *engine = L8_MEASURE_ENGINE_MPS;
    BOOL ok = orig(self, _cmd);
    if (!ok) {
        *engine = saved;
    }
    return ok;
}

/* ---------------------------------------------------------------- install */

static void l8measure_encoding_letters(const char *encoding, char *out, size_t size) {
    size_t n = 0;
    for (const char *p = encoding; p != NULL && *p != '\0' && n + 1 < size; p++) {
        if (*p < '0' || *p > '9') out[n++] = *p;
    }
    out[n] = '\0';
}

/* Swaps one method after checking exact arity and stripped type encoding.
 * Refuses to claim success if the method is already pointing at replacement
 * without a recorded original IMP (prevents NULL orig calls on double load). */
static bool l8measure_swap(Class cls, const char *name, unsigned arguments,
                           const char *expected, IMP replacement, IMP *out_orig) {
    if (cls == Nil || out_orig == NULL) return false;
    Method method = class_getInstanceMethod(cls, sel_registerName(name));
    if (method == NULL) return false;
    if (method_getNumberOfArguments(method) != arguments) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8measure: %{public}s has %u args, expected %u; not hooked",
                     name, method_getNumberOfArguments(method), arguments);
        return false;
    }
    char letters[64];
    l8measure_encoding_letters(method_getTypeEncoding(method), letters, sizeof(letters));
    if (strcmp(letters, expected) != 0) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8measure: %{public}s encoding is %{public}s, expected %{public}s; not hooked",
                     name, letters, expected);
        return false;
    }
    IMP current = method_getImplementation(method);
    if (current == replacement) {
        return (*out_orig != NULL);
    }
    method_setImplementation(method, replacement);
    if (method_getImplementation(method) != replacement) return false;
    *out_orig = current;
    return true;
}

/* Offset of the engine ivar, or -1 when this build's class is not the one
 * this tweak was written for. Only 8-byte integer encodings are accepted:
 * on arm64 that is exactly the width the uint64_t read/write needs. */
static ptrdiff_t l8measure_engine_ivar_offset(Class cls) {
    if (cls == Nil) return -1;
    Ivar ivar = class_getInstanceVariable(cls, L8_MEASURE_ENGINE_IVAR);
    if (ivar == NULL) return -1;
    const char *type = ivar_getTypeEncoding(ivar);
    if (type == NULL || strlen(type) != 1 || strchr("qQlL", type[0]) == NULL) {
        return -1;
    }
    return ivar_getOffset(ivar);
}

static bool l8measure_try_hook_classes(const char *understanding_name,
                                       const char *network_name) {
    os_unfair_lock_lock(&gHookLock);
    bool hookedA = atomic_load(&gHookedML);
    bool hookedB = atomic_load(&gHookedCtx);

    if (!hookedA && understanding_name != NULL) {
        Class understanding = objc_lookUpClass(understanding_name);
        if (understanding != Nil) {
            IMP origML = (IMP)gOrigInitMLNetwork;
            if (l8measure_swap(understanding, "initMLNetworkWithComputeEngine:", 3,
                               "B@:Q", (IMP)l8_initMLNetwork, &origML) &&
                origML != NULL) {
                gOrigInitMLNetwork = (L8InitMLNetworkIMP)origML;
                atomic_store(&gHookedML, true);
                hookedA = true;
            }
        }
    }

    if (!hookedB && network_name != NULL) {
        Class network = objc_lookUpClass(network_name);
        if (network != Nil) {
            ptrdiff_t offset = l8measure_engine_ivar_offset(network);
            if (offset >= 0) {
                IMP origCtx = (IMP)gOrigInitContext;
                if (l8measure_swap(network, "initContext", 2, "B@:",
                                   (IMP)l8_initContext, &origCtx) &&
                    origCtx != NULL) {
                    gEngineIvarOffset = offset;
                    gOrigInitContext = (L8InitContextIMP)origCtx;
                    atomic_store(&gHookedCtx, true);
                    hookedB = true;
                }
            }
        }
    }

    os_unfair_lock_unlock(&gHookLock);
    if (hookedA || hookedB) {
        os_log(OS_LOG_DEFAULT,
               "l8measure: engine5 substitution active mlNetwork=%d initContext=%d",
               hookedA ? 1 : 0, hookedB ? 1 : 0);
    }
    return hookedA && hookedB;
}

#ifndef LITER8_MEASURE_TEST
static bool l8measure_path_is_relevant(const char *path) {
    if (path == NULL) return false;
    return strstr(path, "SceneIntelligence") != NULL ||
           strstr(path, "Espresso") != NULL;
}

static void l8measure_on_add_image(const struct mach_header *mh, intptr_t vmaddr_slide) {
    (void)vmaddr_slide;
    if (atomic_load(&gHookedML) && atomic_load(&gHookedCtx)) return;
    Dl_info info;
    if (dladdr((const void *)mh, &info) == 0 || info.dli_fname == NULL) return;
    if (!l8measure_path_is_relevant(info.dli_fname)) return;
    if (!l8measure_substituting() && !l8measure_decide()) return;
    (void)l8measure_try_hook_classes(L8_MEASURE_UNDERSTANDING_CLASS,
                                     L8_MEASURE_NETWORK_CLASS);
}
#endif

static dispatch_once_t gInstallOnce;

static void l8measure_install_once(void) {
    if (!l8measure_marker_armed()) {
        atomic_store(&gSubstitute, false);
        return;
    }
    L8AneProbeResult probe = l8measure_probe_ane();
    if (probe == L8AneProbeUsable) {
        atomic_store(&gSubstitute, false);
        return;
    }
    if (probe == L8AneProbeUnusable) {
        atomic_store(&gSubstitute, true);
        (void)l8measure_try_hook_classes(L8_MEASURE_UNDERSTANDING_CLASS,
                                         L8_MEASURE_NETWORK_CLASS);
    } else {
        os_log_info(OS_LOG_DEFAULT,
                    "l8measure: ANE capability probe inconclusive at load; deferring to image load");
    }
#ifndef LITER8_MEASURE_TEST
    if (!(atomic_load(&gHookedML) && atomic_load(&gHookedCtx))) {
        _dyld_register_func_for_add_image(l8measure_on_add_image);
    }
#endif
}

static void l8measure_install(void) {
    dispatch_once(&gInstallOnce, ^{
        @autoreleasepool {
            l8measure_install_once();
        }
    });
}

#ifndef LITER8_MEASURE_TEST
__attribute__((constructor))
static void l8measure_ctor(void) {
    l8measure_install();
}
#endif
