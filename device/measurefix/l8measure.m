/*
 * l8measure.dylib - marker-gated, failure-observed engine-5 (MPS/CPU)
 * fallback for the Measure app's SceneIntelligence networks on a hybrid boot.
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
 * Note that callers request ANE with engine value 1 (NOT 0x2717). Do not ask
 * Espresso::hardware::supports_platform(0x2717) whether the ANE is usable:
 * on A12 that is MGGetBoolAnswer("HasAppleNeuralEngine") and returns true
 * even when the 24B156 host stack cannot drive the 22H390 ANE kext.
 * Substitution is instead triggered by the real init result:
 *
 *   1. Marker gate (lstat): <jbroot>/.liter8-hybrid27 must be a regular file,
 *      root-owned, not a symlink, not group/other writable. The jbroot comes
 *      from l8_jbroot_from_dso() with l8_jbroot_discover() as the fallback,
 *      the same shared helper the other device tweaks use. If jbroot
 *      discovery fails, fail closed (no swizzles, stock).
 *   2. Failure observation: the first engine-1 init is forwarded unchanged.
 *      Only when it returns NO does the process set gAneInitFailed; the next
 *      engine-1 call (ARKit retries with a fresh algorithm object) is sent
 *      to engine 5. A successful engine-1 init leaves engine 5 unused, so a
 *      working ANE device stays byte-for-byte stock.
 *
 * Because SceneIntelligence may be loaded lazily after this tweak's
 * constructor runs, installation registers a dyld image-add callback when
 * the marker was armed and the classes are not resident yet, and hooks each
 * class as soon as it becomes resident.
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
#define L8_MEASURE_ENGINE_MPS      ((uint64_t)5)
#define L8_MEASURE_ML_ENCODINGS    "B@:Q|B@:q"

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

static L8InitMLNetworkIMP gOrigInitMLNetwork;
static L8InitContextIMP gOrigInitContext;
static ptrdiff_t gEngineIvarOffset = -1;
static atomic_bool gHookedML;
static atomic_bool gHookedCtx;
static atomic_bool gAneInitFailed;
static atomic_bool gLoggedFailure;
static atomic_bool gLoggedSubstitution;
static os_unfair_lock gHookLock = OS_UNFAIR_LOCK_INIT;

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

/* ------------------------------------------------------------- swizzle A */

static BOOL l8_initMLNetwork(id self, SEL _cmd, uint64_t engine) {
    L8InitMLNetworkIMP orig = __atomic_load_n(&gOrigInitMLNetwork, __ATOMIC_ACQUIRE);
    if (orig == NULL) return NO;
    if (engine != L8_MEASURE_REQ_ANE) {
        return orig(self, _cmd, engine);
    }
    if (atomic_load(&gAneInitFailed)) {
        BOOL ok = orig(self, _cmd, L8_MEASURE_ENGINE_MPS);
        if (!atomic_exchange(&gLoggedSubstitution, true)) {
            os_log(OS_LOG_DEFAULT,
                   "l8measure: fallback raw_engine=%llu substitute=%llu result=%d",
                   (unsigned long long)L8_MEASURE_REQ_ANE,
                   (unsigned long long)L8_MEASURE_ENGINE_MPS, ok ? 1 : 0);
        }
        return ok;
    }
    BOOL ok = orig(self, _cmd, L8_MEASURE_REQ_ANE);
    if (!ok && !atomic_exchange(&gAneInitFailed, true) &&
        !atomic_exchange(&gLoggedFailure, true)) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8measure: engine %llu init returned NO; next engine-1 call uses %llu",
                     (unsigned long long)L8_MEASURE_REQ_ANE,
                     (unsigned long long)L8_MEASURE_ENGINE_MPS);
    }
    return ok;
}

/* ------------------------------------------------------------- swizzle B */

static BOOL l8_initContext(id self, SEL _cmd) {
    L8InitContextIMP orig = __atomic_load_n(&gOrigInitContext, __ATOMIC_ACQUIRE);
    if (orig == NULL) return NO;
    ptrdiff_t offset = __atomic_load_n(&gEngineIvarOffset, __ATOMIC_ACQUIRE);
    if (!atomic_load(&gAneInitFailed) || offset < 0) {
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
 * `expected` is one encoding, or several separated by '|'. Refuses to claim
 * success if the method is already pointing at replacement without a
 * recorded original IMP (prevents NULL orig calls on double load). */
static bool l8measure_encoding_accepted(const char *letters, const char *expected) {
    size_t len = strlen(letters);
    for (const char *p = expected; p != NULL && *p != '\0';) {
        const char *bar = strchr(p, '|');
        size_t n = bar ? (size_t)(bar - p) : strlen(p);
        if (n == len && strncmp(p, letters, n) == 0) return true;
        p = bar ? bar + 1 : NULL;
    }
    return false;
}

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
    if (!l8measure_encoding_accepted(letters, expected)) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8measure: %{public}s encoding is %{public}s, expected %{public}s; not hooked",
                     name, letters, expected);
        return false;
    }
    IMP current = method_getImplementation(method);
    if (current == NULL) return false;
    if (current == replacement) {
        return (__atomic_load_n(out_orig, __ATOMIC_ACQUIRE) != NULL);
    }
    /* Publish the original IMP before swapping so concurrent callers never see NULL. */
    __atomic_store_n(out_orig, current, __ATOMIC_RELEASE);
    IMP previous = method_setImplementation(method, replacement);
    if (previous == NULL || method_getImplementation(method) != replacement) {
        __atomic_store_n(out_orig, NULL, __ATOMIC_RELEASE);
        return false;
    }
    if (previous != current && previous != replacement) {
        __atomic_store_n(out_orig, previous, __ATOMIC_RELEASE);
    }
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
            /* The engine argument is a 64-bit integer: unsigned (Q) in the
             * headers this was written against, signed (q) in 24B156
             * SceneIntelligence. The hook only compares it with 1 and 5. */
            if (l8measure_swap(understanding, "initMLNetworkWithComputeEngine:", 3,
                               L8_MEASURE_ML_ENCODINGS, (IMP)l8_initMLNetwork,
                               (IMP *)&gOrigInitMLNetwork) &&
                __atomic_load_n(&gOrigInitMLNetwork, __ATOMIC_ACQUIRE) != NULL) {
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
                /* Publish ivar offset before swapping initContext. */
                __atomic_store_n(&gEngineIvarOffset, offset, __ATOMIC_RELEASE);
                if (l8measure_swap(network, "initContext", 2, "B@:",
                                   (IMP)l8_initContext, (IMP *)&gOrigInitContext) &&
                    __atomic_load_n(&gOrigInitContext, __ATOMIC_ACQUIRE) != NULL) {
                    atomic_store(&gHookedCtx, true);
                    hookedB = true;
                }
            }
        }
    }

    os_unfair_lock_unlock(&gHookLock);
    if (hookedA || hookedB) {
        os_log(OS_LOG_DEFAULT,
               "l8measure: failure-observed engine5 fallback armed mlNetwork=%d initContext=%d",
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
    if (!l8measure_marker_armed()) return;
    if (atomic_load(&gHookedML) && atomic_load(&gHookedCtx)) return;
    Dl_info info;
    if (dladdr((const void *)mh, &info) == 0 || info.dli_fname == NULL) return;
    if (!l8measure_path_is_relevant(info.dli_fname)) return;
    (void)l8measure_try_hook_classes(L8_MEASURE_UNDERSTANDING_CLASS,
                                     L8_MEASURE_NETWORK_CLASS);
}
#endif

static dispatch_once_t gInstallOnce;

static void l8measure_install_once(void) {
    if (!l8measure_marker_armed()) {
        return;
    }
    (void)l8measure_try_hook_classes(L8_MEASURE_UNDERSTANDING_CLASS,
                                     L8_MEASURE_NETWORK_CLASS);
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
