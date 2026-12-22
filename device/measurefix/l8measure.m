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
 * Both are swizzled, and only when BOTH of these gates say "hybrid marker
 * armed AND ANE unavailable":
 *
 *   1. Marker gate (lstat): <jbroot>/.liter8-hybrid27 must be a regular file,
 *      root-owned, not a symlink, not group/other writable. The jbroot comes
 *      from l8_jbroot_from_dso() with l8_jbroot_discover() as the fallback,
 *      the same shared helper the other device tweaks use.
 *   2. Capability gate (dispatch_once, cached): Espresso's own
 *      Espresso::hardware::supports_platform(0x2717), resolved via dlsym. It
 *      is the single function pre_validate_context consults for 0x2717, so
 *      this asks exactly the question the failing call asks. FAIL OPEN TO
 *      STOCK: if the symbol is missing or the probe cannot answer, the tweak
 *      does nothing.
 *
 * No board string, product type or OS version is consulted: a real A13 whose
 * ANE works gets supports_platform == true and stays byte-for-byte stock.
 *
 * The engine substitution is itself conservative:
 *   - initMLNetworkWithComputeEngine: only 0x2717 is rewritten to 5; every
 *     other value (0, 1, 2, 5, ...) is forwarded untouched.
 *   - initContext: only when the live ivar reads 0x2717. The ivar is found by
 *     class_getInstanceVariable("_engineType") + ivar_getOffset(), never a
 *     hardcoded offset; if it is missing, or its declared type is not an
 *     8-byte integer encoding, that swizzle is skipped. The original value is
 *     saved, 5 is written for the duration of the stock call, and it is
 *     restored when the call returns NO.
 *
 * Install is idempotent (dispatch_once plus a per-method "already swapped"
 * re-check), so a double load cannot double-swizzle. Scoped to Measure by
 * l8measure.plist.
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
#include <os/log.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include "../common/l8_jbroot.h"

#define L8_MEASURE_MARKER_REL      ".liter8-hybrid27"
#define L8_MEASURE_DEFAULT_MARKER  "/private/var/jb/.liter8-hybrid27"
#define L8_MEASURE_ENGINE_ANE      ((uint64_t)0x2717)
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

static L8InitMLNetworkIMP gOrigInitMLNetwork;
static L8InitContextIMP gOrigInitContext;

/* Resolved once at install and only read afterwards. */
static atomic_bool gSubstitute;

#ifdef LITER8_MEASURE_TEST
/* Host seam: there is no Espresso on macOS to answer the probe. */
static L8SupportsPlatformFN gTestSupportsPlatform;
#endif

/* ------------------------------------------------------------ marker gate */

static const char *l8measure_marker_path(void) {
#ifdef L8_MEASURE_MARKER
    return L8_MEASURE_MARKER;
#else
    static char s_marker[L8_JBROOT_SCRATCH_MAX];
    static dispatch_once_t s_once;
    dispatch_once(&s_once, ^{
        char jbroot[L8_JBROOT_SCRATCH_MAX];
        if (l8_jbroot_from_dso((const void *)&l8measure_marker_path, jbroot,
                               sizeof(jbroot), NULL) != 0 &&
            l8_jbroot_discover(jbroot, sizeof(jbroot), NULL) != 0) {
            snprintf(s_marker, sizeof(s_marker), "%s", L8_MEASURE_DEFAULT_MARKER);
            return;
        }
        if (l8_jbroot_join(s_marker, sizeof(s_marker), jbroot,
                           L8_MEASURE_MARKER_REL) != 0) {
            snprintf(s_marker, sizeof(s_marker), "%s", L8_MEASURE_DEFAULT_MARKER);
        }
    });
    return s_marker;
#endif
}

/* Root-owned regular file, not a symlink, not group/other writable. */
static bool l8measure_marker_armed(void) {
    struct stat st;
    const char *path = l8measure_marker_path();
    if (path == NULL || lstat(path, &st) != 0) return false;
    return S_ISREG(st.st_mode) && st.st_uid == (uid_t)L8_MEASURE_EXPECTED_UID &&
           (st.st_mode & (S_IWGRP | S_IWOTH)) == 0;
}

/* ------------------------------------------------------- capability probe */

/* True only when Espresso says the ANE platform is usable. A missing symbol
 * answers "usable", which keeps the tweak off (fail open to stock). */
static bool l8measure_ane_usable(void) {
#ifdef LITER8_MEASURE_TEST
    if (gTestSupportsPlatform != NULL) {
        return gTestSupportsPlatform((int)L8_MEASURE_ENGINE_ANE) != 0;
    }
#endif
    L8SupportsPlatformFN fn =
        (L8SupportsPlatformFN)dlsym(RTLD_DEFAULT, L8_MEASURE_SUPPORTS_PLATFORM_SYM);
    if (fn == NULL) {
        return true;
    }
    return fn((int)L8_MEASURE_ENGINE_ANE) != 0;
}

static void l8measure_decide(void) {
    bool substitute = false;
    if (l8measure_marker_armed()) {
        substitute = !l8measure_ane_usable();
    }
    atomic_store(&gSubstitute, substitute);
}

static bool l8measure_substituting(void) {
    return atomic_load(&gSubstitute);
}

/* ------------------------------------------------------------- swizzle A */

static BOOL l8_initMLNetwork(id self, SEL _cmd, uint64_t engine) {
    if (engine == L8_MEASURE_ENGINE_ANE && l8measure_substituting()) {
        return gOrigInitMLNetwork(self, _cmd, L8_MEASURE_ENGINE_MPS);
    }
    return gOrigInitMLNetwork(self, _cmd, engine);
}

/* ------------------------------------------------------------- swizzle B */

/* Set by l8measure_install_once when the ivar is usable. */
static ptrdiff_t gEngineIvarOffset = -1;

static BOOL l8_initContext(id self, SEL _cmd) {
    if (!l8measure_substituting() || gEngineIvarOffset < 0) {
        return gOrigInitContext(self, _cmd);
    }
    uint64_t *engine = (uint64_t *)((char *)(void *)self + gEngineIvarOffset);
    if (*engine != L8_MEASURE_ENGINE_ANE) {
        return gOrigInitContext(self, _cmd);
    }
    uint64_t saved = *engine;
    *engine = L8_MEASURE_ENGINE_MPS;
    BOOL ok = gOrigInitContext(self, _cmd);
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

/* Swaps one method in after checking exact arity and the type letters the
 * casts depend on. On a real swap the previous IMP is returned through
 * out_orig; when the method is already hooked it reports success and leaves
 * out_orig alone, so a second install cannot lose the original. */
static bool l8measure_swap(Class cls, const char *name, unsigned arguments,
                           const char *expected, IMP replacement, IMP *out_orig) {
    if (cls == Nil) return false;
    Method method = class_getInstanceMethod(cls, sel_registerName(name));
    if (method == NULL) return false;
    if (method_getNumberOfArguments(method) != arguments) {
        os_log_error(OS_LOG_DEFAULT, "l8measure: %{public}s has %u args, expected %u; not hooked",
                     name, method_getNumberOfArguments(method), arguments);
        return false;
    }
    char letters[64];
    l8measure_encoding_letters(method_getTypeEncoding(method), letters, sizeof(letters));
    if (strcmp(letters, expected) != 0) {
        os_log_error(OS_LOG_DEFAULT, "l8measure: %{public}s encoding is %{public}s, expected %{public}s; not hooked",
                     name, letters, expected);
        return false;
    }
    IMP current = method_getImplementation(method);
    if (current == replacement) return true;
    method_setImplementation(method, replacement);
    if (method_getImplementation(method) != replacement) return false;
    if (out_orig != NULL) *out_orig = current;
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

static void l8measure_install_once(void) {
    l8measure_decide();
    if (!l8measure_substituting()) return;

    Class understanding = objc_lookUpClass(L8_MEASURE_UNDERSTANDING_CLASS);
    IMP origML = NULL;
    bool hookedA = l8measure_swap(understanding, "initMLNetworkWithComputeEngine:", 3,
                                 "B@:Q", (IMP)l8_initMLNetwork, &origML);
    if (hookedA && origML != NULL && gOrigInitMLNetwork == NULL) {
        gOrigInitMLNetwork = (L8InitMLNetworkIMP)origML;
    }

    Class network = objc_lookUpClass(L8_MEASURE_NETWORK_CLASS);
    ptrdiff_t offset = l8measure_engine_ivar_offset(network);
    bool hookedB = false;
    if (offset >= 0) {
        IMP origCtx = NULL;
        hookedB = l8measure_swap(network, "initContext", 2, "B@:",
                                 (IMP)l8_initContext, &origCtx);
        if (hookedB) {
            if (origCtx != NULL && gOrigInitContext == NULL) {
                gOrigInitContext = (L8InitContextIMP)origCtx;
            }
            gEngineIvarOffset = offset;
        }
    }

    os_log(OS_LOG_DEFAULT, "l8measure: engine5 substitution installed mlNetwork=%d initContext=%d",
           hookedA ? 1 : 0, hookedB ? 1 : 0);
}

static dispatch_once_t gInstallOnce;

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
