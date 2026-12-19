/*
 * l8roothidehooks.dylib - Pure-ObjC, PPL-safe RootHide daemon hiding hooks
 * for SpringBoard and lsd.
 *
 * Scoped strictly to SpringBoard and lsd (l8roothidehooks.plist + runtime
 * progname check). Uses ONLY Objective-C method_setImplementation with exact
 * argument-count and stripped type-encoding verification (zero MSHookFunction,
 * zero executable-page writes -> safe on both A13 TXM and A12 PPL 22H390).
 *
 * Strictly marker-gated per-call by <jbroot>/.liter8-roothide-hooks (root-owned,
 * regular file, non-group/other-writable, discovered via l8_jbroot_from_dso()).
 * Removing that marker over SSH immediately reverts SpringBoard and lsd to
 * 100% stock pass-through behavior without needing a DFU trip.
 *
 * Zero jbserver dependency: resolves caller PIDs via proc_pidpath() and checks
 * the shared pure-C blacklist / RootHideConfig.plist policy in lhook_blacklist.h.
 */
#import <Foundation/Foundation.h>
#import <objc/message.h>
#import <objc/runtime.h>

#include <errno.h>
#include <limits.h>
#include <os/log.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../common/l8_jbroot.h"
#include "../launchdhook/lhook_blacklist.h"

extern int proc_pidpath(int pid, void *buffer, uint32_t buffersize);

#define L8_RH_LOAD_IMP(var) \
    ((IMP)__atomic_load_n((void *const *)&(var), __ATOMIC_ACQUIRE))

#ifndef L8_RH_CLS_SNAP
#define L8_RH_CLS_SNAP        "XBSnapshotContainerIdentity"
#endif
#ifndef L8_RH_CLS_APP_LIB
#define L8_RH_CLS_APP_LIB     "FBSApplicationLibrary"
#endif
#ifndef L8_RH_CLS_SYS_SVC
#define L8_RH_CLS_SYS_SVC     "FBSystemService"
#endif
#ifndef L8_RH_CLS_BS_CONN
#define L8_RH_CLS_BS_CONN     "BSServiceConnection"
#endif
#ifndef L8_RH_CLS_LS_WS
#define L8_RH_CLS_LS_WS       "LSApplicationWorkspace"
#endif
#ifndef L8_RH_CLS_LS_PROXY
#define L8_RH_CLS_LS_PROXY    "LSApplicationProxy"
#endif
#ifndef L8_RH_CLS_URL_OV
#define L8_RH_CLS_URL_OV      "_LSURLOverride"
#endif
#ifndef L8_RH_CLS_CAN_OPEN
#define L8_RH_CLS_CAN_OPEN    "_LSCanOpenURLManager"
#endif
#ifndef L8_RH_CLS_OPEN_CLIENT
#define L8_RH_CLS_OPEN_CLIENT "_LSDOpenClient"
#endif
#ifndef L8_RH_CLS_CM_WAKE
#define L8_RH_CLS_CM_WAKE     "CMWakeGestureManager"
#endif

static pthread_mutex_t gL8RhSwizzleLock = PTHREAD_MUTEX_INITIALIZER;

/* Associated-object tag keys for per-request hiding within SpringBoard and lsd. */
static const char kL8DenyQueryTagKey = 0;
static const char kL8BlockSchemeTagKey = 0;

/* SpringBoard original IMPs */
static IMP gOrigSnapshotContainerPath = NULL;
static IMP gOrigAppInfoForBundleID = NULL;
static IMP gOrigSBOpenApplication = NULL;
static IMP gOrigCMWakeToPropertyC = NULL;
static IMP gOrigCMWakeToState = NULL;

/* lsd original IMPs */
static IMP gOrigURLOverrideInit = NULL;
static IMP gOrigGetIsURL = NULL;
static IMP gOrigCanOpenURL = NULL;
static IMP gOrigLSDOpenApp = NULL;
static IMP gOrigLSDOpenURLFileHandle = NULL;
static IMP gOrigLSDOpenURLOptions = NULL;

/* Re-entrancy guard when our own lsd hook queries LSApplicationWorkspace. */
static __thread int gL8InSchemeLookup = 0;

/* Reusable DSO-first jbroot cache helper (tested directly in host self-tests). */
typedef int (*l8_rh_jbroot_lookup_fn)(const void *addr, char *out, size_t out_size, int *out_is_rh);

typedef struct {
    pthread_once_t dso_once;
    int dso_ready;
    int dso_is_roothide;
    char dso_jbroot[L8_JBROOT_SCRATCH_MAX];
    size_t dso_jbroot_len;
    char dso_marker_path[L8_JBROOT_SCRATCH_MAX];
    int dso_marker_ready;
    char dso_hybrid27_marker_path[L8_JBROOT_SCRATCH_MAX];
    int dso_hybrid27_marker_ready;
    pthread_mutex_t disc_lock;
    int disc_ready;
    int disc_is_roothide;
    char disc_jbroot[L8_JBROOT_SCRATCH_MAX];
    size_t disc_jbroot_len;
} l8_rh_jbroot_cache_t;

#define L8_RH_JBROOT_CACHE_INIT { \
    .dso_once = PTHREAD_ONCE_INIT, \
    .dso_ready = 0, \
    .dso_is_roothide = 0, \
    .dso_jbroot = {0}, \
    .dso_jbroot_len = 0, \
    .dso_marker_path = {0}, \
    .dso_marker_ready = 0, \
    .dso_hybrid27_marker_path = {0}, \
    .dso_hybrid27_marker_ready = 0, \
    .disc_lock = PTHREAD_MUTEX_INITIALIZER, \
    .disc_ready = 0, \
    .disc_is_roothide = 0, \
    .disc_jbroot = {0}, \
    .disc_jbroot_len = 0, \
}

static void l8_rh_populate_dso_cache(
    l8_rh_jbroot_cache_t *cache,
    l8_rh_jbroot_lookup_fn dso_lookup,
    const void *addr_in_image
) {
    char jbroot[L8_JBROOT_SCRATCH_MAX];
    int is_rh = 0;
    if (!dso_lookup || dso_lookup(addr_in_image, jbroot, sizeof(jbroot), &is_rh) != 0) {
        return;
    }
    size_t len = strlen(jbroot);
    if (len == 0 || len >= sizeof(cache->dso_jbroot)) {
        return;
    }
    memcpy(cache->dso_jbroot, jbroot, len + 1);
    cache->dso_jbroot_len = len;
    cache->dso_is_roothide = is_rh;
    if (l8_jbroot_join(cache->dso_marker_path, sizeof(cache->dso_marker_path),
                       jbroot, ".liter8-roothide-hooks") == 0) {
        cache->dso_marker_ready = 1;
    }
    if (l8_jbroot_join(cache->dso_hybrid27_marker_path, sizeof(cache->dso_hybrid27_marker_path),
                       jbroot, ".liter8-hybrid27") == 0) {
        cache->dso_hybrid27_marker_ready = 1;
    }
    __atomic_store_n(&cache->dso_ready, 1, __ATOMIC_RELEASE);
}

static int l8_rh_copy_cached_disc(
    l8_rh_jbroot_cache_t *cache,
    char *out,
    size_t out_size,
    int *out_is_roothide
) {
    if (__atomic_load_n(&cache->disc_ready, __ATOMIC_ACQUIRE) == 0) {
        return -1;
    }
    pthread_mutex_lock(&cache->disc_lock);
    int rc = -1;
    if (cache->disc_ready) {
        if (l8_jbroot_copy_out(out, out_size, cache->disc_jbroot, cache->disc_jbroot_len) == 0) {
            if (out_is_roothide) *out_is_roothide = cache->disc_is_roothide;
            rc = 0;
        }
    }
    pthread_mutex_unlock(&cache->disc_lock);
    return rc;
}

static int l8_rh_discover_and_cache(
    l8_rh_jbroot_cache_t *cache,
    char *out,
    size_t out_size,
    int *out_is_roothide
) {
    if (l8_rh_copy_cached_disc(cache, out, out_size, out_is_roothide) == 0) {
        return 0;
    }
    char jbroot[L8_JBROOT_SCRATCH_MAX];
    int is_rh = 0;
    if (l8_jbroot_discover(jbroot, sizeof(jbroot), &is_rh) != 0) {
        return -1;
    }
    size_t len = strlen(jbroot);
    if (len > 0 && len < sizeof(cache->disc_jbroot)) {
        pthread_mutex_lock(&cache->disc_lock);
        if (!cache->disc_ready) {
            memcpy(cache->disc_jbroot, jbroot, len + 1);
            cache->disc_jbroot_len = len;
            cache->disc_is_roothide = is_rh;
            __atomic_store_n(&cache->disc_ready, 1, __ATOMIC_RELEASE);
        }
        pthread_mutex_unlock(&cache->disc_lock);
    }
    if (out_is_roothide) *out_is_roothide = is_rh;
    return l8_jbroot_copy_out(out, out_size, jbroot, len);
}

#ifdef LITER8_ROOTHIDEHOOKS_TEST
static const char *gL8TestProgname = NULL;
static char gL8TestJBRoot[L8_JBROOT_SCRATCH_MAX] = {0};
static int gL8TestIsRoothide = 1;
static pid_t gL8TestMockPid = -1;
static char gL8TestMockPidPath[PATH_MAX] = {0};
static int gL8TestRequireRootOwner = 0;

static const char *l8_rh_progname(void) {
    return gL8TestProgname ? gL8TestProgname : getprogname();
}

static int l8_rh_get_jbroot(char *out, size_t out_size, int *out_is_roothide) {
    if (gL8TestJBRoot[0] == '\0') {
        errno = ENOENT;
        return -1;
    }
    if (l8_jbroot_copy_out(out, out_size, gL8TestJBRoot, strlen(gL8TestJBRoot)) != 0) {
        return -1;
    }
    if (out_is_roothide) *out_is_roothide = gL8TestIsRoothide;
    return 0;
}

static int l8_rh_pidpath(pid_t pid, char *buf, size_t buf_size) {
    if (pid > 0 && pid == gL8TestMockPid && gL8TestMockPidPath[0] != '\0') {
        size_t len = strlen(gL8TestMockPidPath);
        if (len >= buf_size) return -1;
        memcpy(buf, gL8TestMockPidPath, len + 1);
        return (int)len;
    }
    return proc_pidpath((int)pid, buf, (uint32_t)buf_size);
}

static int l8_rh_marker_uid_ok(uid_t uid) {
    return gL8TestRequireRootOwner ? (uid == 0u) : 1;
}

static BOOL l8_rh_marker_path_trusted(const char *marker);
#else
static l8_rh_jbroot_cache_t gL8JBRootCache = L8_RH_JBROOT_CACHE_INIT;

static const char *l8_rh_progname(void) {
    return getprogname();
}

static int l8_rh_dso_lookup_adapter(const void *addr, char *out, size_t out_size, int *out_is_rh) {
    return l8_jbroot_from_dso(addr, out, out_size, out_is_rh);
}

static void l8_rh_init_dso_jbroot(void) {
    l8_rh_populate_dso_cache(&gL8JBRootCache, l8_rh_dso_lookup_adapter,
                             (const void *)&l8_rh_init_dso_jbroot);
}

static int l8_rh_get_jbroot(char *out, size_t out_size, int *out_is_roothide) {
    pthread_once(&gL8JBRootCache.dso_once, l8_rh_init_dso_jbroot);
    if (__atomic_load_n(&gL8JBRootCache.dso_ready, __ATOMIC_ACQUIRE) != 0) {
        if (out_is_roothide) *out_is_roothide = gL8JBRootCache.dso_is_roothide;
        return l8_jbroot_copy_out(out, out_size, gL8JBRootCache.dso_jbroot,
                                  gL8JBRootCache.dso_jbroot_len);
    }
    return l8_rh_discover_and_cache(&gL8JBRootCache, out, out_size, out_is_roothide);
}

static int l8_rh_pidpath(pid_t pid, char *buf, size_t buf_size) {
    if (pid <= 0) return -1;
    return proc_pidpath((int)pid, buf, (uint32_t)buf_size);
}

static int l8_rh_marker_uid_ok(uid_t uid) {
    return uid == 0u;
}
#endif

static BOOL l8_rh_marker_path_trusted(const char *marker) {
    if (!marker || marker[0] == '\0') {
        return NO;
    }
    struct stat st;
    if (lstat(marker, &st) != 0 || !S_ISREG(st.st_mode) ||
        !l8_rh_marker_uid_ok(st.st_uid) ||
        (st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        return NO;
    }
    return YES;
}

/* Per-call fail-closed marker check: requires a root-owned, non-symlink regular
 * file at <jbroot>/.liter8-roothide-hooks that is not group- or other-writable.
 * Uses the cached DSO jbroot path (dladdr runs at most once per process). */
static BOOL l8_rh_marker_armed(char *jbroot_out, size_t jbroot_size, int *out_is_roothide) {
#ifndef LITER8_ROOTHIDEHOOKS_TEST
    pthread_once(&gL8JBRootCache.dso_once, l8_rh_init_dso_jbroot);
    if (__atomic_load_n(&gL8JBRootCache.dso_ready, __ATOMIC_ACQUIRE) != 0 &&
        gL8JBRootCache.dso_marker_ready) {
        if (!l8_rh_marker_path_trusted(gL8JBRootCache.dso_marker_path)) {
            return NO;
        }
        if (jbroot_out && jbroot_size > 0) {
            if (l8_jbroot_copy_out(jbroot_out, jbroot_size,
                                   gL8JBRootCache.dso_jbroot,
                                   gL8JBRootCache.dso_jbroot_len) != 0) {
                return NO;
            }
        }
        if (out_is_roothide) {
            *out_is_roothide = gL8JBRootCache.dso_is_roothide;
        }
        return YES;
    }
#endif
    char jbroot[L8_JBROOT_SCRATCH_MAX];
    int is_rh = 0;
    if (l8_rh_get_jbroot(jbroot, sizeof(jbroot), &is_rh) != 0) {
        return NO;
    }
    char marker[L8_JBROOT_SCRATCH_MAX];
    if (l8_jbroot_join(marker, sizeof(marker), jbroot, ".liter8-roothide-hooks") != 0) {
        return NO;
    }
    if (!l8_rh_marker_path_trusted(marker)) {
        return NO;
    }
    if (jbroot_out && jbroot_size > 0) {
        if (l8_jbroot_copy_out(jbroot_out, jbroot_size, jbroot, strlen(jbroot)) != 0) {
            return NO;
        }
    }
    if (out_is_roothide) {
        *out_is_roothide = is_rh;
    }
    return YES;
}

/* Per-call fail-closed marker check for hybrid iOS 27 on 22H390 SpringBoard
 * compatibility guards (separate from .liter8-roothide-hooks so non-hybrid
 * RootHide boots remain 100% stock pass-through). */
static BOOL l8_rh_hybrid27_marker_armed(void) {
#ifndef LITER8_ROOTHIDEHOOKS_TEST
    pthread_once(&gL8JBRootCache.dso_once, l8_rh_init_dso_jbroot);
    if (__atomic_load_n(&gL8JBRootCache.dso_ready, __ATOMIC_ACQUIRE) != 0 &&
        gL8JBRootCache.dso_hybrid27_marker_ready) {
        return l8_rh_marker_path_trusted(gL8JBRootCache.dso_hybrid27_marker_path);
    }
#endif
    char jbroot[L8_JBROOT_SCRATCH_MAX];
    if (l8_rh_get_jbroot(jbroot, sizeof(jbroot), NULL) != 0) {
        return NO;
    }
    char marker[L8_JBROOT_SCRATCH_MAX];
    if (l8_jbroot_join(marker, sizeof(marker), jbroot, ".liter8-hybrid27") != 0) {
        return NO;
    }
    return l8_rh_marker_path_trusted(marker);
}

/* On hybrid iOS 27 (24B156) over 22H390 A12 AOP/SPU, CMWakeGestureManager
 * +toPropertyC: (CMWakeGesturePhone.mm:591) hits assert(false) / SIGABRT when
 * an unrecognized wake-gesture state >= 12 arrives, crashing SpringBoard into
 * Safe Mode. When .liter8-hybrid27 is armed, map out-of-range states >= 12 to
 * 0 (unknown) while preserving 0..11 and stock pass-through otherwise. */
static NSInteger l8_sb_cm_toPropertyC(id self, SEL _cmd, unsigned char state) {
    IMP origIMP = L8_RH_LOAD_IMP(gOrigCMWakeToPropertyC);
    if (!origIMP) return 0;
    if (state >= 12u && l8_rh_hybrid27_marker_armed()) {
        return 0;
    }
    return ((NSInteger (*)(id, SEL, unsigned char))origIMP)(self, _cmd, state);
}

static NSInteger l8_sb_cm_toState(id self, SEL _cmd, unsigned char state) {
    IMP origIMP = L8_RH_LOAD_IMP(gOrigCMWakeToState);
    if (!origIMP) return 0;
    if (state >= 12u && l8_rh_hybrid27_marker_armed()) {
        return 0;
    }
    return ((NSInteger (*)(id, SEL, unsigned char))origIMP)(self, _cmd, state);
}

static BOOL l8_rh_pid_is_blacklisted(pid_t pid, const char *jbroot) {
    if (pid <= 1 || !jbroot || jbroot[0] == '\0') {
        return NO;
    }
    char path[PATH_MAX];
    if (l8_rh_pidpath(pid, path, sizeof(path)) <= 0) {
        return NO;
    }
    return lhook_is_blacklisted(path, jbroot) ? YES : NO;
}

/* Matches upstream libroothider APPLE_INTERNAL_IDENTIFIERS. */
static BOOL l8_rh_is_apple_internal_id(const char *ident) {
    if (!ident) return NO;
    static const char *const k_internal[] = {
        "com.apple.atrun",
        "com.apple.kdumpd",
        "com.apple.Terminal",
    };
    for (size_t i = 0; i < sizeof(k_internal) / sizeof(k_internal[0]); i++) {
        if (strcmp(ident, k_internal[i]) == 0) return YES;
    }
    return NO;
}

/* Known jailbreak / sensitive application identifiers hidden from blacklisted callers. */
static BOOL l8_rh_is_sensitive_app_id(const char *ident) {
    if (!ident) return NO;
    static const char *const k_sensitive[] = {
        "org.coolstar.SileoStore",
        "com.roothide.manager",
        "com.roothide.patcher",
        "wiki.qaq.umbra.patcher",
        "xyz.willy.Zebra",
        "com.opa334.TrollStore",
        "com.opa334.TrollStoreLite",
        "com.opa334.Dopamine",
        "com.opa334.Dopamine.roothide",
        "com.opa334.Dopamine-roothide",
        "com.tigisoftware.Filza",
        "com.icraze.gtatracker",
        "com.Alfie.TrollInstallerX",
        "ws.hbang.Terminal",
        "ru.domo.cocoatop64",
        "wiki.qaq.irisin",
        "wiki.qaq.iGhostVT",
    };
    for (size_t i = 0; i < sizeof(k_sensitive) / sizeof(k_sensitive[0]); i++) {
        if (strcmp(ident, k_sensitive[i]) == 0) return YES;
    }
    return NO;
}

/* Known jailbreak URL schemes blocked for blacklisted callers even if the
 * corresponding app is not currently registered in LaunchServices. */
static BOOL l8_rh_is_known_jb_scheme(const char *scheme) {
    if (!scheme || scheme[0] == '\0') return NO;
    static const char *const k_schemes[] = {
        "sileo",
        "cydia",
        "zbra",
        "filza",
        "undecimus",
        "activator",
        "roothide",
        "roothidepatcher",
        "apple-magnifier",
        "irisin",
        "ighostvt",
    };
    for (size_t i = 0; i < sizeof(k_schemes) / sizeof(k_schemes[0]); i++) {
        if (strcasecmp(scheme, k_schemes[i]) == 0) return YES;
    }
    return NO;
}

/* True if path lies inside the active jbroot, /var/jb, any .jbroot-* tree, or
 * a TrollStore-marked removable bundle. */
static BOOL l8_rh_is_jailbreak_bundle_path(const char *path, const char *jbroot) {
    if (!path || path[0] == '\0') return NO;

    if (jbroot && jbroot[0] != '\0') {
        size_t jlen = l8_jbroot_trimmed_len(jbroot);
        if (strncmp(path, jbroot, jlen) == 0 && (path[jlen] == '/' || path[jlen] == '\0')) {
            return YES;
        }
        /* Handle /var vs /private/var twin prefix. */
        if (strncmp(jbroot, "/private/var/", 13u) == 0) {
            const char *twin = jbroot + 8;
            size_t tlen = l8_jbroot_trimmed_len(twin);
            if (strncmp(path, twin, tlen) == 0 && (path[tlen] == '/' || path[tlen] == '\0')) {
                return YES;
            }
        }
    }

    if (strstr(path, "/.jbroot-") != NULL) return YES;
    if (strncmp(path, "/var/jb", 7u) == 0 && (path[7] == '/' || path[7] == '\0')) return YES;
    if (strncmp(path, "/private/var/jb", 15u) == 0 && (path[15] == '/' || path[15] == '\0')) return YES;

    /* Check TrollStore marker sibling (<container>/_TrollStore) for removable bundles. */
    char bundle_path[L8_JBROOT_SCRATCH_MAX];
    if (lhook_extract_app_bundle(path, bundle_path, sizeof(bundle_path), NULL, 0) == 0) {
        char *slash = strrchr(bundle_path, '/');
        if (slash && slash > bundle_path) {
            *slash = '\0';
            char ts_marker[L8_JBROOT_SCRATCH_MAX];
            if (l8_jbroot_join(ts_marker, sizeof(ts_marker), bundle_path, "_TrollStore") == 0) {
                struct stat st;
                if (lstat(ts_marker, &st) == 0) {
                    return YES;
                }
            }
            if (l8_jbroot_join(ts_marker, sizeof(ts_marker), bundle_path, "_TrollStoreLite") == 0) {
                struct stat st;
                if (lstat(ts_marker, &st) == 0) {
                    return YES;
                }
            }
        }
    }
    return NO;
}

static BOOL l8_rh_is_jailbreak_url_scheme(NSString *scheme, const char *jbroot) {
    if (![scheme isKindOfClass:[NSString class]] || scheme.length == 0) {
        return NO;
    }
    const char *cscheme = [scheme UTF8String];
    if (l8_rh_is_known_jb_scheme(cscheme)) {
        return YES;
    }
    if (gL8InSchemeLookup > 0) {
        return NO;
    }
    Class wsCls = objc_lookUpClass(L8_RH_CLS_LS_WS);
    SEL defaultSel = sel_registerName("defaultWorkspace");
    SEL availSel = sel_registerName("applicationsAvailableForHandlingURLScheme:");
    if (wsCls == Nil || ![wsCls respondsToSelector:defaultSel]) {
        return NO;
    }
    id ws = ((id (*)(id, SEL))objc_msgSend)((id)wsCls, defaultSel);
    if (ws == nil || ![ws respondsToSelector:availSel]) {
        return NO;
    }
    gL8InSchemeLookup++;
    NSArray *apps = ((id (*)(id, SEL, id))objc_msgSend)(ws, availSel, scheme);
    gL8InSchemeLookup--;
    if (![apps isKindOfClass:[NSArray class]]) {
        return NO;
    }
    SEL bundleURLSel = sel_registerName("bundleURL");
    SEL bundleIDSel = sel_registerName("bundleIdentifier");
    for (id app in apps) {
        if ([app respondsToSelector:bundleIDSel]) {
            id bid = ((id (*)(id, SEL))objc_msgSend)(app, bundleIDSel);
            if ([bid isKindOfClass:[NSString class]] &&
                l8_rh_is_sensitive_app_id([(NSString *)bid UTF8String])) {
                return YES;
            }
        }
        if ([app respondsToSelector:bundleURLSel]) {
            id url = ((id (*)(id, SEL))objc_msgSend)(app, bundleURLSel);
            if ([url isKindOfClass:[NSURL class]]) {
                NSString *p = [(NSURL *)url path];
                if (p && l8_rh_is_jailbreak_bundle_path([p fileSystemRepresentation], jbroot)) {
                    return YES;
                }
            }
        }
    }
    return NO;
}

/* Strip frame-offset digits from an ObjC type encoding. */
static BOOL l8_rh_encoding_letters(const char *encoding, char *out, size_t size) {
    if (encoding == NULL || out == NULL || size == 0) return NO;
    size_t n = 0;
    for (const char *p = encoding; *p != '\0'; p++) {
        if (*p >= '0' && *p <= '9') continue;
        if (n + 1 >= size) {
            out[0] = '\0';
            return NO;
        }
        out[n++] = *p;
    }
    out[n] = '\0';
    return n > 0;
}

/* Guarded method_setImplementation swizzle: checks method existence, exact arg
 * count, and stripped type-encoding match before updating the IMP. */
static BOOL l8_rh_swap_any(Method method, const char *name, unsigned arguments,
                           const char *const *candidates, unsigned candidate_count,
                           IMP replacement, IMP *original) {
    if (method == NULL || replacement == NULL || original == NULL ||
        candidates == NULL || candidate_count == 0) {
        return NO;
    }
    if (method_getNumberOfArguments(method) != arguments) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8roothidehooks: %{public}s arg count is %u, expected %u; not hooked",
                     name ? name : "?", method_getNumberOfArguments(method), arguments);
        return NO;
    }
    char letters[160];
    if (!l8_rh_encoding_letters(method_getTypeEncoding(method), letters, sizeof(letters))) {
        return NO;
    }
    BOOL matched = NO;
    for (unsigned i = 0; i < candidate_count; i++) {
        if (candidates[i] != NULL && strcmp(letters, candidates[i]) == 0) {
            matched = YES;
            break;
        }
    }
    if (!matched) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8roothidehooks: %{public}s encoding is %{public}s, expected %{public}s; not hooked",
                     name ? name : "?", letters, candidates[0] ? candidates[0] : "?");
        return NO;
    }

    pthread_mutex_lock(&gL8RhSwizzleLock);
    IMP current = method_getImplementation(method);
    if (current == replacement) {
        pthread_mutex_unlock(&gL8RhSwizzleLock);
        return YES;
    }
    __atomic_store_n((void **)original, (void *)current, __ATOMIC_RELEASE);
    IMP prev = method_setImplementation(method, replacement);
    if (prev != NULL && prev != current && prev != replacement) {
        __atomic_store_n((void **)original, (void *)prev, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&gL8RhSwizzleLock);
    return YES;
}

static BOOL l8_rh_swap_exact(Method method, const char *name, unsigned arguments,
                             const char *expected, IMP replacement, IMP *original) {
    return l8_rh_swap_any(method, name, arguments, &expected, 1, replacement, original);
}

/* ============================================================ SpringBoard */

static NSString *l8_sb_snapshotContainerPath(id self, SEL _cmd) {
    IMP origIMP = L8_RH_LOAD_IMP(gOrigSnapshotContainerPath);
    if (!origIMP) return nil;
    NSString *path = ((NSString *(*)(id, SEL))origIMP)(self, _cmd);

    char jbroot[L8_JBROOT_SCRATCH_MAX];
    int is_rh = 0;
    if (![path isKindOfClass:[NSString class]] ||
        !l8_rh_marker_armed(jbroot, sizeof(jbroot), &is_rh) || !is_rh) {
        return path;
    }

    static NSString *const kSnapPrefix1 = @"/var/mobile/Library/SplashBoard/Snapshots/";
    static NSString *const kSnapPrefix2 = @"/private/var/mobile/Library/SplashBoard/Snapshots/";
    NSString *rel = nil;
    if ([path hasPrefix:kSnapPrefix1]) {
        rel = [path substringFromIndex:1]; /* "var/mobile/..." */
    } else if ([path hasPrefix:kSnapPrefix2]) {
        rel = [path substringFromIndex:9]; /* "var/mobile/..." */
    }
    if (!rel) return path;

    NSString *bid = nil;
    SEL bidSel = sel_registerName("bundleIdentifier");
    if ([self respondsToSelector:bidSel]) {
        id raw = ((id (*)(id, SEL))objc_msgSend)(self, bidSel);
        if ([raw isKindOfClass:[NSString class]]) {
            bid = (NSString *)raw;
        }
    }
    if (!bid || bid.length == 0) return path;

    if (![bid hasPrefix:@"com.apple."] || l8_rh_is_apple_internal_id([bid UTF8String])) {
        char redirected[L8_JBROOT_SCRATCH_MAX];
        if (l8_jbroot_join(redirected, sizeof(redirected), jbroot, [rel UTF8String]) == 0) {
            return [NSString stringWithUTF8String:redirected];
        }
    }
    return path;
}

static id l8_sb_applicationInfoForBundleIdentifier(id self, SEL _cmd, NSString *bundleIdentifier) {
    IMP origIMP = L8_RH_LOAD_IMP(gOrigAppInfoForBundleID);
    if (!origIMP) return nil;
    id result = ((id (*)(id, SEL, id))origIMP)(self, _cmd, bundleIdentifier);

    if (![bundleIdentifier isKindOfClass:[NSString class]]) {
        return result;
    }
    NSNumber *tag = objc_getAssociatedObject(bundleIdentifier, &kL8DenyQueryTagKey);
    if (!tag || ![tag boolValue]) {
        return result;
    }

    char jbroot[L8_JBROOT_SCRATCH_MAX];
    if (!l8_rh_marker_armed(jbroot, sizeof(jbroot), NULL)) {
        return result;
    }

    if (l8_rh_is_sensitive_app_id([bundleIdentifier UTF8String])) {
        return nil;
    }
    if (result != nil) {
        SEL exeSel = sel_registerName("executableURL");
        if ([result respondsToSelector:exeSel]) {
            id url = ((id (*)(id, SEL))objc_msgSend)(result, exeSel);
            if ([url isKindOfClass:[NSURL class]]) {
                NSString *p = [(NSURL *)url path];
                if (p && l8_rh_is_jailbreak_bundle_path([p fileSystemRepresentation], jbroot)) {
                    return nil;
                }
            }
        }
    }
    return result;
}

static pid_t l8_sb_current_remote_pid(void) {
    Class connCls = objc_lookUpClass(L8_RH_CLS_BS_CONN);
    SEL ctxSel = sel_registerName("currentContext");
    SEL procSel = sel_registerName("remoteProcess");
    if (connCls == Nil || ![connCls respondsToSelector:ctxSel]) {
        return -1;
    }
    id ctx = ((id (*)(id, SEL))objc_msgSend)((id)connCls, ctxSel);
    if (ctx == nil || ![ctx respondsToSelector:procSel]) {
        return -1;
    }
    id remote = ((id (*)(id, SEL))objc_msgSend)(ctx, procSel);
    if (remote == nil) {
        return -1;
    }
    SEL pidSel = sel_registerName("pid");
    if ([remote respondsToSelector:pidSel]) {
        return ((pid_t (*)(id, SEL))objc_msgSend)(remote, pidSel);
    }
    @try {
        id num = [remote valueForKey:@"_pid"];
        if ([num isKindOfClass:[NSNumber class]]) {
            return (pid_t)[(NSNumber *)num intValue];
        }
    } @catch (NSException *ignored) {
        (void)ignored;
    }
    return -1;
}

static void l8_sb_openApplication(id self, SEL _cmd, NSString *bundleIdentifier,
                                  id options, id originator, id requestID, id completion) {
    IMP origIMP = L8_RH_LOAD_IMP(gOrigSBOpenApplication);
    if (!origIMP) return;

    char jbroot[L8_JBROOT_SCRATCH_MAX];
    BOOL tagged = NO;
    NSString *effectiveID = bundleIdentifier;
    if ([bundleIdentifier isKindOfClass:[NSString class]] &&
        l8_rh_marker_armed(jbroot, sizeof(jbroot), NULL)) {
        pid_t caller = l8_sb_current_remote_pid();
        if (caller > 1 && l8_rh_pid_is_blacklisted(caller, jbroot)) {
            /* Tag a fresh mutable copy so we never mutate shared constant NSStrings. */
            effectiveID = [[bundleIdentifier mutableCopy] autorelease];
            objc_setAssociatedObject(effectiveID, &kL8DenyQueryTagKey,
                                     @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            tagged = YES;
        }
    }

    ((void (*)(id, SEL, id, id, id, id, id))origIMP)(
        self, _cmd, effectiveID, options, originator, requestID, completion);

    if (tagged) {
        objc_setAssociatedObject(effectiveID, &kL8DenyQueryTagKey,
                                 nil, OBJC_ASSOCIATION_ASSIGN);
    }
}

/* ==================================================================== lsd */

static id l8_lsd_urlOverrideInit(id self, SEL _cmd, NSURL *url) {
    IMP origIMP = L8_RH_LOAD_IMP(gOrigURLOverrideInit);
    if (!origIMP) return nil;
    if ([url isKindOfClass:[NSURL class]] &&
        l8_rh_marker_armed(NULL, 0, NULL)) {
        NSNumber *tag = objc_getAssociatedObject(url, &kL8BlockSchemeTagKey);
        if (tag && [tag boolValue]) {
            [self release];
            return nil;
        }
    }
    return ((id (*)(id, SEL, id))origIMP)(self, _cmd, url);
}

static id l8_lsd_getIsURL(id self, SEL _cmd, NSURL *url, BOOL *pCheckable, BOOL *pHasHandler) {
    IMP origIMP = L8_RH_LOAD_IMP(gOrigGetIsURL);
    if (!origIMP) return nil;

    BOOL checkable = NO;
    BOOL hasHandler = NO;
    id result = ((id (*)(id, SEL, id, BOOL *, BOOL *))origIMP)(
        self, _cmd, url, &checkable, &hasHandler);

    if ((checkable || hasHandler) &&
        [url isKindOfClass:[NSURL class]] &&
        l8_rh_marker_armed(NULL, 0, NULL)) {
        NSNumber *tag = objc_getAssociatedObject(url, &kL8BlockSchemeTagKey);
        if (tag && [tag boolValue]) {
            checkable = NO;
            hasHandler = NO;
        }
    }

    if (pCheckable) *pCheckable = checkable;
    if (pHasHandler) *pHasHandler = hasHandler;
    return result;
}

static pid_t l8_lsd_connection_pid(id conn) {
    if (conn == nil) return -1;
    SEL pidSel = sel_registerName("processIdentifier");
    if ([conn respondsToSelector:pidSel]) {
        return ((pid_t (*)(id, SEL))objc_msgSend)(conn, pidSel);
    }
    return -1;
}

static id l8_lsd_client_connection(id client) {
    if (client == nil) return nil;
    SEL connSel = sel_registerName("XPCConnection");
    if ([client respondsToSelector:connSel]) {
        return ((id (*)(id, SEL))objc_msgSend)(client, connSel);
    }
    return nil;
}

static BOOL l8_lsd_canOpenURL(id self, SEL _cmd, NSURL *url, BOOL isPublic,
                              BOOL isPrivate, id connection, NSError **perror) {
    IMP origIMP = L8_RH_LOAD_IMP(gOrigCanOpenURL);
    if (!origIMP) return NO;

    char jbroot[L8_JBROOT_SCRATCH_MAX];
    BOOL tagged = NO;
    if (connection != nil && [url isKindOfClass:[NSURL class]] &&
        l8_rh_marker_armed(jbroot, sizeof(jbroot), NULL)) {
        pid_t caller = l8_lsd_connection_pid(connection);
        if (caller > 1 && l8_rh_pid_is_blacklisted(caller, jbroot) &&
            l8_rh_is_jailbreak_url_scheme([url scheme], jbroot)) {
            objc_setAssociatedObject(url, &kL8BlockSchemeTagKey,
                                     @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            tagged = YES;
        }
    }

    BOOL ret = ((BOOL (*)(id, SEL, id, BOOL, BOOL, id, NSError **))origIMP)(
        self, _cmd, url, isPublic, isPrivate, connection, perror);

    if (tagged) {
        objc_setAssociatedObject(url, &kL8BlockSchemeTagKey,
                                 nil, OBJC_ASSOCIATION_ASSIGN);
        return NO;
    }
    return ret;
}

static BOOL l8_lsd_is_jb_identifier(NSString *identifier, const char *jbroot) {
    if (![identifier isKindOfClass:[NSString class]] || identifier.length == 0) {
        return NO;
    }
    if (l8_rh_is_sensitive_app_id([identifier UTF8String])) {
        return YES;
    }
    Class proxyCls = objc_lookUpClass(L8_RH_CLS_LS_PROXY);
    SEL forIDSel = sel_registerName("applicationProxyForIdentifier:");
    SEL urlSel = sel_registerName("bundleURL");
    if (proxyCls != Nil && [proxyCls respondsToSelector:forIDSel]) {
        id proxy = ((id (*)(id, SEL, id))objc_msgSend)((id)proxyCls, forIDSel, identifier);
        if (proxy != nil && [proxy respondsToSelector:urlSel]) {
            id url = ((id (*)(id, SEL))objc_msgSend)(proxy, urlSel);
            if ([url isKindOfClass:[NSURL class]]) {
                NSString *p = [(NSURL *)url path];
                if (p && l8_rh_is_jailbreak_bundle_path([p fileSystemRepresentation], jbroot)) {
                    return YES;
                }
            }
        }
    }
    return NO;
}

static void l8_lsd_invoke_blocked_completion(id completionHandler) {
    if (completionHandler == nil) return;
    typedef void (^L8OpenCompletion)(BOOL, NSError *);
    L8OpenCompletion block = (L8OpenCompletion)completionHandler;
    NSError *err = [NSError errorWithDomain:NSPOSIXErrorDomain code:ENOENT userInfo:nil];
    block(NO, err);
}

static void l8_lsd_openApplicationWithIdentifier(id self, SEL _cmd, NSString *identifier,
                                                 id options, BOOL useClientProcessHandle,
                                                 id completionHandler) {
    IMP origIMP = L8_RH_LOAD_IMP(gOrigLSDOpenApp);
    if (!origIMP) return;

    char jbroot[L8_JBROOT_SCRATCH_MAX];
    if (l8_rh_marker_armed(jbroot, sizeof(jbroot), NULL)) {
        pid_t caller = l8_lsd_connection_pid(l8_lsd_client_connection(self));
        if (caller > 1 && l8_rh_pid_is_blacklisted(caller, jbroot) &&
            l8_lsd_is_jb_identifier(identifier, jbroot)) {
            l8_lsd_invoke_blocked_completion(completionHandler);
            return;
        }
    }

    ((void (*)(id, SEL, id, id, BOOL, id))origIMP)(
        self, _cmd, identifier, options, useClientProcessHandle, completionHandler);
}

static void l8_lsd_openURLFileHandle(id self, SEL _cmd, NSURL *url, id fileHandle,
                                     id options, id completionHandler) {
    IMP origIMP = L8_RH_LOAD_IMP(gOrigLSDOpenURLFileHandle);
    if (!origIMP) return;

    char jbroot[L8_JBROOT_SCRATCH_MAX];
    if ([url isKindOfClass:[NSURL class]] &&
        l8_rh_marker_armed(jbroot, sizeof(jbroot), NULL)) {
        pid_t caller = l8_lsd_connection_pid(l8_lsd_client_connection(self));
        if (caller > 1 && l8_rh_pid_is_blacklisted(caller, jbroot) &&
            l8_rh_is_jailbreak_url_scheme([url scheme], jbroot)) {
            l8_lsd_invoke_blocked_completion(completionHandler);
            return;
        }
    }

    ((void (*)(id, SEL, id, id, id, id))origIMP)(
        self, _cmd, url, fileHandle, options, completionHandler);
}

static void l8_lsd_openURLOptions(id self, SEL _cmd, NSURL *url, id options,
                                  id completionHandler) {
    IMP origIMP = L8_RH_LOAD_IMP(gOrigLSDOpenURLOptions);
    if (!origIMP) return;

    char jbroot[L8_JBROOT_SCRATCH_MAX];
    if ([url isKindOfClass:[NSURL class]] &&
        l8_rh_marker_armed(jbroot, sizeof(jbroot), NULL)) {
        pid_t caller = l8_lsd_connection_pid(l8_lsd_client_connection(self));
        if (caller > 1 && l8_rh_pid_is_blacklisted(caller, jbroot) &&
            l8_rh_is_jailbreak_url_scheme([url scheme], jbroot)) {
            l8_lsd_invoke_blocked_completion(completionHandler);
            return;
        }
    }

    ((void (*)(id, SEL, id, id, id))origIMP)(self, _cmd, url, options, completionHandler);
}

/* ========================================================= Initialization */

static void l8_rh_install_springboard_hooks(void) {
    Class snapCls = objc_lookUpClass(L8_RH_CLS_SNAP);
    BOOL okSnap = NO;
    if (snapCls != Nil) {
        okSnap = l8_rh_swap_exact(
            class_getInstanceMethod(snapCls, sel_registerName("snapshotContainerPath")),
            "XBSnapshotContainerIdentity snapshotContainerPath", 2, "@@:",
            (IMP)l8_sb_snapshotContainerPath, &gOrigSnapshotContainerPath);
    }

    Class libCls = objc_lookUpClass(L8_RH_CLS_APP_LIB);
    BOOL okLib = NO;
    if (libCls != Nil) {
        okLib = l8_rh_swap_exact(
            class_getInstanceMethod(libCls, sel_registerName("applicationInfoForBundleIdentifier:")),
            "FBSApplicationLibrary applicationInfoForBundleIdentifier:", 3, "@@:@",
            (IMP)l8_sb_applicationInfoForBundleIdentifier, &gOrigAppInfoForBundleID);
    }

    Class svcCls = objc_lookUpClass(L8_RH_CLS_SYS_SVC);
    BOOL okSvc = NO;
    if (svcCls != Nil) {
        static const char *const kOpenAppEncs[] = {
            "v@:@@@@@?",
            "Vv@:@@@@@?",
            "v@:@@@@@",
            "Vv@:@@@@@",
        };
        okSvc = l8_rh_swap_any(
            class_getInstanceMethod(
                svcCls,
                sel_registerName("openApplication:withOptions:originator:requestID:completion:")),
            "FBSystemService openApplication:withOptions:originator:requestID:completion:",
            7, kOpenAppEncs, (unsigned)(sizeof(kOpenAppEncs) / sizeof(kOpenAppEncs[0])),
            (IMP)l8_sb_openApplication, &gOrigSBOpenApplication);
    }

    Class cmCls = objc_lookUpClass(L8_RH_CLS_CM_WAKE);
    BOOL okCMProp = NO;
    BOOL okCMState = NO;
    if (cmCls != Nil) {
        okCMProp = l8_rh_swap_exact(
            class_getClassMethod(cmCls, sel_registerName("toPropertyC:")),
            "CMWakeGestureManager +toPropertyC:", 3, "q@:C",
            (IMP)l8_sb_cm_toPropertyC, &gOrigCMWakeToPropertyC);
        okCMState = l8_rh_swap_exact(
            class_getClassMethod(cmCls, sel_registerName("toState:")),
            "CMWakeGestureManager +toState:", 3, "q@:C",
            (IMP)l8_sb_cm_toState, &gOrigCMWakeToState);
    }

    os_log(OS_LOG_DEFAULT,
           "l8roothidehooks: SpringBoard hooks installed snap=%d lib=%d svc=%d cmProp=%d cmState=%d",
           okSnap ? 1 : 0, okLib ? 1 : 0, okSvc ? 1 : 0,
           okCMProp ? 1 : 0, okCMState ? 1 : 0);
}

static void l8_rh_install_lsd_hooks(void) {
    Class ovCls = objc_lookUpClass(L8_RH_CLS_URL_OV);
    BOOL okOv = NO;
    if (ovCls != Nil) {
        okOv = l8_rh_swap_exact(
            class_getInstanceMethod(ovCls, sel_registerName("initWithOriginalURL:")),
            "_LSURLOverride initWithOriginalURL:", 3, "@@:@",
            (IMP)l8_lsd_urlOverrideInit, &gOrigURLOverrideInit);
    }

    Class canCls = objc_lookUpClass(L8_RH_CLS_CAN_OPEN);
    BOOL okGet = NO;
    BOOL okCan = NO;
    if (canCls != Nil) {
        static const char *const kGetIsEncs[] = {
            "@@:@^B^B",
            "@@:@^c^c",
            "v@:@^B^B",
            "v@:@^c^c",
            "B@:@^B^B",
            "c@:@^c^c",
        };
        okGet = l8_rh_swap_any(
            class_getInstanceMethod(
                canCls, sel_registerName("getIsURL:alwaysCheckable:hasHandler:")),
            "_LSCanOpenURLManager getIsURL:alwaysCheckable:hasHandler:",
            5, kGetIsEncs, (unsigned)(sizeof(kGetIsEncs) / sizeof(kGetIsEncs[0])),
            (IMP)l8_lsd_getIsURL, &gOrigGetIsURL);

        static const char *const kCanOpenEncs[] = {
            "B@:@BB@^@",
            "c@:@cc@^@",
        };
        okCan = l8_rh_swap_any(
            class_getInstanceMethod(
                canCls,
                sel_registerName("canOpenURL:publicSchemes:privateSchemes:XPCConnection:error:")),
            "_LSCanOpenURLManager canOpenURL:publicSchemes:privateSchemes:XPCConnection:error:",
            7, kCanOpenEncs, 2,
            (IMP)l8_lsd_canOpenURL, &gOrigCanOpenURL);
    }

    Class openCls = objc_lookUpClass(L8_RH_CLS_OPEN_CLIENT);
    BOOL okOpenApp = NO;
    BOOL okOpenURLFH = NO;
    BOOL okOpenURLOpt = NO;
    if (openCls != Nil) {
        static const char *const kOpenAppEncs[] = {
            "v@:@@B@?",
            "v@:@@c@?",
            "v@:@@B@",
            "v@:@@c@",
        };
        okOpenApp = l8_rh_swap_any(
            class_getInstanceMethod(
                openCls,
                sel_registerName("openApplicationWithIdentifier:options:useClientProcessHandle:completionHandler:")),
            "_LSDOpenClient openApplicationWithIdentifier:options:useClientProcessHandle:completionHandler:",
            6, kOpenAppEncs, 4,
            (IMP)l8_lsd_openApplicationWithIdentifier, &gOrigLSDOpenApp);

        static const char *const kOpenURLFHEncs[] = {
            "v@:@@@@?",
            "v@:@@@@",
        };
        okOpenURLFH = l8_rh_swap_any(
            class_getInstanceMethod(
                openCls,
                sel_registerName("openURL:fileHandle:options:completionHandler:")),
            "_LSDOpenClient openURL:fileHandle:options:completionHandler:",
            6, kOpenURLFHEncs, 2,
            (IMP)l8_lsd_openURLFileHandle, &gOrigLSDOpenURLFileHandle);

        static const char *const kOpenURLOptEncs[] = {
            "v@:@@@?",
            "v@:@@@",
        };
        okOpenURLOpt = l8_rh_swap_any(
            class_getInstanceMethod(
                openCls,
                sel_registerName("openURL:options:completionHandler:")),
            "_LSDOpenClient openURL:options:completionHandler:",
            5, kOpenURLOptEncs, 2,
            (IMP)l8_lsd_openURLOptions, &gOrigLSDOpenURLOptions);
    }

    os_log(OS_LOG_DEFAULT,
           "l8roothidehooks: lsd hooks installed ov=%d get=%d can=%d app=%d urlFH=%d urlOpt=%d",
           okOv ? 1 : 0, okGet ? 1 : 0, okCan ? 1 : 0,
           okOpenApp ? 1 : 0, okOpenURLFH ? 1 : 0, okOpenURLOpt ? 1 : 0);
}

#ifndef LITER8_ROOTHIDEHOOKS_TEST
__attribute__((constructor))
#endif
static void l8_roothidehooks_init(void) {
    const char *prog = l8_rh_progname();
    if (!prog) return;
    @autoreleasepool {
        if (strcmp(prog, "SpringBoard") == 0) {
            l8_rh_install_springboard_hooks();
        } else if (strcmp(prog, "lsd") == 0) {
            l8_rh_install_lsd_hooks();
        }
    }
}

/* ======================================================== Host Self-Tests */
#ifdef LITER8_ROOTHIDEHOOKS_TEST

static int gTestFailures = 0;

static void check(const char *label, bool cond) {
    printf("  %-66s %s\n", label, cond ? "ok" : "FAIL");
    if (!cond) gTestFailures++;
}

static pid_t gMockRemotePid = 0;

@interface L8MockBSProcessHandle : NSObject
@property (nonatomic, assign) pid_t pid;
@end
@implementation L8MockBSProcessHandle
@end

@interface L8MockBSServiceConnection : NSObject
@property (nonatomic, retain) L8MockBSProcessHandle *remoteProcess;
+ (id)currentContext;
@end
@implementation L8MockBSServiceConnection
+ (id)currentContext {
    L8MockBSServiceConnection *ctx = [[[self alloc] init] autorelease];
    L8MockBSProcessHandle *h = [[[L8MockBSProcessHandle alloc] init] autorelease];
    h.pid = gMockRemotePid;
    ctx.remoteProcess = h;
    return ctx;
}
- (void)dealloc { [_remoteProcess release]; [super dealloc]; }
@end

@interface L8MockXBSnapshotContainerIdentity : NSObject
@property (nonatomic, copy) NSString *bundleIdentifier;
- (NSString *)snapshotContainerPath;
@end
@implementation L8MockXBSnapshotContainerIdentity
- (NSString *)snapshotContainerPath {
    return [@"/var/mobile/Library/SplashBoard/Snapshots/" stringByAppendingString:self.bundleIdentifier ?: @""];
}
- (void)dealloc { [_bundleIdentifier release]; [super dealloc]; }
@end

@interface L8MockAppInfo : NSObject
@property (nonatomic, retain) NSURL *executableURL;
@end
@implementation L8MockAppInfo
- (void)dealloc { [_executableURL release]; [super dealloc]; }
@end

static NSString *gMockJBAppPath = nil;

@interface L8MockFBSApplicationLibrary : NSObject
- (id)applicationInfoForBundleIdentifier:(NSString *)bundleIdentifier;
@end
@implementation L8MockFBSApplicationLibrary
- (id)applicationInfoForBundleIdentifier:(NSString *)bundleIdentifier {
    L8MockAppInfo *info = [[[L8MockAppInfo alloc] init] autorelease];
    if ([bundleIdentifier isEqualToString:@"org.coolstar.SileoStore"]) {
        info.executableURL = [NSURL fileURLWithPath:[gMockJBAppPath stringByAppendingString:@"/Sileo"]];
    } else if ([bundleIdentifier isEqualToString:@"com.custom.jbtool"]) {
        info.executableURL = [NSURL fileURLWithPath:[gMockJBAppPath stringByAppendingString:@"/Tool"]];
    } else {
        info.executableURL = [NSURL fileURLWithPath:@"/System/Applications/MobileSafari.app/MobileSafari"];
    }
    return info;
}
@end

@interface L8MockFBSystemService : NSObject
@property (nonatomic, retain) L8MockFBSApplicationLibrary *library;
@property (nonatomic, retain) id lastQueriedInfo;
- (void)openApplication:(NSString *)bundleIdentifier
            withOptions:(id)options
             originator:(id)originator
              requestID:(id)requestID
             completion:(void (^)(id))completion;
@end
@implementation L8MockFBSystemService
- (void)openApplication:(NSString *)bundleIdentifier
            withOptions:(id)options
             originator:(id)originator
              requestID:(id)requestID
             completion:(void (^)(id))completion {
    (void)options; (void)originator; (void)requestID; (void)completion;
    self.lastQueriedInfo = [self.library applicationInfoForBundleIdentifier:bundleIdentifier];
}
- (void)dealloc { [_library release]; [_lastQueriedInfo release]; [super dealloc]; }
@end

/* iOS 27 (24B156) FrontBoard FBSystemService uses oneway void (Vv@:@@@@@?). */
@interface L8MockFBSystemServiceOneway : NSObject
@property (nonatomic, retain) L8MockFBSApplicationLibrary *library;
@property (nonatomic, retain) id lastQueriedInfo;
- (oneway void)openApplication:(NSString *)bundleIdentifier
                   withOptions:(id)options
                    originator:(id)originator
                     requestID:(id)requestID
                    completion:(void (^)(id))completion;
@end
@implementation L8MockFBSystemServiceOneway
- (oneway void)openApplication:(NSString *)bundleIdentifier
                   withOptions:(id)options
                    originator:(id)originator
                     requestID:(id)requestID
                    completion:(void (^)(id))completion {
    (void)options; (void)originator; (void)requestID; (void)completion;
    self.lastQueriedInfo = [self.library applicationInfoForBundleIdentifier:bundleIdentifier];
}
- (void)dealloc { [_library release]; [_lastQueriedInfo release]; [super dealloc]; }
@end

/* lsd mocks */
@interface L8MockXPCConn : NSObject
@property (nonatomic, assign) pid_t processIdentifier;
@end
@implementation L8MockXPCConn
@end

@interface L8MockLSApplicationProxy : NSObject
@property (nonatomic, copy) NSString *bundleIdentifier;
@property (nonatomic, retain) NSURL *bundleURL;
+ (id)applicationProxyForIdentifier:(NSString *)ident;
@end
@implementation L8MockLSApplicationProxy
+ (id)applicationProxyForIdentifier:(NSString *)ident {
    L8MockLSApplicationProxy *p = [[[self alloc] init] autorelease];
    p.bundleIdentifier = ident;
    if ([ident isEqualToString:@"org.coolstar.SileoStore"] ||
        [ident isEqualToString:@"com.custom.jbtool"]) {
        p.bundleURL = [NSURL fileURLWithPath:gMockJBAppPath];
    } else {
        p.bundleURL = [NSURL fileURLWithPath:@"/Applications/MobileSafari.app"];
    }
    return p;
}
- (void)dealloc { [_bundleIdentifier release]; [_bundleURL release]; [super dealloc]; }
@end

@interface L8MockLSApplicationWorkspace : NSObject
+ (id)defaultWorkspace;
- (NSArray *)applicationsAvailableForHandlingURLScheme:(NSString *)scheme;
@end
@implementation L8MockLSApplicationWorkspace
+ (id)defaultWorkspace {
    static L8MockLSApplicationWorkspace *ws = nil;
    if (!ws) ws = [[L8MockLSApplicationWorkspace alloc] init];
    return ws;
}
- (NSArray *)applicationsAvailableForHandlingURLScheme:(NSString *)scheme {
    if ([scheme isEqualToString:@"customjb"]) {
        return @[ [L8MockLSApplicationProxy applicationProxyForIdentifier:@"com.custom.jbtool"] ];
    }
    return @[ [L8MockLSApplicationProxy applicationProxyForIdentifier:@"com.apple.mobilesafari"] ];
}
@end

@interface L8MockLSURLOverride : NSObject
- (id)initWithOriginalURL:(NSURL *)url;
@end
@implementation L8MockLSURLOverride
- (id)initWithOriginalURL:(NSURL *)url {
    (void)url;
    return [super init];
}
@end

@interface L8MockLSCanOpenURLManager : NSObject
- (id)getIsURL:(NSURL *)url alwaysCheckable:(BOOL *)pCheckable hasHandler:(BOOL *)pHasHandler;
- (BOOL)canOpenURL:(NSURL *)url publicSchemes:(BOOL)isPublic privateSchemes:(BOOL)isPrivate
     XPCConnection:(id)connection error:(NSError **)perror;
@end
@implementation L8MockLSCanOpenURLManager
- (id)getIsURL:(NSURL *)url alwaysCheckable:(BOOL *)pCheckable hasHandler:(BOOL *)pHasHandler {
    (void)url;
    if (pCheckable) *pCheckable = YES;
    if (pHasHandler) *pHasHandler = YES;
    return @YES;
}
- (BOOL)canOpenURL:(NSURL *)url publicSchemes:(BOOL)isPublic privateSchemes:(BOOL)isPrivate
     XPCConnection:(id)connection error:(NSError **)perror {
    (void)isPublic; (void)isPrivate; (void)connection; (void)perror;
    BOOL c = NO, h = NO;
    [self getIsURL:url alwaysCheckable:&c hasHandler:&h];
    L8MockLSURLOverride *ov = [[[L8MockLSURLOverride alloc] initWithOriginalURL:url] autorelease];
    return (h && ov != nil);
}
@end

@interface L8MockLSDOpenClient : NSObject
@property (nonatomic, retain) L8MockXPCConn *XPCConnection;
@property (nonatomic, assign) int stockOpenCalls;
- (void)openApplicationWithIdentifier:(NSString *)identifier options:(id)options
               useClientProcessHandle:(BOOL)useClientProcessHandle
                    completionHandler:(void (^)(BOOL, NSError *))completionHandler;
- (void)openURL:(NSURL *)url fileHandle:(id)fileHandle options:(id)options
completionHandler:(void (^)(BOOL, NSError *))completionHandler;
- (void)openURL:(NSURL *)url options:(id)options
completionHandler:(void (^)(BOOL, NSError *))completionHandler;
@end
@implementation L8MockLSDOpenClient
- (void)openApplicationWithIdentifier:(NSString *)identifier options:(id)options
               useClientProcessHandle:(BOOL)useClientProcessHandle
                    completionHandler:(void (^)(BOOL, NSError *))completionHandler {
    (void)identifier; (void)options; (void)useClientProcessHandle;
    self.stockOpenCalls++;
    if (completionHandler) completionHandler(YES, nil);
}
- (void)openURL:(NSURL *)url fileHandle:(id)fileHandle options:(id)options
completionHandler:(void (^)(BOOL, NSError *))completionHandler {
    (void)url; (void)fileHandle; (void)options;
    self.stockOpenCalls++;
    if (completionHandler) completionHandler(YES, nil);
}
- (void)openURL:(NSURL *)url options:(id)options
completionHandler:(void (^)(BOOL, NSError *))completionHandler {
    (void)url; (void)options;
    self.stockOpenCalls++;
    if (completionHandler) completionHandler(YES, nil);
}
- (void)dealloc { [_XPCConnection release]; [super dealloc]; }
@end

/* Wrong-signature class to prove fail-closed encoding verification. */
@interface L8WrongEncClass : NSObject
- (int)badMethod:(int)x;
@end
@implementation L8WrongEncClass
- (int)badMethod:(int)x { return x + 1; }
@end

static void write_file_str(const char *path, const char *content, mode_t mode) {
    FILE *f = fopen(path, "wb");
    if (!f) { gTestFailures++; return; }
    fwrite(content, 1, strlen(content), f);
    fclose(f);
    chmod(path, mode);
}

static int gMockDsoLookupCalls = 0;
static l8_rh_jbroot_cache_t gMockDsoCache = L8_RH_JBROOT_CACHE_INIT;
static int mock_dso_lookup_ok(const void *addr, char *out, size_t out_size, int *out_is_rh) {
    (void)addr;
    gMockDsoLookupCalls++;
    if (out_is_rh) *out_is_rh = 1;
    return l8_jbroot_copy_out(out, out_size, gL8TestJBRoot, strlen(gL8TestJBRoot));
}
static void mock_dso_once_init(void) {
    l8_rh_populate_dso_cache(&gMockDsoCache, mock_dso_lookup_ok, (const void *)&mock_dso_once_init);
}

int main(void) {
    @autoreleasepool {
        char tmpl[] = "/tmp/l8roothidehooks-test.XXXXXX";
        char *tmp = mkdtemp(tmpl);
        if (!tmp) return 2;

        char apps_dir[PATH_MAX];
        char jbroot[PATH_MAX];
        char etc_dir[PATH_MAX];
        char marker[PATH_MAX];
        char bl_file[PATH_MAX];
        char bank_dir[PATH_MAX];
        char bank_plist[PATH_MAX];
        char bank_exe[PATH_MAX];
        char clean_dir[PATH_MAX];
        char clean_plist[PATH_MAX];
        char clean_exe[PATH_MAX];
        char sileo_dir[PATH_MAX];

        snprintf(apps_dir, sizeof(apps_dir), "%s", LHOOK_APPS_PREFIX);
        mkdir(apps_dir, 0755);
        snprintf(jbroot, sizeof(jbroot), "%s/.jbroot-A1B2C3D4E5F60710", apps_dir);
        snprintf(etc_dir, sizeof(etc_dir), "%s/etc", jbroot);
        snprintf(marker, sizeof(marker), "%s/.liter8-roothide-hooks", jbroot);
        snprintf(bl_file, sizeof(bl_file), "%s/roothide.blacklist", etc_dir);
        snprintf(bank_dir, sizeof(bank_dir),
                 "%s/12345678-1234-5678-9ABC-DEF012345678/Bank.app", apps_dir);
        snprintf(bank_plist, sizeof(bank_plist), "%s/Info.plist", bank_dir);
        snprintf(bank_exe, sizeof(bank_exe), "%s/Bank", bank_dir);
        snprintf(clean_dir, sizeof(clean_dir),
                 "%s/ABCDEF01-2345-6789-ABCD-EF0123456789/Notes.app", apps_dir);
        snprintf(clean_plist, sizeof(clean_plist), "%s/Info.plist", clean_dir);
        snprintf(clean_exe, sizeof(clean_exe), "%s/Notes", clean_dir);
        snprintf(sileo_dir, sizeof(sileo_dir), "%s/Applications/Sileo.app", jbroot);

        mkdir(apps_dir, 0755);
        mkdir(jbroot, 0755);
        mkdir(etc_dir, 0755);
        char sileo_parent[PATH_MAX];
        snprintf(sileo_parent, sizeof(sileo_parent), "%s/Applications", jbroot);
        mkdir(sileo_parent, 0755);
        mkdir(sileo_dir, 0755);

        char bank_uuid[PATH_MAX], clean_uuid[PATH_MAX];
        snprintf(bank_uuid, sizeof(bank_uuid), "%s/12345678-1234-5678-9ABC-DEF012345678", apps_dir);
        snprintf(clean_uuid, sizeof(clean_uuid), "%s/ABCDEF01-2345-6789-ABCD-EF0123456789", apps_dir);
        mkdir(bank_uuid, 0755); mkdir(bank_dir, 0755);
        mkdir(clean_uuid, 0755); mkdir(clean_dir, 0755);

        write_file_str(bank_plist,
            "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict>"
            "<key>CFBundleIdentifier</key><string>com.example.bank</string>"
            "</dict></plist>", 0644);
        write_file_str(bank_exe, "bin", 0755);
        write_file_str(clean_plist,
            "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict>"
            "<key>CFBundleIdentifier</key><string>com.example.clean</string>"
            "</dict></plist>", 0644);
        write_file_str(clean_exe, "bin", 0755);
        write_file_str(bl_file, "com.example.bank\n", 0644);

        gMockJBAppPath = [[NSString stringWithUTF8String:sileo_dir] retain];
        strlcpy(gL8TestJBRoot, jbroot, sizeof(gL8TestJBRoot));
        gL8TestIsRoothide = 1;

        /* 1. Wrong process name installs no hooks */
        gL8TestProgname = "MobileSafari";
        l8_roothidehooks_init();
        check("non-target process installs zero SpringBoard hooks", gOrigSnapshotContainerPath == NULL);
        check("non-target process installs zero lsd hooks", gOrigCanOpenURL == NULL);

        /* Wrong-signature class to prove fail-closed encoding verification. */
        IMP dummyOrig = NULL;
        BOOL badSwap = l8_rh_swap_exact(
            class_getInstanceMethod([L8WrongEncClass class], @selector(badMethod:)),
            "badMethod", 3, "@@:@", (IMP)l8_sb_applicationInfoForBundleIdentifier, &dummyOrig);
        check("wrong type encoding fails closed (refuses to hook)", !badSwap && dummyOrig == NULL);

        /* iOS 27 FBSystemService oneway void (Vv@:@@@@@?) encoding accepted and functional. */
        static const char *const kOnewayEncs[] = {
            "v@:@@@@@?",
            "Vv@:@@@@@?",
            "v@:@@@@@",
            "Vv@:@@@@@",
        };
        IMP onewayOrig = NULL;
        Method onewayMethod = class_getInstanceMethod(
            [L8MockFBSystemServiceOneway class],
            sel_registerName("openApplication:withOptions:originator:requestID:completion:"));
        BOOL rejectOnewayAsVoid = l8_rh_swap_exact(
            onewayMethod,
            "L8MockFBSystemServiceOneway strict v@:@@@@@?",
            7, "v@:@@@@@?", (IMP)l8_sb_openApplication, &dummyOrig);
        check("oneway Vv@:@@@@@? rejects non-matching v@:@@@@@? rule",
              !rejectOnewayAsVoid && dummyOrig == NULL);
        BOOL onewaySwap = l8_rh_swap_any(
            onewayMethod,
            "L8MockFBSystemServiceOneway openApplication:...",
            7, kOnewayEncs, (unsigned)(sizeof(kOnewayEncs) / sizeof(kOnewayEncs[0])),
            (IMP)l8_sb_openApplication, &onewayOrig);
        check("oneway void Vv@:@@@@@? openApplication encoding swaps cleanly",
              onewaySwap && onewayOrig != NULL);

        /* 3. Install SpringBoard & lsd hooks */
        gL8TestProgname = "SpringBoard";
        l8_roothidehooks_init();
        check("SpringBoard hooks installed",
              gOrigSnapshotContainerPath != NULL &&
              gOrigAppInfoForBundleID != NULL &&
              gOrigSBOpenApplication != NULL);

        gL8TestProgname = "lsd";
        l8_roothidehooks_init();
        check("lsd hooks installed",
              gOrigURLOverrideInit != NULL &&
              gOrigGetIsURL != NULL &&
              gOrigCanOpenURL != NULL &&
              gOrigLSDOpenApp != NULL &&
              gOrigLSDOpenURLFileHandle != NULL &&
              gOrigLSDOpenURLOptions != NULL);

        /* 4. Marker ABSENT -> 100% stock pass-through */
        gL8TestMockPid = 4242;
        strlcpy(gL8TestMockPidPath, bank_exe, sizeof(gL8TestMockPidPath));
        gMockRemotePid = 4242;

        L8MockXBSnapshotContainerIdentity *snap = [[[L8MockXBSnapshotContainerIdentity alloc] init] autorelease];
        snap.bundleIdentifier = @"org.coolstar.SileoStore";
        check("marker absent: snapshot path stays stock",
              [[snap snapshotContainerPath] isEqualToString:@"/var/mobile/Library/SplashBoard/Snapshots/org.coolstar.SileoStore"]);

        L8MockFBSApplicationLibrary *lib = [[[L8MockFBSApplicationLibrary alloc] init] autorelease];
        L8MockFBSystemService *svc = [[[L8MockFBSystemService alloc] init] autorelease];
        svc.library = lib;
        [svc openApplication:@"org.coolstar.SileoStore" withOptions:nil originator:nil requestID:nil completion:nil];
        check("marker absent: SpringBoard openApplication passes through", svc.lastQueriedInfo != nil);

        L8MockLSCanOpenURLManager *mgr = [[[L8MockLSCanOpenURLManager alloc] init] autorelease];
        L8MockXPCConn *conn = [[[L8MockXPCConn alloc] init] autorelease];
        conn.processIdentifier = 4242;
        check("marker absent: lsd canOpenURL sileo:// passes through",
              [mgr canOpenURL:[NSURL URLWithString:@"sileo://"] publicSchemes:YES privateSchemes:YES XPCConnection:conn error:NULL] == YES);

        /* 5. Symlink & world-writable markers are rejected */
        symlink("/tmp", marker);
        check("symlink marker rejected (stays stock)", !l8_rh_marker_armed(NULL, 0, NULL));
        unlink(marker);
        write_file_str(marker, "", 0666);
        check("world-writable marker rejected (stays stock)", !l8_rh_marker_armed(NULL, 0, NULL));
        unlink(marker);

        /* 6. Marker ARMED (0644) -> hiding active for blacklisted PID */
        write_file_str(marker, "", 0644);
        check("valid marker arms hooks", l8_rh_marker_armed(NULL, 0, NULL));

        /* SpringBoard snapshot redirection */
        NSString *redirSnap = [snap snapshotContainerPath];
        NSString *wantSnap = [NSString stringWithFormat:@"%s/var/mobile/Library/SplashBoard/Snapshots/org.coolstar.SileoStore", jbroot];
        check("marker armed: Sileo snapshot redirected into jbroot", [redirSnap isEqualToString:wantSnap]);

        snap.bundleIdentifier = @"com.apple.mobilesafari";
        check("marker armed: Apple app snapshot stays stock",
              [[snap snapshotContainerPath] isEqualToString:@"/var/mobile/Library/SplashBoard/Snapshots/com.apple.mobilesafari"]);

        snap.bundleIdentifier = @"com.apple.Terminal";
        NSString *termSnap = [snap snapshotContainerPath];
        check("marker armed: Apple internal Terminal snapshot redirected",
              [termSnap hasPrefix:[NSString stringWithUTF8String:jbroot]]);

        /* SpringBoard openApplication / applicationInfo hiding */
        [svc openApplication:@"org.coolstar.SileoStore" withOptions:nil originator:nil requestID:nil completion:nil];
        check("blacklisted PID: SpringBoard hides Sileo", svc.lastQueriedInfo == nil);

        L8MockFBSystemServiceOneway *svcOneway = [[[L8MockFBSystemServiceOneway alloc] init] autorelease];
        svcOneway.library = lib;
        IMP savedSvcOrig = gOrigSBOpenApplication;
        gOrigSBOpenApplication = onewayOrig;
        [svcOneway openApplication:@"org.coolstar.SileoStore" withOptions:nil originator:nil requestID:nil completion:nil];
        check("blacklisted PID: oneway Vv@:@@@@@? SpringBoard hides Sileo", svcOneway.lastQueriedInfo == nil);
        [svcOneway openApplication:@"com.apple.mobilesafari" withOptions:nil originator:nil requestID:nil completion:nil];
        check("blacklisted PID: oneway Vv@:@@@@@? SpringBoard allows MobileSafari", svcOneway.lastQueriedInfo != nil);
        gOrigSBOpenApplication = savedSvcOrig;

        [svc openApplication:@"wiki.qaq.irisin" withOptions:nil originator:nil requestID:nil completion:nil];
        check("blacklisted PID: SpringBoard hides Irisin", svc.lastQueriedInfo == nil);

        [svc openApplication:@"wiki.qaq.iGhostVT" withOptions:nil originator:nil requestID:nil completion:nil];
        check("blacklisted PID: SpringBoard hides iGhostVT", svc.lastQueriedInfo == nil);

        [svc openApplication:@"com.custom.jbtool" withOptions:nil originator:nil requestID:nil completion:nil];
        check("blacklisted PID: SpringBoard hides jbroot-path custom tool", svc.lastQueriedInfo == nil);

        [svc openApplication:@"com.apple.mobilesafari" withOptions:nil originator:nil requestID:nil completion:nil];
        check("blacklisted PID: SpringBoard still allows MobileSafari", svc.lastQueriedInfo != nil);

        /* Non-blacklisted PID gets full access */
        strlcpy(gL8TestMockPidPath, clean_exe, sizeof(gL8TestMockPidPath));
        [svc openApplication:@"org.coolstar.SileoStore" withOptions:nil originator:nil requestID:nil completion:nil];
        check("non-blacklisted PID: SpringBoard allows Sileo", svc.lastQueriedInfo != nil);

        /* lsd scheme & openApplication blocking for blacklisted PID */
        strlcpy(gL8TestMockPidPath, bank_exe, sizeof(gL8TestMockPidPath));
        check("blacklisted PID: lsd blocks sileo://",
              [mgr canOpenURL:[NSURL URLWithString:@"sileo://package/foo"] publicSchemes:YES privateSchemes:YES XPCConnection:conn error:NULL] == NO);
        check("blacklisted PID: lsd blocks cydia://",
              [mgr canOpenURL:[NSURL URLWithString:@"cydia://"] publicSchemes:YES privateSchemes:YES XPCConnection:conn error:NULL] == NO);
        check("blacklisted PID: lsd blocks irisin://",
              [mgr canOpenURL:[NSURL URLWithString:@"irisin://install"] publicSchemes:YES privateSchemes:YES XPCConnection:conn error:NULL] == NO);
        check("blacklisted PID: lsd blocks ighostvt://",
              [mgr canOpenURL:[NSURL URLWithString:@"ighostvt://open"] publicSchemes:YES privateSchemes:YES XPCConnection:conn error:NULL] == NO);
        check("blacklisted PID: lsd blocks dynamic jbroot scheme customjb://",
              [mgr canOpenURL:[NSURL URLWithString:@"customjb://open"] publicSchemes:YES privateSchemes:YES XPCConnection:conn error:NULL] == NO);
        check("blacklisted PID: lsd allows https://",
              [mgr canOpenURL:[NSURL URLWithString:@"https://apple.com"] publicSchemes:YES privateSchemes:YES XPCConnection:conn error:NULL] == YES);

        L8MockLSDOpenClient *client = [[[L8MockLSDOpenClient alloc] init] autorelease];
        client.XPCConnection = conn;
        __block BOOL openResult = YES;
        __block NSError *openErr = nil;
        [client openApplicationWithIdentifier:@"org.coolstar.SileoStore" options:nil useClientProcessHandle:NO
                            completionHandler:^(BOOL ok, NSError *err) { openResult = ok; openErr = err; }];
        check("blacklisted PID: _LSDOpenClient blocks Sileo open",
              !openResult && openErr != nil && client.stockOpenCalls == 0);

        openResult = YES; openErr = nil;
        [client openApplicationWithIdentifier:@"wiki.qaq.irisin" options:nil useClientProcessHandle:NO
                            completionHandler:^(BOOL ok, NSError *err) { openResult = ok; openErr = err; }];
        check("blacklisted PID: _LSDOpenClient blocks Irisin open",
              !openResult && openErr != nil && client.stockOpenCalls == 0);

        openResult = YES; openErr = nil;
        [client openApplicationWithIdentifier:@"wiki.qaq.iGhostVT" options:nil useClientProcessHandle:NO
                            completionHandler:^(BOOL ok, NSError *err) { openResult = ok; openErr = err; }];
        check("blacklisted PID: _LSDOpenClient blocks iGhostVT open",
              !openResult && openErr != nil && client.stockOpenCalls == 0);

        openResult = YES; openErr = nil;
        [client openURL:[NSURL URLWithString:@"sileo://"] fileHandle:nil options:nil
      completionHandler:^(BOOL ok, NSError *err) { openResult = ok; openErr = err; }];
        check("blacklisted PID: _LSDOpenClient openURL:fileHandle blocks sileo://",
              !openResult && openErr != nil && client.stockOpenCalls == 0);

        openResult = YES; openErr = nil;
        [client openURL:[NSURL URLWithString:@"https://apple.com"] options:nil
      completionHandler:^(BOOL ok, NSError *err) { openResult = ok; openErr = err; }];
        check("blacklisted PID: _LSDOpenClient allows https://",
              openResult && openErr == nil && client.stockOpenCalls == 1);

        /* Non-blacklisted PID allowed in lsd */
        strlcpy(gL8TestMockPidPath, clean_exe, sizeof(gL8TestMockPidPath));
        check("non-blacklisted PID: lsd allows sileo://",
              [mgr canOpenURL:[NSURL URLWithString:@"sileo://"] publicSchemes:YES privateSchemes:YES XPCConnection:conn error:NULL] == YES);
        check("non-blacklisted PID: lsd allows ighostvt://",
              [mgr canOpenURL:[NSURL URLWithString:@"ighostvt://open"] publicSchemes:YES privateSchemes:YES XPCConnection:conn error:NULL] == YES);
        openResult = NO;
        [client openApplicationWithIdentifier:@"org.coolstar.SileoStore" options:nil useClientProcessHandle:NO
                            completionHandler:^(BOOL ok, NSError *err) { (void)err; openResult = ok; }];
        check("non-blacklisted PID: _LSDOpenClient allows Sileo open",
              openResult && client.stockOpenCalls == 2);

        /* Kill-switch: unlinking marker restores stock behavior immediately */
        strlcpy(gL8TestMockPidPath, bank_exe, sizeof(gL8TestMockPidPath));
        unlink(marker);
        check("kill-switch unlink: lsd sileo:// returns to stock immediately",
              [mgr canOpenURL:[NSURL URLWithString:@"sileo://"] publicSchemes:YES privateSchemes:YES XPCConnection:conn error:NULL] == YES);

        /* DSO jbroot cache invokes lookup exactly once across repeated calls */
        gMockDsoLookupCalls = 0;
        for (int i = 0; i < 10; i++) {
            pthread_once(&gMockDsoCache.dso_once, mock_dso_once_init);
        }
        char want_marker[L8_JBROOT_SCRATCH_MAX];
        char want_h27_marker[L8_JBROOT_SCRATCH_MAX];
        l8_jbroot_join(want_marker, sizeof(want_marker), jbroot, ".liter8-roothide-hooks");
        l8_jbroot_join(want_h27_marker, sizeof(want_h27_marker), jbroot, ".liter8-hybrid27");
        check("dso jbroot cache invokes dladdr lookup exactly once",
              gMockDsoLookupCalls == 1 &&
              gMockDsoCache.dso_ready == 1 &&
              gMockDsoCache.dso_is_roothide == 1 &&
              strcmp(gMockDsoCache.dso_jbroot, jbroot) == 0 &&
              gMockDsoCache.dso_marker_ready == 1 &&
              strcmp(gMockDsoCache.dso_marker_path, want_marker) == 0 &&
              gMockDsoCache.dso_hybrid27_marker_ready == 1 &&
              strcmp(gMockDsoCache.dso_hybrid27_marker_path, want_h27_marker) == 0);

        char disc_out[L8_JBROOT_SCRATCH_MAX];
        int disc_is_rh = 0;
        int disc_rc1 = l8_rh_discover_and_cache(&gMockDsoCache, disc_out, sizeof(disc_out), &disc_is_rh);
        int disc_rc2 = l8_rh_discover_and_cache(&gMockDsoCache, disc_out, sizeof(disc_out), &disc_is_rh);
        check("discover jbroot cache stores and reuses discovered path",
              disc_rc1 == 0 && disc_rc2 == 0 &&
              gMockDsoCache.disc_ready == 1 &&
              disc_is_rh == 1 &&
              strcmp(disc_out, jbroot) == 0);

        [gMockJBAppPath release];
        char rmcmd[PATH_MAX + 32];
        snprintf(rmcmd, sizeof(rmcmd), "rm -rf '%s'", tmp);
        (void)system(rmcmd);

        if (gTestFailures != 0) {
            fprintf(stderr, "FAIL: %d l8roothidehooks test(s) failed\n", gTestFailures);
            return 1;
        }
        printf("PASS: all l8roothidehooks host self-tests passed\n");
        return 0;
    }
}
#endif /* LITER8_ROOTHIDEHOOKS_TEST */
