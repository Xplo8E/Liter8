/*
 * l8ctkd.dylib — persistent hardware SEPOS keybag provider for stock ctkd on
 * tethered --with-sep boots.
 *
 * With /chosen/ephemeral-storage=1, keybag slot 0 is unloaded, so stock ctkd's
 * +[TKLocalSEPKey keybagHandleForceSystemSession:] returns 0 and hardware SEP
 * SecKeyCreateRandomKey / SecKeyCreateSignature / SecKeyCreateAttestation(SIK)
 * fail with kIOReturnNotFound. On live hardware SEPOS (--with-sep), loading an
 * unlocked SEPOS keybag from <jbroot>/etc/l8sepbag.kb yields a valid
 * non-zero handle (typically 1) backed by real hardware SEPOS, enabling native
 * SEP key operations and real hardware SIK attestation through stock ctkd.
 *
 * Safety & pass-through invariants:
 *   1. Process-scoped strictly to "ctkd" (both l8ctkd.plist and getprogname()).
 *   2. Gated on every call by a root-owned, non-group/world-writable regular
 *      file at <jbroot>/.liter8-sep-ctkd (resolved via l8_jbroot_from_dso(),
 *      fallback /private/var/jb/.liter8-sep-ctkd, checked via lstat). When the
 *      marker is absent or removed, AppleKeyStore is never opened and every
 *      call passes straight through to stock keybagHandleForceSystemSession:.
 *   3. The persistent bag file at <jbroot>/etc/l8sepbag.kb is validated
 *      with lstat (regular file, root-owned, not group/world writable, bounded
 *      size <= 64 KiB) before loading. If a bag file exists but fails trust
 *      checks, the shim fails closed and forwards to stock rather than loading
 *      untrusted data. An ephemeral aks_create_bag fallback is used only when
 *      the bag file does not exist (ENOENT).
 *   4. Never links CryptoTokenKit or AppleKeyStore; validates method arity and
 *      type encoding before swizzling and is idempotent across repeated calls.
 */

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <os/log.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../common/l8_jbroot.h"

#define L8CTKD_DEFAULT_MARKER_PATH "/private/var/jb/.liter8-sep-ctkd"
#define L8CTKD_DEFAULT_BAG_PATH    "/private/var/jb/etc/l8sepbag.kb"

#ifndef L8CTKD_TARGET_CLASS
#define L8CTKD_TARGET_CLASS "TKLocalSEPKey"
#endif

#define L8CTKD_MAX_BAG_BYTES 65536u

typedef int (*l8ctkd_aks_load_bag_fn)(const void *, int, int32_t *);
typedef int (*l8ctkd_aks_create_bag_fn)(const void *, int, int32_t, int32_t *);
typedef int (*l8ctkd_aks_unlock_bag_fn)(int32_t, const void *, int);

#ifdef LITER8_CTKD_TEST
static const char *l8ctkd_test_progname = NULL;
#define getprogname() l8ctkd_test_progname
static l8ctkd_aks_load_bag_fn l8ctkd_test_load_bag = NULL;
static l8ctkd_aks_create_bag_fn l8ctkd_test_create_bag = NULL;
static l8ctkd_aks_unlock_bag_fn l8ctkd_test_unlock_bag = NULL;
#endif

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static int32_t g_bag_handle = -1;
static int32_t (*g_orig_keybag_handle)(id, SEL, BOOL) = NULL;

static bool l8ctkd_is_target_process(void)
{
    const char *prog = getprogname();
    return prog != NULL && strcmp(prog, "ctkd") == 0;
}

#if !defined(L8CTKD_MARKER_PATH) || !defined(L8CTKD_BAG_PATH)
static const char *l8ctkd_jbroot(void)
{
    static char s_jbroot[L8_JBROOT_SCRATCH_MAX];
    static dispatch_once_t s_once;
    dispatch_once(&s_once, ^{
        if (l8_jbroot_from_dso((const void *)&l8ctkd_jbroot, s_jbroot,
                               sizeof(s_jbroot), NULL) != 0) {
            s_jbroot[0] = '\0';
        }
    });
    return s_jbroot[0] != '\0' ? s_jbroot : NULL;
}
#endif

static const char *l8ctkd_marker_path(void)
{
#ifdef L8CTKD_MARKER_PATH
    return L8CTKD_MARKER_PATH;
#else
    static char s_marker[L8_JBROOT_SCRATCH_MAX];
    static dispatch_once_t s_once;
    dispatch_once(&s_once, ^{
        const char *jbroot = l8ctkd_jbroot();
        if (jbroot == NULL ||
            l8_jbroot_join(s_marker, sizeof(s_marker), jbroot,
                           ".liter8-sep-ctkd") != 0) {
            snprintf(s_marker, sizeof(s_marker), "%s",
                     L8CTKD_DEFAULT_MARKER_PATH);
        }
    });
    return s_marker;
#endif
}

static const char *l8ctkd_bag_path(void)
{
#ifdef L8CTKD_BAG_PATH
    return L8CTKD_BAG_PATH;
#else
    static char s_bag[L8_JBROOT_SCRATCH_MAX];
    static dispatch_once_t s_once;
    dispatch_once(&s_once, ^{
        const char *jbroot = l8ctkd_jbroot();
        if (jbroot == NULL ||
            l8_jbroot_join(s_bag, sizeof(s_bag), jbroot,
                           "etc/l8sepbag.kb") != 0) {
            snprintf(s_bag, sizeof(s_bag), "%s", L8CTKD_DEFAULT_BAG_PATH);
        }
    });
    return s_bag;
#endif
}

static bool l8ctkd_trusted_regular_file(const char *path, struct stat *out_st)
{
    struct stat st;
    if (lstat(path, &st) != 0) {
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        return false;
    }
#ifdef LITER8_CTKD_TEST
    if (st.st_uid != 0 && st.st_uid != geteuid()) {
        return false;
    }
#else
    if (st.st_uid != 0) {
        return false;
    }
#endif
    if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        return false;
    }
    if (out_st != NULL) {
        *out_st = st;
    }
    return true;
}

static bool l8ctkd_marker_enabled(void)
{
    return l8ctkd_trusted_regular_file(l8ctkd_marker_path(), NULL);
}

static bool l8ctkd_resolve_aks(l8ctkd_aks_load_bag_fn *out_load,
                               l8ctkd_aks_create_bag_fn *out_create,
                               l8ctkd_aks_unlock_bag_fn *out_unlock)
{
#ifdef LITER8_CTKD_TEST
    *out_load = l8ctkd_test_load_bag;
    *out_create = l8ctkd_test_create_bag;
    *out_unlock = l8ctkd_test_unlock_bag;
    return *out_unlock != NULL && (*out_load != NULL || *out_create != NULL);
#else
    void *aks = dlopen(
        "/System/Library/PrivateFrameworks/AppleKeyStore.framework/AppleKeyStore",
        RTLD_NOW);
    if (aks == NULL) {
        os_log_error(OS_LOG_DEFAULT, "l8ctkd: dlopen AppleKeyStore failed");
        return false;
    }
    *out_load = (l8ctkd_aks_load_bag_fn)dlsym(aks, "aks_load_bag");
    *out_create = (l8ctkd_aks_create_bag_fn)dlsym(aks, "aks_create_bag");
    *out_unlock = (l8ctkd_aks_unlock_bag_fn)dlsym(aks, "aks_unlock_bag");
    return *out_unlock != NULL && (*out_load != NULL || *out_create != NULL);
#endif
}

/* Read a trusted regular bag file without following symlinks.
 * Returns:
 *   1  loaded trusted bytes into *out_buf / *out_len
 *   0  file does not exist (ENOENT -> caller may fall back to aks_create_bag)
 *  -1  file exists but failed trust/read/size checks (fail closed)
 */
static int l8ctkd_read_bag_file(uint8_t **out_buf, size_t *out_len)
{
    *out_buf = NULL;
    *out_len = 0;

    const char *bag_path = l8ctkd_bag_path();
    int fd = open(bag_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) {
            return 0;
        }
        os_log_error(OS_LOG_DEFAULT, "l8ctkd: refused bag %{public}s (errno=%d)",
                     bag_path, errno);
        return -1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
#ifdef LITER8_CTKD_TEST
        (st.st_uid != 0 && st.st_uid != geteuid()) ||
#else
        st.st_uid != 0 ||
#endif
        (st.st_mode & (S_IWGRP | S_IWOTH)) != 0 ||
        st.st_size <= 0 || (uint64_t)st.st_size > L8CTKD_MAX_BAG_BYTES) {
        close(fd);
        os_log_error(OS_LOG_DEFAULT, "l8ctkd: untrusted or invalid bag file %{public}s",
                     bag_path);
        return -1;
    }

    size_t want = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(want);
    if (buf == NULL) {
        close(fd);
        return -1;
    }

    size_t got = 0;
    while (got < want) {
        ssize_t n = read(fd, buf + got, want - got);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
                continue;
            }
            free(buf);
            close(fd);
            return -1;
        }
        got += (size_t)n;
    }
    close(fd);

    *out_buf = buf;
    *out_len = got;
    return 1;
}

static int32_t l8ctkd_ensure_sep_bag_handle(void)
{
    pthread_mutex_lock(&g_lock);
    if (g_bag_handle > 0) {
        int32_t cached = g_bag_handle;
        pthread_mutex_unlock(&g_lock);
        return cached;
    }

    l8ctkd_aks_load_bag_fn load_bag = NULL;
    l8ctkd_aks_create_bag_fn create_bag = NULL;
    l8ctkd_aks_unlock_bag_fn unlock_bag = NULL;
    if (!l8ctkd_resolve_aks(&load_bag, &create_bag, &unlock_bag)) {
        pthread_mutex_unlock(&g_lock);
        return 0;
    }

    uint8_t *bag_buf = NULL;
    size_t bag_len = 0;
    int bag_state = l8ctkd_read_bag_file(&bag_buf, &bag_len);
    if (bag_state < 0) {
        /* Bag file exists but failed trust/size validation: fail closed. */
        pthread_mutex_unlock(&g_lock);
        return 0;
    }

    int32_t handle = -1;
    int rc = -1;
    if (bag_state == 1 && load_bag != NULL) {
        rc = load_bag(bag_buf, (int)bag_len, &handle);
        os_log(OS_LOG_DEFAULT,
               "l8ctkd: aks_load_bag(%{public}s, len=%zu) -> rc=0x%x handle=%d",
               l8ctkd_bag_path(), bag_len, rc, handle);
    } else if (bag_state == 0 && create_bag != NULL) {
        rc = create_bag(NULL, 0, 0, &handle);
        os_log(OS_LOG_DEFAULT,
               "l8ctkd: ephemeral aks_create_bag -> rc=0x%x handle=%d",
               rc, handle);
    }
    free(bag_buf);

    if (rc == 0 && handle > 0) {
        int urc = unlock_bag(handle, NULL, 0);
        os_log(OS_LOG_DEFAULT, "l8ctkd: aks_unlock_bag(%d) -> rc=0x%x",
               handle, urc);
        if (urc == 0) {
            g_bag_handle = handle;
        }
    }

    int32_t out = g_bag_handle > 0 ? g_bag_handle : 0;
    pthread_mutex_unlock(&g_lock);
    return out;
}

static int32_t l8_keybagHandleForceSystemSession(id self, SEL _cmd,
                                                 BOOL forceSystemSession)
{
    if (l8ctkd_is_target_process() && l8ctkd_marker_enabled()) {
        int32_t handle = l8ctkd_ensure_sep_bag_handle();
        if (handle > 0) {
            return handle;
        }
    }
    if (g_orig_keybag_handle != NULL) {
        return g_orig_keybag_handle(self, _cmd, forceSystemSession);
    }
    return 0;
}

static bool l8ctkd_method_matches(Method m)
{
    if (m == NULL || method_getNumberOfArguments(m) != 3) {
        return false;
    }
    char ret[16] = {0};
    char arg[16] = {0};
    method_getReturnType(m, ret, sizeof(ret));
    method_getArgumentType(m, 2, arg, sizeof(arg));
    return (ret[0] == 'i' || ret[0] == 'I') && (arg[0] == 'B' || arg[0] == 'c');
}

static bool l8ctkd_install_swizzle(void)
{
    Class cls = objc_lookUpClass(L8CTKD_TARGET_CLASS);
    if (cls == Nil) {
        return false;
    }
    Method m = class_getClassMethod(
        cls, sel_registerName("keybagHandleForceSystemSession:"));
    if (!l8ctkd_method_matches(m)) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8ctkd: TKLocalSEPKey keybagHandleForceSystemSession: missing or unexpected signature");
        return false;
    }
    IMP cur = method_getImplementation(m);
    if (cur == (IMP)l8_keybagHandleForceSystemSession) {
        return true;
    }
    g_orig_keybag_handle = (int32_t (*)(id, SEL, BOOL))cur;
    method_setImplementation(m, (IMP)l8_keybagHandleForceSystemSession);
    return true;
}

#ifndef LITER8_CTKD_TEST
__attribute__((constructor))
static void l8ctkd_init(void)
{
    if (!l8ctkd_is_target_process()) {
        return;
    }
    @autoreleasepool {
        bool hooked = l8ctkd_install_swizzle();
        if (!hooked) {
            os_log_error(OS_LOG_DEFAULT, "l8ctkd: failed to hook TKLocalSEPKey in ctkd");
            return;
        }
        if (!l8ctkd_marker_enabled()) {
            os_log(OS_LOG_DEFAULT, "l8ctkd: loaded in ctkd (marker absent, dormant, pid=%d)",
                   getpid());
            return;
        }
        int32_t handle = l8ctkd_ensure_sep_bag_handle();
        os_log(OS_LOG_DEFAULT, "l8ctkd: active in ctkd (pid=%d, handle=%d)",
               getpid(), handle);
    }
}
#endif
