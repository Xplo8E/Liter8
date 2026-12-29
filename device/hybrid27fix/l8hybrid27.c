/*
 * l8hybrid27.dylib - opt-in, marker-gated compatibility shim for booting an
 * iOS 27 userland onto an A12 iOS 18.7.12 (22H390, xnu-11417) kernel.
 *
 * Strictly PPL-safe: pure C using __DATA,__interpose (DYLD_INTERPOSE) only,
 * with zero MSHookFunction / inline code patching and zero Objective-C /
 * Foundation linkage.
 *
 * Strictly opt-in & marker-gated:
 *   Marker file: <jbroot>/.liter8-hybrid27 (root-owned regular file,
 *   no group/other write bits), alongside System early-boot marker
 *   /usr/lib/.liter8-hybrid27-pid1. When the marker is absent, unreadable, or
 *   untrusted, every interposed entry point immediately forwards to stock with
 *   zero side effects.
 *
 * Interposed surfaces (when marker is active):
 *   1. sysctlbyname:
 *      Calls stock sysctlbyname() first. Only if stock returns -1 with
 *      errno == ENOENT:
 *        - "hw.jetsam_properties_product_type" (read-only, newp == NULL):
 *          synthesizes "D431" (or valid bounded <= 63-byte ASCII string
 *          from <jbroot>/.liter8-hybrid27-product) honoring POSIX
 *          sysctlbyname size/buffer semantics.
 *          24B156 /sbin/launchd formats com.apple.jetsamproperties.%s.plist
 *          with this token directly (board product name, not hw.machine).
 *        - "hw.mempath":
 *          matches XNU CTLTYPE_STRING ("A") semantics verified in 24C69 XNU
 *          and 24A446 /sbin/launchd (which writes the selected JetsamProperties
 *          plist path via newp != NULL, newlen = strlen + 1, or aborts PID 1
 *          via _abort_with_reason(7, 1, ...)). Read-only queries (newp == NULL)
 *          synthesize NUL-terminated "1" (or the stored mempath if written
 *          earlier in-process); valid writes (0 < newlen <= 1024) succeed and
 *          store the string.
 *        - All other sysctls return -1 with errno == ENOENT untouched.
 *
 *   2. IOConnectCallMethod / IOConnectCallScalarMethod:
 *      Fixes iOS 26.6+/27 AppleKeyStore aks_unlock_bag scalarInputCount drift.
 *      Disassembly of 24A446 AppleKeyStore.framework (__aks_unlock_bag) shows
 *      selector 12 (0x0c) called via IOConnectCallMethod with scalarInputCount
 *      == 5 (scalars[0..4] = handle, passcode, len, flags&1, flags), whereas
 *      26.4 kernels accept 3 or 4 scalars and 22H390 AppleSEPKeyStore.kext
 *      selector 12 checks `cmp w8, #3` (3 scalars).
 *      Always calls stock first. Only when stock returns kIOReturnBadArgument
 *      (0xe00002c2) AND selector == 12 AND inputCnt == 5 AND the connection
 *      conforms to AppleKeyStoreUserClient / AppleKeyStore, retries with
 *      inputCnt = 4 (and if 4 also returns kIOReturnBadArgument, retries once
 *      with inputCnt = 3).
 *
 *   3. dlopen:
 *      Bridges 24B156 VideoToolbox loading of virtual dyld-shared-cache image
 *      "/System/Library/VideoCodecs/ave.videoencoder" onto the staged 22H390
 *      AppleVideoEncoder.bundle donor when the kernel is 22H390 (where
 *      AppleAVE2UserClient selectors 1, 4, and 5 differ from 24B156).
 *      When the marker is active and path matches exactly, opens
 *      "/System/Library/Video/Plug-Ins/AppleVideoEncoder.bundle/AppleVideoEncoder"
 *      with RTLD_NOW (preserving RTLD_LOCAL/RTLD_GLOBAL) and, when not
 *      RTLD_NOLOAD, resolves and calls H264H9EncoderRegister() and
 *      H9EncoderRegister() once under a reentrancy guard. If the donor or
 *      either symbol is absent, closes any partial handle and falls back to
 *      stock dlopen(path, mode).
 *
 *   Constructor (solo-load env scrub):
 *      When DYLD_INSERT_LIBRARIES contains "/usr/lib/l8hybrid27.dylib" without
 *      "/usr/lib/lhook" (or "/usr/lib/lhook.dylib"), strips only the
 *      "/usr/lib/l8hybrid27.dylib" token in-process (unsetting the variable if
 *      empty) so grandchildren spawned without lhook do not inherit it. Reads
 *      environ via _NSGetEnviron() to avoid importing getenv in production.
 */

#include <crt_externs.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/boolean.h>
#include <mach/kern_return.h>
#include <mach/port.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>

#include "../common/l8_jbroot.h"

#ifndef LITER8_HYBRID27_TEST
#include <IOKit/IOKitLib.h>
#include <IOKit/IOReturn.h>
#endif

/* Overridable so host test harnesses can compile without __DATA,__interpose. */
#ifndef DYLD_INTERPOSE
#ifdef LITER8_HYBRID27_TEST
#define DYLD_INTERPOSE(_replacement, _replacee)
#else
#define DYLD_INTERPOSE(_replacement, _replacee)                                      \
    __attribute__((used)) static struct {                                            \
        const void *replacement;                                                     \
        const void *replacee;                                                        \
    } _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = {      \
        (const void *)(unsigned long)&_replacement,                                  \
        (const void *)(unsigned long)&_replacee                                      \
    };
#endif
#endif

#define L8HYBRID27_DEFAULT_PRODUCT "D431"
#define L8HYBRID27_PRODUCT_MAX_LEN 63u
#define L8HYBRID27_MEMPATH_MAX_LEN 1024u
#define L8HYBRID27_JBROOT_CACHE_TTL_NS (60ULL * 1000000000ULL)
#define L8HYBRID27_AKS_UNLOCK_BAG_SELECTOR 12u
#define L8HYBRID27_AKS_INPUT_CNT_IOS27 5u
#define L8HYBRID27_AKS_INPUT_CNT_IOS26 4u
#define L8HYBRID27_AKS_INPUT_CNT_IOS18 3u

/* Binary-verified IOMobileFramebuffer::_kern_SwapEnd (selector 5) ABI delta:
 *   24B156 IOMobileFramebuffer sends 0x6e0 (1,760) bytes;
 *   22H390 IOMobileGraphicsFamily expects 0x514 (1,300) bytes.
 *   [0x000..0x351] (850 B) are offset-identical across both kernels;
 *   s_swap_end flag moved 0x3f0 (22H390) -> 0x3f2 (24B156);
 *   4-byte per-layer flag array moved 0x50c..0x50f (22H390) -> 0x52e..0x531 (24B156).
 */
#define L8HYBRID27_IOMFB_SWAP_END_SELECTOR 5u
#define L8HYBRID27_IOMFB_SWAP_END_SIZE_IOS27 0x6e0u
#define L8HYBRID27_IOMFB_SWAP_END_SIZE_IOS18 0x514u
#define L8HYBRID27_IOMFB_PREFIX_COPY_LEN 0x352u
#define L8HYBRID27_IOMFB_FLAG_OFF_IOS18 0x3f0u
#define L8HYBRID27_IOMFB_FLAG_OFF_IOS27 0x3f2u
#define L8HYBRID27_IOMFB_LAYER_FLAGS_OFF_IOS18 0x50cu
#define L8HYBRID27_IOMFB_LAYER_FLAGS_OFF_IOS27 0x52eu
#define L8HYBRID27_IOMFB_LAYER_FLAGS_LEN 4u

#define L8HYBRID27_AVE_DSC_PATH "/System/Library/VideoCodecs/ave.videoencoder"
#define L8HYBRID27_AVE_DONOR_PATH \
    "/System/Library/Video/Plug-Ins/AppleVideoEncoder.bundle/AppleVideoEncoder"
#define L8HYBRID27_AVE_REG_AVC_SYM "H264H9EncoderRegister"
#define L8HYBRID27_AVE_REG_HEVC_SYM "H9EncoderRegister"
#define L8HYBRID27_SELF_PATH "/usr/lib/l8hybrid27.dylib"
#define L8HYBRID27_LHOOK_PATH "/usr/lib/lhook"
#define L8HYBRID27_LHOOK_DYLIB_PATH "/usr/lib/lhook.dylib"
#define L8HYBRID27_INSERT_KEY_EQ "DYLD_INSERT_LIBRARIES="
#define L8HYBRID27_INSERT_ENV_NAME "DYLD_INSERT_LIBRARIES"
#define L8HYBRID27_INSERT_SCRUB_MAX 4096u

typedef void (*l8_ave_register_fn)(void);
typedef const char *(*l8_jbroot_fn_t)(void);

static pthread_once_t g_jbroot_sym_once = PTHREAD_ONCE_INIT;
static l8_jbroot_fn_t g_jbroot_sym_fn = NULL;

static pthread_mutex_t g_jbroot_cache_lock = PTHREAD_MUTEX_INITIALIZER;
static bool g_jbroot_cache_valid = false;
static char g_jbroot_cache[L8_JBROOT_SCRATCH_MAX];
static size_t g_jbroot_cache_len = 0;
static uint64_t g_jbroot_cache_ts_ns = 0;

#ifdef LITER8_HYBRID27_TEST
static int g_jbroot_discover_calls = 0;
static int g_product_open_calls = 0;
static bool g_test_use_fake_clock = false;
static uint64_t g_test_fake_now_ns = 0;
#endif

static uint64_t l8hybrid27_monotonic_now_ns(void)
{
#ifdef LITER8_HYBRID27_TEST
    if (g_test_use_fake_clock) {
        return g_test_fake_now_ns;
    }
#endif
    struct timespec ts = {0, 0};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void l8hybrid27_init_jbroot_sym(void)
{
    g_jbroot_sym_fn = (l8_jbroot_fn_t)dlsym(RTLD_DEFAULT, "liter8_jbroot_path");
}

static bool l8hybrid27_resolve_jbroot_cached(char *out, size_t out_cap)
{
    if (out == NULL || out_cap == 0) {
        errno = EINVAL;
        return false;
    }

    uint64_t now_ns = l8hybrid27_monotonic_now_ns();
    pthread_mutex_lock(&g_jbroot_cache_lock);
    if (g_jbroot_cache_valid &&
        now_ns >= g_jbroot_cache_ts_ns &&
        (now_ns - g_jbroot_cache_ts_ns) < L8HYBRID27_JBROOT_CACHE_TTL_NS) {
        int copy_rc = l8_jbroot_copy_out(out, out_cap, g_jbroot_cache, g_jbroot_cache_len);
        pthread_mutex_unlock(&g_jbroot_cache_lock);
        return copy_rc == 0;
    }
    pthread_mutex_unlock(&g_jbroot_cache_lock);

    char jbroot[L8_JBROOT_SCRATCH_MAX];
    int is_roothide = 0;
#ifdef LITER8_HYBRID27_TEST
    g_jbroot_discover_calls++;
#endif
    if (l8_jbroot_discover(jbroot, sizeof(jbroot), &is_roothide) != 0) {
        int discover_errno = errno;
        if (discover_errno != EPERM && discover_errno != EACCES && discover_errno != ENOENT) {
            errno = discover_errno;
            return false;
        }
        pthread_once(&g_jbroot_sym_once, l8hybrid27_init_jbroot_sym);
        const char *in_proc = g_jbroot_sym_fn ? g_jbroot_sym_fn() : NULL;
        if (!in_proc || in_proc[0] == '\0' || !l8_jbroot_is_valid_path(in_proc, &is_roothide) ||
            l8_jbroot_copy_out(jbroot, sizeof(jbroot), in_proc, strlen(in_proc)) != 0) {
            errno = discover_errno;
            return false;
        }
    }
    (void)is_roothide;

    size_t len = strlen(jbroot);
    if (len > 0 && len < sizeof(g_jbroot_cache)) {
        uint64_t store_ns = l8hybrid27_monotonic_now_ns();
        pthread_mutex_lock(&g_jbroot_cache_lock);
        memcpy(g_jbroot_cache, jbroot, len + 1u);
        g_jbroot_cache_len = len;
        g_jbroot_cache_ts_ns = store_ns;
        g_jbroot_cache_valid = true;
        pthread_mutex_unlock(&g_jbroot_cache_lock);
    }
    return l8_jbroot_copy_out(out, out_cap, jbroot, len) == 0;
}

static bool l8hybrid27_resolve_jbroot_file(const char *rel_name, char *out, size_t out_cap)
{
    if (rel_name == NULL || out == NULL || out_cap == 0) {
        errno = EINVAL;
        return false;
    }
    char jbroot[L8_JBROOT_SCRATCH_MAX];
    if (!l8hybrid27_resolve_jbroot_cached(jbroot, sizeof(jbroot))) {
        return false;
    }
    return l8_jbroot_join(out, out_cap, jbroot, rel_name) == 0;
}

#ifdef LITER8_HYBRID27_TEST

typedef mach_port_t io_object_t;
typedef io_object_t io_service_t;
typedef io_object_t io_connect_t;
typedef char io_name_t[128];

#ifndef IO_OBJECT_NULL
#define IO_OBJECT_NULL ((io_object_t)0)
#endif
#ifndef kIOReturnError
#define kIOReturnError ((kern_return_t)0xe00002bc)
#endif
#ifndef kIOReturnBadArgument
#define kIOReturnBadArgument ((kern_return_t)0xe00002c2)
#endif
#ifndef kIOReturnNotFound
#define kIOReturnNotFound ((kern_return_t)0xe00002f0)
#endif

typedef int (*l8_sysctlbyname_fn)(const char *, void *, size_t *, void *, size_t);
typedef kern_return_t (*l8_ioconnect_method_fn)(
    mach_port_t, uint32_t, const uint64_t *, uint32_t,
    const void *, size_t, uint64_t *, uint32_t *, void *, size_t *);
typedef kern_return_t (*l8_ioconnect_scalar_fn)(
    mach_port_t, uint32_t, const uint64_t *, uint32_t, uint64_t *, uint32_t *);
typedef kern_return_t (*l8_ioconnect_struct_fn)(
    mach_port_t, uint32_t, const void *, size_t, void *, size_t *);
typedef boolean_t (*l8_ioobject_conforms_fn)(io_object_t, const io_name_t);
typedef kern_return_t (*l8_ioconnect_get_service_fn)(io_connect_t, io_service_t *);
typedef kern_return_t (*l8_ioobject_release_fn)(io_object_t);
typedef void *(*l8_dlopen_fn)(const char *, int);
typedef void *(*l8_dlsym_fn)(void *, const char *);
typedef int (*l8_dlclose_fn)(void *);

static l8_sysctlbyname_fn l8_test_stock_sysctlbyname = NULL;
static l8_ioconnect_method_fn l8_test_stock_IOConnectCallMethod = NULL;
static l8_ioconnect_scalar_fn l8_test_stock_IOConnectCallScalarMethod = NULL;
static l8_ioconnect_struct_fn l8_test_stock_IOConnectCallStructMethod = NULL;
static l8_ioobject_conforms_fn l8_test_stock_IOObjectConformsTo = NULL;
static l8_ioconnect_get_service_fn l8_test_stock_IOConnectGetService = NULL;
static l8_ioobject_release_fn l8_test_stock_IOObjectRelease = NULL;
static l8_dlopen_fn l8_test_stock_dlopen = NULL;
static l8_dlsym_fn l8_test_stock_dlsym = NULL;
static l8_dlclose_fn l8_test_stock_dlclose = NULL;

static bool l8hybrid27_copy_path(char *out, size_t out_cap, const char *src)
{
    if (out == NULL || out_cap == 0 || src == NULL || src[0] == '\0') {
        errno = EINVAL;
        return false;
    }
    size_t len = strlen(src);
    if (len >= out_cap) {
        errno = ENAMETOOLONG;
        return false;
    }
    memcpy(out, src, len + 1u);
    return true;
}

static bool l8hybrid27_resolve_marker_path(char *out, size_t out_cap)
{
    const char *env = getenv("LITER8_HYBRID27_MARKER_PATH");
    if (env != NULL && env[0] != '\0') {
        return l8hybrid27_copy_path(out, out_cap, env);
    }
#ifdef LITER8_HYBRID27_MARKER_PATH
    if (LITER8_HYBRID27_MARKER_PATH[0] != '\0') {
        return l8hybrid27_copy_path(out, out_cap, LITER8_HYBRID27_MARKER_PATH);
    }
#endif
    return l8hybrid27_resolve_jbroot_file(".liter8-hybrid27", out, out_cap);
}

static const char *l8hybrid27_sys_marker_path(void)
{
    const char *env = getenv("LITER8_HYBRID27_SYS_MARKER_PATH");
    if (env != NULL && env[0] != '\0') {
        return env;
    }
    return NULL;
}

static bool l8hybrid27_resolve_product_path(char *out, size_t out_cap)
{
    const char *env = getenv("LITER8_HYBRID27_PRODUCT_PATH");
    if (env != NULL && env[0] != '\0') {
        return l8hybrid27_copy_path(out, out_cap, env);
    }
#ifdef LITER8_HYBRID27_PRODUCT_PATH
    if (LITER8_HYBRID27_PRODUCT_PATH[0] != '\0') {
        return l8hybrid27_copy_path(out, out_cap, LITER8_HYBRID27_PRODUCT_PATH);
    }
#endif
    return l8hybrid27_resolve_jbroot_file(".liter8-hybrid27-product", out, out_cap);
}

static const char *l8hybrid27_ave_donor_path(void)
{
    const char *env = getenv("LITER8_HYBRID27_AVE_DONOR_PATH");
    if (env != NULL && env[0] != '\0') {
        return env;
    }
    return L8HYBRID27_AVE_DONOR_PATH;
}

static bool l8hybrid27_uid_trusted(uid_t uid)
{
    return uid == 0 || uid == geteuid();
}

static int l8_stock_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                                 void *newp, size_t newlen)
{
    if (l8_test_stock_sysctlbyname != NULL) {
        return l8_test_stock_sysctlbyname(name, oldp, oldlenp, newp, newlen);
    }
    errno = ENOENT;
    return -1;
}

static kern_return_t l8_stock_IOConnectCallMethod(
    mach_port_t connection, uint32_t selector,
    const uint64_t *input, uint32_t inputCnt,
    const void *inputStruct, size_t inputStructCnt,
    uint64_t *output, uint32_t *outputCnt,
    void *outputStruct, size_t *outputStructCnt)
{
    if (l8_test_stock_IOConnectCallMethod != NULL) {
        return l8_test_stock_IOConnectCallMethod(
            connection, selector, input, inputCnt,
            inputStruct, inputStructCnt,
            output, outputCnt, outputStruct, outputStructCnt);
    }
    return kIOReturnBadArgument;
}

static kern_return_t l8_stock_IOConnectCallScalarMethod(
    mach_port_t connection, uint32_t selector,
    const uint64_t *input, uint32_t inputCnt,
    uint64_t *output, uint32_t *outputCnt)
{
    if (l8_test_stock_IOConnectCallScalarMethod != NULL) {
        return l8_test_stock_IOConnectCallScalarMethod(
            connection, selector, input, inputCnt, output, outputCnt);
    }
    return kIOReturnBadArgument;
}

static kern_return_t l8_stock_IOConnectCallStructMethod(
    mach_port_t connection, uint32_t selector,
    const void *inputStruct, size_t inputStructCnt,
    void *outputStruct, size_t *outputStructCnt)
{
    if (l8_test_stock_IOConnectCallStructMethod != NULL) {
        return l8_test_stock_IOConnectCallStructMethod(
            connection, selector, inputStruct, inputStructCnt,
            outputStruct, outputStructCnt);
    }
    return kIOReturnBadArgument;
}

static boolean_t l8_stock_IOObjectConformsTo(io_object_t object, const io_name_t className)
{
    if (l8_test_stock_IOObjectConformsTo != NULL) {
        return l8_test_stock_IOObjectConformsTo(object, className);
    }
    return 0;
}

static kern_return_t l8_stock_IOConnectGetService(io_connect_t connect, io_service_t *service)
{
    if (l8_test_stock_IOConnectGetService != NULL) {
        return l8_test_stock_IOConnectGetService(connect, service);
    }
    if (service != NULL) {
        *service = IO_OBJECT_NULL;
    }
    return kIOReturnNotFound;
}

static kern_return_t l8_stock_IOObjectRelease(io_object_t object)
{
    if (l8_test_stock_IOObjectRelease != NULL) {
        return l8_test_stock_IOObjectRelease(object);
    }
    return KERN_SUCCESS;
}

static void *l8_stock_dlopen(const char *path, int mode)
{
    if (l8_test_stock_dlopen != NULL) {
        return l8_test_stock_dlopen(path, mode);
    }
    return NULL;
}

static void *l8_stock_dlsym(void *handle, const char *symbol)
{
    if (l8_test_stock_dlsym != NULL) {
        return l8_test_stock_dlsym(handle, symbol);
    }
    return NULL;
}

static int l8_stock_dlclose(void *handle)
{
    if (l8_test_stock_dlclose != NULL) {
        return l8_test_stock_dlclose(handle);
    }
    return 0;
}

#else /* !LITER8_HYBRID27_TEST */

static bool l8hybrid27_resolve_marker_path(char *out, size_t out_cap)
{
    return l8hybrid27_resolve_jbroot_file(".liter8-hybrid27", out, out_cap);
}

static const char *l8hybrid27_sys_marker_path(void)
{
    return "/usr/lib/.liter8-hybrid27-pid1";
}

static bool l8hybrid27_resolve_product_path(char *out, size_t out_cap)
{
    return l8hybrid27_resolve_jbroot_file(".liter8-hybrid27-product", out, out_cap);
}

static const char *l8hybrid27_ave_donor_path(void)
{
    return L8HYBRID27_AVE_DONOR_PATH;
}

static bool l8hybrid27_uid_trusted(uid_t uid)
{
    return uid == 0;
}

static int l8_stock_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                                 void *newp, size_t newlen)
{
    return sysctlbyname(name, oldp, oldlenp, newp, newlen);
}

static kern_return_t l8_stock_IOConnectCallMethod(
    mach_port_t connection, uint32_t selector,
    const uint64_t *input, uint32_t inputCnt,
    const void *inputStruct, size_t inputStructCnt,
    uint64_t *output, uint32_t *outputCnt,
    void *outputStruct, size_t *outputStructCnt)
{
    return IOConnectCallMethod(
        connection, selector, input, inputCnt,
        inputStruct, inputStructCnt,
        output, outputCnt, outputStruct, outputStructCnt);
}

static kern_return_t l8_stock_IOConnectCallScalarMethod(
    mach_port_t connection, uint32_t selector,
    const uint64_t *input, uint32_t inputCnt,
    uint64_t *output, uint32_t *outputCnt)
{
    return IOConnectCallScalarMethod(
        connection, selector, input, inputCnt, output, outputCnt);
}

static kern_return_t l8_stock_IOConnectCallStructMethod(
    mach_port_t connection, uint32_t selector,
    const void *inputStruct, size_t inputStructCnt,
    void *outputStruct, size_t *outputStructCnt)
{
    return IOConnectCallStructMethod(
        connection, selector, inputStruct, inputStructCnt,
        outputStruct, outputStructCnt);
}

static boolean_t l8_stock_IOObjectConformsTo(io_object_t object, const io_name_t className)
{
    return IOObjectConformsTo(object, className);
}

static kern_return_t l8_stock_IOConnectGetService(io_connect_t connect, io_service_t *service)
{
    return IOConnectGetService(connect, service);
}

static kern_return_t l8_stock_IOObjectRelease(io_object_t object)
{
    return IOObjectRelease(object);
}

static void *l8_stock_dlopen(const char *path, int mode)
{
    return dlopen(path, mode);
}

static void *l8_stock_dlsym(void *handle, const char *symbol)
{
    return dlsym(handle, symbol);
}

static int l8_stock_dlclose(void *handle)
{
    return dlclose(handle);
}

#endif /* LITER8_HYBRID27_TEST */

static pthread_mutex_t g_mempath_lock = PTHREAD_MUTEX_INITIALIZER;
static bool g_mempath_set = false;
static char g_mempath_buf[L8HYBRID27_MEMPATH_MAX_LEN + 1];

static pthread_mutex_t g_ave_reg_lock = PTHREAD_MUTEX_INITIALIZER;
static bool g_ave_registered = false;

static pthread_mutex_t g_product_cache_lock = PTHREAD_MUTEX_INITIALIZER;
static bool g_product_cache_valid = false;
static char g_product_cache_path[L8_JBROOT_SCRATCH_MAX];
static dev_t g_product_cache_dev = 0;
static ino_t g_product_cache_ino = 0;
static off_t g_product_cache_size = 0;
static mode_t g_product_cache_mode = 0;
static uid_t g_product_cache_uid = 0;
static struct timespec g_product_cache_mtime = {0, 0};
static struct timespec g_product_cache_ctime = {0, 0};
static char g_product_cache_val[L8HYBRID27_PRODUCT_MAX_LEN + 1];

static __thread bool g_in_ioconnect = false;
static __thread bool g_in_dlopen = false;

static bool l8hybrid27_trusted_marker_file(const char *path)
{
    if (path == NULL) {
        return false;
    }
    struct stat st;
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
        return false;
    }
    if (!l8hybrid27_uid_trusted(st.st_uid)) {
        return false;
    }
    if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        return false;
    }
    return true;
}

static bool l8hybrid27_marker_enabled(void)
{
    char marker_path[L8_JBROOT_SCRATCH_MAX];
    errno = 0;
    if (l8hybrid27_resolve_marker_path(marker_path, sizeof(marker_path))) {
        if (l8hybrid27_trusted_marker_file(marker_path)) {
            return true;
        }
    } else if (errno == EEXIST) {
        return false;
    }
    return l8hybrid27_trusted_marker_file(l8hybrid27_sys_marker_path());
}

static bool l8hybrid27_product_string_valid(const char *s, size_t len)
{
    if (len == 0 || len > L8HYBRID27_PRODUCT_MAX_LEN) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        /* Require printable non-whitespace ASCII without path separators. */
        if (c < 0x21u || c > 0x7eu || c == '/' || c == '\\') {
            return false;
        }
        if (i + 1 < len && s[i] == '.' && s[i + 1] == '.') {
            return false;
        }
    }
    return true;
}

static bool l8hybrid27_stat_matches_product_cache(const char *path, const struct stat *st)
{
    return g_product_cache_valid &&
           strcmp(g_product_cache_path, path) == 0 &&
           g_product_cache_dev == st->st_dev &&
           g_product_cache_ino == st->st_ino &&
           g_product_cache_size == st->st_size &&
           g_product_cache_mode == st->st_mode &&
           g_product_cache_uid == st->st_uid &&
           g_product_cache_mtime.tv_sec == st->st_mtimespec.tv_sec &&
           g_product_cache_mtime.tv_nsec == st->st_mtimespec.tv_nsec &&
           g_product_cache_ctime.tv_sec == st->st_ctimespec.tv_sec &&
           g_product_cache_ctime.tv_nsec == st->st_ctimespec.tv_nsec;
}

static void l8hybrid27_store_product_cache(const char *path, const struct stat *st, const char *val)
{
    size_t plen = strlen(path);
    size_t vlen = strlen(val);
    if (plen >= sizeof(g_product_cache_path) || vlen >= sizeof(g_product_cache_val)) {
        return;
    }
    pthread_mutex_lock(&g_product_cache_lock);
    memcpy(g_product_cache_path, path, plen + 1u);
    g_product_cache_dev = st->st_dev;
    g_product_cache_ino = st->st_ino;
    g_product_cache_size = st->st_size;
    g_product_cache_mode = st->st_mode;
    g_product_cache_uid = st->st_uid;
    g_product_cache_mtime = st->st_mtimespec;
    g_product_cache_ctime = st->st_ctimespec;
    memcpy(g_product_cache_val, val, vlen + 1u);
    g_product_cache_valid = true;
    pthread_mutex_unlock(&g_product_cache_lock);
}

static void l8hybrid27_read_product(char *out, size_t out_cap)
{
    if (out == NULL || out_cap < sizeof(L8HYBRID27_DEFAULT_PRODUCT)) {
        return;
    }
    memcpy(out, L8HYBRID27_DEFAULT_PRODUCT, sizeof(L8HYBRID27_DEFAULT_PRODUCT));

    char path[L8_JBROOT_SCRATCH_MAX];
    if (!l8hybrid27_resolve_product_path(path, sizeof(path))) {
        return;
    }

    struct stat lst;
    if (lstat(path, &lst) != 0 || !S_ISREG(lst.st_mode) ||
        !l8hybrid27_uid_trusted(lst.st_uid) ||
        (lst.st_mode & (S_IWGRP | S_IWOTH)) != 0 ||
        lst.st_size <= 0 || lst.st_size > 128) {
        pthread_mutex_lock(&g_product_cache_lock);
        g_product_cache_valid = false;
        pthread_mutex_unlock(&g_product_cache_lock);
        return;
    }

    pthread_mutex_lock(&g_product_cache_lock);
    if (l8hybrid27_stat_matches_product_cache(path, &lst)) {
        size_t clen = strlen(g_product_cache_val);
        if (clen + 1u <= out_cap) {
            memcpy(out, g_product_cache_val, clen + 1u);
        }
        pthread_mutex_unlock(&g_product_cache_lock);
        return;
    }
    pthread_mutex_unlock(&g_product_cache_lock);

#ifdef LITER8_HYBRID27_TEST
    g_product_open_calls++;
#endif
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_dev != lst.st_dev || st.st_ino != lst.st_ino ||
        !l8hybrid27_uid_trusted(st.st_uid) ||
        (st.st_mode & (S_IWGRP | S_IWOTH)) != 0 ||
        st.st_size <= 0 || st.st_size > 128) {
        close(fd);
        return;
    }

    char raw[129];
    size_t total = 0;
    while (total < sizeof(raw)) {
        ssize_t n = read(fd, raw + total, sizeof(raw) - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    close(fd);

    if (total == 0 || total > 128 || memchr(raw, '\0', total) != NULL) {
        l8hybrid27_store_product_cache(path, &st, L8HYBRID27_DEFAULT_PRODUCT);
        return;
    }

    while (total > 0 && (raw[total - 1] == '\n' || raw[total - 1] == '\r')) {
        total--;
    }
    if (!l8hybrid27_product_string_valid(raw, total) || total + 1 > out_cap) {
        l8hybrid27_store_product_cache(path, &st, L8HYBRID27_DEFAULT_PRODUCT);
        return;
    }
    memcpy(out, raw, total);
    out[total] = '\0';
    l8hybrid27_store_product_cache(path, &st, out);
}

static int l8hybrid27_serve_string(const char *value, void *oldp, size_t *oldlenp)
{
    if (oldlenp == NULL) {
        errno = EINVAL;
        return -1;
    }
    size_t len_with_nul = strlen(value) + 1u;
    if (oldp == NULL) {
        *oldlenp = len_with_nul;
        errno = 0;
        return 0;
    }
    if (*oldlenp < len_with_nul) {
        *oldlenp = len_with_nul;
        errno = ENOMEM;
        return -1;
    }
    memcpy(oldp, value, len_with_nul);
    *oldlenp = len_with_nul;
    errno = 0;
    return 0;
}

static void l8hybrid27_copy_mempath(char *out, size_t out_cap)
{
    pthread_mutex_lock(&g_mempath_lock);
    const char *src = g_mempath_set ? g_mempath_buf : "1";
    size_t len_with_nul = strlen(src) + 1u;
    if (len_with_nul <= out_cap) {
        memcpy(out, src, len_with_nul);
    } else if (out_cap > 0) {
        memcpy(out, src, out_cap - 1u);
        out[out_cap - 1u] = '\0';
    }
    pthread_mutex_unlock(&g_mempath_lock);
}

static void l8hybrid27_store_mempath(const char *src, size_t newlen)
{
    if (newlen > L8HYBRID27_MEMPATH_MAX_LEN) {
        return;
    }
    pthread_mutex_lock(&g_mempath_lock);
    memcpy(g_mempath_buf, src, newlen);
    g_mempath_buf[newlen] = '\0';
    g_mempath_set = true;
    pthread_mutex_unlock(&g_mempath_lock);
}

static int l8_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                           void *newp, size_t newlen)
{
    int rc = l8_stock_sysctlbyname(name, oldp, oldlenp, newp, newlen);
    int saved_errno = errno;

    if (rc == 0 || saved_errno != ENOENT || name == NULL) {
        errno = saved_errno;
        return rc;
    }

    bool is_product = (strcmp(name, "hw.jetsam_properties_product_type") == 0);
    bool is_mempath = (!is_product && strcmp(name, "hw.mempath") == 0);
    if (!is_product && !is_mempath) {
        errno = saved_errno;
        return -1;
    }

    if (!l8hybrid27_marker_enabled()) {
        errno = saved_errno;
        return -1;
    }

    if (is_product) {
        if (newp != NULL) {
            errno = saved_errno;
            return -1;
        }
        char product[L8HYBRID27_PRODUCT_MAX_LEN + 1];
        l8hybrid27_read_product(product, sizeof(product));
        return l8hybrid27_serve_string(product, oldp, oldlenp);
    }

    /* hw.mempath (CTLTYPE_STRING, format "A"): launchd writes the chosen
     * JetsamProperties plist path (newp != NULL, oldp == NULL, oldlenp == NULL),
     * while read queries (newp == NULL) expect a NUL-terminated string. */
    if (newp != NULL) {
        if (newlen == 0) {
            errno = EINVAL;
            return -1;
        }
        if (newlen > L8HYBRID27_MEMPATH_MAX_LEN) {
            errno = EOVERFLOW;
            return -1;
        }
        if (oldp != NULL || oldlenp != NULL) {
            char prev[L8HYBRID27_MEMPATH_MAX_LEN + 1];
            l8hybrid27_copy_mempath(prev, sizeof(prev));
            if (l8hybrid27_serve_string(prev, oldp, oldlenp) != 0) {
                return -1;
            }
        }
        l8hybrid27_store_mempath((const char *)newp, newlen);
        errno = 0;
        return 0;
    }

    char cur[L8HYBRID27_MEMPATH_MAX_LEN + 1];
    l8hybrid27_copy_mempath(cur, sizeof(cur));
    return l8hybrid27_serve_string(cur, oldp, oldlenp);
}

static bool l8hybrid27_is_aks_connection(mach_port_t connection)
{
    if (connection == IO_OBJECT_NULL) {
        return false;
    }
    if (l8_stock_IOObjectConformsTo(connection, "AppleKeyStoreUserClient")) {
        return true;
    }
    io_service_t service = IO_OBJECT_NULL;
    if (l8_stock_IOConnectGetService(connection, &service) == KERN_SUCCESS &&
        service != IO_OBJECT_NULL) {
        boolean_t conforms = l8_stock_IOObjectConformsTo(service, "AppleKeyStore");
        (void)l8_stock_IOObjectRelease(service);
        if (conforms) {
            return true;
        }
    }
    return false;
}

static bool l8hybrid27_is_iomfb_connection(mach_port_t connection)
{
    if (connection == IO_OBJECT_NULL) {
        return false;
    }
    if (l8_stock_IOObjectConformsTo(connection, "IOMobileFramebufferUserClient")) {
        return true;
    }
    io_service_t service = IO_OBJECT_NULL;
    if (l8_stock_IOConnectGetService(connection, &service) == KERN_SUCCESS &&
        service != IO_OBJECT_NULL) {
        boolean_t conforms = l8_stock_IOObjectConformsTo(service, "IOMobileFramebuffer");
        (void)l8_stock_IOObjectRelease(service);
        if (conforms) {
            return true;
        }
    }
    return false;
}

static void l8hybrid27_translate_iomfb_swap_end(const uint8_t *src, uint8_t *dst)
{
    memset(dst, 0, L8HYBRID27_IOMFB_SWAP_END_SIZE_IOS18);
    memcpy(dst, src, L8HYBRID27_IOMFB_PREFIX_COPY_LEN);
    dst[L8HYBRID27_IOMFB_FLAG_OFF_IOS18] = src[L8HYBRID27_IOMFB_FLAG_OFF_IOS27];
    memcpy(dst + L8HYBRID27_IOMFB_LAYER_FLAGS_OFF_IOS18,
           src + L8HYBRID27_IOMFB_LAYER_FLAGS_OFF_IOS27,
           L8HYBRID27_IOMFB_LAYER_FLAGS_LEN);
}

static kern_return_t l8_IOConnectCallMethod(
    mach_port_t connection,
    uint32_t selector,
    const uint64_t *input,
    uint32_t inputCnt,
    const void *inputStruct,
    size_t inputStructCnt,
    uint64_t *output,
    uint32_t *outputCnt,
    void *outputStruct,
    size_t *outputStructCnt)
{
    uint32_t saved_out_cnt = (outputCnt != NULL) ? *outputCnt : 0u;
    size_t saved_out_struct_cnt = (outputStructCnt != NULL) ? *outputStructCnt : 0u;

    bool was_in = g_in_ioconnect;
    g_in_ioconnect = true;
    kern_return_t rc = l8_stock_IOConnectCallMethod(
        connection, selector, input, inputCnt,
        inputStruct, inputStructCnt,
        output, outputCnt, outputStruct, outputStructCnt);
    g_in_ioconnect = was_in;

    if (was_in) {
        return rc;
    }

    /* Path A: IOMobileFramebuffer::_kern_SwapEnd (selector 5, 0x6e0 -> 0x514). */
    if (((uint32_t)rc == (uint32_t)kIOReturnBadArgument ||
         (uint32_t)rc == (uint32_t)kIOReturnError) &&
        selector == L8HYBRID27_IOMFB_SWAP_END_SELECTOR &&
        input == NULL && inputCnt == 0u &&
        inputStruct != NULL &&
        inputStructCnt == L8HYBRID27_IOMFB_SWAP_END_SIZE_IOS27) {
        if (!l8hybrid27_marker_enabled() ||
            !l8hybrid27_is_iomfb_connection(connection)) {
            return rc;
        }
        uint8_t translated[L8HYBRID27_IOMFB_SWAP_END_SIZE_IOS18];
        l8hybrid27_translate_iomfb_swap_end((const uint8_t *)inputStruct, translated);
        if (outputCnt != NULL) {
            *outputCnt = saved_out_cnt;
        }
        if (outputStructCnt != NULL) {
            *outputStructCnt = saved_out_struct_cnt;
        }
        g_in_ioconnect = true;
        rc = l8_stock_IOConnectCallMethod(
            connection, selector, input, inputCnt,
            translated, sizeof(translated),
            output, outputCnt, outputStruct, outputStructCnt);
        g_in_ioconnect = was_in;
        return rc;
    }

    /* Path B: AppleKeyStore::__aks_unlock_bag (selector 12, inputCnt 5 -> 4 -> 3). */
    if ((uint32_t)rc != (uint32_t)kIOReturnBadArgument ||
        inputCnt != L8HYBRID27_AKS_INPUT_CNT_IOS27 ||
        selector != L8HYBRID27_AKS_UNLOCK_BAG_SELECTOR ||
        input == NULL ||
        inputStruct != NULL ||
        inputStructCnt != 0u) {
        return rc;
    }

    if (!l8hybrid27_marker_enabled() ||
        !l8hybrid27_is_aks_connection(connection)) {
        return rc;
    }

    if (outputCnt != NULL) {
        *outputCnt = saved_out_cnt;
    }
    if (outputStructCnt != NULL) {
        *outputStructCnt = saved_out_struct_cnt;
    }

    g_in_ioconnect = true;
    rc = l8_stock_IOConnectCallMethod(
        connection, selector, input, L8HYBRID27_AKS_INPUT_CNT_IOS26,
        inputStruct, inputStructCnt,
        output, outputCnt, outputStruct, outputStructCnt);
    if ((uint32_t)rc == (uint32_t)kIOReturnBadArgument) {
        if (outputCnt != NULL) {
            *outputCnt = saved_out_cnt;
        }
        if (outputStructCnt != NULL) {
            *outputStructCnt = saved_out_struct_cnt;
        }
        rc = l8_stock_IOConnectCallMethod(
            connection, selector, input, L8HYBRID27_AKS_INPUT_CNT_IOS18,
            inputStruct, inputStructCnt,
            output, outputCnt, outputStruct, outputStructCnt);
    }
    g_in_ioconnect = was_in;
    return rc;
}

static kern_return_t l8_IOConnectCallScalarMethod(
    mach_port_t connection,
    uint32_t selector,
    const uint64_t *input,
    uint32_t inputCnt,
    uint64_t *output,
    uint32_t *outputCnt)
{
    uint32_t saved_out_cnt = (outputCnt != NULL) ? *outputCnt : 0u;

    bool was_in = g_in_ioconnect;
    g_in_ioconnect = true;
    kern_return_t rc = l8_stock_IOConnectCallScalarMethod(
        connection, selector, input, inputCnt, output, outputCnt);
    g_in_ioconnect = was_in;

    if (was_in ||
        (uint32_t)rc != (uint32_t)kIOReturnBadArgument ||
        inputCnt != L8HYBRID27_AKS_INPUT_CNT_IOS27 ||
        selector != L8HYBRID27_AKS_UNLOCK_BAG_SELECTOR ||
        input == NULL) {
        return rc;
    }

    if (!l8hybrid27_marker_enabled() ||
        !l8hybrid27_is_aks_connection(connection)) {
        return rc;
    }

    if (outputCnt != NULL) {
        *outputCnt = saved_out_cnt;
    }

    g_in_ioconnect = true;
    rc = l8_stock_IOConnectCallScalarMethod(
        connection, selector, input, L8HYBRID27_AKS_INPUT_CNT_IOS26,
        output, outputCnt);
    if ((uint32_t)rc == (uint32_t)kIOReturnBadArgument) {
        if (outputCnt != NULL) {
            *outputCnt = saved_out_cnt;
        }
        rc = l8_stock_IOConnectCallScalarMethod(
            connection, selector, input, L8HYBRID27_AKS_INPUT_CNT_IOS18,
            output, outputCnt);
    }
    g_in_ioconnect = was_in;
    return rc;
}

static kern_return_t l8_IOConnectCallStructMethod(
    mach_port_t connection,
    uint32_t selector,
    const void *inputStruct,
    size_t inputStructCnt,
    void *outputStruct,
    size_t *outputStructCnt)
{
    size_t saved_out_struct_cnt = (outputStructCnt != NULL) ? *outputStructCnt : 0u;

    bool was_in = g_in_ioconnect;
    g_in_ioconnect = true;
    kern_return_t rc = l8_stock_IOConnectCallStructMethod(
        connection, selector, inputStruct, inputStructCnt,
        outputStruct, outputStructCnt);
    g_in_ioconnect = was_in;

    if (was_in ||
        ((uint32_t)rc != (uint32_t)kIOReturnBadArgument &&
         (uint32_t)rc != (uint32_t)kIOReturnError) ||
        selector != L8HYBRID27_IOMFB_SWAP_END_SELECTOR ||
        inputStruct == NULL ||
        inputStructCnt != L8HYBRID27_IOMFB_SWAP_END_SIZE_IOS27) {
        return rc;
    }

    if (!l8hybrid27_marker_enabled() ||
        !l8hybrid27_is_iomfb_connection(connection)) {
        return rc;
    }

    uint8_t translated[L8HYBRID27_IOMFB_SWAP_END_SIZE_IOS18];
    l8hybrid27_translate_iomfb_swap_end((const uint8_t *)inputStruct, translated);
    if (outputStructCnt != NULL) {
        *outputStructCnt = saved_out_struct_cnt;
    }

    g_in_ioconnect = true;
    rc = l8_stock_IOConnectCallStructMethod(
        connection, selector, translated, sizeof(translated),
        outputStruct, outputStructCnt);
    g_in_ioconnect = was_in;
    return rc;
}

static void *l8_dlopen(const char *path, int mode)
{
    if (g_in_dlopen || path == NULL ||
        strcmp(path, L8HYBRID27_AVE_DSC_PATH) != 0) {
        return l8_stock_dlopen(path, mode);
    }

    if (!l8hybrid27_marker_enabled()) {
        return l8_stock_dlopen(path, mode);
    }

    const char *donor_path = l8hybrid27_ave_donor_path();
    bool is_noload = (mode & RTLD_NOLOAD) != 0;
    int donor_mode = is_noload ? mode : ((mode & ~RTLD_LAZY) | RTLD_NOW);

    bool was_in = g_in_dlopen;
    g_in_dlopen = true;

    void *handle = l8_stock_dlopen(donor_path, donor_mode);
    if (handle == NULL) {
        void *fallback = l8_stock_dlopen(path, mode);
        g_in_dlopen = was_in;
        return fallback;
    }

    l8_ave_register_fn reg_avc =
        (l8_ave_register_fn)l8_stock_dlsym(handle, L8HYBRID27_AVE_REG_AVC_SYM);
    l8_ave_register_fn reg_hevc =
        (l8_ave_register_fn)l8_stock_dlsym(handle, L8HYBRID27_AVE_REG_HEVC_SYM);
    if (reg_avc == NULL || reg_hevc == NULL) {
        (void)l8_stock_dlclose(handle);
        void *fallback = l8_stock_dlopen(path, mode);
        g_in_dlopen = was_in;
        return fallback;
    }

    if (!is_noload) {
        /* Hold lock across registration so concurrent callers never observe an
         * unregistered donor handle; g_in_dlopen blocks same-thread reentrancy. */
        pthread_mutex_lock(&g_ave_reg_lock);
        if (!g_ave_registered) {
            reg_avc();
            reg_hevc();
            g_ave_registered = true;
        }
        pthread_mutex_unlock(&g_ave_reg_lock);
    }

    g_in_dlopen = was_in;
    return handle;
}

static bool l8hybrid27_tok_eq(const char *start, size_t len, const char *lit)
{
    return strlen(lit) == len && memcmp(start, lit, len) == 0;
}

static const char *l8hybrid27_find_env_value(char *const envp[], const char *key_eq)
{
    if (envp == NULL || key_eq == NULL) {
        return NULL;
    }
    size_t klen = strlen(key_eq);
    const char *val = NULL;
    for (size_t i = 0; envp[i] != NULL; i++) {
        if (strncmp(envp[i], key_eq, klen) == 0) {
            val = envp[i] + klen;
        }
    }
    return val;
}

/* Returns true when existing contains l8hybrid27.dylib without lhook and fits
 * in out_cap; writes "" into out to signal unsetenv, or the cleaned list. */
static bool l8hybrid27_compute_solo_scrub(const char *existing, char *out, size_t out_cap)
{
    if (existing == NULL || existing[0] == '\0' || out == NULL || out_cap == 0) {
        return false;
    }
    size_t existing_len = strlen(existing);
    if (existing_len >= out_cap) {
        return false;
    }

    bool has_self = false;
    bool has_lhook = false;
    const char *p = existing;
    for (;;) {
        const char *colon = strchr(p, ':');
        size_t len = colon ? (size_t)(colon - p) : strlen(p);
        if (l8hybrid27_tok_eq(p, len, L8HYBRID27_SELF_PATH)) {
            has_self = true;
        } else if (l8hybrid27_tok_eq(p, len, L8HYBRID27_LHOOK_PATH) ||
                   l8hybrid27_tok_eq(p, len, L8HYBRID27_LHOOK_DYLIB_PATH)) {
            has_lhook = true;
            break;
        }
        if (colon == NULL) {
            break;
        }
        p = colon + 1;
    }

    if (!has_self || has_lhook) {
        return false;
    }

    size_t pos = 0;
    p = existing;
    for (;;) {
        const char *colon = strchr(p, ':');
        size_t len = colon ? (size_t)(colon - p) : strlen(p);
        if (len > 0 && !l8hybrid27_tok_eq(p, len, L8HYBRID27_SELF_PATH)) {
            size_t need = len + (pos > 0 ? 1u : 0u);
            if (pos + need >= out_cap) {
                return false;
            }
            if (pos > 0) {
                out[pos++] = ':';
            }
            memcpy(out + pos, p, len);
            pos += len;
        }
        if (colon == NULL) {
            break;
        }
        p = colon + 1;
    }
    out[pos] = '\0';
    return true;
}

#ifndef LITER8_HYBRID27_TEST
__attribute__((constructor))
static void l8hybrid27_scrub_solo_env(void)
{
    int saved_errno = errno;
    char ***envp_ptr = _NSGetEnviron();
    const char *existing = (envp_ptr != NULL && *envp_ptr != NULL)
        ? l8hybrid27_find_env_value(*envp_ptr, L8HYBRID27_INSERT_KEY_EQ)
        : NULL;
    char cleaned[L8HYBRID27_INSERT_SCRUB_MAX];
    if (l8hybrid27_compute_solo_scrub(existing, cleaned, sizeof(cleaned))) {
        if (cleaned[0] != '\0') {
            (void)setenv(L8HYBRID27_INSERT_ENV_NAME, cleaned, 1);
        } else {
            (void)unsetenv(L8HYBRID27_INSERT_ENV_NAME);
        }
    }
    errno = saved_errno;
}
#endif

#ifndef LITER8_HYBRID27_TEST
DYLD_INTERPOSE(l8_sysctlbyname, sysctlbyname)
DYLD_INTERPOSE(l8_IOConnectCallMethod, IOConnectCallMethod)
DYLD_INTERPOSE(l8_IOConnectCallScalarMethod, IOConnectCallScalarMethod)
DYLD_INTERPOSE(l8_IOConnectCallStructMethod, IOConnectCallStructMethod)
DYLD_INTERPOSE(l8_dlopen, dlopen)
#endif

#ifdef LITER8_HYBRID27_TEST

static int g_test_failures = 0;
static int g_sysctl_calls = 0;
static int g_io_method_calls = 0;
static int g_io_scalar_calls = 0;
static int g_io_struct_calls = 0;
static int g_dlopen_calls = 0;
static int g_dlopen_stock_calls = 0;
static int g_dlopen_donor_calls = 0;
static int g_dlclose_calls = 0;
static int g_ave_avc_reg_calls = 0;
static int g_ave_hevc_reg_calls = 0;
static int g_last_dlopen_mode = 0;
static char g_last_dlopen_path[256];
static bool g_mock_donor_present = false;
static bool g_mock_donor_has_avc = false;
static bool g_mock_donor_has_hevc = false;
static bool g_mock_reg_reenter = false;
static int g_reenter_dlopen_calls = 0;
static char g_mock_handle_donor = 'D';
static char g_mock_handle_stock = 'S';
static uint32_t g_last_io_input_cnt = 0;
static uint32_t g_last_io_selector = 0;
static size_t g_last_io_struct_cnt = 0;
static uint8_t g_last_io_struct_buf[L8HYBRID27_IOMFB_SWAP_END_SIZE_IOS27];

enum {
    MOCK_STOCK_ENOENT = 0,
    MOCK_STOCK_SUCCESS = 1,
    MOCK_STOCK_EPERM = 2,
};
static int g_mock_sysctl_mode = MOCK_STOCK_ENOENT;

enum {
    MOCK_AKS_PORT = 0x101u,
    MOCK_AKS_SERVICE = 0x201u,
    MOCK_AKS_SVC_ONLY_PORT = 0x102u,
    MOCK_NON_AKS_PORT = 0x103u,
    MOCK_IOMFB_PORT = 0x104u,
    MOCK_IOMFB_SERVICE = 0x204u,
    MOCK_IOMFB_SVC_ONLY_PORT = 0x105u,
};

enum {
    MOCK_IO_ACCEPT_4 = 0,
    MOCK_IO_ACCEPT_3 = 1,
    MOCK_IO_NON_BADARG = 2,
    MOCK_IO_ACCEPT_ALL = 3,
    MOCK_IO_REJECT_ALL = 4,
};
static int g_mock_io_mode = MOCK_IO_ACCEPT_4;

static void check(const char *label, bool cond)
{
    printf("%-68s %s\n", label, cond ? "ok" : "FAIL");
    if (!cond) {
        g_test_failures++;
    }
}

static void reset_mempath_state(void)
{
    pthread_mutex_lock(&g_mempath_lock);
    g_mempath_set = false;
    memset(g_mempath_buf, 0, sizeof(g_mempath_buf));
    pthread_mutex_unlock(&g_mempath_lock);
}

static void reset_ave_state(void)
{
    pthread_mutex_lock(&g_ave_reg_lock);
    g_ave_registered = false;
    pthread_mutex_unlock(&g_ave_reg_lock);
    g_dlopen_calls = 0;
    g_dlopen_stock_calls = 0;
    g_dlopen_donor_calls = 0;
    g_dlclose_calls = 0;
    g_ave_avc_reg_calls = 0;
    g_ave_hevc_reg_calls = 0;
    g_last_dlopen_mode = 0;
    g_last_dlopen_path[0] = '\0';
    g_mock_reg_reenter = false;
    g_reenter_dlopen_calls = 0;
}

static void write_file_bytes(const char *path, const void *bytes, size_t len, mode_t mode)
{
    unlink(path);
    rmdir(path);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, mode);
    if (fd < 0) {
        perror("open");
        exit(1);
    }
    if (len > 0 && write(fd, bytes, len) != (ssize_t)len) {
        perror("write");
        close(fd);
        exit(1);
    }
    close(fd);
    if (chmod(path, mode) != 0) {
        perror("chmod");
        exit(1);
    }
}

static int mock_stock_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                                   void *newp, size_t newlen)
{
    (void)newp;
    (void)newlen;
    g_sysctl_calls++;

    if (g_mock_sysctl_mode == MOCK_STOCK_EPERM) {
        errno = EPERM;
        return -1;
    }
    if (g_mock_sysctl_mode == MOCK_STOCK_SUCCESS) {
        const char *val = "STOCK_VAL";
        if (name != NULL && strcmp(name, "hw.jetsam_properties_product_type") == 0) {
            val = "D331pAP";
        } else if (name != NULL && strcmp(name, "hw.mempath") == 0) {
            val = "/stock/jetsam.plist";
        }
        return l8hybrid27_serve_string(val, oldp, oldlenp);
    }

    errno = ENOENT;
    return -1;
}

static kern_return_t mock_stock_ioconnect_common(uint32_t selector,
                                                 const uint64_t *input,
                                                 uint32_t inputCnt,
                                                 uint64_t *output,
                                                 uint32_t *outputCnt)
{
    g_last_io_selector = selector;
    g_last_io_input_cnt = inputCnt;

    if (g_mock_io_mode == MOCK_IO_ACCEPT_ALL) {
        if (output != NULL && outputCnt != NULL && *outputCnt >= 1u) {
            output[0] = 0x42u;
            *outputCnt = 1u;
        }
        return KERN_SUCCESS;
    }
    if (g_mock_io_mode == MOCK_IO_NON_BADARG) {
        return kIOReturnNotFound;
    }
    if (g_mock_io_mode == MOCK_IO_REJECT_ALL) {
        if (outputCnt != NULL) {
            *outputCnt = 0u;
        }
        return kIOReturnBadArgument;
    }
    if (selector == L8HYBRID27_AKS_UNLOCK_BAG_SELECTOR && input != NULL) {
        if (g_mock_io_mode == MOCK_IO_ACCEPT_4 && inputCnt == 4u) {
            return KERN_SUCCESS;
        }
        if (g_mock_io_mode == MOCK_IO_ACCEPT_3 && inputCnt == 3u) {
            if (outputCnt != NULL && output != NULL && *outputCnt >= 1u) {
                output[0] = 0x77u;
                *outputCnt = 1u;
            }
            return KERN_SUCCESS;
        }
    }
    if (outputCnt != NULL) {
        *outputCnt = 0u;
    }
    return kIOReturnBadArgument;
}

static kern_return_t mock_stock_IOConnectCallMethod(
    mach_port_t connection, uint32_t selector,
    const uint64_t *input, uint32_t inputCnt,
    const void *inputStruct, size_t inputStructCnt,
    uint64_t *output, uint32_t *outputCnt,
    void *outputStruct, size_t *outputStructCnt)
{
    (void)connection;
    (void)outputStruct;
    (void)outputStructCnt;
    g_io_method_calls++;
    g_last_io_selector = selector;
    g_last_io_struct_cnt = inputStructCnt;
    if (inputStruct != NULL && inputStructCnt <= sizeof(g_last_io_struct_buf)) {
        memcpy(g_last_io_struct_buf, inputStruct, inputStructCnt);
    }
    if (selector == L8HYBRID27_IOMFB_SWAP_END_SELECTOR &&
        input == NULL && inputCnt == 0u && inputStruct != NULL) {
        if (inputStructCnt == L8HYBRID27_IOMFB_SWAP_END_SIZE_IOS18) {
            return KERN_SUCCESS;
        }
        return kIOReturnBadArgument;
    }
    return mock_stock_ioconnect_common(selector, input, inputCnt, output, outputCnt);
}

static kern_return_t mock_stock_IOConnectCallScalarMethod(
    mach_port_t connection, uint32_t selector,
    const uint64_t *input, uint32_t inputCnt,
    uint64_t *output, uint32_t *outputCnt)
{
    (void)connection;
    g_io_scalar_calls++;
    return mock_stock_ioconnect_common(selector, input, inputCnt, output, outputCnt);
}

static kern_return_t mock_stock_IOConnectCallStructMethod(
    mach_port_t connection, uint32_t selector,
    const void *inputStruct, size_t inputStructCnt,
    void *outputStruct, size_t *outputStructCnt)
{
    (void)connection;
    (void)outputStruct;
    (void)outputStructCnt;
    g_io_struct_calls++;
    g_last_io_selector = selector;
    g_last_io_struct_cnt = inputStructCnt;
    if (inputStruct != NULL && inputStructCnt <= sizeof(g_last_io_struct_buf)) {
        memcpy(g_last_io_struct_buf, inputStruct, inputStructCnt);
    }
    if (g_mock_io_mode == MOCK_IO_NON_BADARG) {
        return kIOReturnNotFound;
    }
    if (selector == L8HYBRID27_IOMFB_SWAP_END_SELECTOR &&
        inputStruct != NULL &&
        inputStructCnt == L8HYBRID27_IOMFB_SWAP_END_SIZE_IOS18) {
        return KERN_SUCCESS;
    }
    return kIOReturnBadArgument;
}

static boolean_t mock_stock_IOObjectConformsTo(io_object_t object, const io_name_t className)
{
    if (object == MOCK_AKS_PORT && strcmp(className, "AppleKeyStoreUserClient") == 0) {
        return 1;
    }
    if (object == MOCK_AKS_SERVICE && strcmp(className, "AppleKeyStore") == 0) {
        return 1;
    }
    if (object == MOCK_IOMFB_PORT && strcmp(className, "IOMobileFramebufferUserClient") == 0) {
        return 1;
    }
    if (object == MOCK_IOMFB_SERVICE && strcmp(className, "IOMobileFramebuffer") == 0) {
        return 1;
    }
    return 0;
}

static kern_return_t mock_stock_IOConnectGetService(io_connect_t connect, io_service_t *service)
{
    if (service == NULL) {
        return kIOReturnBadArgument;
    }
    if (connect == MOCK_AKS_SVC_ONLY_PORT) {
        *service = MOCK_AKS_SERVICE;
        return KERN_SUCCESS;
    }
    if (connect == MOCK_IOMFB_SVC_ONLY_PORT) {
        *service = MOCK_IOMFB_SERVICE;
        return KERN_SUCCESS;
    }
    *service = IO_OBJECT_NULL;
    return kIOReturnNotFound;
}

static kern_return_t mock_stock_IOObjectRelease(io_object_t object)
{
    (void)object;
    return KERN_SUCCESS;
}

static void mock_ave_avc_register(void)
{
    g_ave_avc_reg_calls++;
    if (g_mock_reg_reenter) {
        (void)l8_dlopen(L8HYBRID27_AVE_DSC_PATH, RTLD_LOCAL);
        g_reenter_dlopen_calls++;
    }
}

static void mock_ave_hevc_register(void)
{
    g_ave_hevc_reg_calls++;
}

static void *mock_stock_dlopen(const char *path, int mode)
{
    g_dlopen_calls++;
    g_last_dlopen_mode = mode;
    if (path != NULL) {
        snprintf(g_last_dlopen_path, sizeof(g_last_dlopen_path), "%s", path);
    } else {
        g_last_dlopen_path[0] = '\0';
    }
    const char *donor_path = l8hybrid27_ave_donor_path();
    if (path != NULL && strcmp(path, donor_path) == 0) {
        g_dlopen_donor_calls++;
        return g_mock_donor_present ? &g_mock_handle_donor : NULL;
    }
    g_dlopen_stock_calls++;
    return &g_mock_handle_stock;
}

static void *mock_stock_dlsym(void *handle, const char *symbol)
{
    if (handle != &g_mock_handle_donor || symbol == NULL) {
        return NULL;
    }
    if (strcmp(symbol, L8HYBRID27_AVE_REG_AVC_SYM) == 0) {
        return g_mock_donor_has_avc ? (void *)mock_ave_avc_register : NULL;
    }
    if (strcmp(symbol, L8HYBRID27_AVE_REG_HEVC_SYM) == 0) {
        return g_mock_donor_has_hevc ? (void *)mock_ave_hevc_register : NULL;
    }
    return NULL;
}

static int mock_stock_dlclose(void *handle)
{
    (void)handle;
    g_dlclose_calls++;
    return 0;
}

#ifndef LITER8_HYBRID27_NO_MAIN
int main(void)
{
    l8_test_stock_sysctlbyname = mock_stock_sysctlbyname;
    l8_test_stock_IOConnectCallMethod = mock_stock_IOConnectCallMethod;
    l8_test_stock_IOConnectCallScalarMethod = mock_stock_IOConnectCallScalarMethod;
    l8_test_stock_IOConnectCallStructMethod = mock_stock_IOConnectCallStructMethod;
    l8_test_stock_IOObjectConformsTo = mock_stock_IOObjectConformsTo;
    l8_test_stock_IOConnectGetService = mock_stock_IOConnectGetService;
    l8_test_stock_IOObjectRelease = mock_stock_IOObjectRelease;
    l8_test_stock_dlopen = mock_stock_dlopen;
    l8_test_stock_dlsym = mock_stock_dlsym;
    l8_test_stock_dlclose = mock_stock_dlclose;

    char marker[L8_JBROOT_SCRATCH_MAX];
    char product_cfg[L8_JBROOT_SCRATCH_MAX];
    if (!l8hybrid27_resolve_marker_path(marker, sizeof(marker)) ||
        !l8hybrid27_resolve_product_path(product_cfg, sizeof(product_cfg))) {
        fprintf(stderr, "failed to resolve hybrid27 test paths (errno=%d)\n", errno);
        return 1;
    }
    unlink(marker);
    unlink(product_cfg);
    reset_mempath_state();

    char buf[128];
    size_t len = sizeof(buf);
    uint64_t scalars[6] = { 1, 0, 0, 0, 0, 0 };

    /* 1. Marker absent: pure stock pass-through across all interposed APIs. */
    g_mock_sysctl_mode = MOCK_STOCK_ENOENT;
    errno = 0;
    len = sizeof(buf);
    int rc = l8_sysctlbyname("hw.jetsam_properties_product_type", buf, &len, NULL, 0);
    check("marker absent: product_type returns stock ENOENT",
          rc == -1 && errno == ENOENT);

    errno = 0;
    len = sizeof(buf);
    rc = l8_sysctlbyname("hw.mempath", buf, &len, NULL, 0);
    check("marker absent: hw.mempath read returns stock ENOENT",
          rc == -1 && errno == ENOENT);

    char wr_path[] = "/System/Library/LaunchDaemons/com.apple.jetsamproperties.N104.plist";
    errno = 0;
    rc = l8_sysctlbyname("hw.mempath", NULL, NULL, wr_path, sizeof(wr_path));
    check("marker absent: hw.mempath write returns stock ENOENT",
          rc == -1 && errno == ENOENT);

    g_mock_io_mode = MOCK_IO_ACCEPT_4;
    g_io_scalar_calls = 0;
    kern_return_t krc = l8_IOConnectCallScalarMethod(
        MOCK_AKS_PORT, L8HYBRID27_AKS_UNLOCK_BAG_SELECTOR, scalars, 5, NULL, NULL);
    check("marker absent: IOConnectCallScalarMethod does not retry 5->4",
          (uint32_t)krc == (uint32_t)kIOReturnBadArgument && g_io_scalar_calls == 1);

    g_io_method_calls = 0;
    krc = l8_IOConnectCallMethod(
        MOCK_AKS_PORT, L8HYBRID27_AKS_UNLOCK_BAG_SELECTOR, scalars, 5,
        NULL, 0, NULL, NULL, NULL, NULL);
    check("marker absent: IOConnectCallMethod does not retry 5->4",
          (uint32_t)krc == (uint32_t)kIOReturnBadArgument && g_io_method_calls == 1);

    /* 2. Unsafe markers (world-writable, directory, symlink) stay dormant. */
    write_file_bytes(marker, "", 0, 0666);
    len = sizeof(buf);
    errno = 0;
    rc = l8_sysctlbyname("hw.jetsam_properties_product_type", buf, &len, NULL, 0);
    check("world-writable marker rejected (passes through ENOENT)",
          rc == -1 && errno == ENOENT);

    unlink(marker);
    mkdir(marker, 0755);
    len = sizeof(buf);
    errno = 0;
    rc = l8_sysctlbyname("hw.jetsam_properties_product_type", buf, &len, NULL, 0);
    check("directory marker rejected (passes through ENOENT)",
          rc == -1 && errno == ENOENT);
    rmdir(marker);

    char sym_target[512];
    snprintf(sym_target, sizeof(sym_target), "%s.target", marker);
    write_file_bytes(sym_target, "", 0, 0644);
    check("create symlink marker for negative test", symlink(sym_target, marker) == 0);
    len = sizeof(buf);
    errno = 0;
    rc = l8_sysctlbyname("hw.jetsam_properties_product_type", buf, &len, NULL, 0);
    check("symlink marker rejected (passes through ENOENT)",
          rc == -1 && errno == ENOENT);
    unlink(marker);
    unlink(sym_target);

    /* 3. Enable valid marker. */
    write_file_bytes(marker, "1\n", 2, 0644);

    /* 3a. Stock succeeds -> never override kernel value. */
    g_mock_sysctl_mode = MOCK_STOCK_SUCCESS;
    memset(buf, 0, sizeof(buf));
    len = sizeof(buf);
    rc = l8_sysctlbyname("hw.jetsam_properties_product_type", buf, &len, NULL, 0);
    check("stock succeeds: product_type untouched",
          rc == 0 && len == 8 && strcmp(buf, "D331pAP") == 0);

    memset(buf, 0, sizeof(buf));
    len = sizeof(buf);
    rc = l8_sysctlbyname("hw.mempath", buf, &len, NULL, 0);
    check("stock succeeds: hw.mempath untouched",
          rc == 0 && strcmp(buf, "/stock/jetsam.plist") == 0);

    /* 3b. Stock fails with non-ENOENT -> preserve errno untouched. */
    g_mock_sysctl_mode = MOCK_STOCK_EPERM;
    errno = 0;
    len = sizeof(buf);
    rc = l8_sysctlbyname("hw.jetsam_properties_product_type", buf, &len, NULL, 0);
    check("non-ENOENT error preserved untouched", rc == -1 && errno == EPERM);

    /* 3c. Stock returns ENOENT for hw.jetsam_properties_product_type. */
    g_mock_sysctl_mode = MOCK_STOCK_ENOENT;
    errno = 0;
    rc = l8_sysctlbyname("hw.jetsam_properties_product_type", buf, NULL, NULL, 0);
    check("product_type oldlenp == NULL -> EINVAL", rc == -1 && errno == EINVAL);

    len = 0;
    rc = l8_sysctlbyname("hw.jetsam_properties_product_type", NULL, &len, NULL, 0);
    check("product_type size query (oldp == NULL) -> len 5",
          rc == 0 && len == sizeof("D431"));

    len = 4;
    memset(buf, 0x5A, sizeof(buf));
    errno = 0;
    rc = l8_sysctlbyname("hw.jetsam_properties_product_type", buf, &len, NULL, 0);
    check("product_type short buffer -> ENOMEM + required len 5",
          rc == -1 && errno == ENOMEM && len == sizeof("D431"));

    len = sizeof(buf);
    memset(buf, 0x5A, sizeof(buf));
    rc = l8_sysctlbyname("hw.jetsam_properties_product_type", buf, &len, NULL, 0);
    check("product_type full buffer -> D431 + NUL",
          rc == 0 && len == sizeof("D431") &&
          memcmp(buf, "D431\0", sizeof("D431")) == 0);

    errno = 0;
    rc = l8_sysctlbyname("hw.jetsam_properties_product_type", NULL, NULL, wr_path, sizeof(wr_path));
    check("product_type write attempt (newp != NULL) stays ENOENT",
          rc == -1 && errno == ENOENT);

    /* 3d. Custom product override file + malformed/oversized fallback. */
    write_file_bytes(product_cfg, "N104\n", 5, 0644);
    g_product_open_calls = 0;
    len = sizeof(buf);
    rc = l8_sysctlbyname("hw.jetsam_properties_product_type", buf, &len, NULL, 0);
    check("custom product override N104 honored",
          rc == 0 && len == 5 && strcmp(buf, "N104") == 0 && g_product_open_calls == 1);

    len = sizeof(buf);
    rc = l8_sysctlbyname("hw.jetsam_properties_product_type", buf, &len, NULL, 0);
    check("unchanged product override served from stat cache",
          rc == 0 && len == 5 && strcmp(buf, "N104") == 0 && g_product_open_calls == 1);

    char max63[65];
    memset(max63, 'A', 63);
    max63[63] = '\n';
    write_file_bytes(product_cfg, max63, 64, 0644);
    len = sizeof(buf);
    rc = l8_sysctlbyname("hw.jetsam_properties_product_type", buf, &len, NULL, 0);
    max63[63] = '\0';
    check("63-byte product override accepted at boundary",
          rc == 0 && len == 64 && strcmp(buf, max63) == 0);

    char over64[64];
    memset(over64, 'B', 64);
    write_file_bytes(product_cfg, over64, 64, 0644);
    len = sizeof(buf);
    rc = l8_sysctlbyname("hw.jetsam_properties_product_type", buf, &len, NULL, 0);
    check("64-byte oversized product override falls back to D431",
          rc == 0 && len == sizeof("D431") && strcmp(buf, "D431") == 0);

    write_file_bytes(product_cfg, "bad\x80str", 7, 0644);
    len = sizeof(buf);
    rc = l8_sysctlbyname("hw.jetsam_properties_product_type", buf, &len, NULL, 0);
    check("non-ASCII product override falls back to D431",
          rc == 0 && strcmp(buf, "D431") == 0);

    write_file_bytes(product_cfg, "bad\0str", 7, 0644);
    len = sizeof(buf);
    rc = l8_sysctlbyname("hw.jetsam_properties_product_type", buf, &len, NULL, 0);
    check("embedded-NUL product override falls back to D431",
          rc == 0 && strcmp(buf, "D431") == 0);

    write_file_bytes(product_cfg, "../evil", 7, 0644);
    len = sizeof(buf);
    rc = l8_sysctlbyname("hw.jetsam_properties_product_type", buf, &len, NULL, 0);
    check("path-traversal product override falls back to D431",
          rc == 0 && strcmp(buf, "D431") == 0);

    write_file_bytes(product_cfg, "N104", 4, 0666);
    len = sizeof(buf);
    rc = l8_sysctlbyname("hw.jetsam_properties_product_type", buf, &len, NULL, 0);
    check("world-writable product override falls back to D431",
          rc == 0 && strcmp(buf, "D431") == 0);
    unlink(product_cfg);

    /* 3e. Stock returns ENOENT for hw.mempath. */
    reset_mempath_state();
    errno = 0;
    rc = l8_sysctlbyname("hw.mempath", buf, NULL, NULL, 0);
    check("hw.mempath oldlenp == NULL -> EINVAL", rc == -1 && errno == EINVAL);

    len = 0;
    rc = l8_sysctlbyname("hw.mempath", NULL, &len, NULL, 0);
    check("hw.mempath size query -> len 2 (NUL-terminated string)",
          rc == 0 && len == 2);

    len = 1;
    errno = 0;
    rc = l8_sysctlbyname("hw.mempath", buf, &len, NULL, 0);
    check("hw.mempath short buffer -> ENOMEM + len 2",
          rc == -1 && errno == ENOMEM && len == 2);

    len = sizeof(buf);
    memset(buf, 0x5A, sizeof(buf));
    rc = l8_sysctlbyname("hw.mempath", buf, &len, NULL, 0);
    check("hw.mempath read-only synthesizes \"1\" (CTLTYPE_STRING)",
          rc == 0 && len == 2 && buf[0] == '1' && buf[1] == '\0');

    rc = l8_sysctlbyname("hw.mempath", NULL, NULL, wr_path, sizeof(wr_path));
    check("hw.mempath write (24A446 launchd path) succeeds", rc == 0);

    len = sizeof(buf);
    memset(buf, 0, sizeof(buf));
    rc = l8_sysctlbyname("hw.mempath", buf, &len, NULL, 0);
    check("hw.mempath readback matches written plist path",
          rc == 0 && len == sizeof(wr_path) && strcmp(buf, wr_path) == 0);

    char huge[1025];
    memset(huge, 'x', sizeof(huge));
    errno = 0;
    rc = l8_sysctlbyname("hw.mempath", NULL, NULL, huge, sizeof(huge));
    check("hw.mempath oversized write > 1024 -> EOVERFLOW",
          rc == -1 && errno == EOVERFLOW);

    /* 3f. Unrelated sysctl stays ENOENT untouched. */
    errno = 0;
    len = sizeof(buf);
    rc = l8_sysctlbyname("hw.nonexistent", buf, &len, NULL, 0);
    check("unrelated sysctl preserves ENOENT untouched",
          rc == -1 && errno == ENOENT);

    /* 4. IOConnectCallScalarMethod / IOConnectCallMethod with marker present. */
    g_mock_io_mode = MOCK_IO_ACCEPT_4;
    g_io_scalar_calls = 0;
    krc = l8_IOConnectCallScalarMethod(
        MOCK_AKS_PORT, L8HYBRID27_AKS_UNLOCK_BAG_SELECTOR, scalars, 5, NULL, NULL);
    check("IOConnectCallScalarMethod AKS 5->4 retries once and succeeds",
          krc == KERN_SUCCESS && g_io_scalar_calls == 2 && g_last_io_input_cnt == 4u);

    g_io_method_calls = 0;
    krc = l8_IOConnectCallMethod(
        MOCK_AKS_SVC_ONLY_PORT, L8HYBRID27_AKS_UNLOCK_BAG_SELECTOR, scalars, 5,
        NULL, 0, NULL, NULL, NULL, NULL);
    check("IOConnectCallMethod AKS service-conforms 5->4 retries and succeeds",
          krc == KERN_SUCCESS && g_io_method_calls == 2 && g_last_io_input_cnt == 4u);

    /* 22H390 xnu-11417 mode: selector 12 accepts 3 scalars (cmp w8, #3). */
    g_mock_io_mode = MOCK_IO_ACCEPT_3;
    g_io_method_calls = 0;
    krc = l8_IOConnectCallMethod(
        MOCK_AKS_PORT, L8HYBRID27_AKS_UNLOCK_BAG_SELECTOR, scalars, 5,
        NULL, 0, NULL, NULL, NULL, NULL);
    check("IOConnectCallMethod 22H390 mode 5->4->3 succeeds",
          krc == KERN_SUCCESS && g_io_method_calls == 3 && g_last_io_input_cnt == 3u);

    g_io_scalar_calls = 0;
    uint64_t retry_out = 0;
    uint32_t retry_out_cnt = 1;
    krc = l8_IOConnectCallScalarMethod(
        MOCK_AKS_PORT, L8HYBRID27_AKS_UNLOCK_BAG_SELECTOR, scalars, 5,
        &retry_out, &retry_out_cnt);
    check("IOConnectCallScalarMethod 22H390 mode 5->4->3 preserves outputCnt",
          krc == KERN_SUCCESS && g_io_scalar_calls == 3 &&
          g_last_io_input_cnt == 3u && retry_out == 0x77u && retry_out_cnt == 1u);

    g_mock_io_mode = MOCK_IO_REJECT_ALL;
    g_io_scalar_calls = 0;
    krc = l8_IOConnectCallScalarMethod(
        MOCK_AKS_PORT, L8HYBRID27_AKS_UNLOCK_BAG_SELECTOR, scalars, 5, NULL, NULL);
    check("AKS all counts rejected returns kIOReturnBadArgument (bounded)",
          (uint32_t)krc == (uint32_t)kIOReturnBadArgument && g_io_scalar_calls == 3);

    /* Non-AKS user client must NEVER be retried. */
    g_mock_io_mode = MOCK_IO_ACCEPT_4;
    g_io_scalar_calls = 0;
    krc = l8_IOConnectCallScalarMethod(
        MOCK_NON_AKS_PORT, L8HYBRID27_AKS_UNLOCK_BAG_SELECTOR, scalars, 5, NULL, NULL);
    check("non-AKS client is NOT retried",
          (uint32_t)krc == (uint32_t)kIOReturnBadArgument && g_io_scalar_calls == 1);

    g_io_method_calls = 0;
    krc = l8_IOConnectCallMethod(
        MOCK_NON_AKS_PORT, L8HYBRID27_AKS_UNLOCK_BAG_SELECTOR, scalars, 5,
        NULL, 0, NULL, NULL, NULL, NULL);
    check("non-AKS client IOConnectCallMethod is NOT retried",
          (uint32_t)krc == (uint32_t)kIOReturnBadArgument && g_io_method_calls == 1);

    /* Wrong selector must NOT be retried. */
    g_io_method_calls = 0;
    krc = l8_IOConnectCallMethod(
        MOCK_AKS_PORT, 7u, scalars, 5, NULL, 0, NULL, NULL, NULL, NULL);
    check("AKS wrong selector (7) is NOT retried",
          (uint32_t)krc == (uint32_t)kIOReturnBadArgument && g_io_method_calls == 1);

    /* inputCnt != 5 must NOT be retried. */
    g_io_scalar_calls = 0;
    krc = l8_IOConnectCallScalarMethod(
        MOCK_AKS_PORT, L8HYBRID27_AKS_UNLOCK_BAG_SELECTOR, scalars, 4, NULL, NULL);
    check("inputCnt != 5 (4 already succeeds or fails) no extra retry",
          krc == KERN_SUCCESS && g_io_scalar_calls == 1);

    g_io_scalar_calls = 0;
    krc = l8_IOConnectCallScalarMethod(
        MOCK_AKS_PORT, L8HYBRID27_AKS_UNLOCK_BAG_SELECTOR, scalars, 6, NULL, NULL);
    check("inputCnt == 6 is NOT retried",
          (uint32_t)krc == (uint32_t)kIOReturnBadArgument && g_io_scalar_calls == 1);

    /* Non-NULL inputStruct must NOT be retried. */
    const uint8_t dummy_struct[4] = { 1, 2, 3, 4 };
    g_io_method_calls = 0;
    krc = l8_IOConnectCallMethod(
        MOCK_AKS_PORT, L8HYBRID27_AKS_UNLOCK_BAG_SELECTOR, scalars, 5,
        dummy_struct, sizeof(dummy_struct), NULL, NULL, NULL, NULL);
    check("non-empty inputStruct is NOT retried",
          (uint32_t)krc == (uint32_t)kIOReturnBadArgument && g_io_method_calls == 1);

    /* Non-kIOReturnBadArgument error must NOT be retried. */
    g_mock_io_mode = MOCK_IO_NON_BADARG;
    g_io_scalar_calls = 0;
    krc = l8_IOConnectCallScalarMethod(
        MOCK_AKS_PORT, L8HYBRID27_AKS_UNLOCK_BAG_SELECTOR, scalars, 5, NULL, NULL);
    check("non-kIOReturnBadArgument error is NOT retried",
          (uint32_t)krc == (uint32_t)kIOReturnNotFound && g_io_scalar_calls == 1);

    /* Stock success passes through untouched with outputCnt preserved. */
    g_mock_io_mode = MOCK_IO_ACCEPT_ALL;
    uint64_t out_val = 0;
    uint32_t out_cnt = 1;
    g_io_scalar_calls = 0;
    krc = l8_IOConnectCallScalarMethod(
        MOCK_AKS_PORT, L8HYBRID27_AKS_UNLOCK_BAG_SELECTOR, scalars, 5, &out_val, &out_cnt);
    check("stock success passes through untouched",
          krc == KERN_SUCCESS && g_io_scalar_calls == 1 && out_val == 0x42u && out_cnt == 1u);

    /* 5. IOMobileFramebuffer::_kern_SwapEnd (0x6e0 -> 0x514) translation tests. */
    uint8_t swap27[L8HYBRID27_IOMFB_SWAP_END_SIZE_IOS27];
    memset(swap27, 0xaa, sizeof(swap27));
    swap27[0x098] = 0x11; swap27[0x099] = 0x22; swap27[0x09a] = 0x33; swap27[0x09b] = 0x44;
    swap27[0x351] = 0x55;
    swap27[L8HYBRID27_IOMFB_FLAG_OFF_IOS27] = 0x01;
    swap27[L8HYBRID27_IOMFB_LAYER_FLAGS_OFF_IOS27 + 0] = 0x01;
    swap27[L8HYBRID27_IOMFB_LAYER_FLAGS_OFF_IOS27 + 1] = 0x00;
    swap27[L8HYBRID27_IOMFB_LAYER_FLAGS_OFF_IOS27 + 2] = 0x01;
    swap27[L8HYBRID27_IOMFB_LAYER_FLAGS_OFF_IOS27 + 3] = 0x00;

    g_mock_io_mode = MOCK_IO_ACCEPT_4;
    g_io_struct_calls = 0;
    memset(g_last_io_struct_buf, 0, sizeof(g_last_io_struct_buf));
    krc = l8_IOConnectCallStructMethod(
        MOCK_IOMFB_PORT, L8HYBRID27_IOMFB_SWAP_END_SELECTOR,
        swap27, sizeof(swap27), NULL, NULL);
    check("IOMFB SwapEnd struct 0x6e0->0x514 translates and succeeds",
          krc == KERN_SUCCESS && g_io_struct_calls == 2 &&
          g_last_io_struct_cnt == L8HYBRID27_IOMFB_SWAP_END_SIZE_IOS18 &&
          g_last_io_struct_buf[0x098] == 0x11 && g_last_io_struct_buf[0x351] == 0x55 &&
          g_last_io_struct_buf[L8HYBRID27_IOMFB_FLAG_OFF_IOS18] == 0x01 &&
          g_last_io_struct_buf[0x352] == 0x00 &&
          g_last_io_struct_buf[L8HYBRID27_IOMFB_LAYER_FLAGS_OFF_IOS18 + 0] == 0x01 &&
          g_last_io_struct_buf[L8HYBRID27_IOMFB_LAYER_FLAGS_OFF_IOS18 + 1] == 0x00 &&
          g_last_io_struct_buf[L8HYBRID27_IOMFB_LAYER_FLAGS_OFF_IOS18 + 2] == 0x01 &&
          g_last_io_struct_buf[L8HYBRID27_IOMFB_LAYER_FLAGS_OFF_IOS18 + 3] == 0x00);

    g_io_method_calls = 0;
    krc = l8_IOConnectCallMethod(
        MOCK_IOMFB_SVC_ONLY_PORT, L8HYBRID27_IOMFB_SWAP_END_SELECTOR,
        NULL, 0, swap27, sizeof(swap27), NULL, NULL, NULL, NULL);
    check("IOMFB SwapEnd via IOConnectCallMethod (service-conforms) succeeds",
          krc == KERN_SUCCESS && g_io_method_calls == 2 &&
          g_last_io_struct_cnt == L8HYBRID27_IOMFB_SWAP_END_SIZE_IOS18);

    g_io_struct_calls = 0;
    krc = l8_IOConnectCallStructMethod(
        MOCK_NON_AKS_PORT, L8HYBRID27_IOMFB_SWAP_END_SELECTOR,
        swap27, sizeof(swap27), NULL, NULL);
    check("IOMFB SwapEnd non-IOMFB client is NOT retried",
          (uint32_t)krc == (uint32_t)kIOReturnBadArgument && g_io_struct_calls == 1);

    g_io_struct_calls = 0;
    krc = l8_IOConnectCallStructMethod(
        MOCK_IOMFB_PORT, L8HYBRID27_IOMFB_SWAP_END_SELECTOR,
        swap27, 0x400, NULL, NULL);
    check("IOMFB SwapEnd wrong size (0x400) is NOT retried",
          (uint32_t)krc == (uint32_t)kIOReturnBadArgument && g_io_struct_calls == 1);

    /* 5b. dlopen ave.videoencoder -> 22H390 AppleVideoEncoder.bundle redirect. */
    reset_ave_state();
    g_mock_donor_present = false;
    g_mock_donor_has_avc = false;
    g_mock_donor_has_hevc = false;
    void *dh = l8_dlopen(L8HYBRID27_AVE_DSC_PATH, RTLD_LOCAL);
    check("dlopen missing donor falls back to stock",
          dh == &g_mock_handle_stock && g_dlopen_donor_calls == 1 &&
          g_dlopen_stock_calls == 1 && g_last_dlopen_mode == RTLD_LOCAL &&
          g_ave_avc_reg_calls == 0 && g_ave_hevc_reg_calls == 0 &&
          !g_ave_registered && !g_in_dlopen);

    reset_ave_state();
    g_mock_donor_present = true;
    g_mock_donor_has_avc = true;
    g_mock_donor_has_hevc = false;
    dh = l8_dlopen(L8HYBRID27_AVE_DSC_PATH, RTLD_LOCAL);
    check("dlopen donor missing HEVC symbol closes handle and falls back",
          dh == &g_mock_handle_stock && g_dlopen_donor_calls == 1 &&
          g_dlclose_calls == 1 && g_dlopen_stock_calls == 1 &&
          g_ave_avc_reg_calls == 0 && g_ave_hevc_reg_calls == 0 &&
          !g_ave_registered && !g_in_dlopen);

    reset_ave_state();
    g_mock_donor_present = true;
    g_mock_donor_has_avc = false;
    g_mock_donor_has_hevc = true;
    dh = l8_dlopen(L8HYBRID27_AVE_DSC_PATH, RTLD_LAZY | RTLD_LOCAL);
    check("dlopen donor missing AVC symbol closes handle and falls back",
          dh == &g_mock_handle_stock && g_dlopen_donor_calls == 1 &&
          g_dlclose_calls == 1 && g_dlopen_stock_calls == 1 &&
          g_last_dlopen_mode == (RTLD_LAZY | RTLD_LOCAL) &&
          g_ave_avc_reg_calls == 0 && g_ave_hevc_reg_calls == 0 &&
          !g_ave_registered && !g_in_dlopen);

    reset_ave_state();
    g_mock_donor_present = true;
    g_mock_donor_has_avc = true;
    g_mock_donor_has_hevc = true;
    dh = l8_dlopen(L8HYBRID27_AVE_DSC_PATH, RTLD_NOLOAD | RTLD_LOCAL);
    check("dlopen RTLD_NOLOAD returns donor without running registration",
          dh == &g_mock_handle_donor && g_dlopen_donor_calls == 1 &&
          g_last_dlopen_mode == (RTLD_NOLOAD | RTLD_LOCAL) &&
          g_ave_avc_reg_calls == 0 && g_ave_hevc_reg_calls == 0 &&
          !g_ave_registered && !g_in_dlopen);

    reset_ave_state();
    g_mock_donor_present = true;
    g_mock_donor_has_avc = true;
    g_mock_donor_has_hevc = true;
    g_mock_reg_reenter = true;
    dh = l8_dlopen(L8HYBRID27_AVE_DSC_PATH, RTLD_LAZY | RTLD_LOCAL);
    check("dlopen valid donor redirects with RTLD_NOW and registers once",
          dh == &g_mock_handle_donor && g_dlopen_donor_calls == 1 &&
          g_dlopen_stock_calls == 1 && g_reenter_dlopen_calls == 1 &&
          g_ave_avc_reg_calls == 1 && g_ave_hevc_reg_calls == 1 &&
          g_ave_registered && !g_in_dlopen);

    dh = l8_dlopen(L8HYBRID27_AVE_DSC_PATH, RTLD_LOCAL);
    check("dlopen repeat call reuses donor without re-registering",
          dh == &g_mock_handle_donor && g_dlopen_donor_calls == 2 &&
          g_last_dlopen_mode == (RTLD_NOW | RTLD_LOCAL) &&
          g_ave_avc_reg_calls == 1 && g_ave_hevc_reg_calls == 1 &&
          !g_in_dlopen);

    reset_ave_state();
    dh = l8_dlopen("/System/Library/Frameworks/AVFoundation.framework/AVFoundation", RTLD_LOCAL);
    check("unrelated dlopen passes through without donor touch",
          dh == &g_mock_handle_stock && g_dlopen_donor_calls == 0 &&
          g_dlopen_stock_calls == 1);

    reset_ave_state();
    dh = l8_dlopen(NULL, RTLD_LOCAL);
    check("NULL dlopen passes through without donor touch",
          dh == &g_mock_handle_stock && g_dlopen_donor_calls == 0 &&
          g_dlopen_stock_calls == 1);

    /* 5c. Solo-load DYLD_INSERT_LIBRARIES scrub helper tests. */
    char scrub_out[L8HYBRID27_INSERT_SCRUB_MAX];
    check("solo scrub: exact self unsets DYLD_INSERT_LIBRARIES",
          l8hybrid27_compute_solo_scrub("/usr/lib/l8hybrid27.dylib", scrub_out, sizeof(scrub_out)) &&
          scrub_out[0] == '\0');
    check("solo scrub: duplicate self with empty segments unsets",
          l8hybrid27_compute_solo_scrub(":/usr/lib/l8hybrid27.dylib::/usr/lib/l8hybrid27.dylib:",
                                        scrub_out, sizeof(scrub_out)) &&
          scrub_out[0] == '\0');
    check("solo scrub: preserves other entries when lhook absent",
          l8hybrid27_compute_solo_scrub("/usr/lib/foo.dylib:/usr/lib/l8hybrid27.dylib:/usr/lib/bar.dylib",
                                        scrub_out, sizeof(scrub_out)) &&
          strcmp(scrub_out, "/usr/lib/foo.dylib:/usr/lib/bar.dylib") == 0);
    check("solo scrub: leaves co-loaded lhook untouched",
          !l8hybrid27_compute_solo_scrub("/usr/lib/lhook:/usr/lib/l8hybrid27.dylib",
                                         scrub_out, sizeof(scrub_out)));
    check("solo scrub: leaves co-loaded lhook.dylib untouched",
          !l8hybrid27_compute_solo_scrub("/usr/lib/lhook.dylib:/usr/lib/l8hybrid27.dylib",
                                         scrub_out, sizeof(scrub_out)));
    check("solo scrub: leaves prefix lookalike untouched",
          !l8hybrid27_compute_solo_scrub("/usr/lib/l8hybrid27.dylib.bak",
                                         scrub_out, sizeof(scrub_out)));
    check("solo scrub: leaves absent/empty untouched",
          !l8hybrid27_compute_solo_scrub(NULL, scrub_out, sizeof(scrub_out)) &&
          !l8hybrid27_compute_solo_scrub("", scrub_out, sizeof(scrub_out)));
    check("solo scrub: leaves oversized value untouched",
          !l8hybrid27_compute_solo_scrub("/usr/lib/l8hybrid27.dylib", scrub_out, 16));
    char *mock_envp[] = {
        "FOO=1",
        "DYLD_INSERT_LIBRARIES=/usr/lib/lhook:/usr/lib/l8hybrid27.dylib",
        "DYLD_INSERT_LIBRARIES=/usr/lib/l8hybrid27.dylib",
        NULL
    };
    const char *env_val = l8hybrid27_find_env_value(mock_envp, L8HYBRID27_INSERT_KEY_EQ);
    check("solo scrub: find_env_value returns last matching entry",
          env_val != NULL && strcmp(env_val, "/usr/lib/l8hybrid27.dylib") == 0);

    /* 6. Removing marker immediately restores stock pass-through. */
    unlink(marker);
    reset_ave_state();
    g_mock_donor_present = true;
    g_mock_donor_has_avc = true;
    g_mock_donor_has_hevc = true;
    dh = l8_dlopen(L8HYBRID27_AVE_DSC_PATH, RTLD_LOCAL);
    check("marker removed: dlopen stock pass-through",
          dh == &g_mock_handle_stock && g_dlopen_donor_calls == 0 &&
          g_dlopen_stock_calls == 1 && g_ave_avc_reg_calls == 0 &&
          g_ave_hevc_reg_calls == 0);
    g_mock_sysctl_mode = MOCK_STOCK_ENOENT;
    errno = 0;
    len = sizeof(buf);
    rc = l8_sysctlbyname("hw.jetsam_properties_product_type", buf, &len, NULL, 0);
    check("marker removed: immediate stock ENOENT pass-through",
          rc == -1 && errno == ENOENT);

    g_io_struct_calls = 0;
    krc = l8_IOConnectCallStructMethod(
        MOCK_IOMFB_PORT, L8HYBRID27_IOMFB_SWAP_END_SELECTOR,
        swap27, sizeof(swap27), NULL, NULL);
    check("marker removed: IOMFB SwapEnd stock pass-through",
          (uint32_t)krc == (uint32_t)kIOReturnBadArgument && g_io_struct_calls == 1);

    g_mock_io_mode = MOCK_IO_ACCEPT_4;
    g_io_scalar_calls = 0;
    krc = l8_IOConnectCallScalarMethod(
        MOCK_AKS_PORT, L8HYBRID27_AKS_UNLOCK_BAG_SELECTOR, scalars, 5, NULL, NULL);
    check("marker removed: immediate IOKit pass-through",
          (uint32_t)krc == (uint32_t)kIOReturnBadArgument && g_io_scalar_calls == 1);

    reset_mempath_state();

    if (g_test_failures != 0) {
        printf("\nFAIL: %d l8hybrid27 host test(s) failed\n", g_test_failures);
        return 1;
    }
    printf("\nPASS: all l8hybrid27 host tests passed\n");
    return 0;
}
#endif /* LITER8_HYBRID27_NO_MAIN */

#endif /* LITER8_HYBRID27_TEST */
