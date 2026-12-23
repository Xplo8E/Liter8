/*
 * l8rebootui.dylib - Preferences-only Settings > General "Userspace Reboot" row.
 *
 * Scoped strictly to Preferences (via l8rebootui.plist and runtime progname
 * gating). Uses only pure ObjC method_setImplementation swizzling with exact
 * type-encoding checks and zero UIKit/Preferences framework linkage, never
 * modifying signed executable pages, never using DYLD interposition, and
 * never calling reboot(2) or kill(1, SIGTERM).
 *
 * Tapping "Userspace Reboot" presents a UIAlertController confirmation;
 * confirming atomically writes the one-shot request file watched by root
 * pfwatch, which validates, unlinks, and executes /usr/local/bin/l8reboot.
 */
#import <Foundation/Foundation.h>
#import <objc/message.h>
#import <objc/runtime.h>

#include <dispatch/dispatch.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach-o/loader.h>
#include <math.h>
#include <os/log.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../common/l8_jbroot.h"
#include "../launchdhook/lhook_jetsam.h"

#ifndef L8_REBOOTUI_REQUEST_PATH
#define L8_REBOOTUI_REQUEST_PATH "/private/var/mobile/.liter8-reboot-request"
#endif
#ifndef L8_JETSAM_REQUEST_PATH
#define L8_JETSAM_REQUEST_PATH "/private/var/mobile/.liter8-jetsam-request"
#endif

#ifndef LITER8_REBOOTUI_TEST
extern void objc_addLoadImageFunc(void (*func)(const struct mach_header *header));
#endif

#ifndef L8_GENERAL_CLASS
#define L8_GENERAL_CLASS "PSGGeneralController"
#endif
#ifndef L8_SWIFTUI_COLLECTION_CLASS
#define L8_SWIFTUI_COLLECTION_CLASS "_TtC7SwiftUI30UpdateCoalescingCollectionView"
#endif

#define L8_LOAD_IMP(var) \
    ((IMP)__atomic_load_n((void *const *)&(var), __ATOMIC_ACQUIRE))
#define L8_LOAD_CLASS(var) \
    ((Class)__atomic_load_n((void *const *)&(var), __ATOMIC_ACQUIRE))

typedef struct {
    double x;
    double y;
} L8Point;

typedef struct {
    double width;
    double height;
} L8Size;

typedef struct {
    L8Point origin;
    L8Size size;
} L8Rect;

typedef struct {
    double top;
    double left;
    double bottom;
    double right;
} L8EdgeInsets;

_Static_assert(sizeof(double) == 8, "64-bit CGFloat required");

static NSString *const kL8RebootGroupID = @"L8_USERSPACE_REBOOT_GROUP";
static NSString *const kL8RebootRowID = @"L8_USERSPACE_REBOOT";
static NSString *const kL8RebootRowTitle = @"Userspace Reboot";
static NSString *const kL8RebootAlertMessage =
    @"The screen will go dark for about a minute while userspace restarts. Your jailbreak will stay active.";
static NSString *const kL8JetsamRowID = @"L8_JETSAM_MULTIPLIER";
static NSString *const kL8JetsamAlertTitle = @"Jetsam Multiplier";
static NSString *const kL8JetsamErrorTitle = @"Unable to Update Jetsam Multiplier";
static NSString *const kL8GeneralIDPrefix = @"com.apple.settings.general.";
static NSString *const kL8SettingsIDPrefix = @"com.apple.settings.";
static NSString *const kL8SidebarCollectionID = @"com.apple.settings.sidebar.collectionView";
static NSString *const kL8SearchCollectionID = @"com.apple.settings.applicationSearch.collectionView";

static pthread_mutex_t gL8SwizzleLock = PTHREAD_MUTEX_INITIALIZER;
static atomic_bool gL8HooksInstalled = ATOMIC_VAR_INIT(false);
static Class gGeneralClass = Nil;
static Class gSwiftUICollectionClass = Nil;
static dispatch_queue_t gL8InstallQueue = NULL;
static pthread_mutex_t gL8JetsamLock = PTHREAD_MUTEX_INITIALIZER;
static id gL8JetsamCtrlWeak = nil;
static id gL8JetsamSpecWeak = nil;
static int gL8JetsamCachedValue = 0;
static uint64_t gL8JetsamCacheGeneration = 0;
static BOOL gL8JetsamCacheInitialized = NO;
static BOOL gL8JetsamRefreshPending = NO;

static IMP gOrigSpecifiers = NULL;
static IMP gOrigDidSelectRow = NULL;
static IMP gOrigPerformButtonAction = NULL;
static IMP gOrigCVLayoutSubviews = NULL;
static IMP gOrigCVDidMoveToWindow = NULL;

static char kL8SwiftUICardAssocKey = 0;

#ifdef LITER8_REBOOTUI_TEST
static const char *gL8TestProgname = NULL;
static const char *gL8TestGeneralClassName = L8_GENERAL_CLASS;
static const char *gL8TestSwiftUICollectionClassName = L8_SWIFTUI_COLLECTION_CLASS;
#undef L8_GENERAL_CLASS
#define L8_GENERAL_CLASS gL8TestGeneralClassName
#undef L8_SWIFTUI_COLLECTION_CLASS
#define L8_SWIFTUI_COLLECTION_CLASS gL8TestSwiftUICollectionClassName

static NSMutableArray *gL8TestLogs = nil;

static void l8_test_log_reset(void) {
    [gL8TestLogs release];
    gL8TestLogs = [[NSMutableArray alloc] init];
}

static void l8_test_log_append(const char *level, NSString *msg) {
    if (gL8TestLogs == nil) {
        gL8TestLogs = [[NSMutableArray alloc] init];
    }
    if (msg != nil) {
        [gL8TestLogs addObject:[NSString stringWithFormat:@"[%s] %@", level, msg]];
    }
}

static BOOL l8_test_logs_contain(NSString *substr) {
    for (NSString *entry in gL8TestLogs) {
        if ([entry rangeOfString:substr].location != NSNotFound) return YES;
    }
    return NO;
}

#define L8_TEST_LOG_INFO(nsfmt, ...) \
    l8_test_log_append("INFO", [NSString stringWithFormat:(nsfmt), ##__VA_ARGS__])
#define L8_TEST_LOG_ERR(nsfmt, ...) \
    l8_test_log_append("ERR", [NSString stringWithFormat:(nsfmt), ##__VA_ARGS__])

static void l8_set_test_progname(const char *name) {
    gL8TestProgname = name;
}

static const char *l8_progname(void) {
    return gL8TestProgname != NULL ? gL8TestProgname : getprogname();
}
#else
#define L8_TEST_LOG_INFO(nsfmt, ...) ((void)0)
#define L8_TEST_LOG_ERR(nsfmt, ...) ((void)0)
static const char *l8_progname(void) {
    return getprogname();
}
#endif

static BOOL l8_is_preferences_process(void) {
    const char *p = l8_progname();
    return p != NULL && strcmp(p, "Preferences") == 0;
}

static const char *l8_request_path(void) {
#ifdef LITER8_REBOOTUI_TEST
    const char *env = getenv("L8_REBOOTUI_REQUEST_PATH");
    if (env != NULL && env[0] != '\0') {
        return env;
    }
#endif
    return L8_REBOOTUI_REQUEST_PATH;
}

static const char *l8_jetsam_request_path(void) {
#ifdef LITER8_REBOOTUI_TEST
    const char *env = getenv("LITER8_REBOOTUI_JETSAM_REQUEST_PATH");
    if (env != NULL && env[0] != '\0') return env;
#endif
    return L8_JETSAM_REQUEST_PATH;
}

static int l8_jetsam_current_value(void);

static int l8_jetsam_read_value(void) {
    char cfg_path[PATH_MAX];
#ifdef LITER8_REBOOTUI_TEST
    const char *override = getenv("LITER8_REBOOTUI_JETSAM_CONFIG_PATH");
    if (override != NULL && override[0] != '\0') {
        if (strlen(override) >= sizeof(cfg_path)) return 0;
        strcpy(cfg_path, override);
    } else
#endif
    {
        char jbroot[L8_JBROOT_SCRATCH_MAX];
        if (l8_jbroot_from_dso((const void *)&l8_jetsam_current_value,
                               jbroot, sizeof(jbroot), NULL) != 0 ||
            l8_jbroot_join(cfg_path, sizeof(cfg_path), jbroot,
                           LHOOK_JETSAM_REL) != 0) {
            return 0;
        }
    }

    int value = LHOOK_JETSAM_DEFAULT;
    int from_file = 0;
    const char *reason = NULL;
    if (lhook_jetsam_read_at(cfg_path, &value, &from_file, &reason) != 0) {
        return 0;
    }
    (void)from_file;
    (void)reason;
    return value;
}

static int l8_jetsam_refresh_sync(void) {
    pthread_mutex_lock(&gL8JetsamLock);
    uint64_t gen = gL8JetsamCacheGeneration;
    pthread_mutex_unlock(&gL8JetsamLock);
    int value = l8_jetsam_read_value();
    pthread_mutex_lock(&gL8JetsamLock);
    /* Do not overwrite a newer in-memory selection made while reading. */
    if (gL8JetsamCacheGeneration == gen) {
        gL8JetsamCachedValue = value;
        gL8JetsamCacheInitialized = YES;
    }
    gL8JetsamRefreshPending = NO;
    int result = gL8JetsamCachedValue;
    pthread_mutex_unlock(&gL8JetsamLock);
    return result;
}

static void l8_jetsam_refresh_async(void *context) {
    (void)context;
    (void)l8_jetsam_refresh_sync();
}

static void l8_jetsam_queue_refresh(void) {
    pthread_mutex_lock(&gL8JetsamLock);
    if (gL8JetsamRefreshPending || gL8InstallQueue == NULL) {
        pthread_mutex_unlock(&gL8JetsamLock);
        return;
    }
    gL8JetsamRefreshPending = YES;
    pthread_mutex_unlock(&gL8JetsamLock);
    dispatch_async_f(gL8InstallQueue, NULL, l8_jetsam_refresh_async);
}

static int l8_jetsam_current_value(void) {
    pthread_mutex_lock(&gL8JetsamLock);
    BOOL initialized = gL8JetsamCacheInitialized;
    int value = gL8JetsamCachedValue;
    pthread_mutex_unlock(&gL8JetsamLock);
    if (!initialized) value = l8_jetsam_refresh_sync();
    l8_jetsam_queue_refresh();
    return value;
}

static NSString *l8_jetsam_row_title(int value) {
    if (value == 1) return @"Jetsam Multiplier (Off)";
    if (value >= 2 && value <= 5) {
        return [NSString stringWithFormat:@"Jetsam Multiplier (%dx)", value];
    }
    return @"Jetsam Multiplier (Unavailable)";
}

static BOOL l8_write_jetsam_request(int value) {
    if (value < LHOOK_JETSAM_MIN || value > LHOOK_JETSAM_MAX) return NO;
    const char *path = l8_jetsam_request_path();
    if (path == NULL || path[0] == '\0') return NO;

    char temp[PATH_MAX];
    int n = snprintf(temp, sizeof(temp), "%s.XXXXXX", path);
    if (n < 0 || (size_t)n >= sizeof(temp)) return NO;
    int fd = mkstemp(temp);
    if (fd < 0) return NO;

    BOOL ok = YES;
    int saved_errno = 0;
    if (fchmod(fd, 0600) != 0) {
        ok = NO;
        saved_errno = errno;
    }
    char payload[3] = {(char)('0' + value), '\n', '\0'};
    size_t off = 0;
    while (ok && off < 2) {
        ssize_t written = write(fd, payload + off, 2 - off);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) {
            ok = NO;
            saved_errno = written < 0 ? errno : EIO;
            break;
        }
        off += (size_t)written;
    }
    while (ok && fsync(fd) != 0) {
        if (errno == EINTR) continue;
        ok = NO;
        saved_errno = errno;
    }
    if (close(fd) != 0) {
        if (ok) saved_errno = errno;
        ok = NO;
    }
    if (ok && rename(temp, path) != 0) {
        ok = NO;
        saved_errno = errno;
    }
    if (!ok) {
        unlink(temp);
        if (saved_errno != 0) errno = saved_errno;
        return NO;
    }
    return YES;
}

/* Copy parent directory of path into a caller-provided stack buffer. */
static BOOL l8_copy_parent_dir(const char *path, char *out, size_t out_size) {
    if (path == NULL || path[0] == '\0' || out == NULL || out_size < 2) {
        return NO;
    }
    const char *slash = strrchr(path, '/');
    if (slash == NULL) {
        out[0] = '.';
        out[1] = '\0';
        return YES;
    }
    if (slash == path) {
        out[0] = '/';
        out[1] = '\0';
        return YES;
    }
    size_t len = (size_t)(slash - path);
    while (len > 1 && path[len - 1] == '/') {
        len--;
    }
    if (len >= out_size) {
        return NO;
    }
    memcpy(out, path, len);
    out[len] = '\0';
    return YES;
}

static BOOL l8_parent_dir_writable(const char *path) {
    char dir[PATH_MAX];
    if (!l8_copy_parent_dir(path, dir, sizeof(dir))) {
        return NO;
    }
    return access(dir, W_OK | X_OK) == 0;
}

/* Strip frame-offset digits from an ObjC type encoding, failing closed if NULL
 * or overflowing the output buffer. */
static BOOL l8_encoding_letters(const char *encoding, char *out, size_t size) {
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

/* Validate method existence, exact argument count, and stripped type encoding.
 * Emits an explicit os_log_error naming class+selector on every failure path. */
static BOOL l8_method_matches_any(Method method, const char *name, unsigned arguments,
                                  const char *const *candidates, unsigned candidate_count) {
    const char *label = name ? name : "?";
    if (candidates == NULL || candidate_count == 0) {
        return NO;
    }
    if (method == NULL) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8rebootui: %{public}s missing; not hooked",
                     label);
        L8_TEST_LOG_ERR(@"l8rebootui: %s missing; not hooked", label);
        return NO;
    }
    if (method_getNumberOfArguments(method) != arguments) {
        unsigned actual = method_getNumberOfArguments(method);
        os_log_error(OS_LOG_DEFAULT,
                     "l8rebootui: %{public}s arg count is %u, expected %u; not hooked",
                     label, actual, arguments);
        L8_TEST_LOG_ERR(@"l8rebootui: %s arg count is %u, expected %u; not hooked",
                        label, actual, arguments);
        return NO;
    }

    char letters[160];
    if (!l8_encoding_letters(method_getTypeEncoding(method), letters, sizeof(letters))) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8rebootui: %{public}s type encoding unavailable; not hooked",
                     label);
        L8_TEST_LOG_ERR(@"l8rebootui: %s type encoding unavailable; not hooked", label);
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
        const char *expected = candidates[0] ? candidates[0] : "?";
        os_log_error(OS_LOG_DEFAULT,
                     "l8rebootui: %{public}s encoding is %{public}s, expected %{public}s; not hooked",
                     label, letters, expected);
        L8_TEST_LOG_ERR(@"l8rebootui: %s encoding is %s, expected %s; not hooked",
                        label, letters, expected);
        return NO;
    }
    return YES;
}

/* Thread-safe guarded swizzle: verifies method existence, exact argument count,
 * and stripped type-encoding match before replacing the IMP under gL8SwizzleLock. */
static BOOL l8_swap_any(Method method, const char *name, unsigned arguments,
                        const char *const *candidates, unsigned candidate_count,
                        IMP replacement, IMP *original) {
    if (replacement == NULL || original == NULL) {
        return NO;
    }
    if (!l8_method_matches_any(method, name, arguments, candidates, candidate_count)) {
        return NO;
    }

    pthread_mutex_lock(&gL8SwizzleLock);
    IMP current = method_getImplementation(method);
    if (current == replacement) {
        pthread_mutex_unlock(&gL8SwizzleLock);
        return YES;
    }
    __atomic_store_n((void **)original, (void *)current, __ATOMIC_RELEASE);
    IMP prev = method_setImplementation(method, replacement);
    if (prev != NULL && prev != current && prev != replacement) {
        __atomic_store_n((void **)original, (void *)prev, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&gL8SwizzleLock);
    return YES;
}

static BOOL l8_swap_exact(Method method, const char *name, unsigned arguments,
                          const char *expected, IMP replacement, IMP *original) {
    return l8_swap_any(method, name, arguments, &expected, 1, replacement, original);
}

static BOOL l8_is_specifier_with_id(id spec, NSString *wantedID) {
    if (spec == nil) return NO;
    SEL idSel = sel_registerName("identifier");
    if (![spec respondsToSelector:idSel]) return NO;
    id ident = ((id (*)(id, SEL))objc_msgSend)(spec, idSel);
    return [ident isKindOfClass:[NSString class]] &&
           [(NSString *)ident isEqualToString:wantedID];
}

static BOOL l8_is_reboot_specifier(id spec) {
    return l8_is_specifier_with_id(spec, kL8RebootRowID);
}

static BOOL l8_is_jetsam_specifier(id spec) {
    return l8_is_specifier_with_id(spec, kL8JetsamRowID);
}

static void l8_clear_jetsam_weak_slots(void) {
    pthread_mutex_lock(&gL8JetsamLock);
    objc_storeWeak(&gL8JetsamCtrlWeak, nil);
    objc_storeWeak(&gL8JetsamSpecWeak, nil);
    pthread_mutex_unlock(&gL8JetsamLock);
}

static void l8_present_jetsam_error_alert(id controller) {
    if (controller == nil) return;
    Class alertCls = objc_lookUpClass("UIAlertController");
    Class actionCls = objc_lookUpClass("UIAlertAction");
    if (alertCls == Nil || actionCls == Nil) return;
    SEL factory = sel_registerName("alertControllerWithTitle:message:preferredStyle:");
    SEL actionFactory = sel_registerName("actionWithTitle:style:handler:");
    SEL addAction = sel_registerName("addAction:");
    SEL present = sel_registerName("presentViewController:animated:completion:");
    if (![alertCls respondsToSelector:factory] || ![actionCls respondsToSelector:actionFactory] ||
        ![controller respondsToSelector:present]) return;
    id alert = ((id (*)(id, SEL, id, id, NSInteger))objc_msgSend)(
        (id)alertCls, factory, kL8JetsamErrorTitle,
        @"The request could not be written. The current multiplier was not changed.", (NSInteger)1);
    id action = ((id (*)(id, SEL, id, NSInteger, id))objc_msgSend)(
        (id)actionCls, actionFactory, @"OK", (NSInteger)0, nil);
    if (alert == nil || action == nil || ![alert respondsToSelector:addAction]) return;
    ((void (*)(id, SEL, id))objc_msgSend)(alert, addAction, action);
    ((void (*)(id, SEL, id, BOOL, id))objc_msgSend)(controller, present, alert, YES, nil);
}

extern id objc_loadWeakRetained(id *location);
extern void objc_destroyWeak(id *location);
static void l8_jetsam_apply_selection(int value) {
    pthread_mutex_lock(&gL8JetsamLock);
    id controller = objc_loadWeakRetained(&gL8JetsamCtrlWeak);
    id spec = objc_loadWeakRetained(&gL8JetsamSpecWeak);
    pthread_mutex_unlock(&gL8JetsamLock);

    if (controller == nil || spec == nil) {
        [controller release];
        [spec release];
        l8_clear_jetsam_weak_slots();
        return;
    }
    if (l8_write_jetsam_request(value)) {
        pthread_mutex_lock(&gL8JetsamLock);
        gL8JetsamCacheGeneration++;
        gL8JetsamCachedValue = value;
        gL8JetsamCacheInitialized = YES;
        pthread_mutex_unlock(&gL8JetsamLock);
        SEL setName = sel_registerName("setName:");
        if ([spec respondsToSelector:setName]) {
            ((void (*)(id, SEL, id))objc_msgSend)(spec, setName, l8_jetsam_row_title(value));
        }
        SEL reload = sel_registerName("reloadSpecifier:");
        if ([controller respondsToSelector:reload]) {
            ((void (*)(id, SEL, id))objc_msgSend)(controller, reload, spec);
        }
    } else {
        l8_present_jetsam_error_alert(controller);
    }
    l8_clear_jetsam_weak_slots();
    [spec release];
    [controller release];
}

typedef void (^L8JetsamAlertActionHandler)(id action);
#define L8_JETSAM_HANDLER(value) ^(id action) { (void)action; l8_jetsam_apply_selection(value); }
static L8JetsamAlertActionHandler const gL8JetsamOffHandler = L8_JETSAM_HANDLER(1);
static L8JetsamAlertActionHandler const gL8Jetsam2xHandler = L8_JETSAM_HANDLER(2);
static L8JetsamAlertActionHandler const gL8Jetsam3xHandler = L8_JETSAM_HANDLER(3);
static L8JetsamAlertActionHandler const gL8Jetsam4xHandler = L8_JETSAM_HANDLER(4);
static L8JetsamAlertActionHandler const gL8Jetsam5xHandler = L8_JETSAM_HANDLER(5);
#undef L8_JETSAM_HANDLER

static void l8_update_specifiers_ivar(id controller, NSArray *updated) {
    if (controller == nil || updated == nil) return;
    Ivar specIvar = class_getInstanceVariable(object_getClass(controller), "_specifiers");
    if (specIvar == NULL) return;
    const char *enc = ivar_getTypeEncoding(specIvar);
    if (enc == NULL || enc[0] != '@') return;
    ptrdiff_t offset = ivar_getOffset(specIvar);
    if (offset < (ptrdiff_t)sizeof(Class)) return;

    id *slot = (id *)((char *)controller + offset);
    id oldVal = *slot;
    if (oldVal != updated) {
        [updated retain];
        *slot = updated;
        [oldVal release];
    }
}

static BOOL l8_write_reboot_request(void) {
    const char *req_path = l8_request_path();
    if (req_path == NULL || req_path[0] == '\0') {
        os_log_error(OS_LOG_DEFAULT, "l8rebootui: empty request path");
        return NO;
    }

    char parent[PATH_MAX];
    if (!l8_copy_parent_dir(req_path, parent, sizeof(parent))) {
        os_log_error(OS_LOG_DEFAULT, "l8rebootui: request parent directory too long");
        return NO;
    }

    char tmp[PATH_MAX];
    int n = (strcmp(parent, "/") == 0)
                ? snprintf(tmp, sizeof(tmp), "/.liter8-reboot-request.XXXXXX")
                : snprintf(tmp, sizeof(tmp), "%s/.liter8-reboot-request.XXXXXX", parent);
    if (n < 0 || (size_t)n >= sizeof(tmp)) {
        os_log_error(OS_LOG_DEFAULT, "l8rebootui: temp request path too long");
        return NO;
    }

    int fd = mkstemp(tmp);
    if (fd < 0) {
        int err = errno;
        os_log_error(OS_LOG_DEFAULT, "l8rebootui: mkstemp failed errno=%d", err);
        return NO;
    }

    if (fchmod(fd, 0600) != 0) {
        int err = errno;
        close(fd);
        unlink(tmp);
        os_log_error(OS_LOG_DEFAULT, "l8rebootui: fchmod failed errno=%d", err);
        return NO;
    }

    static const char payload[] = "1\n";
    size_t off = 0;
    const size_t total = sizeof(payload) - 1;
    while (off < total) {
        ssize_t w = write(fd, payload + off, total - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            int err = errno;
            close(fd);
            unlink(tmp);
            os_log_error(OS_LOG_DEFAULT, "l8rebootui: write failed errno=%d", err);
            return NO;
        }
        if (w == 0) {
            close(fd);
            unlink(tmp);
            os_log_error(OS_LOG_DEFAULT, "l8rebootui: short write");
            return NO;
        }
        off += (size_t)w;
    }

    while (fsync(fd) != 0) {
        if (errno == EINTR) continue;
        int err = errno;
        close(fd);
        unlink(tmp);
        os_log_error(OS_LOG_DEFAULT, "l8rebootui: fsync failed errno=%d", err);
        return NO;
    }

    if (close(fd) != 0) {
        int err = errno;
        unlink(tmp);
        os_log_error(OS_LOG_DEFAULT, "l8rebootui: close failed errno=%d", err);
        return NO;
    }

    if (rename(tmp, req_path) != 0) {
        int err = errno;
        unlink(tmp);
        os_log_error(OS_LOG_DEFAULT, "l8rebootui: rename failed errno=%d", err);
        return NO;
    }

    os_log(OS_LOG_DEFAULT, "l8rebootui: requested userspace reboot");
    return YES;
}

static void l8_present_jetsam_alert(id controller, id spec);

static void l8_present_reboot_alert(id controller) {
    if (controller == nil) return;

    SEL presentedSel = sel_registerName("presentedViewController");
    if ([controller respondsToSelector:presentedSel]) {
        id existing = ((id (*)(id, SEL))objc_msgSend)(controller, presentedSel);
        if (existing != nil) {
            return;
        }
    }

    SEL presentSel = sel_registerName("presentViewController:animated:completion:");
    if (![controller respondsToSelector:presentSel]) {
        return;
    }

    Class alertCls = objc_lookUpClass("UIAlertController");
    Class actionCls = objc_lookUpClass("UIAlertAction");
    if (alertCls == Nil || actionCls == Nil) {
        return;
    }

    SEL alertFactory = sel_registerName("alertControllerWithTitle:message:preferredStyle:");
    SEL actionFactory = sel_registerName("actionWithTitle:style:handler:");
    SEL addActionSel = sel_registerName("addAction:");
    if (![alertCls respondsToSelector:alertFactory] ||
        ![actionCls respondsToSelector:actionFactory]) {
        return;
    }

    /* UIAlertControllerStyleAlert = 1 */
    id alert = ((id (*)(id, SEL, id, id, NSInteger))objc_msgSend)(
        (id)alertCls,
        alertFactory,
        kL8RebootRowTitle,
        kL8RebootAlertMessage,
        (NSInteger)1);
    if (alert == nil || ![alert respondsToSelector:addActionSel]) {
        return;
    }

    typedef void (^L8AlertActionHandler)(id action);

    /* UIAlertActionStyleCancel = 1 */
    id cancelAction = ((id (*)(id, SEL, id, NSInteger, L8AlertActionHandler))objc_msgSend)(
        (id)actionCls,
        actionFactory,
        @"Cancel",
        (NSInteger)1,
        nil);

    /* Captures no locals (global block), safe under -fno-objc-arc.
     * UIAlertActionStyleDestructive = 2 */
    L8AlertActionHandler confirmHandler = ^(id action) {
        (void)action;
        (void)l8_write_reboot_request();
    };
    id confirmAction = ((id (*)(id, SEL, id, NSInteger, L8AlertActionHandler))objc_msgSend)(
        (id)actionCls,
        actionFactory,
        kL8RebootRowTitle,
        (NSInteger)2,
        confirmHandler);

    if (cancelAction == nil || confirmAction == nil) {
        return;
    }

    ((void (*)(id, SEL, id))objc_msgSend)(alert, addActionSel, cancelAction);
    ((void (*)(id, SEL, id))objc_msgSend)(alert, addActionSel, confirmAction);
    ((void (*)(id, SEL, id, BOOL, void (^)(void)))objc_msgSend)(
        controller, presentSel, alert, YES, nil);
}

static void l8_present_jetsam_alert(id controller, id spec) {
    if (controller == nil || spec == nil) return;
    SEL presentedSel = sel_registerName("presentedViewController");
    if ([controller respondsToSelector:presentedSel] &&
        ((id (*)(id, SEL))objc_msgSend)(controller, presentedSel) != nil) return;
    SEL presentSel = sel_registerName("presentViewController:animated:completion:");
    Class alertCls = objc_lookUpClass("UIAlertController");
    Class actionCls = objc_lookUpClass("UIAlertAction");
    SEL factory = sel_registerName("alertControllerWithTitle:message:preferredStyle:");
    SEL actionFactory = sel_registerName("actionWithTitle:style:handler:");
    SEL addAction = sel_registerName("addAction:");
    if (alertCls == Nil || actionCls == Nil || ![controller respondsToSelector:presentSel] ||
        ![alertCls respondsToSelector:factory] || ![actionCls respondsToSelector:actionFactory]) return;

    int current = l8_jetsam_current_value();
    id alert = ((id (*)(id, SEL, id, id, NSInteger))objc_msgSend)(
        (id)alertCls, factory, kL8JetsamAlertTitle, nil, (NSInteger)1);
    if (alert == nil || ![alert respondsToSelector:addAction]) return;
    static NSString *const labels[] = {@"Off (1x)", @"2x", @"3x", @"4x", @"5x"};
    L8JetsamAlertActionHandler handlers[] = {gL8JetsamOffHandler, gL8Jetsam2xHandler,
        gL8Jetsam3xHandler, gL8Jetsam4xHandler, gL8Jetsam5xHandler};
    for (int value = 1; value <= 5; value++) {
        NSString *label = labels[value - 1];
        if (current == value) label = [@"✓ " stringByAppendingString:label];
        id action = ((id (*)(id, SEL, id, NSInteger, L8JetsamAlertActionHandler))objc_msgSend)(
            (id)actionCls, actionFactory, label, (NSInteger)0, handlers[value - 1]);
        if (action == nil) return;
        ((void (*)(id, SEL, id))objc_msgSend)(alert, addAction, action);
    }
    id cancel = ((id (*)(id, SEL, id, NSInteger, L8JetsamAlertActionHandler))objc_msgSend)(
        (id)actionCls, actionFactory, @"Cancel", (NSInteger)1, nil);
    if (cancel == nil) return;
    ((void (*)(id, SEL, id))objc_msgSend)(alert, addAction, cancel);

    pthread_mutex_lock(&gL8JetsamLock);
    objc_storeWeak(&gL8JetsamCtrlWeak, controller);
    objc_storeWeak(&gL8JetsamSpecWeak, spec);
    pthread_mutex_unlock(&gL8JetsamLock);
    ((void (*)(id, SEL, id, BOOL, void (^)(void)))objc_msgSend)(
        controller, presentSel, alert, YES, nil);
}

static id l8_create_specifier(Class specCls, NSString *name, id target, NSInteger cellType) {
    SEL prefSel = sel_registerName("preferenceSpecifierNamed:target:set:get:detail:cell:edit:");
    if (specCls == Nil || ![specCls respondsToSelector:prefSel]) {
        return nil;
    }
    return ((id (*)(id, SEL, id, id, SEL, SEL, Class, NSInteger, Class))objc_msgSend)(
        (id)specCls, prefSel, name, target, NULL, NULL, Nil, cellType, Nil);
}

/* --- Hooked PSGGeneralController / PSListController methods --- */

static void l8_jetsamRowAction(id self, SEL _cmd, id spec);

static id l8_specifiers(id self, SEL _cmd) {
    IMP origIMP = L8_LOAD_IMP(gOrigSpecifiers);
    if (origIMP == NULL) {
        return nil;
    }
    id orig = ((id (*)(id, SEL))origIMP)(self, _cmd);

    Class generalCls = L8_LOAD_CLASS(gGeneralClass);
    if (!l8_is_preferences_process() ||
        generalCls == Nil ||
        ![self isKindOfClass:generalCls]) {
        return orig;
    }
    if (orig == nil || ![orig isKindOfClass:[NSArray class]]) {
        return orig;
    }
    /* Do not insert an un-tappable row if neither tap hook is active. */
    if (L8_LOAD_IMP(gOrigDidSelectRow) == NULL &&
        L8_LOAD_IMP(gOrigPerformButtonAction) == NULL) {
        return orig;
    }

    NSArray *origArray = (NSArray *)orig;
    BOOL hasReboot = NO, hasJetsam = NO, hasGroup = NO;
    for (id item in origArray) {
        hasReboot |= l8_is_reboot_specifier(item);
        hasJetsam |= l8_is_jetsam_specifier(item);
        hasGroup |= l8_is_specifier_with_id(item, kL8RebootGroupID);
    }
    if (hasReboot && hasJetsam) return orig;

    NSMutableArray *updated = [origArray mutableCopy];
    if (updated == nil) return orig;
    if (hasGroup || hasReboot || hasJetsam) {
        for (NSInteger i = (NSInteger)[updated count] - 1; i >= 0; i--) {
            id item = [updated objectAtIndex:(NSUInteger)i];
            if (l8_is_specifier_with_id(item, kL8RebootGroupID) ||
                l8_is_reboot_specifier(item) || l8_is_jetsam_specifier(item)) {
                [updated removeObjectAtIndex:(NSUInteger)i];
            }
        }
    }

    Class specCls = objc_lookUpClass("PSSpecifier");
    if (specCls == Nil) {
        [updated release];
        return orig;
    }

    /* PSGroupCell = 0, PSButtonCell = 13. Keep the reboot row even if jetsam
     * specifier construction fails: this feature is optional. */
    id groupSpec = l8_create_specifier(specCls, nil, nil, (NSInteger)0);
    id rebootSpec = l8_create_specifier(specCls, kL8RebootRowTitle, self, (NSInteger)13);
    BOOL jetsamActionAvailable = class_getInstanceMethod(generalCls,
        sel_registerName("l8_jetsamRowAction:")) != NULL;
    id jetsamSpec = jetsamActionAvailable
        ? l8_create_specifier(specCls, l8_jetsam_row_title(l8_jetsam_current_value()),
                              self, (NSInteger)13)
        : nil;
    SEL setIDSel = sel_registerName("setIdentifier:");
    SEL setPropSel = sel_registerName("setProperty:forKey:");
    SEL setBtnActionSel = sel_registerName("setButtonAction:");
    if (groupSpec == nil || rebootSpec == nil) {
        [updated release];
        return orig;
    }
    if ([groupSpec respondsToSelector:setIDSel])
        ((void (*)(id, SEL, id))objc_msgSend)(groupSpec, setIDSel, kL8RebootGroupID);
    if (jetsamSpec != nil) {
        if ([jetsamSpec respondsToSelector:setIDSel])
            ((void (*)(id, SEL, id))objc_msgSend)(jetsamSpec, setIDSel, kL8JetsamRowID);
        if ([jetsamSpec respondsToSelector:setPropSel])
            ((void (*)(id, SEL, id, id))objc_msgSend)(jetsamSpec, setPropSel, @YES, @"enabled");
        if ([jetsamSpec respondsToSelector:setBtnActionSel])
            ((void (*)(id, SEL, SEL))objc_msgSend)(jetsamSpec, setBtnActionSel,
                sel_registerName("l8_jetsamRowAction:"));
    }
    if (rebootSpec != nil) {
        if ([rebootSpec respondsToSelector:setIDSel])
            ((void (*)(id, SEL, id))objc_msgSend)(rebootSpec, setIDSel, kL8RebootRowID);
        if ([rebootSpec respondsToSelector:setPropSel])
            ((void (*)(id, SEL, id, id))objc_msgSend)(rebootSpec, setPropSel, @YES, @"enabled");
        if ([rebootSpec respondsToSelector:setBtnActionSel])
            ((void (*)(id, SEL, SEL))objc_msgSend)(rebootSpec, setBtnActionSel,
                sel_registerName("l8_rebootRowAction:"));
    }
    [updated addObject:groupSpec];
    if (jetsamSpec != nil) [updated addObject:jetsamSpec];
    if (rebootSpec != nil) [updated addObject:rebootSpec];

    l8_update_specifiers_ivar(self, updated);
    return [updated autorelease];
}

static void l8_didSelectRowAtIndexPath(id self, SEL _cmd, id tableView, id indexPath) {
    Class generalCls = L8_LOAD_CLASS(gGeneralClass);
    if (l8_is_preferences_process() &&
        generalCls != Nil &&
        [self isKindOfClass:generalCls] &&
        indexPath != nil) {
        SEL specAtIdxSel = sel_registerName("specifierAtIndexPath:");
        if ([self respondsToSelector:specAtIdxSel]) {
            id spec = ((id (*)(id, SEL, id))objc_msgSend)(self, specAtIdxSel, indexPath);
            if (l8_is_reboot_specifier(spec) || l8_is_jetsam_specifier(spec)) {
                SEL deselectSel = sel_registerName("deselectRowAtIndexPath:animated:");
                if (tableView != nil && [tableView respondsToSelector:deselectSel]) {
                    ((void (*)(id, SEL, id, BOOL))objc_msgSend)(
                        tableView, deselectSel, indexPath, YES);
                }
                if (l8_is_jetsam_specifier(spec)) l8_present_jetsam_alert(self, spec);
                else l8_present_reboot_alert(self);
                return;
            }
        }
    }

    IMP origIMP = L8_LOAD_IMP(gOrigDidSelectRow);
    if (origIMP != NULL) {
        ((void (*)(id, SEL, id, id))origIMP)(self, _cmd, tableView, indexPath);
    }
}

static BOOL l8_performButtonActionForSpecifier(id self, SEL _cmd, id spec) {
    Class generalCls = L8_LOAD_CLASS(gGeneralClass);
    if (l8_is_preferences_process() && generalCls != Nil &&
        [self isKindOfClass:generalCls] &&
        (l8_is_reboot_specifier(spec) || l8_is_jetsam_specifier(spec))) {
        if (l8_is_jetsam_specifier(spec)) l8_present_jetsam_alert(self, spec);
        else l8_present_reboot_alert(self);
        return YES;
    }

    IMP origIMP = L8_LOAD_IMP(gOrigPerformButtonAction);
    if (origIMP != NULL) {
        return ((BOOL (*)(id, SEL, id))origIMP)(self, _cmd, spec);
    }
    return NO;
}

static void l8_rebootRowAction(id self, SEL _cmd, id spec) {
    (void)_cmd;
    Class generalCls = L8_LOAD_CLASS(gGeneralClass);
    if (l8_is_preferences_process() && generalCls != Nil &&
        [self isKindOfClass:generalCls] && l8_is_reboot_specifier(spec)) {
        l8_present_reboot_alert(self);
    }
}

static void l8_jetsamRowAction(id self, SEL _cmd, id spec) {
    (void)_cmd;
    Class generalCls = L8_LOAD_CLASS(gGeneralClass);
    if (l8_is_preferences_process() && generalCls != Nil &&
        [self isKindOfClass:generalCls] && l8_is_jetsam_specifier(spec)) {
        l8_present_jetsam_alert(self, spec);
    }
}

/* --- iOS 27 SwiftUI SettingsExperience backend (pure ObjC runtime, zero UIKit linkage) --- */

static L8Rect l8_msg_rect(id obj, SEL sel) {
    L8Rect zero = {{0.0, 0.0}, {0.0, 0.0}};
    if (obj == nil || ![obj respondsToSelector:sel]) return zero;
#if defined(__x86_64__)
    return ((L8Rect (*)(id, SEL))objc_msgSend_stret)(obj, sel);
#else
    return ((L8Rect (*)(id, SEL))objc_msgSend)(obj, sel);
#endif
}

static L8Size l8_msg_size(id obj, SEL sel) {
    L8Size zero = {0.0, 0.0};
    if (obj == nil || ![obj respondsToSelector:sel]) return zero;
    return ((L8Size (*)(id, SEL))objc_msgSend)(obj, sel);
}

static L8EdgeInsets l8_msg_insets(id obj, SEL sel) {
    L8EdgeInsets zero = {0.0, 0.0, 0.0, 0.0};
    if (obj == nil || ![obj respondsToSelector:sel]) return zero;
#if defined(__x86_64__)
    return ((L8EdgeInsets (*)(id, SEL))objc_msgSend_stret)(obj, sel);
#else
    return ((L8EdgeInsets (*)(id, SEL))objc_msgSend)(obj, sel);
#endif
}

static void l8_msg_set_rect(id obj, SEL sel, L8Rect rect) {
    if (obj == nil || ![obj respondsToSelector:sel]) return;
    ((void (*)(id, SEL, L8Rect))objc_msgSend)(obj, sel, rect);
}

static void l8_msg_set_insets(id obj, SEL sel, L8EdgeInsets insets) {
    if (obj == nil || ![obj respondsToSelector:sel]) return;
    ((void (*)(id, SEL, L8EdgeInsets))objc_msgSend)(obj, sel, insets);
}

static BOOL l8_rect_differs(L8Rect a, L8Rect b) {
    return fabs(a.origin.x - b.origin.x) > 0.5 ||
           fabs(a.origin.y - b.origin.y) > 0.5 ||
           fabs(a.size.width - b.size.width) > 0.5 ||
           fabs(a.size.height - b.size.height) > 0.5;
}

static id l8_presenting_view_controller_for_view(id view) {
    if (view == nil) return nil;
    Class vcCls = objc_lookUpClass("UIViewController");
    if (vcCls == Nil) return nil;
    SEL nextRespSel = sel_registerName("nextResponder");
    id resp = view;
    for (int depth = 0; resp != nil && depth < 64; depth++) {
        if ([resp isKindOfClass:vcCls]) {
            return resp;
        }
        if (![resp respondsToSelector:nextRespSel]) break;
        resp = ((id (*)(id, SEL))objc_msgSend)(resp, nextRespSel);
    }
    return nil;
}

static NSString *l8_general_localized_title(void) {
    Class generalCls = L8_LOAD_CLASS(gGeneralClass);
    NSBundle *bundle = generalCls != Nil ? [NSBundle bundleForClass:generalCls] : nil;
    if (bundle == nil) {
        bundle = [NSBundle bundleWithIdentifier:@"com.apple.GeneralSettingsUI"];
    }
    if (bundle != nil) {
        NSString *localized =
            [bundle localizedStringForKey:@"General" value:@"General" table:nil];
        if ([localized isKindOfClass:[NSString class]] && [localized length] > 0) {
            return localized;
        }
    }
    return @"General";
}

static NSString *l8_accessibility_id(id obj) {
    if (obj == nil) return nil;
    SEL sel = sel_registerName("accessibilityIdentifier");
    if (![obj respondsToSelector:sel]) return nil;
    id ident = ((id (*)(id, SEL))objc_msgSend)(obj, sel);
    return [ident isKindOfClass:[NSString class]] ? (NSString *)ident : nil;
}

/* Shallow, non-mutating check for GeneralSettingsUI cell identifiers.
 * Returns 1 on definitive General match, -1 on definitive non-General Settings
 * match, 0 if inconclusive (e.g. VoiceOver/accessibility off). */
static int l8_classify_cell_identifiers(id cv) {
    SEL visSel = sel_registerName("visibleCells");
    if (![cv respondsToSelector:visSel]) return 0;
    id cells = ((id (*)(id, SEL))objc_msgSend)(cv, visSel);
    if (![cells isKindOfClass:[NSArray class]]) return 0;

    SEL contentSel = sel_registerName("contentView");
    SEL subviewsSel = sel_registerName("subviews");
    NSUInteger count = [(NSArray *)cells count];
    if (count > 16) count = 16;

    for (NSUInteger i = 0; i < count; i++) {
        id cell = [(NSArray *)cells objectAtIndex:i];
        NSString *cid = l8_accessibility_id(cell);
        if (cid != nil && [cid hasPrefix:kL8GeneralIDPrefix]) return 1;
        if (cid != nil && [cid hasPrefix:kL8SettingsIDPrefix]) return -1;

        id contentView = [cell respondsToSelector:contentSel]
            ? ((id (*)(id, SEL))objc_msgSend)(cell, contentSel)
            : nil;
        if (contentView != nil) {
            NSString *cvid = l8_accessibility_id(contentView);
            if (cvid != nil && [cvid hasPrefix:kL8GeneralIDPrefix]) return 1;
            if (cvid != nil && [cvid hasPrefix:kL8SettingsIDPrefix]) return -1;

            if ([contentView respondsToSelector:subviewsSel]) {
                id subs = ((id (*)(id, SEL))objc_msgSend)(contentView, subviewsSel);
                if ([subs isKindOfClass:[NSArray class]]) {
                    NSUInteger sc = [(NSArray *)subs count];
                    if (sc > 4) sc = 4;
                    for (NSUInteger j = 0; j < sc; j++) {
                        NSString *sid = l8_accessibility_id([(NSArray *)subs objectAtIndex:j]);
                        if (sid != nil && [sid hasPrefix:kL8GeneralIDPrefix]) return 1;
                        if (sid != nil && [sid hasPrefix:kL8SettingsIDPrefix]) return -1;
                    }
                }
            }
        }
    }
    return 0;
}

static NSString *l8_vc_nav_title(id vc) {
    if (vc == nil) return nil;
    SEL navItemSel = sel_registerName("navigationItem");
    SEL titleSel = sel_registerName("title");
    if ([vc respondsToSelector:navItemSel]) {
        id navItem = ((id (*)(id, SEL))objc_msgSend)(vc, navItemSel);
        if (navItem != nil && [navItem respondsToSelector:titleSel]) {
            id t = ((id (*)(id, SEL))objc_msgSend)(navItem, titleSel);
            if ([t isKindOfClass:[NSString class]] && [(NSString *)t length] > 0) {
                return (NSString *)t;
            }
        }
    }
    if ([vc respondsToSelector:titleSel]) {
        id t = ((id (*)(id, SEL))objc_msgSend)(vc, titleSel);
        if ([t isKindOfClass:[NSString class]] && [(NSString *)t length] > 0) {
            return (NSString *)t;
        }
    }
    return nil;
}

static BOOL l8_is_general_collection_view(id cv, const char **reasonOut) {
    if (!l8_is_preferences_process() || cv == nil) return NO;

    SEL windowSel = sel_registerName("window");
    if (![cv respondsToSelector:windowSel] ||
        ((id (*)(id, SEL))objc_msgSend)(cv, windowSel) == nil) {
        return NO;
    }

    L8Rect bounds = l8_msg_rect(cv, sel_registerName("bounds"));
    L8Size contentSize = l8_msg_size(cv, sel_registerName("contentSize"));
    if (bounds.size.width <= 120.0 || contentSize.height <= 100.0) {
        return NO;
    }

    NSString *cvID = l8_accessibility_id(cv);
    if (cvID != nil &&
        ([cvID isEqualToString:kL8SidebarCollectionID] ||
         [cvID isEqualToString:kL8SearchCollectionID])) {
        return NO;
    }

    SEL numSecSel = sel_registerName("numberOfSections");
    if (![cv respondsToSelector:numSecSel]) return NO;
    NSInteger sections = ((NSInteger (*)(id, SEL))objc_msgSend)(cv, numSecSel);
    if (sections < 4) return NO;

    int cellMatch = l8_classify_cell_identifiers(cv);
    if (cellMatch > 0) {
        if (reasonOut != NULL) *reasonOut = "cell-id";
        return YES;
    }
    if (cellMatch < 0) {
        return NO;
    }

    id vc = l8_presenting_view_controller_for_view(cv);
    if (vc == nil) return NO;

    Class navCls = objc_lookUpClass("UINavigationController");
    Class splitCls = objc_lookUpClass("UISplitViewController");
    Class tabCls = objc_lookUpClass("UITabBarController");
    SEL parentSel = sel_registerName("parentViewController");
    NSString *expectedTitle = l8_general_localized_title();

    id cur = vc;
    for (int depth = 0; cur != nil && depth < 8; depth++) {
        if ((navCls != Nil && [cur isKindOfClass:navCls]) ||
            (splitCls != Nil && [cur isKindOfClass:splitCls]) ||
            (tabCls != Nil && [cur isKindOfClass:tabCls])) {
            break;
        }
        NSString *t = l8_vc_nav_title(cur);
        if (t != nil && [t isEqualToString:expectedTitle]) {
            if (reasonOut != NULL) *reasonOut = "nav-title";
            return YES;
        }
        if (![cur respondsToSelector:parentSel]) break;
        cur = ((id (*)(id, SEL))objc_msgSend)(cur, parentSel);
    }
    return NO;
}

@interface L8SwiftUICardTarget : NSObject {
    id _collectionViewWeak;
    id _cardView;
    id _jetsamButton;
    id _rebootButton;
    id _separatorView;
    NSString *_lastJetsamTitle;
    double _appliedBottomInset;
}
@property (nonatomic, retain) id cardView;
@property (nonatomic, retain) id jetsamButton;
@property (nonatomic, retain) id rebootButton;
@property (nonatomic, retain) id separatorView;
@property (nonatomic, copy) NSString *lastJetsamTitle;
@property (nonatomic, assign) double appliedBottomInset;
- (void)setCollectionView:(id)cv;
- (id)retainCollectionView;
- (void)setName:(NSString *)name;
- (void)l8_jetsamTapped:(id)sender;
- (void)l8_rebootTapped:(id)sender;
@end

@implementation L8SwiftUICardTarget
@synthesize cardView = _cardView;
@synthesize jetsamButton = _jetsamButton;
@synthesize rebootButton = _rebootButton;
@synthesize separatorView = _separatorView;
@synthesize lastJetsamTitle = _lastJetsamTitle;
@synthesize appliedBottomInset = _appliedBottomInset;

- (void)setCollectionView:(id)cv {
    objc_storeWeak(&_collectionViewWeak, cv);
}

- (id)retainCollectionView {
    return objc_loadWeakRetained(&_collectionViewWeak);
}

- (void)setName:(NSString *)name {
    if (![name isKindOfClass:[NSString class]] || _jetsamButton == nil) return;
    SEL setTitleSel = sel_registerName("setTitle:forState:");
    if ([_jetsamButton respondsToSelector:setTitleSel]) {
        ((void (*)(id, SEL, id, NSUInteger))objc_msgSend)(
            _jetsamButton, setTitleSel, name, (NSUInteger)0);
        self.lastJetsamTitle = name;
    }
}

- (void)l8_jetsamTapped:(id)sender {
    (void)sender;
    if (!l8_is_preferences_process()) return;
    id cv = [self retainCollectionView];
    id vc = l8_presenting_view_controller_for_view(cv != nil ? cv : _cardView);
    if (vc != nil) {
        l8_present_jetsam_alert(vc, self);
    }
    [cv release];
}

- (void)l8_rebootTapped:(id)sender {
    (void)sender;
    if (!l8_is_preferences_process()) return;
    id cv = [self retainCollectionView];
    id vc = l8_presenting_view_controller_for_view(cv != nil ? cv : _cardView);
    if (vc != nil) {
        l8_present_reboot_alert(vc);
    }
    [cv release];
}

- (void)dealloc {
    objc_destroyWeak(&_collectionViewWeak);
    [_cardView release];
    [_jetsamButton release];
    [_rebootButton release];
    [_separatorView release];
    [_lastJetsamTitle release];
    [super dealloc];
}
@end

static id l8_uicolor(const char *selectorName) {
    Class colorCls = objc_lookUpClass("UIColor");
    if (colorCls == Nil) return nil;
    SEL sel = sel_registerName(selectorName);
    if (![colorCls respondsToSelector:sel]) return nil;
    return ((id (*)(id, SEL))objc_msgSend)((id)colorCls, sel);
}

static id l8_body_font(void) {
    Class fontCls = objc_lookUpClass("UIFont");
    if (fontCls == Nil) return nil;
    SEL prefSel = sel_registerName("preferredFontForTextStyle:");
    if ([fontCls respondsToSelector:prefSel]) {
        id font = ((id (*)(id, SEL, id))objc_msgSend)(
            (id)fontCls, prefSel, @"UICTFontTextStyleBody");
        if (font != nil) return font;
    }
    SEL sysSel = sel_registerName("systemFontOfSize:");
    if ([fontCls respondsToSelector:sysSel]) {
        return ((id (*)(id, SEL, double))objc_msgSend)((id)fontCls, sysSel, 17.0);
    }
    return nil;
}

static id l8_make_row_button(NSString *title, NSString *accessibilityID,
                             id target, SEL actionSel) {
    Class btnCls = objc_lookUpClass("UIButton");
    if (btnCls == Nil) return nil;
    SEL factorySel = sel_registerName("buttonWithType:");
    if (![btnCls respondsToSelector:factorySel]) return nil;

    /* UIButtonTypeSystem = 1 */
    id btn = ((id (*)(id, SEL, NSInteger))objc_msgSend)(
        (id)btnCls, factorySel, (NSInteger)1);
    if (btn == nil) return nil;

    SEL setTitleSel = sel_registerName("setTitle:forState:");
    if ([btn respondsToSelector:setTitleSel]) {
        ((void (*)(id, SEL, id, NSUInteger))objc_msgSend)(
            btn, setTitleSel, title, (NSUInteger)0);
    }
    id tintColor = l8_uicolor("systemBlueColor");
    SEL setTitleColorSel = sel_registerName("setTitleColor:forState:");
    if (tintColor != nil && [btn respondsToSelector:setTitleColorSel]) {
        ((void (*)(id, SEL, id, NSUInteger))objc_msgSend)(
            btn, setTitleColorSel, tintColor, (NSUInteger)0);
    }
    /* UIControlContentHorizontalAlignmentLeading = 4 */
    SEL alignSel = sel_registerName("setContentHorizontalAlignment:");
    if ([btn respondsToSelector:alignSel]) {
        ((void (*)(id, SEL, NSInteger))objc_msgSend)(btn, alignSel, (NSInteger)4);
    }
    L8EdgeInsets pad = {0.0, 16.0, 0.0, 16.0};
    l8_msg_set_insets(btn, sel_registerName("setContentEdgeInsets:"), pad);

    SEL titleLabelSel = sel_registerName("titleLabel");
    if ([btn respondsToSelector:titleLabelSel]) {
        id label = ((id (*)(id, SEL))objc_msgSend)(btn, titleLabelSel);
        id font = l8_body_font();
        SEL setFontSel = sel_registerName("setFont:");
        if (label != nil && font != nil && [label respondsToSelector:setFontSel]) {
            ((void (*)(id, SEL, id))objc_msgSend)(label, setFontSel, font);
        }
        SEL dynSel = sel_registerName("setAdjustsFontForContentSizeCategory:");
        if (label != nil && [label respondsToSelector:dynSel]) {
            ((void (*)(id, SEL, BOOL))objc_msgSend)(label, dynSel, YES);
        }
        SEL lbSel = sel_registerName("setLineBreakMode:");
        if (label != nil && [label respondsToSelector:lbSel]) {
            ((void (*)(id, SEL, NSInteger))objc_msgSend)(label, lbSel, (NSInteger)4);
        }
    }

    SEL setID = sel_registerName("setAccessibilityIdentifier:");
    if (accessibilityID != nil && [btn respondsToSelector:setID]) {
        ((void (*)(id, SEL, id))objc_msgSend)(btn, setID, accessibilityID);
    }

    /* UIControlEventTouchUpInside = 1UL << 6 */
    SEL addTargetSel = sel_registerName("addTarget:action:forControlEvents:");
    if (target != nil && actionSel != NULL && [btn respondsToSelector:addTargetSel]) {
        ((void (*)(id, SEL, id, SEL, NSUInteger))objc_msgSend)(
            btn, addTargetSel, target, actionSel, (NSUInteger)(1UL << 6));
    }
    return btn;
}

static L8SwiftUICardTarget *l8_create_swiftui_card_for_cv(id cv) {
    Class viewCls = objc_lookUpClass("UIView");
    if (viewCls == Nil) return nil;

    L8SwiftUICardTarget *target = [[L8SwiftUICardTarget alloc] init];
    if (target == nil) return nil;
    [target setCollectionView:cv];

    id card = [[viewCls alloc] init];
    id sep = [[viewCls alloc] init];
    NSString *jetsamTitle = l8_jetsam_row_title(l8_jetsam_current_value());
    id jetsamBtn = l8_make_row_button(
        jetsamTitle, kL8JetsamRowID, target, sel_registerName("l8_jetsamTapped:"));
    id rebootBtn = l8_make_row_button(
        kL8RebootRowTitle, kL8RebootRowID, target, sel_registerName("l8_rebootTapped:"));

    if (card == nil || sep == nil || jetsamBtn == nil || rebootBtn == nil) {
        [card release];
        [sep release];
        [target release];
        return nil;
    }

    SEL setBgSel = sel_registerName("setBackgroundColor:");
    id cardBg = l8_uicolor("secondarySystemGroupedBackgroundColor");
    if (cardBg != nil && [card respondsToSelector:setBgSel]) {
        ((void (*)(id, SEL, id))objc_msgSend)(card, setBgSel, cardBg);
    }
    id sepBg = l8_uicolor("separatorColor");
    if (sepBg != nil && [sep respondsToSelector:setBgSel]) {
        ((void (*)(id, SEL, id))objc_msgSend)(sep, setBgSel, sepBg);
    }

    SEL clipsSel = sel_registerName("setClipsToBounds:");
    if ([card respondsToSelector:clipsSel]) {
        ((void (*)(id, SEL, BOOL))objc_msgSend)(card, clipsSel, YES);
    }
    SEL setIDSel = sel_registerName("setAccessibilityIdentifier:");
    if ([card respondsToSelector:setIDSel]) {
        ((void (*)(id, SEL, id))objc_msgSend)(card, setIDSel, kL8RebootGroupID);
    }

    SEL addSubSel = sel_registerName("addSubview:");
    if ([card respondsToSelector:addSubSel]) {
        ((void (*)(id, SEL, id))objc_msgSend)(card, addSubSel, jetsamBtn);
        ((void (*)(id, SEL, id))objc_msgSend)(card, addSubSel, sep);
        ((void (*)(id, SEL, id))objc_msgSend)(card, addSubSel, rebootBtn);
    }

    target.cardView = card;
    target.jetsamButton = jetsamBtn;
    target.rebootButton = rebootBtn;
    target.separatorView = sep;
    target.lastJetsamTitle = jetsamTitle;
    [card release];
    [sep release];
    return target;
}

static void l8_resolve_card_metrics(id cv, double boundsWidth,
                                    double *outX, double *outW, double *outRadius) {
    double left = 20.0;
    double width = boundsWidth - 40.0;
    double radius = 14.0;

    L8EdgeInsets margins = l8_msg_insets(cv, sel_registerName("layoutMargins"));
    if (margins.left >= 12.0 && margins.left <= 64.0 &&
        margins.right >= 12.0 && margins.right <= 64.0 &&
        boundsWidth - margins.left - margins.right >= 120.0) {
        left = margins.left;
        width = boundsWidth - margins.left - margins.right;
    }

    SEL visSel = sel_registerName("visibleCells");
    if ([cv respondsToSelector:visSel]) {
        id cells = ((id (*)(id, SEL))objc_msgSend)(cv, visSel);
        if ([cells isKindOfClass:[NSArray class]]) {
            SEL layerSel = sel_registerName("layer");
            SEL radiusSel = sel_registerName("cornerRadius");
            SEL bgViewSel = sel_registerName("backgroundView");
            NSUInteger count = [(NSArray *)cells count];
            if (count > 8) count = 8;
            for (NSUInteger i = 0; i < count; i++) {
                id cell = [(NSArray *)cells objectAtIndex:i];
                L8Rect cf = l8_msg_rect(cell, sel_registerName("frame"));
                if (cf.origin.x >= 8.0 && cf.origin.x <= 64.0 &&
                    cf.size.width >= 120.0 && cf.size.width < boundsWidth) {
                    left = cf.origin.x;
                    width = cf.size.width;
                    if ([cell respondsToSelector:layerSel]) {
                        id layer = ((id (*)(id, SEL))objc_msgSend)(cell, layerSel);
                        if (layer != nil && [layer respondsToSelector:radiusSel]) {
                            double r = ((double (*)(id, SEL))objc_msgSend)(layer, radiusSel);
                            if (r >= 8.0 && r <= 32.0) radius = r;
                        }
                    }
                    if (radius == 14.0 && [cell respondsToSelector:bgViewSel]) {
                        id bg = ((id (*)(id, SEL))objc_msgSend)(cell, bgViewSel);
                        if (bg != nil && [bg respondsToSelector:layerSel]) {
                            id layer = ((id (*)(id, SEL))objc_msgSend)(bg, layerSel);
                            if (layer != nil && [layer respondsToSelector:radiusSel]) {
                                double r = ((double (*)(id, SEL))objc_msgSend)(layer, radiusSel);
                                if (r >= 8.0 && r <= 32.0) radius = r;
                            }
                        }
                    }
                    break;
                }
            }
        }
    }

    if (width < 120.0) {
        left = 16.0;
        width = boundsWidth > 32.0 ? (boundsWidth - 32.0) : boundsWidth;
    }
    *outX = left;
    *outW = width;
    *outRadius = radius;
}

static void l8_swiftui_sync_collection_view(id cv) {
    if (!l8_is_preferences_process() || cv == nil) return;

    L8SwiftUICardTarget *target =
        (L8SwiftUICardTarget *)objc_getAssociatedObject(cv, &kL8SwiftUICardAssocKey);
    if (target == nil) {
        const char *matchReason = NULL;
        if (!l8_is_general_collection_view(cv, &matchReason)) {
            return;
        }
        target = l8_create_swiftui_card_for_cv(cv);
        if (target == nil) return;

        objc_setAssociatedObject(cv, &kL8SwiftUICardAssocKey, target,
                                 OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        [target release];

        SEL addSubSel = sel_registerName("addSubview:");
        if ([cv respondsToSelector:addSubSel]) {
            ((void (*)(id, SEL, id))objc_msgSend)(cv, addSubSel, target.cardView);
        }

        SEL numSecSel = sel_registerName("numberOfSections");
        long sections = [cv respondsToSelector:numSecSel]
            ? (long)((NSInteger (*)(id, SEL))objc_msgSend)(cv, numSecSel)
            : 0;
        const char *reason = matchReason ? matchReason : "unknown";
        os_log(OS_LOG_DEFAULT,
               "l8rebootui: attached Liter8 rows to GeneralSettings collectionView (sections=%ld match=%{public}s)",
               sections, reason);
        L8_TEST_LOG_INFO(@"l8rebootui: attached Liter8 rows to GeneralSettings collectionView (sections=%ld match=%s)",
                         sections, reason);
    }

    SEL superSel = sel_registerName("superview");
    SEL addSubSel = sel_registerName("addSubview:");
    if ([target.cardView respondsToSelector:superSel] &&
        ((id (*)(id, SEL))objc_msgSend)(target.cardView, superSel) != cv &&
        [cv respondsToSelector:addSubSel]) {
        ((void (*)(id, SEL, id))objc_msgSend)(cv, addSubSel, target.cardView);
    }

    NSString *wantTitle = l8_jetsam_row_title(l8_jetsam_current_value());
    if (target.lastJetsamTitle == nil || ![target.lastJetsamTitle isEqualToString:wantTitle]) {
        [target setName:wantTitle];
    }

    L8Rect bounds = l8_msg_rect(cv, sel_registerName("bounds"));
    L8Size contentSize = l8_msg_size(cv, sel_registerName("contentSize"));
    if (bounds.size.width <= 120.0 || contentSize.height <= 0.0) return;

    double cardX = 20.0, cardW = bounds.size.width - 40.0, cornerRadius = 14.0;
    l8_resolve_card_metrics(cv, bounds.size.width, &cardX, &cardW, &cornerRadius);

    const double rowHeight = 50.0;
    const double sepHeight = 0.5;
    const double cardHeight = rowHeight * 2.0 + sepHeight;
    const double topGap = 4.0;
    const double bottomPad = 24.0;
    const double extraBottom = topGap + cardHeight + bottomPad;

    SEL frameSel = sel_registerName("frame");
    SEL setFrameSel = sel_registerName("setFrame:");
    L8Rect wantCard = {{cardX, contentSize.height + topGap}, {cardW, cardHeight}};
    L8Rect curCard = l8_msg_rect(target.cardView, frameSel);
    if (l8_rect_differs(curCard, wantCard)) {
        l8_msg_set_rect(target.cardView, setFrameSel, wantCard);
    }

    SEL layerSel = sel_registerName("layer");
    if ([target.cardView respondsToSelector:layerSel]) {
        id layer = ((id (*)(id, SEL))objc_msgSend)(target.cardView, layerSel);
        SEL setRadSel = sel_registerName("setCornerRadius:");
        if (layer != nil && [layer respondsToSelector:setRadSel]) {
            ((void (*)(id, SEL, double))objc_msgSend)(layer, setRadSel, cornerRadius);
        }
        SEL setCurveSel = sel_registerName("setCornerCurve:");
        if (layer != nil && [layer respondsToSelector:setCurveSel]) {
            ((void (*)(id, SEL, id))objc_msgSend)(layer, setCurveSel, @"continuous");
        }
    }

    L8Rect wantJetsam = {{0.0, 0.0}, {cardW, rowHeight}};
    if (l8_rect_differs(l8_msg_rect(target.jetsamButton, frameSel), wantJetsam)) {
        l8_msg_set_rect(target.jetsamButton, setFrameSel, wantJetsam);
    }
    double sepW = cardW > 16.0 ? (cardW - 16.0) : cardW;
    L8Rect wantSep = {{16.0, rowHeight}, {sepW, sepHeight}};
    if (l8_rect_differs(l8_msg_rect(target.separatorView, frameSel), wantSep)) {
        l8_msg_set_rect(target.separatorView, setFrameSel, wantSep);
    }
    L8Rect wantReboot = {{0.0, rowHeight + sepHeight}, {cardW, rowHeight}};
    if (l8_rect_differs(l8_msg_rect(target.rebootButton, frameSel), wantReboot)) {
        l8_msg_set_rect(target.rebootButton, setFrameSel, wantReboot);
    }

    /* Idempotently reconcile contentInset.bottom without compounding across layouts. */
    SEL insetSel = sel_registerName("contentInset");
    SEL setInsetSel = sel_registerName("setContentInset:");
    if ([cv respondsToSelector:insetSel] && [cv respondsToSelector:setInsetSel]) {
        L8EdgeInsets cur = l8_msg_insets(cv, insetSel);
        double baseBottom = cur.bottom - target.appliedBottomInset;
        if (baseBottom < 0.0) baseBottom = 0.0;
        double wantBottom = baseBottom + extraBottom;
        if (fabs(cur.bottom - wantBottom) > 0.5) {
            cur.bottom = wantBottom;
            target.appliedBottomInset = extraBottom;
            l8_msg_set_insets(cv, setInsetSel, cur);
        }
    }
}

static void l8_cv_layoutSubviews(id self, SEL _cmd) {
    IMP origIMP = L8_LOAD_IMP(gOrigCVLayoutSubviews);
    if (origIMP != NULL) {
        ((void (*)(id, SEL))origIMP)(self, _cmd);
    }
    if (l8_is_preferences_process()) {
        l8_swiftui_sync_collection_view(self);
    }
}

static void l8_cv_didMoveToWindow(id self, SEL _cmd) {
    IMP origIMP = L8_LOAD_IMP(gOrigCVDidMoveToWindow);
    if (origIMP != NULL) {
        ((void (*)(id, SEL))origIMP)(self, _cmd);
    }
    if (!l8_is_preferences_process()) return;
    SEL windowSel = sel_registerName("window");
    if ([self respondsToSelector:windowSel] &&
        ((id (*)(id, SEL))objc_msgSend)(self, windowSel) != nil) {
        if (objc_getAssociatedObject(self, &kL8SwiftUICardAssocKey) != nil) {
            l8_jetsam_queue_refresh();
        }
        l8_swiftui_sync_collection_view(self);
    }
}

static void l8_swiftui_scan_view_tree(id view, Class cvCls, int depth) {
    if (view == nil || cvCls == Nil || depth > 32) return;
    if ([view isKindOfClass:cvCls]) {
        l8_swiftui_sync_collection_view(view);
        return;
    }
    SEL subviewsSel = sel_registerName("subviews");
    if (![view respondsToSelector:subviewsSel]) return;
    id subs = ((id (*)(id, SEL))objc_msgSend)(view, subviewsSel);
    if (![subs isKindOfClass:[NSArray class]]) return;
    for (id sub in (NSArray *)subs) {
        l8_swiftui_scan_view_tree(sub, cvCls, depth + 1);
    }
}

static void l8_swiftui_scan_existing_windows(void *context) {
    (void)context;
    @autoreleasepool {
        if (!l8_is_preferences_process()) return;
        Class cvCls = L8_LOAD_CLASS(gSwiftUICollectionClass);
        Class appCls = objc_lookUpClass("UIApplication");
        if (cvCls == Nil || appCls == Nil) return;
        SEL sharedSel = sel_registerName("sharedApplication");
        if (![appCls respondsToSelector:sharedSel]) return;
        id app = ((id (*)(id, SEL))objc_msgSend)((id)appCls, sharedSel);
        if (app == nil) return;

        BOOL scanned = NO;
        SEL scenesSel = sel_registerName("connectedScenes");
        SEL windowsSel = sel_registerName("windows");
        if ([app respondsToSelector:scenesSel]) {
            id scenes = ((id (*)(id, SEL))objc_msgSend)(app, scenesSel);
            if ([scenes isKindOfClass:[NSSet class]]) {
                for (id scene in (NSSet *)scenes) {
                    if ([scene respondsToSelector:windowsSel]) {
                        id wins = ((id (*)(id, SEL))objc_msgSend)(scene, windowsSel);
                        if ([wins isKindOfClass:[NSArray class]]) {
                            for (id win in (NSArray *)wins) {
                                l8_swiftui_scan_view_tree(win, cvCls, 0);
                                scanned = YES;
                            }
                        }
                    }
                }
            }
        }
        if (!scanned && [app respondsToSelector:windowsSel]) {
            id wins = ((id (*)(id, SEL))objc_msgSend)(app, windowsSel);
            if ([wins isKindOfClass:[NSArray class]]) {
                for (id win in (NSArray *)wins) {
                    l8_swiftui_scan_view_tree(win, cvCls, 0);
                }
            }
        }
    }
}

static BOOL l8_install_swiftui_backend(void) {
    const char *cvClassName = L8_SWIFTUI_COLLECTION_CLASS;
    Class cvCls = objc_lookUpClass(cvClassName);
    if (cvCls == Nil) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8rebootui: backend=none %{public}s class missing; hooks not installed",
                     cvClassName ? cvClassName : "?");
        L8_TEST_LOG_ERR(@"l8rebootui: backend=none %s class missing; hooks not installed",
                        cvClassName ? cvClassName : "?");
        return NO;
    }

    char layoutLabel[160];
    char windowLabel[160];
    snprintf(layoutLabel, sizeof(layoutLabel), "%s layoutSubviews",
             cvClassName ? cvClassName : "?");
    snprintf(windowLabel, sizeof(windowLabel), "%s didMoveToWindow",
             cvClassName ? cvClassName : "?");

    Method mLayout = class_getInstanceMethod(cvCls, sel_registerName("layoutSubviews"));
    Method mWindow = class_getInstanceMethod(cvCls, sel_registerName("didMoveToWindow"));
    static const char *const kVoidSig[] = {"v@:"};

    /* Fail closed all-or-nothing: verify both methods before mutating either. */
    BOOL preLayout = l8_method_matches_any(mLayout, layoutLabel, 2, kVoidSig, 1);
    BOOL preWindow = l8_method_matches_any(mWindow, windowLabel, 2, kVoidSig, 1);
    if (!preLayout || !preWindow) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8rebootui: backend=none %{public}s preflight failed layout=%d window=%d; hooks not installed",
                     cvClassName ? cvClassName : "?",
                     preLayout ? 1 : 0, preWindow ? 1 : 0);
        L8_TEST_LOG_ERR(@"l8rebootui: backend=none %s preflight failed layout=%d window=%d; hooks not installed",
                        cvClassName ? cvClassName : "?",
                        preLayout ? 1 : 0, preWindow ? 1 : 0);
        return NO;
    }

    __atomic_store_n((void **)&gSwiftUICollectionClass, (void *)cvCls, __ATOMIC_RELEASE);

    BOOL okLayout = l8_swap_exact(
        mLayout, layoutLabel, 2, "v@:", (IMP)l8_cv_layoutSubviews, &gOrigCVLayoutSubviews);
    BOOL okWindow = l8_swap_exact(
        mWindow, windowLabel, 2, "v@:", (IMP)l8_cv_didMoveToWindow, &gOrigCVDidMoveToWindow);

    os_log(OS_LOG_DEFAULT,
           "l8rebootui: backend=swiftui-collectionview class=%{public}s layout=%d window=%d",
           cvClassName ? cvClassName : "?", okLayout ? 1 : 0, okWindow ? 1 : 0);
    L8_TEST_LOG_INFO(@"l8rebootui: backend=swiftui-collectionview class=%s layout=%d window=%d",
                     cvClassName ? cvClassName : "?", okLayout ? 1 : 0, okWindow ? 1 : 0);

    if (okLayout && okWindow) {
        atomic_store(&gL8HooksInstalled, true);
#ifndef LITER8_REBOOTUI_TEST
        dispatch_async_f(dispatch_get_main_queue(), NULL, l8_swiftui_scan_existing_windows);
#endif
        return YES;
    }
    return NO;
}

/* --- Installation & lazy-image watching --- */

static void l8_rebootui_install_if_ready(void) {
    if (!l8_is_preferences_process()) {
        return;
    }
    /* gL8HooksInstalled is published only after the swaps, not reserved before
     * them: latching it here meant one image without the selectors disabled the
     * tweak for the whole process, since the deferred install never ran twice. */
    if (atomic_load(&gL8HooksInstalled)) {
        return;
    }
    Class generalCls = objc_lookUpClass(L8_GENERAL_CLASS);
    if (generalCls == Nil) {
        return;
    }

    __atomic_store_n((void **)&gGeneralClass, (void *)generalCls, __ATOMIC_RELEASE);

    Method mSpec = class_getInstanceMethod(generalCls, sel_registerName("specifiers"));
    Method mSelect = class_getInstanceMethod(
        generalCls, sel_registerName("tableView:didSelectRowAtIndexPath:"));
    Method mBtn = class_getInstanceMethod(
        generalCls, sel_registerName("performButtonActionForSpecifier:"));

    /* Runtime capability selection:
     * - If PSGGeneralController has any legacy PSListController selectors, run
     *   the UIKit specifier backend (iOS 15-18 / 22H390-era Settings).
     * - If PSGGeneralController lacks all three (iOS 27 24B156 PSViewController
     *   stub while General is SwiftUI SettingsExperience), select the SwiftUI
     *   UpdateCoalescingCollectionView backend. */
    if (mSpec == NULL && mSelect == NULL && mBtn == NULL) {
        const char *genName = L8_GENERAL_CLASS ? L8_GENERAL_CLASS : "PSGGeneralController";
        os_log_error(OS_LOG_DEFAULT,
                     "l8rebootui: %{public}s lacks legacy selectors (specifiers, tableView:didSelectRowAtIndexPath:, performButtonActionForSpecifier:); selecting swiftui-collectionview backend",
                     genName);
        L8_TEST_LOG_ERR(@"l8rebootui: %s lacks legacy selectors (specifiers, tableView:didSelectRowAtIndexPath:, performButtonActionForSpecifier:); selecting swiftui-collectionview backend",
                        genName);
        (void)l8_install_swiftui_backend();
        return;
    }

    BOOL okSpec = l8_swap_exact(
        mSpec, "PSGGeneralController specifiers", 2, "@@:",
        (IMP)l8_specifiers, &gOrigSpecifiers);

    BOOL okSelect = l8_swap_exact(
        mSelect, "PSGGeneralController tableView:didSelectRowAtIndexPath:", 4, "v@:@@",
        (IMP)l8_didSelectRowAtIndexPath, &gOrigDidSelectRow);

    static const char *const kBoolObj[] = {"B@:@", "c@:@"};
    BOOL okBtn = l8_swap_any(
        mBtn, "PSGGeneralController performButtonActionForSpecifier:", 3, kBoolObj, 2,
        (IMP)l8_performButtonActionForSpecifier, &gOrigPerformButtonAction);

    SEL rowActionSel = sel_registerName("l8_rebootRowAction:");
    BOOL okAction = class_getInstanceMethod(generalCls, rowActionSel) != NULL;
    if (!okAction && (okSelect || okBtn)) {
        okAction = class_addMethod(
            generalCls, rowActionSel, (IMP)l8_rebootRowAction, "v@:@");
    }

    SEL jetsamActionSel = sel_registerName("l8_jetsamRowAction:");
    BOOL okJetsamAction = class_getInstanceMethod(generalCls, jetsamActionSel) != NULL;
    if (!okJetsamAction && (okSelect || okBtn)) {
        okJetsamAction = class_addMethod(generalCls, jetsamActionSel,
                                          (IMP)l8_jetsamRowAction, "v@:@");
    }

    os_log(OS_LOG_DEFAULT,
           "l8rebootui: backend=legacy PSGGeneralController spec=%d select=%d btn=%d action=%d",
           okSpec ? 1 : 0, okSelect ? 1 : 0, okBtn ? 1 : 0, okAction ? 1 : 0);
    L8_TEST_LOG_INFO(@"l8rebootui: backend=legacy PSGGeneralController spec=%d select=%d btn=%d action=%d",
                     okSpec ? 1 : 0, okSelect ? 1 : 0, okBtn ? 1 : 0, okAction ? 1 : 0);

    if (okSpec && (okSelect || okBtn) && okAction) {
        atomic_store(&gL8HooksInstalled, true);
    }
}

/* Pure Mach-O inspection: runs inside objc_addLoadImageFunc with libobjc's
 * runtime lock held, so it MUST NOT make any Objective-C calls. */
static BOOL l8_is_watched_image(const struct mach_header *header) {
    if (header == NULL || header->magic != MH_MAGIC_64) return NO;
    const char *cmds_base = (const char *)header + sizeof(struct mach_header_64);
    uint32_t offset = 0;
    for (uint32_t i = 0; i < header->ncmds; i++) {
        if (header->sizeofcmds < sizeof(struct load_command) ||
            offset > header->sizeofcmds - sizeof(struct load_command)) {
            break;
        }
        const struct load_command *command =
            (const struct load_command *)(cmds_base + offset);
        if (command->cmdsize < sizeof(struct load_command) ||
            command->cmdsize > header->sizeofcmds - offset) {
            break;
        }
        if (command->cmd == LC_ID_DYLIB) {
            if (command->cmdsize < sizeof(struct dylib_command)) {
                return NO;
            }
            const struct dylib_command *dylib = (const struct dylib_command *)command;
            uint32_t name_off = dylib->dylib.name.offset;
            if (name_off >= command->cmdsize) {
                return NO;
            }
            const char *name = (const char *)command + name_off;
            size_t max_len = (size_t)(command->cmdsize - name_off);
            if (strnlen(name, max_len) >= max_len) {
                return NO;
            }
            return strstr(name, "/GeneralSettingsUI.framework/") != NULL ||
                   strstr(name, "/Preferences.framework/") != NULL ||
                   strstr(name, "/SwiftUI.framework/") != NULL;
        }
        offset += command->cmdsize;
    }
    return NO;
}

__attribute__((unused))
static void l8_deferred_install(void *context) {
    (void)context;
    @autoreleasepool {
        l8_rebootui_install_if_ready();
    }
}

#ifndef LITER8_REBOOTUI_TEST
static void l8_image_loaded(const struct mach_header *header) {
    if (atomic_load(&gL8HooksInstalled)) return;
    if (!l8_is_watched_image(header)) return;
    if (gL8InstallQueue != NULL) {
        dispatch_async_f(gL8InstallQueue, NULL, l8_deferred_install);
    }
}
#endif

#ifndef LITER8_REBOOTUI_TEST
__attribute__((constructor))
#endif
static void l8_rebootui_init(void) {
    if (!l8_is_preferences_process()) {
        return;
    }
    if (!l8_parent_dir_writable(l8_request_path())) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8rebootui: request parent directory is not writable; hooks not installed");
        return;
    }
    @autoreleasepool {
        if (gL8InstallQueue == NULL) {
            gL8InstallQueue = dispatch_queue_create("com.liter8.l8rebootui.install",
                                                    DISPATCH_QUEUE_SERIAL);
        }
        l8_rebootui_install_if_ready();
#ifndef LITER8_REBOOTUI_TEST
        objc_addLoadImageFunc(l8_image_loaded);
#endif
    }
}

#ifdef LITER8_REBOOTUI_TEST

#include <dirent.h>

static int gTestFailures = 0;

static void check(const char *label, bool cond) {
    printf("  %-64s %s\n", label, cond ? "ok" : "FAIL");
    if (!cond) {
        gTestFailures++;
    }
}

static void drain_install_queue(void *ctx) {
    (void)ctx;
}

static void l8_jetsam_test_reset(void) {
    l8_clear_jetsam_weak_slots();
    pthread_mutex_lock(&gL8JetsamLock);
    gL8JetsamCachedValue = 0;
    gL8JetsamCacheGeneration = 0;
    gL8JetsamCacheInitialized = NO;
    gL8JetsamRefreshPending = NO;
    pthread_mutex_unlock(&gL8JetsamLock);
}

/* Stand-ins for the pre-hook implementations of the swizzled selectors. */
static void l8_test_stock_select(id self, SEL _cmd, id tableView, id indexPath) {
    (void)self; (void)_cmd; (void)tableView; (void)indexPath;
}
static id l8_test_stock_specifiers(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return nil;
}
static BOOL l8_test_stock_button(id self, SEL _cmd, id specifier) {
    (void)self; (void)_cmd; (void)specifier;
    return NO;
}

/* --- Mock UIKit / Preferences classes --- */

@interface L8TestIndexPath : NSObject
@property (nonatomic, assign) NSInteger section;
@property (nonatomic, assign) NSInteger row;
+ (instancetype)indexPathForRow:(NSInteger)row inSection:(NSInteger)section;
@end

@implementation L8TestIndexPath
+ (instancetype)indexPathForRow:(NSInteger)row inSection:(NSInteger)section {
    L8TestIndexPath *ip = [[[self alloc] init] autorelease];
    ip.row = row;
    ip.section = section;
    return ip;
}
@end

@interface PSSpecifier : NSObject
@property (nonatomic, copy) NSString *name;
@property (nonatomic, copy) NSString *identifier;
@property (nonatomic, assign) id target;
@property (nonatomic, assign) SEL buttonAction;
@property (nonatomic, assign) NSInteger cellType;
@property (nonatomic, retain) NSMutableDictionary *properties;
+ (id)preferenceSpecifierNamed:(NSString *)name
                        target:(id)target
                           set:(SEL)set
                           get:(SEL)get
                        detail:(Class)detail
                          cell:(NSInteger)cell
                          edit:(Class)edit;
- (void)setProperty:(id)value forKey:(NSString *)key;
- (id)propertyForKey:(NSString *)key;
@end

@implementation PSSpecifier
+ (id)preferenceSpecifierNamed:(NSString *)name
                        target:(id)target
                           set:(SEL)set
                           get:(SEL)get
                        detail:(Class)detail
                          cell:(NSInteger)cell
                          edit:(Class)edit {
    (void)set; (void)get; (void)detail; (void)edit;
    PSSpecifier *spec = [[[self alloc] init] autorelease];
    spec.name = name;
    spec.target = target;
    spec.cellType = cell;
    spec.properties = [NSMutableDictionary dictionary];
    return spec;
}
- (void)setProperty:(id)value forKey:(NSString *)key {
    if (key == nil) return;
    if (value != nil) {
        [self.properties setObject:value forKey:key];
    } else {
        [self.properties removeObjectForKey:key];
    }
}
- (id)propertyForKey:(NSString *)key {
    return key != nil ? [self.properties objectForKey:key] : nil;
}
- (void)dealloc {
    [_name release];
    [_identifier release];
    [_properties release];
    [super dealloc];
}
@end

@interface UITableView : NSObject
@property (nonatomic, retain) id lastDeselectedIndexPath;
@property (nonatomic, assign) BOOL lastDeselectedAnimated;
@property (nonatomic, assign) NSInteger deselectCount;
- (void)deselectRowAtIndexPath:(id)indexPath animated:(BOOL)animated;
@end

@implementation UITableView
- (void)deselectRowAtIndexPath:(id)indexPath animated:(BOOL)animated {
    self.lastDeselectedIndexPath = indexPath;
    self.lastDeselectedAnimated = animated;
    self.deselectCount++;
}
- (void)dealloc {
    [_lastDeselectedIndexPath release];
    [super dealloc];
}
@end

@interface UIAlertAction : NSObject
@property (nonatomic, copy) NSString *title;
@property (nonatomic, assign) NSInteger style;
@property (nonatomic, copy) void (^handler)(id action);
+ (instancetype)actionWithTitle:(NSString *)title
                          style:(NSInteger)style
                        handler:(void (^)(id action))handler;
@end

@implementation UIAlertAction
+ (instancetype)actionWithTitle:(NSString *)title
                          style:(NSInteger)style
                        handler:(void (^)(id action))handler {
    UIAlertAction *action = [[[self alloc] init] autorelease];
    action.title = title;
    action.style = style;
    action.handler = handler;
    return action;
}
- (void)dealloc {
    [_title release];
    [_handler release];
    [super dealloc];
}
@end

@interface UIAlertController : NSObject
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *message;
@property (nonatomic, assign) NSInteger preferredStyle;
@property (nonatomic, retain) NSMutableArray *actions;
+ (instancetype)alertControllerWithTitle:(NSString *)title
                                 message:(NSString *)message
                          preferredStyle:(NSInteger)preferredStyle;
- (void)addAction:(UIAlertAction *)action;
@end

@implementation UIAlertController
+ (instancetype)alertControllerWithTitle:(NSString *)title
                                 message:(NSString *)message
                          preferredStyle:(NSInteger)preferredStyle {
    UIAlertController *vc = [[[self alloc] init] autorelease];
    vc.title = title;
    vc.message = message;
    vc.preferredStyle = preferredStyle;
    vc.actions = [NSMutableArray array];
    return vc;
}
- (void)addAction:(UIAlertAction *)action {
    if (action != nil) {
        [self.actions addObject:action];
    }
}
- (void)dealloc {
    [_title release];
    [_message release];
    [_actions release];
    [super dealloc];
}
@end

@interface PSListController : NSObject {
@protected
    NSArray *_specifiers;
}
@property (nonatomic, retain) id presentedViewController;
@property (nonatomic, assign) NSInteger presentCount;
@property (nonatomic, assign) NSInteger reloadSpecifierCount;
@property (nonatomic, assign) BOOL lastPresentAnimated;
@property (nonatomic, assign) NSInteger origDidSelectCount;
@property (nonatomic, retain) id lastOrigIndexPath;
@property (nonatomic, assign) NSInteger origPerformButtonCount;
@property (nonatomic, retain) id lastOrigPerformSpec;
- (NSArray *)specifiers;
- (NSArray *)rawSpecifiersIvar;
- (void)setRawSpecifiersIvar:(NSArray *)specifiers;
- (void)clearSpecifiersIvar;
- (void)reloadSpecifier:(id)specifier;
- (id)specifierAtIndexPath:(id)indexPath;
- (void)tableView:(id)tableView didSelectRowAtIndexPath:(id)indexPath;
- (BOOL)performButtonActionForSpecifier:(id)specifier;
- (void)presentViewController:(id)vc animated:(BOOL)animated completion:(void (^)(void))completion;
@end

@implementation PSListController
- (NSArray *)specifiers {
    if (_specifiers == nil) {
        PSSpecifier *s0 = [PSSpecifier preferenceSpecifierNamed:@"Base Row"
                                                          target:self
                                                             set:NULL
                                                             get:NULL
                                                          detail:Nil
                                                            cell:1
                                                            edit:Nil];
        [s0 setIdentifier:@"BASE_ROW"];
        _specifiers = [[NSArray alloc] initWithObjects:s0, nil];
    }
    return [[_specifiers retain] autorelease];
}
- (NSArray *)rawSpecifiersIvar {
    return _specifiers;
}
- (void)setRawSpecifiersIvar:(NSArray *)specifiers {
    if (_specifiers != specifiers) {
        [specifiers retain];
        [_specifiers release];
        _specifiers = specifiers;
    }
}
- (void)reloadSpecifier:(id)specifier {
    (void)specifier;
    self.reloadSpecifierCount++;
}
- (void)clearSpecifiersIvar {
    [_specifiers release];
    _specifiers = nil;
}
- (id)specifierAtIndexPath:(id)indexPath {
    NSArray *specs = [self specifiers];
    if (specs == nil || indexPath == nil) return nil;
    NSInteger row = [(L8TestIndexPath *)indexPath row];
    if (row < 0 || (NSUInteger)row >= [specs count]) return nil;
    return [specs objectAtIndex:(NSUInteger)row];
}
- (void)tableView:(id)tableView didSelectRowAtIndexPath:(id)indexPath {
    (void)tableView;
    self.origDidSelectCount++;
    self.lastOrigIndexPath = indexPath;
}
- (BOOL)performButtonActionForSpecifier:(id)specifier {
    self.origPerformButtonCount++;
    self.lastOrigPerformSpec = specifier;
    return NO;
}
- (void)presentViewController:(id)vc animated:(BOOL)animated completion:(void (^)(void))completion {
    self.presentedViewController = vc;
    self.lastPresentAnimated = animated;
    self.presentCount++;
    if (completion != nil) completion();
}
- (void)dealloc {
    [_specifiers release];
    [_presentedViewController release];
    [_lastOrigIndexPath release];
    [_lastOrigPerformSpec release];
    [super dealloc];
}
@end

@interface PSGGeneralController : PSListController
@property (nonatomic, assign) NSInteger origSpecifiersCalls;
@end

@implementation PSGGeneralController
- (NSArray *)specifiers {
    self.origSpecifiersCalls++;
    if (_specifiers == nil) {
        PSSpecifier *aboutSpec = [PSSpecifier preferenceSpecifierNamed:@"About"
                                                                 target:self
                                                                    set:NULL
                                                                    get:NULL
                                                                 detail:Nil
                                                                   cell:1
                                                                   edit:Nil];
        [aboutSpec setIdentifier:@"ABOUT_SPECIFIER"];

        PSSpecifier *shutDownSpec = [PSSpecifier preferenceSpecifierNamed:@"Shut Down"
                                                                    target:self
                                                                       set:NULL
                                                                       get:NULL
                                                                    detail:Nil
                                                                      cell:13
                                                                      edit:Nil];
        [shutDownSpec setIdentifier:@"SHUTDOWN_LABEL"];

        /* Deliberately immutable NSArray matching iOS 18 PSGGeneralController. */
        _specifiers = [[NSArray alloc] initWithObjects:aboutSpec, shutDownSpec, nil];
    }
    return [[_specifiers retain] autorelease];
}
@end

@interface L8OtherListController : PSListController
@end

@implementation L8OtherListController
- (NSArray *)specifiers {
    if (_specifiers == nil) {
        PSSpecifier *otherSpec = [PSSpecifier preferenceSpecifierNamed:@"Normal Item"
                                                                 target:self
                                                                    set:NULL
                                                                    get:NULL
                                                                 detail:Nil
                                                                   cell:1
                                                                   edit:Nil];
        [otherSpec setIdentifier:@"NORMAL_OTHER_ITEM"];

        PSSpecifier *sameIdSpec = [PSSpecifier preferenceSpecifierNamed:@"Other Button"
                                                                  target:self
                                                                     set:NULL
                                                                     get:NULL
                                                                  detail:Nil
                                                                    cell:13
                                                                    edit:Nil];
        [sameIdSpec setIdentifier:kL8RebootRowID];
        _specifiers = [[NSArray alloc] initWithObjects:otherSpec, sameIdSpec, nil];
    }
    return [[_specifiers retain] autorelease];
}
@end

/* --- Mock UIKit / SwiftUI SettingsExperience classes for iOS 27 backend tests --- */

@interface UIColor : NSObject
+ (instancetype)secondarySystemGroupedBackgroundColor;
+ (instancetype)systemBlueColor;
+ (instancetype)separatorColor;
@end

@implementation UIColor
+ (instancetype)secondarySystemGroupedBackgroundColor { return [[[self alloc] init] autorelease]; }
+ (instancetype)systemBlueColor { return [[[self alloc] init] autorelease]; }
+ (instancetype)separatorColor { return [[[self alloc] init] autorelease]; }
@end

@interface UIFont : NSObject
+ (instancetype)preferredFontForTextStyle:(NSString *)style;
+ (instancetype)systemFontOfSize:(double)size;
@end

@implementation UIFont
+ (instancetype)preferredFontForTextStyle:(NSString *)style {
    (void)style;
    return [[[self alloc] init] autorelease];
}
+ (instancetype)systemFontOfSize:(double)size {
    (void)size;
    return [[[self alloc] init] autorelease];
}
@end

@interface L8TestLayer : NSObject
@property (nonatomic, assign) double cornerRadius;
@property (nonatomic, copy) NSString *cornerCurve;
@end

@implementation L8TestLayer
- (void)dealloc {
    [_cornerCurve release];
    [super dealloc];
}
@end

@interface UILabel : NSObject
@property (nonatomic, retain) id font;
@property (nonatomic, assign) BOOL adjustsFontForContentSizeCategory;
@property (nonatomic, assign) NSInteger lineBreakMode;
@end

@implementation UILabel
- (void)dealloc {
    [_font release];
    [super dealloc];
}
@end

@interface UIView : NSObject {
    NSMutableArray *_subviews;
}
@property (nonatomic, assign) id superview;
@property (nonatomic, assign) id window;
@property (nonatomic, assign) id nextResponder;
@property (nonatomic, assign) L8Rect frame;
@property (nonatomic, assign) L8Rect bounds;
@property (nonatomic, assign) L8EdgeInsets layoutMargins;
@property (nonatomic, retain) id backgroundColor;
@property (nonatomic, assign) BOOL clipsToBounds;
@property (nonatomic, copy) NSString *accessibilityIdentifier;
@property (nonatomic, retain) L8TestLayer *layer;
- (NSArray *)subviews;
- (void)addSubview:(UIView *)view;
@end

@implementation UIView
- (instancetype)init {
    self = [super init];
    if (self != nil) {
        _subviews = [[NSMutableArray alloc] init];
        _layer = [[L8TestLayer alloc] init];
    }
    return self;
}
- (NSArray *)subviews {
    return [[_subviews copy] autorelease];
}
- (void)addSubview:(UIView *)view {
    if (view == nil) return;
    if (![_subviews containsObject:view]) {
        [_subviews addObject:view];
    }
    view.superview = self;
    if (view.nextResponder == nil) {
        view.nextResponder = self;
    }
}
- (void)dealloc {
    [_subviews release];
    [_backgroundColor release];
    [_accessibilityIdentifier release];
    [_layer release];
    [super dealloc];
}
@end

@interface UIButton : UIView
@property (nonatomic, assign) NSInteger buttonType;
@property (nonatomic, copy) NSString *normalTitle;
@property (nonatomic, retain) id normalTitleColor;
@property (nonatomic, assign) NSInteger contentHorizontalAlignment;
@property (nonatomic, assign) L8EdgeInsets contentEdgeInsets;
@property (nonatomic, retain) UILabel *titleLabel;
@property (nonatomic, assign) id actionTarget;
@property (nonatomic, assign) SEL actionSelector;
@property (nonatomic, assign) NSUInteger actionEvents;
+ (instancetype)buttonWithType:(NSInteger)buttonType;
- (void)setTitle:(NSString *)title forState:(NSUInteger)state;
- (void)setTitleColor:(id)color forState:(NSUInteger)state;
- (void)addTarget:(id)target action:(SEL)action forControlEvents:(NSUInteger)events;
- (void)simulateTap;
@end

@implementation UIButton
+ (instancetype)buttonWithType:(NSInteger)buttonType {
    UIButton *b = [[[self alloc] init] autorelease];
    b.buttonType = buttonType;
    b.titleLabel = [[[UILabel alloc] init] autorelease];
    return b;
}
- (void)setTitle:(NSString *)title forState:(NSUInteger)state {
    if (state == 0) self.normalTitle = title;
}
- (void)setTitleColor:(id)color forState:(NSUInteger)state {
    if (state == 0) self.normalTitleColor = color;
}
- (void)addTarget:(id)target action:(SEL)action forControlEvents:(NSUInteger)events {
    self.actionTarget = target;
    self.actionSelector = action;
    self.actionEvents = events;
}
- (void)simulateTap {
    if (self.actionTarget != nil && self.actionSelector != NULL) {
        ((void (*)(id, SEL, id))objc_msgSend)(self.actionTarget, self.actionSelector, self);
    }
}
- (void)dealloc {
    [_normalTitle release];
    [_normalTitleColor release];
    [_titleLabel release];
    [super dealloc];
}
@end

@interface UINavigationItem : NSObject
@property (nonatomic, copy) NSString *title;
@end

@implementation UINavigationItem
- (void)dealloc {
    [_title release];
    [super dealloc];
}
@end

@interface UIViewController : NSObject
@property (nonatomic, copy) NSString *title;
@property (nonatomic, retain) UINavigationItem *navigationItem;
@property (nonatomic, assign) id parentViewController;
@property (nonatomic, retain) id presentedViewController;
@property (nonatomic, assign) NSInteger presentCount;
- (void)presentViewController:(id)vc animated:(BOOL)animated completion:(void (^)(void))completion;
@end

@implementation UIViewController
- (instancetype)init {
    self = [super init];
    if (self != nil) {
        _navigationItem = [[UINavigationItem alloc] init];
    }
    return self;
}
- (void)presentViewController:(id)vc animated:(BOOL)animated completion:(void (^)(void))completion {
    (void)animated;
    self.presentedViewController = vc;
    self.presentCount++;
    if (completion != nil) completion();
}
- (void)dealloc {
    [_title release];
    [_navigationItem release];
    [_presentedViewController release];
    [super dealloc];
}
@end

@interface UINavigationController : UIViewController
@end
@implementation UINavigationController
@end

@interface UICollectionViewCell : UIView
@property (nonatomic, retain) UIView *contentView;
@property (nonatomic, retain) UIView *backgroundView;
@end

@implementation UICollectionViewCell
- (instancetype)init {
    self = [super init];
    if (self != nil) {
        _contentView = [[UIView alloc] init];
        [self addSubview:_contentView];
    }
    return self;
}
- (void)dealloc {
    [_contentView release];
    [_backgroundView release];
    [super dealloc];
}
@end

@interface L8MockSwiftUICollectionView : UIView
@property (nonatomic, assign) NSInteger numberOfSections;
@property (nonatomic, assign) L8Size contentSize;
@property (nonatomic, assign) L8EdgeInsets contentInset;
@property (nonatomic, retain) NSArray *visibleCells;
@property (nonatomic, assign) NSInteger origLayoutCount;
@property (nonatomic, assign) NSInteger origWindowCount;
@property (nonatomic, assign) NSInteger setContentInsetCount;
- (void)layoutSubviews;
- (void)didMoveToWindow;
@end

@implementation L8MockSwiftUICollectionView
- (void)setContentInset:(L8EdgeInsets)contentInset {
    _contentInset = contentInset;
    _setContentInsetCount++;
}
- (void)layoutSubviews {
    self.origLayoutCount++;
}
- (void)didMoveToWindow {
    self.origWindowCount++;
}
- (void)dealloc {
    [_visibleCells release];
    [super dealloc];
}
@end

@interface L8MockWindowScene : NSObject
@property (nonatomic, retain) NSArray *windows;
@end
@implementation L8MockWindowScene
- (void)dealloc { [_windows release]; [super dealloc]; }
@end

static id gL8MockSharedApp = nil;
@interface UIApplication : NSObject
@property (nonatomic, retain) NSSet *connectedScenes;
@property (nonatomic, retain) NSArray *windows;
+ (instancetype)sharedApplication;
@end
@implementation UIApplication
+ (instancetype)sharedApplication { return gL8MockSharedApp; }
- (void)dealloc { [_connectedScenes release]; [_windows release]; [super dealloc]; }
@end

@interface L8IOS27GeneralController : NSObject
@end
@implementation L8IOS27GeneralController
@end

@interface L8BadSigCollectionView : NSObject
- (void)layoutSubviews;
- (id)didMoveToWindow;
@end
@implementation L8BadSigCollectionView
- (void)layoutSubviews {}
- (id)didMoveToWindow { return nil; }
@end

@interface L8MissingWindowCollectionView : NSObject
- (void)layoutSubviews;
@end
@implementation L8MissingWindowCollectionView
- (void)layoutSubviews {}
@end

static int count_entries_with_prefix(const char *dir_path, const char *prefix) {
    DIR *dp = opendir(dir_path);
    if (dp == NULL) return -1;
    int count = 0;
    size_t plen = strlen(prefix);
    struct dirent *ent;
    while ((ent = readdir(dp)) != NULL) {
        if (strncmp(ent->d_name, prefix, plen) == 0) {
            count++;
        }
    }
    closedir(dp);
    return count;
}

static bool build_fake_dylib_header(const char *install_path,
                                    unsigned char *buf,
                                    size_t buf_size) {
    size_t path_len = strlen(install_path) + 1;
    uint32_t cmdsize = (uint32_t)((sizeof(struct dylib_command) + path_len + 7) & ~7u);
    if (sizeof(struct mach_header_64) + cmdsize > buf_size) return false;
    memset(buf, 0, buf_size);

    struct mach_header_64 *mh = (struct mach_header_64 *)buf;
    mh->magic = MH_MAGIC_64;
    mh->ncmds = 1;
    mh->sizeofcmds = cmdsize;

    struct dylib_command *dl = (struct dylib_command *)(buf + sizeof(struct mach_header_64));
    dl->cmd = LC_ID_DYLIB;
    dl->cmdsize = cmdsize;
    dl->dylib.name.offset = sizeof(struct dylib_command);
    memcpy((char *)dl + sizeof(struct dylib_command), install_path, path_len);
    return true;
}

int main(void) {
    @autoreleasepool {
        char tmpl[] = "/tmp/l8rebootui-test.XXXXXX";
        char *tmpDir = mkdtemp(tmpl);
        if (tmpDir == NULL) {
            perror("mkdtemp");
            return 1;
        }

        char reqDir[PATH_MAX];
        char reqPath[PATH_MAX];
        char jetsamReqPath[PATH_MAX];
        char jetsamCfgPath[PATH_MAX];
        char roDir[PATH_MAX];
        char roReqPath[PATH_MAX];
        snprintf(reqDir, sizeof(reqDir), "%s/mobile", tmpDir);
        mkdir(reqDir, 0755);
        snprintf(reqPath, sizeof(reqPath), "%s/.liter8-reboot-request", reqDir);
        snprintf(jetsamReqPath, sizeof(jetsamReqPath), "%s/.liter8-jetsam-request", reqDir);
        snprintf(jetsamCfgPath, sizeof(jetsamCfgPath), "%s/lhook.jetsam", tmpDir);
        snprintf(roDir, sizeof(roDir), "%s/readonly", tmpDir);
        mkdir(roDir, 0555);
        snprintf(roReqPath, sizeof(roReqPath), "%s/.liter8-reboot-request", roDir);
        setenv("LITER8_REBOOTUI_JETSAM_REQUEST_PATH", jetsamReqPath, 1);
        setenv("LITER8_REBOOTUI_JETSAM_CONFIG_PATH", jetsamCfgPath, 1);
        l8_jetsam_test_reset();

        /* Verify pure-C Mach-O watched-image matcher & encoding helper guards. */
        char smallEnc[4];
        check("l8_encoding_letters rejects NULL, empty, and overflow buffers",
              !l8_encoding_letters(NULL, smallEnc, sizeof(smallEnc)) &&
                  !l8_encoding_letters("", smallEnc, sizeof(smallEnc)) &&
                  !l8_encoding_letters("v@:@@", smallEnc, sizeof(smallEnc)) &&
                  l8_encoding_letters("v32@0:8@16@24", smallEnc, 8) &&
                  strcmp(smallEnc, "v@:@@") == 0);
        unsigned char mhBuf[256];
        check("watched image matches GeneralSettingsUI.framework",
              build_fake_dylib_header(
                  "/System/Library/PrivateFrameworks/Settings/GeneralSettingsUI.framework/GeneralSettingsUI",
                  mhBuf, sizeof(mhBuf)) &&
                  l8_is_watched_image((const struct mach_header *)mhBuf));
        check("watched image matches Preferences.framework",
              build_fake_dylib_header(
                  "/System/Library/PrivateFrameworks/Preferences.framework/Preferences",
                  mhBuf, sizeof(mhBuf)) &&
                  l8_is_watched_image((const struct mach_header *)mhBuf));
        check("watched image matches SwiftUI.framework",
              build_fake_dylib_header(
                  "/System/Library/Frameworks/SwiftUI.framework/SwiftUI",
                  mhBuf, sizeof(mhBuf)) &&
                  l8_is_watched_image((const struct mach_header *)mhBuf));
        check("watched image ignores unrelated Foundation.framework",
              build_fake_dylib_header(
                  "/System/Library/Frameworks/Foundation.framework/Foundation",
                  mhBuf, sizeof(mhBuf)) &&
                  !l8_is_watched_image((const struct mach_header *)mhBuf));

        /* 1. Non-Preferences process -> no hooks, no queue, no request file. */
        setenv("L8_REBOOTUI_REQUEST_PATH", reqPath, 1);
        const char *nonPrefs[] = {"SpringBoard", "coreauthd", "Sileo", "l8rebootui-test", NULL};
        for (int i = 0; nonPrefs[i] != NULL; i++) {
            l8_set_test_progname(nonPrefs[i]);
            l8_rebootui_init();
        }
        l8_set_test_progname(NULL);
        l8_rebootui_init();
        check("non-Preferences processes install zero hooks and no queue",
              !atomic_load(&gL8HooksInstalled) &&
                  gL8InstallQueue == NULL &&
                  gOrigSpecifiers == NULL &&
                  gOrigDidSelectRow == NULL &&
                  gOrigPerformButtonAction == NULL &&
                  access(reqPath, F_OK) != 0);

        /* 2. Preferences + unwritable parent directory -> no hooks, no queue, no request. */
        l8_set_test_progname("Preferences");
        setenv("L8_REBOOTUI_REQUEST_PATH", "/nonexistent-liter8-rebootui/missing/.liter8-reboot-request", 1);
        l8_rebootui_init();
        check("Preferences with missing parent dir installs zero hooks",
              !atomic_load(&gL8HooksInstalled) &&
                  gL8InstallQueue == NULL &&
                  gOrigSpecifiers == NULL &&
                  access(reqPath, F_OK) != 0);
        if (geteuid() != 0) {
            setenv("L8_REBOOTUI_REQUEST_PATH", roReqPath, 1);
            l8_rebootui_init();
            check("Preferences with 0555 parent dir installs zero hooks",
                  !atomic_load(&gL8HooksInstalled) &&
                      gL8InstallQueue == NULL &&
                      gOrigSpecifiers == NULL &&
                      access(roReqPath, F_OK) != 0);
        }

        /* 3. Preferences + writable parent dir -> installs hooks, appends row idempotently. */
        l8_test_log_reset();
        setenv("L8_REBOOTUI_REQUEST_PATH", reqPath, 1);
        l8_rebootui_init();
        if (gL8InstallQueue != NULL) {
            dispatch_sync_f(gL8InstallQueue, NULL, drain_install_queue);
        }
        l8_rebootui_install_if_ready(); /* idempotent repeat call */
        IMP savedOrigSpec = gOrigSpecifiers;
        BOOL swapIdempotent = l8_swap_exact(
            class_getInstanceMethod([PSGGeneralController class], sel_registerName("specifiers")),
            "PSGGeneralController specifiers", 2, "@@:",
            (IMP)l8_specifiers, &gOrigSpecifiers);
        check("Preferences + writable dir installs all three PSGGeneralController hooks",
              atomic_load(&gL8HooksInstalled) &&
                  gGeneralClass == [PSGGeneralController class] &&
                  gOrigSpecifiers != NULL &&
                  gOrigSpecifiers != (IMP)l8_specifiers &&
                  gOrigSpecifiers == savedOrigSpec &&
                  swapIdempotent &&
                  gOrigDidSelectRow != NULL &&
                  gOrigPerformButtonAction != NULL &&
                  l8_test_logs_contain(@"backend=legacy PSGGeneralController spec=1 select=1 btn=1 action=1"));

        PSGGeneralController *general = [[PSGGeneralController alloc] init];
        NSArray *specs1 = [general specifiers];
        check("specifiers appends group + jetsam + reboot from immutable NSArray (count 2 -> 5)",
              specs1 != nil && [specs1 count] == 5 &&
                  [[[specs1 objectAtIndex:2] identifier] isEqualToString:kL8RebootGroupID] &&
                  [[specs1 objectAtIndex:2] cellType] == 0 &&
                  [[[specs1 objectAtIndex:3] identifier] isEqualToString:kL8JetsamRowID] &&
                  [[specs1 objectAtIndex:3] cellType] == 13 &&
                  [[[specs1 objectAtIndex:3] name] isEqualToString:@"Jetsam Multiplier (Off)"] &&
                  [[specs1 objectAtIndex:3] buttonAction] == sel_registerName("l8_jetsamRowAction:") &&
                  [[[specs1 objectAtIndex:4] identifier] isEqualToString:kL8RebootRowID] &&
                  [[specs1 objectAtIndex:4] cellType] == 13 &&
                  [[[specs1 objectAtIndex:4] name] isEqualToString:kL8RebootRowTitle] &&
                  [[[specs1 objectAtIndex:4] propertyForKey:@"enabled"] isEqual:@YES] &&
                  [[specs1 objectAtIndex:4] target] == general &&
                  [[specs1 objectAtIndex:4] buttonAction] == sel_registerName("l8_rebootRowAction:"));
        check("_specifiers ivar synced to returned array",
              [general rawSpecifiersIvar] == specs1);

        NSArray *specs2 = [general specifiers];
        NSArray *specs3 = [general specifiers];
        check("repeat specifiers calls are idempotent (no duplication)",
              [specs2 count] == 5 && [specs3 count] == 5 && specs2 == specs1 && specs3 == specs1);

        [general clearSpecifiersIvar];
        NSArray *specsReloaded = [general specifiers];
        check("reload after clearing _specifiers re-appends rows once (count == 5)",
              [specsReloaded count] == 5 &&
                  [[[specsReloaded objectAtIndex:3] identifier] isEqualToString:kL8JetsamRowID] &&
                  [[[specsReloaded objectAtIndex:4] identifier] isEqualToString:kL8RebootRowID]);

        check("jetsam row titles cover absent/default, 2x-5x, and invalid config", ({
            unlink(jetsamCfgPath);
            int absent = l8_jetsam_refresh_sync();
            const char *contents[] = {"1\n", "2\n", "3\n", "4\n", "5\n", "6\n", "x\n"};
            int values[] = {1, 2, 3, 4, 5, 0, 0};
            BOOL titlesOK = absent == 1 &&
                [l8_jetsam_row_title(absent) isEqualToString:@"Jetsam Multiplier (Off)"];
            for (NSUInteger i = 0; i < sizeof(contents) / sizeof(contents[0]); i++) {
                int fd = open(jetsamCfgPath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                if (fd >= 0) { (void)write(fd, contents[i], strlen(contents[i])); close(fd); }
                int got = l8_jetsam_refresh_sync();
                titlesOK = titlesOK && got == values[i];
                if (values[i] > 0) titlesOK = titlesOK &&
                    [l8_jetsam_row_title(got) isEqualToString:
                        [NSString stringWithFormat:@"Jetsam Multiplier (%@)",
                            values[i] == 1 ? @"Off" : [NSString stringWithFormat:@"%dx", values[i]]]];
                else titlesOK = titlesOK &&
                    [l8_jetsam_row_title(got) isEqualToString:@"Jetsam Multiplier (Unavailable)"];
            }
            unlink(jetsamCfgPath);
            l8_jetsam_refresh_sync();
            titlesOK = titlesOK && [l8_jetsam_row_title(l8_jetsam_current_value())
                isEqualToString:@"Jetsam Multiplier (Off)"];
            titlesOK;
        }));

        /* 4. Unrelated controller and unrelated rows pass through untouched. */
        L8OtherListController *other = [[L8OtherListController alloc] init];
        NSArray *otherSpecs = [other specifiers];
        check("unrelated PSListController subclass does not get injected row",
              [otherSpecs count] == 2 &&
                  [[[otherSpecs objectAtIndex:0] identifier] isEqualToString:@"NORMAL_OTHER_ITEM"]);

        UITableView *tv = [[UITableView alloc] init];
        L8TestIndexPath *aboutIP = [L8TestIndexPath indexPathForRow:0 inSection:0];
        [general tableView:tv didSelectRowAtIndexPath:aboutIP];
        check("unrelated row in PSGGeneralController forwards didSelectRow to orig",
              general.origDidSelectCount == 1 &&
                  general.lastOrigIndexPath == aboutIP &&
                  tv.deselectCount == 0 &&
                  general.presentCount == 0);

        PSSpecifier *shutDownSpec = [specsReloaded objectAtIndex:1];
        BOOL shutRes = [general performButtonActionForSpecifier:shutDownSpec];
        check("unrelated specifier in PSGGeneralController forwards performButtonAction to orig",
              !shutRes &&
                  general.origPerformButtonCount == 1 &&
                  general.lastOrigPerformSpec == shutDownSpec &&
                  general.presentCount == 0);

        L8TestIndexPath *otherSameIP = [L8TestIndexPath indexPathForRow:1 inSection:0];
        [other tableView:tv didSelectRowAtIndexPath:otherSameIP];
        BOOL otherBtnRes = [other performButtonActionForSpecifier:[otherSpecs objectAtIndex:1]];
        check("unrelated PSListController subclass forwards both tap methods to orig",
              other.origDidSelectCount == 1 &&
                  other.origPerformButtonCount == 1 &&
                  !otherBtnRes &&
                  other.presentCount == 0);

        /* Non-Preferences runtime guard after hooks are installed stays stock. */
        l8_set_test_progname("SpringBoard");
        [general clearSpecifiersIvar];
        NSArray *stockSpecs = [general specifiers];
        L8TestIndexPath *rebootIP = [L8TestIndexPath indexPathForRow:4 inSection:0];
        [general tableView:tv didSelectRowAtIndexPath:rebootIP];
        check("non-Preferences runtime guard restores stock pass-through",
              [stockSpecs count] == 2 &&
                  general.origDidSelectCount == 2 &&
                  general.presentCount == 0);

        l8_set_test_progname("Preferences");
        [general clearSpecifiersIvar];
        specsReloaded = [general specifiers];
        int activeFD = open(jetsamCfgPath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (activeFD >= 0) { (void)write(activeFD, "3\n", 2); close(activeFD); }
        l8_jetsam_refresh_sync();

        PSSpecifier *jetsamSpec = [specsReloaded objectAtIndex:3];
        L8TestIndexPath *jetsamIP = [L8TestIndexPath indexPathForRow:3 inSection:0];
        [general tableView:tv didSelectRowAtIndexPath:jetsamIP];
        UIAlertController *jetsamAlert = (UIAlertController *)general.presentedViewController;
        check("jetsam tap presents alert with five choices, Cancel, and active prefix",
              jetsamAlert != nil && general.presentCount == 1 &&
                  jetsamAlert.preferredStyle == 1 && [jetsamAlert.actions count] == 6 &&
                  [[(UIAlertAction *)[jetsamAlert.actions objectAtIndex:2] title]
                      isEqualToString:@"✓ 3x"] &&
                  [(UIAlertAction *)[jetsamAlert.actions objectAtIndex:0] style] == 0 &&
                  [[(UIAlertAction *)[jetsamAlert.actions objectAtIndex:5] title]
                      isEqualToString:@"Cancel"]);
        general.presentedViewController = nil;
        ((void (*)(id, SEL, id))objc_msgSend)(general, jetsamSpec.buttonAction, jetsamSpec);
        check("jetsam direct row action presents alert", general.presentCount == 2 &&
              [(UIAlertController *)general.presentedViewController actions].count == 6);
        general.presentedViewController = nil;
        ((void (*)(id, SEL, id))objc_msgSend)(general, jetsamSpec.buttonAction,
            [specsReloaded objectAtIndex:4]);
        check("jetsam buttonAction ignores reboot specifier",
              general.presentedViewController == nil && general.presentCount == 2);
        general.presentedViewController = nil;
        BOOL jetsamHandled = [general performButtonActionForSpecifier:jetsamSpec];
        check("jetsam performButtonAction dispatch presents alert", jetsamHandled &&
              general.presentCount == 3 &&
              [(UIAlertController *)general.presentedViewController actions].count == 6);
        general.presentedViewController = nil;
        general.presentCount = 0;
        tv.deselectCount = 0;

        /* Reconstruct partial states to verify our three rows are cleaned before rebuilding. */
        NSMutableArray *partial = [NSMutableArray arrayWithObjects:
            [specsReloaded objectAtIndex:0], [specsReloaded objectAtIndex:1],
            [specsReloaded objectAtIndex:2], [specsReloaded objectAtIndex:3], nil];
        [general setRawSpecifiersIvar:partial];
        NSArray *rebuilt = [general specifiers];
        NSUInteger groupCount = 0, jetsamCount = 0, rebootCount = 0;
        for (id item in rebuilt) {
            groupCount += l8_is_specifier_with_id(item, kL8RebootGroupID) ? 1 : 0;
            jetsamCount += l8_is_jetsam_specifier(item) ? 1 : 0;
            rebootCount += l8_is_reboot_specifier(item) ? 1 : 0;
        }
        check("partial group+jetsam state is stripped and rebuilt without duplicates",
              [rebuilt count] == 5 && groupCount == 1 && jetsamCount == 1 && rebootCount == 1);
        [general clearSpecifiersIvar];
        specsReloaded = [general specifiers];

        /* 5. Tapping "Userspace Reboot" via didSelectRow & performButtonAction. */
        [general tableView:tv didSelectRowAtIndexPath:rebootIP];
        UIAlertController *alert1 = (UIAlertController *)general.presentedViewController;
        check("tapping Userspace Reboot deselects row and skips orig didSelectRow",
              tv.deselectCount == 1 &&
                  tv.lastDeselectedIndexPath == rebootIP &&
                  tv.lastDeselectedAnimated &&
                  general.origDidSelectCount == 2);
        check("confirm alert has expected title, message, style, and actions",
              alert1 != nil &&
                  [alert1 isKindOfClass:[UIAlertController class]] &&
                  general.presentCount == 1 &&
                  general.lastPresentAnimated &&
                  alert1.preferredStyle == 1 &&
                  [alert1.title isEqualToString:kL8RebootRowTitle] &&
                  [alert1.message isEqualToString:kL8RebootAlertMessage] &&
                  [alert1.actions count] == 2 &&
                  [[[alert1.actions objectAtIndex:0] title] isEqualToString:@"Cancel"] &&
                  [[alert1.actions objectAtIndex:0] style] == 1 &&
                  [[alert1.actions objectAtIndex:0] handler] == nil &&
                  [[[alert1.actions objectAtIndex:1] title] isEqualToString:kL8RebootRowTitle] &&
                  [[alert1.actions objectAtIndex:1] style] == 2 &&
                  [[alert1.actions objectAtIndex:1] handler] != nil);

        /* Double-present guard when an alert is already presented. */
        [general tableView:tv didSelectRowAtIndexPath:rebootIP];
        check("already-presented guard avoids double presentation",
              general.presentCount == 1);

        /* 6. Cancel handler is nil / does not create request file. */
        UIAlertAction *cancelAct = [alert1.actions objectAtIndex:0];
        if (cancelAct.handler != nil) {
            cancelAct.handler(cancelAct);
        }
        check("Cancel action does not create request file",
              access(reqPath, F_OK) != 0 && errno == ENOENT);

        /* Trigger via performButtonActionForSpecifier: as well. */
        general.presentedViewController = nil;
        PSSpecifier *rebootSpec = [specsReloaded objectAtIndex:4];
        BOOL handledBtn = [general performButtonActionForSpecifier:rebootSpec];
        UIAlertController *alert2 = (UIAlertController *)general.presentedViewController;
        check("performButtonActionForSpecifier: presents confirm alert and returns YES",
              handledBtn &&
                  general.origPerformButtonCount == 1 &&
                  general.presentCount == 2 &&
                  alert2 != nil &&
                  [alert2.actions count] == 2);

        /* Direct buttonAction selector is registered strictly on PSGGeneralController
         * and handles direct target-action dispatch without NSInvalidArgumentException. */
        check("rebootSpec buttonAction is implemented strictly on PSGGeneralController",
              rebootSpec.buttonAction == sel_registerName("l8_rebootRowAction:") &&
                  [general respondsToSelector:rebootSpec.buttonAction] &&
                  ![other respondsToSelector:rebootSpec.buttonAction]);

        general.presentedViewController = nil;
        ((void (*)(id, SEL, id))objc_msgSend)(
            general, rebootSpec.buttonAction, [specsReloaded objectAtIndex:1]);
        check("buttonAction ignores non-reboot specifier",
              general.presentedViewController == nil && general.presentCount == 2);

        l8_set_test_progname("Safari");
        ((void (*)(id, SEL, id))objc_msgSend)(general, rebootSpec.buttonAction, rebootSpec);
        check("buttonAction is a no-op outside Preferences process",
              general.presentedViewController == nil && general.presentCount == 2);
        l8_set_test_progname("Preferences");

        ((void (*)(id, SEL, id))objc_msgSend)(general, rebootSpec.buttonAction, rebootSpec);
        UIAlertController *alert3 = (UIAlertController *)general.presentedViewController;
        check("direct buttonAction dispatch presents confirm alert",
              general.presentCount == 3 &&
                  alert3 != nil &&
                  [alert3.actions count] == 2);

        /* 7. Jetsam selection publishes exact request and failure leaves the row unchanged. */
        general.presentedViewController = nil;
        [general tableView:tv didSelectRowAtIndexPath:jetsamIP];
        jetsamAlert = (UIAlertController *)general.presentedViewController;
        UIAlertAction *threeX = [jetsamAlert.actions objectAtIndex:2];
        threeX.handler(threeX);
        char jetsamBuf[8] = {0};
        struct stat jetsamSt;
        int jetsamFD = open(jetsamReqPath, O_RDONLY | O_NOFOLLOW);
        ssize_t jetsamRead = jetsamFD >= 0 ? read(jetsamFD, jetsamBuf, sizeof(jetsamBuf)) : -1;
        if (jetsamFD >= 0) close(jetsamFD);
        PSSpecifier *jetsamReloaded = [specsReloaded objectAtIndex:3];
        check("selecting 3x writes mode 0600 exact request and updates row title",
              lstat(jetsamReqPath, &jetsamSt) == 0 && (jetsamSt.st_mode & 07777) == 0600 &&
                  jetsamRead == 2 && memcmp(jetsamBuf, "3\n", 2) == 0 &&
                  [jetsamReloaded.name isEqualToString:@"Jetsam Multiplier (3x)"] &&
                  general.reloadSpecifierCount == 1);
        unlink(jetsamReqPath);
        setenv("LITER8_REBOOTUI_JETSAM_REQUEST_PATH", "/nonexistent-liter8-jetsam/request", 1);
        general.presentedViewController = nil;
        [general tableView:tv didSelectRowAtIndexPath:jetsamIP];
        jetsamAlert = (UIAlertController *)general.presentedViewController;
        UIAlertAction *fourX = [jetsamAlert.actions objectAtIndex:3];
        general.presentedViewController = nil; /* UIKit dismisses an action alert before invoking its handler. */
        fourX.handler(fourX);
        check("unwritable jetsam request shows error and leaves row title unchanged",
              general.presentCount == 6 &&
                  [((UIAlertController *)general.presentedViewController).title
                      isEqualToString:kL8JetsamErrorTitle] &&
                  [jetsamReloaded.name isEqualToString:@"Jetsam Multiplier (3x)"] &&
                  general.reloadSpecifierCount == 1);
        unsetenv("LITER8_REBOOTUI_JETSAM_REQUEST_PATH");

        /* 8. Confirm handler atomically creates reboot request with mode 0600, "1\n". */
        UIAlertAction *confirmAct = [alert2.actions objectAtIndex:1];
        confirmAct.handler(confirmAct);

        struct stat st;
        char readBuf[16] = {0};
        ssize_t nread = -1;
        int rfd = open(reqPath, O_RDONLY | O_NOFOLLOW);
        if (rfd >= 0) {
            nread = read(rfd, readBuf, sizeof(readBuf));
            close(rfd);
        }
        check("Confirm handler atomically writes mode 0600 \"1\\n\" with zero temp leftovers",
              lstat(reqPath, &st) == 0 &&
                  S_ISREG(st.st_mode) &&
                  (st.st_mode & 07777) == 0600 &&
                  st.st_nlink == 1 &&
                  nread == 2 &&
                  memcmp(readBuf, "1\n", 2) == 0 &&
                  count_entries_with_prefix(reqDir, ".liter8-reboot-request.") == 0);

        /* Error path: rename fails onto a directory -> temp file unlinked cleanly. */
        unlink(reqPath);
        mkdir(reqPath, 0755);
        confirmAct.handler(confirmAct);
        check("failed rename cleans up mkstemp temp file",
              count_entries_with_prefix(reqDir, ".liter8-reboot-request.") == 0);

        [tv release];
        [other release];
        [general release];

        rmdir(reqPath);
        unlink(reqPath);
        unlink(jetsamReqPath);
        unlink(jetsamCfgPath);
        l8_jetsam_test_reset();

        /* 11. A class that exists while a selector does not must not latch the
         * install off: the deferred install for a later image must complete it,
         * and missing selectors must emit explicit os_log_error diagnostics. */
        {
            Class sparse = objc_allocateClassPair([NSObject class],
                                                  "L8SparseGeneralController", 0);
            /* Stock IMPs, not the tweak's own: l8_swap_any treats an
             * already-swapped method as done and records no original. */
            class_addMethod(sparse, sel_registerName("tableView:didSelectRowAtIndexPath:"),
                            (IMP)l8_test_stock_select, "v@:@@");
            objc_registerClassPair(sparse);
            gL8TestGeneralClassName = "L8SparseGeneralController";
            atomic_store(&gL8HooksInstalled, false);
            gOrigSpecifiers = NULL;
            gOrigDidSelectRow = NULL;
            gOrigPerformButtonAction = NULL;
            l8_test_log_reset();
            l8_rebootui_install_if_ready();
            check("sparse controller installs partial hooks without latching and logs missing selectors",
                  !atomic_load(&gL8HooksInstalled) && gOrigDidSelectRow != NULL &&
                      gOrigSpecifiers == NULL &&
                      l8_test_logs_contain(@"[ERR] l8rebootui: PSGGeneralController specifiers missing; not hooked") &&
                      l8_test_logs_contain(@"[ERR] l8rebootui: PSGGeneralController performButtonActionForSpecifier: missing; not hooked"));
            l8_deferred_install(NULL);
            check("partial install stays unhooked without latching",
                  !atomic_load(&gL8HooksInstalled));
            class_addMethod(sparse, sel_registerName("specifiers"), (IMP)l8_test_stock_specifiers, "@@:");
            class_addMethod(sparse, sel_registerName("performButtonActionForSpecifier:"),
                            (IMP)l8_test_stock_button, "B@:@");
            l8_deferred_install(NULL);
            check("later image completes the set",
                  atomic_load(&gL8HooksInstalled) && gOrigSpecifiers != NULL &&
                      gOrigPerformButtonAction != NULL);
        }

        /* 12. iOS 27 SwiftUI SettingsExperience backend: fail-closed when seam
         * class or selectors are missing/mismatched (zero hooks installed). */
        {
            l8_set_test_progname("Preferences");
            gL8TestGeneralClassName = "L8IOS27GeneralController";

            /* 12a. Missing SwiftUI collection view class -> backend=none, zero hooks. */
            gL8TestSwiftUICollectionClassName = "L8NonexistentSwiftUICollectionView";
            atomic_store(&gL8HooksInstalled, false);
            gSwiftUICollectionClass = Nil;
            gOrigCVLayoutSubviews = NULL;
            gOrigCVDidMoveToWindow = NULL;
            l8_test_log_reset();
            l8_rebootui_install_if_ready();
            check("iOS 27 stub + missing SwiftUI CV class installs zero hooks and logs error",
                  !atomic_load(&gL8HooksInstalled) &&
                      gSwiftUICollectionClass == Nil &&
                      gOrigCVLayoutSubviews == NULL &&
                      gOrigCVDidMoveToWindow == NULL &&
                      l8_test_logs_contain(@"lacks legacy selectors") &&
                      l8_test_logs_contain(@"backend=none L8NonexistentSwiftUICollectionView class missing"));

            /* 12b. Missing didMoveToWindow -> all-or-nothing fail-closed (layoutSubviews untouched). */
            IMP stockMissingLayout = method_getImplementation(
                class_getInstanceMethod([L8MissingWindowCollectionView class],
                                        sel_registerName("layoutSubviews")));
            gL8TestSwiftUICollectionClassName = "L8MissingWindowCollectionView";
            l8_test_log_reset();
            l8_rebootui_install_if_ready();
            IMP afterMissingLayout = method_getImplementation(
                class_getInstanceMethod([L8MissingWindowCollectionView class],
                                        sel_registerName("layoutSubviews")));
            check("iOS 27 stub + missing didMoveToWindow fails closed all-or-nothing",
                  !atomic_load(&gL8HooksInstalled) &&
                      gOrigCVLayoutSubviews == NULL &&
                      gOrigCVDidMoveToWindow == NULL &&
                      afterMissingLayout == stockMissingLayout &&
                      l8_test_logs_contain(@"L8MissingWindowCollectionView didMoveToWindow missing; not hooked") &&
                      l8_test_logs_contain(@"backend=none L8MissingWindowCollectionView preflight failed"));

            /* 12c. Wrong signature on didMoveToWindow -> all-or-nothing fail-closed. */
            IMP stockBadLayout = method_getImplementation(
                class_getInstanceMethod([L8BadSigCollectionView class],
                                        sel_registerName("layoutSubviews")));
            gL8TestSwiftUICollectionClassName = "L8BadSigCollectionView";
            l8_test_log_reset();
            l8_rebootui_install_if_ready();
            IMP afterBadLayout = method_getImplementation(
                class_getInstanceMethod([L8BadSigCollectionView class],
                                        sel_registerName("layoutSubviews")));
            check("iOS 27 stub + mismatched SwiftUI selector signature fails closed all-or-nothing",
                  !atomic_load(&gL8HooksInstalled) &&
                      gOrigCVLayoutSubviews == NULL &&
                      gOrigCVDidMoveToWindow == NULL &&
                      afterBadLayout == stockBadLayout &&
                      l8_test_logs_contain(@"L8BadSigCollectionView didMoveToWindow encoding is @@:, expected v@:; not hooked") &&
                      l8_test_logs_contain(@"backend=none L8BadSigCollectionView preflight failed"));
        }

        /* 13. iOS 27 SwiftUI SettingsExperience backend: valid seam selected,
         * General-only card injection, layout/inset idempotency, and tap flows. */
        {
            setenv("L8_REBOOTUI_REQUEST_PATH", reqPath, 1);
            setenv("LITER8_REBOOTUI_JETSAM_REQUEST_PATH", jetsamReqPath, 1);
            setenv("LITER8_REBOOTUI_JETSAM_CONFIG_PATH", jetsamCfgPath, 1);
            unlink(reqPath);
            unlink(jetsamReqPath);
            unlink(jetsamCfgPath);
            l8_jetsam_test_reset();

            gL8TestGeneralClassName = "L8IOS27GeneralController";
            gL8TestSwiftUICollectionClassName = "L8MockSwiftUICollectionView";
            atomic_store(&gL8HooksInstalled, false);
            gSwiftUICollectionClass = Nil;
            gOrigCVLayoutSubviews = NULL;
            gOrigCVDidMoveToWindow = NULL;
            l8_test_log_reset();
            l8_rebootui_install_if_ready();
            check("iOS 27 stub selects swiftui-collectionview backend and latches hooks",
                  atomic_load(&gL8HooksInstalled) &&
                      gSwiftUICollectionClass == [L8MockSwiftUICollectionView class] &&
                      gOrigCVLayoutSubviews != NULL &&
                      gOrigCVDidMoveToWindow != NULL &&
                      l8_test_logs_contain(@"backend=swiftui-collectionview class=L8MockSwiftUICollectionView layout=1 window=1"));

            UIView *fakeWindow = [[UIView alloc] init];

            /* 13a. Non-General SwiftUI collection views must remain untouched. */
            UIViewController *sidebarVC = [[UIViewController alloc] init];
            sidebarVC.navigationItem.title = @"Settings";
            L8MockSwiftUICollectionView *sidebarCV = [[L8MockSwiftUICollectionView alloc] init];
            sidebarCV.window = fakeWindow;
            sidebarCV.nextResponder = sidebarVC;
            sidebarCV.bounds = (L8Rect){{0, 0}, {390, 844}};
            sidebarCV.contentSize = (L8Size){390, 1400};
            sidebarCV.numberOfSections = 12;
            sidebarCV.accessibilityIdentifier = kL8SidebarCollectionID;
            [sidebarCV layoutSubviews];

            UIViewController *searchVC = [[UIViewController alloc] init];
            searchVC.navigationItem.title = @"General"; /* even if title matched, search ID rejects */
            L8MockSwiftUICollectionView *searchCV = [[L8MockSwiftUICollectionView alloc] init];
            searchCV.window = fakeWindow;
            searchCV.nextResponder = searchVC;
            searchCV.bounds = (L8Rect){{0, 0}, {390, 844}};
            searchCV.contentSize = (L8Size){390, 900};
            searchCV.numberOfSections = 6;
            searchCV.accessibilityIdentifier = kL8SearchCollectionID;
            [searchCV layoutSubviews];

            UIViewController *displayVC = [[UIViewController alloc] init];
            displayVC.navigationItem.title = @"Display & Brightness";
            L8MockSwiftUICollectionView *displayCV = [[L8MockSwiftUICollectionView alloc] init];
            displayCV.window = fakeWindow;
            displayCV.nextResponder = displayVC;
            displayCV.bounds = (L8Rect){{0, 0}, {390, 844}};
            displayCV.contentSize = (L8Size){390, 900};
            displayCV.numberOfSections = 6;
            [displayCV layoutSubviews];

            UIViewController *wifiTitleVC = [[UIViewController alloc] init];
            wifiTitleVC.navigationItem.title = @"General";
            L8MockSwiftUICollectionView *wifiCV = [[L8MockSwiftUICollectionView alloc] init];
            wifiCV.window = fakeWindow;
            wifiCV.nextResponder = wifiTitleVC;
            wifiCV.bounds = (L8Rect){{0, 0}, {390, 844}};
            wifiCV.contentSize = (L8Size){390, 900};
            wifiCV.numberOfSections = 6;
            UICollectionViewCell *wifiCell = [[UICollectionViewCell alloc] init];
            wifiCell.accessibilityIdentifier = @"com.apple.settings.wifi";
            wifiCV.visibleCells = [NSArray arrayWithObject:wifiCell];
            [wifiCV layoutSubviews];

            UIViewController *sheetVC = [[UIViewController alloc] init];
            sheetVC.navigationItem.title = @"General";
            L8MockSwiftUICollectionView *sheetCV = [[L8MockSwiftUICollectionView alloc] init];
            sheetCV.window = fakeWindow;
            sheetCV.nextResponder = sheetVC;
            sheetCV.bounds = (L8Rect){{0, 0}, {390, 400}};
            sheetCV.contentSize = (L8Size){390, 300};
            sheetCV.numberOfSections = 2;
            [sheetCV layoutSubviews];

            check("non-General SwiftUI collection views (sidebar, search, other, wifi-id, small sheet) stay untouched",
                  [sidebarCV.subviews count] == 0 && sidebarCV.setContentInsetCount == 0 &&
                      sidebarCV.origLayoutCount == 1 &&
                      [searchCV.subviews count] == 0 && searchCV.setContentInsetCount == 0 &&
                      [displayCV.subviews count] == 0 && displayCV.setContentInsetCount == 0 &&
                      [wifiCV.subviews count] == 0 && wifiCV.setContentInsetCount == 0 &&
                      [sheetCV.subviews count] == 0 && sheetCV.setContentInsetCount == 0);

            /* 13b. General SwiftUI collection view attaches card cleanly and idempotently. */
            UINavigationController *navVC = [[UINavigationController alloc] init];
            UIViewController *generalVC = [[UIViewController alloc] init];
            generalVC.parentViewController = navVC;
            generalVC.navigationItem.title = @"General";
            L8MockSwiftUICollectionView *generalCV = [[L8MockSwiftUICollectionView alloc] init];
            generalCV.window = fakeWindow;
            generalCV.nextResponder = generalVC;
            generalCV.bounds = (L8Rect){{0, 0}, {390, 844}};
            generalCV.contentSize = (L8Size){390, 1200};
            generalCV.numberOfSections = 10;
            UICollectionViewCell *sampleCell = [[UICollectionViewCell alloc] init];
            sampleCell.frame = (L8Rect){{20, 100}, {350, 50}};
            sampleCell.layer.cornerRadius = 22.0;
            generalCV.visibleCells = [NSArray arrayWithObject:sampleCell];

            l8_test_log_reset();
            [generalCV didMoveToWindow];
            [generalCV layoutSubviews];
            for (int rep = 0; rep < 4; rep++) {
                [generalCV layoutSubviews];
            }

            UIView *card = [generalCV.subviews count] == 1 ? [generalCV.subviews objectAtIndex:0] : nil;
            UIButton *jetsamBtn = (card != nil && [card.subviews count] == 3)
                ? (UIButton *)[card.subviews objectAtIndex:0] : nil;
            UIButton *rebootBtn = (card != nil && [card.subviews count] == 3)
                ? (UIButton *)[card.subviews objectAtIndex:2] : nil;
            check("General SwiftUI CV attaches inset-grouped card matching cell metrics and logs",
                  card != nil &&
                      [card.accessibilityIdentifier isEqualToString:kL8RebootGroupID] &&
                      fabs(card.frame.origin.x - 20.0) < 0.5 &&
                      fabs(card.frame.origin.y - 1204.0) < 0.5 &&
                      fabs(card.frame.size.width - 350.0) < 0.5 &&
                      fabs(card.layer.cornerRadius - 22.0) < 0.5 &&
                      [card.layer.cornerCurve isEqualToString:@"continuous"] &&
                      jetsamBtn != nil &&
                      [jetsamBtn.accessibilityIdentifier isEqualToString:kL8JetsamRowID] &&
                      [jetsamBtn.normalTitle isEqualToString:@"Jetsam Multiplier (Off)"] &&
                      rebootBtn != nil &&
                      [rebootBtn.accessibilityIdentifier isEqualToString:kL8RebootRowID] &&
                      [rebootBtn.normalTitle isEqualToString:kL8RebootRowTitle] &&
                      generalCV.origWindowCount == 1 &&
                      generalCV.origLayoutCount == 5 &&
                      l8_test_logs_contain(@"attached Liter8 rows to GeneralSettings collectionView (sections=10 match=nav-title)"));

            double expectedInset = 4.0 + (50.0 * 2.0 + 0.5) + 24.0;
            check("repeat layoutSubviews passes do not compound contentInset.bottom",
                  fabs(generalCV.contentInset.bottom - expectedInset) < 0.5 &&
                      generalCV.setContentInsetCount == 1);

            /* Dynamic contentSize growth repositions card without re-compounding inset;
             * external contentInset reset to 0 is cleanly reconciled on next layout. */
            generalCV.contentSize = (L8Size){390, 1450};
            [generalCV layoutSubviews];
            BOOL movedCleanly = fabs(card.frame.origin.y - 1454.0) < 0.5 &&
                fabs(generalCV.contentInset.bottom - expectedInset) < 0.5 &&
                generalCV.setContentInsetCount == 1;
            generalCV.contentInset = (L8EdgeInsets){0, 0, 0, 0};
            [generalCV layoutSubviews];
            check("dynamic contentSize update and inset reset reconcile cleanly",
                  movedCleanly &&
                      fabs(generalCV.contentInset.bottom - expectedInset) < 0.5 &&
                      generalCV.setContentInsetCount == 3);

            /* 13c. General CV matched via com.apple.settings.general.* cell identifier. */
            UIViewController *altVC = [[UIViewController alloc] init];
            altVC.navigationItem.title = @"OtherTitle";
            L8MockSwiftUICollectionView *cellIdCV = [[L8MockSwiftUICollectionView alloc] init];
            cellIdCV.window = fakeWindow;
            cellIdCV.nextResponder = altVC;
            cellIdCV.bounds = (L8Rect){{0, 0}, {390, 844}};
            cellIdCV.contentSize = (L8Size){390, 1100};
            cellIdCV.numberOfSections = 8;
            UICollectionViewCell *genCell = [[UICollectionViewCell alloc] init];
            genCell.accessibilityIdentifier = @"com.apple.settings.general.shutDown";
            cellIdCV.visibleCells = [NSArray arrayWithObject:genCell];
            l8_test_log_reset();
            [cellIdCV layoutSubviews];
            check("General CV matched by com.apple.settings.general.* cell identifier",
                  [cellIdCV.subviews count] == 1 &&
                      l8_test_logs_contain(@"match=cell-id"));

            /* 13d. Cold-open window scan attaches card to an already-mounted General CV. */
            UIViewController *preVC = [[UIViewController alloc] init];
            preVC.navigationItem.title = @"General";
            UIView *preWin = [[UIView alloc] init];
            L8MockSwiftUICollectionView *preCV = [[L8MockSwiftUICollectionView alloc] init];
            preCV.window = preWin;
            preCV.nextResponder = preVC;
            preCV.bounds = (L8Rect){{0, 0}, {390, 844}};
            preCV.contentSize = (L8Size){390, 1000};
            preCV.numberOfSections = 8;
            [preWin addSubview:preCV];
            L8MockWindowScene *scene = [[L8MockWindowScene alloc] init];
            scene.windows = [NSArray arrayWithObject:preWin];
            UIApplication *mockApp = [[UIApplication alloc] init];
            mockApp.connectedScenes = [NSSet setWithObject:scene];
            gL8MockSharedApp = mockApp;
            l8_swiftui_scan_existing_windows(NULL);
            gL8MockSharedApp = nil;
            check("cold-open window scan attaches card to already-mounted General CV",
                  [preCV.subviews count] == 1 &&
                      fabs(preCV.contentInset.bottom - expectedInset) < 0.5);

            /* 13e. Tapping Jetsam row on SwiftUI card presents picker, writes 4\n, updates button. */
            [jetsamBtn simulateTap];
            UIAlertController *swJetsamAlert = (UIAlertController *)generalVC.presentedViewController;
            check("SwiftUI Jetsam row tap presents 6-action picker alert on owning VC",
                  swJetsamAlert != nil &&
                      [swJetsamAlert isKindOfClass:[UIAlertController class]] &&
                      generalVC.presentCount == 1 &&
                      [swJetsamAlert.actions count] == 6 &&
                      [[(UIAlertAction *)[swJetsamAlert.actions objectAtIndex:0] title]
                          isEqualToString:@"✓ Off (1x)"]);
            UIAlertAction *swFourX = [swJetsamAlert.actions objectAtIndex:3];
            generalVC.presentedViewController = nil;
            swFourX.handler(swFourX);
            char swJBuf[8] = {0};
            struct stat swJSt;
            int swJFD = open(jetsamReqPath, O_RDONLY | O_NOFOLLOW);
            ssize_t swJRead = swJFD >= 0 ? read(swJFD, swJBuf, sizeof(swJBuf)) : -1;
            if (swJFD >= 0) close(swJFD);
            check("SwiftUI Jetsam selection writes mode 0600 \"4\\n\" and updates button title",
                  lstat(jetsamReqPath, &swJSt) == 0 && (swJSt.st_mode & 07777) == 0600 &&
                      swJRead == 2 && memcmp(swJBuf, "4\n", 2) == 0 &&
                      [jetsamBtn.normalTitle isEqualToString:@"Jetsam Multiplier (4x)"]);
            unlink(jetsamReqPath);

            /* Unwritable Jetsam path shows error alert and keeps title at 4x. */
            setenv("LITER8_REBOOTUI_JETSAM_REQUEST_PATH", "/nonexistent-liter8-jetsam/request", 1);
            [jetsamBtn simulateTap];
            swJetsamAlert = (UIAlertController *)generalVC.presentedViewController;
            UIAlertAction *swFiveX = [swJetsamAlert.actions objectAtIndex:4];
            generalVC.presentedViewController = nil;
            swFiveX.handler(swFiveX);
            check("SwiftUI unwritable Jetsam request shows error alert and keeps 4x title",
                  generalVC.presentedViewController != nil &&
                      [((UIAlertController *)generalVC.presentedViewController).title
                          isEqualToString:kL8JetsamErrorTitle] &&
                      [jetsamBtn.normalTitle isEqualToString:@"Jetsam Multiplier (4x)"]);
            setenv("LITER8_REBOOTUI_JETSAM_REQUEST_PATH", jetsamReqPath, 1);

            /* 13f. Tapping Userspace Reboot row presents confirm alert and writes 1\n on confirm. */
            generalVC.presentedViewController = nil;
            [rebootBtn simulateTap];
            UIAlertController *swRebootAlert = (UIAlertController *)generalVC.presentedViewController;
            check("SwiftUI Reboot row tap presents confirm alert on owning VC",
                  swRebootAlert != nil &&
                      [swRebootAlert.title isEqualToString:kL8RebootRowTitle] &&
                      [swRebootAlert.message isEqualToString:kL8RebootAlertMessage] &&
                      [swRebootAlert.actions count] == 2);
            UIAlertAction *swConfirm = [swRebootAlert.actions objectAtIndex:1];
            swConfirm.handler(swConfirm);
            char swRBuf[8] = {0};
            struct stat swRSt;
            int swRFD = open(reqPath, O_RDONLY | O_NOFOLLOW);
            ssize_t swRRead = swRFD >= 0 ? read(swRFD, swRBuf, sizeof(swRBuf)) : -1;
            if (swRFD >= 0) close(swRFD);
            check("SwiftUI Reboot confirm atomically writes mode 0600 \"1\\n\" with zero temp leftovers",
                  lstat(reqPath, &swRSt) == 0 && (swRSt.st_mode & 07777) == 0600 &&
                      swRRead == 2 && memcmp(swRBuf, "1\n", 2) == 0 &&
                      count_entries_with_prefix(reqDir, ".liter8-reboot-request.") == 0);
            unlink(reqPath);

            /* 13g. Non-Preferences runtime guard blocks SwiftUI attachment and taps. */
            l8_set_test_progname("SpringBoard");
            generalVC.presentedViewController = nil;
            NSInteger prevPresent = generalVC.presentCount;
            [rebootBtn simulateTap];
            [jetsamBtn simulateTap];
            L8MockSwiftUICollectionView *blockedCV = [[L8MockSwiftUICollectionView alloc] init];
            blockedCV.window = fakeWindow;
            blockedCV.nextResponder = generalVC;
            blockedCV.bounds = (L8Rect){{0, 0}, {390, 844}};
            blockedCV.contentSize = (L8Size){390, 1200};
            blockedCV.numberOfSections = 10;
            [blockedCV layoutSubviews];
            check("non-Preferences runtime guard keeps SwiftUI backend inert",
                  generalVC.presentCount == prevPresent &&
                      generalVC.presentedViewController == nil &&
                      [blockedCV.subviews count] == 0 &&
                      blockedCV.origLayoutCount == 1);
            l8_set_test_progname("Preferences");

            [blockedCV release];
            [mockApp release];
            [scene release];
            [preCV release];
            [preWin release];
            [preVC release];
            [genCell release];
            [cellIdCV release];
            [altVC release];
            [sampleCell release];
            [generalCV release];
            [generalVC release];
            [navVC release];
            [sheetCV release];
            [sheetVC release];
            [wifiCell release];
            [wifiCV release];
            [wifiTitleVC release];
            [displayCV release];
            [displayVC release];
            [searchCV release];
            [searchVC release];
            [sidebarCV release];
            [sidebarVC release];
            [fakeWindow release];
        }

        unlink(reqPath);
        unlink(jetsamReqPath);
        unlink(jetsamCfgPath);
        chmod(roDir, 0755);
        rmdir(roDir);
        rmdir(reqDir);
        rmdir(tmpDir);
        unsetenv("L8_REBOOTUI_REQUEST_PATH");
        unsetenv("LITER8_REBOOTUI_JETSAM_REQUEST_PATH");
        unsetenv("LITER8_REBOOTUI_JETSAM_CONFIG_PATH");
        [gL8TestLogs release];
        gL8TestLogs = nil;

    l8_jetsam_test_reset();
    if (gTestFailures != 0) {
            printf("FAIL: %d l8rebootui host test(s) failed\n", gTestFailures);
            return 1;
        }
        printf("PASS: all l8rebootui host tests passed\n");
        return 0;
    }
}
#endif
