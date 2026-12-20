/*
 * l8lsrebuild.dylib - preserve /var/jb/Applications .app bundles across
 * LaunchServices database rebuilds triggered by trollstorehelper / TrollStoreLite.
 *
 * `trollstorehelper refresh-all` (and TrollStore Lite's "Rebuild Icon Cache")
 * invokes -[LSApplicationWorkspace
 *   _LSPrivateRebuildApplicationDatabasesForSystemApps:internal:user:], which
 * wipes LaunchServices and drops rootless /var/jb/Applications .app entries,
 * then only re-registers MCM container apps under /var/containers/Bundle/Application.
 *
 * Scope and safety:
 *   - PPL/TXM-safe: uses only Objective-C method_setImplementation (never
 *     MSHookFunction) with exact argument count (5) and stripped type-encoding
 *     guards ("B@:BBB" or "c@:ccc").
 *   - Process-scoped strictly to "trollstorehelper" and "TrollStoreLite" (both
 *     in l8lsrebuild.plist and at runtime via getprogname()).
 *   - Dormant unless /private/var/jb/.liter8-lsrebuild exists as a root-owned
 *     regular file not writable by group or others (checked via lstat on every
 *     call, so removing the marker immediately restores stock pass-through).
 *   - Re-entrancy guarded so nested rebuilds never recurse.
 *   - Protects System /Applications .app bundle IDs so a /var/jb/Applications
 *     copy (such as an apt-installed Sileo.app) never shadows the System copy.
 *   - Synchronously runs `/var/jb/usr/bin/uicache -p <bundlePath>` via
 *     posix_spawn + waitpid (retrying on EINTR) for each remaining non-colliding
 *     /var/jb/Applications .app bundle.
 *
 * Install as an ElleKit tweak: l8lsrebuild.dylib and l8lsrebuild.plist in
 * /var/jb/usr/lib/TweakInject. Build: device/lsrebuildfix/build.sh.
 */

#import <Foundation/Foundation.h>
#import <mach-o/loader.h>
#import <objc/message.h>
#import <objc/runtime.h>

#include <dispatch/dispatch.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <os/log.h>
#include <pthread.h>
#include <spawn.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../common/l8_jbroot.h"

extern char **environ;

#ifndef LITER8_LSREBUILD_TEST
extern void objc_addLoadImageFunc(void (*func)(const struct mach_header *header));
#endif

#define L8_LSREBUILD_DEFAULT_MARKER "/private/var/jb/.liter8-lsrebuild"
#define L8_JB_APPS_DEFAULT_DIR      "/var/jb/Applications"
#define L8_UICACHE_DEFAULT_PATH     "/var/jb/usr/bin/uicache"

#ifndef L8_LSREBUILD_OWNER
#define L8_LSREBUILD_OWNER 0 /* root */
#endif

#ifndef L8_LSWORKSPACE_CLASS
#ifdef LITER8_LSREBUILD_TEST
#define L8_LSWORKSPACE_CLASS "L8TestLSApplicationWorkspace"
#else
#define L8_LSWORKSPACE_CLASS "LSApplicationWorkspace"
#endif
#endif

#ifndef L8_SYSTEM_APPS_DIR
#define L8_SYSTEM_APPS_DIR "/Applications"
#endif

#ifdef LITER8_LSREBUILD_TEST
#ifndef L8_LSREBUILD_MARKER
#define L8_LSREBUILD_MARKER L8_LSREBUILD_DEFAULT_MARKER
#endif
#ifndef L8_JB_APPS_DIR
#define L8_JB_APPS_DIR L8_JB_APPS_DEFAULT_DIR
#endif
#ifndef L8_UICACHE_PATH
#define L8_UICACHE_PATH L8_UICACHE_DEFAULT_PATH
#endif
static const char *g_test_progname = "trollstorehelper";
static const char *g_test_workspace_class = L8_LSWORKSPACE_CLASS;
#undef L8_LSWORKSPACE_CLASS
#define L8_LSWORKSPACE_CLASS g_test_workspace_class
/* Re-arm counter: the real function needs a loaded image to be observable. */
static int g_test_arm_count;
__attribute__((unused))
static void test_add_load_image_func(void (*func)(const struct mach_header *header)) {
    (void)func;
    g_test_arm_count++;
}
#define objc_addLoadImageFunc test_add_load_image_func
static char g_test_marker_path[PATH_MAX];
static char g_test_sys_apps_dir[PATH_MAX];
static char g_test_jb_apps_dir[PATH_MAX];
static char g_test_uicache_path[PATH_MAX];
static bool g_test_owner_override = false;
static uid_t g_test_owner_uid = 0;

static const char *l8_progname(void) {
    return g_test_progname;
}

static const char *l8_marker_path(void) {
    return g_test_marker_path[0] != '\0' ? g_test_marker_path : L8_LSREBUILD_MARKER;
}

static const char *l8_system_apps_dir(void) {
    return g_test_sys_apps_dir[0] != '\0' ? g_test_sys_apps_dir : L8_SYSTEM_APPS_DIR;
}

static const char *l8_jb_apps_dir(void) {
    return g_test_jb_apps_dir[0] != '\0' ? g_test_jb_apps_dir : L8_JB_APPS_DIR;
}

static const char *l8_uicache_path(void) {
    return g_test_uicache_path[0] != '\0' ? g_test_uicache_path : L8_UICACHE_PATH;
}

static uid_t l8_expected_owner(void) {
    return g_test_owner_override ? g_test_owner_uid : (uid_t)(L8_LSREBUILD_OWNER);
}
#else
static char g_marker_buf[L8_JBROOT_SCRATCH_MAX];
static char g_jb_apps_buf[L8_JBROOT_SCRATCH_MAX];
static char g_uicache_buf[L8_JBROOT_SCRATCH_MAX];

static void l8_resolve_runtime_paths(void) {
    static dispatch_once_t s_once;
    dispatch_once(&s_once, ^{
        char jbroot[L8_JBROOT_SCRATCH_MAX];
        int have_jb = (l8_jbroot_from_dso((const void *)&l8_resolve_runtime_paths,
                                          jbroot, sizeof(jbroot), NULL) == 0);
        if (!have_jb ||
            l8_jbroot_join(g_marker_buf, sizeof(g_marker_buf), jbroot, ".liter8-lsrebuild") != 0) {
            snprintf(g_marker_buf, sizeof(g_marker_buf), "%s", L8_LSREBUILD_DEFAULT_MARKER);
        }
        if (!have_jb ||
            l8_jbroot_join(g_jb_apps_buf, sizeof(g_jb_apps_buf), jbroot, "Applications") != 0) {
            snprintf(g_jb_apps_buf, sizeof(g_jb_apps_buf), "%s", L8_JB_APPS_DEFAULT_DIR);
        }
        if (!have_jb ||
            l8_jbroot_join(g_uicache_buf, sizeof(g_uicache_buf), jbroot, "usr/bin/uicache") != 0) {
            snprintf(g_uicache_buf, sizeof(g_uicache_buf), "%s", L8_UICACHE_DEFAULT_PATH);
        }
    });
}

static const char *l8_progname(void) {
    return getprogname();
}

static const char *l8_marker_path(void) {
#ifdef L8_LSREBUILD_MARKER
    return L8_LSREBUILD_MARKER;
#else
    l8_resolve_runtime_paths();
    return g_marker_buf;
#endif
}

static const char *l8_system_apps_dir(void) {
    return L8_SYSTEM_APPS_DIR;
}

static const char *l8_jb_apps_dir(void) {
#ifdef L8_JB_APPS_DIR
    return L8_JB_APPS_DIR;
#else
    l8_resolve_runtime_paths();
    return g_jb_apps_buf;
#endif
}

static const char *l8_uicache_path(void) {
#ifdef L8_UICACHE_PATH
    return L8_UICACHE_PATH;
#else
    l8_resolve_runtime_paths();
    return g_uicache_buf;
#endif
}

static uid_t l8_expected_owner(void) {
    return (uid_t)(L8_LSREBUILD_OWNER);
}
#endif

typedef BOOL (*RebuildIMP)(id, SEL, BOOL, BOOL, BOOL);

static pthread_mutex_t gSwizzleLock = PTHREAD_MUTEX_INITIALIZER;
static atomic_bool gHooked = ATOMIC_VAR_INIT(false);
static atomic_bool gAttempted = ATOMIC_VAR_INIT(false);
static atomic_bool gInRebuild = ATOMIC_VAR_INIT(false);
/* One outstanding objc_addLoadImageFunc registration at most: a registration
 * replays every already-loaded matching image, so re-registering on each
 * deferred install would multiply the pending blocks. Cleared by the callback
 * before it dispatches, so the next incomplete install re-arms once. */
static atomic_bool gImageCallbackArmed = ATOMIC_VAR_INIT(false);
static RebuildIMP gOriginalRebuild = NULL;

static BOOL is_target_process(void) {
    const char *prog = l8_progname();
    if (prog == NULL) return NO;
    return strcmp(prog, "trollstorehelper") == 0 ||
           strcmp(prog, "TrollStoreLite") == 0;
}

static BOOL marker_enabled(void) {
    struct stat st;
    const char *path = l8_marker_path();
    if (path == NULL || lstat(path, &st) != 0) return NO;
    if (!S_ISREG(st.st_mode)) return NO;
    if (st.st_uid != l8_expected_owner()) return NO;
    return (st.st_mode & (S_IWGRP | S_IWOTH)) == 0;
}

/* Strip frame-offset digits from an ObjC type encoding, failing closed if the
 * encoding is NULL, empty, or exceeds the destination buffer. */
static BOOL encoding_letters(const char *encoding, char *out, size_t size) {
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

static BOOL method_matches_rebuild(Method method, char *out_letters, size_t out_size) {
    if (method == NULL) return NO;
    if (method_getNumberOfArguments(method) != 5) return NO;
    char letters[64];
    if (!encoding_letters(method_getTypeEncoding(method), letters, sizeof(letters))) {
        return NO;
    }
    if (out_letters != NULL && out_size > 0) {
        strlcpy(out_letters, letters, out_size);
    }
    return strcmp(letters, "B@:BBB") == 0 || strcmp(letters, "c@:ccc") == 0;
}

static bool is_valid_app_entry_name(const char *name) {
    if (name == NULL || name[0] == '\0') return false;
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return false;
    if (strchr(name, '/') != NULL) return false;
    size_t len = strlen(name);
    return len > 4 && strcmp(name + len - 4, ".app") == 0;
}

static NSString *read_bundle_identifier(const char *bundle_path, bool allow_symlinks) {
    if (bundle_path == NULL || bundle_path[0] == '\0') return nil;
    char plist_path[PATH_MAX];
    int n = snprintf(plist_path, sizeof(plist_path), "%s/Info.plist", bundle_path);
    if (n <= 0 || (size_t)n >= sizeof(plist_path)) {
        return nil;
    }
    struct stat st;
    int rc = allow_symlinks ? stat(plist_path, &st) : lstat(plist_path, &st);
    if (rc != 0 || !S_ISREG(st.st_mode)) {
        return nil;
    }
    NSString *path = [NSString stringWithUTF8String:plist_path];
    if (path == nil) return nil;
    NSData *data = [NSData dataWithContentsOfFile:path options:0 error:nil];
    if (data == nil) return nil;
    id obj = [NSPropertyListSerialization propertyListWithData:data
                                                         options:NSPropertyListImmutable
                                                          format:NULL
                                                           error:nil];
    if (![obj isKindOfClass:[NSDictionary class]]) return nil;
    id bid = [(NSDictionary *)obj objectForKey:@"CFBundleIdentifier"];
    if (![bid isKindOfClass:[NSString class]]) return nil;
    NSString *bundle_id = (NSString *)bid;
    return [bundle_id length] > 0 ? bundle_id : nil;
}

static NSSet<NSString *> *collect_system_bundle_ids(const char *system_dir) {
    NSMutableSet<NSString *> *ids = [NSMutableSet set];
    if (system_dir == NULL || system_dir[0] == '\0') return ids;

    size_t dir_len = strlen(system_dir);
    while (dir_len > 1 && system_dir[dir_len - 1] == '/') dir_len--;

    DIR *dir = opendir(system_dir);
    if (dir == NULL) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8lsrebuild: cannot open system apps dir %{public}s: errno=%d; aborting re-registration",
                     system_dir, errno);
        return nil;
    }

    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        if (!is_valid_app_entry_name(ent->d_name)) continue;

        char bundle_path[PATH_MAX];
        int n = snprintf(bundle_path, sizeof(bundle_path), "%.*s/%s",
                         (int)dir_len, system_dir, ent->d_name);
        if (n <= 0 || (size_t)n >= sizeof(bundle_path)) continue;

        struct stat st;
        if (stat(bundle_path, &st) != 0 || !S_ISDIR(st.st_mode)) continue;

        NSString *bundle_id = read_bundle_identifier(bundle_path, true);
        if (bundle_id != nil) {
            [ids addObject:bundle_id];
        }
    }
    closedir(dir);
    return ids;
}

static NSArray<NSString *> *collect_jb_app_paths(const char *jb_dir,
                                                 NSSet<NSString *> *system_ids) {
    NSMutableArray<NSString *> *paths = [NSMutableArray array];
    if (jb_dir == NULL || jb_dir[0] == '\0') return paths;

    char real_jb_dir[PATH_MAX];
    if (realpath(jb_dir, real_jb_dir) == NULL) {
        if (errno != ENOENT) {
            os_log_info(OS_LOG_DEFAULT,
                        "l8lsrebuild: realpath(%{public}s) failed: errno=%d",
                        jb_dir, errno);
        }
        return paths;
    }
    struct stat dir_st;
    if (stat(real_jb_dir, &dir_st) != 0 || !S_ISDIR(dir_st.st_mode)) {
        return paths;
    }
    size_t real_jb_len = strlen(real_jb_dir);

    size_t dir_len = strlen(jb_dir);
    while (dir_len > 1 && jb_dir[dir_len - 1] == '/') dir_len--;

    DIR *dir = opendir(jb_dir);
    if (dir == NULL) {
        os_log_info(OS_LOG_DEFAULT,
                    "l8lsrebuild: cannot open jb apps dir %{public}s: errno=%d",
                    jb_dir, errno);
        return paths;
    }

    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        if (!is_valid_app_entry_name(ent->d_name)) continue;

        char bundle_path[PATH_MAX];
        int n = snprintf(bundle_path, sizeof(bundle_path), "%.*s/%s",
                         (int)dir_len, jb_dir, ent->d_name);
        if (n <= 0 || (size_t)n >= sizeof(bundle_path)) continue;

        struct stat st;
        if (lstat(bundle_path, &st) != 0) continue;
        if (!S_ISDIR(st.st_mode)) {
            os_log_info(OS_LOG_DEFAULT,
                        "l8lsrebuild: skipping non-directory/symlink %{public}s",
                        bundle_path);
            continue;
        }

        char real_bundle[PATH_MAX];
        if (realpath(bundle_path, real_bundle) == NULL) continue;
        if (strncmp(real_bundle, real_jb_dir, real_jb_len) != 0 ||
            (real_jb_len > 1 && real_bundle[real_jb_len] != '/')) {
            os_log_error(OS_LOG_DEFAULT,
                         "l8lsrebuild: skipping out-of-tree bundle %{public}s -> %{public}s",
                         bundle_path, real_bundle);
            continue;
        }

        NSString *bundle_id = read_bundle_identifier(bundle_path, false);
        if (bundle_id == nil) {
            os_log_info(OS_LOG_DEFAULT,
                        "l8lsrebuild: skipping %{public}s (missing Info.plist or CFBundleIdentifier)",
                        bundle_path);
            continue;
        }

        if ([system_ids containsObject:bundle_id]) {
            os_log_info(OS_LOG_DEFAULT,
                        "l8lsrebuild: skipping %{public}s (bundle id %{public}@ protected by System app)",
                        bundle_path, bundle_id);
            continue;
        }

        NSString *ns_path = [NSString stringWithUTF8String:bundle_path];
        if (ns_path != nil) {
            [paths addObject:ns_path];
        }
    }
    closedir(dir);

    [paths sortUsingSelector:@selector(compare:)];
    return paths;
}

static int run_uicache_for_bundle(const char *uicache_path, const char *bundle_path) {
    char *const argv[] = {
        (char *)uicache_path,
        "-p",
        (char *)bundle_path,
        NULL
    };
    char *empty_env[] = { NULL };
    char *const *spawn_env = environ != NULL ? environ : empty_env;

    pid_t pid = 0;
    int err = posix_spawn(&pid, uicache_path, NULL, NULL, argv, spawn_env);
    if (err != 0) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8lsrebuild: posix_spawn(%{public}s -p %{public}s) failed: %d",
                     uicache_path, bundle_path, err);
        return err;
    }

    int status = 0;
    pid_t waited;
    do {
        waited = waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);

    if (waited < 0) {
        int werr = errno;
        os_log_error(OS_LOG_DEFAULT,
                     "l8lsrebuild: waitpid(%d) failed: %d",
                     pid, werr);
        return werr;
    }

    if (WIFEXITED(status)) {
        int code = WEXITSTATUS(status);
        if (code != 0) {
            os_log_error(OS_LOG_DEFAULT,
                         "l8lsrebuild: uicache -p %{public}s exited %d",
                         bundle_path, code);
        } else {
            os_log_info(OS_LOG_DEFAULT,
                        "l8lsrebuild: registered %{public}s via uicache -p",
                        bundle_path);
        }
        return code;
    }

    if (WIFSIGNALED(status)) {
        int sig = WTERMSIG(status);
        os_log_error(OS_LOG_DEFAULT,
                     "l8lsrebuild: uicache -p %{public}s killed by signal %d",
                     bundle_path, sig);
        return 128 + sig;
    }

    return -1;
}

static void reregister_jb_apps(void) {
    const char *uicache = l8_uicache_path();
    if (uicache == NULL || access(uicache, X_OK) != 0) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8lsrebuild: uicache unavailable or not executable at %{public}s (errno=%d)",
                     uicache ? uicache : "(null)", errno);
        return;
    }

    NSSet<NSString *> *system_ids = collect_system_bundle_ids(l8_system_apps_dir());
    if (system_ids == nil) {
        return;
    }
    NSArray<NSString *> *jb_apps = collect_jb_app_paths(l8_jb_apps_dir(), system_ids);
    for (NSString *bundle_path in jb_apps) {
        const char *path_cstr = [bundle_path fileSystemRepresentation];
        if (path_cstr != NULL && path_cstr[0] != '\0') {
            (void)run_uicache_for_bundle(uicache, path_cstr);
        }
    }
}

static BOOL l8_rebuild(id self, SEL sel, BOOL systemApps, BOOL internal, BOOL user) {
    RebuildIMP orig = (RebuildIMP)__atomic_load_n((void *const *)&gOriginalRebuild,
                                                   __ATOMIC_ACQUIRE);
    if (orig == NULL) return NO;

    if (!is_target_process() || !marker_enabled()) {
        return orig(self, sel, systemApps, internal, user);
    }

    bool expected = false;
    if (!atomic_compare_exchange_strong(&gInRebuild, &expected, true)) {
        os_log_info(OS_LOG_DEFAULT,
                    "l8lsrebuild: suppressing nested rebuild hook (pid %d)",
                    getpid());
        return orig(self, sel, systemApps, internal, user);
    }

    BOOL ok = NO;
    @try {
        ok = orig(self, sel, systemApps, internal, user);
        @autoreleasepool {
            reregister_jb_apps();
        }
    } @finally {
        atomic_store(&gInRebuild, false);
    }
    return ok;
}

static BOOL install_if_ready(void) {
    if (!is_target_process()) return NO;
    if (atomic_load(&gHooked)) return YES;
    if (atomic_load(&gAttempted)) return NO;

    Class cls = objc_lookUpClass(L8_LSWORKSPACE_CLASS);
    if (cls == Nil) return NO;

    bool expected = false;
    if (!atomic_compare_exchange_strong(&gAttempted, &expected, true)) {
        return atomic_load(&gHooked) ? YES : NO;
    }

    SEL sel = sel_registerName(
        "_LSPrivateRebuildApplicationDatabasesForSystemApps:internal:user:");
    Method method = class_getInstanceMethod(cls, sel);
    if (method == NULL || method_getNumberOfArguments(method) != 5) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8lsrebuild: rebuild selector missing or wrong arity (pid %d)",
                     getpid());
        return NO;
    }

    char letters[64] = {0};
    if (!method_matches_rebuild(method, letters, sizeof(letters))) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8lsrebuild: unexpected encoding %{public}s (expected B@:BBB or c@:ccc); "
                     "not hooked (pid %d)",
                     letters[0] ? letters : "(null)", getpid());
        return NO;
    }

    pthread_mutex_lock(&gSwizzleLock);
    IMP current = method_getImplementation(method);
    if (current == (IMP)l8_rebuild) {
        atomic_store(&gHooked, true);
        pthread_mutex_unlock(&gSwizzleLock);
        return YES;
    }
    __atomic_store_n((void **)&gOriginalRebuild, (void *)current, __ATOMIC_RELEASE);
    IMP prev = method_setImplementation(method, (IMP)l8_rebuild);
    if (prev != NULL && prev != current && prev != (IMP)l8_rebuild) {
        __atomic_store_n((void **)&gOriginalRebuild, (void *)prev, __ATOMIC_RELEASE);
    }
    atomic_store(&gHooked, true);
    pthread_mutex_unlock(&gSwizzleLock);

    os_log_info(OS_LOG_DEFAULT,
                "l8lsrebuild: installed in %{public}s (pid %d, marker=%d)",
                l8_progname(), getpid(), marker_enabled() ? 1 : 0);
    return YES;
}

/* Re-arms only while nothing is hooked. gAttempted latches on the first try,
 * so arming on it would never fire again after a partial failure, and arming
 * from inside image_loaded would call into libobjc under its runtime lock. */
#ifndef LITER8_LSREBUILD_TEST
static void image_loaded(const struct mach_header *header);
#endif

static void rearm_if_unhooked(void) {
    if (atomic_load(&gHooked)) return;
    bool expected = false;
    if (!atomic_compare_exchange_strong(&gImageCallbackArmed, &expected, true)) return;
#ifdef LITER8_LSREBUILD_TEST
    /* The host build has no dyld to call back; the counter is the evidence. */
    objc_addLoadImageFunc(NULL);
#else
    objc_addLoadImageFunc(image_loaded);
#endif
}

static void deferred_install(void *context) {
    (void)context;
    @autoreleasepool {
        (void)install_if_ready();
        rearm_if_unhooked();
    }
}

#ifndef LITER8_LSREBUILD_TEST
/* Pure header parsing: the objc image-load callback holds the runtime lock,
 * so it must not call into objc (see l8persona / l8cdp). */
static bool is_library_image(const struct mach_header *header) {
    if (header == NULL || header->magic != MH_MAGIC_64) return false;
    const struct load_command *command =
        (const struct load_command *)((const char *)header + sizeof(struct mach_header_64));
    for (uint32_t i = 0; i < header->ncmds; i++) {
        if (command->cmdsize < sizeof(struct load_command)) return false;
        if (command->cmd == LC_ID_DYLIB &&
            command->cmdsize >= sizeof(struct dylib_command)) {
            const struct dylib_command *dylib = (const struct dylib_command *)command;
            uint32_t off = dylib->dylib.name.offset;
            if (off < command->cmdsize) {
                const char *name = (const char *)command + off;
                size_t rem = command->cmdsize - off;
                if (strnlen(name, rem) < rem) {
                    return strstr(name, "/CoreServices.framework/") != NULL ||
                           strstr(name, "/MobileCoreServices.framework/") != NULL;
                }
            }
            return false;
        }
        command = (const struct load_command *)((const char *)command + command->cmdsize);
    }
    return false;
}

static void image_loaded(const struct mach_header *header) {
    atomic_store(&gImageCallbackArmed, false);
    if (atomic_load(&gHooked) || !is_library_image(header)) return;
    dispatch_async_f(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0),
                     NULL, deferred_install);
}

__attribute__((constructor))
static void l8lsrebuild_init(void) {
    if (!is_target_process()) return;
    @autoreleasepool {
        (void)install_if_ready();
        rearm_if_unhooked();
    }
}
#else
/* Host self-test suite (LITER8_LSREBUILD_TEST). */

static int g_failures = 0;
static int g_orig_calls = 0;
static int g_orig_reenter_count = 0;
static BOOL g_orig_return_value = YES;
static BOOL g_orig_last_sys = NO;
static BOOL g_orig_last_int = NO;
static BOOL g_orig_last_user = NO;
static char g_test_log_path[PATH_MAX];

static void check(const char *name, bool cond) {
    printf("%-68s %s\n", name, cond ? "ok" : "FAIL");
    if (!cond) g_failures++;
}

static void append_test_log_line(const char *line) {
    if (g_test_log_path[0] == '\0') return;
    FILE *fp = fopen(g_test_log_path, "a");
    if (fp == NULL) return;
    fprintf(fp, "%s\n", line);
    fclose(fp);
}

static void clear_test_log(void) {
    if (g_test_log_path[0] != '\0') {
        unlink(g_test_log_path);
    }
}

static NSArray<NSString *> *read_test_log_lines(void) {
    NSString *path = [NSString stringWithUTF8String:g_test_log_path];
    NSString *contents = [NSString stringWithContentsOfFile:path
                                                   encoding:NSUTF8StringEncoding
                                                      error:nil];
    if (contents == nil || [contents length] == 0) {
        return @[];
    }
    NSMutableArray<NSString *> *lines = [NSMutableArray array];
    for (NSString *line in [contents componentsSeparatedByString:@"\n"]) {
        if ([line length] > 0) {
            [lines addObject:line];
        }
    }
    return lines;
}

static void create_marker(const char *path, mode_t mode) {
    unlink(path);
    rmdir(path);
    FILE *fp = fopen(path, "w");
    if (fp == NULL) {
        perror("fopen marker");
        exit(1);
    }
    fclose(fp);
    if (chmod(path, mode) != 0) {
        perror("chmod marker");
        exit(1);
    }
}

static void create_app_bundle(const char *parent_dir, const char *app_name,
                              NSString *bundle_id, bool binary_plist) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *bundle_dir = [NSString stringWithFormat:@"%s/%s", parent_dir, app_name];
    NSError *err = nil;
    if (![fm createDirectoryAtPath:bundle_dir
       withIntermediateDirectories:YES
                        attributes:nil
                             error:&err]) {
        fprintf(stderr, "failed to create bundle dir %s: %s\n",
                bundle_dir.UTF8String, err.localizedDescription.UTF8String);
        exit(1);
    }
    if (bundle_id == nil) {
        return;
    }
    NSDictionary *plist = @{@"CFBundleIdentifier": bundle_id};
    NSPropertyListFormat fmt = binary_plist ? NSPropertyListBinaryFormat_v1_0
                                            : NSPropertyListXMLFormat_v1_0;
    NSData *data = [NSPropertyListSerialization dataWithPropertyList:plist
                                                              format:fmt
                                                             options:0
                                                               error:&err];
    if (data == nil) {
        fprintf(stderr, "failed to serialize plist: %s\n",
                err.localizedDescription.UTF8String);
        exit(1);
    }
    NSString *plist_path = [bundle_dir stringByAppendingPathComponent:@"Info.plist"];
    if (![data writeToFile:plist_path atomically:YES]) {
        fprintf(stderr, "failed to write %s\n", plist_path.UTF8String);
        exit(1);
    }
}

@interface L8TestLSApplicationWorkspace : NSObject
- (BOOL)_LSPrivateRebuildApplicationDatabasesForSystemApps:(BOOL)systemApps
                                                 internal:(BOOL)internal
                                                     user:(BOOL)user;
@end

@implementation L8TestLSApplicationWorkspace
- (BOOL)_LSPrivateRebuildApplicationDatabasesForSystemApps:(BOOL)systemApps
                                                 internal:(BOOL)internal
                                                     user:(BOOL)user {
    g_orig_calls++;
    g_orig_last_sys = systemApps;
    g_orig_last_int = internal;
    g_orig_last_user = user;
    append_test_log_line("ORIG_CALLED");
    if (g_orig_reenter_count > 0) {
        g_orig_reenter_count--;
        [self _LSPrivateRebuildApplicationDatabasesForSystemApps:systemApps
                                                        internal:internal
                                                            user:user];
    }
    return g_orig_return_value;
}
@end

static BOOL dummy_bool_imp(id self, SEL _cmd, BOOL a, BOOL b, BOOL c) {
    (void)self; (void)_cmd; (void)a; (void)b; (void)c;
    return YES;
}

static signed char dummy_char_imp(id self, SEL _cmd, signed char a, signed char b, signed char c) {
    (void)self; (void)_cmd; (void)a; (void)b; (void)c;
    return 1;
}

static void dummy_void_imp(id self, SEL _cmd, BOOL a, BOOL b, BOOL c) {
    (void)self; (void)_cmd; (void)a; (void)b; (void)c;
}

int main(void) {
    @autoreleasepool {
        char own_sandbox[PATH_MAX] = {0};
        bool created_own_sandbox = false;

        if (strcmp(L8_LSREBUILD_MARKER, "/private/var/jb/.liter8-lsrebuild") == 0) {
            char tmpl[] = "/tmp/l8lsrebuild-selftest.XXXXXX";
            char *dir = mkdtemp(tmpl);
            if (dir == NULL) {
                perror("mkdtemp");
                return 1;
            }
            created_own_sandbox = true;
            strlcpy(own_sandbox, dir, sizeof(own_sandbox));
            snprintf(g_test_marker_path, sizeof(g_test_marker_path), "%s/marker", dir);
            snprintf(g_test_sys_apps_dir, sizeof(g_test_sys_apps_dir), "%s/Applications", dir);
            snprintf(g_test_jb_apps_dir, sizeof(g_test_jb_apps_dir), "%s/jb/Applications", dir);
            snprintf(g_test_uicache_path, sizeof(g_test_uicache_path), "%s/jb/usr/bin/uicache", dir);
            g_test_owner_override = true;
            g_test_owner_uid = getuid();
        }

        const char *marker_path = l8_marker_path();
        const char *sys_dir = l8_system_apps_dir();
        const char *jb_dir = l8_jb_apps_dir();
        const char *uicache_path = l8_uicache_path();

        NSFileManager *fm = [NSFileManager defaultManager];
        NSString *uicache_dir = [[NSString stringWithUTF8String:uicache_path]
            stringByDeletingLastPathComponent];
        [fm createDirectoryAtPath:[NSString stringWithUTF8String:sys_dir]
      withIntermediateDirectories:YES attributes:nil error:nil];
        [fm createDirectoryAtPath:[NSString stringWithUTF8String:jb_dir]
      withIntermediateDirectories:YES attributes:nil error:nil];
        [fm createDirectoryAtPath:uicache_dir
      withIntermediateDirectories:YES attributes:nil error:nil];

        /* Log file lives alongside marker inside the sandbox. */
        NSString *sandbox_root = [[NSString stringWithUTF8String:marker_path]
            stringByDeletingLastPathComponent];
        snprintf(g_test_log_path, sizeof(g_test_log_path), "%s/uicache.log",
                 sandbox_root.fileSystemRepresentation);
        setenv("L8_TEST_UICACHE_LOG", g_test_log_path, 1);

        /* Fake uicache executable recording exact args in order. */
        NSString *uicache_script =
            @"#!/bin/sh\n"
             "if [ \"$#\" -ne 2 ]; then exit 99; fi\n"
             "printf 'UICACHE|%s|%s\\n' \"$1\" \"$2\" >> \"$L8_TEST_UICACHE_LOG\"\n";
        [uicache_script writeToFile:[NSString stringWithUTF8String:uicache_path]
                         atomically:YES
                           encoding:NSUTF8StringEncoding
                              error:nil];
        chmod(uicache_path, 0755);

        /* Populate System /Applications and /var/jb/Applications test bundles. */
        create_app_bundle(sys_dir, "Sileo.app", @"org.coolstar.SileoStore", true);
        create_app_bundle(sys_dir, "MobileSafari.app", @"com.apple.mobilesafari", false);

        create_app_bundle(jb_dir, "Sileo.app", @"org.coolstar.SileoStore", false);
        create_app_bundle(jb_dir, "TrollStoreLite.app", @"com.opa334.TrollStoreLite", false);
        create_app_bundle(jb_dir, "iGhostVT.app", @"com.ighostvt.app", true);
        create_app_bundle(jb_dir, "NoPlist.app", nil, false);
        create_app_bundle(jb_dir, "NotAnApp", @"com.example.ignored", false);

        /* External bundle outside jb_dir + symlink inside jb_dir must be skipped. */
        char ext_dir[PATH_MAX];
        snprintf(ext_dir, sizeof(ext_dir), "%s/external", sandbox_root.fileSystemRepresentation);
        create_app_bundle(ext_dir, "Outside.app", @"com.example.outside", false);
        char sym_bundle[PATH_MAX];
        char target_bundle[PATH_MAX];
        snprintf(sym_bundle, sizeof(sym_bundle), "%s/SymlinkApp.app", jb_dir);
        snprintf(target_bundle, sizeof(target_bundle), "%s/Outside.app", ext_dir);
        unlink(sym_bundle);
        symlink(target_bundle, sym_bundle);

        /* 1. Verify type-encoding guard accepts B@:BBB and c@:ccc, rejects others. */
        Class enc_cls = objc_allocateClassPair([NSObject class], "L8EncodingCheckClass", 0);
        SEL sel_b = sel_registerName("mB:b:c:");
        SEL sel_c = sel_registerName("mC:b:c:");
        SEL sel_v = sel_registerName("mV:b:c:");
        SEL sel_short = sel_registerName("mS:b:");
        class_addMethod(enc_cls, sel_b, (IMP)dummy_bool_imp, "B@:BBB");
        class_addMethod(enc_cls, sel_c, (IMP)dummy_char_imp, "c@:ccc");
        class_addMethod(enc_cls, sel_v, (IMP)dummy_void_imp, "v@:BBB");
        class_addMethod(enc_cls, sel_short, (IMP)dummy_bool_imp, "B@:BB");
        objc_registerClassPair(enc_cls);

        check("encoding guard accepts B@:BBB",
              method_matches_rebuild(class_getInstanceMethod(enc_cls, sel_b), NULL, 0));
        check("encoding guard accepts c@:ccc",
              method_matches_rebuild(class_getInstanceMethod(enc_cls, sel_c), NULL, 0));
        check("encoding guard rejects void return v@:BBB",
              !method_matches_rebuild(class_getInstanceMethod(enc_cls, sel_v), NULL, 0));
        check("encoding guard rejects wrong arity B@:BB",
              !method_matches_rebuild(class_getInstanceMethod(enc_cls, sel_short), NULL, 0));

        /* 2. Constructor process scoping & idempotent swizzle installation. */
        g_test_progname = "SpringBoard";
        check("non-target SpringBoard does not install hook", !install_if_ready());
        g_test_progname = "TrollStoreLite";
        check("TrollStoreLite recognized as target process", is_target_process());
        g_test_progname = "trollstorehelper";
        check("trollstorehelper installs hook",
              install_if_ready() && gOriginalRebuild != NULL && atomic_load(&gHooked));
        RebuildIMP first_orig = gOriginalRebuild;
        check("double install_if_ready is idempotent",
              install_if_ready() && gOriginalRebuild == first_orig);

        L8TestLSApplicationWorkspace *ws = [L8TestLSApplicationWorkspace new];
        unlink(marker_path);

        /* 3. Marker absent -> stock pass-through (zero uicache spawns). */
        clear_test_log();
        g_orig_calls = 0;
        g_orig_return_value = YES;
        BOOL res = [ws _LSPrivateRebuildApplicationDatabasesForSystemApps:YES
                                                                internal:YES
                                                                    user:YES];
        NSArray<NSString *> *log_lines = read_test_log_lines();
        check("marker absent: returns orig YES and zero uicache spawns",
              res == YES && g_orig_calls == 1 && log_lines.count == 1 &&
              [log_lines[0] isEqualToString:@"ORIG_CALLED"]);

        /* 4. Untrusted markers rejected -> stock pass-through. */
        char marker_target[PATH_MAX];
        snprintf(marker_target, sizeof(marker_target), "%s.target", marker_path);
        create_marker(marker_target, 0600);
        unlink(marker_path);
        symlink(marker_target, marker_path);
        clear_test_log();
        g_orig_calls = 0;
        res = [ws _LSPrivateRebuildApplicationDatabasesForSystemApps:YES internal:YES user:YES];
        log_lines = read_test_log_lines();
        check("symlink marker rejected by lstat (zero uicache spawns)",
              res == YES && g_orig_calls == 1 && log_lines.count == 1);
        unlink(marker_path);
        unlink(marker_target);

        create_marker(marker_path, 0620);
        clear_test_log();
        g_orig_calls = 0;
        [ws _LSPrivateRebuildApplicationDatabasesForSystemApps:YES internal:YES user:YES];
        check("group-writable marker (0620) rejected (zero spawns)",
              g_orig_calls == 1 && read_test_log_lines().count == 1);

        create_marker(marker_path, 0602);
        clear_test_log();
        g_orig_calls = 0;
        [ws _LSPrivateRebuildApplicationDatabasesForSystemApps:YES internal:YES user:YES];
        check("world-writable marker (0602) rejected (zero spawns)",
              g_orig_calls == 1 && read_test_log_lines().count == 1);

        create_marker(marker_path, 0666);
        clear_test_log();
        g_orig_calls = 0;
        [ws _LSPrivateRebuildApplicationDatabasesForSystemApps:YES internal:YES user:YES];
        check("world+group-writable marker (0666) rejected (zero spawns)",
              g_orig_calls == 1 && read_test_log_lines().count == 1);

        unlink(marker_path);
        mkdir(marker_path, 0700);
        clear_test_log();
        g_orig_calls = 0;
        [ws _LSPrivateRebuildApplicationDatabasesForSystemApps:YES internal:YES user:YES];
        check("directory marker rejected (zero spawns)",
              g_orig_calls == 1 && read_test_log_lines().count == 1);
        rmdir(marker_path);

        if (getuid() != 0) {
            create_marker(marker_path, 0644);
            bool saved_override = g_test_owner_override;
            uid_t saved_uid = g_test_owner_uid;
            g_test_owner_override = true;
            g_test_owner_uid = 0;
            clear_test_log();
            g_orig_calls = 0;
            [ws _LSPrivateRebuildApplicationDatabasesForSystemApps:YES internal:YES user:YES];
            check("non-owner marker rejected (zero spawns)",
                  g_orig_calls == 1 && read_test_log_lines().count == 1);
            g_test_owner_override = saved_override;
            g_test_owner_uid = saved_uid;
        }

        /* 5. Non-target process runtime pass-through even with valid marker. */
        create_marker(marker_path, 0644);
        g_test_progname = "Safari";
        clear_test_log();
        g_orig_calls = 0;
        [ws _LSPrivateRebuildApplicationDatabasesForSystemApps:YES internal:YES user:YES];
        check("non-target Safari runtime pass-through (zero spawns)",
              g_orig_calls == 1 && read_test_log_lines().count == 1);
        g_test_progname = "trollstorehelper";

        /* 6. Armed marker: orig runs first, System Sileo skipped, non-colliding
         * TrollStoreLite.app and iGhostVT.app registered via uicache -p. */
        clear_test_log();
        g_orig_calls = 0;
        g_orig_return_value = YES;
        res = [ws _LSPrivateRebuildApplicationDatabasesForSystemApps:YES
                                                            internal:NO
                                                                user:YES];
        log_lines = read_test_log_lines();
        NSString *expected_ts = [NSString stringWithFormat:@"UICACHE|-p|%s/TrollStoreLite.app", jb_dir];
        NSString *expected_ig = [NSString stringWithFormat:@"UICACHE|-p|%s/iGhostVT.app", jb_dir];
        check("armed: orig runs first, args forwarded, returns YES",
              res == YES && g_orig_calls == 1 &&
              g_orig_last_sys == YES && g_orig_last_int == NO && g_orig_last_user == YES &&
              log_lines.count == 3 && [log_lines[0] isEqualToString:@"ORIG_CALLED"]);
        check("armed: System Sileo collision skipped, TrollStoreLite & iGhostVT registered",
              log_lines.count == 3 &&
              [log_lines[1] isEqualToString:expected_ts] &&
              [log_lines[2] isEqualToString:expected_ig]);

        /* 7. Re-entrancy guard prevents recursive spawns when orig re-enters. */
        clear_test_log();
        g_orig_calls = 0;
        g_orig_reenter_count = 1;
        g_orig_return_value = NO;
        res = [ws _LSPrivateRebuildApplicationDatabasesForSystemApps:YES
                                                            internal:YES
                                                                user:YES];
        log_lines = read_test_log_lines();
        check("re-entrancy: orig runs twice, uicache runs once per app, returns orig NO",
              res == NO && g_orig_calls == 2 && log_lines.count == 4 &&
              [log_lines[0] isEqualToString:@"ORIG_CALLED"] &&
              [log_lines[1] isEqualToString:@"ORIG_CALLED"] &&
              [log_lines[2] isEqualToString:expected_ts] &&
              [log_lines[3] isEqualToString:expected_ig]);

        /* 8. TrollStoreLite process name also triggers uicache when armed. */
        g_test_progname = "TrollStoreLite";
        clear_test_log();
        g_orig_calls = 0;
        g_orig_return_value = YES;
        res = [ws _LSPrivateRebuildApplicationDatabasesForSystemApps:YES internal:YES user:YES];
        log_lines = read_test_log_lines();
        check("TrollStoreLite process armed registers non-colliding apps",
              res == YES && g_orig_calls == 1 && log_lines.count == 3);
        g_test_progname = "trollstorehelper";

        /* 9. Non-executable uicache degrades gracefully without spawns. */
        chmod(uicache_path, 0644);
        clear_test_log();
        g_orig_calls = 0;
        res = [ws _LSPrivateRebuildApplicationDatabasesForSystemApps:YES internal:YES user:YES];
        log_lines = read_test_log_lines();
        check("non-executable uicache produces zero spawns without failing orig",
              res == YES && g_orig_calls == 1 && log_lines.count == 1);
        chmod(uicache_path, 0755);

        /* 10. Deleting marker immediately restores stock pass-through. */
        unlink(marker_path);
        clear_test_log();
        g_orig_calls = 0;
        res = [ws _LSPrivateRebuildApplicationDatabasesForSystemApps:YES internal:YES user:YES];
        log_lines = read_test_log_lines();
        check("marker deleted: immediate revert to stock pass-through",
              res == YES && g_orig_calls == 1 && log_lines.count == 1);

        /* A first image that loads the class without the rebuild selector must
         * leave the callback armed for a later image, not latch it off.
         * L8LateWorkspace has no rebuild method at first. */
        {
            Class late = objc_allocateClassPair([NSObject class], "L8LateWorkspace", 0);
            objc_registerClassPair(late);
            const char *saved = g_test_workspace_class;
            g_test_workspace_class = "L8LateWorkspace";
            gHooked = false;
            gAttempted = false;
            gOriginalRebuild = NULL;
            g_test_arm_count = 0;
            check("late class without selector is not hooked",
                  !install_if_ready() && !atomic_load(&gHooked));
            deferred_install(NULL);
            check("failed install re-arms the image callback", g_test_arm_count == 1);
            class_addMethod(late,
                            sel_registerName("_LSPrivateRebuildApplicationDatabasesForSystemApps:internal:user:"),
                            (IMP)dummy_bool_imp, "B@:BBB");
            gAttempted = false;
            g_test_arm_count = 0;
            deferred_install(NULL);
            check("later image hooks and stops re-arming",
                  atomic_load(&gHooked) && gOriginalRebuild != NULL &&
                  g_test_arm_count == 0);
            g_test_workspace_class = saved;
        }

        [ws release];
        if (created_own_sandbox && own_sandbox[0] != '\0') {
            [fm removeItemAtPath:[NSString stringWithUTF8String:own_sandbox] error:nil];
        }
    }

    if (g_failures != 0) {
        printf("\nFAIL: %d l8lsrebuild host test(s) failed\n", g_failures);
        return 1;
    }
    printf("\nPASS: all l8lsrebuild host tests passed\n");
    return 0;
}
#endif
