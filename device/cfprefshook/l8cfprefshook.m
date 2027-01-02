/*
 * l8cfprefshook.dylib - Marker-gated, PPL-safe-aware RootHide cfprefsd
 * preference-redirection hook.
 *
 * Scoped strictly to cfprefsd (l8cfprefshook.plist + runtime getprogname()
 * check) and strictly to RootHide mode (is_roothide == 1 via
 * l8_jbroot_from_dso(); refuses rootless /var/jb completely).
 *
 * Architecture & safety gates (all fail-closed BEFORE calling MSHookFunction):
 *   1. Process check: getprogname() == "cfprefsd".
 *   2. RootHide DSO discovery: l8_jbroot_from_dso() with is_roothide == 1.
 *   3. Dedicated root-owned marker: <jbroot>/.liter8-cfprefsd-hook (regular
 *      file, uid 0, non-group/other-writable). Checked BOTH before installing
 *      hooks (so unmarked devices never invoke MSHookFunction) AND per-call
 *      (so removing the marker over SSH reverts immediately to 100% stock
 *      pass-through without a DFU trip or restart).
 *   4. Kernel/PPL code-patching guard: checks uname().version for
 *      "PATCHED_ARM64_" and refuses MSHookFunction on "T8020" (A12 22H390 PPL
 *      without kernel-codesign-invalid) unless an explicit root-owned override
 *      marker <jbroot>/.liter8-cfprefsd-hook-allow-ppl is present.
 *   5. Fail-closed client tracking: requires BOTH __CFPrefsGetPathForTriplet
 *      AND -[CFPrefsDaemon handleMessage:fromPeer:replyHandler:] (supporting
 *      either standard ObjC method_setImplementation or iOS 17+ objc_direct
 *      symbol hooking) before enabling redirection so blacklisted apps can
 *      never be redirected into <jbroot>.
 *   6. Zero Foundation, UIKit, libellekit, libroothide, or jbserver link-time
 *      dependencies: resolves ElleKit's MSGetImageByName / MSFindSymbol /
 *      MSHookFunction dynamically via dlopen/dlsym and checks client blacklist
 *      status via proc_pidpath_audittoken + shared pure-C lhook_blacklist.h.
 */
#include <CoreFoundation/CoreFoundation.h>
#include <objc/message.h>
#include <objc/runtime.h>

#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <mach/message.h>
#include <os/log.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

#include "../common/l8_jbroot.h"
#include "../launchdhook/lhook_blacklist.h"

#define L8_CFPREFS_MARKER_REL       ".liter8-cfprefsd-hook"
#define L8_CFPREFS_ALLOW_PPL_REL    ".liter8-cfprefsd-hook-allow-ppl"
#define L8_CFPREFS_BUFFER_CAP       1024u

#ifndef L8_CFPREFS_EXPECTED_UID
#define L8_CFPREFS_EXPECTED_UID     ((uid_t)0)
#endif

#if __has_include(<xpc/xpc.h>)
#include <xpc/xpc.h>
#else
typedef void *xpc_object_t;
typedef void *xpc_connection_t;
typedef const struct _xpc_type_s *xpc_type_t;
extern xpc_type_t xpc_get_type(xpc_object_t object);
extern const struct _xpc_type_s _xpc_type_connection;
#endif

extern void xpc_connection_get_audit_token(xpc_connection_t connection, audit_token_t *token);
extern int proc_pidpath(int pid, void *buffer, uint32_t buffersize);
extern int proc_pidpath_audittoken(audit_token_t *audittoken, void *buffer, uint32_t buffersize);

typedef const void *MSImageRef;
typedef MSImageRef (*l8_ms_get_image_fn)(const char *file);
typedef void *(*l8_ms_find_symbol_fn)(MSImageRef image, const char *name);
typedef void (*l8_ms_hook_function_fn)(void *symbol, void *replace, void **result);

typedef Boolean (*l8_triplet_fn)(CFStringRef identifier,
                                 CFStringRef user,
                                 Boolean byHost,
                                 CFStringRef container,
                                 UInt8 *buffer);

typedef void *(*l8_handle_msg_direct_fn)(id self,
                                         xpc_object_t message,
                                         xpc_connection_t connection,
                                         void *replyHandler);

typedef void *(*l8_handle_msg_objc_fn)(id self,
                                       SEL _cmd,
                                       xpc_object_t message,
                                       xpc_connection_t connection,
                                       void *replyHandler);

typedef struct {
    int has_client;
    pid_t pid;
    audit_token_t token;
} l8_client_ctx_t;

static __thread l8_client_ctx_t g_client_ctx = {0, 0, {{0}}};

static l8_triplet_fn g_orig_triplet = NULL;
static l8_handle_msg_direct_fn g_orig_handle_msg_direct = NULL;
static l8_handle_msg_objc_fn g_orig_handle_msg_objc = NULL;

#ifndef LITER8_CFPREFSHOOK_TEST
static pthread_mutex_t g_jbroot_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_jbroot_ready = 0;
static int g_jbroot_is_roothide = 0;
static char g_jbroot_path[L8_JBROOT_SCRATCH_MAX];
static atomic_bool g_installed = ATOMIC_VAR_INIT(false);
#endif

#ifdef LITER8_CFPREFSHOOK_TEST
static const char *g_test_uname_version =
    "Darwin Kernel Version 27.0.0: PATCHED_ARM64_T8030";
static char g_test_jbroot[L8_JBROOT_SCRATCH_MAX];
static int g_test_is_roothide = 1;
static uid_t g_test_expected_uid = 0;
static char g_test_client_path[PATH_MAX];
static int g_test_use_client_path_override = 0;

static uid_t l8_cfprefs_expected_uid(void) {
    return g_test_expected_uid;
}

static int l8_cfprefs_get_uname_version(char *out, size_t out_size) {
    if (!out || out_size == 0 || !g_test_uname_version) return -1;
    int n = snprintf(out, out_size, "%s", g_test_uname_version);
    return (n < 0 || (size_t)n >= out_size) ? -1 : 0;
}

static int l8_cfprefs_get_jbroot(char *out, size_t out_size, int *out_is_roothide) {
    if (!out || out_size == 0 || g_test_jbroot[0] == '\0') return -1;
    int n = snprintf(out, out_size, "%s", g_test_jbroot);
    if (n < 0 || (size_t)n >= out_size) return -1;
    if (out_is_roothide) *out_is_roothide = g_test_is_roothide;
    return 0;
}

static int l8_cfprefs_resolve_client_path(const l8_client_ctx_t *ctx, char *out, size_t out_size) {
    if (!ctx || !ctx->has_client || !out || out_size == 0) return -1;
    if (g_test_use_client_path_override) {
        if (g_test_client_path[0] == '\0') return -1;
        int n = snprintf(out, out_size, "%s", g_test_client_path);
        return (n < 0 || (size_t)n >= out_size) ? -1 : 0;
    }
    if (ctx->pid <= 0) return -1;
    return proc_pidpath(ctx->pid, out, (uint32_t)out_size) > 0 ? 0 : -1;
}
#else
static os_log_t g_cfprefs_log_handle = NULL;
static pthread_once_t g_cfprefs_log_once = PTHREAD_ONCE_INIT;

static void l8_cfprefs_log_init(void) {
    g_cfprefs_log_handle = os_log_create("com.liter8.cfprefshook", "cfprefsd");
}

static os_log_t l8_cfprefs_log(void) {
    pthread_once(&g_cfprefs_log_once, l8_cfprefs_log_init);
    return g_cfprefs_log_handle;
}

static const char *l8_cfprefs_progname(void) {
    const char *p = getprogname();
    return p ? p : "";
}

static uid_t l8_cfprefs_expected_uid(void) {
    return L8_CFPREFS_EXPECTED_UID;
}

static int l8_cfprefs_get_uname_version(char *out, size_t out_size) {
    if (!out || out_size == 0) return -1;
    struct utsname u;
    if (uname(&u) != 0) return -1;
    int n = snprintf(out, out_size, "%s", u.version);
    return (n < 0 || (size_t)n >= out_size) ? -1 : 0;
}

static int l8_cfprefs_get_jbroot(char *out, size_t out_size, int *out_is_roothide) {
    if (!out || out_size == 0) return -1;
    pthread_mutex_lock(&g_jbroot_lock);
    if (!g_jbroot_ready) {
        int is_rh = 0;
        if (l8_jbroot_from_dso((const void *)&l8_cfprefs_get_jbroot,
                               g_jbroot_path, sizeof(g_jbroot_path), &is_rh) == 0) {
            g_jbroot_is_roothide = is_rh;
            g_jbroot_ready = 1;
        }
    }
    int ok = g_jbroot_ready;
    int is_rh = g_jbroot_is_roothide;
    int rc = -1;
    if (ok) {
        int n = snprintf(out, out_size, "%s", g_jbroot_path);
        if (n >= 0 && (size_t)n < out_size) {
            if (out_is_roothide) *out_is_roothide = is_rh;
            rc = 0;
        }
    }
    pthread_mutex_unlock(&g_jbroot_lock);
    return rc;
}

static int l8_cfprefs_resolve_client_path(const l8_client_ctx_t *ctx, char *out, size_t out_size) {
    if (!ctx || !ctx->has_client || !out || out_size == 0) return -1;
    audit_token_t tok = ctx->token;
    if (proc_pidpath_audittoken(&tok, out, (uint32_t)out_size) > 0) {
        return 0;
    }
    if (ctx->pid > 0 && proc_pidpath(ctx->pid, out, (uint32_t)out_size) > 0) {
        return 0;
    }
    return -1;
}
#endif

static int l8_cfprefs_check_root_marker(const char *jbroot, const char *rel_name) {
    if (!jbroot || !rel_name) return 0;
    char path[L8_JBROOT_SCRATCH_MAX];
    if (l8_jbroot_join(path, sizeof(path), jbroot, rel_name) != 0) {
        return 0;
    }
    struct stat st;
    if (lstat(path, &st) != 0) return 0;
    if (!S_ISREG(st.st_mode)) return 0;
    if (st.st_uid != l8_cfprefs_expected_uid()) return 0;
    if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0) return 0;
    return 1;
}

static int l8_cfprefs_marker_enabled(char *jbroot_out, size_t jbroot_out_size) {
    char jbroot[L8_JBROOT_SCRATCH_MAX];
    int is_rh = 0;
    if (l8_cfprefs_get_jbroot(jbroot, sizeof(jbroot), &is_rh) != 0) {
        return 0;
    }
    /* RootHide-only: refuse rootless /var/jb completely. */
    if (!is_rh) return 0;
    if (!l8_cfprefs_check_root_marker(jbroot, L8_CFPREFS_MARKER_REL)) {
        return 0;
    }
    if (jbroot_out && jbroot_out_size > 0) {
        int n = snprintf(jbroot_out, jbroot_out_size, "%s", jbroot);
        if (n < 0 || (size_t)n >= jbroot_out_size) return 0;
    }
    return 1;
}

/*
 * Check whether runtime C-function hooking (MSHookFunction) is allowed on this
 * kernel. Requires PATCHED_ARM64_ in uname().version, and refuses T8020 (A12
 * 22H390 PPL without kernel-codesign-invalid) unless the explicit root-owned
 * override marker <jbroot>/.liter8-cfprefsd-hook-allow-ppl is present.
 */
static int l8_cfprefs_kernel_allows_code_patching(const char *jbroot, const char **out_reason) {
    char ver[256];
    if (l8_cfprefs_get_uname_version(ver, sizeof(ver)) != 0) {
        if (out_reason) *out_reason = "uname failed";
        return 0;
    }
    if (strstr(ver, "PATCHED_ARM64_") == NULL) {
        if (out_reason) *out_reason = "non-patched kernel";
        return 0;
    }
    if (strstr(ver, "T8020") != NULL) {
        if (!l8_cfprefs_check_root_marker(jbroot, L8_CFPREFS_ALLOW_PPL_REL)) {
            if (out_reason) *out_reason = "T8020 PPL lacks kernel-codesign-invalid";
            return 0;
        }
    }
    if (out_reason) *out_reason = "ok";
    return 1;
}

static int l8_str_has_prefix(const char *s, const char *prefix) {
    size_t n = strlen(prefix);
    return strncmp(s, prefix, n) == 0;
}

static int l8_is_apple_internal_id(const char *ident, size_t ident_len) {
    static const char *const kInternal[] = {
        "com.apple.atrun",
        "com.apple.kdumpd",
        "com.apple.Terminal",
        NULL,
    };
    for (size_t i = 0; kInternal[i] != NULL; i++) {
        size_t n = strlen(kInternal[i]);
        if (ident_len == n && memcmp(ident, kInternal[i], n) == 0) {
            return 1;
        }
    }
    return 0;
}

static int l8_is_additional_system_plist(const char *plist_name) {
    /* Upstream Dopamine-roothide cfprefsd.x system plist allowlist. */
    static const char *const kSystemPlists[] = {
        ".GlobalPreferences.plist",
        ".GlobalPreferences_m.plist",
        "bluetoothaudiod.plist",
        "NetworkInterfaces.plist",
        "OSThermalStatus.plist",
        "preferences.plist",
        "osanalyticshelper.plist",
        "UserEventAgent.plist",
        "wifid.plist",
        "dprivacyd.plist",
        "silhouette.plist",
        "nfcd.plist",
        "kNPProgressTrackerDomain.plist",
        "siriknowledged.plist",
        "UITextInputContextIdentifiers.plist",
        "mobile_storage_proxy.plist",
        "splashboardd.plist",
        "mobile_installation_proxy.plist",
        "languageassetd.plist",
        "ptpcamerad.plist",
        "com.google.gmp.measurement.monitor.plist",
        "com.google.gmp.measurement.plist",
        "ReportSystemMemory.plist",
        "TokenBucketRateLimiter.plist",
        "PerfPowerServices.plist",
        NULL,
    };
    for (size_t i = 0; kSystemPlists[i] != NULL; i++) {
        if (strcmp(plist_name, kSystemPlists[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

/*
 * Pure-C, allocation-free check for whether `path` matches
 *   ^(/private)?/var/([A-Za-z0-9_]+)/Library/Preferences/<filename>
 * and represents a non-Apple, non-system preference plist that should be
 * redirected into <jbroot>/var/<user>/Library/Preferences/<filename>.
 *
 * When returning 1, `*out_var_rel` points to the "var/..." substring inside
 * `path` (never NULL).
 */
static int l8_cfprefs_path_needs_redirection(const char *path,
                                             const char *jbroot,
                                             const char **out_var_rel) {
    if (!path || path[0] == '\0') return 0;

    /* Never double-prefix paths already inside jbroot or any .jbroot-*. */
    if (jbroot && jbroot[0] != '\0') {
        size_t jlen = strlen(jbroot);
        if (strncmp(path, jbroot, jlen) == 0 && (path[jlen] == '/' || path[jlen] == '\0')) {
            return 0;
        }
    }
    if (strstr(path, "/.jbroot-") != NULL) {
        return 0;
    }

    const char *p = path;
    if (l8_str_has_prefix(p, "/private/var/")) {
        p += 9; /* points to "var/..." */
    } else if (l8_str_has_prefix(p, "/var/")) {
        p += 1; /* points to "var/..." */
    } else {
        return 0;
    }

    const char *var_rel = p; /* "var/<user>/Library/Preferences/<file>" */
    p += 4; /* past "var/" */

    /* Match username token ([A-Za-z0-9_]+, matching upstream \w+). */
    const char *user_start = p;
    while ((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
           (*p >= '0' && *p <= '9') || *p == '_') {
        p++;
    }
    if (p == user_start) return 0;

    static const char kMid[] = "/Library/Preferences/";
    if (!l8_str_has_prefix(p, kMid)) return 0;
    p += sizeof(kMid) - 1;

    /* Require a single filename component directly under Preferences/. */
    if (*p == '\0' || strchr(p, '/') != NULL) return 0;
    if (strcmp(p, ".") == 0 || strcmp(p, "..") == 0) return 0;

    const char *plist_name = p;
    size_t name_len = strlen(plist_name);
    size_t ident_len = name_len;
    if (name_len > 6 && strcmp(plist_name + name_len - 6, ".plist") == 0) {
        ident_len = name_len - 6;
    }

    if (l8_is_apple_internal_id(plist_name, ident_len)) {
        if (out_var_rel) *out_var_rel = var_rel;
        return 1;
    }

    /* Preserve stock Apple system & Liter8 com.apple.remotepairing domains. */
    if (l8_str_has_prefix(plist_name, "com.apple.") ||
        l8_str_has_prefix(plist_name, "group.com.apple.") ||
        l8_str_has_prefix(plist_name, "systemgroup.com.apple.")) {
        return 0;
    }

    if (l8_is_additional_system_plist(plist_name)) {
        return 0;
    }

    if (out_var_rel) *out_var_rel = var_rel;
    return 1;
}

static int l8_cfprefs_client_is_blacklisted(const char *jbroot) {
    if (!g_client_ctx.has_client) return 0;
    char proc_path[PATH_MAX];
    if (l8_cfprefs_resolve_client_path(&g_client_ctx, proc_path, sizeof(proc_path)) != 0) {
        return 0;
    }
    return lhook_is_blacklisted(proc_path, jbroot) ? 1 : 0;
}

/*
 * Core post-filter for __CFPrefsGetPathForTriplet. Mutates `buffer` in place
 * only when:
 *   - original call succeeded and buffer is non-NULL,
 *   - RootHide marker is valid right now,
 *   - path matches a redirectable non-Apple preference plist,
 *   - calling XPC client is NOT blacklisted, and
 *   - redirected path fits strictly within L8_CFPREFS_BUFFER_CAP (1024 bytes).
 */
static Boolean l8_cfprefs_filter_path(Boolean orig_ret, UInt8 *buffer) {
    if (!orig_ret || !buffer) {
        return orig_ret;
    }
    char jbroot[L8_JBROOT_SCRATCH_MAX];
    if (!l8_cfprefs_marker_enabled(jbroot, sizeof(jbroot))) {
        return orig_ret;
    }

    const char *orig_path = (const char *)buffer;
    const char *var_rel = NULL;
    if (!l8_cfprefs_path_needs_redirection(orig_path, jbroot, &var_rel)) {
        return orig_ret;
    }

    if (l8_cfprefs_client_is_blacklisted(jbroot)) {
        return orig_ret;
    }

    char redirected[L8_CFPREFS_BUFFER_CAP];
    if (l8_jbroot_join(redirected, sizeof(redirected), jbroot, var_rel) != 0) {
        return orig_ret;
    }
    size_t rlen = strlen(redirected);
    if (rlen == 0 || rlen >= L8_CFPREFS_BUFFER_CAP) {
        return orig_ret;
    }

    memcpy(buffer, redirected, rlen + 1);
    return orig_ret;
}

static Boolean l8_hook_CFPrefsGetPathForTriplet(CFStringRef identifier,
                                                CFStringRef user,
                                                Boolean byHost,
                                                CFStringRef container,
                                                UInt8 *buffer) {
    l8_triplet_fn orig = __atomic_load_n(&g_orig_triplet, __ATOMIC_ACQUIRE);
    if (!orig) return false;
    Boolean ret = orig(identifier, user, byHost, container, buffer);
    return l8_cfprefs_filter_path(ret, buffer);
}

static void l8_cfprefs_capture_connection(xpc_connection_t connection, l8_client_ctx_t *out) {
    memset(out, 0, sizeof(*out));
    if (!connection) return;
#ifdef LITER8_CFPREFSHOOK_TEST
    /* In host unit tests, `connection` carries a synthetic pointer to pid_t. */
    pid_t pid = *(const pid_t *)connection;
    if (pid > 0) {
        out->has_client = 1;
        out->pid = pid;
        out->token.val[5] = (unsigned int)pid;
    }
#else
    if (xpc_get_type(connection) != &_xpc_type_connection) return;
    audit_token_t tok;
    memset(&tok, 0, sizeof(tok));
    xpc_connection_get_audit_token(connection, &tok);
    pid_t pid = (pid_t)tok.val[5];
    if (pid > 0) {
        out->has_client = 1;
        out->pid = pid;
        out->token = tok;
    }
#endif
}

static void *l8_hook_handleMessage_direct(id self,
                                          xpc_object_t message,
                                          xpc_connection_t connection,
                                          void *replyHandler) {
    l8_handle_msg_direct_fn orig = __atomic_load_n(&g_orig_handle_msg_direct, __ATOMIC_ACQUIRE);
    if (!orig) return NULL;
    l8_client_ctx_t saved = g_client_ctx;
    l8_cfprefs_capture_connection(connection, &g_client_ctx);
    void *res = orig(self, message, connection, replyHandler);
    g_client_ctx = saved;
    return res;
}

static void *l8_hook_handleMessage_objc(id self,
                                        SEL _cmd,
                                        xpc_object_t message,
                                        xpc_connection_t connection,
                                        void *replyHandler) {
    l8_handle_msg_objc_fn orig = __atomic_load_n(&g_orig_handle_msg_objc, __ATOMIC_ACQUIRE);
    if (!orig) return NULL;
    l8_client_ctx_t saved = g_client_ctx;
    l8_cfprefs_capture_connection(connection, &g_client_ctx);
    void *res = orig(self, _cmd, message, connection, replyHandler);
    g_client_ctx = saved;
    return res;
}

#ifndef LITER8_CFPREFSHOOK_TEST
static int l8_cfprefs_resolve_substrate(const char *jbroot,
                                        l8_ms_get_image_fn *out_get_image,
                                        l8_ms_find_symbol_fn *out_find_sym,
                                        l8_ms_hook_function_fn *out_hook_fn) {
    l8_ms_get_image_fn gi = (l8_ms_get_image_fn)dlsym(RTLD_DEFAULT, "MSGetImageByName");
    l8_ms_find_symbol_fn fs = (l8_ms_find_symbol_fn)dlsym(RTLD_DEFAULT, "MSFindSymbol");
    l8_ms_hook_function_fn hf = (l8_ms_hook_function_fn)dlsym(RTLD_DEFAULT, "MSHookFunction");

    if (!gi || !fs || !hf) {
        char ek_path[L8_JBROOT_SCRATCH_MAX];
        if (l8_jbroot_join(ek_path, sizeof(ek_path), jbroot, "usr/lib/libellekit.dylib") == 0) {
            void *h = dlopen(ek_path, RTLD_NOLOAD | RTLD_LAZY);
            if (!h) {
                h = dlopen(ek_path, RTLD_LAZY);
            }
            if (h) {
                if (!gi) gi = (l8_ms_get_image_fn)dlsym(h, "MSGetImageByName");
                if (!fs) fs = (l8_ms_find_symbol_fn)dlsym(h, "MSFindSymbol");
                if (!hf) hf = (l8_ms_hook_function_fn)dlsym(h, "MSHookFunction");
            }
        }
    }

    if (!gi || !fs || !hf) return -1;
    *out_get_image = gi;
    *out_find_sym = fs;
    *out_hook_fn = hf;
    return 0;
}

__attribute__((constructor))
static void l8_cfprefshook_init(void) {
    if (strcmp(l8_cfprefs_progname(), "cfprefsd") != 0) {
        return;
    }

    char jbroot[L8_JBROOT_SCRATCH_MAX];
    if (!l8_cfprefs_marker_enabled(jbroot, sizeof(jbroot))) {
        return;
    }

    const char *reason = NULL;
    if (!l8_cfprefs_kernel_allows_code_patching(jbroot, &reason)) {
        os_log_info(l8_cfprefs_log(),
                    "l8cfprefshook staying dormant (code-patch guard: %{public}s)",
                    reason ? reason : "unknown");
        return;
    }

    bool expected = false;
    if (!atomic_compare_exchange_strong(&g_installed, &expected, true)) {
        return;
    }

    l8_ms_get_image_fn fn_get_image = NULL;
    l8_ms_find_symbol_fn fn_find_sym = NULL;
    l8_ms_hook_function_fn fn_hook_fn = NULL;
    if (l8_cfprefs_resolve_substrate(jbroot, &fn_get_image, &fn_find_sym, &fn_hook_fn) != 0) {
        os_log_error(l8_cfprefs_log(), "l8cfprefshook: libellekit/MSHookFunction unavailable; staying dormant");
        atomic_store(&g_installed, false);
        return;
    }

    MSImageRef cf_img = fn_get_image("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation");
    if (!cf_img) {
        os_log_error(l8_cfprefs_log(), "l8cfprefshook: CoreFoundation image not found; staying dormant");
        atomic_store(&g_installed, false);
        return;
    }

    void *triplet_sym = fn_find_sym(cf_img, "__CFPrefsGetPathForTriplet");
    if (!triplet_sym) {
        os_log_error(l8_cfprefs_log(), "l8cfprefshook: __CFPrefsGetPathForTriplet missing; staying dormant");
        atomic_store(&g_installed, false);
        return;
    }

    /*
     * Fail-closed client tracking: hook -[CFPrefsDaemon handleMessage:fromPeer:replyHandler:]
     * FIRST (preferring pure-ObjC method_setImplementation if it is a normal
     * ObjC method, else iOS 17+ objc_direct MSHookFunction). If neither can be
     * installed, refuse to hook __CFPrefsGetPathForTriplet so blacklisted apps
     * are never redirected into <jbroot>.
     */
    int hooked_handle_msg = 0;
    Class daemon_cls = objc_getClass("CFPrefsDaemon");
    SEL hm_sel = sel_registerName("handleMessage:fromPeer:replyHandler:");
    Method hm_method = daemon_cls ? class_getInstanceMethod(daemon_cls, hm_sel) : NULL;
    if (hm_method && method_getNumberOfArguments(hm_method) == 5) {
        IMP orig_imp = method_getImplementation(hm_method);
        if (orig_imp) {
            __atomic_store_n(&g_orig_handle_msg_objc, (l8_handle_msg_objc_fn)orig_imp, __ATOMIC_RELEASE);
            method_setImplementation(hm_method, (IMP)l8_hook_handleMessage_objc);
            hooked_handle_msg = 1;
        }
    } else {
        void *hm_sym = fn_find_sym(cf_img, "-[CFPrefsDaemon handleMessage:fromPeer:replyHandler:]");
        if (hm_sym) {
            void *orig_ptr = NULL;
            fn_hook_fn(hm_sym, (void *)&l8_hook_handleMessage_direct, &orig_ptr);
            if (orig_ptr) {
                __atomic_store_n(&g_orig_handle_msg_direct, (l8_handle_msg_direct_fn)orig_ptr, __ATOMIC_RELEASE);
                hooked_handle_msg = 1;
            }
        }
    }

    if (!hooked_handle_msg) {
        os_log_error(l8_cfprefs_log(),
                     "l8cfprefshook: CFPrefsDaemon handleMessage: unavailable; refusing to redirect without client PID tracking");
        atomic_store(&g_installed, false);
        return;
    }

    void *orig_triplet = NULL;
    fn_hook_fn(triplet_sym, (void *)&l8_hook_CFPrefsGetPathForTriplet, &orig_triplet);
    if (!orig_triplet) {
        os_log_error(l8_cfprefs_log(), "l8cfprefshook: MSHookFunction(__CFPrefsGetPathForTriplet) returned NULL orig");
        return;
    }
    __atomic_store_n(&g_orig_triplet, (l8_triplet_fn)orig_triplet, __ATOMIC_RELEASE);
    os_log_info(l8_cfprefs_log(), "l8cfprefshook active in cfprefsd");
}
#else

/* ============================================================================
 * Host self-tests (compiled with -DLITER8_CFPREFSHOOK_TEST)
 * ============================================================================ */

static int g_test_fail = 0;

static void check(const char *label, int cond) {
    printf("  %-64s %s\n", label, cond ? "ok" : "FAIL");
    if (!cond) g_test_fail++;
}

static void write_file_str(const char *path, const char *content, mode_t mode) {
    FILE *fp = fopen(path, "wb");
    if (!fp) {
        fprintf(stderr, "fopen(%s) failed: %s\n", path, strerror(errno));
        exit(2);
    }
    if (content && content[0] != '\0') {
        fwrite(content, 1, strlen(content), fp);
    }
    fclose(fp);
    chmod(path, mode);
}

static void mkdir_p(const char *path) {
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            mkdir(tmp, 0755);
            *p = '/';
        }
    }
    mkdir(tmp, 0755);
}

static const char *g_mock_orig_path = NULL;
static Boolean g_mock_orig_ret = true;

static Boolean mock_orig_triplet(CFStringRef identifier,
                                 CFStringRef user,
                                 Boolean byHost,
                                 CFStringRef container,
                                 UInt8 *buffer) {
    (void)identifier;
    (void)user;
    (void)byHost;
    (void)container;
    if (!g_mock_orig_ret || !buffer || !g_mock_orig_path) return false;
    snprintf((char *)buffer, L8_CFPREFS_BUFFER_CAP, "%s", g_mock_orig_path);
    return true;
}

static pid_t g_seen_direct_pid = 0;
static pid_t g_seen_objc_pid = 0;

static void *mock_orig_handle_direct(id self,
                                     xpc_object_t message,
                                     xpc_connection_t connection,
                                     void *replyHandler) {
    (void)self;
    (void)message;
    (void)connection;
    (void)replyHandler;
    g_seen_direct_pid = g_client_ctx.has_client ? g_client_ctx.pid : -1;
    return (void *)0x1111;
}

static void *mock_orig_handle_objc(id self,
                                   SEL _cmd,
                                   xpc_object_t message,
                                   xpc_connection_t connection,
                                   void *replyHandler) {
    (void)self;
    (void)_cmd;
    (void)message;
    (void)connection;
    (void)replyHandler;
    g_seen_objc_pid = g_client_ctx.has_client ? g_client_ctx.pid : -1;
    return (void *)0x2222;
}

int main(void) {
    char root[] = "/tmp/l8cfprefs-test.XXXXXX";
    if (!mkdtemp(root)) {
        perror("mkdtemp");
        return 2;
    }

    g_test_expected_uid = geteuid();
    snprintf(g_test_jbroot, sizeof(g_test_jbroot), "%s/.jbroot-A1B2C3D4E5F60710", root);
    mkdir_p(g_test_jbroot);

    char etc_dir[PATH_MAX];
    snprintf(etc_dir, sizeof(etc_dir), "%s/etc", g_test_jbroot);
    mkdir_p(etc_dir);

    char rh_dir[PATH_MAX];
    snprintf(rh_dir, sizeof(rh_dir), "%s/var/mobile/Library/RootHide", g_test_jbroot);
    mkdir_p(rh_dir);

    char bl_file[PATH_MAX];
    snprintf(bl_file, sizeof(bl_file), "%s/etc/roothide.blacklist", g_test_jbroot);
    write_file_str(bl_file, "com.example.bank\n", 0644);

    char bank_app_dir[PATH_MAX];
    snprintf(bank_app_dir, sizeof(bank_app_dir),
             "%s/11111111-2222-3333-4444-555555555555/Bank.app", LHOOK_APPS_PREFIX);
    mkdir_p(bank_app_dir);
    char bank_plist[PATH_MAX];
    snprintf(bank_plist, sizeof(bank_plist), "%s/Info.plist", bank_app_dir);
    write_file_str(bank_plist,
                   "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                   "<plist version=\"1.0\"><dict>\n"
                   "<key>CFBundleIdentifier</key><string>com.example.bank</string>\n"
                   "</dict></plist>\n",
                   0644);
    char bank_bin[PATH_MAX];
    snprintf(bank_bin, sizeof(bank_bin), "%s/Bank", bank_app_dir);

    char norm_app_dir[PATH_MAX];
    snprintf(norm_app_dir, sizeof(norm_app_dir),
             "%s/AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE/Normal.app", LHOOK_APPS_PREFIX);
    mkdir_p(norm_app_dir);
    char norm_plist[PATH_MAX];
    snprintf(norm_plist, sizeof(norm_plist), "%s/Info.plist", norm_app_dir);
    write_file_str(norm_plist,
                   "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                   "<plist version=\"1.0\"><dict>\n"
                   "<key>CFBundleIdentifier</key><string>com.example.normal</string>\n"
                   "</dict></plist>\n",
                   0644);
    char norm_bin[PATH_MAX];
    snprintf(norm_bin, sizeof(norm_bin), "%s/Normal", norm_app_dir);

    char marker_path[PATH_MAX];
    snprintf(marker_path, sizeof(marker_path), "%s/%s", g_test_jbroot, L8_CFPREFS_MARKER_REL);
    char allow_ppl_path[PATH_MAX];
    snprintf(allow_ppl_path, sizeof(allow_ppl_path), "%s/%s", g_test_jbroot, L8_CFPREFS_ALLOW_PPL_REL);

    __atomic_store_n(&g_orig_triplet, mock_orig_triplet, __ATOMIC_RELEASE);

    /* 1. Marker gate tests */
    g_test_is_roothide = 1;
    check("marker absent -> dormant", !l8_cfprefs_marker_enabled(NULL, 0));

    write_file_str(marker_path, "", 0664);
    check("group-writable marker rejected", !l8_cfprefs_marker_enabled(NULL, 0));
    unlink(marker_path);

    char dummy_target[PATH_MAX];
    snprintf(dummy_target, sizeof(dummy_target), "%s/real_marker", root);
    write_file_str(dummy_target, "", 0644);
    if (symlink(dummy_target, marker_path) != 0) {
        perror("symlink");
        return 2;
    }
    check("symlink marker rejected", !l8_cfprefs_marker_enabled(NULL, 0));
    unlink(marker_path);

    write_file_str(marker_path, "", 0644);
    check("valid root-owned 0644 marker enabled in roothide", l8_cfprefs_marker_enabled(NULL, 0));

    /* 2. Rootless refusal */
    g_test_is_roothide = 0;
    check("rootless mode (is_roothide=0) strictly refused", !l8_cfprefs_marker_enabled(NULL, 0));
    g_test_is_roothide = 1;

    /* 3. Kernel / PPL code-patching safety guard */
    const char *reason = NULL;
    g_test_uname_version = "Darwin Kernel Version 27.0.0: RELEASE_ARM64_T8030";
    check("stock non-patched kernel refused",
          !l8_cfprefs_kernel_allows_code_patching(g_test_jbroot, &reason));

    g_test_uname_version = "Darwin Kernel Version 27.0.0: PATCHED_ARM64_T8030";
    check("patched A13 T8030 (TXM) allowed",
          l8_cfprefs_kernel_allows_code_patching(g_test_jbroot, &reason));

    g_test_uname_version = "Darwin Kernel Version 24.6.0: PATCHED_ARM64_T8020";
    check("patched A12 T8020 (PPL) refused by default",
          !l8_cfprefs_kernel_allows_code_patching(g_test_jbroot, &reason));

    write_file_str(allow_ppl_path, "", 0644);
    check("patched A12 T8020 allowed only with explicit root override marker",
          l8_cfprefs_kernel_allows_code_patching(g_test_jbroot, &reason));
    unlink(allow_ppl_path);
    g_test_uname_version = "Darwin Kernel Version 27.0.0: PATCHED_ARM64_T8030";

    /* 4. Path matching & allowlist tests */
    const char *rel = NULL;
    check("tweak plist under /var/mobile/Library/Preferences redirected",
          l8_cfprefs_path_needs_redirection(
              "/var/mobile/Library/Preferences/com.example.tweak.plist", g_test_jbroot, &rel) &&
          rel != NULL && strcmp(rel, "var/mobile/Library/Preferences/com.example.tweak.plist") == 0);

    check("tweak plist under /private/var/root/Library/Preferences redirected",
          l8_cfprefs_path_needs_redirection(
              "/private/var/root/Library/Preferences/org.coolstar.SileoStore.plist",
              g_test_jbroot, &rel) &&
          rel != NULL && strcmp(rel, "var/root/Library/Preferences/org.coolstar.SileoStore.plist") == 0);

    check("com.apple.springboard preserved (not redirected)",
          !l8_cfprefs_path_needs_redirection(
              "/var/mobile/Library/Preferences/com.apple.springboard.plist", g_test_jbroot, &rel));

    check("com.apple.remotepairing preserved (Liter8 remotexpcfix safe)",
          !l8_cfprefs_path_needs_redirection(
              "/private/var/root/Library/Preferences/com.apple.remotepairing.plist",
              g_test_jbroot, &rel));

    check("group.com.apple.* preserved",
          !l8_cfprefs_path_needs_redirection(
              "/var/mobile/Library/Preferences/group.com.apple.notes.plist", g_test_jbroot, &rel));

    check("systemgroup.com.apple.* preserved",
          !l8_cfprefs_path_needs_redirection(
              "/var/mobile/Library/Preferences/systemgroup.com.apple.configurationprofiles.plist",
              g_test_jbroot, &rel));

    check(".GlobalPreferences.plist preserved",
          !l8_cfprefs_path_needs_redirection(
              "/var/mobile/Library/Preferences/.GlobalPreferences.plist", g_test_jbroot, &rel));

    check("wifid.plist preserved",
          !l8_cfprefs_path_needs_redirection(
              "/var/mobile/Library/Preferences/wifid.plist", g_test_jbroot, &rel));

    check("com.apple.Terminal (apple-internal) IS redirected",
          l8_cfprefs_path_needs_redirection(
              "/var/mobile/Library/Preferences/com.apple.Terminal.plist", g_test_jbroot, &rel));

    check("nested subdir under Preferences rejected",
          !l8_cfprefs_path_needs_redirection(
              "/var/mobile/Library/Preferences/sub/com.example.tweak.plist", g_test_jbroot, &rel));

    check("App container preferences path untouched",
          !l8_cfprefs_path_needs_redirection(
              "/var/mobile/Containers/Data/Application/UUID/Library/Preferences/com.example.app.plist",
              g_test_jbroot, &rel));

    char already_jb[PATH_MAX];
    snprintf(already_jb, sizeof(already_jb),
             "%s/var/mobile/Library/Preferences/com.example.tweak.plist", g_test_jbroot);
    check("path already inside jbroot is not double-prefixed",
          !l8_cfprefs_path_needs_redirection(already_jb, g_test_jbroot, &rel));

    /* 5. End-to-end hook behavior: normal client, blacklisted client, marker kill-switch, overflow */
    UInt8 buf[L8_CFPREFS_BUFFER_CAP];
    g_test_use_client_path_override = 1;
    g_client_ctx.has_client = 1;
    g_client_ctx.pid = 4242;

    snprintf(g_test_client_path, sizeof(g_test_client_path), "%s", norm_bin);
    g_mock_orig_path = "/private/var/mobile/Library/Preferences/com.example.tweak.plist";
    g_mock_orig_ret = true;
    memset(buf, 0, sizeof(buf));
    Boolean r1 = l8_hook_CFPrefsGetPathForTriplet(NULL, NULL, false, NULL, buf);
    check("normal app tweak plist rewritten into <jbroot>/var/...",
          r1 && strcmp((char *)buf, already_jb) == 0);

    snprintf(g_test_client_path, sizeof(g_test_client_path), "%s", bank_bin);
    memset(buf, 0, sizeof(buf));
    Boolean r2 = l8_hook_CFPrefsGetPathForTriplet(NULL, NULL, false, NULL, buf);
    check("blacklisted app denied redirection (keeps stock path)",
          r2 && strcmp((char *)buf, g_mock_orig_path) == 0);

    /* Unlinking marker immediately reverts normal client to stock pass-through */
    unlink(marker_path);
    snprintf(g_test_client_path, sizeof(g_test_client_path), "%s", norm_bin);
    memset(buf, 0, sizeof(buf));
    Boolean r3 = l8_hook_CFPrefsGetPathForTriplet(NULL, NULL, false, NULL, buf);
    check("removing marker immediately reverts to stock pass-through",
          r3 && strcmp((char *)buf, g_mock_orig_path) == 0);
    write_file_str(marker_path, "", 0644);

    /* Rootless mode does not redirect even if marker exists */
    g_test_is_roothide = 0;
    memset(buf, 0, sizeof(buf));
    Boolean r4 = l8_hook_CFPrefsGetPathForTriplet(NULL, NULL, false, NULL, buf);
    check("rootless mode hook stays 100% pass-through",
          r4 && strcmp((char *)buf, g_mock_orig_path) == 0);
    g_test_is_roothide = 1;

    /* Buffer overflow guard: redirected path >= 1024 keeps stock path intact */
    char huge_orig[1024];
    memset(huge_orig, 'a', sizeof(huge_orig));
    memcpy(huge_orig, "/var/mobile/Library/Preferences/", 32);
    strcpy(huge_orig + 970, ".plist");
    g_mock_orig_path = huge_orig;
    memset(buf, 0, sizeof(buf));
    Boolean r5 = l8_hook_CFPrefsGetPathForTriplet(NULL, NULL, false, NULL, buf);
    check("overflowing redirected path falls back safely to stock path",
          r5 && strcmp((char *)buf, huge_orig) == 0);

    /* Original returning false stays false */
    g_mock_orig_ret = false;
    buf[0] = 'X';
    buf[1] = '\0';
    Boolean r6 = l8_hook_CFPrefsGetPathForTriplet(NULL, NULL, false, NULL, buf);
    check("orig returning false passes through untouched", !r6 && buf[0] == 'X');

    /* 6. Thread-local client PID save/restore on both direct and ObjC handleMessage hooks */
    __atomic_store_n(&g_orig_handle_msg_direct, mock_orig_handle_direct, __ATOMIC_RELEASE);
    __atomic_store_n(&g_orig_handle_msg_objc, mock_orig_handle_objc, __ATOMIC_RELEASE);
    memset(&g_client_ctx, 0, sizeof(g_client_ctx));
    pid_t fake_pid_a = 777;
    void *dret = l8_hook_handleMessage_direct(nil, NULL, (xpc_connection_t)&fake_pid_a, NULL);
    check("direct handleMessage captures client PID and restores thread ctx on exit",
          dret == (void *)0x1111 && g_seen_direct_pid == 777 && !g_client_ctx.has_client && g_client_ctx.pid == 0);

    pid_t fake_pid_b = 888;
    void *oret = l8_hook_handleMessage_objc(nil, NULL, NULL, (xpc_connection_t)&fake_pid_b, NULL);
    check("ObjC handleMessage captures client PID and restores thread ctx on exit",
          oret == (void *)0x2222 && g_seen_objc_pid == 888 && !g_client_ctx.has_client && g_client_ctx.pid == 0);

    printf("l8cfprefshook host tests: %s\n", g_test_fail == 0 ? "ALL PASSED" : "FAILED");
    return g_test_fail == 0 ? 0 : 1;
}
#endif
