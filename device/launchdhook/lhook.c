/* Liter8's launchd bootstrap and process-local tweak loader.
 * Only this System-volume image is inserted by dyld. Its constructor consumes
 * <jbroot> sandbox extensions (read, and map-executable) before
 * dlopening ElleKit.
 * PID 1 and xpcproxy propagate launch state but never load tweaks.
 */
#include <TargetConditionals.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <os/log.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/ucontext.h>
#include <unistd.h>

#include "../common/l8_jbroot.h"
#include "lhook_session.h"
/* The syscall half of the jetsam helper is device-only: host tests provide a
 * mock memorystatus_control() instead of linking libsystem_kernel. */
#define LHOOK_JETSAM_ENABLE_SYSCALL 1
#include "lhook_jetsam.h"
#include "lhook_blacklist.h"

#define DYLD_INTERPOSE(_replacement, _replacee)                                        \
    __attribute__((used)) static struct {                                              \
        const void *replacement;                                                       \
        const void *replacee;                                                          \
    } _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = {        \
        (const void *)(unsigned long)&_replacement,                                    \
        (const void *)(unsigned long)&_replacee                                        \
    };

/* On the System volume, so it resolves before the Data volume is mounted.
 *
 * Overridable at build time only so the interpose logic can be exercised from a
 * writable test directory. Testing this code by deploying it to PID 1 first would
 * mean a DFU trip per iteration, and the whole point of the guards is that they are
 * verified before they ever run in launchd. The production build takes the default. */
#ifndef LHOOK_SELF_PATH
#define LHOOK_SELF_PATH "/usr/lib/lhook"
#endif
static const char *kSelf = LHOOK_SELF_PATH;

/* The rootless-icon payload (systemhook_icon.c), on the System volume for the
 * same reason as kSelf. It is inserted directly rather than loaded through
 * TweakLoader because iconservicesagent needs its read token before the icon
 * service renders anything, and because it is already provisioned and verified
 * by sshrd_provision.sh. It acts only in iconservicesagent and returns after
 * one name comparison everywhere else, so inserting it costs one strcmp per
 * injected spawn. */
#ifndef LHOOK_PAYLOAD_A
#define LHOOK_PAYLOAD_A "/usr/lib/systemhook.dylib"
#endif
static const char *kIcons = LHOOK_PAYLOAD_A;

/* Opt-in hybrid iOS 27 userland compatibility interposer (l8hybrid27.c).
 * Unlike kIcons, kHybrid27 MUST remain un-inserted unless BOTH the lhook
 * session guard is active AND the trusted root-owned regular marker
 * <jbroot>/.liter8-hybrid27 AND the readable dylib exist. Without the
 * marker, stock 22H390 and iOS 27 spawns see zero extra DYLD_INSERT_LIBRARIES
 * entries. */
#ifndef LHOOK_HYBRID27_PATH
#define LHOOK_HYBRID27_PATH "/usr/lib/l8hybrid27.dylib"
#endif
static const char *kHybrid27 = LHOOK_HYBRID27_PATH;
#ifdef LHOOK_HYBRID27_MARKER_PATH
static const char *kHybrid27Marker = LHOOK_HYBRID27_MARKER_PATH;
#endif

/* System-volume PID 1 early-boot marker (mounted before /private/var).
 * 24B156 /sbin/launchd has only 48 bytes of Mach-O header slack (fitting one
 * LC_LOAD_WEAK_DYLIB, /usr/lib/lhook) and queries hw.jetsam_properties_product_type
 * and hw.mempath before Data mounts. Absent on all stock 22H390 / iPhone 11 boots. */
#ifndef LHOOK_HYBRID27_PID1_MARKER_PATH
#define LHOOK_HYBRID27_PID1_MARKER_PATH "/usr/lib/.liter8-hybrid27-pid1"
#endif
static const char *kHybrid27Pid1Marker = LHOOK_HYBRID27_PID1_MARKER_PATH;

/* Opt-in console tracing marker for early-boot [lhook-h27] diagnostics.
 * Normal hybrid boots without this marker must stay silent on /dev/console. */
#ifndef LHOOK_HYBRID27_TRACE_MARKER_PATH
#define LHOOK_HYBRID27_TRACE_MARKER_PATH "/usr/lib/.liter8-hybrid27-trace"
#endif
static const char *kHybrid27TraceMarker = LHOOK_HYBRID27_TRACE_MARKER_PATH;

#ifndef LHOOK_HYBRID27_TRACE_LOG_PATH
#define LHOOK_HYBRID27_TRACE_LOG_PATH "/private/var/tmp/h27-spawn.log"
#endif

/* Sandbox grants the parent mints for an injected child, one environment
 * variable each. Read lets a sandboxed process open <jbroot>; the
 * container profile checks mapping a dylib executable separately
 * (file-map-executable), so dlopen of TweakLoader and the tweaks also needs
 * the executable class, as other loaders issue for their root. In RootHide
 * mode a 3rd read-write grant covers the secondary AppGroup /var container
 * (or <jbroot>/var in single-container layouts) so sandboxed apps and
 * Preferences can persist tweak preferences and databases. */
static const struct grant { const char *key; size_t key_len; const char *cls; } kGrants[] = {
    { "LITER8_SANDBOX_READ_TOKEN=",    sizeof("LITER8_SANDBOX_READ_TOKEN=") - 1,    "com.apple.app-sandbox.read" },
    { "LITER8_SANDBOX_EXEC_TOKEN=",    sizeof("LITER8_SANDBOX_EXEC_TOKEN=") - 1,    "com.apple.sandbox.executable" },
    { "LITER8_SANDBOX_DATA_RW_TOKEN=", sizeof("LITER8_SANDBOX_DATA_RW_TOKEN=") - 1, "com.apple.app-sandbox.read-write" },
};
#define GRANT_READ_IDX    0u
#define GRANT_EXEC_IDX    1u
#define GRANT_DATA_RW_IDX 2u
#define GRANT_COUNT (sizeof(kGrants) / sizeof(kGrants[0]))
typedef char *(*issue_file_fn)(const char *, const char *, uint32_t);
typedef int64_t (*consume_fn)(const char *);

static const char *kMarkerPaths[] = {
    "/var/tmp/lhook.log",
    "/tmp/lhook.log",
};
static const int kMarkerPathCount = 2;

/* The Data volume appears well within a minute of PID 1 starting, and a thread that
 * lives forever inside launchd is not something to leave behind. */
static const int kMaxAttempts = 120;
static const unsigned kRetryMicroseconds = 500000;

/* Compiled in and NOT overridable. Injecting any of these does not produce a crashed
 * process, it produces a device that does not come back, or one that cannot be reached
 * to fix it. dropbear and sshd are here for that second reason: they are the only way in.
 *
 * Nothing tunable belongs in this list. If an entry here turns out to be wrong it costs a
 * DFU trip to change, which is exactly the problem lhook.deny exists to solve. */
/* Hard-denied daemons that must NEVER receive DYLD_INSERT_LIBRARIES regardless of
 * etc/lhook.deny. usermanagerd (22H390) and GSSCred (n104/24B5110a, d331pap/24B156)
 * call os_log_set_client_type() and trap with brk if any os_log executes before
 * main() via lhook or libinjector.dylib, so both must remain unconditionally denied
 * even when etc/lhook.deny predates this list or only lists custom entries.
 * lskdd, fairplaydeviceidentityd, adid, absd, and AudioConverterService are FairPlay
 * / hardened audio-codec services (d331pap/24B156) that must stay uninjected. */
static const char *kHardDeny[] = {
    "launchd", "amfid", "trustd", "securityd", "configd",
    "notifyd", "logd", "opendirectoryd", "keybagd", "watchdogd",
    "usermanagerd", "GSSCred",
    "lskdd", "fairplaydeviceidentityd", "adid", "absd", "AudioConverterService",
    "dropbear", "sshd",
    NULL
};

/* Setuid/setgid executables must never receive DYLD_INSERT_LIBRARIES, __LHOOK_ROOT,
 * or sandbox bearer tokens, regardless of any tunable lhook.deny edits. */
static const char *kSetuidDeny[] = {
    "sudo", "su", "passwd", "login", "chpass",
    "newgrp", "quota", "shshd", "giveMeRoot",
    NULL
};

/* Conservative fallback for services unrelated to tweak loading. GSSCred traps in
 * os_log_set_client_type at launch when injected (n104/24B5110a). */
static const char *kDefaultDeny[] = {
    "diskarbitrationd", "syslogd", "usbmuxd",
    "mobile_obliterator", "restored_external", "aslmanager",
    "GSSCred", "logd_helper",
    "fairplayd", "fairplayd.H2",
    "irisind", "irisin-install", "irisin-cli",
    NULL
};

#define LHOOK_SESSION_ENV_KEY "LITER8_BOOT_SESSION"

static pthread_mutex_t g_jbroot_mutex = PTHREAD_MUTEX_INITIALIZER;
static int g_jbroot_cached = 0;
static int g_jbroot_is_roothide = 0;
static char g_cached_jbroot[L8_JBROOT_SCRATCH_MAX];
static char *g_saved_tokens[GRANT_COUNT] = {0};
static char g_saved_session[64] = {0};

static pthread_once_t g_issue_file_once = PTHREAD_ONCE_INIT;
static issue_file_fn g_issue_file_fn = NULL;

static void resolve_issue_file_once(void) {
    g_issue_file_fn = (issue_file_fn)dlsym(RTLD_DEFAULT, "sandbox_extension_issue_file");
}

static issue_file_fn get_issue_file_fn(void) {
    pthread_once(&g_issue_file_once, resolve_issue_file_once);
    return g_issue_file_fn;
}

static int same_timespec(struct timespec a, struct timespec b) {
    return a.tv_sec == b.tv_sec && a.tv_nsec == b.tv_nsec;
}

static int secondary_dir_stat_ok(const struct stat *st) {
    if (!S_ISDIR(st->st_mode)) {
        return 0;
    }
#ifndef L8_JBROOT_SKIP_UID_CHECK
    if (st->st_uid != 0) {
        return 0;
    }
#endif
    return 1;
}

struct lhook_secondary_cache {
    int valid;
    int dir_exists;
    int found_secondary;
    dev_t dir_dev;
    ino_t dir_ino;
    struct timespec dir_mtime;
    struct timespec dir_ctime;
    dev_t target_dev;
    ino_t target_ino;
    char jbroot[L8_JBROOT_SCRATCH_MAX];
    char target[L8_JBROOT_SCRATCH_MAX];
};

static pthread_mutex_t g_secondary_mutex = PTHREAD_MUTEX_INITIALIZER;
static struct lhook_secondary_cache g_sec_cache = {0};

#define LHOOK_DENY_MAX_BYTES 65536u

struct lhook_deny_cache {
    int valid;
    char path[L8_JBROOT_SCRATCH_MAX];
    dev_t dev;
    ino_t ino;
    off_t size;
    struct timespec mtime;
    struct timespec ctime;
    char *raw;
    char **entries;
    size_t count;
};

static pthread_mutex_t g_deny_cache_mutex = PTHREAD_MUTEX_INITIALIZER;
static struct lhook_deny_cache g_deny_cache = {0};

static void lhook_deny_cache_clear_locked(void) {
    free(g_deny_cache.entries);
    free(g_deny_cache.raw);
    memset(&g_deny_cache, 0, sizeof(g_deny_cache));
}

static int is_hex_char(char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

static int is_valid_uuid36(const char *s) {
    if (!s) return 0;
    for (size_t i = 0; i < 36; i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-') return 0;
        } else if (!is_hex_char(s[i])) {
            return 0;
        }
    }
    return s[36] == '\0';
}

/* Read and strictly validate the boot UUID stored in <jbroot>/.lhook_enabled. */
static int read_enable_uuid(const char *enable_path, char *out, size_t cap) {
    if (!enable_path || !out || cap < 37) return -1;
    int fd = open(enable_path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
#ifdef L8_JBROOT_SKIP_UID_CHECK
        (st.st_uid != 0 && st.st_uid != geteuid()) ||
#else
        st.st_uid != 0 ||
#endif
        (st.st_mode & 022) != 0 ||
        st.st_size < 36 || st.st_size > 64) {
        close(fd);
        return -1;
    }
    char buf[64];
    ssize_t n;
    do {
        n = read(fd, buf, sizeof(buf) - 1);
    } while (n < 0 && errno == EINTR);
    int saved_errno = errno;
    close(fd);
    errno = saved_errno;
    if (n < 36 || (size_t)n >= sizeof(buf)) return -1;
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) {
        buf[--n] = '\0';
    }
    if (!is_valid_uuid36(buf)) return -1;
    memcpy(out, buf, 37);
    return 0;
}

/* Verify that the current boot session is enabled. Unsandboxed processes query
 * kern.bootsessionuuid directly and ignore candidate_uuid. Seatbelt container
 * profiles deny sysctl-read kern.bootsessionuuid with EPERM, so those processes
 * verify the LITER8_BOOT_SESSION UUID propagated from an unsandboxed parent
 * against <jbroot>/.lhook_enabled before continuing. */
static int session_active_at(const char *enable_path,
                             const char *candidate_uuid,
                             char *verified_out, size_t verified_cap) {
    char current[64] = {0};
    errno = 0;
    if (lhook_boot_id(current)) {
        if (!lhook_session_enabled_for_uuid_at(enable_path, current)) return 0;
        if (verified_out && verified_cap > strlen(current)) {
            memcpy(verified_out, current, strlen(current) + 1);
        }
        return 1;
    }
    if (errno != EPERM && errno != EACCES) return 0;
    if (!is_valid_uuid36(candidate_uuid)) return 0;
    char stored[64];
    if (read_enable_uuid(enable_path, stored, sizeof(stored)) != 0) return 0;
    if (strcmp(candidate_uuid, stored) != 0) return 0;
    if (verified_out && verified_cap >= sizeof(stored)) {
        memcpy(verified_out, stored, strlen(stored) + 1);
    }
    return 1;
}

static int file_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0;
}

static int hybrid27_trusted_marker_at(const char *path) {
    if (!path || !path[0]) {
        return 0;
    }
    struct stat mst;
    if (lstat(path, &mst) != 0 || !S_ISREG(mst.st_mode)) {
        return 0;
    }
#ifdef L8_JBROOT_SKIP_UID_CHECK
    if (mst.st_uid != 0 && mst.st_uid != geteuid()) {
        return 0;
    }
#else
    if (mst.st_uid != 0) {
        return 0;
    }
#endif
    if ((mst.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        return 0;
    }
    return 1;
}

static int lhook_get_jbroot(char *out, size_t out_size, int *out_is_roothide);

static int hybrid27_jbroot_marker_active(const char *jbroot) {
#ifdef LHOOK_HYBRID27_MARKER_PATH
    (void)jbroot;
    return hybrid27_trusted_marker_at(kHybrid27Marker);
#else
    char discovered[L8_JBROOT_SCRATCH_MAX];
    const char *root = jbroot;
    if (!root || !root[0]) {
        if (lhook_get_jbroot(discovered, sizeof(discovered), NULL) != 0) {
            return 0;
        }
        root = discovered;
    }
    if (!l8_jbroot_is_valid_path(root, NULL)) {
        return 0;
    }
    size_t root_len = l8_jbroot_trimmed_len(root);
    char marker_path[L8_JBROOT_SCRATCH_MAX];
    if (root_len == 0 || root_len >= sizeof(marker_path)) {
        return 0;
    }
    int n = snprintf(marker_path, sizeof(marker_path), "%.*s/.liter8-hybrid27",
                     (int)root_len, root);
    if (n < 0 || (size_t)n >= sizeof(marker_path)) {
        return 0;
    }
    return hybrid27_trusted_marker_at(marker_path);
#endif
}

static int hybrid27_dylib_trusted(void) {
    if (!kHybrid27 || !kHybrid27[0]) {
        return 0;
    }
    if (!hybrid27_trusted_marker_at(kHybrid27)) {
        return 0;
    }
    if (access(kHybrid27, R_OK) != 0) {
        return 0;
    }
    return 1;
}

static int hybrid27_should_inject(const char *jbroot) {
    if (!hybrid27_jbroot_marker_active(jbroot)) {
        return 0;
    }
    return hybrid27_dylib_trusted();
}

/* Discover or return cached validated jailbreak root.
 * In child processes, checks transient __LHOOK_ROOT before scanning disk.
 * In PID 1, retries while Data volume is unmounted (ENOENT) and fails closed on
 * mixed-mode or duplicate-root conflicts (EEXIST).
 */
static int lhook_get_jbroot(char *out, size_t out_size, int *out_is_roothide) {
    if (!out || out_size == 0) {
        errno = EINVAL;
        return -1;
    }

    pthread_mutex_lock(&g_jbroot_mutex);
    if (g_jbroot_cached) {
        int rc = l8_jbroot_copy_out(out, out_size, g_cached_jbroot, strlen(g_cached_jbroot));
        if (rc == 0 && out_is_roothide) {
            *out_is_roothide = g_jbroot_is_roothide;
        }
        pthread_mutex_unlock(&g_jbroot_mutex);
        return rc;
    }

    if (getpid() != 1) {
        const char *env_root = getenv(L8_JBROOT_ENV_ROOT);
        int is_rh = 0;
        if (env_root && env_root[0] != '\0' && l8_jbroot_is_valid_path(env_root, &is_rh)) {
            if (l8_jbroot_copy_out(g_cached_jbroot, sizeof(g_cached_jbroot),
                                   env_root, strlen(env_root)) == 0) {
                g_jbroot_is_roothide = is_rh;
                g_jbroot_cached = 1;
                int rc = l8_jbroot_copy_out(out, out_size, g_cached_jbroot,
                                            strlen(g_cached_jbroot));
                if (rc == 0 && out_is_roothide) {
                    *out_is_roothide = g_jbroot_is_roothide;
                }
                pthread_mutex_unlock(&g_jbroot_mutex);
                return rc;
            }
        }
    }

    char discovered[L8_JBROOT_SCRATCH_MAX];
    int is_rh = 0;
    if (l8_jbroot_discover(discovered, sizeof(discovered), &is_rh) != 0) {
        int saved = errno;
        pthread_mutex_unlock(&g_jbroot_mutex);
        errno = saved;
        return -1;
    }

    if (l8_jbroot_copy_out(g_cached_jbroot, sizeof(g_cached_jbroot),
                           discovered, strlen(discovered)) != 0) {
        int saved = errno;
        pthread_mutex_unlock(&g_jbroot_mutex);
        errno = saved;
        return -1;
    }
    g_jbroot_is_roothide = is_rh;
    g_jbroot_cached = 1;

    int rc = l8_jbroot_copy_out(out, out_size, g_cached_jbroot, strlen(g_cached_jbroot));
    if (rc == 0 && out_is_roothide) {
        *out_is_roothide = g_jbroot_is_roothide;
    }
    pthread_mutex_unlock(&g_jbroot_mutex);
    return rc;
}

/* Exported so co-inserted System dylibs (systemhook.dylib) can recover the
 * validated jailbreak root in-process after lhook_init() scrubs __LHOOK_ROOT. */
const char *liter8_jbroot_path(void) {
    pthread_mutex_lock(&g_jbroot_mutex);
    const char *res = g_jbroot_cached ? g_cached_jbroot : NULL;
    pthread_mutex_unlock(&g_jbroot_mutex);
    return res;
}

static int loader_path_for_root(const char *jbroot, char *out, size_t out_size) {
#ifdef LHOOK_PAYLOAD_C
    (void)jbroot;
    return l8_jbroot_copy_out(out, out_size, LHOOK_PAYLOAD_C, strlen(LHOOK_PAYLOAD_C));
#else
    if (!jbroot || jbroot[0] == '\0') {
        errno = EINVAL;
        return -1;
    }
    return l8_jbroot_join(out, out_size, jbroot, "/usr/lib/TweakLoader.dylib");
#endif
}

static int roothideinit_path_for_root(const char *jbroot, char *out, size_t out_size) {
#ifdef LHOOK_ROOTHIDEINIT_PATH
    (void)jbroot;
    return l8_jbroot_copy_out(out, out_size, LHOOK_ROOTHIDEINIT_PATH, strlen(LHOOK_ROOTHIDEINIT_PATH));
#else
    if (!jbroot || jbroot[0] == '\0') {
        errno = EINVAL;
        return -1;
    }
    return l8_jbroot_join(out, out_size, jbroot, "/usr/lib/roothideinit.dylib");
#endif
}

/* Stat-validated cache for l8_jbroot_discover_secondary() so RootHide spawns do
 * not opendir/readdir all Shared/AppGroup entries on every injected spawn.
 * Any change to AppGroup's (dev, ino, mtime, ctime) triggers a full rescan so
 * newly introduced foreign .jbroot-* conflicts still fail closed immediately,
 * and cached secondary targets are re-verified via lstat() (directory + UID +
 * dev/ino). Conflict errors (non-ENOENT) are never cached. */
static int resolve_roothide_rw_target(const char *jbroot, char *out, size_t out_size) {
    if (!jbroot || jbroot[0] == '\0' || !out || out_size == 0) {
        return -1;
    }

    int cached_hit = 0;
    int found_secondary = 0;
    int rc = -1;
    int saved_errno = 0;

    pthread_mutex_lock(&g_secondary_mutex);
    struct stat dir_st;
    int dir_ok = (stat(L8_JBROOT_APPGROUP_DIR, &dir_st) == 0 && S_ISDIR(dir_st.st_mode));
    int dir_errno = dir_ok ? 0 : errno;

    if (g_sec_cache.valid && strcmp(g_sec_cache.jbroot, jbroot) == 0) {
        if (dir_ok && g_sec_cache.dir_exists &&
            g_sec_cache.dir_dev == dir_st.st_dev &&
            g_sec_cache.dir_ino == dir_st.st_ino &&
            same_timespec(g_sec_cache.dir_mtime, dir_st.st_mtimespec) &&
            same_timespec(g_sec_cache.dir_ctime, dir_st.st_ctimespec)) {
            if (g_sec_cache.found_secondary) {
                struct stat tgt_st;
                if (lstat(g_sec_cache.target, &tgt_st) == 0 &&
                    secondary_dir_stat_ok(&tgt_st) &&
                    g_sec_cache.target_dev == tgt_st.st_dev &&
                    g_sec_cache.target_ino == tgt_st.st_ino) {
                    rc = l8_jbroot_copy_out(out, out_size, g_sec_cache.target,
                                            strlen(g_sec_cache.target));
                    saved_errno = (rc == 0) ? 0 : errno;
                    cached_hit = 1;
                    found_secondary = 1;
                }
            } else {
                cached_hit = 1;
                found_secondary = 0;
            }
        } else if (!dir_ok && dir_errno == ENOENT && !g_sec_cache.dir_exists) {
            cached_hit = 1;
            found_secondary = 0;
        }
    }

    if (!cached_hit) {
        char scanned[L8_JBROOT_SCRATCH_MAX];
        if (l8_jbroot_discover_secondary(jbroot, scanned, sizeof(scanned)) == 0) {
            struct stat tgt_st;
            if (dir_ok && lstat(scanned, &tgt_st) == 0 && secondary_dir_stat_ok(&tgt_st) &&
                l8_jbroot_copy_out(g_sec_cache.jbroot, sizeof(g_sec_cache.jbroot),
                                   jbroot, strlen(jbroot)) == 0 &&
                l8_jbroot_copy_out(g_sec_cache.target, sizeof(g_sec_cache.target),
                                   scanned, strlen(scanned)) == 0) {
                g_sec_cache.valid = 1;
                g_sec_cache.dir_exists = 1;
                g_sec_cache.found_secondary = 1;
                g_sec_cache.dir_dev = dir_st.st_dev;
                g_sec_cache.dir_ino = dir_st.st_ino;
                g_sec_cache.dir_mtime = dir_st.st_mtimespec;
                g_sec_cache.dir_ctime = dir_st.st_ctimespec;
                g_sec_cache.target_dev = tgt_st.st_dev;
                g_sec_cache.target_ino = tgt_st.st_ino;
            } else {
                memset(&g_sec_cache, 0, sizeof(g_sec_cache));
            }
            rc = l8_jbroot_copy_out(out, out_size, scanned, strlen(scanned));
            saved_errno = (rc == 0) ? 0 : errno;
            found_secondary = 1;
        } else {
            saved_errno = errno;
            if (saved_errno != ENOENT) {
                /* Fail closed if AppGroup has a foreign/invalid .jbroot-* conflict. */
                memset(&g_sec_cache, 0, sizeof(g_sec_cache));
                pthread_mutex_unlock(&g_secondary_mutex);
                errno = saved_errno;
                return -1;
            }
            if ((dir_ok || dir_errno == ENOENT) &&
                l8_jbroot_copy_out(g_sec_cache.jbroot, sizeof(g_sec_cache.jbroot),
                                   jbroot, strlen(jbroot)) == 0) {
                g_sec_cache.valid = 1;
                g_sec_cache.dir_exists = dir_ok;
                g_sec_cache.found_secondary = 0;
                g_sec_cache.dir_dev = dir_ok ? dir_st.st_dev : 0;
                g_sec_cache.dir_ino = dir_ok ? dir_st.st_ino : 0;
                if (dir_ok) {
                    g_sec_cache.dir_mtime = dir_st.st_mtimespec;
                    g_sec_cache.dir_ctime = dir_st.st_ctimespec;
                } else {
                    g_sec_cache.dir_mtime.tv_sec = 0;
                    g_sec_cache.dir_mtime.tv_nsec = 0;
                    g_sec_cache.dir_ctime.tv_sec = 0;
                    g_sec_cache.dir_ctime.tv_nsec = 0;
                }
                g_sec_cache.target_dev = 0;
                g_sec_cache.target_ino = 0;
                g_sec_cache.target[0] = '\0';
            } else {
                memset(&g_sec_cache, 0, sizeof(g_sec_cache));
            }
            found_secondary = 0;
        }
    }
    pthread_mutex_unlock(&g_secondary_mutex);

    if (found_secondary) {
        errno = saved_errno;
        return rc;
    }

    /* Single-container backward-compatible fallback when <jbroot>/var is a real dir. */
    char var_path[L8_JBROOT_SCRATCH_MAX];
    struct stat st;
    if (l8_jbroot_join(var_path, sizeof(var_path), jbroot, "var") == 0 &&
        lstat(var_path, &st) == 0 && S_ISDIR(st.st_mode)) {
        return l8_jbroot_copy_out(out, out_size, var_path, strlen(var_path));
    }
    return -1;
}

/* Guard #3 (payload check in spawn_common): with no payload present there is
 * nothing to inject, and injecting kSelf alone would spread the interposer with
 * no effect. Both the loader and the icon payload count (measured on n104,
 * where provisioning installs systemhook.dylib without TweakLoader.dylib), as
 * does an armed and trusted hybrid27 dylib. */

static int name_in(const char **list, const char *name) {
    for (int i = 0; list[i]; i++)
        if (strcmp(name, list[i]) == 0) return 1;
    return 0;
}

/* Read and cache the additive custom denylist (etc/lhook.deny), keyed on
 * (path, dev, ino, size, mtime, ctime) matching lhook_blacklist.h so edits and
 * atomic renames invalidate immediately without re-reading on every spawn.
 *
 * Filesystem I/O (lstat/open/fstat/read) and parsing run outside
 * g_deny_cache_mutex (matching g_jetsam_cache_mutex) so slow disk work never
 * serializes unrelated PID 1 spawns.
 *
 * Format: one process name per line. Blank lines and lines starting with # are
 * ignored. kHardDeny, kSetuidDeny, and kDefaultDeny are checked unconditionally
 * before this file, so etc/lhook.deny can only add entries, never bypass them.
 *
 * Returns 1 deny, 0 not listed, -1 if absent, non-regular, oversized, or unreadable.
 */
static int denied_by_file_at(const char *name, const char *deny_path) {
    if (!name || !deny_path || !deny_path[0]) return -1;

    struct stat st;
    if (lstat(deny_path, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)LHOOK_DENY_MAX_BYTES) {
        pthread_mutex_lock(&g_deny_cache_mutex);
        lhook_deny_cache_clear_locked();
        pthread_mutex_unlock(&g_deny_cache_mutex);
        return -1;
    }

    pthread_mutex_lock(&g_deny_cache_mutex);
    int cache_hit = g_deny_cache.valid &&
                    strcmp(g_deny_cache.path, deny_path) == 0 &&
                    g_deny_cache.dev == st.st_dev &&
                    g_deny_cache.ino == st.st_ino &&
                    g_deny_cache.size == st.st_size &&
                    same_timespec(g_deny_cache.mtime, st.st_mtimespec) &&
                    same_timespec(g_deny_cache.ctime, st.st_ctimespec);
    if (cache_hit) {
        int result = 0;
        for (size_t i = 0; i < g_deny_cache.count; i++) {
            if (strcmp(g_deny_cache.entries[i], name) == 0) {
                result = 1;
                break;
            }
        }
        pthread_mutex_unlock(&g_deny_cache_mutex);
        return result;
    }
    pthread_mutex_unlock(&g_deny_cache_mutex);

    int fd = open(deny_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        pthread_mutex_lock(&g_deny_cache_mutex);
        lhook_deny_cache_clear_locked();
        pthread_mutex_unlock(&g_deny_cache_mutex);
        return -1;
    }
    struct stat fst;
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) ||
        fst.st_size < 0 || (uint64_t)fst.st_size > (uint64_t)LHOOK_DENY_MAX_BYTES) {
        close(fd);
        pthread_mutex_lock(&g_deny_cache_mutex);
        lhook_deny_cache_clear_locked();
        pthread_mutex_unlock(&g_deny_cache_mutex);
        return -1;
    }

    size_t raw_len = (size_t)fst.st_size;
    char *raw = (char *)malloc(raw_len + 1u);
    if (!raw) {
        close(fd);
        return -1;
    }

    size_t total = 0;
    while (total < raw_len) {
        ssize_t n = read(fd, raw + total, raw_len - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    char extra = 0;
    ssize_t tail = -1;
    if (total == raw_len) {
        do {
            tail = read(fd, &extra, 1u);
        } while (tail < 0 && errno == EINTR);
    }
    close(fd);

    if (total != raw_len || tail != 0 ||
        (raw_len > 0 && memchr(raw, '\0', raw_len) != NULL)) {
        free(raw);
        pthread_mutex_lock(&g_deny_cache_mutex);
        lhook_deny_cache_clear_locked();
        pthread_mutex_unlock(&g_deny_cache_mutex);
        return -1;
    }
    raw[raw_len] = '\0';

    char **entries = NULL;
    size_t count = 0;
    size_t cap = 0;
    char *cur = raw;
    char *end = raw + raw_len;
    while (cur < end) {
        char *nl = (char *)memchr(cur, '\n', (size_t)(end - cur));
        char *line_end = nl ? nl : end;
        char *next = nl ? (nl + 1) : end;

        char *start = cur;
        while (start < line_end && (*start == ' ' || *start == '\t')) start++;
        if (start < line_end && *start != '#' && *start != '\r') {
            char *stop = line_end;
            while (stop > start && (stop[-1] == '\r' || stop[-1] == ' ' || stop[-1] == '\t')) {
                stop--;
            }
            if (stop > start) {
                *stop = '\0';
                if (count == cap) {
                    size_t new_cap = (cap == 0) ? 16u : (cap * 2u);
                    char **grown = (char **)realloc(entries, new_cap * sizeof(char *));
                    if (!grown) {
                        free(entries);
                        free(raw);
                        return -1;
                    }
                    entries = grown;
                    cap = new_cap;
                }
                entries[count++] = start;
            }
        }
        cur = next;
    }

    int result = 0;
    for (size_t i = 0; i < count; i++) {
        if (strcmp(entries[i], name) == 0) {
            result = 1;
            break;
        }
    }

    pthread_mutex_lock(&g_deny_cache_mutex);
    lhook_deny_cache_clear_locked();
    if (l8_jbroot_copy_out(g_deny_cache.path, sizeof(g_deny_cache.path),
                           deny_path, strlen(deny_path)) != 0) {
        free(entries);
        free(raw);
        pthread_mutex_unlock(&g_deny_cache_mutex);
        return result;
    }
    g_deny_cache.valid = 1;
    g_deny_cache.dev = fst.st_dev;
    g_deny_cache.ino = fst.st_ino;
    g_deny_cache.size = fst.st_size;
    g_deny_cache.mtime = fst.st_mtimespec;
    g_deny_cache.ctime = fst.st_ctimespec;
    g_deny_cache.raw = raw;
    g_deny_cache.entries = entries;
    g_deny_cache.count = count;
    pthread_mutex_unlock(&g_deny_cache_mutex);
    return result;
}

static const char *kHybrid27BootCritical[] = {
    "xpcproxy",
    "backboardd", "SpringBoard",
    "audiomxd", "hapticd", "mediaserverd",
    "videocodecd", "mediaplaybackd", "replayd", "cameracaptured",
    "coreauthd",
    NULL
};

/* Early-boot domestic passcode enforcement: before l8boot writes
 * <jbroot>/.lhook_enabled (~67 s after launchd spawns SpringBoard), load ONLY
 * l8localauth.dylib (self-contained: Foundation/CF/libobjc/libSystem.B) into
 * its auth-critical targets whenever auto-enable + localauth markers and a
 * valid 96-byte passcode DB are present. Never loads TweakLoader or ElleKit. */
#ifndef LHOOK_PASSCODE_DB_LEGACY_PATH
#define LHOOK_PASSCODE_DB_LEGACY_PATH "/var/mobile/Library/Preferences/com.liter8.passcode.db"
#endif

#define LHOOK_LOCALAUTH_REL "/usr/lib/TweakInject/l8localauth.dylib"
#define LHOOK_PASSCODE_DB_REL "var/mobile/Library/Preferences/com.liter8.passcode.db"
#define LHOOK_PC_RECORD_SIZE 96u
#define LHOOK_PC_ITERATIONS 100000u
#define LHOOK_PC_MAX_LEN 256u
#define LHOOK_PC_TYPE_MAX 3u

static const char *path_basename(const char *path) {
    if (!path || !path[0]) return "";
    const char *base = strrchr(path, '/');
    return base ? base + 1 : path;
}

static int path_is_iconservicesagent(const char *path) {
    return path && strcmp(path_basename(path), "iconservicesagent") == 0;
}

static int path_is_xpcproxy(const char *path) {
    return path && strcmp(path_basename(path), "xpcproxy") == 0;
}

/* Returns 0 (not target), 1 (target; legacy DB fallback allowed), or
 * 2 (coreauthd target; primary jbroot DB only, matching l8_passcode_store.c). */
static int lhook_early_localauth_prog_kind(const char *prog) {
    if (!prog || !prog[0]) return 0;
    if (strcmp(prog, "SpringBoard") == 0 ||
        strcmp(prog, "LocalAuthenticationUIService") == 0) {
        return 1;
    }
    if (strcmp(prog, "coreauthd") == 0) {
        return 2;
    }
    return 0;
}

static int lhook_early_localauth_target_kind(const char *path, char *const argv[]) {
    if (!path || !path[0]) return 0;
    const char *base = path_basename(path);
    int direct = lhook_early_localauth_prog_kind(base);
    if (direct != 0) return direct;
    if (strcmp(base, "xpcproxy") == 0 && argv && argv[0] && argv[1]) {
        if (strcmp(argv[1], "com.apple.CoreAuthentication.daemon") == 0) {
            return 2;
        }
        if (strcmp(argv[1], "com.apple.LocalAuthenticationUIService") == 0) {
            return 1;
        }
    }
    return 0;
}

static uint32_t lhook_read_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static int64_t lhook_read_le64s(const uint8_t *p) {
    uint64_t v = ((uint64_t)p[0]) |
                 ((uint64_t)p[1] << 8) |
                 ((uint64_t)p[2] << 16) |
                 ((uint64_t)p[3] << 24) |
                 ((uint64_t)p[4] << 32) |
                 ((uint64_t)p[5] << 40) |
                 ((uint64_t)p[6] << 48) |
                 ((uint64_t)p[7] << 56);
    return (int64_t)v;
}

/* Strictly mirrors l8_passcode_store.c l8_store_read_locked(): returns 1 only
 * for a valid 96-byte L8PC v1 record, 0 if absent (ENOENT), or -1 on error. */
static int lhook_passcode_db_valid_at(const char *path) {
    if (!path || !path[0]) return -1;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return errno == ENOENT ? 0 : -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        (st.st_mode & (S_IWGRP | S_IWOTH)) != 0 ||
#ifdef L8_JBROOT_SKIP_UID_CHECK
        (st.st_uid != geteuid() && st.st_uid != 0) ||
#else
        (st.st_uid != 501 && st.st_uid != 0) ||
#endif
        st.st_size != (off_t)LHOOK_PC_RECORD_SIZE) {
        close(fd);
        return -1;
    }
    uint8_t raw[LHOOK_PC_RECORD_SIZE + 1];
    size_t got = 0;
    while (got < LHOOK_PC_RECORD_SIZE) {
        ssize_t n = read(fd, raw + got, LHOOK_PC_RECORD_SIZE - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    ssize_t extra = -1;
    if (got == LHOOK_PC_RECORD_SIZE) {
        do {
            extra = read(fd, raw + LHOOK_PC_RECORD_SIZE, 1);
        } while (extra < 0 && errno == EINTR);
    }
    close(fd);
    if (got != LHOOK_PC_RECORD_SIZE || extra != 0) return -1;
    if (memcmp(raw, "L8PC", 4) != 0) return -1;
    if (lhook_read_le32(raw + 4) != 1u) return -1;
    if (lhook_read_le32(raw + 8) > LHOOK_PC_TYPE_MAX) return -1;
    if (lhook_read_le32(raw + 12) > LHOOK_PC_MAX_LEN) return -1;
    if (lhook_read_le32(raw + 16) != LHOOK_PC_ITERATIONS) return -1;
    if (lhook_read_le64s(raw + 24) < 0) return -1;
    return 1;
}

static int lhook_early_localauth_enabled(const char *jbroot, int is_coreauthd,
                                         char *dylib_out, size_t dylib_out_size) {
    if (!jbroot || !jbroot[0] || !l8_jbroot_is_valid_path(jbroot, NULL)) {
        return 0;
    }
    char path[L8_JBROOT_SCRATCH_MAX];
    if (l8_jbroot_join(path, sizeof(path), jbroot, ".lhook_autoenable") != 0 ||
        !hybrid27_trusted_marker_at(path)) {
        return 0;
    }
    if (l8_jbroot_join(path, sizeof(path), jbroot, ".liter8-localauth") != 0 ||
        !hybrid27_trusted_marker_at(path)) {
        return 0;
    }
    if (l8_jbroot_join(path, sizeof(path), jbroot, ".safe_mode") != 0 ||
        file_exists(path)) {
        return 0;
    }
    char dylib[L8_JBROOT_SCRATCH_MAX];
    if (l8_jbroot_join(dylib, sizeof(dylib), jbroot, LHOOK_LOCALAUTH_REL) != 0 ||
        !hybrid27_trusted_marker_at(dylib) || access(dylib, R_OK) != 0) {
        return 0;
    }
    if (l8_jbroot_join(path, sizeof(path), jbroot, LHOOK_PASSCODE_DB_REL) != 0) {
        return 0;
    }
    int db_state = lhook_passcode_db_valid_at(path);
    if (db_state == 0 && !is_coreauthd) {
        db_state = lhook_passcode_db_valid_at(LHOOK_PASSCODE_DB_LEGACY_PATH);
    }
    if (db_state != 1) {
        return 0;
    }
    if (dylib_out && dylib_out_size > 0 &&
        l8_jbroot_copy_out(dylib_out, dylib_out_size, dylib, strlen(dylib)) != 0) {
        return 0;
    }
    return 1;
}

static int hybrid27_is_boot_critical(const char *path) {
    return path && name_in(kHybrid27BootCritical, path_basename(path));
}

static int denied_at(const char *path, const char *jbroot) {
    if (!path) return 1;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;

    /* Checked first and unconditionally, so no edit to any file can reach these.
     * etc/lhook.deny is strictly additive on top of kDefaultDeny so a custom or
     * partial etc/lhook.deny can never drop built-in daemon protections. */
    if (name_in(kHardDeny, base)) return 1;
    if (name_in(kSetuidDeny, base)) return 1;
    if (name_in(kDefaultDeny, base)) return 1;

    char deny_path[L8_JBROOT_SCRATCH_MAX];
    if (jbroot && l8_jbroot_join(deny_path, sizeof(deny_path), jbroot, "etc/lhook.deny") == 0 &&
        denied_by_file_at(base, deny_path) == 1) {
        return 1;
    }

    if (jbroot && lhook_is_blacklisted(path, jbroot)) return 1;
    return 0;
}

/* Off unless <jbroot>/.lhook_debug exists. Checked per call rather than cached so it can
 * be turned on over SSH without a reboot, which matters because a reboot here is a DFU trip. */
static void trace(const char *jbroot, const char *fmt, const char *arg) {
    if (!jbroot || jbroot[0] == '\0') return;
    char debug_path[L8_JBROOT_SCRATCH_MAX];
    char log_path[L8_JBROOT_SCRATCH_MAX];
    if (l8_jbroot_join(debug_path, sizeof(debug_path), jbroot, ".lhook_debug") != 0 ||
        !file_exists(debug_path)) {
        return;
    }
    if (l8_jbroot_join(log_path, sizeof(log_path), jbroot, "tmp/lhook.log") != 0) {
        return;
    }
    FILE *log = fopen(log_path, "a");
    if (!log) return;
    fprintf(log, fmt, arg);
    fclose(log);
}

/* ---------------------------------------------------------------- proof of load */

static int append_pid(char *out, int at, int value) {
    char digits[16];
    int n = 0;
    if (value == 0) digits[n++] = '0';
    while (value > 0 && n < (int)sizeof(digits)) {
        digits[n++] = (char)('0' + (value % 10));
        value /= 10;
    }
    while (n > 0) out[at++] = digits[--n];
    return at;
}

static int build_message(char *out, int cap) {
    static const char prefix[] = "[lhook] loaded into pid ";
    int at = 0;
    for (const char *p = prefix; *p && at < cap - 24; p++) out[at++] = *p;
    at = append_pid(out, at, (int)getpid());
    out[at++] = '\n';
    return at;
}

static void write_console(const char *message, int length) {
    int fd = open("/dev/console", O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return;
    (void)write(fd, message, (size_t)length);
    close(fd);
}

static int write_to(const char *path, const char *message, int length, mode_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) return 0;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return 0;
    }
    if (mode == 0600 && (st.st_mode & 0777) != 0600) {
        (void)fchmod(fd, 0600);
    }
    (void)write(fd, message, (size_t)length);
    close(fd);
    return 1;
}

static int debug_enabled(void) {
    char jbroot[L8_JBROOT_SCRATCH_MAX];
    char debug_path[L8_JBROOT_SCRATCH_MAX];
    return lhook_get_jbroot(jbroot, sizeof(jbroot), NULL) == 0 &&
           l8_jbroot_join(debug_path, sizeof(debug_path), jbroot, ".lhook_debug") == 0 &&
           file_exists(debug_path);
}

/* TMPDIR is the only path an app-sandboxed process can write. Every shared path
 * is outside the container and is refused regardless of file mode, which is
 * why injection into Safari and Geekbench looked like a total failure: the variable was
 * delivered correctly and there was simply nowhere to say so.
 *
 * Tried FIRST, and <jbroot>/tmp/lhook.log is attempted afterwards, so a daemon keeps
 * logging where the daemon log lives while an app finally gets a voice. */
static int try_write_marker(const char *message, int length) {
    /* Non-PID-1 marker writes require <jbroot>/.lhook_debug so sandboxed app
     * extensions do not spam dmesg with file-write-data denials or create
     * multi-UID logs during normal operation. PID 1 proof-of-load remains
     * unconditional. */
    if (getpid() != 1 && !debug_enabled()) return 0;

    int wrote = 0;
    mode_t log_mode = (getpid() == 1) ? 0600 : 0644;

    const char *tmpdir = getenv("TMPDIR");
    if (tmpdir && *tmpdir) {
        char local[1024];
        size_t n = strlen(tmpdir);
        if (n + sizeof("/lhook.log") < sizeof local) {
            memcpy(local, tmpdir, n);
            memcpy(local + n, "/lhook.log", sizeof("/lhook.log"));
            wrote |= write_to(local, message, length, log_mode);
        }
    }

    char jbroot[L8_JBROOT_SCRATCH_MAX];
    if (lhook_get_jbroot(jbroot, sizeof(jbroot), NULL) == 0) {
        char jb_log[L8_JBROOT_SCRATCH_MAX];
        if (l8_jbroot_join(jb_log, sizeof(jb_log), jbroot, "tmp/lhook.log") == 0 &&
            write_to(jb_log, message, length, log_mode)) {
            return 1;
        }
    }

    for (int i = 0; i < kMarkerPathCount; i++)
        if (write_to(kMarkerPaths[i], message, length, log_mode)) { wrote = 1; break; }

    return wrote;
}

static void hybrid27_pid1_trace_file(const char *msg, int len) {
    if (!msg || len <= 0) return;
    int fd = open(LHOOK_HYBRID27_TRACE_LOG_PATH,
                  O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                  0644);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
            (void)write(fd, msg, (size_t)len);
        }
        close(fd);
    }
}

/* Only reached when nothing was writable at constructor time, which is the PID 1 case:
 * the Data volume is not mounted yet. Ordinary processes never get here. */
static void *marker_thread(void *unused) {
    (void)unused;
    char message[64];
    int length = build_message(message, (int)sizeof(message));

    for (int attempt = 0; attempt < kMaxAttempts; attempt++) {
        if (try_write_marker(message, length)) break;
        usleep(kRetryMicroseconds);
    }
    if (getpid() == 1 &&
        hybrid27_trusted_marker_at(kHybrid27Pid1Marker) &&
        hybrid27_trusted_marker_at(kHybrid27TraceMarker)) {
        for (int beat = 0; beat < 40; beat++) {
            char hbuf[96];
            int hn = snprintf(hbuf, sizeof(hbuf), "[lhook-h27] hb #%d\n", beat);
            if (hn > 0) {
                if ((size_t)hn >= sizeof(hbuf)) hn = (int)sizeof(hbuf) - 1;
                hybrid27_pid1_trace_file(hbuf, hn);
            }
            usleep(beat < 20 ? 250000u : 1000000u);
        }
    }
    return NULL;
}

/* ------------------------------------------------------------ spawn interposition */

/* Insert only System-volume images. Data-volume libraries must wait until the
 * new process has consumed its sandbox extension, which is why TweakLoader is
 * dlopened by our constructor instead of being inserted here. */
static const char kInsertKey[]   = "DYLD_INSERT_LIBRARIES=";
static const char kRootKey[]     = L8_JBROOT_ENV_ROOT "=";
static const char kSessionKey[]  = LHOOK_SESSION_ENV_KEY "=";
static const char kSafeModeKey[] = "_SafeMode=";
static const char kMSSafeKey[]   = "_MSSafeMode=";
#define INSERT_KEY_LEN   (sizeof(kInsertKey) - 1)
#define ROOT_KEY_LEN     (sizeof(kRootKey) - 1)
#define SESSION_KEY_LEN  (sizeof(kSessionKey) - 1)
#define SAFEMODE_KEY_LEN (sizeof(kSafeModeKey) - 1)
#define MSSAFE_KEY_LEN   (sizeof(kMSSafeKey) - 1)

/* Ownership is explicit: only the array, insert value, root value, session value,
 * and token values are ours. Other environment entries remain borrowed from the caller. */
struct child_env { char **values; char *insert; char *root; char *session; char *tokens[GRANT_COUNT]; };

/* Index of the grant whose key prefixes this entry, or -1. */
static int grant_key(const char *entry) {
    for (size_t g = 0; g < GRANT_COUNT; g++)
        if (!strncmp(entry, kGrants[g].key, kGrants[g].key_len)) return (int)g;
    return -1;
}

static void append_colon_lib(char *dst, size_t *len, const char *lib) {
    size_t n = strlen(lib);
    if (*len > 0) dst[(*len)++] = ':';
    memcpy(dst + *len, lib, n);
    *len += n;
    dst[*len] = '\0';
}

static int own_library(const char *path, const char *jbroot) {
    if (!strcmp(path, kSelf) || !strcmp(path, kIcons) || !strcmp(path, kHybrid27) ||
        !strcmp(path, "/usr/lib/lhook") || !strcmp(path, "/usr/lib/systemhook.dylib") ||
        !strcmp(path, "/usr/lib/l8hybrid27.dylib")) {
        return 1;
    }
#ifdef LHOOK_PAYLOAD_C
    if (!strcmp(path, LHOOK_PAYLOAD_C)) return 1;
#endif
    if (jbroot && jbroot[0] != '\0') {
        char loader[L8_JBROOT_SCRATCH_MAX];
        if (loader_path_for_root(jbroot, loader, sizeof(loader)) == 0 &&
            !strcmp(path, loader)) {
            return 1;
        }
    }
    static const char k_loader_suffix[] = "/usr/lib/TweakLoader.dylib";
    size_t plen = strlen(path);
    size_t slen = sizeof(k_loader_suffix) - 1;
    if (plen > slen && strcmp(path + plen - slen, k_loader_suffix) == 0) {
        size_t prefix_len = plen - slen;
        if (prefix_len < L8_JBROOT_SCRATCH_MAX) {
            char prefix[L8_JBROOT_SCRATCH_MAX];
            memcpy(prefix, path, prefix_len);
            prefix[prefix_len] = '\0';
            if (l8_jbroot_is_valid_path(prefix, NULL)) {
                return 1;
            }
        }
    }
    return 0;
}

/* True if the caller's environment already carries one of our keys or safe-mode
 * indicators, so a not-injecting spawn still runs the stripping rebuild path. */
static int env_has_our_keys(char *const envp[]) {
    for (int i = 0; envp && envp[i]; i++) {
        if (!strncmp(envp[i], kInsertKey, INSERT_KEY_LEN)) return 1;
        if (!strncmp(envp[i], kRootKey, ROOT_KEY_LEN)) return 1;
        if (!strncmp(envp[i], kSessionKey, SESSION_KEY_LEN)) return 1;
        if (!strncmp(envp[i], kSafeModeKey, SAFEMODE_KEY_LEN)) return 1;
        if (!strncmp(envp[i], kMSSafeKey, MSSAFE_KEY_LEN)) return 1;
        if (grant_key(envp[i]) >= 0) return 1;
    }
    return 0;
}

static void free_child_env(struct child_env *env) {
    free(env->insert);
    free(env->root);
    free(env->session);
    for (size_t g = 0; g < GRANT_COUNT; g++) free(env->tokens[g]);
    free(env->values);
}

static int make_child_env_with_facts(char *const input[], int inject, int add_icons,
                                     int add_proxy_self, int add_hybrid27,
                                     int early_localauth,
                                     const char *jbroot, int known_has_icons,
                                     int known_has_loader,
                                     const char *known_session_uuid,
                                     struct child_env *out) {
    if ((inject || early_localauth) && (!jbroot || jbroot[0] == '\0')) {
        return EINVAL;
    }

    size_t count = 0;
    const char *existing = NULL, *inherited[GRANT_COUNT] = {0};
    while (input && input[count]) {
        const char *v = input[count++];
        if (!strncmp(v, kInsertKey, INSERT_KEY_LEN) && !existing)
            existing = v + INSERT_KEY_LEN;
        int g = grant_key(v);
        if (g >= 0 && !inherited[g]) inherited[g] = v + kGrants[g].key_len;
    }

    int want_self = inject || early_localauth || (add_hybrid27 && add_proxy_self);
    size_t capacity = (want_self ? (strlen(kSelf) + 1) : 0)
        + (inject ? (strlen(kIcons) + 1) : 0)
        + (add_hybrid27 ? (strlen(kHybrid27) + 1) : 0)
        + (existing ? strlen(existing) : 0) + 4;
    char *libraries = calloc(1, capacity);
    char *copy = existing ? strdup(existing) : NULL;
    out->values = calloc(count + 4 + GRANT_COUNT, sizeof(char *));
    if (!libraries || (existing && !copy) || !out->values) {
        free(libraries); free(copy); return ENOMEM;
    }
    size_t lib_len = 0;
    if (inject) {
        /* kSelf first so its constructor consumes the sandbox extension before
         * any other inserted image runs. Only insert the icon payload when it
         * is actually present: handing dyld a path that does not resolve is the
         * one mistake here that breaks every spawn on the system. */
        append_colon_lib(libraries, &lib_len, kSelf);
        if (add_icons) {
            int icons_ok = (known_has_icons >= 0) ? known_has_icons : file_exists(kIcons);
            if (icons_ok) append_colon_lib(libraries, &lib_len, kIcons);
        }
        if (add_hybrid27) append_colon_lib(libraries, &lib_len, kHybrid27);
    } else if (early_localauth) {
        /* Early-boot domestic passcode enforcement: insert ONLY System-volume
         * kSelf (plus kHybrid27 if armed). kSelf consumes the sandbox tokens
         * and dlopens l8localauth.dylib directly without TweakLoader/ElleKit. */
        if (file_exists(kSelf)) {
            append_colon_lib(libraries, &lib_len, kSelf);
        }
        if (add_hybrid27) append_colon_lib(libraries, &lib_len, kHybrid27);
    } else if (add_hybrid27) {
        /* Early-boot / session-independent hybrid27 injection (e.g. backboardd,
         * audiomxd, videocodecd spawned before Data mounts or before l8boot
         * enables .lhook_enabled). For xpcproxy, co-insert kSelf (still with
         * inject == 0, so zero tokens and zero tweak loading) because xpcproxy
         * rebuilds environ on posix_spawn(SETEXEC) and would otherwise drop
         * l8hybrid27.dylib before execing the target system daemon. */
        if (add_proxy_self && file_exists(kSelf)) {
            append_colon_lib(libraries, &lib_len, kSelf);
        }
        append_colon_lib(libraries, &lib_len, kHybrid27);
    }
    char *cursor = NULL;
    for (char *part = copy ? strtok_r(copy, ":", &cursor) : NULL;
         part; part = strtok_r(NULL, ":", &cursor)) {
        if (own_library(part, jbroot)) continue;
        append_colon_lib(libraries, &lib_len, part);
    }
    free(copy);
    if (lib_len > 0 && asprintf(&out->insert, "%s%s", kInsertKey, libraries) < 0) {
        out->insert = NULL; free(libraries); return ENOMEM;
    }
    free(libraries);

    if (inject || early_localauth) {
        if (asprintf(&out->root, "%s%s", kRootKey, jbroot) < 0) {
            out->root = NULL; return ENOMEM;
        }
    }
    if (inject) {
        char session_uuid[64] = {0};
        if (known_session_uuid && is_valid_uuid36(known_session_uuid)) {
            memcpy(session_uuid, known_session_uuid, 37);
        } else {
            errno = 0;
            if (!lhook_boot_id(session_uuid)) {
                session_uuid[0] = '\0';
                if (errno == EPERM || errno == EACCES) {
                    pthread_mutex_lock(&g_jbroot_mutex);
                    if (g_saved_session[0] != '\0') {
                        snprintf(session_uuid, sizeof(session_uuid), "%s", g_saved_session);
                    }
                    pthread_mutex_unlock(&g_jbroot_mutex);
                }
            }
        }
        if (is_valid_uuid36(session_uuid) &&
            asprintf(&out->session, "%s%s", kSessionKey, session_uuid) < 0) {
            out->session = NULL; return ENOMEM;
        }
    }

    /* Only where there is a loader (or early l8localauth.dylib) to dlopen. The
     * icon payload needs none of this, and the strip below drops any inherited
     * tokens rather than passing on a grant this spawn would not have minted. */
    int has_loader = 0;
    if (inject && jbroot) {
        if (known_has_loader >= 0) {
            has_loader = known_has_loader;
        } else {
            char loader[L8_JBROOT_SCRATCH_MAX];
            has_loader = (loader_path_for_root(jbroot, loader, sizeof(loader)) == 0 &&
                          file_exists(loader));
        }
    }
    int need_exec_grant = has_loader || early_localauth;
    if (((inject && (has_loader || add_hybrid27)) || early_localauth) && jbroot) {
        /* A sandboxed descendant may be unable to issue a new extension. The
         * inherited bearer (or the token captured before constructor scrub)
         * remains valid for this boot and this directory. */
        issue_file_fn issue = get_issue_file_fn();
        pthread_mutex_lock(&g_jbroot_mutex);
        const char *saved_tokens[GRANT_COUNT];
        for (size_t g = 0; g < GRANT_COUNT; g++) {
            saved_tokens[g] = g_saved_tokens[g];
        }
        pthread_mutex_unlock(&g_jbroot_mutex);

        int is_rh = 0;
        (void)l8_jbroot_is_valid_path(jbroot, &is_rh);
        char rw_target[L8_JBROOT_SCRATCH_MAX];
        int have_rw_target = need_exec_grant && is_rh &&
                             (resolve_roothide_rw_target(jbroot, rw_target, sizeof(rw_target)) == 0);

        for (size_t g = 0; g < GRANT_COUNT; g++) {
            const char *grant_target = jbroot;
            if (g == GRANT_EXEC_IDX && !need_exec_grant) {
                continue;
            }
            if (g == GRANT_DATA_RW_IDX) {
                if (!need_exec_grant || !is_rh) {
                    continue;
                }
                grant_target = have_rw_target ? rw_target : NULL;
            }
            char *fresh = (issue && grant_target) ? issue(kGrants[g].cls, grant_target, 0) : NULL;
            const char *token = fresh ? fresh : (inherited[g] ? inherited[g] : saved_tokens[g]);
            if (token && *token &&
                asprintf(&out->tokens[g], "%s%s", kGrants[g].key, token) < 0) {
                out->tokens[g] = NULL; free(fresh); return ENOMEM;
            }
            free(fresh);
        }
    }

    size_t used = 0;
    for (size_t i = 0; i < count; i++) {
        if (!strncmp(input[i], kInsertKey, INSERT_KEY_LEN) ||
            !strncmp(input[i], kRootKey, ROOT_KEY_LEN) ||
            !strncmp(input[i], kSessionKey, SESSION_KEY_LEN) ||
            grant_key(input[i]) >= 0) {
            continue;
        }
        if (!inject && (!strncmp(input[i], kSafeModeKey, SAFEMODE_KEY_LEN) ||
                        !strncmp(input[i], kMSSafeKey, MSSAFE_KEY_LEN))) {
            continue;
        }
        out->values[used++] = input[i];
    }
    if (out->insert) out->values[used++] = out->insert;
    if (out->root) out->values[used++] = out->root;
    if (out->session) out->values[used++] = out->session;
    for (size_t g = 0; g < GRANT_COUNT; g++)
        if (out->tokens[g]) out->values[used++] = out->tokens[g];
    return 0;
}

static int make_child_env_opts(char *const input[], int inject, int add_icons,
                               int add_proxy_self, int add_hybrid27,
                               const char *jbroot, struct child_env *out) {
    return make_child_env_with_facts(input, inject, add_icons, add_proxy_self,
                                     add_hybrid27, 0, jbroot, -1, -1, NULL, out);
}

static void hybrid27_pid1_console_checked(const char *fmt, const char *arg) {
    int saved_errno = errno;
    char buf[160];
    int n = arg ? snprintf(buf, sizeof(buf), fmt, arg) : snprintf(buf, sizeof(buf), "%s", fmt);
    if (n > 0) {
        if ((size_t)n >= sizeof(buf)) n = (int)sizeof(buf) - 1;
        write_console(buf, n);
    }
    errno = saved_errno;
}

static void hybrid27_pid1_console(const char *fmt, const char *arg) {
    int saved_errno = errno;
    if (getpid() != 1 ||
        !hybrid27_trusted_marker_at(kHybrid27Pid1Marker) ||
        !hybrid27_trusted_marker_at(kHybrid27TraceMarker)) {
        errno = saved_errno;
        return;
    }
    hybrid27_pid1_console_checked(fmt, arg);
    errno = saved_errno;
}

static __attribute__((unused)) int make_child_env(char *const input[], int inject,
                                                  const char *jbroot, struct child_env *out) {
    return make_child_env_opts(input, inject, inject, 0,
                               inject && hybrid27_should_inject(jbroot),
                               jbroot, out);
}

static void hybrid27_pid1_trace_spawn_enter_checked(const char *path, char *const argv[],
                                                    int inject, int add_h27, int denied) {
    static unsigned int g_h27_enter_logs = 0;
    if (__atomic_load_n(&g_h27_enter_logs, __ATOMIC_RELAXED) >= 300u ||
        __atomic_fetch_add(&g_h27_enter_logs, 1u, __ATOMIC_RELAXED) >= 300u) {
        return;
    }
    int saved_errno = errno;
    const char *base = path ? strrchr(path, '/') : NULL;
    const char *name = base ? (base + 1) : (path ? path : "(null)");
    const char *arg1 = (argv && argv[0] && argv[1]) ? argv[1] : "";
    char buf[192];
    int n = snprintf(buf, sizeof(buf), "[lhook-h27] > %s(%s) inj=%d h27=%d d=%d\n",
                     name, arg1, inject, add_h27, denied);
    if (n > 0) {
        if ((size_t)n >= sizeof(buf)) n = (int)sizeof(buf) - 1;
        hybrid27_pid1_trace_file(buf, n);
    }
    errno = saved_errno;
}

static void hybrid27_pid1_trace_spawn_rc_checked(const char *path, char *const argv[], int rc, pid_t cpid) {
    static unsigned int g_h27_post_logs = 0;
    if (__atomic_load_n(&g_h27_post_logs, __ATOMIC_RELAXED) >= 300u ||
        __atomic_fetch_add(&g_h27_post_logs, 1u, __ATOMIC_RELAXED) >= 300u) {
        return;
    }
    int saved_errno = errno;
    const char *base = path ? strrchr(path, '/') : NULL;
    const char *name = base ? (base + 1) : (path ? path : "(null)");
    const char *arg1 = (argv && argv[0] && argv[1]) ? argv[1] : "";
    char buf[192];
    int n = snprintf(buf, sizeof(buf), "[lhook-h27] < %s(%s) rc=%d pid=%d\n",
                     name, arg1, rc, (int)cpid);
    if (n > 0) {
        if ((size_t)n >= sizeof(buf)) n = (int)sizeof(buf) - 1;
        hybrid27_pid1_trace_file(buf, n);
    }
    errno = saved_errno;
}

static int envp_flag_truthy(char *const envp[], const char *key_eq) {
    if (!envp || !key_eq) return 0;
    size_t klen = strlen(key_eq);
    const char *val = NULL;
    for (int i = 0; envp[i]; i++) {
        if (strncmp(envp[i], key_eq, klen) == 0) {
            val = envp[i] + klen;
        }
    }
    return (val && val[0] != '\0' && strcmp(val, "0") != 0);
}

/* Stat-keyed cache for <jbroot>/etc/lhook.jetsam. PID 1 spawns constantly and
 * the answer only changes when the operator rewrites the file, so the file is
 * re-read only when (dev, ino, size, mtime, ctime, mode, uid) changes.
 *
 * The mutex guards the cache fields alone: lstat() and the file read run
 * outside it, so no filesystem work can serialize spawns or deadlock in PID 1. */
struct lhook_jetsam_cache {
    int valid;
    char path[L8_JBROOT_SCRATCH_MAX];
    dev_t dev;
    ino_t ino;
    off_t size;
    struct timespec mtime;
    struct timespec ctime;
    mode_t mode;
    uid_t uid;
    int value;
};

static pthread_mutex_t g_jetsam_cache_mutex = PTHREAD_MUTEX_INITIALIZER;
static struct lhook_jetsam_cache g_jetsam_cache = {0};

static int lhook_jetsam_cached_multiplier(const char *jbroot) {
    char path[L8_JBROOT_SCRATCH_MAX];
    if (!jbroot || l8_jbroot_join(path, sizeof(path), jbroot, LHOOK_JETSAM_REL) != 0) {
        return LHOOK_JETSAM_DEFAULT;
    }

    struct lhook_jetsam_cache snap;
    memset(&snap, 0, sizeof(snap));
    pthread_mutex_lock(&g_jetsam_cache_mutex);
    snap = g_jetsam_cache;
    pthread_mutex_unlock(&g_jetsam_cache_mutex);

    struct stat st;
    if (lstat(path, &st) != 0) {
        if (errno == ENOENT && snap.valid && strcmp(snap.path, path) == 0) {
            pthread_mutex_lock(&g_jetsam_cache_mutex);
            if (g_jetsam_cache.valid && strcmp(g_jetsam_cache.path, path) == 0) {
                g_jetsam_cache.valid = 0;
            }
            pthread_mutex_unlock(&g_jetsam_cache_mutex);
        }
        return LHOOK_JETSAM_DEFAULT;
    }

    if (snap.valid && strcmp(snap.path, path) == 0 &&
        snap.dev == st.st_dev && snap.ino == st.st_ino &&
        snap.size == st.st_size && snap.mode == st.st_mode &&
        snap.uid == st.st_uid &&
        same_timespec(snap.mtime, st.st_mtimespec) &&
        same_timespec(snap.ctime, st.st_ctimespec)) {
        return snap.value;
    }

    int val = LHOOK_JETSAM_DEFAULT;
    if (lhook_jetsam_read_at(path, &val, NULL, NULL) != 0) val = LHOOK_JETSAM_DEFAULT;

    pthread_mutex_lock(&g_jetsam_cache_mutex);
    if (l8_jbroot_copy_out(g_jetsam_cache.path, sizeof(g_jetsam_cache.path),
                           path, strlen(path)) == 0) {
        g_jetsam_cache.dev = st.st_dev;
        g_jetsam_cache.ino = st.st_ino;
        g_jetsam_cache.size = st.st_size;
        g_jetsam_cache.mtime = st.st_mtimespec;
        g_jetsam_cache.ctime = st.st_ctimespec;
        g_jetsam_cache.mode = st.st_mode;
        g_jetsam_cache.uid = st.st_uid;
        g_jetsam_cache.value = val;
        g_jetsam_cache.valid = 1;
    } else {
        g_jetsam_cache.valid = 0;
    }
    pthread_mutex_unlock(&g_jetsam_cache_mutex);
    return val;
}

static int spawn_common(int (*real)(pid_t *, const char *,
                                    const posix_spawn_file_actions_t *,
                                    const posix_spawnattr_t *, char *const *, char *const *),
                        pid_t *pid, const char *path,
                        const posix_spawn_file_actions_t *actions,
                        const posix_spawnattr_t *attr,
                        char *const argv[], char *const envp[]) {
    static unsigned int g_h27_spawn_logs = 0;
    int is_pid1 = (getpid() == 1);
#ifdef LHOOK_TEST_ASSUME_PID1
    /* Host tests cannot run as PID 1, but the jetsam hook is PID 1-only. */
    is_pid1 = 1;
#endif
    int hybrid27_pid1_on = hybrid27_trusted_marker_at(kHybrid27Pid1Marker);
    int hybrid27_trace_on = (is_pid1 && hybrid27_pid1_on)
                                ? hybrid27_trusted_marker_at(kHybrid27TraceMarker)
                                : 0;
    if (hybrid27_trace_on &&
        __atomic_load_n(&g_h27_spawn_logs, __ATOMIC_RELAXED) < 8u &&
        __atomic_fetch_add(&g_h27_spawn_logs, 1u, __ATOMIC_RELAXED) < 8u) {
        hybrid27_pid1_console_checked("[lhook-h27] spawn %s\n", path ? path : "(null)");
    }
    char jbroot[L8_JBROOT_SCRATCH_MAX];
    errno = 0;
    int have_root = (lhook_get_jbroot(jbroot, sizeof(jbroot), NULL) == 0);
    int jbroot_conflict = (!have_root && errno == EEXIST);
    char enable_path[L8_JBROOT_SCRATCH_MAX];
    char saved_session[64] = {0};
    pthread_mutex_lock(&g_jbroot_mutex);
    if (g_saved_session[0] != '\0') {
        snprintf(saved_session, sizeof(saved_session), "%s", g_saved_session);
    }
    pthread_mutex_unlock(&g_jbroot_mutex);
    char verified_session[64] = {0};
    int session_on = have_root &&
                     l8_jbroot_join(enable_path, sizeof(enable_path),
                                    jbroot, ".lhook_enabled") == 0 &&
                     session_active_at(enable_path, saved_session,
                                       verified_session, sizeof(verified_session));

    int hybrid27_pid1_active = !jbroot_conflict && hybrid27_pid1_on;
    int early_la_kind = lhook_early_localauth_target_kind(path, argv);
    int has_our_keys = env_has_our_keys(envp);
    if (!session_on && !hybrid27_pid1_active && !early_la_kind && !has_our_keys) {
        int rc = real(pid, path, actions, attr, argv, envp);
        if (hybrid27_trace_on) hybrid27_pid1_trace_spawn_rc_checked(path, argv, rc, pid ? *pid : -1);
        return rc;
    }

    int target_denied = denied_at(path, have_root ? jbroot : NULL);
    if (!target_denied && path) {
        struct stat st;
        if (stat(path, &st) == 0 && (st.st_mode & (S_ISUID | S_ISGID))) {
            target_denied = 1;
        }
    }
    int disable_tweaks = envp_flag_truthy(envp, "DISABLE_TWEAKS=");

    /* Deduplicate payload and hybrid27 marker checks within this spawn. */
    int known_has_loader = -1;
    int known_has_icons = -1;
    int h27_marker_checked = 0, h27_marker_ok = 0;
    int h27_dylib_checked = 0, h27_dylib_ok = 0;

    int inject = 0;
    if (session_on && !target_denied && !disable_tweaks) {
        char loader[L8_JBROOT_SCRATCH_MAX];
        known_has_loader = (jbroot[0] != '\0' &&
                            loader_path_for_root(jbroot, loader, sizeof(loader)) == 0 &&
                            file_exists(loader)) ? 1 : 0;
        if (known_has_loader) {
            inject = 1;
        } else {
            known_has_icons = file_exists(kIcons) ? 1 : 0;
            if (known_has_icons) {
                inject = 1;
            } else {
                h27_marker_checked = 1;
                h27_marker_ok = hybrid27_jbroot_marker_active(jbroot);
                if (h27_marker_ok) {
                    h27_dylib_checked = 1;
                    h27_dylib_ok = hybrid27_dylib_trusted();
                    inject = h27_dylib_ok;
                }
            }
        }
    }

    int add_icons = inject && path_is_iconservicesagent(path);
    int is_user_container_app = (path && lhook_extract_app_bundle(path, NULL, 0, NULL, 0) == 0);
    int h27_allowed_target = !is_user_container_app &&
                             (!disable_tweaks || hybrid27_is_boot_critical(path));
    int add_hybrid27 = 0;
    if (!jbroot_conflict && !target_denied && h27_allowed_target) {
        int h27_gate = hybrid27_pid1_active;
        if (!h27_gate && session_on) {
            if (!h27_marker_checked) {
                h27_marker_checked = 1;
                h27_marker_ok = hybrid27_jbroot_marker_active(jbroot);
            }
            h27_gate = h27_marker_ok;
        }
        if (h27_gate) {
            if (!h27_dylib_checked) {
                h27_dylib_checked = 1;
                h27_dylib_ok = hybrid27_dylib_trusted();
            }
            add_hybrid27 = h27_dylib_ok;
        }
    }
    int early_localauth = (!inject && !jbroot_conflict && !target_denied &&
                           !disable_tweaks && have_root && early_la_kind != 0 &&
                           lhook_early_localauth_enabled(jbroot, early_la_kind == 2, NULL, 0));
    int add_proxy_self = !inject && add_hybrid27 && path_is_xpcproxy(path);

    if (hybrid27_trace_on) hybrid27_pid1_trace_spawn_enter_checked(path, argv, inject, add_hybrid27, target_denied);

    /* Early-boot fast path. During launchd's own startup Data is not mounted,
     * so inject is false and there is nothing of ours to strip or insert
     * (unless hybrid27 or early domestic passcode loading is armed). Do not
     * allocate and do not rebuild the environment: just spawn. */
    if (!inject && !early_localauth && !add_hybrid27 && !has_our_keys) {
        int rc = real(pid, path, actions, attr, argv, envp);
        if (hybrid27_trace_on) hybrid27_pid1_trace_spawn_rc_checked(path, argv, rc, pid ? *pid : -1);
        return rc;
    }

    struct child_env child = {0};
    if (make_child_env_with_facts(envp, inject, add_icons, add_proxy_self, add_hybrid27,
                                  early_localauth, have_root ? jbroot : NULL, known_has_icons,
                                  known_has_loader, verified_session, &child) != 0) {
        /* Allocation failed. Spawn with the caller's unmodified environment
         * rather than failing the spawn: a failed spawn in PID 1 is far worse
         * than a missed injection. */
        free_child_env(&child);
        int rc = real(pid, path, actions, attr, argv, envp);
        if (hybrid27_trace_on) hybrid27_pid1_trace_spawn_rc_checked(path, argv, rc, pid ? *pid : -1);
        return rc;
    }
    if (inject) trace(jbroot, "[lhook] injecting %s\n", path ? path : "(null)");
    int rc = real(pid, path, actions, attr, argv, child.values);
    free_child_env(&child);
    /* Scale the new child's jetsam limit now: posix_spawn() has created the
     * process and this is the only point where its pid is known. Skipped for
     * POSIX_SPAWN_SETEXEC, which replaces the caller instead of forking.
     * Never allowed to fail the spawn or disturb its rc/errno. */
    if (is_pid1 && rc == 0 && pid != NULL && *pid > 0 &&
        inject && !target_denied && have_root) {
        int saved_errno = errno;
        short spawn_flags = 0;
        int do_apply = 1;
        if (attr != NULL && *attr != NULL &&
            posix_spawnattr_getflags(attr, &spawn_flags) == 0 &&
            (spawn_flags & POSIX_SPAWN_SETEXEC) != 0) {
            do_apply = 0;
        }
        if (do_apply) {
            int mult = lhook_jetsam_cached_multiplier(jbroot);
            if (mult > LHOOK_JETSAM_MIN) (void)lhook_jetsam_apply(*pid, mult);
        }
        errno = saved_errno;
    }
    if (hybrid27_trace_on) hybrid27_pid1_trace_spawn_rc_checked(path, argv, rc, pid ? *pid : -1);
    return rc;
}

static int my_posix_spawn(pid_t *pid, const char *path,
                          const posix_spawn_file_actions_t *actions,
                          const posix_spawnattr_t *attr,
                          char *const argv[], char *const envp[]) {
    return spawn_common(posix_spawn, pid, path, actions, attr, argv, envp);
}

static int my_posix_spawnp(pid_t *pid, const char *path,
                           const posix_spawn_file_actions_t *actions,
                           const posix_spawnattr_t *attr,
                           char *const argv[], char *const envp[]) {
    return spawn_common(posix_spawnp, pid, path, actions, attr, argv, envp);
}

static pthread_mutex_t g_pid1_mempath_mutex = PTHREAD_MUTEX_INITIALIZER;
static int g_pid1_mempath_set = 0;
static char g_pid1_mempath[1025];

static int lhook_serve_sysctl_str(const char *val, void *oldp, size_t *oldlenp) {
    if (!oldlenp) {
        errno = EINVAL;
        return -1;
    }
    size_t need = strlen(val) + 1;
    if (!oldp) {
        *oldlenp = need;
        errno = 0;
        return 0;
    }
    if (*oldlenp < need) {
        *oldlenp = need;
        errno = ENOMEM;
        return -1;
    }
    memcpy(oldp, val, need);
    *oldlenp = need;
    errno = 0;
    return 0;
}

static int my_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                           void *newp, size_t newlen) {
#ifdef LHOOK_TEST_SYSCTLBYNAME
    int rc = LHOOK_TEST_SYSCTLBYNAME(name, oldp, oldlenp, newp, newlen);
#else
    int rc = sysctlbyname(name, oldp, oldlenp, newp, newlen);
#endif
    int saved_errno = errno;
    if (rc == 0 || saved_errno != ENOENT || !name) {
        errno = saved_errno;
        return rc;
    }
    int is_product = (strcmp(name, "hw.jetsam_properties_product_type") == 0);
    int is_mempath = (!is_product && strcmp(name, "hw.mempath") == 0);
    if (!is_product && !is_mempath) {
        errno = saved_errno;
        return -1;
    }
    if (!hybrid27_trusted_marker_at(kHybrid27Pid1Marker) &&
        !hybrid27_jbroot_marker_active(NULL)) {
        errno = saved_errno;
        return -1;
    }
    if (is_product) {
        if (newp != NULL) {
            errno = saved_errno;
            return -1;
        }
        /* 24B156 /sbin/launchd builds com.apple.jetsamproperties.<product>.plist
         * directly from this OID (board product name, not hw.machine). */
        int res = lhook_serve_sysctl_str("D431", oldp, oldlenp);
        if (res == 0) {
            hybrid27_pid1_console("[lhook-h27] sysctl %s -> D431\n", name);
        }
        return res;
    }
    if (newp != NULL) {
        if (newlen == 0) {
            errno = EINVAL;
            return -1;
        }
        if (newlen > 1024) {
            errno = EOVERFLOW;
            return -1;
        }
        if (oldp != NULL || oldlenp != NULL) {
            char prev[1025];
            pthread_mutex_lock(&g_pid1_mempath_mutex);
            snprintf(prev, sizeof(prev), "%s", g_pid1_mempath_set ? g_pid1_mempath : "1");
            pthread_mutex_unlock(&g_pid1_mempath_mutex);
            if (lhook_serve_sysctl_str(prev, oldp, oldlenp) != 0) {
                return -1;
            }
        }
        pthread_mutex_lock(&g_pid1_mempath_mutex);
        memcpy(g_pid1_mempath, newp, newlen);
        g_pid1_mempath[newlen] = '\0';
        g_pid1_mempath_set = 1;
        pthread_mutex_unlock(&g_pid1_mempath_mutex);
        hybrid27_pid1_console("[lhook-h27] sysctl %s\n", name);
        errno = 0;
        return 0;
    }
    char cur[1025];
    pthread_mutex_lock(&g_pid1_mempath_mutex);
    snprintf(cur, sizeof(cur), "%s", g_pid1_mempath_set ? g_pid1_mempath : "1");
    pthread_mutex_unlock(&g_pid1_mempath_mutex);
    int res = lhook_serve_sysctl_str(cur, oldp, oldlenp);
    if (res == 0) {
        hybrid27_pid1_console("[lhook-h27] sysctl %s\n", name);
    }
    return res;
}

static int my_fchownat(int dirfd, const char *path, uid_t owner, gid_t group, int flag) {
#ifdef LHOOK_TEST_FCHOWNAT
    int rc = LHOOK_TEST_FCHOWNAT(dirfd, path, owner, group, flag);
#else
    int rc = fchownat(dirfd, path, owner, group, flag);
#endif
    int saved_errno = errno;
    if (rc == 0 || saved_errno != EINVAL || (flag & ~AT_SYMLINK_NOFOLLOW) == 0) {
        errno = saved_errno;
        return rc;
    }
    if (getpid() != 1 || !hybrid27_trusted_marker_at(kHybrid27Pid1Marker)) {
        errno = saved_errno;
        return rc;
    }
    int retry_flag = flag & AT_SYMLINK_NOFOLLOW;
#ifdef LHOOK_TEST_FCHOWNAT
    int retry_rc = LHOOK_TEST_FCHOWNAT(dirfd, path, owner, group, retry_flag);
#else
    int retry_rc = fchownat(dirfd, path, owner, group, retry_flag);
#endif
    int retry_errno = errno;
    if (retry_rc == 0 && hybrid27_trusted_marker_at(kHybrid27TraceMarker)) {
        hybrid27_pid1_console("[lhook-h27] fchownat retry ok %s\n", path ? path : "(null)");
    }
    errno = retry_errno;
    return retry_rc;
}

extern void abort_with_reason(uint32_t reason_namespace, uint64_t reason_code,
                              const char *reason_string, uint64_t reason_flags) __attribute__((noreturn));

static void my_abort_with_reason(uint32_t ns, uint64_t code,
                                 const char *reason, uint64_t flags) {
    if (getpid() == 1 &&
        hybrid27_trusted_marker_at(kHybrid27Pid1Marker) &&
        hybrid27_trusted_marker_at(kHybrid27TraceMarker)) {
        char buf[256];
        int n = snprintf(buf, sizeof(buf), "[lhook-h27] ABORT ns=%u code=%llu flags=%llu reason=%s\n",
                         ns, (unsigned long long)code, (unsigned long long)flags,
                         reason ? reason : "(null)");
        if (n > 0) {
            if ((size_t)n >= sizeof(buf)) n = (int)sizeof(buf) - 1;
            write_console(buf, n);
            hybrid27_pid1_trace_file(buf, n);
        }
    }
    abort_with_reason(ns, code, reason, flags);
}

#if (defined(TARGET_OS_IPHONE) && TARGET_OS_IPHONE) || defined(LHOOK_TEST_CRASH_HANDLER)
#ifdef __arm64e__
#include <ptrauth.h>
#endif

static char g_h27_altstack[32768];

struct h27_sig_buf {
    char data[512];
    size_t len;
};

static void h27_sig_putc(struct h27_sig_buf *b, char c) {
    if (b->len < sizeof(b->data)) {
        b->data[b->len++] = c;
    }
}

static void h27_sig_puts(struct h27_sig_buf *b, const char *s) {
    if (!s) return;
    while (*s && b->len < sizeof(b->data)) {
        b->data[b->len++] = *s++;
    }
}

static void h27_sig_put_dec(struct h27_sig_buf *b, int64_t val) {
    uint64_t u;
    if (val < 0) {
        h27_sig_putc(b, '-');
        u = (uint64_t)(-(val + 1)) + 1ULL;
    } else {
        u = (uint64_t)val;
    }
    if (u == 0) {
        h27_sig_putc(b, '0');
        return;
    }
    char tmp[24];
    size_t n = 0;
    while (u > 0 && n < sizeof(tmp)) {
        tmp[n++] = (char)('0' + (u % 10ULL));
        u /= 10ULL;
    }
    while (n > 0) h27_sig_putc(b, tmp[--n]);
}

static void h27_sig_put_hex64(struct h27_sig_buf *b, uint64_t val) {
    static const char kHex[] = "0123456789abcdef";
    h27_sig_puts(b, "0x");
    int started = 0;
    for (int shift = 60; shift >= 0; shift -= 4) {
        unsigned nibble = (unsigned)((val >> shift) & 0xfULL);
        if (nibble != 0 || started || shift == 0) {
            started = 1;
            h27_sig_putc(b, kHex[nibble]);
        }
    }
}

static void h27_sig_flush(struct h27_sig_buf *b) {
    if (b->len > 0) {
        int n = (int)b->len;
        write_console(b->data, n);
        hybrid27_pid1_trace_file(b->data, n);
        b->len = 0;
    }
}

/* Strictly async-signal-safe crash reporter: stack buffer formatting + raw
 * open/write/close + _exit() only (no snprintf, dladdr, dyld locks, or raise). */
static void hybrid27_pid1_crash_handler(int sig, siginfo_t *si, void *uctx) {
    ucontext_t *uc = (ucontext_t *)uctx;
    uint64_t pc = 0, lr = 0, fp = 0, x0 = 0, x1 = 0, x2 = 0, x3 = 0;
    if (uc && uc->uc_mcontext) {
#if defined(__aarch64__)
        pc = (uint64_t)__darwin_arm_thread_state64_get_pc(uc->uc_mcontext->__ss);
        lr = (uint64_t)__darwin_arm_thread_state64_get_lr(uc->uc_mcontext->__ss);
        fp = (uint64_t)__darwin_arm_thread_state64_get_fp(uc->uc_mcontext->__ss);
        x0 = uc->uc_mcontext->__ss.__x[0];
        x1 = uc->uc_mcontext->__ss.__x[1];
        x2 = uc->uc_mcontext->__ss.__x[2];
        x3 = uc->uc_mcontext->__ss.__x[3];
#endif
    }
    struct h27_sig_buf b;
    b.len = 0;
    h27_sig_puts(&b, "[lhook-h27] SIGNAL sig=");
    h27_sig_put_dec(&b, (int64_t)sig);
    h27_sig_puts(&b, " code=");
    h27_sig_put_dec(&b, (int64_t)(si ? si->si_code : 0));
    h27_sig_puts(&b, " addr=");
    h27_sig_put_hex64(&b, (uint64_t)(uintptr_t)(si ? si->si_addr : NULL));
    h27_sig_puts(&b, "\n[lhook-h27]   pc=");
    h27_sig_put_hex64(&b, pc);
    h27_sig_puts(&b, " lr=");
    h27_sig_put_hex64(&b, lr);
    h27_sig_puts(&b, "\n[lhook-h27]   x0=");
    h27_sig_put_hex64(&b, x0);
    h27_sig_puts(&b, " x1=");
    h27_sig_put_hex64(&b, x1);
    h27_sig_puts(&b, " x2=");
    h27_sig_put_hex64(&b, x2);
    h27_sig_puts(&b, " x3=");
    h27_sig_put_hex64(&b, x3);
    h27_sig_puts(&b, " fp=");
    h27_sig_put_hex64(&b, fp);
    h27_sig_putc(&b, '\n');
    h27_sig_flush(&b);

    uint64_t cur_fp = fp;
    for (int f = 0; f < 16 && cur_fp >= 0x100000000ULL && (cur_fp & 7ULL) == 0; f++) {
        uint64_t *pair = (uint64_t *)(uintptr_t)cur_fp;
        uint64_t next_fp = pair[0];
        uint64_t ret_pc = pair[1];
#ifdef __arm64e__
        ret_pc = (uint64_t)(uintptr_t)ptrauth_strip((void *)(uintptr_t)ret_pc, ptrauth_key_return_address);
#endif
        if (ret_pc == 0) break;
        h27_sig_puts(&b, "[lhook-h27]   #");
        h27_sig_put_dec(&b, (int64_t)f);
        h27_sig_putc(&b, ' ');
        h27_sig_put_hex64(&b, ret_pc);
        h27_sig_putc(&b, '\n');
        h27_sig_flush(&b);
        if (next_fp <= cur_fp || (next_fp - cur_fp) > 0x100000ULL) break;
        cur_fp = next_fp;
    }

    _exit(128 + (sig & 0x7f));
}

static void hybrid27_pid1_install_crash_handler(void) {
    if (getpid() != 1 ||
        !hybrid27_trusted_marker_at(kHybrid27Pid1Marker) ||
        !hybrid27_trusted_marker_at(kHybrid27TraceMarker)) {
        return;
    }
    stack_t ss;
    ss.ss_sp = g_h27_altstack;
    ss.ss_size = sizeof(g_h27_altstack);
    ss.ss_flags = 0;
    (void)sigaltstack(&ss, NULL);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sigemptyset(&sa.sa_mask);
    sa.sa_sigaction = hybrid27_pid1_crash_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    static const int sigs[] = { SIGTRAP, SIGSEGV, SIGBUS, SIGILL, SIGABRT, SIGSYS, SIGFPE };
    for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++) {
        (void)sigaction(sigs[i], &sa, NULL);
    }
}
#endif

#if !defined(LHOOK_NO_CONSTRUCTOR) && defined(TARGET_OS_IPHONE) && TARGET_OS_IPHONE
extern uint64_t _os_assert_log(uint64_t code);
extern void __assert_rtn(const char *func, const char *file, int line, const char *expr) __attribute__((noreturn));

static void my_assert_rtn(const char *func, const char *file, int line, const char *expr) {
    if (getpid() == 1 &&
        hybrid27_trusted_marker_at(kHybrid27Pid1Marker) &&
        hybrid27_trusted_marker_at(kHybrid27TraceMarker)) {
        char buf[320];
        int n = snprintf(buf, sizeof(buf),
                         "[lhook-h27] __assert_rtn func=%s file=%s:%d expr=%s\n",
                         func ? func : "?", file ? file : "?", line, expr ? expr : "?");
        if (n > 0) {
            if ((size_t)n >= sizeof(buf)) n = (int)sizeof(buf) - 1;
            write_console(buf, n);
            hybrid27_pid1_trace_file(buf, n);
        }
    }
    __assert_rtn(func, file, line, expr);
}

static uint64_t my_os_assert_log(uint64_t code) {
    if (getpid() == 1 &&
        hybrid27_trusted_marker_at(kHybrid27Pid1Marker) &&
        hybrid27_trusted_marker_at(kHybrid27TraceMarker)) {
        uintptr_t lr = (uintptr_t)__builtin_return_address(0);
#ifdef __arm64e__
        lr = (uintptr_t)ptrauth_strip((void *)lr, ptrauth_key_return_address);
#endif
        intptr_t slide = _dyld_get_image_vmaddr_slide(0);
        uint64_t unslid = (uint64_t)lr - (uint64_t)slide;
        char buf[224];
        int n = snprintf(buf, sizeof(buf),
                         "[lhook-h27] _os_assert_log code=0x%llx lr=0x%llx unslid=0x%llx\n",
                         (unsigned long long)code, (unsigned long long)lr,
                         (unsigned long long)unslid);
        if (n > 0) {
            if ((size_t)n >= sizeof(buf)) n = (int)sizeof(buf) - 1;
            write_console(buf, n);
            hybrid27_pid1_trace_file(buf, n);
        }
    }
    return _os_assert_log(code);
}
#endif

DYLD_INTERPOSE(my_posix_spawn,  posix_spawn)
DYLD_INTERPOSE(my_posix_spawnp, posix_spawnp)
DYLD_INTERPOSE(my_sysctlbyname, sysctlbyname)
DYLD_INTERPOSE(my_fchownat,     fchownat)
DYLD_INTERPOSE(my_abort_with_reason, abort_with_reason)
#if !defined(LHOOK_NO_CONSTRUCTOR) && defined(TARGET_OS_IPHONE) && TARGET_OS_IPHONE
DYLD_INTERPOSE(my_os_assert_log, _os_assert_log)
DYLD_INTERPOSE(my_assert_rtn, __assert_rtn)
#endif

/* Save bearer tokens into process-local memory before scrub_child_env() removes
 * them from environ, so sandboxed parents like xpcproxy can still propagate grants
 * to allowed descendants without exposing tokens in environ. */
static void save_child_tokens(void) {
    pthread_mutex_lock(&g_jbroot_mutex);
    for (size_t g = 0; g < GRANT_COUNT; g++) {
        char name[64];
        size_t length = kGrants[g].key_len - 1;
        if (length >= sizeof name) continue;
        memcpy(name, kGrants[g].key, length);
        name[length] = '\0';
        const char *token = getenv(name);
        if (token && *token && !g_saved_tokens[g]) {
            g_saved_tokens[g] = strdup(token);
        }
    }
    pthread_mutex_unlock(&g_jbroot_mutex);
}

static void scrub_child_env(const char *jbroot) {
    for (size_t g = 0; g < GRANT_COUNT; g++) {
        char name[64];
        size_t length = kGrants[g].key_len - 1;
        if (length >= sizeof name) continue;
        memcpy(name, kGrants[g].key, length);
        name[length] = '\0';
        unsetenv(name);
    }
    unsetenv(L8_JBROOT_ENV_ROOT);
    int is_rh_scrub = 0;
    if (jbroot && jbroot[0] != '\0' && l8_jbroot_is_valid_path(jbroot, &is_rh_scrub) && is_rh_scrub) {
        unsetenv("_SafeMode");
        unsetenv("_MSSafeMode");
    }
    unsetenv(LHOOK_SESSION_ENV_KEY);

    const char *existing = getenv("DYLD_INSERT_LIBRARIES");
    if (!existing) return;
    size_t cap = strlen(existing) + 1;
    char *copy = strdup(existing);
    char *clean = calloc(1, cap);
    if (!copy || !clean) {
        free(copy);
        free(clean);
        return;
    }

    int removed_any = 0;
    size_t clean_len = 0;
    char *cursor = NULL;
    for (char *part = strtok_r(copy, ":", &cursor); part; part = strtok_r(NULL, ":", &cursor)) {
        if (own_library(part, jbroot)) {
            removed_any = 1;
            continue;
        }
        append_colon_lib(clean, &clean_len, part);
    }

    if (removed_any) {
        if (clean_len > 0) {
            setenv("DYLD_INSERT_LIBRARIES", clean, 1);
        } else {
            unsetenv("DYLD_INSERT_LIBRARIES");
        }
    }
    free(copy);
    free(clean);
}

static pthread_once_t g_consume_once = PTHREAD_ONCE_INIT;
static consume_fn g_consume_fn = NULL;

static void resolve_consume_once(void) {
    g_consume_fn = (consume_fn)dlsym(RTLD_DEFAULT, "sandbox_extension_consume");
}

/* Consume one of the minted extensions. 0 if it was consumed or was never
 * offered, -1 if it was offered and refused. */
static int consume_grant(size_t g) {
    char name[64];
    size_t length = kGrants[g].key_len - 1; /* without '=' */
    if (length >= sizeof name) return 0;
    memcpy(name, kGrants[g].key, length);
    name[length] = '\0';

    pthread_mutex_lock(&g_jbroot_mutex);
    const char *saved = g_saved_tokens[g];
    pthread_mutex_unlock(&g_jbroot_mutex);

    const char *token = (saved && *saved) ? saved : getenv(name);
    if (!token || !*token) return 0;
    pthread_once(&g_consume_once, resolve_consume_once);
    if (g_consume_fn && g_consume_fn(token) >= 0) return 0;
    os_log_error(OS_LOG_DEFAULT, "Liter8: sandbox grant %{public}s failed pid=%d",
                 kGrants[g].cls, getpid());
    return -1;
}

static int env_flag_truthy(const char *name) {
    const char *v = getenv(name);
    return (v && v[0] != '\0' && strcmp(v, "0") != 0);
}

/* Mirror upstream roothider_main.c redirect_paths() for binaries executing from
 * inside <jbroot> in RootHide mode: redirect CFFIXED_USER_HOME into <jbroot> so
 * jailbreak CLI tools/apps never pollute stock /var/root or /var/mobile, and
 * move a launchd-spawned cwd from "/" to <jbroot>. Never affects Apple system
 * binaries or containerized App Store apps. */
static void redirect_roothide_paths(const char *jbroot) {
    if (!jbroot || jbroot[0] == '\0') return;

    char exec_path[L8_JBROOT_SCRATCH_MAX];
    uint32_t exec_sz = (uint32_t)sizeof(exec_path);
    if (_NSGetExecutablePath(exec_path, &exec_sz) != 0) return;

    char real_exe[PATH_MAX];
    char real_root[PATH_MAX];
    if (!realpath(exec_path, real_exe) || !realpath(jbroot, real_root)) return;

    size_t rlen = l8_jbroot_trimmed_len(real_root);
    if (strncmp(real_exe, real_root, rlen) != 0 || real_exe[rlen] != '/') {
        return;
    }

    if (!issetugid()) {
        const char *cffe = getenv("CFFIXED_USER_HOME");
        static const char k_priv_data[] = "/private/var/mobile/Containers/Data/";
        static const char k_var_data[]  = "/var/mobile/Containers/Data/";
        int containerized = (cffe &&
                             (strncmp(cffe, k_priv_data, sizeof(k_priv_data) - 1) == 0 ||
                              strncmp(cffe, k_var_data, sizeof(k_var_data) - 1) == 0));
        if (!containerized) {
            const char *homedir = NULL;
            struct passwd *pw = getpwuid(geteuid());
            if (pw && pw->pw_dir && pw->pw_dir[0] == '/') {
                homedir = pw->pw_dir;
            }
            if (!homedir) {
                homedir = "/var/empty";
            }
            if (strncmp(homedir, jbroot, strlen(jbroot)) != 0 &&
                strncmp(homedir, real_root, rlen) != 0) {
                char newhome[PATH_MAX];
                if (l8_jbroot_join(newhome, sizeof(newhome), jbroot, homedir) == 0) {
                    setenv("CFFIXED_USER_HOME", newhome, 1);
                }
            }
        }
    }

    if (getppid() == 1) {
        char cwd[PATH_MAX];
        if (getcwd(cwd, sizeof(cwd)) != NULL && strcmp(cwd, "/") == 0) {
            (void)chdir(jbroot);
        }
    }
}

/* This entry point is also used by the standalone sandbox regression test.
 * A failure leaves the host running without tweaks; it never aborts launch. */
int liter8_load_tweaks(void) {
    if (getpid() == 1) return 0;

    int safe_mode_env = env_flag_truthy("_SafeMode") || env_flag_truthy("_MSSafeMode") ||
                        env_flag_truthy("DISABLE_TWEAKS");

    pthread_mutex_lock(&g_jbroot_mutex);
    g_saved_session[0] = '\0';
    pthread_mutex_unlock(&g_jbroot_mutex);

    char env_session[64] = {0};
    const char *raw_session = getenv(LHOOK_SESSION_ENV_KEY);
    if (raw_session && strlen(raw_session) < sizeof(env_session)) {
        snprintf(env_session, sizeof(env_session), "%s", raw_session);
    }

    int is_ugid = issetugid();
    if (!is_ugid) {
        save_child_tokens();
    }

    char jbroot[L8_JBROOT_SCRATCH_MAX];
    int is_roothide = 0;
    int have_root = (lhook_get_jbroot(jbroot, sizeof(jbroot), &is_roothide) == 0);

    /* Remove Liter8's internal propagation variables and System insert paths from
     * environ before TweakLoader/tweaks or main() observe the child environment. */
    scrub_child_env(have_root ? jbroot : NULL);
    if (is_ugid) return 0;

    /* Read first: the checks below are themselves reads of <jbroot>. Deciding
     * before consuming it cost injection in every profile that denies the
     * jailbreak tree until the extension lands; measured on 24B5099f,
     * iconservicesagent logged "deny(1) file-read-data /var/jb/.lhook_enabled"
     * and loaded nothing. The executable grant stays withheld until there is
     * something to dlopen, which was the point of gating at all. */
    if (consume_grant(GRANT_READ_IDX) != 0) return -1;
    if (is_roothide) {
        /* Secondary AppGroup /var read-write grant; non-fatal if absent/refused. */
        (void)consume_grant(GRANT_DATA_RW_IDX);
    }
    if (!have_root) return 0;

    if (is_roothide) {
        redirect_roothide_paths(jbroot);
    }

    if (safe_mode_env) {
        return 0;
    }
    char safe_mode_path[L8_JBROOT_SCRATCH_MAX];
    if (l8_jbroot_join(safe_mode_path, sizeof(safe_mode_path), jbroot, ".safe_mode") == 0 &&
        file_exists(safe_mode_path)) {
        return 0;
    }

    const char *prog = getprogname();
    if (!prog) return 0;
    if (!strcmp(prog, "xpcproxy")) {
        /* Sandboxed xpcproxy processes cannot query kern.bootsessionuuid, so
         * validate and preserve LITER8_BOOT_SESSION before returning so
         * spawn_common() propagates injection to its SETEXEC target. */
        char enable_path[L8_JBROOT_SCRATCH_MAX];
        char verified_session[64] = {0};
        if (l8_jbroot_join(enable_path, sizeof(enable_path), jbroot, ".lhook_enabled") == 0 &&
            session_active_at(enable_path, env_session,
                              verified_session, sizeof(verified_session))) {
            pthread_mutex_lock(&g_jbroot_mutex);
            snprintf(g_saved_session, sizeof(g_saved_session), "%s", verified_session);
            pthread_mutex_unlock(&g_jbroot_mutex);
        }
        return 0;
    }

    char exec_path[L8_JBROOT_SCRATCH_MAX];
    uint32_t exec_sz = (uint32_t)sizeof(exec_path);
    const char *target = (_NSGetExecutablePath(exec_path, &exec_sz) == 0) ? exec_path : prog;
    if (denied_at(target, jbroot) || denied_at(prog, jbroot)) return 0;

    char enable_path[L8_JBROOT_SCRATCH_MAX];
    char verified_session[64] = {0};
    if (l8_jbroot_join(enable_path, sizeof(enable_path), jbroot, ".lhook_enabled") != 0 ||
        !session_active_at(enable_path, env_session,
                           verified_session, sizeof(verified_session))) {
        int early_kind = lhook_early_localauth_prog_kind(prog);
        char localauth_dylib[L8_JBROOT_SCRATCH_MAX];
        if (early_kind == 0 ||
            !lhook_early_localauth_enabled(jbroot, early_kind == 2,
                                           localauth_dylib, sizeof(localauth_dylib))) {
            return 0;
        }
        (void)consume_grant(GRANT_EXEC_IDX);
        if (!dlopen(localauth_dylib, RTLD_NOW | RTLD_GLOBAL)) {
            os_log_error(OS_LOG_DEFAULT,
                         "Liter8: early l8localauth load failed pid=%d %{public}s",
                         getpid(), dlerror());
            return -2;
        }
        os_log_debug(OS_LOG_DEFAULT,
                     "Liter8: early l8localauth loaded pid=%d executable=%{public}s",
                     getpid(), prog);
        return 1;
    }

    pthread_mutex_lock(&g_jbroot_mutex);
    snprintf(g_saved_session, sizeof(g_saved_session), "%s", verified_session);
    pthread_mutex_unlock(&g_jbroot_mutex);

    char loader[L8_JBROOT_SCRATCH_MAX];
    if (loader_path_for_root(jbroot, loader, sizeof(loader)) != 0 || !file_exists(loader)) {
        return 0;
    }

    /* Only matters to profiles that check file-map-executable, so a refusal is
     * logged and the load continues. */
    (void)consume_grant(GRANT_EXEC_IDX);

    /* CRITICAL for upstream RootHide: roothideinit.dylib's constructor uses
     * dladdr() on itself and asserts is_jbroot_name(basename_r(jbroot)).
     * Preloading it by its canonical .jbroot-<16HEX> path before TweakLoader
     * prevents dyld from recording an unresolved @loader_path/.jbroot/ path
     * and aborting the process. */
    if (is_roothide) {
        char rh_init[L8_JBROOT_SCRATCH_MAX];
        if (roothideinit_path_for_root(jbroot, rh_init, sizeof(rh_init)) == 0 &&
            file_exists(rh_init)) {
            if (!dlopen(rh_init, RTLD_NOW | RTLD_GLOBAL)) {
                os_log_error(OS_LOG_DEFAULT, "Liter8: roothideinit load failed pid=%d %{public}s",
                             getpid(), dlerror());
            }
        }
    }

    if (!dlopen(loader, RTLD_NOW | RTLD_GLOBAL)) {
        os_log_error(OS_LOG_DEFAULT, "Liter8: ElleKit load failed pid=%d %{public}s", getpid(), dlerror());
        return -2;
    }
    os_log_debug(OS_LOG_DEFAULT, "Liter8: ElleKit loaded pid=%d executable=%{public}s", getpid(), prog);
    return 1;
}

#ifndef LHOOK_NO_CONSTRUCTOR
__attribute__((constructor))
static void lhook_init(void) {
    (void)liter8_load_tweaks();
    pid_t pid = getpid();
    int debug = debug_enabled();
    if (pid != 1 && !debug) return;
    char message[64];
    int length = build_message(message, (int)sizeof(message));
    if (debug) write_console(message, length);
    if (pid == 1) {
#if defined(TARGET_OS_IPHONE) && TARGET_OS_IPHONE
        hybrid27_pid1_install_crash_handler();
#endif
        hybrid27_pid1_console("[lhook-h27] pid=1 init\n", NULL);
    }
    if (try_write_marker(message, length) || pid != 1) return;
    pthread_t thread;
    pthread_attr_t attr;
    if (pthread_attr_init(&attr) != 0) return;
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    (void)pthread_create(&thread, &attr, marker_thread, NULL);
    pthread_attr_destroy(&attr);
}
#endif
