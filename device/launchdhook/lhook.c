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
static const struct grant { const char *key; const char *cls; } kGrants[] = {
    { "LITER8_SANDBOX_READ_TOKEN=",    "com.apple.app-sandbox.read" },
    { "LITER8_SANDBOX_EXEC_TOKEN=",    "com.apple.sandbox.executable" },
    { "LITER8_SANDBOX_DATA_RW_TOKEN=", "com.apple.app-sandbox.read-write" },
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
 * etc/lhook.deny. usermanagerd main() calls os_log_set_client_type(1, 0) which traps
 * with brk #1 if any os_log executes before main() via lhook or libinjector.dylib
 * (measured 22H390), so it must remain unconditionally denied even on selective
 * upgrades where etc/lhook.deny predates this list. */
static const char *kHardDeny[] = {
    "launchd", "amfid", "trustd", "securityd", "configd",
    "notifyd", "logd", "opendirectoryd", "keybagd", "watchdogd",
    "usermanagerd",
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
        if (!lhook_session_enabled_at(enable_path)) return 0;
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
    if (!path || !path[0] || access(path, F_OK) != 0) {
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

static int resolve_roothide_rw_target(const char *jbroot, char *out, size_t out_size) {
    if (!jbroot || jbroot[0] == '\0' || !out || out_size == 0) {
        return -1;
    }
    if (l8_jbroot_discover_secondary(jbroot, out, out_size) == 0) {
        return 0;
    }
    if (errno != ENOENT) {
        /* Fail closed if AppGroup has a foreign/invalid .jbroot-* conflict. */
        return -1;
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

/* Guard #3. With no payload present there is nothing to inject, and injecting kSelf alone
 * would spread the interposer with no effect.
 *
 * Both payloads count, not just the loader. The icon payload is inserted directly and
 * works on its own, so a device with it installed and no ElleKit still has a reason to
 * inject: measured on n104, where provisioning installs systemhook.dylib but nothing
 * installs <jbroot>/usr/lib/TweakLoader.dylib, so gating on the loader alone left
 * iconservicesagent unpatched and every rootless icon blank. */
static int any_payload_exists(const char *jbroot) {
    char loader[L8_JBROOT_SCRATCH_MAX];
    int has_loader = (jbroot && loader_path_for_root(jbroot, loader, sizeof(loader)) == 0 &&
                      file_exists(loader));
    return has_loader || file_exists(kIcons) || hybrid27_should_inject(jbroot);
}

static int name_in(const char **list, const char *name) {
    for (int i = 0; list[i]; i++)
        if (strcmp(name, list[i]) == 0) return 1;
    return 0;
}

/* Read the tunable denylist and test one name against it.
 *
 * The file is re-read per spawn rather than cached. That is deliberate: a cache needs
 * invalidation and a lock, launchd is multithreaded, and a locking bug in the spawn path
 * of PID 1 is far more expensive than a few microseconds of file read. It is also only
 * ever reached once injection is enabled, which cannot happen before Data is mounted,
 * so it never runs during early boot.
 *
 * Format: one process name per line. Blank lines and lines starting with # are ignored,
 * so the file can document itself.
 *
 * Returns 1 deny, 0 allow, -1 if the file is absent and the caller should use the default.
 */
static int denied_by_file_at(const char *name, const char *deny_path) {
    FILE *file = fopen(deny_path, "r");
    if (!file) return -1;

    char line[256];
    int result = 0;
    int continuation = 0;
    while (fgets(line, sizeof line, file)) {
        /* A line longer than the buffer comes back in fragments, and fgets gives no
         * indication that it did. Without tracking that, the tail of a long comment
         * would be treated as a line of its own: a comment ending in a process name
         * would silently deny that process. Skip fragments that continue a previous
         * incomplete line. */
        size_t length = strlen(line);
        int incomplete = (length > 0 && line[length - 1] != '\n');
        int is_continuation = continuation;
        continuation = incomplete;
        if (is_continuation) continue;

        char *start = line;
        while (*start == ' ' || *start == '\t') start++;
        if (*start == '#' || *start == '\n' || *start == '\r' || *start == '\0') continue;

        char *end = start + strlen(start);
        while (end > start && (end[-1] == '\n' || end[-1] == '\r' ||
                               end[-1] == ' '  || end[-1] == '\t')) end--;
        *end = '\0';

        if (strcmp(start, name) == 0) { result = 1; break; }
    }
    fclose(file);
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

static int hybrid27_is_boot_critical(const char *path) {
    return path && name_in(kHybrid27BootCritical, path_basename(path));
}

static int denied_at(const char *path, const char *jbroot) {
    if (!path) return 1;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;

    /* Checked first and unconditionally, so no edit to any file can reach these. */
    if (name_in(kHardDeny, base)) return 1;
    if (name_in(kSetuidDeny, base)) return 1;

    char deny_path[L8_JBROOT_SCRATCH_MAX];
    int from_file = -1;
    if (jbroot && l8_jbroot_join(deny_path, sizeof(deny_path), jbroot, "etc/lhook.deny") == 0) {
        from_file = denied_by_file_at(base, deny_path);
    }
    int base_denied = (from_file >= 0) ? from_file : name_in(kDefaultDeny, base);
    if (base_denied) return 1;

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
        if (!strncmp(entry, kGrants[g].key, strlen(kGrants[g].key))) return (int)g;
    return -1;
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

static int make_child_env_opts(char *const input[], int inject, int add_icons,
                               int add_proxy_self, int add_hybrid27,
                               const char *jbroot, struct child_env *out) {
    if (inject && (!jbroot || jbroot[0] == '\0')) {
        return EINVAL;
    }

    size_t count = 0;
    const char *existing = NULL, *inherited[GRANT_COUNT] = {0};
    while (input && input[count]) {
        const char *v = input[count++];
        if (!strncmp(v, kInsertKey, INSERT_KEY_LEN) && !existing)
            existing = v + INSERT_KEY_LEN;
        int g = grant_key(v);
        if (g >= 0 && !inherited[g]) inherited[g] = v + strlen(kGrants[g].key);
    }

    size_t capacity = (inject ? (strlen(kSelf) + strlen(kIcons)) : 0)
        + ((!inject && add_hybrid27 && add_proxy_self) ? (strlen(kSelf) + 1) : 0)
        + (add_hybrid27 ? (strlen(kHybrid27) + 1) : 0)
        + (existing ? strlen(existing) : 0) + 4;
    char *libraries = calloc(1, capacity);
    char *copy = existing ? strdup(existing) : NULL;
    out->values = calloc(count + 4 + GRANT_COUNT, sizeof(char *));
    if (!libraries || (existing && !copy) || !out->values) {
        free(libraries); free(copy); return ENOMEM;
    }
    if (inject) {
        /* kSelf first so its constructor consumes the sandbox extension before
         * any other inserted image runs. Only insert the icon payload when it
         * is actually present: handing dyld a path that does not resolve is the
         * one mistake here that breaks every spawn on the system. */
        strcpy(libraries, kSelf);
        if (add_icons && file_exists(kIcons)) { strcat(libraries, ":"); strcat(libraries, kIcons); }
        if (add_hybrid27) { strcat(libraries, ":"); strcat(libraries, kHybrid27); }
    } else if (add_hybrid27) {
        /* Early-boot / session-independent hybrid27 injection (e.g. backboardd,
         * audiomxd, videocodecd spawned before Data mounts or before l8boot
         * enables .lhook_enabled). For xpcproxy, co-insert kSelf (still with
         * inject == 0, so zero tokens and zero tweak loading) because xpcproxy
         * rebuilds environ on posix_spawn(SETEXEC) and would otherwise drop
         * l8hybrid27.dylib before execing the target system daemon. */
        if (add_proxy_self && file_exists(kSelf)) {
            strcpy(libraries, kSelf);
            strcat(libraries, ":");
            strcat(libraries, kHybrid27);
        } else {
            strcpy(libraries, kHybrid27);
        }
    }
    char *cursor = NULL;
    for (char *part = copy ? strtok_r(copy, ":", &cursor) : NULL;
         part; part = strtok_r(NULL, ":", &cursor)) {
        if (own_library(part, jbroot)) continue;
        if (*libraries) strcat(libraries, ":");
        strcat(libraries, part);
    }
    free(copy);
    if (*libraries && asprintf(&out->insert, "%s%s", kInsertKey, libraries) < 0) {
        out->insert = NULL; free(libraries); return ENOMEM;
    }
    free(libraries);

    if (inject) {
        if (asprintf(&out->root, "%s%s", kRootKey, jbroot) < 0) {
            out->root = NULL; return ENOMEM;
        }
        char session_uuid[64] = {0};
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
        if (is_valid_uuid36(session_uuid) &&
            asprintf(&out->session, "%s%s", kSessionKey, session_uuid) < 0) {
            out->session = NULL; return ENOMEM;
        }
    }

    /* Only where there is a loader to dlopen. The icon payload needs none of
     * this, and the strip below drops any inherited tokens rather than passing
     * on a grant this spawn would not have minted. */
    char loader[L8_JBROOT_SCRATCH_MAX];
    int has_loader = (inject && jbroot &&
                      loader_path_for_root(jbroot, loader, sizeof(loader)) == 0 &&
                      file_exists(loader));
    if (inject && jbroot && (has_loader || add_hybrid27)) {
        /* A sandboxed descendant may be unable to issue a new extension. The
         * inherited bearer (or the token captured before constructor scrub)
         * remains valid for this boot and this directory. */
        issue_file_fn issue = (issue_file_fn)dlsym(RTLD_DEFAULT, "sandbox_extension_issue_file");
        pthread_mutex_lock(&g_jbroot_mutex);
        const char *saved_tokens[GRANT_COUNT];
        for (size_t g = 0; g < GRANT_COUNT; g++) {
            saved_tokens[g] = g_saved_tokens[g];
        }
        pthread_mutex_unlock(&g_jbroot_mutex);

        int is_rh = 0;
        (void)l8_jbroot_is_valid_path(jbroot, &is_rh);
        char rw_target[L8_JBROOT_SCRATCH_MAX];
        int have_rw_target = is_rh &&
                             (resolve_roothide_rw_target(jbroot, rw_target, sizeof(rw_target)) == 0);

        for (size_t g = 0; g < GRANT_COUNT; g++) {
            const char *grant_target = jbroot;
            if (g == GRANT_EXEC_IDX && !has_loader) {
                continue;
            }
            if (g == GRANT_DATA_RW_IDX) {
                if (!has_loader || !is_rh) {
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

static void hybrid27_pid1_console(const char *fmt, const char *arg) {
    int saved_errno = errno;
    if (getpid() != 1 ||
        !hybrid27_trusted_marker_at(kHybrid27Pid1Marker) ||
        !hybrid27_trusted_marker_at(kHybrid27TraceMarker)) {
        errno = saved_errno;
        return;
    }
    char buf[160];
    int n = arg ? snprintf(buf, sizeof(buf), fmt, arg) : snprintf(buf, sizeof(buf), "%s", fmt);
    if (n > 0) {
        if ((size_t)n >= sizeof(buf)) n = (int)sizeof(buf) - 1;
        write_console(buf, n);
    }
    errno = saved_errno;
}

static __attribute__((unused)) int make_child_env(char *const input[], int inject,
                                                  const char *jbroot, struct child_env *out) {
    return make_child_env_opts(input, inject, inject, 0,
                               inject && hybrid27_should_inject(jbroot),
                               jbroot, out);
}

static void hybrid27_pid1_trace_spawn_enter(const char *path, char *const argv[],
                                            int inject, int add_h27, int denied) {
    static unsigned int g_h27_enter_logs = 0;
    if (getpid() != 1 ||
        !hybrid27_trusted_marker_at(kHybrid27Pid1Marker) ||
        !hybrid27_trusted_marker_at(kHybrid27TraceMarker)) {
        return;
    }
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

static void hybrid27_pid1_trace_spawn_rc(const char *path, char *const argv[], int rc, pid_t cpid) {
    static unsigned int g_h27_post_logs = 0;
    if (getpid() != 1 ||
        !hybrid27_trusted_marker_at(kHybrid27Pid1Marker) ||
        !hybrid27_trusted_marker_at(kHybrid27TraceMarker)) {
        return;
    }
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

static int spawn_common(int (*real)(pid_t *, const char *,
                                    const posix_spawn_file_actions_t *,
                                    const posix_spawnattr_t *, char *const *, char *const *),
                        pid_t *pid, const char *path,
                        const posix_spawn_file_actions_t *actions,
                        const posix_spawnattr_t *attr,
                        char *const argv[], char *const envp[]) {
    static unsigned int g_h27_spawn_logs = 0;
    int hybrid27_pid1_on = hybrid27_trusted_marker_at(kHybrid27Pid1Marker);
    if (getpid() == 1 && hybrid27_pid1_on &&
        hybrid27_trusted_marker_at(kHybrid27TraceMarker) &&
        __atomic_load_n(&g_h27_spawn_logs, __ATOMIC_RELAXED) < 8u &&
        __atomic_fetch_add(&g_h27_spawn_logs, 1u, __ATOMIC_RELAXED) < 8u) {
        hybrid27_pid1_console("[lhook-h27] spawn %s\n", path ? path : "(null)");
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
    int session_on = have_root &&
                     l8_jbroot_join(enable_path, sizeof(enable_path),
                                    jbroot, ".lhook_enabled") == 0 &&
                     session_active_at(enable_path, saved_session, NULL, 0);

    int hybrid27_pid1_active = !jbroot_conflict && hybrid27_pid1_on;
    if (!session_on && !hybrid27_pid1_active && !env_has_our_keys(envp)) {
        int rc = real(pid, path, actions, attr, argv, envp);
        if (hybrid27_pid1_on) hybrid27_pid1_trace_spawn_rc(path, argv, rc, pid ? *pid : -1);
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
    int inject = session_on && !target_denied && !disable_tweaks && any_payload_exists(jbroot);
    int add_icons = inject && path_is_iconservicesagent(path);
    int is_user_container_app = (path && lhook_extract_app_bundle(path, NULL, 0, NULL, 0) == 0);
    int h27_allowed_target = !is_user_container_app &&
                             (!disable_tweaks || hybrid27_is_boot_critical(path));
    int add_hybrid27 = !jbroot_conflict && !target_denied && h27_allowed_target &&
                       hybrid27_dylib_trusted() &&
                       (hybrid27_pid1_active || (session_on && hybrid27_should_inject(jbroot)));
    int add_proxy_self = !inject && add_hybrid27 && path_is_xpcproxy(path);

    if (hybrid27_pid1_on) hybrid27_pid1_trace_spawn_enter(path, argv, inject, add_hybrid27, target_denied);

    /* Early-boot fast path. During launchd's own startup Data is not mounted,
     * so inject is false and there is nothing of ours to strip or insert
     * (unless hybrid27 early-boot injection is armed). Do not allocate and do
     * not rebuild the environment: just spawn. */
    if (!inject && !add_hybrid27 && !env_has_our_keys(envp)) {
        int rc = real(pid, path, actions, attr, argv, envp);
        if (hybrid27_pid1_on) hybrid27_pid1_trace_spawn_rc(path, argv, rc, pid ? *pid : -1);
        return rc;
    }

    struct child_env child = {0};
    if (make_child_env_opts(envp, inject, add_icons, add_proxy_self, add_hybrid27,
                            have_root ? jbroot : NULL, &child) != 0) {
        /* Allocation failed. Spawn with the caller's unmodified environment
         * rather than failing the spawn: a failed spawn in PID 1 is far worse
         * than a missed injection. */
        free_child_env(&child);
        int rc = real(pid, path, actions, attr, argv, envp);
        if (hybrid27_pid1_on) hybrid27_pid1_trace_spawn_rc(path, argv, rc, pid ? *pid : -1);
        return rc;
    }
    if (inject) trace(jbroot, "[lhook] injecting %s\n", path ? path : "(null)");
    int rc = real(pid, path, actions, attr, argv, child.values);
    free_child_env(&child);
    if (hybrid27_pid1_on) hybrid27_pid1_trace_spawn_rc(path, argv, rc, pid ? *pid : -1);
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
        int res = lhook_serve_sysctl_str("iPhone12,5", oldp, oldlenp);
        if (res == 0) {
            hybrid27_pid1_console("[lhook-h27] sysctl %s -> iPhone12,5\n", name);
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
        size_t length = strlen(kGrants[g].key) - 1;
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
        size_t length = strlen(kGrants[g].key) - 1;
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
    char *cursor = NULL;
    for (char *part = strtok_r(copy, ":", &cursor); part; part = strtok_r(NULL, ":", &cursor)) {
        if (own_library(part, jbroot)) {
            removed_any = 1;
            continue;
        }
        if (*clean) strcat(clean, ":");
        strcat(clean, part);
    }

    if (removed_any) {
        if (*clean) {
            setenv("DYLD_INSERT_LIBRARIES", clean, 1);
        } else {
            unsetenv("DYLD_INSERT_LIBRARIES");
        }
    }
    free(copy);
    free(clean);
}

/* Consume one of the minted extensions. 0 if it was consumed or was never
 * offered, -1 if it was offered and refused. */
static int consume_grant(size_t g) {
    char name[64];
    size_t length = strlen(kGrants[g].key) - 1; /* without '=' */
    if (length >= sizeof name) return 0;
    memcpy(name, kGrants[g].key, length);
    name[length] = '\0';

    pthread_mutex_lock(&g_jbroot_mutex);
    const char *saved = g_saved_tokens[g];
    pthread_mutex_unlock(&g_jbroot_mutex);

    const char *token = (saved && *saved) ? saved : getenv(name);
    if (!token || !*token) return 0;
    consume_fn consume = (consume_fn)dlsym(RTLD_DEFAULT, "sandbox_extension_consume");
    if (consume && consume(token) >= 0) return 0;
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

    char enable_path[L8_JBROOT_SCRATCH_MAX];
    char verified_session[64] = {0};
    if (l8_jbroot_join(enable_path, sizeof(enable_path), jbroot, ".lhook_enabled") != 0 ||
        !session_active_at(enable_path, env_session,
                           verified_session, sizeof(verified_session))) {
        return 0;
    }

    pthread_mutex_lock(&g_jbroot_mutex);
    snprintf(g_saved_session, sizeof(g_saved_session), "%s", verified_session);
    pthread_mutex_unlock(&g_jbroot_mutex);

    const char *prog = getprogname();
    if (!prog || !strcmp(prog, "xpcproxy")) return 0;

    char exec_path[L8_JBROOT_SCRATCH_MAX];
    uint32_t exec_sz = (uint32_t)sizeof(exec_path);
    const char *target = (_NSGetExecutablePath(exec_path, &exec_sz) == 0) ? exec_path : prog;
    if (denied_at(target, jbroot) || denied_at(prog, jbroot)) return 0;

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
    os_log_error(OS_LOG_DEFAULT, "Liter8: ElleKit loaded pid=%d executable=%{public}s", getpid(), prog);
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
