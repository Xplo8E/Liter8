/*
 * l8usermanager.dylib - real UserManagement type 0 (Personal) persona support
 * for usermanagerd on SEP-less / ephemeral-storage boots.
 *
 * System-volume ONLY (Mode 1), PPL-safe design (NO MSHookFunction, NO __TEXT
 * writes, NO hardcoded firmware offsets, NO Objective-C swizzling):
 *
 *   Deployed at /usr/lib/l8usermanager.dylib and weak-linked into
 *   /mnt1/usr/libexec/usermanagerd via LC_LOAD_WEAK_DYLIB. Note: usermanagerd
 *   main() calls os_log_set_client_type(1, 0), which traps with brk #1
 *   (SIGTRAP) if any os_log/os_log_create executes before main() (e.g. via
 *   lhook or ElleKit/libinjector). Consequently usermanagerd MUST be in lhook's
 *   default deny list and this dylib buffers all constructor logs until
 *   os_variant_uses_ephemeral_storage() runs inside main().
 *
 * Constructor setup (gated on progname == "usermanagerd", argv lacking
 * "--init" and "--switch", and root-owned 0600 regular marker file
 * /usr/lib/.liter8-usermanager verified via lstat()):
 *   1. Reads /private/var/keybags/usersession.kb (triple-nested bplist) to
 *      locate foreground user 501 (ODUUID, UID, GID, LibinfoHomeDir).
 *      Fails closed if missing, malformed, or uid 501 is absent.
 *   2. Ensures uid 501 has a UserPersonaType=0 ("Personal") entry in
 *      /private/var/keybags/persona.kb with the lowest unused persona ID >= 1000
 *      (preserving all existing entries such as FFFFFFFF-... id 99 & 199),
 *      writing atomically (temp file -> fchmod 0600 -> fchown 0:0 -> fsync ->
 *      rename) only when missing.
 *   3. Ensures XNU holds the matching kernel persona via PERSONA_INFO_V2
 *      (348 bytes, persona_type = 5 PERSONA_DEFAULT, persona_uid = 501,
 *      persona_name = UserPersonaUniqueString) using kpersona_info /
 *      kpersona_alloc.
 *   4. Arms __DATA,__interpose on os_variant_uses_ephemeral_storage() to flip
 *      true -> false ONLY for subsystem "com.apple.mobile.keybagd", allowing
 *      usermanagerd to initialize _gPersonaManager natively from persona.kb.
 *
 * Build: device/usermanagerfix/build.sh (-fno-objc-arc, fat arm64+arm64e).
 */

#import <Foundation/Foundation.h>

#include <crt_externs.h>
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <limits.h>
#include <os/log.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef L8UM_DEFAULT_USERSESSION_PATH
#define L8UM_DEFAULT_USERSESSION_PATH "/private/var/keybags/usersession.kb"
#endif
#ifndef L8UM_DEFAULT_PERSONA_PATH
#define L8UM_DEFAULT_PERSONA_PATH "/private/var/keybags/persona.kb"
#endif
#ifndef L8UM_DEFAULT_MARKER_PATH
#define L8UM_DEFAULT_MARKER_PATH "/usr/lib/.liter8-usermanager"
#endif
#ifndef L8UM_MARKER_OWNER
#define L8UM_MARKER_OWNER ((uid_t)0)
#endif

#define L8UM_SYSTEM_USER_UUID @"FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"
#define L8UM_MIN_PERSONAL_ID 1000U
#define L8UM_FOREGROUND_UID 501U

/* XNU persona ABI (bsd/sys/persona.h, iOS 18 / 22H390 verified). */
#define L8UM_PERSONA_INFO_V2 2U
#define L8UM_PERSONA_SYSTEM 4
#define L8UM_PERSONA_DEFAULT 5
#define L8UM_PERSONA_SYSTEM_PROXY 6
#define L8UM_MIN_SYSTEM_ID 200U
#define L8UM_MAX_SYSTEM_ID 999U
#define L8UM_MAXLOGNAME 256
#define L8UM_NGROUPS 16

struct l8um_kpersona_info_v2 {
    uint32_t persona_info_version;
    uid_t persona_id;
    int32_t persona_type;
    gid_t persona_gid;
    uint32_t persona_ngroups;
    gid_t persona_groups[L8UM_NGROUPS];
    uid_t persona_gmuid;
    char persona_name[L8UM_MAXLOGNAME];
    uid_t persona_uid;
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct l8um_kpersona_info_v2) == 348,
               "PERSONA_INFO_V2 must be exactly 348 bytes");
#endif

extern bool os_variant_uses_ephemeral_storage(const char *subsystem);
extern int kpersona_info(uid_t id, struct l8um_kpersona_info_v2 *info);
extern int kpersona_alloc(struct l8um_kpersona_info_v2 *info, uid_t *id);
extern int kpersona_find_by_type(int persona_type, uid_t *id, size_t *idlen);

#ifdef LITER8_UM_TEST
typedef struct l8um_test_ops {
    const char *progname_override;
    int argc_override;
    char *const *argv_override;
    const char *marker_path_override;
    const char *usersession_path_override;
    const char *persona_path_override;
    uid_t marker_expected_uid;
    bool skip_chown;
    bool (*real_ephemeral_fn)(const char *subsystem);
    int (*kpersona_info_fn)(uid_t id, struct l8um_kpersona_info_v2 *info);
    int (*kpersona_alloc_fn)(struct l8um_kpersona_info_v2 *info, uid_t *id);
    int (*kpersona_find_by_type_fn)(int persona_type, uid_t *id, size_t *idlen);
} l8um_test_ops_t;

static l8um_test_ops_t gL8umTestOps = {
    .marker_expected_uid = L8UM_MARKER_OWNER,
};
#endif

/*
 * IMPORTANT (measured on 22H390 usermanagerd 0x1000511a8):
 * usermanagerd main() calls os_log_set_client_type(1, 0), which traps with
 * EXC_BREAKPOINT (brk #1) in libsystem_trace if os_log / os_log_create was
 * already invoked during dyld constructors! Keep gAllowOsLog == false during
 * __attribute__((constructor)) and buffer diagnostics until main() runs.
 */
static atomic_bool gAllowOsLog = false;
static atomic_bool gDeferredLogFlushed = false;
static atomic_bool gInterposeLoggedOnce = false;
static atomic_bool gPersonaFallbackLoggedOnce = false;
static pthread_mutex_t gLogBufLock = PTHREAD_MUTEX_INITIALIZER;
#define L8UM_DEFERRED_LOG_SLOTS 8
static char gDeferredLogBufs[L8UM_DEFERRED_LOG_SLOTS][256];
static bool gDeferredLogIsError[L8UM_DEFERRED_LOG_SLOTS];
static size_t gDeferredLogCount = 0;

static os_log_t l8um_log(void) {
    static os_log_t s_log;
    static dispatch_once_t s_once;
    dispatch_once(&s_once, ^{
        s_log = os_log_create("com.liter8.usermanagerfix", "usermanager");
    });
    return s_log;
}

static void l8um_log_msg(bool isError, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));

static void l8um_log_msg(bool isError, const char *fmt, ...) {
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    if (atomic_load(&gAllowOsLog)) {
        if (isError) {
            os_log_error(l8um_log(), "%{public}s", buf);
        } else {
            os_log(l8um_log(), "%{public}s", buf);
        }
        return;
    }

    pthread_mutex_lock(&gLogBufLock);
    if (gDeferredLogCount < L8UM_DEFERRED_LOG_SLOTS) {
        strlcpy(gDeferredLogBufs[gDeferredLogCount], buf,
                sizeof(gDeferredLogBufs[gDeferredLogCount]));
        gDeferredLogIsError[gDeferredLogCount] = isError;
        gDeferredLogCount++;
    }
    pthread_mutex_unlock(&gLogBufLock);
}

static void l8um_enable_runtime_logging_and_flush(void) {
    atomic_store(&gAllowOsLog, true);
    if (atomic_exchange(&gDeferredLogFlushed, true)) {
        return;
    }
    char bufs[L8UM_DEFERRED_LOG_SLOTS][256];
    bool isErrs[L8UM_DEFERRED_LOG_SLOTS];
    size_t count = 0;
    pthread_mutex_lock(&gLogBufLock);
    count = gDeferredLogCount;
    for (size_t i = 0; i < count; i++) {
        strlcpy(bufs[i], gDeferredLogBufs[i], sizeof(bufs[i]));
        isErrs[i] = gDeferredLogIsError[i];
    }
    gDeferredLogCount = 0;
    pthread_mutex_unlock(&gLogBufLock);
    for (size_t i = 0; i < count; i++) {
        if (isErrs[i]) {
            os_log_error(l8um_log(), "%{public}s", bufs[i]);
        } else {
            os_log(l8um_log(), "%{public}s", bufs[i]);
        }
    }
}

static const char *l8um_current_progname(void) {
#ifdef LITER8_UM_TEST
    if (gL8umTestOps.progname_override != NULL) {
        return gL8umTestOps.progname_override;
    }
#endif
    return getprogname();
}

static const char *l8um_marker_path(void) {
#ifdef LITER8_UM_TEST
    if (gL8umTestOps.marker_path_override != NULL) {
        return gL8umTestOps.marker_path_override;
    }
#endif
    return L8UM_DEFAULT_MARKER_PATH;
}

static const char *l8um_usersession_path(void) {
#ifdef LITER8_UM_TEST
    if (gL8umTestOps.usersession_path_override != NULL) {
        return gL8umTestOps.usersession_path_override;
    }
#endif
    return L8UM_DEFAULT_USERSESSION_PATH;
}

static const char *l8um_persona_path(void) {
#ifdef LITER8_UM_TEST
    if (gL8umTestOps.persona_path_override != NULL) {
        return gL8umTestOps.persona_path_override;
    }
#endif
    return L8UM_DEFAULT_PERSONA_PATH;
}

static uid_t l8um_expected_marker_uid(void) {
#ifdef LITER8_UM_TEST
    return gL8umTestOps.marker_expected_uid;
#else
    return L8UM_MARKER_OWNER;
#endif
}

static bool l8um_validate_marker_at_path(const char *path) {
    if (path == NULL || path[0] == '\0') {
        return false;
    }
    struct stat st;
    if (lstat(path, &st) != 0) {
        return false;
    }
    return S_ISREG(st.st_mode) &&
           st.st_uid == l8um_expected_marker_uid() &&
           (st.st_mode & (S_IWGRP | S_IWOTH)) == 0;
}

static bool l8um_progname_allows_activation(void) {
    const char *prog = l8um_current_progname();
    return prog != NULL && strcmp(prog, "usermanagerd") == 0;
}

static bool l8um_argv_allows_activation(int argc, char *const argv[]) {
    if (argc < 0 || (argc > 0 && argv == NULL)) {
        return false;
    }
    for (int i = 1; i < argc; i++) {
        if (argv[i] == NULL) {
            continue;
        }
        if (strcmp(argv[i], "--init") == 0 ||
            strcmp(argv[i], "--switch") == 0) {
            return false;
        }
    }
    return true;
}

static bool l8um_process_argv_allows_activation(void) {
#ifdef LITER8_UM_TEST
    if (gL8umTestOps.argv_override != NULL) {
        return l8um_argv_allows_activation(gL8umTestOps.argc_override,
                                            gL8umTestOps.argv_override);
    }
#endif
    int *argcPtr = _NSGetArgc();
    char ***argvPtr = _NSGetArgv();
    if (argcPtr == NULL || argvPtr == NULL || *argvPtr == NULL) {
        return false;
    }
    return l8um_argv_allows_activation(*argcPtr, *argvPtr);
}

/* Global verified state shared between constructor setup and interpose hook. */
static atomic_bool gInterposeArmed = false;
static atomic_bool gSetupSucceeded = false;
static atomic_uint gPersonalPersonaID = 0;

static bool l8um_real_ephemeral_storage(const char *subsystem) {
#ifdef LITER8_UM_TEST
    if (gL8umTestOps.real_ephemeral_fn != NULL) {
        return gL8umTestOps.real_ephemeral_fn(subsystem);
    }
    return false;
#else
    return os_variant_uses_ephemeral_storage(subsystem);
#endif
}

static int l8um_kpersona_info(uid_t id, struct l8um_kpersona_info_v2 *info) {
#ifdef LITER8_UM_TEST
    if (gL8umTestOps.kpersona_info_fn != NULL) {
        return gL8umTestOps.kpersona_info_fn(id, info);
    }
    (void)id;
    (void)info;
    errno = ENOSYS;
    return -1;
#else
    return kpersona_info(id, info);
#endif
}

static int l8um_kpersona_alloc(struct l8um_kpersona_info_v2 *info, uid_t *id) {
#ifdef LITER8_UM_TEST
    if (gL8umTestOps.kpersona_alloc_fn != NULL) {
        return gL8umTestOps.kpersona_alloc_fn(info, id);
    }
    (void)info;
    (void)id;
    errno = ENOSYS;
    return -1;
#else
    return kpersona_alloc(info, id);
#endif
}

static int l8um_kpersona_find_by_type(int persona_type, uid_t *id, size_t *idlen) {
#ifdef LITER8_UM_TEST
    if (gL8umTestOps.kpersona_find_by_type_fn != NULL) {
        return gL8umTestOps.kpersona_find_by_type_fn(persona_type, id, idlen);
    }
    (void)persona_type;
    (void)id;
    if (idlen != NULL) *idlen = 0;
    errno = ENOSYS;
    return -1;
#else
    return kpersona_find_by_type(persona_type, id, idlen);
#endif
}

/*
 * Read a trusted regular non-symlink file into NSData (bounded to 16 MiB).
 * The keybags live in 0700 root:wheel but are themselves 0644 root:wheel on
 * device, so require root ownership (the marker owner in host tests) and
 * reject anything group/world-writable; O_NOFOLLOW rejects symlinks and
 * O_NONBLOCK prevents FIFOs from blocking before fstat/S_ISREG rejects them.
 */
static NSData *l8um_read_regular_file(const char *path, int *outErr) {
    if (outErr != NULL) {
        *outErr = 0;
    }
    if (path == NULL || path[0] == '\0') {
        if (outErr != NULL) *outErr = EINVAL;
        return nil;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        if (outErr != NULL) *outErr = errno;
        return nil;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int err = errno;
        close(fd);
        if (outErr != NULL) *outErr = err;
        return nil;
    }
    if (!S_ISREG(st.st_mode) || st.st_size < 0 ||
        st.st_size > (off_t)(16 * 1024 * 1024)) {
        close(fd);
        if (outErr != NULL) *outErr = EFTYPE;
        return nil;
    }
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) < 0) {
        int err = errno;
        close(fd);
        if (outErr != NULL) *outErr = err;
        return nil;
    }
    if (st.st_uid != l8um_expected_marker_uid() ||
        (st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        close(fd);
        if (outErr != NULL) *outErr = EPERM;
        return nil;
    }
    size_t len = (size_t)st.st_size;
    if (len == 0) {
        close(fd);
        return [NSData data];
    }
    NSMutableData *buf = [NSMutableData dataWithLength:len];
    if (buf == nil) {
        close(fd);
        if (outErr != NULL) *outErr = ENOMEM;
        return nil;
    }
    uint8_t *ptr = (uint8_t *)[buf mutableBytes];
    size_t off = 0;
    while (off < len) {
        ssize_t n = read(fd, ptr + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = errno;
            close(fd);
            if (outErr != NULL) *outErr = err;
            return nil;
        }
        if (n == 0) {
            close(fd);
            if (outErr != NULL) *outErr = EIO;
            return nil;
        }
        off += (size_t)n;
    }
    close(fd);
    return buf;
}

static bool l8um_write_file_atomic(const char *targetPath, NSData *data) {
    if (targetPath == NULL || targetPath[0] == '\0' || data == nil) {
        return false;
    }
    char dirCopy[PATH_MAX];
    int dirLen = snprintf(dirCopy, sizeof(dirCopy), "%s", targetPath);
    if (dirLen < 0 || (size_t)dirLen >= sizeof(dirCopy)) {
        return false;
    }
    const char *dir = dirname(dirCopy);
    if (dir == NULL) {
        return false;
    }
    char tmpPath[PATH_MAX];
    int writtenLen = snprintf(tmpPath, sizeof(tmpPath),
                              "%s/.persona.kb.tmp.%d.XXXXXX", dir, getpid());
    if (writtenLen < 0 || (size_t)writtenLen >= sizeof(tmpPath)) {
        return false;
    }
    int fd = mkstemp(tmpPath);
    if (fd < 0) {
        return false;
    }

    bool ok = true;
    const uint8_t *bytes = (const uint8_t *)[data bytes];
    size_t total = (size_t)[data length];
    size_t off = 0;
    while (off < total) {
        ssize_t n = write(fd, bytes + off, total - off);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
                continue;
            }
            ok = false;
            break;
        }
        off += (size_t)n;
    }

    if (ok && fchmod(fd, S_IRUSR | S_IWUSR) != 0) {
        ok = false;
    }
    if (ok) {
        if (fchown(fd, 0, 0) != 0) {
#ifdef LITER8_UM_TEST
            if (!gL8umTestOps.skip_chown || errno != EPERM) {
                ok = false;
            }
#else
            if (geteuid() == 0) {
                ok = false;
            }
#endif
        }
    }
    if (ok && fsync(fd) != 0) {
        ok = false;
    }
    if (close(fd) != 0) {
        ok = false;
    }
    if (ok && rename(tmpPath, targetPath) != 0) {
        ok = false;
    }
    if (!ok) {
        unlink(tmpPath);
    }
    return ok;
}

static NSString *l8um_canonical_uuid_string(id obj) {
    if (![obj isKindOfClass:[NSString class]]) {
        return nil;
    }
    NSString *str = (NSString *)obj;
    if ([str length] == 0) {
        return nil;
    }
    NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:str];
    if (uuid == nil) {
        return nil;
    }
    NSString *canon = [[[uuid UUIDString] copy] autorelease];
    [uuid release];
    return canon;
}

static id l8um_decode_bplist(NSData *data, Class expectedClass) {
    if (![data isKindOfClass:[NSData class]] || [data length] == 0) {
        return nil;
    }
    NSError *err = nil;
    id obj = [NSPropertyListSerialization propertyListWithData:data
                                                       options:NSPropertyListImmutable
                                                        format:NULL
                                                         error:&err];
    if (obj == nil || err != nil) {
        return nil;
    }
    if (expectedClass != Nil && ![obj isKindOfClass:expectedClass]) {
        return nil;
    }
    return obj;
}

static NSData *l8um_encode_bplist(id obj) {
    if (obj == nil) {
        return nil;
    }
    NSError *err = nil;
    return [NSPropertyListSerialization
        dataWithPropertyList:obj
                      format:NSPropertyListBinaryFormat_v1_0
                     options:0
                       error:&err];
}

typedef struct l8um_foreground_user {
    uint32_t uid;
    uint32_t gid;
    NSString *oduuid;   /* retained */
    NSString *home_dir; /* retained */
} l8um_foreground_user_t;

static void l8um_foreground_user_release(l8um_foreground_user_t *u) {
    if (u == NULL) {
        return;
    }
    [u->oduuid release];
    u->oduuid = nil;
    [u->home_dir release];
    u->home_dir = nil;
}

/*
 * Parse /private/var/keybags/usersession.kb and locate uid 501.
 * Fail-closed on missing file, corrupt plist, non-array BLOB, missing uid 501,
 * or invalid MKBUserSessionUUID.
 */
static bool l8um_read_foreground_user(const char *path,
                                      l8um_foreground_user_t *outUser) {
    if (outUser == NULL) {
        return false;
    }
    memset(outUser, 0, sizeof(*outUser));

    int readErr = 0;
    NSData *raw = l8um_read_regular_file(path, &readErr);
    if (raw == nil) {
        l8um_log_msg(true, "l8usermanager: usersession.kb unreadable (%d)", readErr);
        return false;
    }
    NSDictionary *top = l8um_decode_bplist(raw, [NSDictionary class]);
    if (top == nil) {
        l8um_log_msg(true,
                     "l8usermanager: usersession.kb top-level is not a valid plist dict");
        return false;
    }
    NSData *blobData = [top objectForKey:@"BLOB"];
    NSArray *sessions = l8um_decode_bplist(blobData, [NSArray class]);
    if (sessions == nil) {
        l8um_log_msg(true, "l8usermanager: usersession.kb BLOB is missing or invalid");
        return false;
    }

    for (id item in sessions) {
        if (![item isKindOfClass:[NSDictionary class]]) {
            continue;
        }
        NSDictionary *entry = (NSDictionary *)item;
        id idObj = [entry objectForKey:@"MKBUserSessionID"];
        if (![idObj isKindOfClass:[NSNumber class]] ||
            [(NSNumber *)idObj unsignedIntValue] != L8UM_FOREGROUND_UID) {
            continue;
        }
        NSString *oduuid =
            l8um_canonical_uuid_string([entry objectForKey:@"MKBUserSessionUUID"]);
        if (oduuid == nil) {
            l8um_log_msg(true,
                         "l8usermanager: uid 501 session lacks valid MKBUserSessionUUID");
            return false;
        }
        uint32_t gid = L8UM_FOREGROUND_UID;
        id gidObj = [entry objectForKey:@"MKBUserSessionGroupID"];
        if ([gidObj isKindOfClass:[NSNumber class]]) {
            gid = [(NSNumber *)gidObj unsignedIntValue];
        }
        NSString *homeDir = @"/var/mobile";
        id homeObj = [entry objectForKey:@"MKBUserSessionLibinfoHomeDir"];
        if ([homeObj isKindOfClass:[NSString class]] &&
            [(NSString *)homeObj length] > 0) {
            homeDir = (NSString *)homeObj;
        }
        outUser->uid = L8UM_FOREGROUND_UID;
        outUser->gid = gid;
        outUser->oduuid = [oduuid copy];
        outUser->home_dir = [homeDir copy];
        return true;
    }

    l8um_log_msg(true, "l8usermanager: uid 501 not found in usersession.kb");
    return false;
}

/*
 * Check if candidate kernel persona ID is safe to adopt or allocate.
 * Returns:
 *   1  if XNU already has a matching persona (same type 5, uid 501, same name)
 *   0  if XNU has no persona at candidate (ESRCH)
 *  -1  if XNU has a conflicting persona at candidate or syscall failed
 */
static int l8um_kernel_persona_probe(uint32_t candidateID,
                                     uint32_t expectedUID,
                                     NSString *expectedName) {
    struct l8um_kpersona_info_v2 kinfo;
    memset(&kinfo, 0, sizeof(kinfo));
    kinfo.persona_info_version = L8UM_PERSONA_INFO_V2;
    errno = 0;
    int rc = l8um_kpersona_info((uid_t)candidateID, &kinfo);
    if (rc != 0) {
        if (errno == ESRCH) {
            return 0;
        }
        return -1;
    }
    if (kinfo.persona_id == (uid_t)candidateID &&
        kinfo.persona_type == L8UM_PERSONA_DEFAULT &&
        kinfo.persona_uid == (uid_t)expectedUID) {
        if (expectedName == nil) {
            return 1;
        }
        kinfo.persona_name[sizeof(kinfo.persona_name) - 1] = '\0';
        if (strcasecmp(kinfo.persona_name, [expectedName UTF8String]) == 0) {
            return 1;
        }
    }
    return -1;
}

static bool l8um_ensure_kernel_persona(uint32_t personaID,
                                       uint32_t uid,
                                       uint32_t gid,
                                       NSString *uniqueString) {
    if (personaID < L8UM_MIN_PERSONAL_ID || [uniqueString length] == 0) {
        return false;
    }
    int probe = l8um_kernel_persona_probe(personaID, uid, uniqueString);
    if (probe == 1) {
        return true;
    }
    if (probe < 0) {
        l8um_log_msg(true,
                     "l8usermanager: kernel persona %u already occupied with conflicting metadata",
                     personaID);
        return false;
    }

    struct l8um_kpersona_info_v2 kinfo;
    memset(&kinfo, 0, sizeof(kinfo));
    kinfo.persona_info_version = L8UM_PERSONA_INFO_V2;
    kinfo.persona_id = (uid_t)personaID;
    kinfo.persona_type = L8UM_PERSONA_DEFAULT;
    kinfo.persona_gid = (gid_t)gid;
    kinfo.persona_ngroups = 0;
    kinfo.persona_gmuid = (uid_t)uid;
    strlcpy(kinfo.persona_name, [uniqueString UTF8String],
            sizeof(kinfo.persona_name));
    kinfo.persona_uid = (uid_t)uid;

    uid_t allocatedID = 0;
    errno = 0;
    int rc = l8um_kpersona_alloc(&kinfo, &allocatedID);
    if (rc != 0) {
        int err = errno;
        l8um_log_msg(true,
                     "l8usermanager: kpersona_alloc(id=%u, uid=%u) failed: %d (%s)",
                     personaID, uid, err, strerror(err));
        return false;
    }

    /* Verify readback through kpersona_info. */
    if (l8um_kernel_persona_probe(personaID, uid, uniqueString) != 1) {
        l8um_log_msg(true,
                     "l8usermanager: kpersona_alloc readback check failed for id=%u",
                     personaID);
        return false;
    }
    l8um_log_msg(false,
                 "l8usermanager: allocated real kernel persona id=%u type=%d uid=%u name=%s",
                 personaID, L8UM_PERSONA_DEFAULT, uid, [uniqueString UTF8String]);
    return true;
}

/*
 * Ensure XNU holds runtime PERSONA_SYSTEM (4) and PERSONA_SYSTEM_PROXY (6)
 * personas for the foreground UID so launchd attaches them to daemons/apps
 * (e.g. cloudd, backupd, Preferences). Without type 4/6, XNU bank.c leaves
 * bt_flags=0 and mach_voucher_persona_for_originator() fails with
 * KERN_INVALID_ARGUMENT (4), breaking CloudKit adoption and iCloud sign-out.
 * Best-effort: failure is logged (deferred) without aborting personal persona
 * setup, and persona.kb / persona 99 / persona 199 are never modified.
 */
static bool l8um_ensure_system_persona(int32_t personaType,
                                       uint32_t uid,
                                       uint32_t gid,
                                       const char *name,
                                       NSSet<NSNumber *> *reservedIDs) {
    uid_t found[16];
    memset(found, 0, sizeof(found));
    size_t foundCount = sizeof(found) / sizeof(found[0]);
    errno = 0;
    int frc = l8um_kpersona_find_by_type(personaType, found, &foundCount);
    if (frc >= 0) {
        if (foundCount > (sizeof(found) / sizeof(found[0]))) {
            foundCount = sizeof(found) / sizeof(found[0]);
        }
        for (size_t i = 0; i < foundCount; i++) {
            struct l8um_kpersona_info_v2 check;
            memset(&check, 0, sizeof(check));
            check.persona_info_version = L8UM_PERSONA_INFO_V2;
            if (l8um_kpersona_info(found[i], &check) == 0 &&
                check.persona_type == personaType &&
                check.persona_uid == (uid_t)uid) {
                return true;
            }
        }
    } else if (errno != ESRCH) {
        int err = errno;
        l8um_log_msg(true,
                     "l8usermanager: kpersona_find_by_type(%d) failed: %d (%s)",
                     personaType, err, strerror(err));
        return false;
    }

    uint32_t candidate = L8UM_MIN_SYSTEM_ID;
    while (candidate <= L8UM_MAX_SYSTEM_ID) {
        if ([reservedIDs containsObject:@(candidate)]) {
            candidate++;
            continue;
        }
        struct l8um_kpersona_info_v2 probe;
        memset(&probe, 0, sizeof(probe));
        probe.persona_info_version = L8UM_PERSONA_INFO_V2;
        errno = 0;
        if (l8um_kpersona_info((uid_t)candidate, &probe) == 0) {
            candidate++;
            continue;
        }
        if (errno != ESRCH) {
            int err = errno;
            l8um_log_msg(true,
                         "l8usermanager: kpersona_info(%u) failed while allocating type=%d: %d",
                         candidate, personaType, err);
            return false;
        }
        break;
    }
    if (candidate > L8UM_MAX_SYSTEM_ID) {
        l8um_log_msg(true,
                     "l8usermanager: no free kernel persona slot in %u..%u for type=%d",
                     L8UM_MIN_SYSTEM_ID, L8UM_MAX_SYSTEM_ID, personaType);
        return false;
    }

    struct l8um_kpersona_info_v2 kinfo;
    memset(&kinfo, 0, sizeof(kinfo));
    kinfo.persona_info_version = L8UM_PERSONA_INFO_V2;
    kinfo.persona_id = (uid_t)candidate;
    kinfo.persona_type = personaType;
    kinfo.persona_gid = (gid_t)gid;
    kinfo.persona_gmuid = (uid_t)uid;
    kinfo.persona_uid = (uid_t)uid;
    strlcpy(kinfo.persona_name, name, sizeof(kinfo.persona_name));

    uid_t allocatedID = 0;
    errno = 0;
    if (l8um_kpersona_alloc(&kinfo, &allocatedID) != 0) {
        int err = errno;
        l8um_log_msg(true,
                     "l8usermanager: kpersona_alloc(id=%u, type=%d, uid=%u) failed: %d (%s)",
                     candidate, personaType, uid, err, strerror(err));
        return false;
    }
    struct l8um_kpersona_info_v2 verify;
    memset(&verify, 0, sizeof(verify));
    verify.persona_info_version = L8UM_PERSONA_INFO_V2;
    if (l8um_kpersona_info((uid_t)candidate, &verify) != 0 ||
        verify.persona_id != (uid_t)candidate ||
        verify.persona_type != personaType ||
        verify.persona_uid != (uid_t)uid) {
        l8um_log_msg(true,
                     "l8usermanager: readback check failed for type=%d id=%u",
                     personaType, candidate);
        return false;
    }
    l8um_log_msg(false,
                 "l8usermanager: allocated kernel persona id=%u type=%d uid=%u name=%s",
                 candidate, personaType, uid, name);
    return true;
}

/*
 * Shared setup: validate usersession.kb, ensure uid 501 type 0 in persona.kb
 * (atomic write, preserving all existing entries such as 99 & 199), ensure
 * matching XNU kernel persona, and populate thread-safe gSnapshot.
 */
static bool l8um_ensure_personal_persona_and_kernel(bool requireKernel) {
    @autoreleasepool {
        l8um_foreground_user_t fgUser;
        if (!l8um_read_foreground_user(l8um_usersession_path(), &fgUser)) {
            return false;
        }

        const char *personaPath = l8um_persona_path();
        int readErr = 0;
        NSData *personaData = l8um_read_regular_file(personaPath, &readErr);
        NSDictionary *existingRoot = nil;
        if (personaData == nil) {
            if (readErr != ENOENT) {
                l8um_log_msg(true,
                             "l8usermanager: persona.kb unreadable (%d)", readErr);
                l8um_foreground_user_release(&fgUser);
                return false;
            }
        } else {
            existingRoot = l8um_decode_bplist(personaData, [NSDictionary class]);
            if (existingRoot == nil) {
                l8um_log_msg(true,
                             "l8usermanager: existing persona.kb is malformed; refusing to overwrite");
                l8um_foreground_user_release(&fgUser);
                return false;
            }
        }

        uint32_t manifestVer = 1;
        uint64_t generationID = 1;
        NSDictionary *existingUserDict = nil;
        if (existingRoot != nil) {
            id verObj = [existingRoot objectForKey:@"UsePersonaManifestVersion"];
            if (verObj != nil) {
                if (![verObj isKindOfClass:[NSNumber class]]) {
                    l8um_foreground_user_release(&fgUser);
                    return false;
                }
                manifestVer = [(NSNumber *)verObj unsignedIntValue];
                if (manifestVer > 1) {
                    l8um_log_msg(true,
                                 "l8usermanager: unsupported persona manifest version %u",
                                 manifestVer);
                    l8um_foreground_user_release(&fgUser);
                    return false;
                }
                if (manifestVer == 0) {
                    manifestVer = 1;
                }
            }
            id genObj = [existingRoot objectForKey:@"UsePersonaGenerationID"];
            if (genObj != nil) {
                if (![genObj isKindOfClass:[NSNumber class]]) {
                    l8um_foreground_user_release(&fgUser);
                    return false;
                }
                generationID = [(NSNumber *)genObj unsignedLongLongValue];
                if (generationID == 0) {
                    generationID = 1;
                }
            }
            id dictObj = [existingRoot objectForKey:@"UserPersonaDictionary"];
            if (dictObj != nil) {
                if (![dictObj isKindOfClass:[NSDictionary class]]) {
                    l8um_foreground_user_release(&fgUser);
                    return false;
                }
                existingUserDict = (NSDictionary *)dictObj;
            }
        }

        /* Collect ALL used persona IDs and decode every bucket for snapshot + validation. */
        NSMutableSet<NSNumber *> *usedIDs = [NSMutableSet set];
        NSMutableDictionary<NSString *, NSData *> *preservedRawBuckets =
            [NSMutableDictionary dictionary];
        NSMutableDictionary<NSString *, NSArray<NSDictionary *> *> *decodedBuckets =
            [NSMutableDictionary dictionary];

        if (existingUserDict != nil) {
            for (id keyObj in existingUserDict) {
                if (![keyObj isKindOfClass:[NSString class]]) {
                    l8um_foreground_user_release(&fgUser);
                    return false;
                }
                NSString *key = (NSString *)keyObj;
                NSData *outerData = [existingUserDict objectForKey:key];
                NSDictionary *outer = l8um_decode_bplist(outerData, [NSDictionary class]);
                if (outer == nil) {
                    l8um_log_msg(true,
                                 "l8usermanager: malformed user bucket in persona.kb for %s",
                                 [key UTF8String]);
                    l8um_foreground_user_release(&fgUser);
                    return false;
                }
                NSArray *entries =
                    l8um_decode_bplist([outer objectForKey:@"BLOB"], [NSArray class]);
                if (entries == nil) {
                    l8um_log_msg(true,
                                 "l8usermanager: malformed BLOB in persona.kb for %s",
                                 [key UTF8String]);
                    l8um_foreground_user_release(&fgUser);
                    return false;
                }
                [preservedRawBuckets setObject:outerData forKey:key];
                [decodedBuckets setObject:entries forKey:key];
                for (id item in entries) {
                    if (![item isKindOfClass:[NSDictionary class]]) {
                        l8um_foreground_user_release(&fgUser);
                        return false;
                    }
                    id pidObj = [(NSDictionary *)item objectForKey:@"UserPersonaID"];
                    if ([pidObj isKindOfClass:[NSNumber class]]) {
                        [usedIDs addObject:(NSNumber *)pidObj];
                    }
                }
            }
        }

        /* Find existing type 0 entry for uid 501 (fgUser.oduuid), case-insensitive bucket match. */
        NSString *fgBucketKey = fgUser.oduuid;
        NSArray<NSDictionary *> *fgEntries = nil;
        for (NSString *k in decodedBuckets) {
            if ([k caseInsensitiveCompare:fgUser.oduuid] == NSOrderedSame) {
                fgBucketKey = k;
                fgEntries = [decodedBuckets objectForKey:k];
                break;
            }
        }

        NSDictionary *existingPersonalEntry = nil;
        for (NSDictionary *ent in fgEntries) {
            id tObj = [ent objectForKey:@"UserPersonaType"];
            if ([tObj isKindOfClass:[NSNumber class]] &&
                [(NSNumber *)tObj unsignedIntValue] == 0) {
                existingPersonalEntry = ent;
                break;
            }
        }

        bool needsWrite = false;
        uint32_t personalID = 0;
        NSString *personalUUID = nil;
        NSString *personalNick = @"Personal";

        if (existingPersonalEntry != nil) {
            id pidObj = [existingPersonalEntry objectForKey:@"UserPersonaID"];
            NSString *uStr = l8um_canonical_uuid_string(
                [existingPersonalEntry objectForKey:@"UserPersonaUniqueString"]);
            if (![pidObj isKindOfClass:[NSNumber class]] ||
                [(NSNumber *)pidObj unsignedIntValue] == 0 ||
                [(NSNumber *)pidObj unsignedIntValue] == UINT32_MAX ||
                uStr == nil) {
                l8um_log_msg(true,
                             "l8usermanager: existing type 0 entry for uid 501 is malformed");
                l8um_foreground_user_release(&fgUser);
                return false;
            }
            personalID = [(NSNumber *)pidObj unsignedIntValue];
            personalUUID = uStr;
        } else {
            /* Pick lowest unused persona ID >= 1000 avoiding persona.kb and kernel collisions. */
            uint32_t candidate = L8UM_MIN_PERSONAL_ID;
            while (candidate < UINT32_MAX) {
                if ([usedIDs containsObject:@(candidate)]) {
                    candidate++;
                    continue;
                }
                if (requireKernel) {
                    struct l8um_kpersona_info_v2 probeInfo;
                    memset(&probeInfo, 0, sizeof(probeInfo));
                    probeInfo.persona_info_version = L8UM_PERSONA_INFO_V2;
                    errno = 0;
                    int prc = l8um_kpersona_info((uid_t)candidate, &probeInfo);
                    if (prc == 0) {
                        candidate++;
                        continue;
                    }
                    if (errno != ESRCH) {
                        l8um_log_msg(true,
                                     "l8usermanager: kpersona_info(%u) failed: %d",
                                     candidate, errno);
                        l8um_foreground_user_release(&fgUser);
                        return false;
                    }
                }
                break;
            }
            if (candidate == UINT32_MAX) {
                l8um_foreground_user_release(&fgUser);
                return false;
            }
            personalID = candidate;
            personalUUID = [[NSUUID UUID] UUIDString];
            needsWrite = true;

            NSDictionary *newEntry = @{
                @"UserPersonaType": @(0U),
                @"UserPersonaID": @(personalID),
                @"UserPersonaUniqueString": personalUUID,
                @"UserPersonaNickName": personalNick,
            };
            NSMutableArray<NSDictionary *> *newFgEntries =
                fgEntries != nil ? [NSMutableArray arrayWithArray:fgEntries]
                                 : [NSMutableArray array];
            [newFgEntries addObject:newEntry];

            NSData *innerBlob = l8um_encode_bplist(newFgEntries);
            if (innerBlob == nil) {
                l8um_foreground_user_release(&fgUser);
                return false;
            }
            NSDictionary *outerContainer = @{
                @"NUMENT": @([newFgEntries count]),
                @"BLOB": innerBlob,
            };
            NSData *outerData = l8um_encode_bplist(outerContainer);
            if (outerData == nil) {
                l8um_foreground_user_release(&fgUser);
                return false;
            }
            [preservedRawBuckets setObject:outerData forKey:fgBucketKey];

            if (existingRoot != nil) {
                generationID += 1ULL;
            } else {
                generationID = 1ULL;
            }

            NSMutableDictionary *newRoot = [NSMutableDictionary dictionary];
            if (existingRoot != nil) {
                [newRoot addEntriesFromDictionary:existingRoot];
            }
            [newRoot setObject:@(manifestVer) forKey:@"UsePersonaManifestVersion"];
            [newRoot setObject:@(generationID) forKey:@"UsePersonaGenerationID"];
            [newRoot setObject:preservedRawBuckets forKey:@"UserPersonaDictionary"];

            NSData *serializedRoot = l8um_encode_bplist(newRoot);
            if (serializedRoot == nil ||
                !l8um_write_file_atomic(personaPath, serializedRoot)) {
                l8um_log_msg(true,
                             "l8usermanager: atomic write to %s failed",
                             personaPath);
                l8um_foreground_user_release(&fgUser);
                return false;
            }
            l8um_log_msg(false,
                         "l8usermanager: wrote uid %u type 0 persona id=%u uuid=%s to persona.kb",
                         fgUser.uid, personalID, [personalUUID UTF8String]);
        }

        if (requireKernel) {
            if (!l8um_ensure_kernel_persona(personalID, fgUser.uid, fgUser.gid,
                                            personalUUID)) {
                l8um_foreground_user_release(&fgUser);
                return false;
            }
            /* Best-effort runtime system personas for launchd SystemPersonaServices
             * and user daemons/apps (see l8um_ensure_system_persona). */
            [usedIDs addObject:@(personalID)];
            (void)l8um_ensure_system_persona(L8UM_PERSONA_SYSTEM, fgUser.uid,
                                             fgUser.gid, "Liter8System", usedIDs);
            (void)l8um_ensure_system_persona(L8UM_PERSONA_SYSTEM_PROXY, fgUser.uid,
                                             fgUser.gid, "Liter8SystemProxy", usedIDs);
        }

        atomic_store(&gPersonalPersonaID, personalID);
        (void)needsWrite;
        l8um_foreground_user_release(&fgUser);
        return true;
    }
}

/* =========================================================================
 * __DATA,__interpose on os_variant_uses_ephemeral_storage
 * ========================================================================= */

static bool l8usermanager_os_variant_uses_ephemeral_storage(const char *subsystem) {
    bool real = l8um_real_ephemeral_storage(subsystem);
    if (!real) {
        return false;
    }
    if (!atomic_load(&gInterposeArmed) || !atomic_load(&gSetupSucceeded)) {
        return real;
    }
    if (!l8um_progname_allows_activation() ||
        !l8um_process_argv_allows_activation() ||
        !l8um_validate_marker_at_path(l8um_marker_path())) {
        return real;
    }
    if (subsystem != NULL && strcmp(subsystem, "com.apple.mobile.keybagd") == 0) {
        /* main() has already called os_log_set_client_type before reaching here. */
        l8um_enable_runtime_logging_and_flush();
        if (!atomic_exchange(&gInterposeLoggedOnce, true)) {
            uint32_t pidVal = atomic_load(&gPersonalPersonaID);
            os_log(l8um_log(),
                   "l8usermanager: ephemeral-storage(com.apple.mobile.keybagd) true -> false (pid %d, persona_id=%u)",
                   getpid(), pidVal);
        }
        return false;
    }
    return real;
}

#ifndef LITER8_UM_TEST
__attribute__((used)) static struct {
    const void *replacement;
    const void *replacee;
} _interpose_os_variant_uses_ephemeral_storage
    __attribute__((section("__DATA,__interpose"))) = {
        (const void *)(unsigned long)&l8usermanager_os_variant_uses_ephemeral_storage,
        (const void *)(unsigned long)&os_variant_uses_ephemeral_storage,
};
#endif

/* =========================================================================
 * __DATA,__interpose on kpersona_info
 * =========================================================================
 * Daemons spawned without a kernel persona (e.g. backupd, atc) cause
 * usermanagerd to call kpersona_info(UINT32_MAX, &info) when resolving the
 * calling process's user UID for personal-persona lookups. Strictly when
 * armed, marker-valid, id == PERSONA_ID_NONE (UINT32_MAX), and the real
 * lookup fails with ESRCH on a v2 struct, delegate to the verified real XNU
 * personal persona (>= 1000, type 5, uid 501).
 */

static int l8um_interpose_kpersona_info(uid_t id,
                                        struct l8um_kpersona_info_v2 *info) {
    int rc = l8um_kpersona_info(id, info);
    if (rc == 0) {
        return 0;
    }
    int origErr = errno;
    if (origErr != ESRCH || id != (uid_t)UINT32_MAX || info == NULL ||
        info->persona_info_version != L8UM_PERSONA_INFO_V2) {
        errno = origErr;
        return rc;
    }
    if (!atomic_load(&gInterposeArmed) || !atomic_load(&gSetupSucceeded)) {
        errno = origErr;
        return rc;
    }
    uint32_t pidVal = atomic_load(&gPersonalPersonaID);
    if (pidVal < L8UM_MIN_PERSONAL_ID || pidVal == UINT32_MAX) {
        errno = origErr;
        return rc;
    }
    if (!l8um_progname_allows_activation() ||
        !l8um_process_argv_allows_activation() ||
        !l8um_validate_marker_at_path(l8um_marker_path())) {
        errno = origErr;
        return rc;
    }

    struct l8um_kpersona_info_v2 fbInfo;
    memset(&fbInfo, 0, sizeof(fbInfo));
    fbInfo.persona_info_version = L8UM_PERSONA_INFO_V2;
    if (l8um_kpersona_info((uid_t)pidVal, &fbInfo) != 0 ||
        fbInfo.persona_info_version != L8UM_PERSONA_INFO_V2 ||
        fbInfo.persona_id != (uid_t)pidVal ||
        fbInfo.persona_type != L8UM_PERSONA_DEFAULT ||
        fbInfo.persona_uid != (uid_t)L8UM_FOREGROUND_UID) {
        errno = origErr;
        return rc;
    }
    memcpy(info, &fbInfo, sizeof(fbInfo));
    if (!atomic_exchange(&gPersonaFallbackLoggedOnce, true)) {
        l8um_log_msg(false,
                     "l8usermanager: kpersona_info(PERSONA_ID_NONE) -> persona_id=%u (pid %d)",
                     pidVal, getpid());
    }
    return 0;
}

#ifndef LITER8_UM_TEST
__attribute__((used)) static struct {
    const void *replacement;
    const void *replacee;
} _interpose_kpersona_info
    __attribute__((section("__DATA,__interpose"))) = {
        (const void *)(unsigned long)&l8um_interpose_kpersona_info,
        (const void *)(unsigned long)&kpersona_info,
};
#endif

__attribute__((constructor))
static void l8um_constructor(void) {
    /* Layer 1: exact executable name. */
    if (!l8um_progname_allows_activation()) {
        return;
    }
    /* Layer 2: reject --init and --switch helper invocations. */
    if (!l8um_process_argv_allows_activation()) {
        l8um_log_msg(false,
                     "l8usermanager: dormant on --init/--switch invocation");
        return;
    }
    /* Layer 3: System-volume marker must be root-owned 0600 regular file. */
    if (!l8um_validate_marker_at_path(l8um_marker_path())) {
        l8um_log_msg(false,
                     "l8usermanager: dormant (marker absent or invalid)");
        return;
    }

    /* Populate persona.kb + allocate real XNU kernel persona >= 1000. */
    if (!l8um_ensure_personal_persona_and_kernel(true)) {
        l8um_log_msg(true,
                     "l8usermanager: setup failed-closed; remaining dormant");
        return;
    }
    atomic_store(&gSetupSucceeded, true);
    atomic_store(&gInterposeArmed, true);
    l8um_log_msg(false,
                 "l8usermanager: interpose armed for pid %d (persona_id=%u)",
                 getpid(), atomic_load(&gPersonalPersonaID));
}
