/* Per-process jetsam memory-limit multiplier for launchd's spawn path.
 *
 * The operator writes a single digit 1-5 to <jbroot>/etc/lhook.jetsam and each
 * injected, non-denied process launchd spawns gets its per-process memlimit
 * scaled by that factor through the public memorystatus_control() get/set
 * property commands. The limit itself is read from the kernel, never assumed,
 * so this carries no per-build offset or device table.
 *
 * Pure C99, system headers only, no allocation and no lock: this runs inside
 * PID 1 before the Data volume is necessarily mounted, in the same spawn path
 * that must never fail. Every helper fails closed to the stock limit.
 */
#ifndef LITER8_LHOOK_JETSAM_H
#define LITER8_LHOOK_JETSAM_H
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Relative to <jbroot>, like etc/lhook.deny. */
#define LHOOK_JETSAM_REL "etc/lhook.jetsam"

/* 1 is the stock limit: 1-5 are the only accepted values, 1 is a no-op. */
#define LHOOK_JETSAM_MIN 1
#define LHOOK_JETSAM_MAX 5
#define LHOOK_JETSAM_DEFAULT 1

/* Longest legal content is "5\n"; anything larger is not a digit file. */
#define LHOOK_JETSAM_MAX_FILE_BYTES 8

/* 0755 for etc/, 0644 for the config file, spelled as mode bits. */
#define LHOOK_JETSAM_MODE_DIR  (S_IRWXU | S_IRGRP | S_IXGRP | S_IROTH | S_IXOTH)
#define LHOOK_JETSAM_MODE_FILE (S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH)

/* <sys/memorystatus.h> private command numbers. GET fills a
 * lhook_memlimit_props_t, SET applies one; the *_attr words are kernel-owned
 * flags (FATAL means kill rather than jetsam on limit) that must be sent back
 * verbatim. */
#define LHOOK_MEMORYSTATUS_CMD_SET_MEMLIMIT_PROPERTIES 7u
#define LHOOK_MEMORYSTATUS_CMD_GET_MEMLIMIT_PROPERTIES 8u
#define LHOOK_MEMORYSTATUS_MEMLIMIT_ATTR_FATAL 0x1u

/* Host tests run as a normal user against a temp tree. Production trusts only
 * root-owned files unless the tree is explicitly a test tree. */
#ifndef LHOOK_JETSAM_SKIP_UID_CHECK
#ifdef L8_JBROOT_SKIP_UID_CHECK
#define LHOOK_JETSAM_SKIP_UID_CHECK 1
#else
#define LHOOK_JETSAM_SKIP_UID_CHECK 0
#endif
#endif

typedef struct lhook_memlimit_props {
    int32_t  memlimit_active;
    uint32_t memlimit_active_attr;
    int32_t  memlimit_inactive;
    uint32_t memlimit_inactive_attr;
} lhook_memlimit_props_t;

/* This struct is passed straight to the kernel, so a padding change would
 * silently corrupt the attributes. -std=c99 has no _Static_assert; a negative
 * array size is the portable compile-time failure. */
typedef char lhook_memlimit_props_size_check[
    (sizeof(lhook_memlimit_props_t) == 16) ? 1 : -1];
typedef char lhook_memlimit_props_layout_check[
    (offsetof(lhook_memlimit_props_t, memlimit_active) == 0 &&
     offsetof(lhook_memlimit_props_t, memlimit_active_attr) == 4 &&
     offsetof(lhook_memlimit_props_t, memlimit_inactive) == 8 &&
     offsetof(lhook_memlimit_props_t, memlimit_inactive_attr) == 12) ? 1 : -1];

/* Exactly "1".."5", optionally with one trailing newline. Anything else,
 * including embedded NULs, spaces and extra lines, is rejected. */
static inline int lhook_jetsam_parse_buffer(const char *buf, size_t len, int *out_val) {
    if (out_val) *out_val = LHOOK_JETSAM_DEFAULT;
    if (!buf || !out_val) return -1;
    if (len == 1 && buf[0] >= '1' && buf[0] <= '5') {
        *out_val = buf[0] - '0';
        return 0;
    }
    if (len == 2 && buf[0] >= '1' && buf[0] <= '5' && buf[1] == '\n') {
        *out_val = buf[0] - '0';
        return 0;
    }
    return -1;
}

/* Read and validate path as a root-owned, non-group/world-writable regular file
 * of at most LHOOK_JETSAM_MAX_FILE_BYTES. Returns 0 with *out_val set (absent
 * file included, *out_from_file 0), -1 with *out_val 1 on any rejection.
 * *out_reason is a static string for diagnostics, never a format for a log line
 * on the hot path. */
static inline int lhook_jetsam_read_at(const char *path, int *out_val,
                                       int *out_from_file, const char **out_reason) {
    if (out_val) *out_val = LHOOK_JETSAM_DEFAULT;
    if (out_from_file) *out_from_file = 0;
    if (out_reason) *out_reason = "default";
    if (!path || !path[0]) {
        if (out_reason) *out_reason = "invalid_path";
        return -1;
    }

    struct stat lst;
    if (lstat(path, &lst) != 0) {
        if (errno == ENOENT) return 0;
        if (out_reason) *out_reason = "stat_failed";
        return -1;
    }
    if (!S_ISREG(lst.st_mode)) {
        if (out_reason) *out_reason = "not_regular";
        return -1;
    }
#if !LHOOK_JETSAM_SKIP_UID_CHECK
    if (lst.st_uid != 0) {
        if (out_reason) *out_reason = "bad_owner";
        return -1;
    }
#endif
    if ((lst.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        if (out_reason) *out_reason = "bad_mode";
        return -1;
    }
    if (lst.st_size <= 0 || lst.st_size > (off_t)LHOOK_JETSAM_MAX_FILE_BYTES) {
        if (out_reason) *out_reason = "bad_size";
        return -1;
    }

    /* O_NOFOLLOW closes the symlink swap race, O_NONBLOCK keeps a path swapped
     * for a FIFO from blocking launchd forever. */
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        if (out_reason) *out_reason = "open_failed";
        return -1;
    }

    struct stat fst;
    if (fstat(fd, &fst) != 0) {
        close(fd);
        if (out_reason) *out_reason = "stat_failed";
        return -1;
    }
    if (fst.st_dev != lst.st_dev || fst.st_ino != lst.st_ino ||
        !S_ISREG(fst.st_mode) ||
#if !LHOOK_JETSAM_SKIP_UID_CHECK
        fst.st_uid != 0 ||
#endif
        (fst.st_mode & (S_IWGRP | S_IWOTH)) != 0 ||
        fst.st_size <= 0 || fst.st_size > (off_t)LHOOK_JETSAM_MAX_FILE_BYTES) {
        close(fd);
        if (out_reason) *out_reason = "changed";
        return -1;
    }

    /* One byte past the limit so a file that grew after lstat is caught. */
    char buf[LHOOK_JETSAM_MAX_FILE_BYTES + 1];
    size_t total = 0;
    int read_failed = 0;
    while (total < sizeof(buf)) {
        ssize_t n = read(fd, buf + total, sizeof(buf) - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            read_failed = 1;
            break;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);

    if (read_failed) {
        if (out_reason) *out_reason = "read_failed";
        return -1;
    }
    if (total == 0 || total > LHOOK_JETSAM_MAX_FILE_BYTES) {
        if (out_reason) *out_reason = "bad_size";
        return -1;
    }
    int val = LHOOK_JETSAM_DEFAULT;
    if (lhook_jetsam_parse_buffer(buf, total, &val) != 0) {
        if (out_val) *out_val = LHOOK_JETSAM_DEFAULT;
        if (out_reason) *out_reason = "invalid_content";
        return -1;
    }
    if (out_val) *out_val = val;
    if (out_from_file) *out_from_file = 1;
    if (out_reason) *out_reason = "file";
    return 0;
}

/* multiplier 1 is the stock limit, so it is never "scaled". A non-positive
 * current limit is the kernel's "no limit" sentinel and must stay untouched,
 * and the result never drops below the current value. */
static inline int32_t lhook_jetsam_scale_limit_mb(int32_t current_mb, int multiplier) {
    if (multiplier <= LHOOK_JETSAM_MIN || multiplier > LHOOK_JETSAM_MAX ||
        current_mb <= 0) {
        return current_mb;
    }
    int64_t scaled = (int64_t)current_mb * (int64_t)multiplier;
    if (scaled > (int64_t)INT32_MAX) scaled = (int64_t)INT32_MAX;
    if (scaled < (int64_t)current_mb) return current_mb;
    return (int32_t)scaled;
}

/* Atomically publish value to config_path (0644, "<digit>\n", root-owned when
 * running as root). The containing directory must already be a real,
 * root-owned directory that is not group/world writable: a symlinked etc would
 * let any writer redirect launchd's config. */
static inline int lhook_jetsam_write_at(const char *etc_dir, const char *config_path, int value) {
    if (!etc_dir || !config_path ||
        value < LHOOK_JETSAM_MIN || value > LHOOK_JETSAM_MAX) {
        errno = EINVAL;
        return -1;
    }
    if (mkdir(etc_dir, LHOOK_JETSAM_MODE_DIR) != 0 && errno != EEXIST) return -1;

    struct stat dst;
    if (lstat(etc_dir, &dst) != 0) return -1;
    if (!S_ISDIR(dst.st_mode)) {
        errno = ENOTDIR;
        return -1;
    }
#if !LHOOK_JETSAM_SKIP_UID_CHECK
    if (dst.st_uid != 0) {
        errno = EPERM;
        return -1;
    }
#endif
    if ((dst.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        errno = EACCES;
        return -1;
    }

    char tmp[PATH_MAX];
    int plen = snprintf(tmp, sizeof(tmp), "%s.XXXXXX", config_path);
    if (plen < 0 || (size_t)plen >= sizeof(tmp)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    int fd = mkstemp(tmp);
    if (fd < 0) return -1;

    int saved_errno = 0;
    int ok = 1;
    if (fchmod(fd, LHOOK_JETSAM_MODE_FILE) != 0) {
        saved_errno = errno;
        ok = 0;
    }
    if (ok && geteuid() == 0 && fchown(fd, 0, 0) != 0) {
        saved_errno = errno;
        ok = 0;
    }
    const char content[2] = { (char)('0' + value), '\n' };
    size_t off = 0;
    while (ok && off < sizeof(content)) {
        ssize_t w = write(fd, content + off, sizeof(content) - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            saved_errno = errno;
            ok = 0;
            break;
        }
        if (w == 0) {
            saved_errno = EIO;
            ok = 0;
            break;
        }
        off += (size_t)w;
    }
    if (ok && fsync(fd) != 0) {
        saved_errno = errno;
        ok = 0;
    }
    int close_failed = (close(fd) != 0);
    if (close_failed) saved_errno = errno;
    if (ok && close_failed) ok = 0;
    if (ok && rename(tmp, config_path) != 0) {
        saved_errno = errno;
        ok = 0;
    }
    if (!ok) {
        unlink(tmp);
        errno = saved_errno ? saved_errno : EIO;
        return -1;
    }

    /* Best effort: the rename is already durable in the file itself. */
    int dfd = open(etc_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd >= 0) {
        (void)fsync(dfd);
        (void)close(dfd);
    }
    return 0;
}

static inline int lhook_jetsam_reset_at(const char *config_path) {
    if (!config_path || !config_path[0]) {
        errno = EINVAL;
        return -1;
    }
    if (unlink(config_path) != 0 && errno != ENOENT) return -1;
    return 0;
}

#ifdef LHOOK_JETSAM_ENABLE_SYSCALL
/* Private but stable libsystem export; declared here rather than pulling in
 * <sys/memorystatus.h>, which is not in the public SDK. Host tests provide a
 * mock instead. */
#ifndef LHOOK_TEST_MEMORYSTATUS
extern int memorystatus_control(uint32_t command, int32_t pid, uint32_t flags,
                                void *buffer, size_t buffersize);
#endif

/* Read the live per-process limits and write back scaled ones. Returns 0 when
 * there is nothing to do (including a multiplier of 1), -1 on a kernel error.
 * GET's result is the only source of the current limit, and the attribute
 * words are copied from it unchanged. */
static inline int lhook_jetsam_apply(pid_t pid, int multiplier) {
    if (pid <= 0 || multiplier <= LHOOK_JETSAM_MIN || multiplier > LHOOK_JETSAM_MAX) {
        return 0;
    }
    lhook_memlimit_props_t props;
    memset(&props, 0, sizeof(props));
    if (memorystatus_control(LHOOK_MEMORYSTATUS_CMD_GET_MEMLIMIT_PROPERTIES,
                             (int32_t)pid, 0u, &props, sizeof(props)) != 0) {
        return -1;
    }
    int32_t new_active = lhook_jetsam_scale_limit_mb(props.memlimit_active, multiplier);
    int32_t new_inactive = lhook_jetsam_scale_limit_mb(props.memlimit_inactive, multiplier);
    if (new_active == props.memlimit_active && new_inactive == props.memlimit_inactive) {
        return 0;
    }
    lhook_memlimit_props_t next = props;
    next.memlimit_active = new_active;
    next.memlimit_inactive = new_inactive;
    return memorystatus_control(LHOOK_MEMORYSTATUS_CMD_SET_MEMLIMIT_PROPERTIES,
                                (int32_t)pid, 0u, &next, sizeof(next)) == 0 ? 0 : -1;
}
#endif

#endif /* LITER8_LHOOK_JETSAM_H */
