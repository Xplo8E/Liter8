/* Jetsam multiplier request watch for pfwatch.
 *
 * The operator drops "<1-5>" into /private/var/mobile/.liter8-jetsam-request;
 * pfwatch validates that file, consumes it, and republishes the value as
 * <jbroot>/etc/lhook.jetsam, which launchd's spawn hook reads. The multiplier
 * itself is applied by the kernel through memorystatus_control(), so nothing
 * here carries a per-build offset or private struct offset.
 *
 * Pure C99, no Foundation, no shell: a request file is attacker-reachable
 * (mobile owns the directory), so every check fails closed and nothing is
 * unlinked until lstat() proves the path still names the inode we validated.
 */
#ifndef LITER8_PFWATCH_JETSAM_H
#define LITER8_PFWATCH_JETSAM_H

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "../common/l8_jbroot.h"
#include "../launchdhook/lhook_jetsam.h"

#ifndef PFWATCH_JETSAM_REQUEST_DIR
#define PFWATCH_JETSAM_REQUEST_DIR "/private/var/mobile"
#endif

#ifndef PFWATCH_JETSAM_REQUEST_PATH
#define PFWATCH_JETSAM_REQUEST_PATH "/private/var/mobile/.liter8-jetsam-request"
#endif

/* Only the mobile user writes requests; root ownership is not accepted. */
#ifndef PFWATCH_JETSAM_MOBILE_UID
#define PFWATCH_JETSAM_MOBILE_UID ((uid_t)501)
#endif

#ifndef PFWATCH_JETSAM_POLL_INTERVAL_NS
#define PFWATCH_JETSAM_POLL_INTERVAL_NS (2ULL * 1000000000ULL)
#endif

typedef void (*pfwatch_jetsam_log_fn)(void *ctx, const char *fmt, ...);

typedef enum {
    PFWATCH_JETSAM_OK = 0,
    PFWATCH_JETSAM_ABSENT = 1,
    PFWATCH_JETSAM_OPEN_FAILED = -1,
    PFWATCH_JETSAM_NOT_REGULAR = -2,
    PFWATCH_JETSAM_BAD_NLINK = -3,
    PFWATCH_JETSAM_BAD_MODE = -4,
    PFWATCH_JETSAM_BAD_OWNER = -5,
    PFWATCH_JETSAM_BAD_SIZE = -6,
    PFWATCH_JETSAM_READ_FAILED = -7,
    PFWATCH_JETSAM_CHANGED_BEFORE_UNLINK = -8,
    PFWATCH_JETSAM_UNLINK_FAILED = -9,
    PFWATCH_JETSAM_INVALID_VALUE = -10,
    PFWATCH_JETSAM_JBROOT_FAILED = -11,
    PFWATCH_JETSAM_WRITE_FAILED = -12
} pfwatch_jetsam_code_t;

typedef struct {
    uint64_t last_poll_ns;
    bool has_polled;
    int last_invalid_code;
} pfwatch_jetsam_state_t;

static inline uint64_t pfwatch_jetsam_now_ns(void) {
    struct timespec ts = {0, 0};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* Logs a rejection once per distinct code so a file that cannot be unlinked
 * does not spam the log on every 2s poll. Never includes file content. */
static inline void pfwatch_jetsam_log_once(pfwatch_jetsam_state_t *state,
                                          pfwatch_jetsam_log_fn log_fn, void *log_ctx,
                                          int code, const char *what, int err) {
    if (!state || state->last_invalid_code == code || !log_fn) return;
    state->last_invalid_code = code;
    if (err != 0) {
        log_fn(log_ctx, "[pfwatch] jetsam rejected: %s (%d: %s)\n",
               what, code, strerror(err));
    } else {
        log_fn(log_ctx, "[pfwatch] jetsam rejected: %s (%d)\n", what, code);
    }
}

/* Unlinks the request only when the path still names the validated inode. */
static inline int pfwatch_jetsam_unlink_if_same(const struct stat *st) {
    struct stat lst;
    if (lstat(PFWATCH_JETSAM_REQUEST_PATH, &lst) != 0 ||
        !S_ISREG(lst.st_mode) ||
        lst.st_dev != st->st_dev || lst.st_ino != st->st_ino) {
        return -1;
    }
    return unlink(PFWATCH_JETSAM_REQUEST_PATH) == 0 ? 0 : -1;
}

static inline int pfwatch_jetsam_check_once(pfwatch_jetsam_state_t *state,
                                            pfwatch_jetsam_log_fn log_fn, void *log_ctx) {
    pfwatch_jetsam_state_t local_state = {0};
    if (!state) state = &local_state;

    int fd = open(PFWATCH_JETSAM_REQUEST_PATH,
                  O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        int saved_errno = errno;
        if (saved_errno == ENOENT) {
            state->last_invalid_code = PFWATCH_JETSAM_OK;
            return 0;
        }
        if (saved_errno == ELOOP) {
            pfwatch_jetsam_log_once(state, log_fn, log_ctx, PFWATCH_JETSAM_NOT_REGULAR,
                                    "request is a symlink", 0);
            return -1;
        }
        pfwatch_jetsam_log_once(state, log_fn, log_ctx, PFWATCH_JETSAM_OPEN_FAILED,
                                "request open failed", saved_errno);
        return -1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        int saved_errno = errno;
        close(fd);
        pfwatch_jetsam_log_once(state, log_fn, log_ctx, PFWATCH_JETSAM_OPEN_FAILED,
                                "request fstat failed", saved_errno);
        return -1;
    }

    if (!S_ISREG(st.st_mode)) {
        close(fd);
        pfwatch_jetsam_log_once(state, log_fn, log_ctx, PFWATCH_JETSAM_NOT_REGULAR,
                                "request is not a regular file", 0);
        return -1;
    }
    if (st.st_nlink != 1) {
        close(fd);
        pfwatch_jetsam_log_once(state, log_fn, log_ctx, PFWATCH_JETSAM_BAD_NLINK,
                                "request has unexpected link count", 0);
        return -1;
    }
    if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        close(fd);
        pfwatch_jetsam_log_once(state, log_fn, log_ctx, PFWATCH_JETSAM_BAD_MODE,
                                "request is group or world writable", 0);
        return -1;
    }
    if (st.st_uid != (uid_t)PFWATCH_JETSAM_MOBILE_UID) {
        close(fd);
        pfwatch_jetsam_log_once(state, log_fn, log_ctx, PFWATCH_JETSAM_BAD_OWNER,
                                "request owner is not mobile", 0);
        return -1;
    }

    /* Oversized or empty: nothing to read, but a mobile-owned regular file we
     * can safely unlink must not be left to spin the poll forever. */
    if (st.st_size <= 0 || st.st_size > (off_t)LHOOK_JETSAM_MAX_FILE_BYTES) {
        int cleaned = pfwatch_jetsam_unlink_if_same(&st);
        close(fd);
        pfwatch_jetsam_log_once(state, log_fn, log_ctx, PFWATCH_JETSAM_BAD_SIZE,
                                cleaned == 0 ? "request size out of range"
                                             : "request size out of range (kept)",
                                0);
        return -1;
    }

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

    if (read_failed || total == 0 || total > LHOOK_JETSAM_MAX_FILE_BYTES) {
        int cleaned = pfwatch_jetsam_unlink_if_same(&st);
        close(fd);
        if (read_failed) {
            pfwatch_jetsam_log_once(state, log_fn, log_ctx, PFWATCH_JETSAM_READ_FAILED,
                                    "request read failed", 0);
        } else {
            pfwatch_jetsam_log_once(state, log_fn, log_ctx, PFWATCH_JETSAM_BAD_SIZE,
                                    cleaned == 0 ? "request content size out of range"
                                                 : "request content size out of range (kept)",
                                    0);
        }
        return -1;
    }

    /* Unlink before applying so a failed apply cannot replay the request, and
     * only after proving the path still names the inode we read. */
    struct stat lst;
    if (lstat(PFWATCH_JETSAM_REQUEST_PATH, &lst) != 0 ||
        !S_ISREG(lst.st_mode) ||
        lst.st_dev != st.st_dev || lst.st_ino != st.st_ino) {
        close(fd);
        pfwatch_jetsam_log_once(state, log_fn, log_ctx,
                                PFWATCH_JETSAM_CHANGED_BEFORE_UNLINK,
                                "request changed before unlink", 0);
        return -1;
    }
    if (unlink(PFWATCH_JETSAM_REQUEST_PATH) != 0) {
        int saved_errno = errno;
        close(fd);
        pfwatch_jetsam_log_once(state, log_fn, log_ctx, PFWATCH_JETSAM_UNLINK_FAILED,
                                "failed to unlink request", saved_errno);
        return -1;
    }
    close(fd);

    int val = LHOOK_JETSAM_DEFAULT;
    if (lhook_jetsam_parse_buffer(buf, total, &val) != 0) {
        pfwatch_jetsam_log_once(state, log_fn, log_ctx, PFWATCH_JETSAM_INVALID_VALUE,
                                "request value invalid", 0);
        return -1;
    }

    char jbroot[L8_JBROOT_PATH_MAX];
    if (l8_jbroot_discover(jbroot, sizeof(jbroot), NULL) != 0) {
        pfwatch_jetsam_log_once(state, log_fn, log_ctx, PFWATCH_JETSAM_JBROOT_FAILED,
                                "jbroot discovery failed", errno);
        return -1;
    }

    char etc_dir[L8_JBROOT_SCRATCH_MAX];
    char cfg_path[L8_JBROOT_SCRATCH_MAX];
    if (l8_jbroot_join(etc_dir, sizeof(etc_dir), jbroot, "etc") != 0 ||
        l8_jbroot_join(cfg_path, sizeof(cfg_path), jbroot, LHOOK_JETSAM_REL) != 0) {
        pfwatch_jetsam_log_once(state, log_fn, log_ctx, PFWATCH_JETSAM_JBROOT_FAILED,
                                "jbroot path too long", errno);
        return -1;
    }

    if (lhook_jetsam_write_at(etc_dir, cfg_path, val) != 0) {
        pfwatch_jetsam_log_once(state, log_fn, log_ctx, PFWATCH_JETSAM_WRITE_FAILED,
                                "config write failed", errno);
        return -1;
    }

    state->last_invalid_code = PFWATCH_JETSAM_OK;
    if (log_fn) {
        log_fn(log_ctx, "[pfwatch] jetsam: applied multiplier %d\n", val);
    }
    return 1;
}

/* Single monotonic gate. The timestamp is always refreshed before the check so
 * a rejection cannot leave a stale timestamp behind and re-run immediately.
 * If the clock steps backward, re-baseline without running early.
 * Returns 0 when skipped, otherwise the check's result (1 applied, -1 rejected). */
static inline int pfwatch_jetsam_poll_if_due(pfwatch_jetsam_state_t *state, uint64_t now_ns,
                                             bool force,
                                             pfwatch_jetsam_log_fn log_fn, void *log_ctx) {
    if (!state) return 0;
    if (!force && state->has_polled) {
        if (now_ns < state->last_poll_ns) {
            state->last_poll_ns = now_ns;
            return 0;
        }
        if ((now_ns - state->last_poll_ns) < (uint64_t)PFWATCH_JETSAM_POLL_INTERVAL_NS) {
            return 0;
        }
    }
    state->last_poll_ns = now_ns;
    state->has_polled = true;
    return pfwatch_jetsam_check_once(state, log_fn, log_ctx);
}

#endif /* LITER8_PFWATCH_JETSAM_H */
