#ifndef LITER8_PFWATCH_REBOOT_H
#define LITER8_PFWATCH_REBOOT_H

#include <CommonCrypto/CommonDigest.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PFWATCH_REQUEST_PATH
#define PFWATCH_REQUEST_PATH "/private/var/mobile/.liter8-reboot-request"
#endif

#ifndef PFWATCH_PIN_PATH
#define PFWATCH_PIN_PATH "/private/var/root/.liter8/l8reboot.sha256"
#endif

#ifndef PFWATCH_REBOOT_BIN
#define PFWATCH_REBOOT_BIN "/usr/local/bin/l8reboot"
#endif

#ifndef PFWATCH_LOG_PATH
#define PFWATCH_LOG_PATH "/private/var/mobile/pfwatch.log"
#endif

#ifndef PFWATCH_ALLOWED_UID
#define PFWATCH_ALLOWED_UID ((uid_t)501)
#endif

#ifndef PFWATCH_ROOT_UID
#define PFWATCH_ROOT_UID ((uid_t)0)
#endif

#ifndef PFWATCH_REQUIRE_ROOT_BIN
#define PFWATCH_REQUIRE_ROOT_BIN 1
#endif

#ifndef PFWATCH_REBOOT_POLL_NS
#define PFWATCH_REBOOT_POLL_NS 2000000000ULL
#endif

#ifndef PFWATCH_REBOOT_BIN_MAX_BYTES
#define PFWATCH_REBOOT_BIN_MAX_BYTES (16ULL * 1024ULL * 1024ULL)
#endif

typedef enum {
    PFWATCH_REBOOT_NONE = 0,
    PFWATCH_REBOOT_EXECUTED = 1,
    PFWATCH_REBOOT_REJECTED = -1,
    PFWATCH_REBOOT_EXEC_FAILED = -2
} pfwatch_reboot_status_t;

typedef struct {
    uint64_t last_poll_ns;
    bool has_polled;
    int last_invalid_code;
} pfwatch_reboot_state_t;

enum {
    PFWATCH_INVALID_NONE = 0,
    PFWATCH_INVALID_FSTAT = -100,
    PFWATCH_INVALID_ISDIR = -101,
    PFWATCH_INVALID_NOT_REG = -102,
    PFWATCH_INVALID_HARDLINK = -103,
    PFWATCH_INVALID_MODE = -104,
    PFWATCH_INVALID_UID = -105,
    PFWATCH_INVALID_UNLINK = -106
};

static inline int pfwatch_open_safe_log_fd(void) {
    int fd = open(PFWATCH_LOG_PATH,
                  O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                  S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
    if (fd < 0) return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 ||
        !S_ISREG(st.st_mode) ||
        st.st_uid != (uid_t)PFWATCH_ROOT_UID ||
        st.st_nlink != 1) {
        close(fd);
        return -1;
    }

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 ||
        ((flags & O_NONBLOCK) && fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) != 0)) {
        close(fd);
        return -1;
    }
    return fd;
}

static inline void pfwatch_write_all(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t written = write(fd, buf + off, len - off);
        if (written < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (written == 0) break;
        off += (size_t)written;
    }
}

__attribute__((format(printf, 1, 2)))
static inline void pfwatch_reboot_logf(const char *fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n <= 0) return;

    size_t len = (size_t)n;
    if (len >= sizeof(buf)) {
        len = sizeof(buf) - 1;
        buf[len - 1] = '\n';
    }

    int fd = pfwatch_open_safe_log_fd();
    if (fd < 0) return;
    pfwatch_write_all(fd, buf, len);
    close(fd);
}

static inline bool pfwatch_hex_nibble(unsigned char c, uint8_t *out) {
    if (c >= '0' && c <= '9') {
        *out = (uint8_t)(c - '0');
        return true;
    }
    if (c >= 'a' && c <= 'f') {
        *out = (uint8_t)(10 + (c - 'a'));
        return true;
    }
    return false;
}

/*
 * Step 1-3: Validate PFWATCH_REQUEST_PATH and unlink it BEFORE acting.
 * Returns 1 if a valid request was validated and unlinked, 0 if absent
 * (ENOENT), or -1 if invalid or unlink failed (logged & cleaned up where safe).
 */
static inline int pfwatch_reboot_consume_request(pfwatch_reboot_state_t *state) {
    int req_fd = open(PFWATCH_REQUEST_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (req_fd < 0) {
        int err = errno;
        if (err == ENOENT) {
            state->last_invalid_code = PFWATCH_INVALID_NONE;
            return 0;
        }
        if (state->last_invalid_code != err) {
            pfwatch_reboot_logf("[pfwatch] reboot rejected: request open failed (%s)\n",
                                strerror(err));
        }
        struct stat lst;
        bool can_unlink = (err == ELOOP) ||
                          (lstat(PFWATCH_REQUEST_PATH, &lst) == 0 && !S_ISDIR(lst.st_mode));
        if (can_unlink && unlink(PFWATCH_REQUEST_PATH) == 0) {
            state->last_invalid_code = PFWATCH_INVALID_NONE;
        } else {
            state->last_invalid_code = err;
        }
        return -1;
    }

    struct stat req_st;
    if (fstat(req_fd, &req_st) != 0) {
        int err = errno;
        close(req_fd);
        if (state->last_invalid_code != PFWATCH_INVALID_FSTAT) {
            pfwatch_reboot_logf("[pfwatch] reboot rejected: request fstat failed (%s)\n",
                                strerror(err));
        }
        struct stat lst;
        if (lstat(PFWATCH_REQUEST_PATH, &lst) == 0 &&
            !S_ISDIR(lst.st_mode) &&
            unlink(PFWATCH_REQUEST_PATH) == 0) {
            state->last_invalid_code = PFWATCH_INVALID_NONE;
        } else {
            state->last_invalid_code = PFWATCH_INVALID_FSTAT;
        }
        return -1;
    }

    int invalid_code = PFWATCH_INVALID_NONE;
    const char *reason = NULL;
    if (!S_ISREG(req_st.st_mode)) {
        if (S_ISDIR(req_st.st_mode)) {
            invalid_code = PFWATCH_INVALID_ISDIR;
            reason = "request is a directory";
        } else {
            invalid_code = PFWATCH_INVALID_NOT_REG;
            reason = "request is not a regular file";
        }
    } else if (req_st.st_nlink != 1) {
        invalid_code = PFWATCH_INVALID_HARDLINK;
        reason = "request has unexpected link count";
    } else if ((req_st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        invalid_code = PFWATCH_INVALID_MODE;
        reason = "request is group or world writable";
    } else if (req_st.st_uid != (uid_t)PFWATCH_ROOT_UID &&
               req_st.st_uid != (uid_t)PFWATCH_ALLOWED_UID) {
        invalid_code = PFWATCH_INVALID_UID;
        reason = "request owner not allowed";
    }

    if (invalid_code != PFWATCH_INVALID_NONE) {
        bool is_dir = S_ISDIR(req_st.st_mode);
        unsigned mode_bits = (unsigned)(req_st.st_mode & 07777);
        unsigned long uid_val = (unsigned long)req_st.st_uid;
        unsigned long nlink_val = (unsigned long)req_st.st_nlink;
        close(req_fd);
        if (state->last_invalid_code != invalid_code) {
            pfwatch_reboot_logf(
                "[pfwatch] reboot rejected: %s (mode=0%o uid=%lu nlink=%lu)\n",
                reason, mode_bits, uid_val, nlink_val);
        }
        if (!is_dir && unlink(PFWATCH_REQUEST_PATH) == 0) {
            state->last_invalid_code = PFWATCH_INVALID_NONE;
        } else {
            state->last_invalid_code = invalid_code;
        }
        return -1;
    }

    /*
     * Unlink before verifying/executing l8reboot. /private/var/mobile persists
     * across userspace reboots, so proceeding after a failed unlink would risk
     * an infinite reboot loop.
     */
    if (unlink(PFWATCH_REQUEST_PATH) != 0) {
        int unlink_err = errno;
        close(req_fd);
        if (state->last_invalid_code != PFWATCH_INVALID_UNLINK) {
            pfwatch_reboot_logf("[pfwatch] reboot rejected: failed to unlink request (%s)\n",
                                strerror(unlink_err));
            state->last_invalid_code = PFWATCH_INVALID_UNLINK;
        }
        return -1;
    }

    close(req_fd);
    state->last_invalid_code = PFWATCH_INVALID_NONE;
    return 1;
}

/* Step 4: Read and validate pinned SHA-256 digest from PFWATCH_PIN_PATH. */
static inline bool pfwatch_reboot_read_pin(uint8_t expected[CC_SHA256_DIGEST_LENGTH]) {
    int pin_fd = open(PFWATCH_PIN_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (pin_fd < 0) {
        pfwatch_reboot_logf("[pfwatch] reboot rejected: pin open failed (%s)\n",
                            strerror(errno));
        return false;
    }

    struct stat pin_st;
    if (fstat(pin_fd, &pin_st) != 0) {
        pfwatch_reboot_logf("[pfwatch] reboot rejected: pin fstat failed (%s)\n",
                            strerror(errno));
        close(pin_fd);
        return false;
    }

    if (!S_ISREG(pin_st.st_mode) || pin_st.st_nlink != 1) {
        pfwatch_reboot_logf("[pfwatch] reboot rejected: pin is not a unique regular file\n");
        close(pin_fd);
        return false;
    }
#if (PFWATCH_REQUIRE_ROOT_BIN) != 0
    if (pin_st.st_uid != (uid_t)PFWATCH_ROOT_UID) {
        pfwatch_reboot_logf("[pfwatch] reboot rejected: pin owner uid %lu != %lu\n",
                            (unsigned long)pin_st.st_uid,
                            (unsigned long)(uid_t)PFWATCH_ROOT_UID);
        close(pin_fd);
        return false;
    }
#endif
    if ((pin_st.st_mode & 07777) != 0600) {
        pfwatch_reboot_logf("[pfwatch] reboot rejected: pin mode 0%o != 0600\n",
                            (unsigned)(pin_st.st_mode & 07777));
        close(pin_fd);
        return false;
    }
    if (pin_st.st_size != 64 && pin_st.st_size != 65) {
        pfwatch_reboot_logf("[pfwatch] reboot rejected: pin size %lld invalid\n",
                            (long long)pin_st.st_size);
        close(pin_fd);
        return false;
    }

    char pin_buf[66];
    size_t total = 0;
    while (total < sizeof(pin_buf)) {
        ssize_t n = read(pin_fd, pin_buf + total, sizeof(pin_buf) - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            pfwatch_reboot_logf("[pfwatch] reboot rejected: pin read error (%s)\n",
                                strerror(errno));
            close(pin_fd);
            return false;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(pin_fd);

    if (total != (size_t)pin_st.st_size ||
        (total != 64 && !(total == 65 && pin_buf[64] == '\n'))) {
        pfwatch_reboot_logf("[pfwatch] reboot rejected: invalid pin format (len=%zu)\n", total);
        return false;
    }

    for (size_t i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        uint8_t hi = 0;
        uint8_t lo = 0;
        if (!pfwatch_hex_nibble((unsigned char)pin_buf[2 * i], &hi) ||
            !pfwatch_hex_nibble((unsigned char)pin_buf[2 * i + 1], &lo)) {
            pfwatch_reboot_logf("[pfwatch] reboot rejected: malformed pin hex\n");
            return false;
        }
        expected[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

/* Step 5: Open PFWATCH_REBOOT_BIN, verify metadata, and SHA-256 hash open fd. */
static inline bool pfwatch_reboot_verify_binary(const uint8_t expected[CC_SHA256_DIGEST_LENGTH]) {
    int bin_fd = open(PFWATCH_REBOOT_BIN, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (bin_fd < 0) {
        pfwatch_reboot_logf("[pfwatch] reboot rejected: binary open failed (%s)\n",
                            strerror(errno));
        return false;
    }

    struct stat bin_st;
    if (fstat(bin_fd, &bin_st) != 0) {
        pfwatch_reboot_logf("[pfwatch] reboot rejected: binary fstat failed (%s)\n",
                            strerror(errno));
        close(bin_fd);
        return false;
    }

    if (!S_ISREG(bin_st.st_mode) || bin_st.st_nlink != 1) {
        pfwatch_reboot_logf("[pfwatch] reboot rejected: binary is not a unique regular file\n");
        close(bin_fd);
        return false;
    }
#if (PFWATCH_REQUIRE_ROOT_BIN) != 0
    if (bin_st.st_uid != (uid_t)PFWATCH_ROOT_UID) {
        pfwatch_reboot_logf("[pfwatch] reboot rejected: binary owner uid %lu != %lu\n",
                            (unsigned long)bin_st.st_uid,
                            (unsigned long)(uid_t)PFWATCH_ROOT_UID);
        close(bin_fd);
        return false;
    }
#endif
    if ((bin_st.st_mode & 07777) != 0755) {
        pfwatch_reboot_logf("[pfwatch] reboot rejected: binary mode 0%o != 0755\n",
                            (unsigned)(bin_st.st_mode & 07777));
        close(bin_fd);
        return false;
    }
    if (bin_st.st_size <= 0 ||
        (uint64_t)bin_st.st_size > (uint64_t)PFWATCH_REBOOT_BIN_MAX_BYTES) {
        pfwatch_reboot_logf("[pfwatch] reboot rejected: binary size %lld out of range\n",
                            (long long)bin_st.st_size);
        close(bin_fd);
        return false;
    }

    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    uint8_t buf[16384];
    uint64_t total_read = 0;
    for (;;) {
        ssize_t n = read(bin_fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            pfwatch_reboot_logf("[pfwatch] reboot rejected: binary read error (%s)\n",
                                strerror(errno));
            close(bin_fd);
            return false;
        }
        if (n == 0) break;
        if ((uint64_t)n > (uint64_t)PFWATCH_REBOOT_BIN_MAX_BYTES - total_read) {
            pfwatch_reboot_logf("[pfwatch] reboot rejected: binary grew past size cap\n");
            close(bin_fd);
            return false;
        }
        CC_SHA256_Update(&ctx, buf, (CC_LONG)n);
        total_read += (uint64_t)n;
    }
    close(bin_fd);

    if (total_read != (uint64_t)bin_st.st_size) {
        pfwatch_reboot_logf("[pfwatch] reboot rejected: binary size changed during hash\n");
        return false;
    }

    uint8_t actual[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(actual, &ctx);
    if (timingsafe_bcmp(actual, expected, CC_SHA256_DIGEST_LENGTH) != 0) {
        pfwatch_reboot_logf("[pfwatch] reboot rejected: binary sha256 mismatch\n");
        return false;
    }
    return true;
}

/*
 * Step 6: Execute verified PFWATCH_REBOOT_BIN in a child process and reap it.
 * Child calls strictly async-signal-safe functions between fork() and execve().
 * Never calls reboot(2) or kill(1, SIGTERM).
 */
static inline pfwatch_reboot_status_t pfwatch_reboot_exec_binary(void) {
    fflush(NULL);

    int log_fd = pfwatch_open_safe_log_fd();
    if (log_fd >= 0 && log_fd <= STDERR_FILENO) {
        int moved = fcntl(log_fd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
        close(log_fd);
        log_fd = moved;
    }

    int max_fd = 1024;
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY) {
        if (rl.rlim_cur > 4096) {
            max_fd = 4096;
        } else if (rl.rlim_cur > STDERR_FILENO + 1) {
            max_fd = (int)rl.rlim_cur;
        }
    }

    char arg0[] = "l8reboot";
    char env0[] = "PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
    char *const argv[] = { arg0, NULL };
    char *const envp[] = { env0, NULL };

    pid_t child = fork();
    if (child < 0) {
        int fork_err = errno;
        if (log_fd >= 0) close(log_fd);
        pfwatch_reboot_logf("[pfwatch] reboot fork failed (%s)\n", strerror(fork_err));
        return PFWATCH_REBOOT_EXEC_FAILED;
    }

    if (child == 0) {
        int devnull_in = open("/dev/null", O_RDONLY);
        if (devnull_in >= 0) {
            if (devnull_in != STDIN_FILENO) {
                if (dup2(devnull_in, STDIN_FILENO) < 0) _exit(127);
                close(devnull_in);
            }
        } else {
            close(STDIN_FILENO);
        }

        int out_fd = log_fd;
        if (out_fd < 0) {
            out_fd = open("/dev/null", O_WRONLY);
        }
        if (out_fd >= 0) {
            if (dup2(out_fd, STDOUT_FILENO) < 0) _exit(127);
            if (dup2(out_fd, STDERR_FILENO) < 0) _exit(127);
            if (out_fd > STDERR_FILENO) close(out_fd);
        } else {
            close(STDOUT_FILENO);
            close(STDERR_FILENO);
        }

        for (int fd = STDERR_FILENO + 1; fd < max_fd; fd++) {
            close(fd);
        }

        execve(PFWATCH_REBOOT_BIN, argv, envp);
        _exit(127);
    }

    if (log_fd >= 0) close(log_fd);

    int status = 0;
    pid_t wpid;
    do {
        wpid = waitpid(child, &status, 0);
    } while (wpid < 0 && errno == EINTR);

    if (wpid < 0) {
        pfwatch_reboot_logf("[pfwatch] reboot waitpid failed (%s)\n", strerror(errno));
        return PFWATCH_REBOOT_EXEC_FAILED;
    }
    if (WIFEXITED(status)) {
        int code = WEXITSTATUS(status);
        pfwatch_reboot_logf("[pfwatch] l8reboot pid %d exited %d\n", (int)child, code);
        return code == 0 ? PFWATCH_REBOOT_EXECUTED : PFWATCH_REBOOT_EXEC_FAILED;
    }
    if (WIFSIGNALED(status)) {
        pfwatch_reboot_logf("[pfwatch] l8reboot pid %d killed by signal %d\n",
                            (int)child, WTERMSIG(status));
        return PFWATCH_REBOOT_EXEC_FAILED;
    }
    pfwatch_reboot_logf("[pfwatch] l8reboot pid %d ended with status 0x%x\n",
                        (int)child, status);
    return PFWATCH_REBOOT_EXEC_FAILED;
}

static inline pfwatch_reboot_status_t pfwatch_reboot_check_once(pfwatch_reboot_state_t *state) {
    pfwatch_reboot_state_t local_state = {0};
    if (!state) state = &local_state;

    int req = pfwatch_reboot_consume_request(state);
    if (req == 0) return PFWATCH_REBOOT_NONE;
    if (req < 0) return PFWATCH_REBOOT_REJECTED;

    uint8_t expected[CC_SHA256_DIGEST_LENGTH];
    if (!pfwatch_reboot_read_pin(expected)) {
        return PFWATCH_REBOOT_REJECTED;
    }
    if (!pfwatch_reboot_verify_binary(expected)) {
        return PFWATCH_REBOOT_REJECTED;
    }
    return pfwatch_reboot_exec_binary();
}

static inline bool pfwatch_monotonic_now_ns(uint64_t *out_ns) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0) {
        return false;
    }
    *out_ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    return true;
}

static inline pfwatch_reboot_status_t pfwatch_reboot_poll_at(pfwatch_reboot_state_t *state,
                                                             uint64_t now_ns) {
    if (!state) return PFWATCH_REBOOT_REJECTED;
    if (state->has_polled) {
        if (now_ns < state->last_poll_ns ||
            (now_ns - state->last_poll_ns) < (uint64_t)PFWATCH_REBOOT_POLL_NS) {
            return PFWATCH_REBOOT_NONE;
        }
    }
    state->last_poll_ns = now_ns;
    state->has_polled = true;
    return pfwatch_reboot_check_once(state);
}

static inline pfwatch_reboot_status_t pfwatch_reboot_poll_if_due(pfwatch_reboot_state_t *state) {
    if (!state) return PFWATCH_REBOOT_REJECTED;
    uint64_t now_ns = 0;
    if (!pfwatch_monotonic_now_ns(&now_ns)) {
        return PFWATCH_REBOOT_NONE;
    }
    if (state->has_polled) {
        if (now_ns < state->last_poll_ns ||
            (now_ns - state->last_poll_ns) < (uint64_t)PFWATCH_REBOOT_POLL_NS) {
            return PFWATCH_REBOOT_NONE;
        }
    }
    pfwatch_reboot_status_t status = pfwatch_reboot_check_once(state);
    uint64_t after_ns = now_ns;
    (void)pfwatch_monotonic_now_ns(&after_ns);
    state->last_poll_ns = after_ns;
    state->has_polled = true;
    return status;
}

#endif
