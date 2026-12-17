// pfwatch - ensure each new PosterBoard PID receives the asserted runtime repair.
// Compile the verified probe as an internal entry point so there is only one repair path.

#define main pfruntimeprobe_entry
#include "pfruntimeprobe.m"
#undef main

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/param.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "pfwatch_reboot.h"

#define PROC_ALL_PIDS 1
extern int proc_listpids(uint32_t type, uint32_t typeinfo, void *buffer,
                         int buffersize);
extern int proc_pidpath(int pid, void *buffer, uint32_t buffersize);

static const char *kWatchTarget = "/Applications/PosterBoard.app/PosterBoard";
// com.jbboot can run before SpringBoard creates ~/Library/SpringBoard on a
// freshly restored phone. /var/mobile already exists because launchd opens the
// job's stdout there, while /var/tmp is an early-boot, world-writable location.
// Using only existing parents prevents the watcher from exiting cleanly before
// it ever observes PosterBoard.
static const char *kWatchLog = "/private/var/mobile/pfwatch.log";
static const char *kWatchLogBackup = "/private/var/mobile/pfwatch.log.1";
static const char *kWatchLock = "/private/var/tmp/liter8-pfwatch.lock";
static const off_t kWatchLogMaxBytes = 256 * 1024;

static uint64_t monotonic_now_ns(void) {
    struct timespec ts = {0, 0};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static BOOL is_live_posterboard(pid_t pid) {
    if (pid <= 1) return NO;
    if (kill(pid, 0) != 0) return NO;
    char path[MAXPATHLEN] = {0};
    return proc_pidpath(pid, path, sizeof(path)) > 0 &&
           strcmp(path, kWatchTarget) == 0;
}

// Scan all live PIDs rather than tracking a monotonic high-water mark so PID
// wraparound or reuse can never hide a newly spawned PosterBoard instance.
static pid_t posterboard_pid(pid_t last_repaired_pid, BOOL *repaired_still_live) {
    pid_t pids[4096] = {0};
    int bytes = proc_listpids(PROC_ALL_PIDS, 0, pids, sizeof(pids));
    if (bytes <= 0) {
        if (repaired_still_live) *repaired_still_live = NO;
        return 0;
    }

    int max_count = (int)(sizeof(pids) / sizeof(pids[0]));
    int count = bytes / (int)sizeof(pid_t);
    if (count > max_count) count = max_count;

    pid_t found = 0;
    BOOL saw_repaired = NO;
    for (int i = 0; i < count; i++) {
        if (pids[i] <= 1) continue;
        char path[MAXPATHLEN] = {0};
        if (proc_pidpath(pids[i], path, sizeof(path)) > 0 &&
            strcmp(path, kWatchTarget) == 0) {
            if (last_repaired_pid > 1 && pids[i] == last_repaired_pid) {
                saw_repaired = YES;
                continue;
            }
            if (found == 0) {
                found = pids[i];
            }
        }
    }
    if (repaired_still_live) *repaired_still_live = saw_repaired;
    return found;
}

static int open_watch_log_fd(void) {
    struct stat st;
    if (lstat(kWatchLog, &st) == 0) {
        if (!S_ISREG(st.st_mode)) return -1;
        if (st.st_size >= kWatchLogMaxBytes) {
            if (rename(kWatchLog, kWatchLogBackup) != 0) {
                (void)truncate(kWatchLog, 0);
            }
        }
    }
    return open(kWatchLog, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0644);
}

__attribute__((format(printf, 1, 2)))
static void watch_logf(const char *fmt, ...) {
    int fd = open_watch_log_fd();
    if (fd < 0) return;
    FILE *log = fdopen(fd, "a");
    if (!log) {
        close(fd);
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    vfprintf(log, fmt, ap);
    va_end(ap);
    fclose(log);
}

static uint32_t failure_backoff_ms(unsigned failures) {
    // Keep a few fast 10ms retries for PosterBoard's initial startup race, then
    // back off exponentially from 500ms up to 60s.
    if (failures <= 5) return 10;
    unsigned shift = failures - 6;
    if (shift >= 7) return 60000;
    uint32_t ms = 500U << shift;
    return ms > 60000U ? 60000U : ms;
}

static int open_probe_capture_fd(void) {
    char path[] = "/private/var/tmp/liter8-pfwatch.probe.XXXXXX";
    int fd = mkstemp(path);
    if (fd >= 0) {
        unlink(path);
    }
    return fd;
}

static void append_fd_contents(int dst_fd, int src_fd) {
    if (dst_fd < 0 || src_fd < 0) return;
    if (lseek(src_fd, 0, SEEK_SET) < 0) return;
    char buf[4096];
    for (;;) {
        ssize_t n = read(src_fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(dst_fd, buf + off, (size_t)(n - off));
            if (w < 0) {
                if (errno == EINTR) continue;
                return;
            }
            off += w;
        }
    }
}

static int ensure_repaired(pid_t pid, BOOL has_logged_result,
                           int last_logged_result, unsigned *suppressed_count) {
    char pid_string[24];
    snprintf(pid_string, sizeof(pid_string), "%d", pid);
    char *argv[] = {"pfwatch-probe", pid_string, "--ensure", NULL};

    int capture_fd = open_probe_capture_fd();
    int fallback_fd = -1;
    int redirect_fd = capture_fd;
    if (redirect_fd < 0) {
        fallback_fd = has_logged_result
            ? open("/dev/null", O_WRONLY)
            : open_watch_log_fd();
        redirect_fd = fallback_fd;
    }

    fflush(NULL);
    int saved_stdout = dup(STDOUT_FILENO);
    int saved_stderr = dup(STDERR_FILENO);
    if (redirect_fd >= 0) {
        dup2(redirect_fd, STDOUT_FILENO);
        dup2(redirect_fd, STDERR_FILENO);
        if (fallback_fd >= 0) {
            close(fallback_fd);
            fallback_fd = -1;
        }
    }

    int result = pfruntimeprobe_entry(3, argv);
    fflush(NULL);
    if (saved_stdout >= 0) {
        dup2(saved_stdout, STDOUT_FILENO);
        close(saved_stdout);
    }
    if (saved_stderr >= 0) {
        dup2(saved_stderr, STDERR_FILENO);
        close(saved_stderr);
    }

    BOOL should_log = (!has_logged_result) || (result != last_logged_result);
    if (should_log) {
        int log_fd = open_watch_log_fd();
        if (log_fd >= 0) {
            if (capture_fd >= 0) {
                append_fd_contents(log_fd, capture_fd);
            }
            if (*suppressed_count > 0) {
                dprintf(log_fd,
                        "[pfwatch] target %d ensure exit %d (after %u suppressed identical failures)\n",
                        pid, result, *suppressed_count);
            } else {
                dprintf(log_fd, "[pfwatch] target %d ensure exit %d\n", pid, result);
            }
            close(log_fd);
        }
        *suppressed_count = 0;
    } else if (*suppressed_count < 1000000U) {
        (*suppressed_count)++;
    }

    if (capture_fd >= 0) close(capture_fd);
    return result;
}

struct watch_state {
    pid_t target;
    pid_t last_repaired_pid;
    BOOL repaired;
    unsigned failures;
    BOOL has_logged_result;
    int last_logged_result;
    unsigned suppressed_count;
    uint64_t next_retry_ns;
    unsigned idle_ticks;
};

static void set_watch_target(struct watch_state *st, pid_t new_target) {
    st->target = new_target;
    st->repaired = NO;
    st->failures = 0;
    st->has_logged_result = NO;
    st->last_logged_result = 0;
    st->suppressed_count = 0;
    st->next_retry_ns = 0;
}

static void refresh_target(struct watch_state *st) {
    BOOL repaired_live = NO;
    pid_t found = posterboard_pid(st->last_repaired_pid, &repaired_live);
    if (!repaired_live) {
        st->last_repaired_pid = 0;
    }
    if (found > 1) {
        set_watch_target(st, found);
    }
}

static int acquire_lockfile(const char *path) {
    int lock = open(
        path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0644);
    if (lock < 0) return -1;
    struct stat st;
    if (fstat(lock, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(lock);
        return -1;
    }
#ifndef LITER8_PFWATCH_TEST
    if (st.st_uid != 0) {
        close(lock);
        return -1;
    }
#else
    if (st.st_uid != 0 && st.st_uid != geteuid()) {
        close(lock);
        return -1;
    }
#endif
    if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        close(lock);
        return -1;
    }
    if (flock(lock, LOCK_EX | LOCK_NB) != 0) {
        close(lock);
        return -1;
    }
    return lock;
}

int main(void) {
    int lock = acquire_lockfile(kWatchLock);
    if (lock < 0) return 0;

    watch_logf("[pfwatch] pid %d started\n", getpid());

    struct watch_state st = {0};
    pfwatch_reboot_state_t reboot_state = {0};

    for (;;) {
        BOOL target_live = st.target > 1 && is_live_posterboard(st.target);
        if (st.last_repaired_pid > 1) {
            BOOL repaired_live = (st.last_repaired_pid == st.target)
                ? target_live
                : is_live_posterboard(st.last_repaired_pid);
            if (!repaired_live) {
                st.last_repaired_pid = 0;
            }
        }
        if (st.target > 1 && !target_live) {
            if (!st.repaired && st.suppressed_count > 0) {
                watch_logf("[pfwatch] target %d exited (suppressed %u identical failures)\n",
                           st.target, st.suppressed_count);
            }
            set_watch_target(&st, 0);
        }

        if (st.target == 0) {
            refresh_target(&st);
        } else if (st.repaired && ++st.idle_ticks >= 10) {
            st.idle_ticks = 0;
            refresh_target(&st);
        }

        if (st.target > 1 && !st.repaired) {
            st.idle_ticks = 0;
            uint64_t now_ns = monotonic_now_ns();
            if (now_ns >= st.next_retry_ns) {
                int result = ensure_repaired(st.target, st.has_logged_result,
                                             st.last_logged_result,
                                             &st.suppressed_count);
                st.has_logged_result = YES;
                st.last_logged_result = result;
                if (result == 0) {
                    st.repaired = YES;
                    st.last_repaired_pid = st.target;
                    st.failures = 0;
                    st.next_retry_ns = 0;
                } else {
                    if (st.failures < 1000) st.failures++;
                    uint32_t delay_ms = failure_backoff_ms(st.failures);
                    st.next_retry_ns = monotonic_now_ns() +
                        (uint64_t)delay_ms * 1000000ULL;
                }
            }
        }

        useconds_t sleep_us = 100000;
        if (st.target > 1 && !st.repaired) {
            uint64_t now_ns = monotonic_now_ns();
            if (st.next_retry_ns <= now_ns) {
                sleep_us = 10000;
            } else {
                uint64_t rem_us = (st.next_retry_ns - now_ns + 999ULL) / 1000ULL;
                sleep_us = rem_us > 500000ULL ? 500000 : (useconds_t)rem_us;
                if (sleep_us == 0) sleep_us = 1000;
            }
        }
        (void)pfwatch_reboot_poll_if_due(&reboot_state);
        usleep(sleep_us);
    }
}
