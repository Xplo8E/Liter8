// pfwatch - ensure each new PosterBoard PID receives the asserted runtime repair.
// Compile the verified probe as an internal entry point so there is only one repair path.

#define main pfruntimeprobe_entry
#include "pfruntimeprobe.m"
#undef main

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/file.h>
#include <sys/param.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "pfwatch_jetsam.h"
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
static const uint64_t kSteadyStateRefreshMs = 60000ULL;
static const uint64_t kFallbackPollMs = 2000ULL;
static const uint64_t kDiscoveryFastWindowNs = 15000000000ULL;
static const uint64_t kDiscoveryFastMs = 250ULL;
static const uint64_t kDiscoveryMaxMs = 5000ULL;

#ifndef O_EVTONLY
#define O_EVTONLY O_RDONLY
#endif

static uint64_t monotonic_now_ns(void) {
    struct timespec ts = {0, 0};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static bool pfwatch_parent_dir(const char *path, char *out, size_t out_size) {
    if (!path || !out || out_size < 2) return false;
    const char *slash = strrchr(path, '/');
    if (!slash) return false;
    size_t len = (slash == path) ? 1u : (size_t)(slash - path);
    if (len >= out_size) return false;
    memcpy(out, path, len);
    out[len] = '\0';
    return true;
}

static int open_watch_dir_fd(const char *dir_path) {
    if (!dir_path || dir_path[0] == '\0') return -1;
    int fd = open(dir_path, O_EVTONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode)) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool kq_set_vnode_watch(int kq, int dir_fd, uint16_t action_flags) {
    if (kq < 0 || dir_fd < 0) return false;
    struct kevent kev;
    EV_SET(&kev, (uintptr_t)dir_fd, EVFILT_VNODE, action_flags,
           NOTE_WRITE | NOTE_RENAME | NOTE_DELETE | NOTE_REVOKE | NOTE_LINK,
           0, NULL);
    return kevent(kq, &kev, 1, NULL, 0, NULL) == 0;
}

static int kq_attach_proc_exit(int kq, pid_t pid) {
    if (kq < 0 || pid <= 1) return EINVAL;
    struct kevent kev;
    EV_SET(&kev, (uintptr_t)pid, EVFILT_PROC, EV_ADD | EV_ONESHOT, NOTE_EXIT, 0, NULL);
    if (kevent(kq, &kev, 1, NULL, 0, NULL) == 0) {
        return 0;
    }
    return errno != 0 ? errno : EIO;
}

static void kq_detach_proc_exit(int kq, pid_t pid) {
    if (kq < 0 || pid <= 1) return;
    struct kevent kev;
    EV_SET(&kev, (uintptr_t)pid, EVFILT_PROC, EV_DELETE, 0, 0, NULL);
    (void)kevent(kq, &kev, 1, NULL, 0, NULL);
}

static uint64_t discovery_backoff_ms(uint64_t elapsed_ns, unsigned slow_steps) {
    if (elapsed_ns < kDiscoveryFastWindowNs) {
        return kDiscoveryFastMs;
    }
    if (slow_steps >= 4) return kDiscoveryMaxMs;
    uint64_t ms = 500ULL << slow_steps;
    return ms > kDiscoveryMaxMs ? kDiscoveryMaxMs : ms;
}

static void sleep_fallback_ns(uint64_t wait_ns) {
    struct timespec req;
    req.tv_sec = (time_t)(wait_ns / 1000000000ULL);
    req.tv_nsec = (long)(wait_ns % 1000000000ULL);
    while (nanosleep(&req, &req) != 0 && errno == EINTR) {
    }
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

/* pfwatch_jetsam.h logs through this so it never opens its own log path. */
__attribute__((format(printf, 2, 3)))
static void pfwatch_jetsam_log_adapter(void *ctx, const char *fmt, ...) {
    (void)ctx;
    if (!fmt) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    watch_logf("%s", buf);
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
    uint64_t discovery_started_ns;
    unsigned discovery_slow_steps;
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

    char req_dir[MAXPATHLEN];
    bool have_req_dir = pfwatch_parent_dir(PFWATCH_REQUEST_PATH, req_dir, sizeof(req_dir));

    int kq = kqueue();
    int req_dir_fd = -1;
    bool req_vnode_active = false;
    bool req_vnode_paused = false;
    bool reboot_check_pending = true;
    pid_t watched_pid = 0;
    bool proc_watch_active = false;

    struct watch_state st = {0};
    st.discovery_started_ns = monotonic_now_ns();
    pfwatch_reboot_state_t reboot_state = {0};
    /* The jetsam watch keeps its own fd, vnode state and gate: a reboot
     * request must never consume or pause a jetsam request, or vice versa. */
    pfwatch_jetsam_state_t jetsam_state = {0};
    int jetsam_dir_fd = -1;
    bool jetsam_vnode_active = false;
    bool jetsam_check_pending = true;
    bool need_target_scan = true;
    bool need_target_check = false;

    for (;;) {
        if (kq >= 0 && !jetsam_vnode_active && jetsam_dir_fd < 0) {
            jetsam_dir_fd = open_watch_dir_fd(PFWATCH_JETSAM_REQUEST_DIR);
            if (jetsam_dir_fd >= 0) {
                jetsam_vnode_active = kq_set_vnode_watch(kq, jetsam_dir_fd, EV_ADD | EV_CLEAR);
                if (!jetsam_vnode_active) {
                    close(jetsam_dir_fd);
                    jetsam_dir_fd = -1;
                }
            }
        }

        if (kq >= 0 && have_req_dir && req_dir_fd < 0) {
            req_dir_fd = open_watch_dir_fd(req_dir);
            if (req_dir_fd >= 0) {
                req_vnode_active = kq_set_vnode_watch(kq, req_dir_fd, EV_ADD | EV_CLEAR);
                req_vnode_paused = false;
                if (!req_vnode_active) {
                    close(req_dir_fd);
                    req_dir_fd = -1;
                }
            }
        }

        uint64_t now_ns = monotonic_now_ns();
        uint64_t reboot_wait_ns = UINT64_MAX;
        if (reboot_check_pending) {
            bool cooldown_ready =
                !reboot_state.has_polled ||
                now_ns < reboot_state.last_poll_ns ||
                (now_ns - reboot_state.last_poll_ns) >= (uint64_t)PFWATCH_REBOOT_POLL_NS;
            if (cooldown_ready) {
                /* Re-arm EVFILT_VNODE before polling so a request created right
                 * after ENOENT cannot slip past an edge-triggered window. */
                if (req_vnode_active && req_vnode_paused) {
                    if (kq_set_vnode_watch(kq, req_dir_fd, EV_ENABLE | EV_CLEAR)) {
                        req_vnode_paused = false;
                    } else {
                        close(req_dir_fd);
                        req_dir_fd = -1;
                        req_vnode_active = false;
                        req_vnode_paused = false;
                    }
                }
                (void)pfwatch_reboot_poll_if_due(&reboot_state);
                reboot_check_pending = false;
            } else {
                reboot_wait_ns =
                    (uint64_t)PFWATCH_REBOOT_POLL_NS - (now_ns - reboot_state.last_poll_ns);
                if (req_vnode_active && !req_vnode_paused) {
                    if (kq_set_vnode_watch(kq, req_dir_fd, EV_DISABLE)) {
                        req_vnode_paused = true;
                    }
                }
            }
        }

        /* One monotonic gate: pending forces a poll, otherwise the 2s cooldown
         * decides. Fail-soft, it never exits or blocks the loop. */
        (void)pfwatch_jetsam_poll_if_due(&jetsam_state, pfwatch_jetsam_now_ns(),
                                         jetsam_check_pending,
                                         pfwatch_jetsam_log_adapter, NULL);
        jetsam_check_pending = false;
        uint64_t jetsam_wait_ns = UINT64_MAX;
        if (jetsam_state.has_polled) {
            uint64_t since_ns = now_ns >= jetsam_state.last_poll_ns
                ? now_ns - jetsam_state.last_poll_ns
                : (uint64_t)PFWATCH_JETSAM_POLL_INTERVAL_NS;
            if (since_ns < (uint64_t)PFWATCH_JETSAM_POLL_INTERVAL_NS) {
                jetsam_wait_ns = (uint64_t)PFWATCH_JETSAM_POLL_INTERVAL_NS - since_ns;
            }
        }

        if (need_target_check && st.target > 1) {
            BOOL target_live = is_live_posterboard(st.target);
            if (st.last_repaired_pid > 1) {
                BOOL repaired_live = (st.last_repaired_pid == st.target)
                    ? target_live
                    : is_live_posterboard(st.last_repaired_pid);
                if (!repaired_live) {
                    st.last_repaired_pid = 0;
                }
            }
            if (!target_live) {
                if (!st.repaired && st.suppressed_count > 0) {
                    watch_logf("[pfwatch] target %d exited (suppressed %u identical failures)\n",
                               st.target, st.suppressed_count);
                }
                if (watched_pid > 1) {
                    kq_detach_proc_exit(kq, watched_pid);
                    watched_pid = 0;
                    proc_watch_active = false;
                }
                set_watch_target(&st, 0);
                st.discovery_started_ns = monotonic_now_ns();
                st.discovery_slow_steps = 0;
                need_target_scan = true;
            }
            need_target_check = false;
        }

        if (st.target == 0 && need_target_scan) {
            refresh_target(&st);
            need_target_scan = false;
        } else if (st.target > 1 && st.repaired && need_target_scan) {
            refresh_target(&st);
            need_target_scan = false;
        }

        if (st.target != watched_pid) {
            if (watched_pid > 1) {
                kq_detach_proc_exit(kq, watched_pid);
                watched_pid = 0;
                proc_watch_active = false;
            }
            if (st.target > 1 && kq >= 0) {
                int attach_err = kq_attach_proc_exit(kq, st.target);
                if (attach_err == 0) {
                    watched_pid = st.target;
                    proc_watch_active = true;
                    /* Close the attach/PID-reuse race immediately after registering. */
                    if (!is_live_posterboard(st.target)) {
                        kq_detach_proc_exit(kq, watched_pid);
                        watched_pid = 0;
                        proc_watch_active = false;
                        if (!st.repaired && st.suppressed_count > 0) {
                            watch_logf(
                                "[pfwatch] target %d exited (suppressed %u identical failures)\n",
                                st.target, st.suppressed_count);
                        }
                        if (st.last_repaired_pid == st.target) {
                            st.last_repaired_pid = 0;
                        }
                        set_watch_target(&st, 0);
                        st.discovery_started_ns = monotonic_now_ns();
                        st.discovery_slow_steps = 0;
                        need_target_scan = true;
                    }
                } else if (attach_err == ESRCH) {
                    if (!st.repaired && st.suppressed_count > 0) {
                        watch_logf(
                            "[pfwatch] target %d exited (suppressed %u identical failures)\n",
                            st.target, st.suppressed_count);
                    }
                    if (st.last_repaired_pid == st.target) {
                        st.last_repaired_pid = 0;
                    }
                    set_watch_target(&st, 0);
                    st.discovery_started_ns = monotonic_now_ns();
                    st.discovery_slow_steps = 0;
                    need_target_scan = true;
                } else {
                    proc_watch_active = false;
                }
            }
        }

        if (st.target > 1 && !st.repaired) {
            now_ns = monotonic_now_ns();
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

        now_ns = monotonic_now_ns();
        uint64_t wait_ns = kFallbackPollMs * 1000000ULL;
        if (st.target == 0) {
            uint64_t elapsed_ns =
                now_ns >= st.discovery_started_ns ? (now_ns - st.discovery_started_ns) : 0;
            uint64_t delay_ms = discovery_backoff_ms(elapsed_ns, st.discovery_slow_steps);
            wait_ns = delay_ms * 1000000ULL;
        } else if (!st.repaired) {
            if (st.next_retry_ns <= now_ns) {
                wait_ns = 10000000ULL;
            } else {
                wait_ns = st.next_retry_ns - now_ns;
                if (!proc_watch_active && wait_ns > kFallbackPollMs * 1000000ULL) {
                    wait_ns = kFallbackPollMs * 1000000ULL;
                }
            }
        } else {
            wait_ns = (proc_watch_active ? kSteadyStateRefreshMs : kFallbackPollMs) * 1000000ULL;
        }

        if (reboot_wait_ns < wait_ns) {
            wait_ns = reboot_wait_ns;
        }
        if (jetsam_wait_ns < wait_ns) {
            wait_ns = jetsam_wait_ns;
        }
        if (!req_vnode_active && wait_ns > kFallbackPollMs * 1000000ULL) {
            wait_ns = kFallbackPollMs * 1000000ULL;
        }

        if (kq < 0) {
            sleep_fallback_ns(wait_ns);
            reboot_check_pending = true;
            need_target_check = true;
            need_target_scan = true;
            continue;
        }

        struct timespec timeout;
        timeout.tv_sec = (time_t)(wait_ns / 1000000000ULL);
        timeout.tv_nsec = (long)(wait_ns % 1000000000ULL);

        struct kevent events[5];
        int nev = kevent(kq, NULL, 0, events, 5, &timeout);
        if (nev < 0) {
            if (errno == EINTR) {
                continue;
            }
            sleep_fallback_ns(kFallbackPollMs * 1000000ULL);
            reboot_check_pending = true;
            need_target_check = true;
            need_target_scan = true;
            continue;
        }

        if (nev == 0) {
            if (!req_vnode_active || reboot_check_pending) {
                reboot_check_pending = true;
            }
            if (st.target == 0) {
                uint64_t after_ns = monotonic_now_ns();
                if (after_ns >= st.discovery_started_ns &&
                    (after_ns - st.discovery_started_ns) >= kDiscoveryFastWindowNs &&
                    st.discovery_slow_steps < 4) {
                    st.discovery_slow_steps++;
                }
                need_target_scan = true;
            } else if (st.repaired) {
                need_target_check = true;
                need_target_scan = true;
            } else if (!proc_watch_active) {
                need_target_check = true;
            }
            continue;
        }

        for (int i = 0; i < nev; i++) {
            const struct kevent *ev = &events[i];
            if (ev->filter == EVFILT_VNODE &&
                req_dir_fd >= 0 && ev->ident == (uintptr_t)req_dir_fd) {
                reboot_check_pending = true;
                if ((ev->fflags & (NOTE_DELETE | NOTE_REVOKE)) != 0) {
                    close(req_dir_fd);
                    req_dir_fd = -1;
                    req_vnode_active = false;
                    req_vnode_paused = false;
                }
            } else if (ev->filter == EVFILT_VNODE &&
                       jetsam_dir_fd >= 0 && ev->ident == (uintptr_t)jetsam_dir_fd) {
                jetsam_check_pending = true;
                if ((ev->fflags & (NOTE_DELETE | NOTE_REVOKE)) != 0) {
                    close(jetsam_dir_fd);
                    jetsam_dir_fd = -1;
                    jetsam_vnode_active = false;
                }
            } else if (ev->filter == EVFILT_PROC &&
                       watched_pid > 1 && ev->ident == (uintptr_t)watched_pid &&
                       (ev->fflags & NOTE_EXIT) != 0) {
                pid_t exited_pid = watched_pid;
                watched_pid = 0;
                proc_watch_active = false;
                if (st.last_repaired_pid == exited_pid) {
                    st.last_repaired_pid = 0;
                }
                if (st.target == exited_pid) {
                    if (!st.repaired && st.suppressed_count > 0) {
                        watch_logf(
                            "[pfwatch] target %d exited (suppressed %u identical failures)\n",
                            st.target, st.suppressed_count);
                    }
                    set_watch_target(&st, 0);
                    st.discovery_started_ns = monotonic_now_ns();
                    st.discovery_slow_steps = 0;
                    need_target_scan = true;
                }
            }
        }
    }
}
