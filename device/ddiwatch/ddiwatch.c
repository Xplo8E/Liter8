#include "../common/l8_jbroot.h"

#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/event.h>
#include <sys/file.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

static const char *kReadyDir = "/System/Developer/Library/LaunchDaemons";
static const char *kReadyPlist =
    "/System/Developer/Library/LaunchDaemons/com.apple.coredevice.dtdeviceinfod.plist";
static const char *kLogPath = "/private/var/mobile/ddiwatch.log";
static const char *kLockPath = "/private/var/tmp/liter8-ddiwatch.lock";

static const uint64_t kSteadyStatePollMs = 60000ULL;
static const uint64_t kRetryDelayNs = 5000000000ULL;
static const uint64_t kAbsentFastWindowNs = 15000000000ULL;
static const uint64_t kAbsentFastMs = 250ULL;
static const uint64_t kAbsentMaxMsWithFs = 30000ULL;
static const uint64_t kAbsentMaxMsNoFs = 5000ULL;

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

static bool kq_register_fs(int kq) {
    if (kq < 0) return false;
    struct kevent kev;
    EV_SET(&kev, 0, EVFILT_FS, EV_ADD | EV_CLEAR, VQ_MOUNT | VQ_UNMOUNT, 0, NULL);
    return kevent(kq, &kev, 1, NULL, 0, NULL) == 0;
}

static int kq_open_vnode(int kq, const char *path, int extra_flags, uint32_t fflags) {
    if (kq < 0 || !path) return -1;
    int fd = open(path, O_EVTONLY | O_CLOEXEC | extra_flags);
    if (fd < 0) return -1;
    struct kevent kev;
    EV_SET(&kev, (uintptr_t)fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, fflags, 0, NULL);
    if (kevent(kq, &kev, 1, NULL, 0, NULL) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static uint64_t absent_backoff_ms(
    uint64_t elapsed_ns, unsigned slow_steps, bool fs_watch_active
) {
    if (elapsed_ns < kAbsentFastWindowNs) {
        return kAbsentFastMs;
    }
    uint64_t cap = fs_watch_active ? kAbsentMaxMsWithFs : kAbsentMaxMsNoFs;
    if (slow_steps >= 6) return cap;
    uint64_t ms = 1000ULL << slow_steps;
    return ms > cap ? cap : ms;
}

static void write_log(const char *message, int status) {
    FILE *log = fopen(kLogPath, "a");
    if (!log) return;
    if (status >= 0) {
        fprintf(log, "[ddiwatch] %s: %d\n", message, status);
    } else {
        fprintf(log, "[ddiwatch] %s\n", message);
    }
    fclose(log);
}

static bool resolve_launchctl_path(char *out_buf, size_t out_size, int *out_err) {
    char jbroot[L8_JBROOT_SCRATCH_MAX];
    int is_roothide = 0;
    if (l8_jbroot_discover(jbroot, sizeof(jbroot), &is_roothide) != 0) {
        if (out_err) *out_err = errno;
        return false;
    }
    if (!l8_jbroot_is_valid_path(jbroot, NULL)) {
        if (out_err) *out_err = EINVAL;
        return false;
    }
    if (l8_jbroot_join(out_buf, out_size, jbroot, "usr/bin/launchctl") != 0) {
        if (out_err) *out_err = errno;
        return false;
    }
    if (access(out_buf, X_OK) != 0) {
        if (out_err) *out_err = errno;
        return false;
    }
    if (out_err) *out_err = 0;
    return true;
}

static int run_launchctl(
    const char *launchctl_path, char *const arguments[], bool capture_output
) {
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) return 125;

    if (capture_output) {
        int flags = O_WRONLY | O_CREAT | O_APPEND;
        if (posix_spawn_file_actions_addopen(
                &actions, STDOUT_FILENO, kLogPath, flags, 0644) != 0 ||
            posix_spawn_file_actions_addopen(
                &actions, STDERR_FILENO, kLogPath, flags, 0644) != 0) {
            posix_spawn_file_actions_destroy(&actions);
            return 125;
        }
    } else {
        if (posix_spawn_file_actions_addopen(
                &actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0) != 0 ||
            posix_spawn_file_actions_addopen(
                &actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) != 0) {
            posix_spawn_file_actions_destroy(&actions);
            return 125;
        }
    }

    pid_t child = 0;
    int result = posix_spawn(
        &child, launchctl_path, &actions, NULL, arguments, environ
    );
    posix_spawn_file_actions_destroy(&actions);
    if (result != 0) return result;

    int status = 0;
    while (waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) return errno;
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 125;
}

static bool services_registered_with(const char *launchctl_path) {
    char *const arguments[] = {
        (char *)launchctl_path,
        "print",
        "system/com.apple.coredevice.dtdeviceinfod",
        NULL,
    };
    return run_launchctl(launchctl_path, arguments, false) == 0;
}

static bool services_registered(void) {
    char launchctl_path[L8_JBROOT_SCRATCH_MAX];
    if (!resolve_launchctl_path(launchctl_path, sizeof(launchctl_path), NULL)) {
        return false;
    }
    return services_registered_with(launchctl_path);
}

static int acquire_lockfile(const char *path) {
    int lock = open(
        path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0644
    );
    if (lock < 0) return -1;
    struct stat st;
    if (fstat(lock, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(lock);
        return -1;
    }
#ifndef LITER8_DDIWATCH_TEST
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
    int lock = acquire_lockfile(kLockPath);
    if (lock < 0) return 0;

    write_log("started", -1);
    int kq = kqueue();
    bool fs_watch_active = kq_register_fs(kq);
    int dir_fd = -1;
    int plist_fd = -1;

    bool image_ready = false;
    bool registered = false;
    uint64_t next_retry_ns = 0;
    uint64_t absent_since_ns = monotonic_now_ns();
    unsigned absent_slow_steps = 0;
    int last_discover_err = 0;

    for (;;) {
        bool ready = access(kReadyPlist, R_OK) == 0;
        if (!ready) {
            if (plist_fd >= 0) {
                close(plist_fd);
                plist_fd = -1;
            }
            if (image_ready) {
                write_log("DeveloperDiskImage unavailable", -1);
                absent_since_ns = monotonic_now_ns();
                absent_slow_steps = 0;
                if (dir_fd >= 0) {
                    close(dir_fd);
                    dir_fd = -1;
                }
            } else if (kq >= 0 && dir_fd < 0) {
                dir_fd = kq_open_vnode(
                    kq, kReadyDir, O_DIRECTORY,
                    NOTE_WRITE | NOTE_RENAME | NOTE_DELETE | NOTE_REVOKE
                );
            }
            image_ready = false;
            registered = false;
            next_retry_ns = 0;
            last_discover_err = 0;

            if (kq < 0) {
                usleep(250000);
                continue;
            }
            uint64_t now_ns = monotonic_now_ns();
            uint64_t elapsed_ns =
                now_ns >= absent_since_ns ? (now_ns - absent_since_ns) : 0;
            uint64_t wait_ms =
                absent_backoff_ms(elapsed_ns, absent_slow_steps, fs_watch_active);
            struct timespec timeout;
            timeout.tv_sec = (time_t)(wait_ms / 1000ULL);
            timeout.tv_nsec = (long)((wait_ms % 1000ULL) * 1000000ULL);
            struct kevent events[4];
            int nev = kevent(kq, NULL, 0, events, 4, &timeout);
            if (nev < 0) {
                if (errno != EINTR) usleep(250000);
                continue;
            }
            if (nev == 0) {
                uint64_t after_ns = monotonic_now_ns();
                if (after_ns >= absent_since_ns &&
                    (after_ns - absent_since_ns) >= kAbsentFastWindowNs &&
                    absent_slow_steps < 6) {
                    absent_slow_steps++;
                }
            } else {
                for (int i = 0; i < nev; i++) {
                    if (events[i].filter == EVFILT_FS) {
                        absent_since_ns = monotonic_now_ns();
                        absent_slow_steps = 0;
                    } else if (events[i].filter == EVFILT_VNODE &&
                               dir_fd >= 0 && events[i].ident == (uintptr_t)dir_fd &&
                               (events[i].fflags & (NOTE_DELETE | NOTE_REVOKE)) != 0) {
                        close(dir_fd);
                        dir_fd = -1;
                    }
                }
            }
            continue;
        }

        if (!image_ready) {
            image_ready = true;
            write_log("DeveloperDiskImage launch daemons ready", -1);
        }

        if (kq >= 0 && dir_fd < 0) {
            dir_fd = kq_open_vnode(
                kq, kReadyDir, O_DIRECTORY,
                NOTE_WRITE | NOTE_RENAME | NOTE_DELETE | NOTE_REVOKE
            );
        }
        if (kq >= 0 && plist_fd < 0) {
            plist_fd = kq_open_vnode(
                kq, kReadyPlist, 0,
                NOTE_DELETE | NOTE_RENAME | NOTE_REVOKE
            );
        }

        uint64_t now_ns = monotonic_now_ns();
        if (!registered && now_ns >= next_retry_ns) {
            char launchctl_path[L8_JBROOT_SCRATCH_MAX];
            int discover_err = 0;
            if (!resolve_launchctl_path(
                    launchctl_path, sizeof(launchctl_path), &discover_err)) {
                if (discover_err != last_discover_err) {
                    write_log(discover_err == EEXIST
                                  ? "jbroot conflict (EEXIST)"
                                  : "launchctl unavailable",
                              discover_err);
                    last_discover_err = discover_err;
                }
                next_retry_ns = monotonic_now_ns() + kRetryDelayNs;
            } else {
                last_discover_err = 0;
                if (services_registered_with(launchctl_path)) {
                    registered = true;
                    next_retry_ns = 0;
                    write_log("services already registered", -1);
                } else {
                    char *const bootstrap_args[] = {
                        launchctl_path,
                        "bootstrap",
                        "system",
                        "/System/Developer/Library/LaunchDaemons",
                        NULL,
                    };
                    int result = run_launchctl(launchctl_path, bootstrap_args, true);
                    write_log("bootstrap exit", result);
                    registered = result == 0 || services_registered();
                    if (registered) {
                        next_retry_ns = 0;
                        write_log("services registered", -1);
                    } else {
                        // Five-second retry interval. A mount may become
                        // visible just before all image contents are ready.
                        next_retry_ns = monotonic_now_ns() + kRetryDelayNs;
                    }
                }
            }
        }

        if (kq < 0) {
            usleep(250000);
            continue;
        }

        now_ns = monotonic_now_ns();
        uint64_t wait_ms = kSteadyStatePollMs;
        if (!registered) {
            if (next_retry_ns <= now_ns) {
                wait_ms = 250ULL;
            } else {
                uint64_t rem_ns = next_retry_ns - now_ns;
                wait_ms = (rem_ns + 999999ULL) / 1000000ULL;
                if (wait_ms > kSteadyStatePollMs) wait_ms = kSteadyStatePollMs;
                if (wait_ms == 0) wait_ms = 250ULL;
            }
        }

        struct timespec timeout;
        timeout.tv_sec = (time_t)(wait_ms / 1000ULL);
        timeout.tv_nsec = (long)((wait_ms % 1000ULL) * 1000000ULL);
        struct kevent events[4];
        int nev = kevent(kq, NULL, 0, events, 4, &timeout);
        if (nev < 0) {
            if (errno != EINTR) usleep(250000);
            continue;
        }
        for (int i = 0; i < nev; i++) {
            if (events[i].filter == EVFILT_VNODE) {
                if (plist_fd >= 0 && events[i].ident == (uintptr_t)plist_fd &&
                    (events[i].fflags & (NOTE_DELETE | NOTE_RENAME | NOTE_REVOKE)) != 0) {
                    close(plist_fd);
                    plist_fd = -1;
                } else if (dir_fd >= 0 && events[i].ident == (uintptr_t)dir_fd &&
                           (events[i].fflags & (NOTE_DELETE | NOTE_REVOKE)) != 0) {
                    close(dir_fd);
                    dir_fd = -1;
                }
            }
        }
    }
}
