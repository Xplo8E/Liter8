#include "../common/l8_jbroot.h"

#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static const char *kReadyPlist =
    "/System/Developer/Library/LaunchDaemons/com.apple.coredevice.dtdeviceinfod.plist";
static const char *kLogPath = "/private/var/mobile/ddiwatch.log";
static const char *kLockPath = "/private/var/tmp/liter8-ddiwatch.lock";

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
    bool image_ready = false;
    bool registered = false;
    unsigned retry_ticks = 0;
    int last_discover_err = 0;

    for (;;) {
        bool ready = access(kReadyPlist, R_OK) == 0;
        if (!ready) {
            if (image_ready) write_log("DeveloperDiskImage unavailable", -1);
            image_ready = false;
            registered = false;
            retry_ticks = 0;
            last_discover_err = 0;
            usleep(250000);
            continue;
        }

        if (!image_ready) {
            image_ready = true;
            write_log("DeveloperDiskImage launch daemons ready", -1);
        }

        if (!registered && retry_ticks == 0) {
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
                retry_ticks = 20;
            } else {
                last_discover_err = 0;
                if (services_registered_with(launchctl_path)) {
                    registered = true;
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
                        write_log("services registered", -1);
                    } else {
                        // Five seconds at the 250 ms loop interval.  A mount may
                        // become visible just before all image contents are ready.
                        retry_ticks = 20;
                    }
                }
            }
        }

        if (retry_ticks > 0) retry_ticks--;
        usleep(250000);
    }
}
