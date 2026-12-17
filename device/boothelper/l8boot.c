/*
 * l8boot - per-boot setup that needs more than shell builtins.
 *
 * jbboot.sh runs it before it execs pfwatch. It sets up the SSH PATH links
 * synchronously, then forks: the parent returns at once, so the boot job is not
 * held up and no zombie is left under pfwatch, and the child, reparented to
 * launchd, does the waiting.
 *
 * 1. PATH for SSH commands (rootless mode only). Dropbear (System, v2016.74)
 *    runs every remote command through /bin/sh with its compiled-in PATH
 *        /usr/bin:/bin:/tmp/bin:/tmp/usr/bin:/binpack/usr/bin:/binpack/bin
 *    and no bootstrap directory, so `ssh root@... dpkg -i` fails. /tmp is
 *    wiped at every boot, so in rootless mode the two writable slots are
 *    recreated here:
 *        /tmp/bin     -> <jbroot>/usr/bin   (dpkg, apt, killall, ldid, ...)
 *        /tmp/usr/bin -> <jbroot>/usr/sbin
 *    /var/jb/bin only duplicates usr/bin. /tmp is world-writable, so anything
 *    already at those paths that is not exactly our root-owned link is moved
 *    aside first: left there, it would sit in front of root's commands.
 *    In RootHide mode (is_roothide == 1), /tmp/bin and /tmp/usr/bin symlinks
 *    are NEVER created (to avoid leaking the randomized .jbroot-<16HEX> path),
 *    and any pre-existing symlink at those paths is removed via lstat+S_ISLNK.
 *
 * 2. Optional lhook auto-enable, only while <jbroot>/.lhook_autoenable exists,
 *    root-owned and not group/other writable. Waits until SpringBoard has been
 *    up for a while, publishes the session flag exactly as `lhookctl enable`
 *    does, then restarts SpringBoard once so its tweaks load. Enabling after the
 *    UI is up, never at early boot, is the rule in launchdhook/SESSION_GUARD.md.
 *
 * The links are checked again once SpringBoard is up, in case /tmp was cleaned
 * after this ran. Everything is logged to stdout, which jbboot appends to
 * /var/mobile/jbboot.log. Paths are macros so the host test can redirect them.
 */
#ifdef LHOOK_ENABLE_PATH
#define L8BOOT_HAS_ENABLE_PATH 1
#else
#define L8BOOT_HAS_ENABLE_PATH 0
#endif

#include "lhook_session.h"
#include "../common/l8_jbroot.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <unistd.h>

#ifndef L8BOOT_TMP
#define L8BOOT_TMP "/private/var/tmp"
#endif
#ifndef L8BOOT_SB_NAME
#define L8BOOT_SB_NAME "SpringBoard"
#endif
#ifndef L8BOOT_OWNER_UID
#define L8BOOT_OWNER_UID 0
#endif
/* 1 restarts SpringBoard after enabling; the host test builds with 0. */
#ifndef L8BOOT_RESPRING
#define L8BOOT_RESPRING 1
#endif

#if defined(L8BOOT_USR_BIN) && defined(L8BOOT_USR_SBIN) && \
    defined(L8BOOT_AUTO_MARKER) && L8BOOT_HAS_ENABLE_PATH && \
    defined(L8BOOT_SEP_CTKD_MARKER) && defined(L8BOOT_REAL_ACT_MARKER) && \
    defined(L8BOOT_ICLOUD_MARKER) && defined(L8BOOT_LOCALAUTH_MARKER) && \
    defined(L8BOOT_PERSONA_MARKER)
#define L8BOOT_STATIC_PATHS 1
#else
#define L8BOOT_STATIC_PATHS 0
#endif

/* SpringBoard must have been running this long before injection is enabled. */
#define SB_SETTLE_SECONDS 20
/* Give up waiting for SpringBoard after this long; the boot is not healthy. */
#define SB_WAIT_LIMIT_SECONDS 600
#define POLL_SECONDS 2

struct l8boot_paths {
    int is_roothide;
    char jbroot[L8_JBROOT_SCRATCH_MAX];
    char usr_bin[L8_JBROOT_SCRATCH_MAX];
    char usr_sbin[L8_JBROOT_SCRATCH_MAX];
    char enable_path[L8_JBROOT_SCRATCH_MAX];
    char auto_marker[L8_JBROOT_SCRATCH_MAX];
    char sep_ctkd_marker[L8_JBROOT_SCRATCH_MAX];
    char real_act_marker[L8_JBROOT_SCRATCH_MAX];
    char icloud_marker[L8_JBROOT_SCRATCH_MAX];
    char localauth_marker[L8_JBROOT_SCRATCH_MAX];
    char persona_marker[L8_JBROOT_SCRATCH_MAX];
    char roothide_hooks_marker[L8_JBROOT_SCRATCH_MAX];
};

static int resolve_paths(struct l8boot_paths *paths, int *out_err) {
    memset(paths, 0, sizeof(*paths));
    if (out_err) *out_err = 0;

#if L8BOOT_STATIC_PATHS
    paths->is_roothide = 0;
    if (l8_jbroot_copy_out(paths->usr_bin, sizeof(paths->usr_bin), L8BOOT_USR_BIN, strlen(L8BOOT_USR_BIN)) != 0 ||
        l8_jbroot_copy_out(paths->usr_sbin, sizeof(paths->usr_sbin), L8BOOT_USR_SBIN, strlen(L8BOOT_USR_SBIN)) != 0 ||
        l8_jbroot_copy_out(paths->enable_path, sizeof(paths->enable_path), LHOOK_ENABLE_PATH, strlen(LHOOK_ENABLE_PATH)) != 0 ||
        l8_jbroot_copy_out(paths->auto_marker, sizeof(paths->auto_marker), L8BOOT_AUTO_MARKER, strlen(L8BOOT_AUTO_MARKER)) != 0 ||
        l8_jbroot_copy_out(paths->sep_ctkd_marker, sizeof(paths->sep_ctkd_marker), L8BOOT_SEP_CTKD_MARKER, strlen(L8BOOT_SEP_CTKD_MARKER)) != 0 ||
        l8_jbroot_copy_out(paths->real_act_marker, sizeof(paths->real_act_marker), L8BOOT_REAL_ACT_MARKER, strlen(L8BOOT_REAL_ACT_MARKER)) != 0 ||
        l8_jbroot_copy_out(paths->icloud_marker, sizeof(paths->icloud_marker), L8BOOT_ICLOUD_MARKER, strlen(L8BOOT_ICLOUD_MARKER)) != 0 ||
        l8_jbroot_copy_out(paths->localauth_marker, sizeof(paths->localauth_marker), L8BOOT_LOCALAUTH_MARKER, strlen(L8BOOT_LOCALAUTH_MARKER)) != 0 ||
        l8_jbroot_copy_out(paths->persona_marker, sizeof(paths->persona_marker), L8BOOT_PERSONA_MARKER, strlen(L8BOOT_PERSONA_MARKER)) != 0) {
        if (out_err) *out_err = errno;
        return 0;
    }
#ifdef L8BOOT_ROOTHIDE_HOOKS_MARKER
    if (l8_jbroot_copy_out(paths->roothide_hooks_marker, sizeof(paths->roothide_hooks_marker),
                           L8BOOT_ROOTHIDE_HOOKS_MARKER, strlen(L8BOOT_ROOTHIDE_HOOKS_MARKER)) != 0) {
        if (out_err) *out_err = errno;
        return 0;
    }
#endif
    return 1;
#else
    if (l8_jbroot_discover(paths->jbroot, sizeof(paths->jbroot), &paths->is_roothide) != 0) {
        int saved = errno;
        if (out_err) *out_err = saved;
        if (saved == EEXIST) {
            printf("l8boot: mixed or ambiguous jailbreak roots (%s); failing closed\n", strerror(saved));
        } else if (saved != ENOENT) {
            printf("l8boot: could not discover jailbreak root: %s\n", strerror(saved));
        }
        return 0;
    }

    int ok = 1;
#ifdef L8BOOT_USR_BIN
    ok = ok && (l8_jbroot_copy_out(paths->usr_bin, sizeof(paths->usr_bin), L8BOOT_USR_BIN, strlen(L8BOOT_USR_BIN)) == 0);
#else
    ok = ok && (l8_jbroot_join(paths->usr_bin, sizeof(paths->usr_bin), paths->jbroot, "usr/bin") == 0);
#endif
#ifdef L8BOOT_USR_SBIN
    ok = ok && (l8_jbroot_copy_out(paths->usr_sbin, sizeof(paths->usr_sbin), L8BOOT_USR_SBIN, strlen(L8BOOT_USR_SBIN)) == 0);
#else
    ok = ok && (l8_jbroot_join(paths->usr_sbin, sizeof(paths->usr_sbin), paths->jbroot, "usr/sbin") == 0);
#endif
#if L8BOOT_HAS_ENABLE_PATH
    ok = ok && (l8_jbroot_copy_out(paths->enable_path, sizeof(paths->enable_path), LHOOK_ENABLE_PATH, strlen(LHOOK_ENABLE_PATH)) == 0);
#else
    ok = ok && (l8_jbroot_join(paths->enable_path, sizeof(paths->enable_path), paths->jbroot, ".lhook_enabled") == 0);
#endif
#ifdef L8BOOT_AUTO_MARKER
    ok = ok && (l8_jbroot_copy_out(paths->auto_marker, sizeof(paths->auto_marker), L8BOOT_AUTO_MARKER, strlen(L8BOOT_AUTO_MARKER)) == 0);
#else
    ok = ok && (l8_jbroot_join(paths->auto_marker, sizeof(paths->auto_marker), paths->jbroot, ".lhook_autoenable") == 0);
#endif
#ifdef L8BOOT_SEP_CTKD_MARKER
    ok = ok && (l8_jbroot_copy_out(paths->sep_ctkd_marker, sizeof(paths->sep_ctkd_marker), L8BOOT_SEP_CTKD_MARKER, strlen(L8BOOT_SEP_CTKD_MARKER)) == 0);
#else
    ok = ok && (l8_jbroot_join(paths->sep_ctkd_marker, sizeof(paths->sep_ctkd_marker), paths->jbroot, ".liter8-sep-ctkd") == 0);
#endif
#ifdef L8BOOT_REAL_ACT_MARKER
    ok = ok && (l8_jbroot_copy_out(paths->real_act_marker, sizeof(paths->real_act_marker), L8BOOT_REAL_ACT_MARKER, strlen(L8BOOT_REAL_ACT_MARKER)) == 0);
#else
    ok = ok && (l8_jbroot_join(paths->real_act_marker, sizeof(paths->real_act_marker), paths->jbroot, ".liter8-real-activate") == 0);
#endif
#ifdef L8BOOT_ICLOUD_MARKER
    ok = ok && (l8_jbroot_copy_out(paths->icloud_marker, sizeof(paths->icloud_marker), L8BOOT_ICLOUD_MARKER, strlen(L8BOOT_ICLOUD_MARKER)) == 0);
#else
    ok = ok && (l8_jbroot_join(paths->icloud_marker, sizeof(paths->icloud_marker), paths->jbroot, ".liter8-icloud") == 0);
#endif
#ifdef L8BOOT_LOCALAUTH_MARKER
    ok = ok && (l8_jbroot_copy_out(paths->localauth_marker, sizeof(paths->localauth_marker), L8BOOT_LOCALAUTH_MARKER, strlen(L8BOOT_LOCALAUTH_MARKER)) == 0);
#else
    ok = ok && (l8_jbroot_join(paths->localauth_marker, sizeof(paths->localauth_marker), paths->jbroot, ".liter8-localauth") == 0);
#endif
#ifdef L8BOOT_PERSONA_MARKER
    ok = ok && (l8_jbroot_copy_out(paths->persona_marker, sizeof(paths->persona_marker), L8BOOT_PERSONA_MARKER, strlen(L8BOOT_PERSONA_MARKER)) == 0);
#else
    ok = ok && (l8_jbroot_join(paths->persona_marker, sizeof(paths->persona_marker), paths->jbroot, ".liter8-persona") == 0);
#endif
#ifdef L8BOOT_ROOTHIDE_HOOKS_MARKER
    ok = ok && (l8_jbroot_copy_out(paths->roothide_hooks_marker, sizeof(paths->roothide_hooks_marker), L8BOOT_ROOTHIDE_HOOKS_MARKER, strlen(L8BOOT_ROOTHIDE_HOOKS_MARKER)) == 0);
#else
    ok = ok && (l8_jbroot_join(paths->roothide_hooks_marker, sizeof(paths->roothide_hooks_marker), paths->jbroot, ".liter8-roothide-hooks") == 0);
#endif
    if (!ok) {
        if (out_err) *out_err = errno;
        printf("l8boot: could not construct paths under %s: %s\n", paths->jbroot, strerror(errno));
    }
    return ok;
#endif
}

/* Move whatever occupies path out of the way, keeping it for inspection. */
static int displace(const char *path) {
    char aside[1024];
    snprintf(aside, sizeof aside, "%s.liter8-displaced.%d", path, (int)getpid());
    if (rename(path, aside) != 0) {
        printf("l8boot: could not move %s aside: %s\n", path, strerror(errno));
        return 0;
    }
    printf("l8boot: moved an unexpected %s to %s\n", path, aside);
#ifdef L8BOOT_ROOTHIDE_HOOKS_MARKER
    if (l8_jbroot_copy_out(paths->roothide_hooks_marker, sizeof(paths->roothide_hooks_marker),
                           L8BOOT_ROOTHIDE_HOOKS_MARKER, strlen(L8BOOT_ROOTHIDE_HOOKS_MARKER)) != 0) {
        if (out_err) *out_err = errno;
        return 0;
    }
#endif
    return 1;
}

/* True when path is already a symlink to target owned by the expected uid. */
static int is_our_link(const char *path, const char *target) {
    struct stat st;
    char current[1024];
    if (lstat(path, &st) != 0 || !S_ISLNK(st.st_mode) || st.st_uid != L8BOOT_OWNER_UID) return 0;
    ssize_t n = readlink(path, current, sizeof current - 1);
    if (n < 0) return 0;
    current[n] = '\0';
    return strcmp(current, target) == 0;
}

/* Make path a symlink to target, replacing anything else found there. */
static int ensure_link(const char *path, const char *target) {
    for (int attempt = 0; attempt < 3; attempt++) {
        if (is_our_link(path, target)) return 1;
        struct stat st;
        if (lstat(path, &st) == 0 && !displace(path)) return 0;
        if (symlink(target, path) == 0) {
            printf("l8boot: linked %s -> %s\n", path, target);
        #ifdef L8BOOT_ROOTHIDE_HOOKS_MARKER
    if (l8_jbroot_copy_out(paths->roothide_hooks_marker, sizeof(paths->roothide_hooks_marker),
                           L8BOOT_ROOTHIDE_HOOKS_MARKER, strlen(L8BOOT_ROOTHIDE_HOOKS_MARKER)) != 0) {
        if (out_err) *out_err = errno;
        return 0;
    }
#endif
    return 1;
        }
        // EEXIST means something reappeared between the two calls; go round.
        if (errno != EEXIST) {
            printf("l8boot: could not link %s: %s\n", path, strerror(errno));
            return 0;
        }
    }
    printf("l8boot: gave up linking %s, it keeps reappearing\n", path);
    return 0;
}

/* Make path a real directory owned by the expected uid that only it can write. */
static int ensure_private_dir(const char *path) {
    struct stat st;
    if (lstat(path, &st) == 0) {
        if (S_ISDIR(st.st_mode) && st.st_uid == L8BOOT_OWNER_UID && !(st.st_mode & (S_IWGRP | S_IWOTH))) {
        #ifdef L8BOOT_ROOTHIDE_HOOKS_MARKER
    if (l8_jbroot_copy_out(paths->roothide_hooks_marker, sizeof(paths->roothide_hooks_marker),
                           L8BOOT_ROOTHIDE_HOOKS_MARKER, strlen(L8BOOT_ROOTHIDE_HOOKS_MARKER)) != 0) {
        if (out_err) *out_err = errno;
        return 0;
    }
#endif
    return 1;
        }
        if (!displace(path)) return 0;
    }
    if (mkdir(path, 0755) != 0 && errno != EEXIST) {
        printf("l8boot: could not create %s: %s\n", path, strerror(errno));
        return 0;
    }
    // EEXIST after displacing means someone raced us; re-check, never trust it.
    if (lstat(path, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != L8BOOT_OWNER_UID ||
        (st.st_mode & (S_IWGRP | S_IWOTH))) {
        printf("l8boot: %s is not a private directory after creating it\n", path);
        return 0;
    }
#ifdef L8BOOT_ROOTHIDE_HOOKS_MARKER
    if (l8_jbroot_copy_out(paths->roothide_hooks_marker, sizeof(paths->roothide_hooks_marker),
                           L8BOOT_ROOTHIDE_HOOKS_MARKER, strlen(L8BOOT_ROOTHIDE_HOOKS_MARKER)) != 0) {
        if (out_err) *out_err = errno;
        return 0;
    }
#endif
    return 1;
}

static int remove_stale_symlink(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        if (errno == ENOENT || errno == ENOTDIR) return 1;
        printf("l8boot: could not inspect %s: %s\n", path, strerror(errno));
        return 0;
    }
    if (!S_ISLNK(st.st_mode)) {
    #ifdef L8BOOT_ROOTHIDE_HOOKS_MARKER
    if (l8_jbroot_copy_out(paths->roothide_hooks_marker, sizeof(paths->roothide_hooks_marker),
                           L8BOOT_ROOTHIDE_HOOKS_MARKER, strlen(L8BOOT_ROOTHIDE_HOOKS_MARKER)) != 0) {
        if (out_err) *out_err = errno;
        return 0;
    }
#endif
    return 1;
    }
    if (unlink(path) != 0 && errno != ENOENT) {
        printf("l8boot: could not remove stale symlink %s: %s\n", path, strerror(errno));
        return 0;
    }
    printf("l8boot: removed stale symlink %s in roothide mode\n", path);
#ifdef L8BOOT_ROOTHIDE_HOOKS_MARKER
    if (l8_jbroot_copy_out(paths->roothide_hooks_marker, sizeof(paths->roothide_hooks_marker),
                           L8BOOT_ROOTHIDE_HOOKS_MARKER, strlen(L8BOOT_ROOTHIDE_HOOKS_MARKER)) != 0) {
        if (out_err) *out_err = errno;
        return 0;
    }
#endif
    return 1;
}

static int sync_path_links(const struct l8boot_paths *paths) {
    if (paths->is_roothide) {
        int ok = remove_stale_symlink(L8BOOT_TMP "/bin");
        struct stat st_usr;
        /* Only inspect /tmp/usr/bin if /tmp/usr itself is a real directory (not a symlink). */
        if (lstat(L8BOOT_TMP "/usr", &st_usr) == 0 && S_ISDIR(st_usr.st_mode)) {
            ok = remove_stale_symlink(L8BOOT_TMP "/usr/bin") && ok;
        }
        return ok;
    }
    int ok = ensure_link(L8BOOT_TMP "/bin", paths->usr_bin);
    if (!ensure_private_dir(L8BOOT_TMP "/usr")) return 0;
    return ensure_link(L8BOOT_TMP "/usr/bin", paths->usr_sbin) && ok;
}

/* Same predicate every liter8 marker uses: a regular file, owned by the
 * expected uid, not writable by group or other. */
static int trusted_marker(const char *path) {
    struct stat st;
    return lstat(path, &st) == 0 && S_ISREG(st.st_mode) &&
           st.st_uid == L8BOOT_OWNER_UID && !(st.st_mode & (S_IWGRP | S_IWOTH));
}

static int auto_enable_requested(const struct l8boot_paths *paths) {
    return trusted_marker(paths->auto_marker);
}

#if L8BOOT_RESPRING
/* Match a process by exact executable basename, handling names longer than
 * Darwin's 16-char MAXCOMLEN (such as mobileactivationd = 17 chars) via
 * KERN_PROCARGS2. Never matches pid <= 1 or self. */
static int proc_matches_name(const struct kinfo_proc *proc, const char *name) {
    pid_t pid = proc->kp_proc.p_pid;
    if (pid <= 1 || pid == getpid()) return 0;
    size_t name_len = strlen(name);
    if (name_len < MAXCOMLEN) {
        return strcmp(proc->kp_proc.p_comm, name) == 0;
    }
    if (strncmp(proc->kp_proc.p_comm, name, MAXCOMLEN) != 0) return 0;

    int mib[3] = {CTL_KERN, KERN_PROCARGS2, pid};
    char buf[4096];
    size_t size = sizeof buf;
    if (sysctl(mib, 3, buf, &size, NULL, 0) != 0 || size <= sizeof(int)) return 0;
    size_t max_path = size - sizeof(int);
    const char *exec_path = buf + sizeof(int);
    const char *nul = memchr(exec_path, '\0', max_path);
    if (!nul) return 0;
    const char *slash = strrchr(exec_path, '/');
    const char *base = slash ? slash + 1 : exec_path;
    return strcmp(base, name) == 0;
}

static void restart_daemon_by_name(const char *name) {
    int mib[3] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL};
    size_t size = 0;
    if (sysctl(mib, 3, NULL, &size, NULL, 0) != 0 || size == 0) return;
    size += size / 4;
    struct kinfo_proc *procs = malloc(size);
    if (!procs) return;
    if (sysctl(mib, 3, procs, &size, NULL, 0) == 0) {
        for (size_t i = 0; i < size / sizeof *procs; i++) {
            if (!proc_matches_name(&procs[i], name)) continue;
            pid_t pid = procs[i].kp_proc.p_pid;
            if (kill(pid, SIGKILL) == 0) {
                printf("l8boot: restarted %s (pid %d) so its tweaks load\n", name, (int)pid);
            } else {
                printf("l8boot: could not restart %s (pid %d): %s\n", name, (int)pid, strerror(errno));
            }
        }
    }
    free(procs);
}
#endif

static void restart_opted_in_daemons(const struct l8boot_paths *paths) {
    const struct {
        const char *marker;
        const char *daemon;
    } targets[] = {
        { paths->sep_ctkd_marker,  "ctkd" },
        { paths->real_act_marker,  "mobileactivationd" },
        { paths->icloud_marker,    "akd" },
        { paths->icloud_marker,    "accountsd" },
        { paths->localauth_marker, "coreauthd" },
        { paths->persona_marker,        "installd" },
        { paths->persona_marker,        "installcoordinationd" },
        { paths->persona_marker,        "appstored" },
        { paths->roothide_hooks_marker, "lsd" },
    };
    for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); i++) {
        if (!targets[i].marker || targets[i].marker[0] == '\0' || !trusted_marker(targets[i].marker)) continue;
#if L8BOOT_RESPRING
        restart_daemon_by_name(targets[i].daemon);
#else
        printf("l8boot: marker armed, would restart %s\n", targets[i].daemon);
#endif
    }
}

/* The SpringBoard pid and how long it has been running, or 0 when absent. */
static pid_t springboard(long *uptime_seconds) {
    int mib[3] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL};
    size_t size = 0;
    if (sysctl(mib, 3, NULL, &size, NULL, 0) != 0 || size == 0) return 0;
    size += size / 4;
    struct kinfo_proc *procs = malloc(size);
    if (!procs) return 0;
    pid_t found = 0;
    if (sysctl(mib, 3, procs, &size, NULL, 0) == 0) {
        struct timeval now;
        gettimeofday(&now, NULL);
        for (size_t i = 0; i < size / sizeof *procs; i++) {
            if (strcmp(procs[i].kp_proc.p_comm, L8BOOT_SB_NAME) != 0) continue;
            found = procs[i].kp_proc.p_pid;
            *uptime_seconds = now.tv_sec - procs[i].kp_proc.p_starttime.tv_sec;
            break;
        }
    }
    free(procs);
    return found;
}

/* Wait until SpringBoard has been up SB_SETTLE_SECONDS; its pid, or 0 on timeout. */
static pid_t wait_for_settled_springboard(void) {
    for (int waited = 0; waited < SB_WAIT_LIMIT_SECONDS; waited += POLL_SECONDS) {
        long up = 0;
        pid_t pid = springboard(&up);
        if (pid && up >= SB_SETTLE_SECONDS) return pid;
        sleep(POLL_SECONDS);
    }
    return 0;
}

static int session_enabled_at(const char *enable_path) {
    return lhook_session_enabled_at(enable_path);
}

/* Publish the session flag the same way lhookctl enable does. */
static int publish_session_flag_at(const char *enable_path) {
    return lhook_session_write_at(enable_path) == 0;
}

static int auto_enable(void) {
    pid_t sb = wait_for_settled_springboard();
    if (!sb) {
        printf("l8boot: SpringBoard did not settle within %d s; nothing enabled\n", SB_WAIT_LIMIT_SECONDS);
        return 0;
    }
    struct l8boot_paths paths;
    int err = 0;
    if (!resolve_paths(&paths, &err)) {
        if (err == ENOENT) {
            printf("l8boot: no jailbreak root found; nothing enabled\n");
            return 0;
        }
    #ifdef L8BOOT_ROOTHIDE_HOOKS_MARKER
    if (l8_jbroot_copy_out(paths->roothide_hooks_marker, sizeof(paths->roothide_hooks_marker),
                           L8BOOT_ROOTHIDE_HOOKS_MARKER, strlen(L8BOOT_ROOTHIDE_HOOKS_MARKER)) != 0) {
        if (out_err) *out_err = errno;
        return 0;
    }
#endif
    return 1;
    }
    // /tmp may have been cleaned after the boot job ran; the check is cheap.
    sync_path_links(&paths);
    if (!auto_enable_requested(&paths)) return 0;
    if (session_enabled_at(paths.enable_path)) {
        printf("l8boot: injection was already enabled for this boot\n");
        return 0;
    }
    if (!publish_session_flag_at(paths.enable_path) || !session_enabled_at(paths.enable_path)) {
        printf("l8boot: could not enable injection for this boot\n");
        return 0;
    }
    printf("l8boot: injection enabled for this boot\n");
    restart_opted_in_daemons(&paths);
    if (!L8BOOT_RESPRING) return 0;
    // SpringBoard started before injection was on, so its tweaks need a fresh
    // process; launchd starts it again.
    if (kill(sb, SIGKILL) == 0) {
        printf("l8boot: restarted SpringBoard (pid %d) so its tweaks load\n", (int)sb);
    } else {
        printf("l8boot: could not restart SpringBoard: %s\n", strerror(errno));
    }
    return 0;
}

int main(int argc, char **argv) {
    // "links" is the host test's entry point: no fork, no waiting.
    int links_only = argc == 2 && strcmp(argv[1], "links") == 0;
    int wait_only = argc == 2 && strcmp(argv[1], "auto") == 0;
    if (argc > 2 || (argc == 2 && !links_only && !wait_only)) {
        fputs("usage: l8boot [links|auto]\n", stderr);
        return 2;
    }
    if (wait_only) {
        return auto_enable();
    }
    struct l8boot_paths paths;
    int err = 0;
    int resolved = resolve_paths(&paths, &err);
    int linked = resolved ? sync_path_links(&paths) : 0;
    if (links_only) {
        if (!resolved && err == ENOENT) {
            printf("l8boot: no jailbreak root found; nothing to link\n");
        }
        return linked ? 0 : 1;
    }
    if (!resolved && err == EEXIST) {
    #ifdef L8BOOT_ROOTHIDE_HOOKS_MARKER
    if (l8_jbroot_copy_out(paths->roothide_hooks_marker, sizeof(paths->roothide_hooks_marker),
                           L8BOOT_ROOTHIDE_HOOKS_MARKER, strlen(L8BOOT_ROOTHIDE_HOOKS_MARKER)) != 0) {
        if (out_err) *out_err = errno;
        return 0;
    }
#endif
    return 1;
    }

    fflush(stdout);
    pid_t child = fork();
    if (child < 0) {
        printf("l8boot: fork failed: %s\n", strerror(errno));
    #ifdef L8BOOT_ROOTHIDE_HOOKS_MARKER
    if (l8_jbroot_copy_out(paths->roothide_hooks_marker, sizeof(paths->roothide_hooks_marker),
                           L8BOOT_ROOTHIDE_HOOKS_MARKER, strlen(L8BOOT_ROOTHIDE_HOOKS_MARKER)) != 0) {
        if (out_err) *out_err = errno;
        return 0;
    }
#endif
    return 1;
    }
    if (child > 0) return linked ? 0 : 1;
    setsid();
    auto_enable();
    return 0;
}
