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

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/param.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef L8BOOT_TMP
#define L8BOOT_TMP "/private/var/tmp"
#endif
#ifndef L8BOOT_VAR_MOUNT
#define L8BOOT_VAR_MOUNT "/private/var"
#endif
#ifndef L8BOOT_MOUNT_BIN
#define L8BOOT_MOUNT_BIN "/sbin/mount"
#endif
#ifndef L8BOOT_STATFS
#define L8BOOT_STATFS statfs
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
    defined(L8BOOT_PERSONA_MARKER) && defined(L8BOOT_FILES_MARKER)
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
    char cfprefsd_hook_marker[L8_JBROOT_SCRATCH_MAX];
    char files_marker[L8_JBROOT_SCRATCH_MAX];
    char irisin_plist[L8_JBROOT_SCRATCH_MAX];
    char irisin_install[L8_JBROOT_SCRATCH_MAX];
    char launchctl_path[L8_JBROOT_SCRATCH_MAX];
    char launchdaemons_dir[L8_JBROOT_SCRATCH_MAX];
    char roothide_fixlinks[L8_JBROOT_SCRATCH_MAX];
    char tweaksign[L8_JBROOT_SCRATCH_MAX];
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
        l8_jbroot_copy_out(paths->persona_marker, sizeof(paths->persona_marker), L8BOOT_PERSONA_MARKER, strlen(L8BOOT_PERSONA_MARKER)) != 0 ||
        l8_jbroot_copy_out(paths->files_marker, sizeof(paths->files_marker), L8BOOT_FILES_MARKER, strlen(L8BOOT_FILES_MARKER)) != 0) {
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
#ifdef L8BOOT_CFPREFSD_HOOK_MARKER
    if (l8_jbroot_copy_out(paths->cfprefsd_hook_marker, sizeof(paths->cfprefsd_hook_marker),
                           L8BOOT_CFPREFSD_HOOK_MARKER, strlen(L8BOOT_CFPREFSD_HOOK_MARKER)) != 0) {
        if (out_err) *out_err = errno;
        return 0;
    }
#endif
#ifdef L8BOOT_IRISIN_PLIST
    if (l8_jbroot_copy_out(paths->irisin_plist, sizeof(paths->irisin_plist),
                           L8BOOT_IRISIN_PLIST, strlen(L8BOOT_IRISIN_PLIST)) != 0) {
        if (out_err) *out_err = errno;
        return 0;
    }
#endif
#ifdef L8BOOT_IRISIN_INSTALL
    if (l8_jbroot_copy_out(paths->irisin_install, sizeof(paths->irisin_install),
                           L8BOOT_IRISIN_INSTALL, strlen(L8BOOT_IRISIN_INSTALL)) != 0) {
        if (out_err) *out_err = errno;
        return 0;
    }
#endif
#ifdef L8BOOT_LAUNCHCTL
    if (l8_jbroot_copy_out(paths->launchctl_path, sizeof(paths->launchctl_path),
                           L8BOOT_LAUNCHCTL, strlen(L8BOOT_LAUNCHCTL)) != 0) {
        if (out_err) *out_err = errno;
        return 0;
    }
#endif
#ifdef L8BOOT_LAUNCHDAEMONS_DIR
    if (l8_jbroot_copy_out(paths->launchdaemons_dir, sizeof(paths->launchdaemons_dir),
                           L8BOOT_LAUNCHDAEMONS_DIR, strlen(L8BOOT_LAUNCHDAEMONS_DIR)) != 0) {
        if (out_err) *out_err = errno;
        return 0;
    }
#endif
#ifdef L8BOOT_ROOTHIDE_FIXLINKS
    if (l8_jbroot_copy_out(paths->roothide_fixlinks, sizeof(paths->roothide_fixlinks),
                           L8BOOT_ROOTHIDE_FIXLINKS, strlen(L8BOOT_ROOTHIDE_FIXLINKS)) != 0) {
        if (out_err) *out_err = errno;
        return 0;
    }
#endif
#ifdef L8BOOT_TWEAKSIGN
    if (l8_jbroot_copy_out(paths->tweaksign, sizeof(paths->tweaksign),
                           L8BOOT_TWEAKSIGN, strlen(L8BOOT_TWEAKSIGN)) != 0) {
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
    if (paths->is_roothide) {
        ok = ok && (l8_jbroot_join(paths->roothide_hooks_marker, sizeof(paths->roothide_hooks_marker), paths->jbroot, ".liter8-roothide-hooks") == 0);
    }
#endif
#ifdef L8BOOT_CFPREFSD_HOOK_MARKER
    ok = ok && (l8_jbroot_copy_out(paths->cfprefsd_hook_marker, sizeof(paths->cfprefsd_hook_marker), L8BOOT_CFPREFSD_HOOK_MARKER, strlen(L8BOOT_CFPREFSD_HOOK_MARKER)) == 0);
#else
    if (paths->is_roothide) {
        ok = ok && (l8_jbroot_join(paths->cfprefsd_hook_marker, sizeof(paths->cfprefsd_hook_marker), paths->jbroot, ".liter8-cfprefsd-hook") == 0);
    }
#endif
#ifdef L8BOOT_FILES_MARKER
    ok = ok && (l8_jbroot_copy_out(paths->files_marker, sizeof(paths->files_marker), L8BOOT_FILES_MARKER, strlen(L8BOOT_FILES_MARKER)) == 0);
#else
    ok = ok && (l8_jbroot_join(paths->files_marker, sizeof(paths->files_marker), paths->jbroot, ".liter8-files") == 0);
#endif
#ifdef L8BOOT_IRISIN_PLIST
    ok = ok && (l8_jbroot_copy_out(paths->irisin_plist, sizeof(paths->irisin_plist), L8BOOT_IRISIN_PLIST, strlen(L8BOOT_IRISIN_PLIST)) == 0);
#else
    ok = ok && (l8_jbroot_join(paths->irisin_plist, sizeof(paths->irisin_plist), paths->jbroot, "Library/LaunchDaemons/wiki.qaq.irisind.plist") == 0);
#endif
#ifdef L8BOOT_IRISIN_INSTALL
    ok = ok && (l8_jbroot_copy_out(paths->irisin_install, sizeof(paths->irisin_install), L8BOOT_IRISIN_INSTALL, strlen(L8BOOT_IRISIN_INSTALL)) == 0);
#else
    ok = ok && (l8_jbroot_join(paths->irisin_install, sizeof(paths->irisin_install), paths->jbroot, "usr/libexec/irisin-install") == 0);
#endif
#ifdef L8BOOT_LAUNCHCTL
    ok = ok && (l8_jbroot_copy_out(paths->launchctl_path, sizeof(paths->launchctl_path), L8BOOT_LAUNCHCTL, strlen(L8BOOT_LAUNCHCTL)) == 0);
#else
    ok = ok && (l8_jbroot_join(paths->launchctl_path, sizeof(paths->launchctl_path), paths->jbroot, "usr/bin/launchctl") == 0);
#endif
#ifdef L8BOOT_LAUNCHDAEMONS_DIR
    ok = ok && (l8_jbroot_copy_out(paths->launchdaemons_dir, sizeof(paths->launchdaemons_dir), L8BOOT_LAUNCHDAEMONS_DIR, strlen(L8BOOT_LAUNCHDAEMONS_DIR)) == 0);
#else
    ok = ok && (l8_jbroot_join(paths->launchdaemons_dir, sizeof(paths->launchdaemons_dir), paths->jbroot, "Library/LaunchDaemons") == 0);
#endif
#ifdef L8BOOT_ROOTHIDE_FIXLINKS
    ok = ok && (l8_jbroot_copy_out(paths->roothide_fixlinks, sizeof(paths->roothide_fixlinks), L8BOOT_ROOTHIDE_FIXLINKS, strlen(L8BOOT_ROOTHIDE_FIXLINKS)) == 0);
#else
    if (paths->is_roothide) {
        ok = ok && (l8_jbroot_join(paths->roothide_fixlinks, sizeof(paths->roothide_fixlinks), paths->jbroot, "usr/libexec/liter8/roothide-fixlinks") == 0);
    }
#endif
#ifdef L8BOOT_TWEAKSIGN
    ok = ok && (l8_jbroot_copy_out(paths->tweaksign, sizeof(paths->tweaksign), L8BOOT_TWEAKSIGN, strlen(L8BOOT_TWEAKSIGN)) == 0);
#else
    ok = ok && (l8_jbroot_join(paths->tweaksign, sizeof(paths->tweaksign), paths->jbroot, "usr/libexec/liter8/tweaksign") == 0);
#endif
    if (!ok) {
        if (out_err) *out_err = errno;
        printf("l8boot: could not construct paths under %s: %s\n", paths->jbroot, strerror(errno));
    }
    return ok;
#endif
}

extern char **environ;

#ifndef L8BOOT_RUN_MOUNT

static int run_mount_cmd(char *const argv[]) {
    pid_t pid = 0;
    char *const empty_env[] = { NULL };
    char *const *spawn_env = (environ != NULL) ? environ : empty_env;
    int err = posix_spawn(&pid, L8BOOT_MOUNT_BIN, NULL, NULL, argv, spawn_env);
    if (err != 0) {
        printf("l8boot: posix_spawn(%s) failed: %s\n", L8BOOT_MOUNT_BIN, strerror(err));
        return -1;
    }
    int status = 0;
    pid_t w;
    do {
        w = waitpid(pid, &status, 0);
    } while (w < 0 && errno == EINTR);
    if (w < 0) {
        printf("l8boot: waitpid(%s, pid %d) failed: %s\n",
               L8BOOT_MOUNT_BIN, (int)pid, strerror(errno));
        return -1;
    }
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        printf("l8boot: %s (pid %d) terminated by signal %d\n",
               L8BOOT_MOUNT_BIN, (int)pid, WTERMSIG(status));
        return -1;
    }
    printf("l8boot: %s (pid %d) ended with unexpected status 0x%x\n",
           L8BOOT_MOUNT_BIN, (int)pid, status);
    return -1;
}
#define L8BOOT_RUN_MOUNT run_mount_cmd
#endif

/* Ensure /private/var is mounted without MNT_NOSUID so bootstrap setuid tools
 * (sudo, su, etc.) work while explicitly preserving existing mount flags such
 * as nodev/noatime/nobrowse/protect that /sbin/mount otherwise strips.
 * Returns 0 if MNT_NOSUID is clear, non-zero otherwise (callers treat failures
 * non-fatally during normal boot so Dropbear and SpringBoard remain reachable).
 */
static int ensure_var_suid(void) {
    struct statfs sfs;
    if (L8BOOT_STATFS(L8BOOT_VAR_MOUNT, &sfs) != 0) {
        printf("l8boot: statfs(%s) failed: %s\n", L8BOOT_VAR_MOUNT, strerror(errno));
        return -1;
    }
    unsigned long old_flags = (unsigned long)sfs.f_flags;
    if (!(old_flags & MNT_NOSUID)) {
        return 0;
    }

    char opts[128];
    int n = snprintf(opts, sizeof(opts), "suid%s%s%s%s%s%s",
                     (old_flags & MNT_NODEV) ? ",nodev" : "",
                     (old_flags & MNT_NOATIME) ? ",noatime" : "",
                     (old_flags & MNT_DONTBROWSE) ? ",nobrowse" : "",
                     (old_flags & MNT_CPROTECT) ? ",protect" : "",
                     (old_flags & MNT_NOEXEC) ? ",noexec" : "",
                     (old_flags & MNT_RDONLY) ? ",ro" : "");
    if (n < 0 || (size_t)n >= sizeof(opts)) {
        printf("l8boot: failed to build mount options for %s\n", L8BOOT_VAR_MOUNT);
        return -1;
    }

    char var_mount[L8_JBROOT_SCRATCH_MAX];
    if (l8_jbroot_copy_out(var_mount, sizeof(var_mount),
                           L8BOOT_VAR_MOUNT, strlen(L8BOOT_VAR_MOUNT)) != 0) {
        printf("l8boot: var mount path too long: %s\n", L8BOOT_VAR_MOUNT);
        return -1;
    }

    char arg0[] = "mount";
    char arg1[] = "-u";
    char arg2[] = "-o";
    char *const argv[] = { arg0, arg1, arg2, opts, var_mount, NULL };
    int rc = L8BOOT_RUN_MOUNT(argv);

    struct statfs after;
    if (L8BOOT_STATFS(L8BOOT_VAR_MOUNT, &after) != 0) {
        printf("l8boot: remount %s (-o %s) old_flags=0x%lx exit=%d; post-remount statfs failed: %s\n",
               L8BOOT_VAR_MOUNT, opts, old_flags, rc, strerror(errno));
        return -1;
    }

    unsigned long new_flags = (unsigned long)after.f_flags;
    printf("l8boot: remount %s (-o %s) old_flags=0x%lx exit=%d new_flags=0x%lx\n",
           L8BOOT_VAR_MOUNT, opts, old_flags, rc, new_flags);

    if ((old_flags & MNT_NODEV) && !(new_flags & MNT_NODEV)) {
        printf("l8boot: WARNING: MNT_NODEV was lost on %s (old_flags=0x%lx new_flags=0x%lx)\n",
               L8BOOT_VAR_MOUNT, old_flags, new_flags);
    }
    if (new_flags & MNT_NOSUID) {
        printf("l8boot: WARNING: MNT_NOSUID remained set on %s (exit=%d new_flags=0x%lx)\n",
               L8BOOT_VAR_MOUNT, rc, new_flags);
        return -1;
    }
    if (rc != 0) {
        printf("l8boot: WARNING: %s exited %d while remounting %s\n",
               L8BOOT_MOUNT_BIN, rc, L8BOOT_VAR_MOUNT);
        return -1;
    }
    return 0;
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
        return 1;
    }
    if (unlink(path) != 0 && errno != ENOENT) {
        printf("l8boot: could not remove stale symlink %s: %s\n", path, strerror(errno));
        return 0;
    }
    printf("l8boot: removed stale symlink %s in roothide mode\n", path);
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

static int file_present_and_trusted(const char *path, int require_exec,
                                    const char *skip_action, int *out_missing) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        if (out_missing && (errno == ENOENT || errno == ENOTDIR)) {
            *out_missing = 1;
        } else {
            printf("l8boot: cannot stat %s: %s\n", path, strerror(errno));
        }
        return 0;
    }
    if (!S_ISREG(st.st_mode) || st.st_uid != L8BOOT_OWNER_UID ||
        (st.st_mode & (S_IWGRP | S_IWOTH)) ||
        (require_exec && !(st.st_mode & S_IXUSR))) {
        printf("l8boot: untrusted %s; skipping %s\n", path, skip_action);
        return 0;
    }
    return 1;
}

static int irisin_file_present_and_trusted(const char *path, int require_exec, int *out_missing) {
    return file_present_and_trusted(path, require_exec, "wiki.qaq.irisind bootstrap", out_missing);
}

static char **build_irisin_env(int *out_allocated) {
    static char disable_entry[] = "DISABLE_TWEAKS=1";
    static char *fallback_env[] = { disable_entry, NULL };
    *out_allocated = 0;
    if (!environ) {
        return fallback_env;
    }
    size_t count = 0;
    while (environ[count]) count++;
    char **env = calloc(count + 2, sizeof(char *));
    if (!env) {
        return fallback_env;
    }
    size_t out = 0;
    for (size_t i = 0; i < count; i++) {
        if (strncmp(environ[i], "DISABLE_TWEAKS=", 15) == 0) continue;
        env[out++] = environ[i];
    }
    env[out++] = disable_entry;
    env[out] = NULL;
    *out_allocated = 1;
    return env;
}

/* Fail-soft bootstrap for wiki.qaq.irisind immediately post-mount when Irisin
 * is installed. Never aborts Dropbear, SpringBoard, or the rest of l8boot. */
static void bootstrap_irisin_daemon(const struct l8boot_paths *paths) {
    if (!paths || paths->irisin_plist[0] == '\0' || paths->irisin_install[0] == '\0') {
        return;
    }
    int plist_missing = 0, install_missing = 0;
    int plist_ok = irisin_file_present_and_trusted(paths->irisin_plist, 0, &plist_missing);
    int install_ok = irisin_file_present_and_trusted(paths->irisin_install, 1, &install_missing);
    if (!plist_ok || !install_ok) {
        (void)plist_missing;
        (void)install_missing;
        return;
    }

    int pipefd[2] = { -1, -1 };
    if (pipe(pipefd) != 0) {
        printf("l8boot: pipe() failed for irisin-install: %s\n", strerror(errno));
        return;
    }
    (void)fcntl(pipefd[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(pipefd[1], F_SETFD, FD_CLOEXEC);

    static const char kCmd[] = "{\"bootstrapIrisinDaemon\":{}}\n";
    const size_t total = sizeof(kCmd) - 1;
    size_t off = 0;
    while (off < total) {
        ssize_t n = write(pipefd[1], kCmd + off, total - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            printf("l8boot: write(%s stdin) failed: %s\n", paths->irisin_install, strerror(errno));
            close(pipefd[1]);
            close(pipefd[0]);
            return;
        }
        off += (size_t)n;
    }
    close(pipefd[1]);

    posix_spawn_file_actions_t fa;
    int fa_err = posix_spawn_file_actions_init(&fa);
    if (fa_err != 0) {
        printf("l8boot: posix_spawn_file_actions_init failed: %s\n", strerror(fa_err));
        close(pipefd[0]);
        return;
    }
    if (pipefd[0] != STDIN_FILENO) {
        if ((fa_err = posix_spawn_file_actions_adddup2(&fa, pipefd[0], STDIN_FILENO)) != 0 ||
            (fa_err = posix_spawn_file_actions_addclose(&fa, pipefd[0])) != 0) {
            printf("l8boot: posix_spawn_file_actions setup failed: %s\n", strerror(fa_err));
            posix_spawn_file_actions_destroy(&fa);
            close(pipefd[0]);
            return;
        }
    } else {
        (void)fcntl(pipefd[0], F_SETFD, 0);
    }

    char arg0[L8_JBROOT_SCRATCH_MAX];
    if (l8_jbroot_copy_out(arg0, sizeof(arg0), paths->irisin_install, strlen(paths->irisin_install)) != 0) {
        printf("l8boot: irisin-install path too long\n");
        posix_spawn_file_actions_destroy(&fa);
        close(pipefd[0]);
        return;
    }
    char *const argv[] = { arg0, NULL };
    int env_alloc = 0;
    char **spawn_env = build_irisin_env(&env_alloc);
    pid_t pid = 0;
    int spawn_err = posix_spawn(&pid, paths->irisin_install, &fa, NULL, argv, spawn_env);
    posix_spawn_file_actions_destroy(&fa);
    if (pipefd[0] != STDIN_FILENO) {
        close(pipefd[0]);
    }
    if (env_alloc) {
        free(spawn_env);
    }
    if (spawn_err != 0) {
        printf("l8boot: posix_spawn(%s) failed: %s\n", paths->irisin_install, strerror(spawn_err));
        return;
    }

    int status = 0;
    pid_t w;
    do {
        w = waitpid(pid, &status, 0);
    } while (w < 0 && errno == EINTR);
    if (w < 0) {
        printf("l8boot: waitpid(%s, pid %d) failed: %s\n", paths->irisin_install, (int)pid, strerror(errno));
    } else if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        printf("l8boot: bootstrapped wiki.qaq.irisind via %s\n", paths->irisin_install);
    } else if (WIFEXITED(status)) {
        printf("l8boot: %s exited with status %d (non-fatal)\n", paths->irisin_install, WEXITSTATUS(status));
    } else if (WIFSIGNALED(status)) {
        printf("l8boot: %s terminated by signal %d (non-fatal)\n", paths->irisin_install, WTERMSIG(status));
    } else {
        printf("l8boot: %s ended with unexpected status 0x%x (non-fatal)\n", paths->irisin_install, status);
    }
}

static int has_plist_suffix(const char *name) {
    size_t len = strlen(name);
    return len > 6 && strcmp(name + len - 6, ".plist") == 0;
}

/* Fail-soft bootstrap for jbroot LaunchDaemons (e.g. wiki.qaq.ighostvtd.plist)
 * via <jbroot>/usr/bin/launchctl bootstrap system <plist>. Never aborts
 * Dropbear, SpringBoard, or the rest of l8boot. */
static void bootstrap_jbroot_launchdaemons(const struct l8boot_paths *paths) {
    if (!paths || paths->launchctl_path[0] == '\0' || paths->launchdaemons_dir[0] == '\0') {
        return;
    }
    int missing = 0;
    if (!irisin_file_present_and_trusted(paths->launchctl_path, 1, &missing)) {
        return;
    }
    struct stat dir_st;
    if (lstat(paths->launchdaemons_dir, &dir_st) != 0) {
        if (errno != ENOENT && errno != ENOTDIR) {
            printf("l8boot: cannot stat %s: %s\n", paths->launchdaemons_dir, strerror(errno));
        }
        return;
    }
    if (!S_ISDIR(dir_st.st_mode) || dir_st.st_uid != L8BOOT_OWNER_UID ||
        (dir_st.st_mode & (S_IWGRP | S_IWOTH))) {
        printf("l8boot: untrusted %s; skipping jbroot LaunchDaemons bootstrap\n", paths->launchdaemons_dir);
        return;
    }

    DIR *dir = opendir(paths->launchdaemons_dir);
    if (!dir) {
        printf("l8boot: opendir(%s) failed: %s\n", paths->launchdaemons_dir, strerror(errno));
        return;
    }

    int env_alloc = 0;
    char **spawn_env = build_irisin_env(&env_alloc);
    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        if (!has_plist_suffix(ent->d_name)) continue;
        /* wiki.qaq.irisind.plist is handled by bootstrap_irisin_daemon(). */
        if (strcmp(ent->d_name, "wiki.qaq.irisind.plist") == 0) continue;

        char plist_path[L8_JBROOT_SCRATCH_MAX];
        if (l8_jbroot_join(plist_path, sizeof(plist_path), paths->launchdaemons_dir, ent->d_name) != 0) {
            printf("l8boot: LaunchDaemon path too long for %s\n", ent->d_name);
            continue;
        }
        struct stat st;
        if (lstat(plist_path, &st) != 0 || !S_ISREG(st.st_mode) ||
            st.st_uid != L8BOOT_OWNER_UID || (st.st_mode & (S_IWGRP | S_IWOTH))) {
            printf("l8boot: untrusted %s; skipping LaunchDaemon bootstrap\n", plist_path);
            continue;
        }

        char arg0[L8_JBROOT_SCRATCH_MAX];
        if (l8_jbroot_copy_out(arg0, sizeof(arg0), paths->launchctl_path, strlen(paths->launchctl_path)) != 0) {
            continue;
        }
        char arg_bootstrap[] = "bootstrap";
        char arg_system[] = "system";
        char *const argv[] = { arg0, arg_bootstrap, arg_system, plist_path, NULL };
        pid_t pid = 0;
        int spawn_err = posix_spawn(&pid, paths->launchctl_path, NULL, NULL, argv, spawn_env);
        if (spawn_err != 0) {
            printf("l8boot: posix_spawn(%s bootstrap system %s) failed: %s\n",
                   paths->launchctl_path, plist_path, strerror(spawn_err));
            continue;
        }
        int status = 0;
        pid_t w;
        do {
            w = waitpid(pid, &status, 0);
        } while (w < 0 && errno == EINTR);
        if (w < 0) {
            printf("l8boot: waitpid(%s, pid %d) failed: %s\n", plist_path, (int)pid, strerror(errno));
        } else if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
            printf("l8boot: bootstrapped LaunchDaemon %s\n", ent->d_name);
        } else if (WIFEXITED(status)) {
            printf("l8boot: launchctl bootstrap %s exited with status %d (non-fatal)\n",
                   ent->d_name, WEXITSTATUS(status));
        } else if (WIFSIGNALED(status)) {
            printf("l8boot: launchctl bootstrap %s terminated by signal %d (non-fatal)\n",
                   ent->d_name, WTERMSIG(status));
        }
    }
    if (env_alloc) {
        free(spawn_env);
    }
    closedir(dir);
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
        { paths->cfprefsd_hook_marker,  "cfprefsd" },
        { paths->files_marker,          "fileproviderd" },
        { paths->files_marker,          "bird" },
    };
#if L8BOOT_RESPRING
    const char *armed[sizeof(targets) / sizeof(targets[0])];
    size_t armed_count = 0;
    for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); i++) {
        if (!targets[i].marker || targets[i].marker[0] == '\0' || !trusted_marker(targets[i].marker)) continue;
        armed[armed_count++] = targets[i].daemon;
    }
    if (armed_count == 0) return;

    int mib[3] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL};
    size_t size = 0;
    if (sysctl(mib, 3, NULL, &size, NULL, 0) != 0 || size == 0) return;
    size += size / 4;
    struct kinfo_proc *procs = malloc(size);
    if (!procs) return;
    if (sysctl(mib, 3, procs, &size, NULL, 0) == 0) {
        size_t proc_count = size / sizeof *procs;
        for (size_t i = 0; i < proc_count; i++) {
            for (size_t t = 0; t < armed_count; t++) {
                if (!proc_matches_name(&procs[i], armed[t])) continue;
                pid_t pid = procs[i].kp_proc.p_pid;
                if (kill(pid, SIGKILL) == 0) {
                    printf("l8boot: restarted %s (pid %d) so its tweaks load\n", armed[t], (int)pid);
                } else {
                    printf("l8boot: could not restart %s (pid %d): %s\n", armed[t], (int)pid, strerror(errno));
                }
                break;
            }
        }
    }
    free(procs);
#else
    for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); i++) {
        if (!targets[i].marker || targets[i].marker[0] == '\0' || !trusted_marker(targets[i].marker)) continue;
        printf("l8boot: marker armed, would restart %s\n", targets[i].daemon);
    }
#endif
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

/* Fail-soft execution of <jbroot>/usr/libexec/liter8/{roothide-fixlinks,tweaksign}
 * post-mount so packages installed by frontends that bypass dpkg.cfg.d (e.g.,
 * Irisin / irisin-install) regain .jbroot relative symlinks, normalized links,
 * and flags=0x2 ad-hoc signatures before daemons and SpringBoard start. */
static void run_trusted_hook_script(const char *path, const char *label) {
    if (!path || path[0] == '\0') {
        return;
    }
    int missing = 0;
    if (!file_present_and_trusted(path, 1, label, &missing)) {
        return;
    }
    /* Require the immediate parent directory to be a root-owned, non-symlink,
     * non-group/other-writable directory (mirrors bootstrap_jbroot_launchdaemons). */
    const char *slash = strrchr(path, '/');
    if (slash && slash > path) {
        char parent[L8_JBROOT_SCRATCH_MAX];
        size_t plen = (size_t)(slash - path);
        if (plen >= sizeof(parent)) {
            printf("l8boot: %s parent path too long; skipping\n", label);
            return;
        }
        memcpy(parent, path, plen);
        parent[plen] = '\0';
        struct stat pst;
        if (lstat(parent, &pst) != 0 || !S_ISDIR(pst.st_mode) ||
            pst.st_uid != L8BOOT_OWNER_UID || (pst.st_mode & (S_IWGRP | S_IWOTH))) {
            printf("l8boot: untrusted %s; skipping %s\n", parent, label);
            return;
        }
    }

    char arg0[L8_JBROOT_SCRATCH_MAX];
    if (l8_jbroot_copy_out(arg0, sizeof(arg0), path, strlen(path)) != 0) {
        printf("l8boot: %s path too long\n", label);
        return;
    }
    char *const argv[] = { arg0, NULL };
    int env_alloc = 0;
    char **spawn_env = build_irisin_env(&env_alloc);
    pid_t pid = 0;
    int spawn_err = posix_spawn(&pid, path, NULL, NULL, argv, spawn_env);
    if (env_alloc) {
        free(spawn_env);
    }
    if (spawn_err != 0) {
        printf("l8boot: posix_spawn(%s) failed: %s\n", path, strerror(spawn_err));
        return;
    }
    int status = 0;
    pid_t w;
    do {
        w = waitpid(pid, &status, 0);
    } while (w < 0 && errno == EINTR);
    if (w < 0) {
        printf("l8boot: waitpid(%s, pid %d) failed: %s\n", label, (int)pid, strerror(errno));
    } else if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        printf("l8boot: ran %s\n", label);
    } else if (WIFEXITED(status)) {
        printf("l8boot: %s exited with status %d (non-fatal)\n", label, WEXITSTATUS(status));
    } else if (WIFSIGNALED(status)) {
        printf("l8boot: %s terminated by signal %d (non-fatal)\n", label, WTERMSIG(status));
    } else {
        printf("l8boot: %s ended with unexpected status 0x%x (non-fatal)\n", label, status);
    }
}

static void run_post_install_hooks(const struct l8boot_paths *paths) {
    if (!paths) {
        return;
    }
    if (paths->is_roothide) {
        run_trusted_hook_script(paths->roothide_fixlinks, "roothide-fixlinks");
    }
    run_trusted_hook_script(paths->tweaksign, "tweaksign");
}

static int auto_enable(void) {
    struct l8boot_paths paths;
    int err = 0;
    if (!resolve_paths(&paths, &err)) {
        if (err == ENOENT) {
            printf("l8boot: no jailbreak root found; nothing enabled\n");
            return 0;
        }
        return 1;
    }
    run_post_install_hooks(&paths);
    bootstrap_irisin_daemon(&paths);
    bootstrap_jbroot_launchdaemons(&paths);
    pid_t sb = wait_for_settled_springboard();
    if (!sb) {
        printf("l8boot: SpringBoard did not settle within %d s; nothing enabled\n", SB_WAIT_LIMIT_SECONDS);
        return 0;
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
    // iconservicesagent may have launched during the pre-enable settle window;
    // restart it alongside SpringBoard so systemhook.dylib loads.
#if L8BOOT_RESPRING
    restart_daemon_by_name("iconservicesagent");
#else
    printf("l8boot: session enabled, would restart iconservicesagent\n");
#endif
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

static int l8boot_main(int argc, char **argv) {
    // "links" is the host test's entry point: no fork, no waiting.
    int links_only = argc == 2 && strcmp(argv[1], "links") == 0;
    int wait_only = argc == 2 && strcmp(argv[1], "auto") == 0;
    int suid_only = argc == 2 && strcmp(argv[1], "suid") == 0;
    if (argc > 2 || (argc == 2 && !links_only && !wait_only && !suid_only)) {
        fputs("usage: l8boot [links|auto|suid]\n", stderr);
        return 2;
    }
    if (suid_only) {
        return ensure_var_suid() == 0 ? 0 : 1;
    }
    if (wait_only) {
        (void)ensure_var_suid();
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
        return 1;
    }

    (void)ensure_var_suid();
    fflush(stdout);
    pid_t child = fork();
    if (child < 0) {
        printf("l8boot: fork failed: %s\n", strerror(errno));
        return 1;
    }
    if (child > 0) return linked ? 0 : 1;
    setsid();
    auto_enable();
    return 0;
}

#ifndef L8BOOT_NO_MAIN
int main(int argc, char **argv) {
    return l8boot_main(argc, argv);
}
#endif
