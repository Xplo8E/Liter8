/*
 * l8roothide - System-volume RootHide status, varClean, and .jbroot-<16HEX>
 * re-randomization helper (/usr/local/bin/l8roothide).
 *
 * Lives on the System volume intentionally so `l8roothide rerandomize` can
 * atomically rename both the primary Bundle/Application/.jbroot-* directory
 * and secondary AppGroup/.jbroot-* directory without renaming its own running
 * executable image.
 *
 * Pure C99/POSIX, zero Foundation, zero jbserver.
 */
#include "../common/l8_jbroot.h"
#include "../launchdhook/lhook_session.h"
#include "../launchdhook/lhook_blacklist.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

#ifndef L8_RH_VAR_ROOT
#define L8_RH_VAR_ROOT "/private/var"
#endif

#ifndef L8_RH_TMP_DIR
#define L8_RH_TMP_DIR "/private/var/tmp"
#endif

#ifndef L8_RH_IOS_APPS_PREFIX
#define L8_RH_IOS_APPS_PREFIX "/private/var/containers/Bundle/Application"
#endif

#ifndef L8_RH_IOS_APPGROUP_PREFIX
#define L8_RH_IOS_APPGROUP_PREFIX "/private/var/mobile/Containers/Shared/AppGroup"
#endif

#ifndef L8_RH_L8REBOOT_PATH
#define L8_RH_L8REBOOT_PATH "/usr/local/bin/l8reboot"
#endif

#ifndef L8_RH_SH_PATH
#define L8_RH_SH_PATH "/bin/sh"
#endif

#ifndef L8_RH_LOCK_RETRIES
#define L8_RH_LOCK_RETRIES 10
#endif

#ifndef L8_RH_LOCK_WAIT_US
#define L8_RH_LOCK_WAIT_US 500000u
#endif

static int usage(void) {
    fputs("usage: l8roothide status\n"
          "       l8roothide varclean [--check]\n"
          "       l8roothide fixlinks-sync [--force]\n"
          "       l8roothide rerandomize [--check] [--name .jbroot-<16HEX>] [--reboot]\n",
          stderr);
    return 2;
}

static int path_exists_lstat(const char *path) {
    struct stat st;
    return lstat(path, &st) == 0;
}

static int trusted_marker_at(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode)) return 0;
#ifndef L8_JBROOT_SKIP_UID_CHECK
    if (st.st_uid != 0) return 0;
#endif
    return (st.st_mode & (S_IWGRP | S_IWOTH)) == 0;
}

/* ================================================================ status */

static int cmd_status(void) {
    char jbroot[L8_JBROOT_SCRATCH_MAX];
    int is_rh = 0;
    if (l8_jbroot_discover(jbroot, sizeof(jbroot), &is_rh) != 0) {
        fprintf(stderr, "l8roothide: cannot discover jailbreak root: %s\n", strerror(errno));
        return 1;
    }

    printf("mode: %s\n", is_rh ? "roothide" : "rootless");
    printf("jbroot: %s\n", jbroot);

    if (is_rh) {
        char sec[L8_JBROOT_SCRATCH_MAX];
        if (l8_jbroot_discover_secondary(jbroot, sec, sizeof(sec)) == 0) {
            printf("appgroup: dual-container (%s)\n", sec);
        } else if (errno == ENOENT) {
            puts("appgroup: single-container");
        } else {
            printf("appgroup: conflict (%s)\n", strerror(errno));
        }
    }

    char enable_path[L8_JBROOT_SCRATCH_MAX];
    int sess_on = (l8_jbroot_join(enable_path, sizeof(enable_path), jbroot, ".lhook_enabled") == 0 &&
                   lhook_session_enabled_at(enable_path));
    printf("lhook_session: %s\n", sess_on ? "enabled" : "disabled");

    char hooks_marker[L8_JBROOT_SCRATCH_MAX];
    int hooks_on = (l8_jbroot_join(hooks_marker, sizeof(hooks_marker),
                                   jbroot, ".liter8-roothide-hooks") == 0 &&
                    trusted_marker_at(hooks_marker));
    printf("roothide_hooks: %s\n", hooks_on ? "armed" : "off");

    char cfprefs_marker[L8_JBROOT_SCRATCH_MAX];
    int cfprefs_on = (l8_jbroot_join(cfprefs_marker, sizeof(cfprefs_marker),
                                     jbroot, ".liter8-cfprefsd-hook") == 0 &&
                      trusted_marker_at(cfprefs_marker));
    printf("cfprefsd_hook: %s\n", cfprefs_on ? "armed" : "off");

    struct lhook_bl_summary sum;
    if (lhook_get_blacklist_summary(jbroot, &sum) == 0) {
        const char *bl_mode = sum.blacklist_disabled
            ? "off"
            : (sum.whitelist_mode ? "whitelist" : "blacklist");
        printf("blacklist_mode: %s\n", bl_mode);
        printf("blacklist_entries: file=%d plist=%s plist_blocked=%d plist_allowed=%d\n",
               sum.text_count, sum.plist_present ? "present" : "absent",
               sum.plist_blacklisted_count, sum.plist_allowed_count);
    }

    int leaks = 0;
    if (is_rh) {
        if (path_exists_lstat(L8_JBROOT_VAR_JB_PATH)) {
            printf("leak: %s\n", L8_JBROOT_VAR_JB_PATH);
            leaks++;
        }
        char tmp_bin[PATH_MAX];
        char tmp_usr_bin[PATH_MAX];
        if (l8_jbroot_join(tmp_bin, sizeof(tmp_bin), L8_RH_TMP_DIR, "bin") == 0 &&
            path_exists_lstat(tmp_bin)) {
            printf("leak: %s\n", tmp_bin);
            leaks++;
        }
        if (l8_jbroot_join(tmp_usr_bin, sizeof(tmp_usr_bin), L8_RH_TMP_DIR, "usr/bin") == 0 &&
            path_exists_lstat(tmp_usr_bin)) {
            printf("leak: %s\n", tmp_usr_bin);
            leaks++;
        }
    }
    printf("leaks: %d\n", leaks);
    return 0;
}

/* =============================================================== varclean */

/* Protected Liter8 + Apple system paths that varClean must NEVER remove. */
static int is_protected_entry(const char *rel_dir, const char *name) {
    if (!name || name[0] == '\0' || strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        return 1;
    }
    if (strncmp(name, ".jbroot-", 8u) == 0) {
        return 1;
    }
    if (strcmp(rel_dir, "") == 0) {
        /* Root of /var: protect dropbear + stock dirs unconditionally. */
        if (strcmp(name, "dropbear") == 0) return 1;
    }
    if (strcmp(rel_dir, "mobile") == 0) {
        if (strcmp(name, "jbboot.log") == 0 || strncmp(name, ".liter8-", 8u) == 0) return 1;
    }
    if (strcmp(rel_dir, "mobile/Library/Preferences") == 0) {
        if (strncmp(name, "com.liter8.", 11u) == 0) return 1;
    }
    if (strcmp(rel_dir, "tmp") == 0) {
        if (strncmp(name, "sbext.", 6u) == 0 || strcmp(name, "lhook.log") == 0) return 1;
    }
    return 0;
}

/* Safe recursive removal without following symlinks outside target directory. */
static int remove_tree_nofollow(const char *path, int depth) {
    if (depth > 32) {
        errno = ELOOP;
        return -1;
    }
    struct stat st;
    if (lstat(path, &st) != 0) {
        return (errno == ENOENT) ? 0 : -1;
    }
    if (!S_ISDIR(st.st_mode)) {
        return unlink(path);
    }
    DIR *dir = opendir(path);
    if (!dir) {
        return -1;
    }
    int rc = 0;
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        char child[PATH_MAX];
        if (l8_jbroot_join(child, sizeof(child), path, ent->d_name) != 0) {
            rc = -1;
            continue;
        }
        if (remove_tree_nofollow(child, depth + 1) != 0) {
            rc = -1;
        }
    }
    closedir(dir);
    if (rc != 0) return -1;
    return rmdir(path);
}

struct varclean_rule {
    const char *rel_dir;
    const char *const *entries;
};

/* Explicit jailbreak-trace blacklist derived from upstream RootHideManagerApp
 * VarCleanRules.json. Never wildcard-deletes unknown user or Apple data. */
static const char *const kVC_Var[] = {
    "jb", "stash", "alternatives", "apt", "bin", "dpkg", "etc",
    "lib", "Lib", "libexec", "Library", "LIY", "Liy",
    "master.passwd", "profile", "sbin", "sh", "share", "ssh",
    "sudo_logsrvd.conf", "suid_profile", "usr",
    "zlogin", "zlogout", "zprofile", "zshenv", "zshrc",
    ".keep_symlinks", "QPEhelper", "testrebuild",
    NULL,
};
static const char *const kVC_Bundle[] = { "dylib", "xina", NULL };
static const char *const kVC_Root[] = { ".bash_history", ".config", ".local", NULL };
static const char *const kVC_RootCaches[] = { "shshd", NULL };
static const char *const kVC_RootHTTP[] = { "shshd", "FilzaHelper", NULL };
static const char *const kVC_RootPrefs[] = {
    "com.xina.jailbreak.plist", "com.xina.blacklist.plist", "ws.hbang.Terminal.plist", NULL,
};
static const char *const kVC_Mobile[] = {
    "log.txt", ".ekenablelogging", ".eksafemode", "Serotonin.jp2", "zp.unject.plist", NULL,
};
static const char *const kVC_MobileSnapshots[] = {
    "com.roothide.manager", "com.opa334.Dopamine.roothide", "com.opa334.Dopamine",
    "com.tigisoftware.Filza", "com.xina.jailbreak", "org.coolstar.SileoStore",
    "ru.domo.cocoatop64", "ws.hbang.Terminal", "xyz.willy.Zebra", "com.apple.Terminal",
    "com.opa334.TrollStoreLite", "wiki.qaq.iGhostVT", "wiki.qaq.irisin",
    NULL,
};
static const char *const kVC_MobileCaches[] = {
    "ImageTables", "SentryCrash", "io.sentry", "com.hackemist.SDImageCache",
    "com.opa334.Dopamine", "com.tigisoftware.Filza", "org.coolstar.SileoStore",
    "ws.hbang.Terminal", "xyz.willy.Zebra", "Cephei", "com.apple.Terminal",
    "GDFileManagerCache.sqlite", "GDFileManagerCache.sqlite-shm", "GDFileManagerCache.sqlite-wal",
    "com.opa334.TrollStoreLite", "wiki.qaq.iGhostVT", "wiki.qaq.irisin",
    NULL,
};
static const char *const kVC_MobileSavedState[] = {
    "com.opa334.Dopamine.savedState", "com.tigisoftware.Filza.savedState",
    "org.coolstar.SileoStore.savedState", "ws.hbang.Terminal.savedState",
    "xyz.willy.Zebra.savedState", "ru.domo.cocoatop64.savedState",
    "com.apple.Terminal.savedState",
    "com.opa334.TrollStoreLite.savedState", "wiki.qaq.iGhostVT.savedState",
    "wiki.qaq.irisin.savedState",
    NULL,
};
static const char *const kVC_MobilePrefs[] = {
    "com.opa334.TrollStoreLite.plist", "wiki.qaq.iGhostVT.plist",
    "wiki.qaq.irisin.plist",
    NULL,
};
static const char *const kVC_MobileDocuments[] = { "wiki.qaq.irisin", NULL };
static const char *const kVC_MobileWebKit[] = { "xyz.willy.Zebra", "wiki.qaq.irisin", NULL };
static const char *const kVC_MobileCookies[] = { "com.johncoates.Flex.binarycookies", NULL };
static const char *const kVC_MobileHTTP[] = {
    "com.opa334.Dopamine", "com.tigisoftware.Filza", "org.coolstar.SileoStore",
    "ws.hbang.Terminal", "xyz.willy.Zebra", "wiki.qaq.irisin", NULL,
};
static const char *const kVC_Tmp[] = {
    "cydia.log", "dpkg.log", "ellekit.log", "substrate.log", NULL,
};

static const struct varclean_rule kVarCleanRules[] = {
    { "",                                        kVC_Var },
    { "containers/Bundle",                       kVC_Bundle },
    { "root",                                    kVC_Root },
    { "root/Library/Caches",                     kVC_RootCaches },
    { "root/Library/HTTPStorages",               kVC_RootHTTP },
    { "root/Library/Preferences",                kVC_RootPrefs },
    { "mobile",                                  kVC_Mobile },
    { "mobile/Library/SplashBoard/Snapshots",    kVC_MobileSnapshots },
    { "mobile/Library/Caches",                   kVC_MobileCaches },
    { "mobile/Library/Saved Application State",  kVC_MobileSavedState },
    { "mobile/Library/Preferences",              kVC_MobilePrefs },
    { "mobile/Documents",                        kVC_MobileDocuments },
    { "mobile/Library/WebKit",                   kVC_MobileWebKit },
    { "mobile/Library/Cookies",                  kVC_MobileCookies },
    { "mobile/Library/HTTPStorages",             kVC_MobileHTTP },
    { "tmp",                                     kVC_Tmp },
};

static int cmd_varclean(int check_only) {
    /* Refuse varclean in rootless mode so /var/jb is never destroyed by mistake. */
    char jbroot[L8_JBROOT_SCRATCH_MAX];
    int is_rh = 0;
    if (l8_jbroot_discover(jbroot, sizeof(jbroot), &is_rh) != 0) {
        fprintf(stderr, "l8roothide varclean: cannot discover jailbreak root: %s\n", strerror(errno));
        return 1;
    }
    if (!is_rh) {
        fprintf(stderr, "l8roothide varclean: refusing to run in rootless mode (/var/jb active)\n");
        return 1;
    }

    int found = 0;
    int removed = 0;
    int failed = 0;

    for (size_t r = 0; r < sizeof(kVarCleanRules) / sizeof(kVarCleanRules[0]); r++) {
        char base_dir[PATH_MAX];
        if (kVarCleanRules[r].rel_dir[0] == '\0') {
            if (l8_jbroot_copy_out(base_dir, sizeof(base_dir), L8_RH_VAR_ROOT, strlen(L8_RH_VAR_ROOT)) != 0) {
                continue;
            }
        } else {
            if (l8_jbroot_join(base_dir, sizeof(base_dir), L8_RH_VAR_ROOT, kVarCleanRules[r].rel_dir) != 0) {
                continue;
            }
        }
        struct stat dir_st;
        if (lstat(base_dir, &dir_st) != 0 || !S_ISDIR(dir_st.st_mode)) {
            continue;
        }

        for (size_t i = 0; kVarCleanRules[r].entries[i] != NULL; i++) {
            const char *name = kVarCleanRules[r].entries[i];
            if (is_protected_entry(kVarCleanRules[r].rel_dir, name)) {
                continue;
            }
            char target[PATH_MAX];
            if (l8_jbroot_join(target, sizeof(target), base_dir, name) != 0) {
                continue;
            }
            struct stat st;
            if (lstat(target, &st) != 0) {
                continue;
            }
            found++;
            if (check_only) {
                printf("TRACE: %s\n", target);
            } else {
                if (remove_tree_nofollow(target, 0) == 0) {
                    printf("CLEANED: %s\n", target);
                    removed++;
                } else {
                    fprintf(stderr, "l8roothide varclean: failed to remove %s: %s\n",
                            target, strerror(errno));
                    failed++;
                }
            }
        }
    }

    if (check_only) {
        printf("varclean check: %d trace(s) found\n", found);
    } else {
        printf("varclean: %d found, %d cleaned, %d failed\n", found, removed, failed);
    }
    return failed ? 1 : 0;
}

/* ============================================================ rerandomize */

static void generate_new_jbroot_name(const char *avoid_name, char out[L8_JBROOT_NAME_LEN + 1]) {
    for (;;) {
        uint8_t b[8];
        arc4random_buf(b, sizeof(b));
        b[7] = (uint8_t)(b[0] ^ b[1] ^ b[2] ^ b[3] ^ b[4] ^ b[5] ^ b[6]);
        uint64_t val = 0;
        for (int i = 0; i < 8; i++) {
            val = (val << 8) | (uint64_t)b[i];
        }
        if (val == 0 || !l8_jbrand_is_valid(val)) {
            continue;
        }
        snprintf(out, L8_JBROOT_NAME_LEN + 1, ".jbroot-%016llX", (unsigned long long)val);
        if (!avoid_name || strcmp(out, avoid_name) != 0) {
            return;
        }
    }
}

static int atomic_replace_symlink(const char *link_path, const char *target) {
    char tmp[PATH_MAX];
    int n = snprintf(tmp, sizeof(tmp), "%s.l8new.%d", link_path, (int)getpid());
    if (n < 0 || (size_t)n >= sizeof(tmp)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    unlink(tmp);
    if (symlink(target, tmp) != 0) {
        return -1;
    }
    if (rename(tmp, link_path) != 0) {
        int saved = errno;
        unlink(tmp);
        errno = saved;
        return -1;
    }
    return 0;
}

/* Atomically replace every occurrence of old_substr with new_substr in a
 * bounded regular text file, preserving owner/mode. No-op if file absent.
 * Sets *out_changed to 1 if the file was rewritten, 0 otherwise. */
static int rewrite_text_file_substr_ex(const char *path, const char *old_sub,
                                       const char *new_sub, int *out_changed) {
    if (out_changed) *out_changed = 0;
    struct stat st;
    if (lstat(path, &st) != 0) {
        return (errno == ENOENT || errno == ENOTDIR) ? 0 : -1;
    }
    if (!S_ISREG(st.st_mode) || st.st_size < 0 || (uint64_t)st.st_size > 256u * 1024u) {
        return 0;
    }
    size_t len = 0;
    char *raw = lhook_read_bounded_regular(path, 256u * 1024u, 0, 0, &st, &len);
    if (!raw) return -1;

    size_t old_len = strlen(old_sub);
    size_t new_len = strlen(new_sub);
    if (old_len == 0 || strstr(raw, old_sub) == NULL) {
        free(raw);
        return 0;
    }

    size_t matches = 0;
    const char *p = raw;
    while ((p = strstr(p, old_sub)) != NULL) {
        matches++;
        p += old_len;
    }
    size_t out_cap = len + matches * (new_len > old_len ? (new_len - old_len) : 0u) + 1u;
    char *out = (char *)malloc(out_cap);
    if (!out) {
        free(raw);
        errno = ENOMEM;
        return -1;
    }
    size_t out_len = 0;
    const char *cur = raw;
    while ((p = strstr(cur, old_sub)) != NULL) {
        size_t chunk = (size_t)(p - cur);
        memcpy(out + out_len, cur, chunk);
        out_len += chunk;
        memcpy(out + out_len, new_sub, new_len);
        out_len += new_len;
        cur = p + old_len;
    }
    size_t tail = strlen(cur);
    memcpy(out + out_len, cur, tail);
    out_len += tail;
    out[out_len] = '\0';
    free(raw);

    char tmp[PATH_MAX];
    int n = snprintf(tmp, sizeof(tmp), "%s.l8rr.XXXXXX", path);
    if (n < 0 || (size_t)n >= sizeof(tmp)) {
        free(out);
        errno = ENAMETOOLONG;
        return -1;
    }
    int fd = mkstemp(tmp);
    if (fd < 0) {
        free(out);
        return -1;
    }
    int ok = 1;
    if (fchmod(fd, st.st_mode & 07777) != 0) ok = 0;
    (void)fchown(fd, st.st_uid, st.st_gid);
    size_t off = 0;
    while (ok && off < out_len) {
        ssize_t w = write(fd, out + off, out_len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            ok = 0;
        } else if (w == 0) {
            ok = 0;
        } else {
            off += (size_t)w;
        }
    }
    if (ok && fsync(fd) != 0) ok = 0;
    if (close(fd) != 0) ok = 0;
    free(out);
    if (!ok || rename(tmp, path) != 0) {
        int saved = errno;
        unlink(tmp);
        errno = saved;
        return -1;
    }
    if (out_changed) *out_changed = 1;
    return 0;
}

static int rewrite_text_file_substr(const char *path, const char *old_sub, const char *new_sub) {
    return rewrite_text_file_substr_ex(path, old_sub, new_sub, NULL);
}

#ifndef L8_RH_SKIP_SUBPROCESSES
static int run_tool_sync(const char *exec_path, char *const argv[]) {
    if (access(exec_path, X_OK) != 0) {
        return 0;
    }
    pid_t pid = 0;
    int rc = posix_spawn(&pid, exec_path, NULL, NULL, argv, environ);
    if (rc != 0) {
        return -1;
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static int trusted_regular_file(const char *path, int require_exec, const char *ctx) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        if (errno != ENOENT && errno != ENOTDIR) {
            fprintf(stderr, "l8roothide %s: warning: cannot stat %s: %s\n",
                    ctx, path, strerror(errno));
        }
        return 0;
    }
    if (!S_ISREG(st.st_mode) || (st.st_mode & (S_IWGRP | S_IWOTH)) ||
        (require_exec && !(st.st_mode & S_IXUSR))) {
        fprintf(stderr, "l8roothide %s: warning: untrusted %s\n", ctx, path);
        return 0;
    }
#ifndef L8_JBROOT_SKIP_UID_CHECK
    if (st.st_uid != 0) {
        fprintf(stderr, "l8roothide %s: warning: untrusted owner on %s\n", ctx, path);
        return 0;
    }
#endif
    return 1;
}

static int irisin_file_present_and_trusted(const char *path, int require_exec) {
    int ok = trusted_regular_file(path, require_exec, "rerandomize");
    if (!ok && lstat(path, &(struct stat){0}) == 0) {
        fprintf(stderr, "l8roothide rerandomize: warning: skipping irisind re-bootstrap\n");
    }
    return ok;
}

static int run_tool_env_sync(const char *exec_path, char *const argv[], char *const envp[]) {
    if (access(exec_path, X_OK) != 0) {
        return -1;
    }
    pid_t pid = 0;
    int rc = posix_spawn(&pid, exec_path, NULL, NULL, argv, envp);
    if (rc != 0) {
        errno = rc;
        return -1;
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static int format_status_stamp(const struct stat *st, char *buf, size_t cap) {
    int n = snprintf(buf, cap, "%llu %llu %lld %lld %ld\n",
                     (unsigned long long)st->st_dev,
                     (unsigned long long)st->st_ino,
                     (long long)st->st_size,
                     (long long)st->st_mtimespec.tv_sec,
                     (long)st->st_mtimespec.tv_nsec);
    return (n > 0 && (size_t)n < cap) ? n : -1;
}

static int stamp_matches(const char *stamp_path, const char *expected, size_t expected_len) {
    struct stat st;
    if (lstat(stamp_path, &st) != 0 || !S_ISREG(st.st_mode)) {
        return 0;
    }
#ifndef L8_JBROOT_SKIP_UID_CHECK
    if (st.st_uid != 0) {
        return 0;
    }
#endif
    if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0 ||
        st.st_size < 0 || (size_t)st.st_size != expected_len) {
        return 0;
    }
    int fd = open(stamp_path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) {
        return 0;
    }
    char buf[256];
    if (expected_len > sizeof(buf)) {
        close(fd);
        return 0;
    }
    size_t got = 0;
    while (got < expected_len) {
        ssize_t r = read(fd, buf + got, expected_len - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return 0;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    return got == expected_len && memcmp(buf, expected, expected_len) == 0;
}

static int write_stamp_atomic(const char *stamp_path, const char *data, size_t len) {
    struct stat st;
    if (lstat(stamp_path, &st) == 0 && !S_ISREG(st.st_mode)) {
        errno = EINVAL;
        return -1;
    }
    char tmp[PATH_MAX];
    int n = snprintf(tmp, sizeof(tmp), "%s.l8st.XXXXXX", stamp_path);
    if (n < 0 || (size_t)n >= sizeof(tmp)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    int fd = mkstemp(tmp);
    if (fd < 0) {
        return -1;
    }
    int saved_errno = 0;
    int ok = (fchmod(fd, 0644) == 0);
    if (!ok) saved_errno = errno;
    if (ok && geteuid() == 0 && fchown(fd, 0, 0) != 0) {
        saved_errno = errno;
        ok = 0;
    }
    size_t off = 0;
    while (ok && off < len) {
        ssize_t w = write(fd, data + off, len - off);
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
    if (close(fd) != 0 && ok) {
        saved_errno = errno;
        ok = 0;
    }
    if (!ok || rename(tmp, stamp_path) != 0) {
        if (saved_errno == 0) saved_errno = errno;
        unlink(tmp);
        errno = saved_errno;
        return -1;
    }
    return 0;
}

static int acquire_dpkg_shared_lock(const char *lock_path, int *out_fd) {
    *out_fd = -1;
    struct stat st;
    if (lstat(lock_path, &st) != 0) {
        if (errno == ENOENT || errno == ENOTDIR) {
            return 0;
        }
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        errno = EINVAL;
        return -1;
    }
    int fd = open(lock_path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) {
        return (errno == ENOENT) ? 0 : -1;
    }
    for (int attempt = 0; attempt <= L8_RH_LOCK_RETRIES; attempt++) {
        if (flock(fd, LOCK_SH | LOCK_NB) == 0) {
            *out_fd = fd;
            return 0;
        }
        if (errno != EWOULDBLOCK && errno != EAGAIN) {
            int saved = errno;
            close(fd);
            errno = saved;
            return -1;
        }
        if (attempt < L8_RH_LOCK_RETRIES) {
            usleep(L8_RH_LOCK_WAIT_US);
        }
    }
    close(fd);
    return 1; /* busy */
}

static int cmd_fixlinks_sync(int force) {
    char jbroot[L8_JBROOT_SCRATCH_MAX];
    int is_rh = 0;
    if (l8_jbroot_discover(jbroot, sizeof(jbroot), &is_rh) != 0) {
        if (errno == ENOENT) {
            return 0;
        }
        fprintf(stderr, "l8roothide fixlinks-sync: cannot discover jailbreak root: %s\n",
                strerror(errno));
        return 1;
    }
    if (!is_rh) {
        /* Rootless mode uses /var/jb directly; no .jbroot synthesis needed. */
        return 0;
    }

    char status_path[PATH_MAX];
    char lock_path[PATH_MAX];
    char stamp_path[PATH_MAX];
    char fixlinks_path[PATH_MAX];
    char tweaksign_path[PATH_MAX];
    if (l8_jbroot_join(status_path, sizeof(status_path), jbroot, "var/lib/dpkg/status") != 0 ||
        l8_jbroot_join(lock_path, sizeof(lock_path), jbroot, "var/lib/dpkg/lock") != 0 ||
        l8_jbroot_join(stamp_path, sizeof(stamp_path), jbroot, "var/lib/liter8-fixlinks.stamp") != 0 ||
        l8_jbroot_join(fixlinks_path, sizeof(fixlinks_path), jbroot, "usr/libexec/liter8/roothide-fixlinks") != 0 ||
        l8_jbroot_join(tweaksign_path, sizeof(tweaksign_path), jbroot, "usr/libexec/liter8/tweaksign") != 0) {
        fprintf(stderr, "l8roothide fixlinks-sync: path too long\n");
        return 1;
    }

    struct stat status_st;
    if (lstat(status_path, &status_st) != 0) {
        if (errno == ENOENT || errno == ENOTDIR) {
            return 0;
        }
        fprintf(stderr, "l8roothide fixlinks-sync: cannot stat %s: %s\n",
                status_path, strerror(errno));
        return 1;
    }
    if (!S_ISREG(status_st.st_mode)) {
        fprintf(stderr, "l8roothide fixlinks-sync: unsafe non-regular %s\n", status_path);
        return 1;
    }

    char stamp_buf[256];
    int stamp_len = format_status_stamp(&status_st, stamp_buf, sizeof(stamp_buf));
    if (stamp_len < 0) {
        return 1;
    }
    if (!force && stamp_matches(stamp_path, stamp_buf, (size_t)stamp_len)) {
        return 0;
    }

    int lock_fd = -1;
    int lock_rc = acquire_dpkg_shared_lock(lock_path, &lock_fd);
    if (lock_rc < 0) {
        fprintf(stderr, "l8roothide fixlinks-sync: failed to inspect %s: %s\n",
                lock_path, strerror(errno));
        return 1;
    }
    if (lock_rc > 0) {
        fprintf(stderr, "l8roothide fixlinks-sync: dpkg lock busy; deferring\n");
        return 0;
    }

    /* Re-stat after acquiring the shared lock so the stamp reflects settled state. */
    if (lstat(status_path, &status_st) != 0 || !S_ISREG(status_st.st_mode)) {
        if (lock_fd >= 0) close(lock_fd);
        return 0;
    }
    stamp_len = format_status_stamp(&status_st, stamp_buf, sizeof(stamp_buf));
    if (stamp_len < 0) {
        if (lock_fd >= 0) close(lock_fd);
        return 1;
    }
    if (!force && stamp_matches(stamp_path, stamp_buf, (size_t)stamp_len)) {
        if (lock_fd >= 0) close(lock_fd);
        return 0;
    }

    if (!trusted_regular_file(fixlinks_path, 1, "fixlinks-sync") ||
        !trusted_regular_file(tweaksign_path, 1, "fixlinks-sync")) {
        if (lock_fd >= 0) close(lock_fd);
        return 1;
    }

    char path_env[PATH_MAX + 128];
    int pn = snprintf(path_env, sizeof(path_env),
                      "PATH=/usr/bin:/bin:/usr/sbin:/sbin:%s/usr/bin:%s/bin:%s/usr/sbin:%s/sbin",
                      jbroot, jbroot, jbroot, jbroot);
    if (pn < 0 || (size_t)pn >= sizeof(path_env)) {
        if (lock_fd >= 0) close(lock_fd);
        return 1;
    }
    static char disable_entry[] = "DISABLE_TWEAKS=1";
    const char *tmpdir_val = getenv("TMPDIR");
    char tmpdir_env[PATH_MAX + 16];
    char *spawn_env[4];
    size_t env_idx = 0;
    spawn_env[env_idx++] = disable_entry;
    spawn_env[env_idx++] = path_env;
    if (tmpdir_val && tmpdir_val[0] != '\0') {
        int tn = snprintf(tmpdir_env, sizeof(tmpdir_env), "TMPDIR=%s", tmpdir_val);
        if (tn > 0 && (size_t)tn < sizeof(tmpdir_env)) {
            spawn_env[env_idx++] = tmpdir_env;
        }
    }
    spawn_env[env_idx] = NULL;

    char sh_arg0[] = L8_RH_SH_PATH;
    char *fix_argv[] = { sh_arg0, fixlinks_path, NULL };
    int rc_fix = run_tool_env_sync(L8_RH_SH_PATH, fix_argv, spawn_env);
    if (rc_fix != 0) {
        fprintf(stderr, "l8roothide fixlinks-sync: roothide-fixlinks failed\n");
        if (lock_fd >= 0) close(lock_fd);
        return 1;
    }

    char *ts_argv[] = { sh_arg0, tweaksign_path, NULL };
    int rc_ts = run_tool_env_sync(L8_RH_SH_PATH, ts_argv, spawn_env);
    if (rc_ts != 0) {
        fprintf(stderr, "l8roothide fixlinks-sync: tweaksign failed\n");
        if (lock_fd >= 0) close(lock_fd);
        return 1;
    }

    if (write_stamp_atomic(stamp_path, stamp_buf, (size_t)stamp_len) != 0) {
        fprintf(stderr, "l8roothide fixlinks-sync: failed to update %s: %s\n",
                stamp_path, strerror(errno));
        if (lock_fd >= 0) close(lock_fd);
        return 1;
    }

    if (lock_fd >= 0) close(lock_fd);
    printf("fixlinks-sync: OK\n");
    return 0;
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
    char **env = (char **)calloc(count + 2, sizeof(char *));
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

static int run_tool_with_stdin_sync(const char *exec_path, char *const argv[],
                                    const char *stdin_data, size_t stdin_len) {
    int pipefd[2] = { -1, -1 };
    if (pipe(pipefd) != 0) {
        return -1;
    }
    (void)fcntl(pipefd[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(pipefd[1], F_SETFD, FD_CLOEXEC);

    size_t off = 0;
    while (off < stdin_len) {
        ssize_t w = write(pipefd[1], stdin_data + off, stdin_len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(pipefd[1]);
            close(pipefd[0]);
            return -1;
        }
        off += (size_t)w;
    }
    close(pipefd[1]);

    posix_spawn_file_actions_t fa;
    if (posix_spawn_file_actions_init(&fa) != 0) {
        close(pipefd[0]);
        return -1;
    }
    if (pipefd[0] != STDIN_FILENO) {
        if (posix_spawn_file_actions_adddup2(&fa, pipefd[0], STDIN_FILENO) != 0 ||
            posix_spawn_file_actions_addclose(&fa, pipefd[0]) != 0) {
            posix_spawn_file_actions_destroy(&fa);
            close(pipefd[0]);
            return -1;
        }
    } else {
        (void)fcntl(pipefd[0], F_SETFD, 0);
    }

    int env_alloc = 0;
    char **spawn_env = build_irisin_env(&env_alloc);
    pid_t pid = 0;
    int rc = posix_spawn(&pid, exec_path, &fa, NULL, argv, spawn_env);
    posix_spawn_file_actions_destroy(&fa);
    if (pipefd[0] != STDIN_FILENO) {
        close(pipefd[0]);
    }
    if (env_alloc) {
        free(spawn_env);
    }
    if (rc != 0) {
        errno = rc;
        return -1;
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}
#endif

static int cmd_rerandomize(int check_only, const char *explicit_name, int do_reboot) {
    char old_primary[L8_JBROOT_SCRATCH_MAX];
    int is_rh = 0;
    if (l8_jbroot_discover(old_primary, sizeof(old_primary), &is_rh) != 0) {
        fprintf(stderr, "l8roothide rerandomize: cannot discover jailbreak root: %s\n", strerror(errno));
        return 1;
    }
    if (!is_rh) {
        fprintf(stderr, "l8roothide rerandomize: refusing in rootless mode (/var/jb active)\n");
        return 1;
    }

    char old_name[L8_JBROOT_NAME_LEN + 1];
    if (l8_jbroot_basename(old_primary, old_name, sizeof(old_name)) != 0) {
        fprintf(stderr, "l8roothide rerandomize: invalid jbroot basename\n");
        return 1;
    }

    char old_secondary[L8_JBROOT_SCRATCH_MAX];
    int has_secondary = 0;
    if (l8_jbroot_discover_secondary(old_primary, old_secondary, sizeof(old_secondary)) == 0) {
        has_secondary = 1;
    } else if (errno != ENOENT) {
        fprintf(stderr, "l8roothide rerandomize: secondary AppGroup conflict (%s); refusing\n",
                strerror(errno));
        return 1;
    }

    char new_name[L8_JBROOT_NAME_LEN + 1];
    if (explicit_name) {
        if (!l8_jbroot_is_valid_name(explicit_name, NULL)) {
            fprintf(stderr, "l8roothide rerandomize: invalid --name '%s'\n", explicit_name);
            return 2;
        }
        if (strcmp(explicit_name, old_name) == 0) {
            fprintf(stderr, "l8roothide rerandomize: --name matches current jbroot '%s'\n", old_name);
            return 2;
        }
        memcpy(new_name, explicit_name, L8_JBROOT_NAME_LEN + 1);
    } else {
        generate_new_jbroot_name(old_name, new_name);
    }

    char new_primary[L8_JBROOT_SCRATCH_MAX];
    char new_secondary[L8_JBROOT_SCRATCH_MAX];
    if (l8_jbroot_join(new_primary, sizeof(new_primary), L8_JBROOT_APPS_DIR, new_name) != 0) {
        fprintf(stderr, "l8roothide rerandomize: new primary path too long\n");
        return 1;
    }
    if (path_exists_lstat(new_primary)) {
        fprintf(stderr, "l8roothide rerandomize: target already exists: %s\n", new_primary);
        return 1;
    }
    if (has_secondary) {
        if (l8_jbroot_join(new_secondary, sizeof(new_secondary), L8_JBROOT_APPGROUP_DIR, new_name) != 0) {
            fprintf(stderr, "l8roothide rerandomize: new secondary path too long\n");
            return 1;
        }
        if (path_exists_lstat(new_secondary)) {
            fprintf(stderr, "l8roothide rerandomize: target secondary already exists: %s\n", new_secondary);
            return 1;
        }
    }

    if (check_only) {
        printf("rerandomize check: OK (current=%s, layout=%s)\n",
               old_name, has_secondary ? "dual-container" : "single-container");
        return 0;
    }

    /* Step 1: Rename primary container */
    if (rename(old_primary, new_primary) != 0) {
        fprintf(stderr, "l8roothide rerandomize: rename primary failed: %s\n", strerror(errno));
        return 1;
    }

    /* Step 2: Rename secondary container (rollback primary on failure) */
    if (has_secondary) {
        if (rename(old_secondary, new_secondary) != 0) {
            int saved = errno;
            (void)rename(new_primary, old_primary);
            fprintf(stderr, "l8roothide rerandomize: rename secondary failed (%s); rolled back primary\n",
                    strerror(saved));
            return 1;
        }

        /* Step 3: Update dual-container bridge symlinks */
        char prim_priv_var[PATH_MAX];
        char sec_jblink[PATH_MAX];
        char target_sec_var[PATH_MAX];
        char target_prim_ios[PATH_MAX];
        if (l8_jbroot_join(prim_priv_var, sizeof(prim_priv_var), new_primary, "private/var") == 0 &&
            l8_jbroot_join(sec_jblink, sizeof(sec_jblink), new_secondary, ".jbroot") == 0 &&
            snprintf(target_sec_var, sizeof(target_sec_var), "%s/%s/var",
                     L8_RH_IOS_APPGROUP_PREFIX, new_name) < (int)sizeof(target_sec_var) &&
            snprintf(target_prim_ios, sizeof(target_prim_ios), "%s/%s",
                     L8_RH_IOS_APPS_PREFIX, new_name) < (int)sizeof(target_prim_ios)) {
            if (atomic_replace_symlink(prim_priv_var, target_sec_var) != 0 ||
                atomic_replace_symlink(sec_jblink, target_prim_ios) != 0) {
                fprintf(stderr, "l8roothide rerandomize: failed updating dual-container symlinks: %s\n",
                        strerror(errno));
                return 1;
            }
        }
    }

    /* Step 4: Rewrite path references in dpkg post-invoke hooks, master.passwd, and LaunchDaemon plists */
    static const char *const kRewriteFiles[] = {
        "etc/dpkg/dpkg.cfg.d/liter8-roothide-fixlinks",
        "etc/dpkg/dpkg.cfg.d/liter8-tweaksign",
        "etc/master.passwd",
        "Library/LaunchDaemons/wiki.qaq.irisind.plist",
    };
    int master_passwd_changed = 0;
    for (size_t i = 0; i < sizeof(kRewriteFiles) / sizeof(kRewriteFiles[0]); i++) {
        char fpath[PATH_MAX];
        if (l8_jbroot_join(fpath, sizeof(fpath), new_primary, kRewriteFiles[i]) == 0) {
            int changed = 0;
            if (rewrite_text_file_substr_ex(fpath, old_name, new_name, &changed) != 0) {
                fprintf(stderr, "l8roothide rerandomize: warning: could not rewrite %s: %s\n",
                        fpath, strerror(errno));
            } else if (strcmp(kRewriteFiles[i], "etc/master.passwd") == 0 && changed) {
                master_passwd_changed = 1;
            }
        }
    }
    (void)master_passwd_changed;
    char ld_dir[PATH_MAX];
    if (l8_jbroot_join(ld_dir, sizeof(ld_dir), new_primary, "Library/LaunchDaemons") == 0) {
        DIR *dir = opendir(ld_dir);
        if (dir) {
            struct dirent *ent = NULL;
            while ((ent = readdir(dir)) != NULL) {
                size_t nlen = strlen(ent->d_name);
                if (ent->d_name[0] == '.' || nlen <= 6 || strcmp(ent->d_name + nlen - 6, ".plist") != 0) {
                    continue;
                }
                if (strcmp(ent->d_name, "wiki.qaq.irisind.plist") == 0) {
                    continue;
                }
                char fpath[PATH_MAX];
                if (l8_jbroot_join(fpath, sizeof(fpath), ld_dir, ent->d_name) == 0) {
                    struct stat st;
                    if (lstat(fpath, &st) == 0 && S_ISREG(st.st_mode)) {
                        if (rewrite_text_file_substr(fpath, old_name, new_name) != 0) {
                            fprintf(stderr, "l8roothide rerandomize: warning: could not rewrite %s: %s\n",
                                    fpath, strerror(errno));
                        }
                    }
                }
            }
            closedir(dir);
        }
    }

#ifndef L8_RH_SKIP_SUBPROCESSES
    /* Step 5: Rebuild passwd DBs if master.passwd changed, re-run roothide-fixlinks,
     * and re-register Data-volume RootHide apps. Always pass -d <etc_dir> so
     * pwd_mkdb updates new_primary/etc instead of rewriting /etc/master.passwd. */
    if (master_passwd_changed) {
        char pwd_mkdb[PATH_MAX];
        char etc_dir[PATH_MAX];
        char mp_path[PATH_MAX];
        if (l8_jbroot_join(pwd_mkdb, sizeof(pwd_mkdb), new_primary, "usr/sbin/pwd_mkdb") == 0 &&
            l8_jbroot_join(etc_dir, sizeof(etc_dir), new_primary, "etc") == 0 &&
            l8_jbroot_join(mp_path, sizeof(mp_path), new_primary, "etc/master.passwd") == 0 &&
            irisin_file_present_and_trusted(pwd_mkdb, 1)) {
            char *pw_argv[] = { pwd_mkdb, "-p", "-d", etc_dir, mp_path, NULL };
            if (run_tool_sync(pwd_mkdb, pw_argv) != 0) {
                fprintf(stderr, "l8roothide rerandomize: warning: pwd_mkdb failed for %s\n", mp_path);
            }
        }
    }

    char fixlinks[PATH_MAX];
    if (l8_jbroot_join(fixlinks, sizeof(fixlinks), new_primary,
                       "usr/libexec/liter8/roothide-fixlinks") == 0) {
        char *fix_argv[] = { fixlinks, NULL };
        (void)run_tool_sync(fixlinks, fix_argv);
    }

    char uicache[PATH_MAX];
    if (l8_jbroot_join(uicache, sizeof(uicache), new_primary, "usr/bin/uicache") == 0 &&
        access(uicache, X_OK) == 0) {
        static const char *const kApps[] = {
            "Applications/Sileo.app",
            "Applications/RootHide.app",
            "Applications/Patcher.app",
            "Applications/irisin.app",
            "Applications/TrollStoreLite.app",
            "Applications/iGhostVT.app",
        };
        for (size_t i = 0; i < sizeof(kApps) / sizeof(kApps[0]); i++) {
            char app_path[PATH_MAX];
            if (l8_jbroot_join(app_path, sizeof(app_path), new_primary, kApps[i]) == 0 &&
                path_exists_lstat(app_path)) {
                char *ui_argv[] = { uicache, "-p", app_path, NULL };
                (void)run_tool_sync(uicache, ui_argv);
            }
        }
    }

    char irisin_plist[PATH_MAX];
    char irisin_install[PATH_MAX];
    if (l8_jbroot_join(irisin_plist, sizeof(irisin_plist), new_primary,
                       "Library/LaunchDaemons/wiki.qaq.irisind.plist") == 0 &&
        l8_jbroot_join(irisin_install, sizeof(irisin_install), new_primary,
                       "usr/libexec/irisin-install") == 0 &&
        irisin_file_present_and_trusted(irisin_plist, 0) &&
        irisin_file_present_and_trusted(irisin_install, 1)) {
        static const char kIrisinBootstrap[] = "{\"bootstrapIrisinDaemon\":{}}\n";
        char *irisin_argv[] = { irisin_install, NULL };
        if (run_tool_with_stdin_sync(irisin_install, irisin_argv,
                                     kIrisinBootstrap, sizeof(kIrisinBootstrap) - 1) != 0) {
            fprintf(stderr, "l8roothide rerandomize: warning: irisin-install daemon re-bootstrap failed (non-fatal)\n");
        }
    }
#endif

    printf("rerandomized: %s -> %s\n", old_name, new_name);
    if (!do_reboot) {
        puts("next: run l8reboot (or liter8 fw userspace-reboot --jb-mode roothide) so PID 1 reloads the new jbroot");
        return 0;
    }

#ifndef L8_RH_SKIP_SUBPROCESSES
    fflush(stdout);
    char *rb_argv[] = { (char *)L8_RH_L8REBOOT_PATH, NULL };
    execv(L8_RH_L8REBOOT_PATH, rb_argv);
    fprintf(stderr, "l8roothide rerandomize: failed to exec %s: %s\n",
            L8_RH_L8REBOOT_PATH, strerror(errno));
    return 1;
#else
    puts("reboot requested (skipped in host test build)");
    return 0;
#endif
}

int main(int argc, char **argv) {
    if (argc < 2) return usage();

    if (strcmp(argv[1], "status") == 0) {
        if (argc != 2) return usage();
        return cmd_status();
    }
    if (strcmp(argv[1], "varclean") == 0) {
        int check_only = 0;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--check") == 0) check_only = 1;
            else return usage();
        }
        return cmd_varclean(check_only);
    }
    if (strcmp(argv[1], "fixlinks-sync") == 0) {
        int force = 0;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--force") == 0) force = 1;
            else return usage();
        }
#ifndef L8_RH_SKIP_SUBPROCESSES
        return cmd_fixlinks_sync(force);
#else
        (void)force;
        puts("fixlinks-sync: skipped in host test build");
        return 0;
#endif
    }
    if (strcmp(argv[1], "rerandomize") == 0) {
        int check_only = 0;
        int do_reboot = 0;
        const char *explicit_name = NULL;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--check") == 0) {
                check_only = 1;
            } else if (strcmp(argv[i], "--reboot") == 0) {
                do_reboot = 1;
            } else if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) {
                explicit_name = argv[++i];
            } else {
                return usage();
            }
        }
        if (check_only && do_reboot) {
            fprintf(stderr, "l8roothide rerandomize: --check cannot be combined with --reboot\n");
            return 2;
        }
        return cmd_rerandomize(check_only, explicit_name, do_reboot);
    }
    return usage();
}
