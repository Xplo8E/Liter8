/*
 * l8reboot - semi-tethered userspace reboot helper for Liter8.
 *
 * Installed on the System volume (/usr/local/bin/l8reboot) with the private
 * userspace-reboot entitlement so launchd accepts reboot3(RB2_USERREBOOT).
 * A userspace reboot re-execs PID 1 (/sbin/launchd) and restarts userspace
 * while keeping the patched kernel, permissive TXM, loaded trustcaches, and
 * kernel personas in memory. Never call reboot(2) or kill(1, SIGTERM), which
 * would drop the tethered jailbreak via a full hardware reboot or panic.
 *
 * Because kern.bootsessionuuid stays constant across a userspace reboot,
 * l8reboot unlinks <jbroot>/.lhook_enabled before calling reboot3() so lhook
 * does not inject into early launchd spawns during PID 1 re-exec. When
 * <jbroot>/.lhook_autoenable is configured, com.jbboot -> l8boot safely
 * re-enables injection after SpringBoard settles.
 */
#ifdef LHOOK_ENABLE_PATH
#define L8REBOOT_HAS_STATIC_ENABLE_PATH 1
#else
#define L8REBOOT_HAS_STATIC_ENABLE_PATH 0
#endif

#include "lhook_session.h"
#include "../common/l8_jbroot.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

/* Userspace reboot API exported by libSystem / libxpc (not in public headers). */
extern int reboot3(uint64_t flags, ...);
#define RB2_USERREBOOT 0x2000000000000000ULL

/* Compile-time overrides for unprivileged host unit testing. */
#ifndef L8REBOOT_REQUIRE_ROOT
#define L8REBOOT_REQUIRE_ROOT 1
#endif
#ifndef L8REBOOT_DRY_RUN
#define L8REBOOT_DRY_RUN 0
#endif

static const char *read_kernel_version(struct utsname *u) {
#ifdef L8REBOOT_UNAME_VERSION
    (void)u;
    return L8REBOOT_UNAME_VERSION;
#else
    if (uname(u) != 0) {
        return NULL;
    }
    u->version[sizeof(u->version) - 1] = '\0';
    return u->version;
#endif
}

/* KernelIdentityResolver rewrites "/RELEASE_ARM64_" to "/PATCHED_ARM64_" in
 * the running kernel's utsname.version string. */
static int is_patched_kernel(void) {
    struct utsname u;
    const char *version = read_kernel_version(&u);
    return version != NULL && strstr(version, "/PATCHED_ARM64_") != NULL;
}

static int resolve_enable_path(char *out_buf, size_t out_size, int *out_has_jbroot) {
#if L8REBOOT_HAS_STATIC_ENABLE_PATH
    *out_has_jbroot = 1;
    int n = snprintf(out_buf, out_size, "%s", LHOOK_ENABLE_PATH);
    if (n < 0 || (size_t)n >= out_size) {
        errno = ENAMETOOLONG;
        return -1;
    }
    return 0;
#else
    char jbroot[L8_JBROOT_SCRATCH_MAX];
    int is_roothide = 0;
    if (l8_jbroot_discover(jbroot, sizeof(jbroot), &is_roothide) != 0) {
        if (errno == ENOENT) {
            *out_has_jbroot = 0;
            out_buf[0] = '\0';
            return 0;
        }
        return -1;
    }
    *out_has_jbroot = 1;
    return l8_jbroot_join(out_buf, out_size, jbroot, ".lhook_enabled");
#endif
}

#if !L8REBOOT_DRY_RUN
#ifdef L8REBOOT_MOCK_REBOOT3_RC
#ifndef L8REBOOT_MOCK_REBOOT3_ERRNO
#define L8REBOOT_MOCK_REBOOT3_ERRNO EPERM
#endif
static int call_reboot3(uint64_t flags) {
    (void)flags;
    errno = L8REBOOT_MOCK_REBOOT3_ERRNO;
    return L8REBOOT_MOCK_REBOOT3_RC;
}
#else
static int call_reboot3(uint64_t flags) {
    return reboot3(flags);
}
#endif
#endif

#define L8REBOOT_SAVED_FLAG_MAX 256u

struct saved_enable_flag {
    int present;
    char data[L8REBOOT_SAVED_FLAG_MAX];
    size_t len;
    mode_t mode;
    uid_t uid;
    gid_t gid;
};

static int save_enable_flag(const char *path, struct saved_enable_flag *out) {
    memset(out, 0, sizeof(*out));
    struct stat st;
    if (lstat(path, &st) != 0) {
        if (errno == ENOENT) {
            return 0;
        }
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        /* Let unlink() fail closed for directories/non-regular entries without
         * attempting to read or restore them. */
        return 0;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > sizeof(out->data)) {
        errno = EFBIG;
        return -1;
    }
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) {
        return -1;
    }
    struct stat fst;
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) ||
        fst.st_dev != st.st_dev || fst.st_ino != st.st_ino ||
        fst.st_size < 0 || (uint64_t)fst.st_size > sizeof(out->data)) {
        int saved_errno = errno ? errno : EINVAL;
        close(fd);
        errno = saved_errno;
        return -1;
    }
    size_t total = 0;
    while (total < sizeof(out->data)) {
        ssize_t n = read(fd, out->data + total, sizeof(out->data) - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            int saved_errno = errno;
            close(fd);
            errno = saved_errno;
            return -1;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    /* Confirm we reached EOF rather than silently truncating a growing file. */
    char extra;
    ssize_t tail;
    do {
        tail = read(fd, &extra, 1);
    } while (tail < 0 && errno == EINTR);
    close(fd);
    if (tail != 0) {
        errno = (tail < 0) ? errno : EFBIG;
        return -1;
    }
    out->present = 1;
    out->len = total;
    out->mode = fst.st_mode & 07777;
    out->uid = fst.st_uid;
    out->gid = fst.st_gid;
    return 0;
}

#if !L8REBOOT_DRY_RUN
static int restore_enable_flag(const char *path, const struct saved_enable_flag *saved) {
    if (!saved->present) {
        return 0;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, saved->mode);
    if (fd < 0) {
        return -1;
    }
    int saved_errno = 0;
    int ok = 1;
    size_t off = 0;
    while (off < saved->len) {
        ssize_t w = write(fd, saved->data + off, saved->len - off);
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
    if (ok && fchmod(fd, saved->mode) != 0) {
        saved_errno = errno;
        ok = 0;
    }
    if (ok && geteuid() == 0) {
        if (fchown(fd, saved->uid, saved->gid) != 0) {
            saved_errno = errno;
            ok = 0;
        }
    }
    if (ok && fsync(fd) != 0) {
        saved_errno = errno;
        ok = 0;
    }
    if (close(fd) != 0 && ok) {
        saved_errno = errno;
        ok = 0;
    }
    if (!ok) {
        unlink(path);
        errno = saved_errno ? saved_errno : EIO;
        return -1;
    }
    return 0;
}
#endif

static int session_enabled_at(const char *enable_path) {
    return lhook_session_enabled_at(enable_path);
}

static int cmd_status(void) {
    int jailbroken = is_patched_kernel();
    char enable_path[L8_JBROOT_SCRATCH_MAX];
    int has_jbroot = 0;
    if (resolve_enable_path(enable_path, sizeof(enable_path), &has_jbroot) != 0) {
        int err = errno;
        fprintf(stderr, "l8reboot: cannot resolve jailbreak root: %s\n",
                strerror(err));
        printf("%s\neuid=%lu lhook_session=error\n",
               jailbroken ? "JAILBROKEN" : "NOT_JAILBROKEN",
               (unsigned long)geteuid());
        return 1;
    }
    int session_on = has_jbroot ? session_enabled_at(enable_path) : 0;
    printf("%s\neuid=%lu lhook_session=%s\n",
           jailbroken ? "JAILBROKEN" : "NOT_JAILBROKEN",
           (unsigned long)geteuid(),
           session_on ? "on" : "off");
    return jailbroken ? 0 : 1;
}

static int cmd_reboot(void) {
    if (L8REBOOT_REQUIRE_ROOT && geteuid() != 0) {
        fprintf(stderr, "l8reboot: root privileges required (euid=%lu)\n",
                (unsigned long)geteuid());
        return 1;
    }

    if (!is_patched_kernel()) {
        fputs("l8reboot: refusing userspace reboot: kernel is not Liter8-patched\n",
              stderr);
        return 1;
    }

    char enable_path[L8_JBROOT_SCRATCH_MAX];
    int has_jbroot = 0;
    if (resolve_enable_path(enable_path, sizeof(enable_path), &has_jbroot) != 0) {
        int err = errno;
        if (err == EEXIST) {
            fprintf(stderr,
                    "l8reboot: refusing userspace reboot: mixed or ambiguous jailbreak roots (%s)\n",
                    strerror(err));
        } else {
            fprintf(stderr,
                    "l8reboot: refusing userspace reboot: failed to discover jailbreak root: %s\n",
                    strerror(err));
        }
        return 1;
    }

    struct saved_enable_flag saved_flag;
    memset(&saved_flag, 0, sizeof(saved_flag));
    if (has_jbroot && save_enable_flag(enable_path, &saved_flag) != 0) {
        fprintf(stderr, "l8reboot: failed to snapshot %s: %s\n",
                enable_path, strerror(errno));
        return 1;
    }

    if (has_jbroot && unlink(enable_path) != 0 && errno != ENOENT) {
        fprintf(stderr, "l8reboot: failed to remove %s: %s\n",
                enable_path, strerror(errno));
        return 1;
    }

#if L8REBOOT_DRY_RUN
    printf("DRY_RUN: reboot3(0x%016llx)\n", (unsigned long long)RB2_USERREBOOT);
    fflush(stdout);
    return 0;
#else
    fflush(stdout);
    fflush(stderr);
    errno = 0;
    int rc = call_reboot3(RB2_USERREBOOT);
    if (rc != 0) {
        int err = errno;
        fprintf(stderr, "l8reboot: reboot3 failed (rc=%d, errno=%d: %s)\n",
                rc, err, err != 0 ? strerror(err) : "unknown error");
        if (has_jbroot && saved_flag.present &&
            restore_enable_flag(enable_path, &saved_flag) != 0) {
            fprintf(stderr, "l8reboot: failed to restore %s: %s\n",
                    enable_path, strerror(errno));
        }
        return 1;
    }
    return 0;
#endif
}

int main(int argc, char **argv) {
    if (argc == 1) {
        return cmd_reboot();
    }
    if (argc == 2 && strcmp(argv[1], "status") == 0) {
        return cmd_status();
    }
    fputs("usage: l8reboot [status]\n", stderr);
    return 2;
}
