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
 * l8reboot unlinks LHOOK_ENABLE_PATH (/var/jb/.lhook_enabled) before calling
 * reboot3() so lhook does not inject into early launchd spawns during PID 1
 * re-exec. When /var/jb/.lhook_autoenable is configured, com.jbboot -> l8boot
 * safely re-enables injection after SpringBoard settles.
 */
#include "lhook_session.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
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

static int cmd_status(void) {
    int jailbroken = is_patched_kernel();
    int session_on = lhook_session_enabled();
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

    if (unlink(LHOOK_ENABLE_PATH) != 0 && errno != ENOENT) {
        fprintf(stderr, "l8reboot: failed to remove %s: %s\n",
                LHOOK_ENABLE_PATH, strerror(errno));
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
    int rc = reboot3(RB2_USERREBOOT);
    if (rc != 0) {
        int err = errno;
        fprintf(stderr, "l8reboot: reboot3 failed (rc=%d, errno=%d: %s)\n",
                rc, err, err != 0 ? strerror(err) : "unknown error");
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
