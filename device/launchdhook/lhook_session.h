#ifndef LITER8_LHOOK_SESSION_H
#define LITER8_LHOOK_SESSION_H
#include <sys/sysctl.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>

#ifndef LHOOK_ENABLE_PATH
#define LHOOK_ENABLE_PATH "/var/jb/.lhook_enabled"
#endif

/* A persistent empty flag is unsafe at early boot. Bind permission to the
 * kernel's boot-session UUID, not wall time, PID reuse or a persisted boolean.
 * Unsupported sysctl, unreadable, malformed and previous-boot flags fail closed.
 * No Foundation, heap allocation or stateful lock in launchd's spawn path. */
static int lhook_boot_id(char out[64]) {
    size_t size = 64;
    if (sysctlbyname("kern.bootsessionuuid", out, &size, NULL, 0) ||
        size == 0 || size > 64) return 0;
    out[63] = '\0';
    return strlen(out) == 36;
}

static int lhook_session_enabled(void) {
    char current[64] = {0}, stored[64] = {0};
    if (!lhook_boot_id(current)) return 0;
    int fd = open(LHOOK_ENABLE_PATH, O_RDONLY | O_NONBLOCK);
    if (fd < 0) return 0;
    ssize_t n = read(fd, stored, sizeof(stored));
    close(fd);
    if (n != 36 && !(n == 37 && stored[36] == '\n')) return 0;
    stored[36] = '\0';
    return !strcmp(current, stored);
}

/* Publish boot (the 36-byte UUID from lhook_boot_id) as the session flag. The
 * rename makes it atomic, so a spawn never reads a partial flag. Returns 1 when
 * published, -1 with errno set when no temporary file could be created, and 0
 * for any later failure, after removing the temporary file. Only the tools call
 * this; inline keeps it out of the PID 1 hook that shares this header. */
static inline int lhook_publish_session(const char boot[64]) {
    char temporary[] = LHOOK_ENABLE_PATH ".XXXXXX";
    int fd = mkstemp(temporary);
    if (fd < 0) return -1;
    int ok = fchmod(fd, 0644) == 0 && write(fd, boot, 36) == 36 && fsync(fd) == 0;
    if (close(fd) != 0) ok = 0;
    if (ok && rename(temporary, LHOOK_ENABLE_PATH) == 0) return 1;
    unlink(temporary);
    return 0;
}
#endif
