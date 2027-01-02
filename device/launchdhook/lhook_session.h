#ifndef LITER8_LHOOK_SESSION_H
#define LITER8_LHOOK_SESSION_H
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>

#ifndef LHOOK_ENABLE_PATH
#define LHOOK_ENABLE_PATH "/var/jb/.lhook_enabled"
#endif

/* A persistent empty flag is unsafe at early boot. Bind permission to the
 * kernel's boot-session UUID, not wall time, PID reuse or a persisted boolean.
 * Unsupported sysctl, unreadable, malformed and previous-boot flags fail closed.
 * No Foundation, heap allocation or stateful lock in launchd's spawn path. */
static inline int lhook_boot_id(char out[64]) {
    if (!out) return 0;
    size_t size = 64;
    if (sysctlbyname("kern.bootsessionuuid", out, &size, NULL, 0) ||
        size == 0 || size > 64) return 0;
    out[63] = '\0';
    return strlen(out) == 36;
}

static inline int lhook_session_enabled_for_uuid_at(const char *enable_path,
                                                    const char *current) {
    if (!enable_path || !enable_path[0] || !current || strlen(current) != 36) return 0;
    char stored[64] = {0};
    int fd = open(enable_path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return 0;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
#if !defined(L8_JBROOT_SKIP_UID_CHECK) && !defined(LHOOK_SESSION_SKIP_UID_CHECK)
        st.st_uid != 0 ||
#endif
        (st.st_mode & 022) != 0 ||
        st.st_size < 36 || st.st_size > 37) {
        close(fd);
        return 0;
    }
    ssize_t n;
    do {
        n = read(fd, stored, sizeof(stored));
    } while (n < 0 && errno == EINTR);
    close(fd);
    if (n != 36 && !(n == 37 && stored[36] == '\n')) return 0;
    stored[36] = '\0';
    return !strcmp(current, stored);
}

static inline int lhook_session_enabled_at(const char *enable_path) {
    if (!enable_path || !enable_path[0]) return 0;
    char current[64] = {0};
    if (!lhook_boot_id(current)) return 0;
    return lhook_session_enabled_for_uuid_at(enable_path, current);
}

/* Atomically publish the current boot-session UUID to enable_path (mode 0644).
 * Returns 0 on success, -1 on failure (with errno preserved/set). */
static inline int lhook_session_write_at(const char *enable_path) {
    if (!enable_path || !enable_path[0]) {
        errno = EINVAL;
        return -1;
    }
    char boot[64] = {0};
    if (!lhook_boot_id(boot)) {
        errno = ENOENT;
        return -1;
    }
    char temporary[1040];
    int plen = snprintf(temporary, sizeof(temporary), "%s.XXXXXX", enable_path);
    if (plen < 0 || plen >= (int)sizeof(temporary)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    int fd = mkstemp(temporary);
    if (fd < 0) return -1;

    int saved_errno = 0;
    int ok = (fchmod(fd, 0644) == 0);
    if (!ok) saved_errno = errno;
    if (ok) {
        size_t off = 0;
        while (off < 36) {
            ssize_t w = write(fd, boot + off, 36 - off);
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
    }
    if (ok && fsync(fd) != 0) {
        saved_errno = errno;
        ok = 0;
    }
    if (close(fd) != 0 && ok) {
        saved_errno = errno;
        ok = 0;
    }
    if (ok && rename(temporary, enable_path) == 0) {
        return 0;
    }
    if (saved_errno == 0) saved_errno = errno;
    unlink(temporary);
    errno = saved_errno;
    return -1;
}

static inline int lhook_session_enabled(void) {
    return lhook_session_enabled_at(LHOOK_ENABLE_PATH);
}
#endif
