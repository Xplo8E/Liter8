#ifdef LHOOK_ENABLE_PATH
#define LHOOKCTL_STATIC_ENABLE_PATH 1
#endif

#include "../common/l8_jbroot.h"
#include "lhook_session.h"
#include "lhook_blacklist.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int usage(void) {
    fputs("usage: lhookctl enable|disable|status\n"
          "       lhookctl blacklist <list|add|remove|check> [entry]\n", stderr);
    return 2;
}

static int resolve_jbroot_or_fail(char *jbroot, size_t jbroot_size, int *out_is_roothide) {
    if (l8_jbroot_discover(jbroot, jbroot_size, out_is_roothide) != 0) {
        fprintf(stderr, "lhookctl: cannot resolve jailbreak root: %s\n", strerror(errno));
        return -1;
    }
    return 0;
}

static int is_valid_blacklist_entry(const char *entry) {
    if (!entry || entry[0] == '\0' || entry[0] == '#') {
        return 0;
    }
    size_t len = strlen(entry);
    if (len == 0 || len > 1024u) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)entry[i];
        if (c <= 0x20u || c == 0x7Fu) {
            return 0;
        }
    }
    return 1;
}

static int write_all_fd(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) {
            errno = EIO;
            return -1;
        }
        off += (size_t)w;
    }
    return 0;
}

static int write_atomic_0644(const char *path, const char *data, size_t len) {
    char tmp[L8_JBROOT_SCRATCH_MAX + 16];
    int plen = snprintf(tmp, sizeof(tmp), "%s.XXXXXX", path);
    if (plen < 0 || plen >= (int)sizeof(tmp)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    int fd = mkstemp(tmp);
    if (fd < 0) {
        return -1;
    }
    int saved = 0;
    int ok = (fchmod(fd, 0644) == 0 && write_all_fd(fd, data, len) == 0 && fsync(fd) == 0);
    if (!ok) saved = errno;
    if (close(fd) != 0 && ok) {
        saved = errno;
        ok = 0;
    }
    if (ok && rename(tmp, path) == 0) {
        return 0;
    }
    if (saved == 0) saved = errno;
    unlink(tmp);
    errno = saved;
    return -1;
}

static void trim_line_range(const char *start, const char *end,
                            const char **out_s, const char **out_e) {
    while (start < end && (*start == ' ' || *start == '\t')) start++;
    while (end > start && (end[-1] == '\r' || end[-1] == ' ' || end[-1] == '\t')) end--;
    *out_s = start;
    *out_e = end;
}

static int line_is_active_entry(const char *s, const char *e) {
    return e > s && *s != '#';
}

static int read_blacklist_file(const char *bl_path, int strict_perms,
                               char **out_raw, size_t *out_len) {
    *out_raw = NULL;
    *out_len = 0;

    struct stat st;
    if (lstat(bl_path, &st) != 0) {
        if (errno == ENOENT) return 0;
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        errno = EFTYPE;
        return -1;
    }
    if (strict_perms && ((lhook_bl_require_root() && st.st_uid != 0) ||
                         (st.st_mode & (S_IWGRP | S_IWOTH)) != 0)) {
        errno = EACCES;
        return -1;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)LHOOK_BLACKLIST_MAX_BYTES) {
        errno = EFBIG;
        return -1;
    }

    size_t len = 0;
    char *raw = lhook_read_bounded_regular(bl_path, LHOOK_BLACKLIST_MAX_BYTES,
                                           strict_perms ? lhook_bl_require_root() : 0,
                                           strict_perms ? 1 : 0, NULL, &len);
    if (!raw) return -1;
    if (memchr(raw, '\0', len) != NULL) {
        free(raw);
        errno = EINVAL;
        return -1;
    }
    *out_raw = raw;
    *out_len = len;
    return 0;
}

static int cmd_blacklist(int argc, char **argv) {
    if (argc < 3) return usage();
    const char *sub = argv[2];

    char jbroot[L8_JBROOT_SCRATCH_MAX];
    if (resolve_jbroot_or_fail(jbroot, sizeof(jbroot), NULL) != 0) {
        return 1;
    }
    char bl_path[L8_JBROOT_SCRATCH_MAX];
    if (l8_jbroot_join(bl_path, sizeof(bl_path), jbroot, LHOOK_BLACKLIST_REL) != 0) {
        fprintf(stderr, "lhookctl: invalid blacklist path\n");
        return 1;
    }

    if (strcmp(sub, "list") == 0) {
        if (argc != 3) return usage();
        char *raw = NULL;
        size_t len = 0;
        if (read_blacklist_file(bl_path, 0, &raw, &len) != 0) {
            perror("blacklist list");
            return 1;
        }
        if (!raw) return 0;

        const char *cur = raw;
        const char *end = raw + len;
        while (cur < end) {
            const char *nl = (const char *)memchr(cur, '\n', (size_t)(end - cur));
            const char *line_end = nl ? nl : end;
            const char *s = NULL, *e = NULL;
            trim_line_range(cur, line_end, &s, &e);
            if (line_is_active_entry(s, e)) {
                printf("%.*s\n", (int)(e - s), s);
            }
            cur = nl ? nl + 1 : end;
        }
        free(raw);
        return 0;
    }

    if (argc != 4) return usage();
    const char *entry = argv[3];
    if (!is_valid_blacklist_entry(entry)) {
        fprintf(stderr, "lhookctl: invalid blacklist entry\n");
        return 2;
    }
    size_t entry_len = strlen(entry);

    if (strcmp(sub, "check") == 0) {
        char *raw = NULL;
        size_t len = 0;
        if (read_blacklist_file(bl_path, 1, &raw, &len) != 0) {
            if (errno == EACCES || errno == EFTYPE) {
                fprintf(stderr, "lhookctl: blacklist rejected due to unsafe permissions/type\n");
            } else {
                perror("blacklist check");
            }
            return 1;
        }
        int found = 0;
        if (raw) {
            const char *cur = raw;
            const char *end = raw + len;
            while (cur < end) {
                const char *nl = (const char *)memchr(cur, '\n', (size_t)(end - cur));
                const char *line_end = nl ? nl : end;
                const char *s = NULL, *e = NULL;
                trim_line_range(cur, line_end, &s, &e);
                if (line_is_active_entry(s, e) &&
                    (size_t)(e - s) == entry_len && memcmp(s, entry, entry_len) == 0) {
                    found = 1;
                    break;
                }
                cur = nl ? nl + 1 : end;
            }
            free(raw);
        }
        if (!found && lhook_is_blacklisted(entry, jbroot)) {
            found = 1;
        }
        return found ? 0 : 1;
    }

    if (strcmp(sub, "add") == 0) {
        char etc_dir[L8_JBROOT_SCRATCH_MAX];
        if (l8_jbroot_join(etc_dir, sizeof(etc_dir), jbroot, "etc") != 0) {
            fprintf(stderr, "lhookctl: invalid etc path\n");
            return 1;
        }
        if (mkdir(etc_dir, 0755) != 0 && errno != EEXIST) {
            perror("blacklist add");
            return 1;
        }

        char *raw = NULL;
        size_t len = 0;
        if (read_blacklist_file(bl_path, 0, &raw, &len) != 0) {
            perror("blacklist add");
            return 1;
        }

        if (raw) {
            const char *cur = raw;
            const char *end = raw + len;
            while (cur < end) {
                const char *nl = (const char *)memchr(cur, '\n', (size_t)(end - cur));
                const char *line_end = nl ? nl : end;
                const char *s = NULL, *e = NULL;
                trim_line_range(cur, line_end, &s, &e);
                if (line_is_active_entry(s, e) &&
                    (size_t)(e - s) == entry_len && memcmp(s, entry, entry_len) == 0) {
                    free(raw);
                    return 0;
                }
                cur = nl ? nl + 1 : end;
            }
        }

        int need_nl = (raw && len > 0 && raw[len - 1] != '\n') ? 1 : 0;
        size_t new_len = len + (size_t)need_nl + entry_len + 1u;
        if (new_len > LHOOK_BLACKLIST_MAX_BYTES) {
            free(raw);
            fprintf(stderr, "lhookctl: blacklist exceeds 64KB limit\n");
            return 1;
        }
        char *out = (char *)malloc(new_len + 1u);
        if (!out) {
            free(raw);
            return 1;
        }
        size_t pos = 0;
        if (raw && len > 0) {
            memcpy(out, raw, len);
            pos = len;
        }
        if (need_nl) out[pos++] = '\n';
        memcpy(out + pos, entry, entry_len);
        pos += entry_len;
        out[pos++] = '\n';

        int rc = write_atomic_0644(bl_path, out, pos);
        free(out);
        free(raw);
        if (rc != 0) {
            perror("blacklist add");
            return 1;
        }
        return 0;
    }

    if (strcmp(sub, "remove") == 0) {
        char *raw = NULL;
        size_t len = 0;
        if (read_blacklist_file(bl_path, 0, &raw, &len) != 0) {
            perror("blacklist remove");
            return 1;
        }
        if (!raw) return 0;

        char *out = (char *)malloc(len + 1u);
        if (!out) {
            free(raw);
            return 1;
        }
        size_t pos = 0;
        int removed = 0;
        const char *cur = raw;
        const char *end = raw + len;
        while (cur < end) {
            const char *nl = (const char *)memchr(cur, '\n', (size_t)(end - cur));
            const char *line_end = nl ? nl : end;
            const char *s = NULL, *e = NULL;
            trim_line_range(cur, line_end, &s, &e);
            if (line_is_active_entry(s, e) &&
                (size_t)(e - s) == entry_len && memcmp(s, entry, entry_len) == 0) {
                removed = 1;
            } else {
                size_t chunk_len = (size_t)((nl ? nl + 1 : end) - cur);
                memcpy(out + pos, cur, chunk_len);
                pos += chunk_len;
            }
            cur = nl ? nl + 1 : end;
        }
        free(raw);
        if (!removed) {
            free(out);
            return 0;
        }
        int rc = write_atomic_0644(bl_path, out, pos);
        free(out);
        if (rc != 0) {
            perror("blacklist remove");
            return 1;
        }
        return 0;
    }

    return usage();
}

int main(int argc, char **argv) {
    if (argc < 2) return usage();

    if (strcmp(argv[1], "blacklist") == 0) {
        return cmd_blacklist(argc, argv);
    }
    if (argc != 2) return usage();

    char enable_path[L8_JBROOT_SCRATCH_MAX];
    char jbroot[L8_JBROOT_SCRATCH_MAX];
    int is_roothide = 0;
    int have_root_info = 0;

#ifdef LHOOKCTL_STATIC_ENABLE_PATH
    if (l8_jbroot_copy_out(enable_path, sizeof(enable_path),
                           LHOOK_ENABLE_PATH, strlen(LHOOK_ENABLE_PATH)) != 0) {
        fprintf(stderr, "lhookctl: enable path too long\n");
        return 1;
    }
#else
    if (resolve_jbroot_or_fail(jbroot, sizeof(jbroot), &is_roothide) != 0) {
        return 1;
    }
    if (l8_jbroot_join(enable_path, sizeof(enable_path), jbroot, ".lhook_enabled") != 0) {
        fprintf(stderr, "lhookctl: enable path too long\n");
        return 1;
    }
    have_root_info = 1;
#endif

    if (!strcmp(argv[1], "status")) {
        int on = lhook_session_enabled_at(enable_path);
        if (have_root_info) {
            printf("%s for this boot (%s: %s)\n",
                   on ? "enabled" : "disabled",
                   is_roothide ? "roothide" : "rootless",
                   jbroot);
        } else {
            puts(on ? "enabled for this boot" : "disabled for this boot");
        }
        return 0;
    }
    if (!strcmp(argv[1], "disable")) {
        if (unlink(enable_path) && errno != ENOENT) { perror("disable"); return 1; }
        puts("disabled for future spawns; already loaded tweaks remain until their process exits");
        return 0;
    }
    if (!strcmp(argv[1], "enable")) {
        char boot[64] = {0};
        if (!lhook_boot_id(boot)) {
            fputs("boot-session UUID unavailable; injection stays disabled\n", stderr);
            return 1;
        }
        if (lhook_session_write_at(enable_path) == 0) {
            puts("enabled for this boot only; reboot will disable injection");
            return 0;
        }
        fputs("could not publish boot-session flag\n", stderr);
        return 1;
    }

    return usage();
}
