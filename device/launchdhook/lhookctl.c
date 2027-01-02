#ifdef LHOOK_ENABLE_PATH
#define LHOOKCTL_STATIC_ENABLE_PATH 1
#endif

#include "../common/l8_jbroot.h"
#include "lhook_session.h"
#include "lhook_blacklist.h"
#include "lhook_jetsam.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int usage(void) {
    fputs("usage: lhookctl enable|disable|status\n"
          "       lhookctl blacklist <list|add|remove|check> [entry]\n"
          "       lhookctl blacklist mode [blacklist|whitelist|off]\n"
          "       lhookctl jetsam status\n"
          "       lhookctl jetsam set <1..5>\n"
          "       lhookctl jetsam reset\n", stderr);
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

static int is_bundle_id_entry(const char *entry) {
    if (!entry || entry[0] == '\0' || entry[0] == '/') return 0;
    size_t len = strlen(entry);
    if (len > 4u && memcmp(entry + len - 4u, ".app", 4u) == 0) return 0;
    if (strchr(entry, '/') != NULL) return 0;
    return strchr(entry, '.') != NULL;
}

static int ensure_dir_chain(const char *dir_path) {
    char tmp[L8_JBROOT_SCRATCH_MAX];
    if (l8_jbroot_copy_out(tmp, sizeof(tmp), dir_path, strlen(dir_path)) != 0) {
        return -1;
    }
    for (char *p = tmp + 1; *p != '\0'; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                return -1;
            }
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
        return -1;
    }
    return 0;
}

static int xml_append_escaped(char **buf, size_t *len, size_t *cap, const char *text) {
    for (const char *p = text; *p; p++) {
        const char *rep = NULL;
        size_t rlen = 1u;
        if (*p == '&') { rep = "&amp;"; rlen = 5u; }
        else if (*p == '<') { rep = "&lt;"; rlen = 4u; }
        else if (*p == '>') { rep = "&gt;"; rlen = 4u; }
        if (*len + rlen + 1u > *cap) {
            size_t new_cap = (*cap == 0) ? 1024u : (*cap * 2u);
            while (new_cap < *len + rlen + 1u) new_cap *= 2u;
            char *grown = (char *)realloc(*buf, new_cap);
            if (!grown) return -1;
            *buf = grown;
            *cap = new_cap;
        }
        if (rep) {
            memcpy(*buf + *len, rep, rlen);
            *len += rlen;
        } else {
            (*buf)[(*len)++] = *p;
        }
    }
    if (*buf) (*buf)[*len] = '\0';
    return 0;
}

static int xml_append_lit(char **buf, size_t *len, size_t *cap, const char *lit) {
    size_t rlen = strlen(lit);
    if (*len + rlen + 1u > *cap) {
        size_t new_cap = (*cap == 0) ? 1024u : (*cap * 2u);
        while (new_cap < *len + rlen + 1u) new_cap *= 2u;
        char *grown = (char *)realloc(*buf, new_cap);
        if (!grown) return -1;
        *buf = grown;
        *cap = new_cap;
    }
    memcpy(*buf + *len, lit, rlen);
    *len += rlen;
    (*buf)[*len] = '\0';
    return 0;
}

static int write_rhcfg_plist(const char *jbroot, int disabled, int whitelist,
                             const struct lhook_rhcfg_entry *entries, size_t count) {
    char dir_path[L8_JBROOT_SCRATCH_MAX];
    char cfg_path[L8_JBROOT_SCRATCH_MAX];
    if (l8_jbroot_join(dir_path, sizeof(dir_path), jbroot, "var/mobile/Library/RootHide") != 0 ||
        l8_jbroot_join(cfg_path, sizeof(cfg_path), jbroot, LHOOK_RHCONFIG_REL) != 0) {
        errno = ENAMETOOLONG;
        return -1;
    }
    if (ensure_dir_chain(dir_path) != 0) {
        return -1;
    }

    char *xml = NULL;
    size_t len = 0, cap = 0;
    if (xml_append_lit(&xml, &len, &cap,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
            "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
            "<plist version=\"1.0\">\n"
            "<dict>\n") != 0 ||
        xml_append_lit(&xml, &len, &cap, "\t<key>blacklistDisabled</key>\n\t") != 0 ||
        xml_append_lit(&xml, &len, &cap, disabled ? "<true/>\n" : "<false/>\n") != 0 ||
        xml_append_lit(&xml, &len, &cap, "\t<key>settings</key>\n\t<dict>\n\t\t<key>whitelistMode</key>\n\t\t") != 0 ||
        xml_append_lit(&xml, &len, &cap, whitelist ? "<true/>\n" : "<false/>\n") != 0 ||
        xml_append_lit(&xml, &len, &cap, "\t</dict>\n\t<key>appconfig</key>\n\t<dict>\n") != 0) {
        free(xml);
        errno = ENOMEM;
        return -1;
    }

    for (size_t i = 0; i < count; i++) {
        if (xml_append_lit(&xml, &len, &cap, "\t\t<key>") != 0 ||
            xml_append_escaped(&xml, &len, &cap, entries[i].bundle_id) != 0 ||
            xml_append_lit(&xml, &len, &cap, "</key>\n\t\t") != 0 ||
            xml_append_lit(&xml, &len, &cap, entries[i].blacklisted ? "<true/>\n" : "<false/>\n") != 0) {
            free(xml);
            errno = ENOMEM;
            return -1;
        }
    }

    if (xml_append_lit(&xml, &len, &cap, "\t</dict>\n</dict>\n</plist>\n") != 0) {
        free(xml);
        errno = ENOMEM;
        return -1;
    }

    int rc = write_atomic_0644(cfg_path, xml, len);
    free(xml);
    return rc;
}

static int load_rhcfg_copy(const char *jbroot, int *out_present,
                           int *out_disabled, int *out_whitelist,
                           struct lhook_rhcfg_entry **out_entries, size_t *out_count) {
    *out_present = 0;
    *out_disabled = 0;
    *out_whitelist = 0;
    *out_entries = NULL;
    *out_count = 0;

    char cfg_path[L8_JBROOT_SCRATCH_MAX];
    if (l8_jbroot_join(cfg_path, sizeof(cfg_path), jbroot, LHOOK_RHCONFIG_REL) != 0) {
        return -1;
    }
    struct stat st;
    if (lstat(cfg_path, &st) != 0) {
        return (errno == ENOENT || errno == ENOTDIR) ? 0 : -1;
    }
    size_t raw_len = 0;
    char *raw = lhook_read_bounded_regular(cfg_path, LHOOK_RHCONFIG_MAX_BYTES, 0, 0, NULL, &raw_len);
    if (!raw) {
        return -1;
    }
    int rc;
    if (raw_len >= 8u && memcmp(raw, "bplist00", 8u) == 0) {
        rc = lhook_bplist_parse_rhcfg((const uint8_t *)raw, raw_len,
                                      out_disabled, out_whitelist, out_entries, out_count);
    } else {
        rc = lhook_xml_parse_rhcfg(raw, raw_len, out_disabled, out_whitelist, out_entries, out_count);
    }
    free(raw);
    if (rc != 0) return -1;
    *out_present = 1;
    return 0;
}

static void free_rhcfg_copy(struct lhook_rhcfg_entry *entries, size_t count) {
    for (size_t i = 0; i < count; i++) {
        free(entries[i].bundle_id);
    }
    free(entries);
}

static void sync_rhcfg_bundle_id_if_present(const char *jbroot, const char *bundle_id, int add) {
    if (!is_bundle_id_entry(bundle_id)) return;
    char dir_path[L8_JBROOT_SCRATCH_MAX];
    if (l8_jbroot_join(dir_path, sizeof(dir_path), jbroot, "var/mobile/Library/RootHide") != 0) {
        return;
    }
    struct stat st;
    if (stat(dir_path, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return;
    }
    int present = 0, disabled = 0, whitelist = 0;
    struct lhook_rhcfg_entry *entries = NULL;
    size_t count = 0;
    if (load_rhcfg_copy(jbroot, &present, &disabled, &whitelist, &entries, &count) != 0) {
        return;
    }
    size_t cap = count;
    if (add) {
        if (lhook_rhcfg_append_entry(&entries, &count, &cap, bundle_id, 1u) == 0) {
            (void)write_rhcfg_plist(jbroot, disabled, whitelist, entries, count);
        }
    } else if (present) {
        int changed = 0;
        if (whitelist) {
            /* In whitelist mode, explicit false allows the app. */
            if (lhook_rhcfg_append_entry(&entries, &count, &cap, bundle_id, 0u) == 0) {
                changed = 1;
            }
        } else {
            for (size_t i = 0; i < count; i++) {
                if (strcmp(entries[i].bundle_id, bundle_id) == 0) {
                    free(entries[i].bundle_id);
                    memmove(&entries[i], &entries[i + 1],
                            (count - i - 1) * sizeof(struct lhook_rhcfg_entry));
                    count--;
                    changed = 1;
                    break;
                }
            }
        }
        if (changed) {
            (void)write_rhcfg_plist(jbroot, disabled, whitelist, entries, count);
        }
    }
    free_rhcfg_copy(entries, count);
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

    if (strcmp(sub, "mode") == 0) {
        if (argc != 3 && argc != 4) return usage();
        int present = 0, disabled = 0, whitelist = 0;
        struct lhook_rhcfg_entry *entries = NULL;
        size_t count = 0;
        if (load_rhcfg_copy(jbroot, &present, &disabled, &whitelist, &entries, &count) != 0) {
            perror("blacklist mode");
            return 1;
        }
        if (argc == 3) {
            const char *mode_str = disabled ? "off" : (whitelist ? "whitelist" : "blacklist");
            printf("%s\n", mode_str);
            free_rhcfg_copy(entries, count);
            return 0;
        }
        const char *want = argv[3];
        if (strcmp(want, "blacklist") == 0) {
            disabled = 0;
            whitelist = 0;
        } else if (strcmp(want, "whitelist") == 0) {
            disabled = 0;
            whitelist = 1;
        } else if (strcmp(want, "off") == 0) {
            disabled = 1;
            whitelist = 0;
        } else {
            free_rhcfg_copy(entries, count);
            return usage();
        }
        int rc = write_rhcfg_plist(jbroot, disabled, whitelist, entries, count);
        free_rhcfg_copy(entries, count);
        if (rc != 0) {
            perror("blacklist mode");
            return 1;
        }
        printf("%s\n", want);
        return 0;
    }

    if (strcmp(sub, "list") == 0) {
        if (argc != 3) return usage();
        char *raw = NULL;
        size_t len = 0;
        if (read_blacklist_file(bl_path, 0, &raw, &len) != 0) {
            perror("blacklist list");
            return 1;
        }

        char **printed = NULL;
        size_t printed_count = 0;
        size_t printed_cap = 0;

        if (raw) {
            const char *cur = raw;
            const char *end = raw + len;
            while (cur < end) {
                const char *nl = (const char *)memchr(cur, '\n', (size_t)(end - cur));
                const char *line_end = nl ? nl : end;
                const char *s = NULL, *e = NULL;
                trim_line_range(cur, line_end, &s, &e);
                if (line_is_active_entry(s, e)) {
                    size_t slen = (size_t)(e - s);
                    printf("%.*s\n", (int)slen, s);
                    if (printed_count == printed_cap) {
                        size_t nc = printed_cap ? printed_cap * 2u : 16u;
                        char **g = (char **)realloc(printed, nc * sizeof(char *));
                        if (g) { printed = g; printed_cap = nc; }
                    }
                    if (printed_count < printed_cap) {
                        char *copy = (char *)malloc(slen + 1u);
                        if (copy) {
                            memcpy(copy, s, slen);
                            copy[slen] = '\0';
                            printed[printed_count++] = copy;
                        }
                    }
                }
                cur = nl ? nl + 1 : end;
            }
            free(raw);
        }

        int present = 0, disabled = 0, whitelist = 0;
        struct lhook_rhcfg_entry *entries = NULL;
        size_t count = 0;
        if (load_rhcfg_copy(jbroot, &present, &disabled, &whitelist, &entries, &count) == 0 &&
            present && !disabled) {
            for (size_t i = 0; i < count; i++) {
                if (!entries[i].blacklisted) continue;
                int dup = 0;
                for (size_t j = 0; j < printed_count; j++) {
                    if (strcmp(printed[j], entries[i].bundle_id) == 0) {
                        dup = 1;
                        break;
                    }
                }
                if (!dup) {
                    printf("%s\n", entries[i].bundle_id);
                }
            }
        }
        free_rhcfg_copy(entries, count);
        for (size_t j = 0; j < printed_count; j++) free(printed[j]);
        free(printed);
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
        if (!found && is_bundle_id_entry(entry) && lhook_is_bundle_id_blacklisted(entry, jbroot)) {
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
        sync_rhcfg_bundle_id_if_present(jbroot, entry, 1);
        return 0;
    }

    if (strcmp(sub, "remove") == 0) {
        char *raw = NULL;
        size_t len = 0;
        if (read_blacklist_file(bl_path, 0, &raw, &len) != 0) {
            perror("blacklist remove");
            return 1;
        }
        if (!raw) {
            sync_rhcfg_bundle_id_if_present(jbroot, entry, 0);
            return 0;
        }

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
            sync_rhcfg_bundle_id_if_present(jbroot, entry, 0);
            return 0;
        }
        int rc = write_atomic_0644(bl_path, out, pos);
        free(out);
        if (rc != 0) {
            perror("blacklist remove");
            return 1;
        }
        sync_rhcfg_bundle_id_if_present(jbroot, entry, 0);
        return 0;
    }

    return usage();
}

/* Prints the jetsam multiplier line; returns 0 for a valid or default value,
 * -1 when the config is invalid or unreadable (caller still falls back to 1). */
static int print_jetsam_status_line(const char *jbroot) {
    char cfg_path[L8_JBROOT_SCRATCH_MAX];
    if (l8_jbroot_join(cfg_path, sizeof(cfg_path), jbroot, LHOOK_JETSAM_REL) != 0) {
        printf("jetsam: multiplier=%d (invalid: %s)\n", LHOOK_JETSAM_DEFAULT, strerror(errno));
        return -1;
    }

    int val = LHOOK_JETSAM_DEFAULT;
    int from_file = 0;
    const char *reason = NULL;
    if (lhook_jetsam_read_at(cfg_path, &val, &from_file, &reason) != 0) {
        printf("jetsam: multiplier=%d (invalid: %s)\n", val, reason ? reason : "error");
        return -1;
    }
    if (from_file) {
        printf("jetsam: multiplier=%d (file:%s)\n", val, cfg_path);
    } else {
        printf("jetsam: multiplier=%d (default)\n", val);
    }
    return 0;
}

static int cmd_jetsam(int argc, char **argv) {
    if (argc < 3) return usage();
    const char *sub = argv[2];
    int is_status = strcmp(sub, "status") == 0;
    int is_set = strcmp(sub, "set") == 0;
    int is_reset = strcmp(sub, "reset") == 0;
    if (!is_status && !is_set && !is_reset) return usage();
    if (!is_set && argc != 3) return usage();
    if (is_set) {
        if (argc != 4) return usage();
        const char *v = argv[3];
        if (strlen(v) != 1 || v[0] < '1' || v[0] > '5') {
            fprintf(stderr, "lhookctl: jetsam multiplier must be 1..5\n");
            return 2;
        }
    }

    char jbroot[L8_JBROOT_SCRATCH_MAX];
    if (resolve_jbroot_or_fail(jbroot, sizeof(jbroot), NULL) != 0) {
        return 1;
    }

    if (is_status) {
        return print_jetsam_status_line(jbroot) == 0 ? 0 : 1;
    }

    if (is_set) {
        char etc_dir[L8_JBROOT_SCRATCH_MAX];
        char cfg_path[L8_JBROOT_SCRATCH_MAX];
        if (l8_jbroot_join(etc_dir, sizeof(etc_dir), jbroot, "etc") != 0 ||
            l8_jbroot_join(cfg_path, sizeof(cfg_path), jbroot, LHOOK_JETSAM_REL) != 0) {
            fprintf(stderr, "lhookctl: invalid jetsam path\n");
            return 1;
        }
        int val = argv[3][0] - '0';
        if (lhook_jetsam_write_at(etc_dir, cfg_path, val) != 0) {
            perror("jetsam set");
            return 1;
        }
        printf("jetsam multiplier: %d\n", val);
        return 0;
    }

    char cfg_path[L8_JBROOT_SCRATCH_MAX];
    if (l8_jbroot_join(cfg_path, sizeof(cfg_path), jbroot, LHOOK_JETSAM_REL) != 0) {
        fprintf(stderr, "lhookctl: invalid jetsam path\n");
        return 1;
    }
    if (lhook_jetsam_reset_at(cfg_path) != 0) {
        perror("jetsam reset");
        return 1;
    }
    printf("jetsam multiplier: 1 (reset)\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return usage();

    if (strcmp(argv[1], "blacklist") == 0) {
        return cmd_blacklist(argc, argv);
    }
    if (strcmp(argv[1], "jetsam") == 0) {
        return cmd_jetsam(argc, argv);
    }
    if (argc != 2) return usage();

    char enable_path[L8_JBROOT_SCRATCH_MAX];
    char jbroot[L8_JBROOT_SCRATCH_MAX] = {0};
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
            if (is_roothide) {
                char sec[L8_JBROOT_SCRATCH_MAX];
                if (l8_jbroot_discover_secondary(jbroot, sec, sizeof(sec)) == 0) {
                    printf("appgroup: %s\n", sec);
                } else if (errno == ENOENT) {
                    puts("appgroup: single-container");
                } else {
                    printf("appgroup: conflict (%s)\n", strerror(errno));
                }
                struct lhook_bl_summary sum;
                if (lhook_get_blacklist_summary(jbroot, &sum) == 0) {
                    const char *mode = sum.blacklist_disabled
                        ? "off"
                        : (sum.whitelist_mode ? "whitelist" : "blacklist");
                    printf("blacklist: mode=%s file_entries=%d plist=%s plist_blocked=%d plist_allowed=%d\n",
                           mode, sum.text_count,
                           sum.plist_present ? "present" : "absent",
                           sum.plist_blacklisted_count, sum.plist_allowed_count);
                }
            }
            if (jbroot[0] != '\0') {
                (void)print_jetsam_status_line(jbroot);
            }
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
