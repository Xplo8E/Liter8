/* Pure-C99/POSIX app bundle extraction, Info.plist (XML + bplist00)
 * CFBundleIdentifier parsing, and mtime-cached roothide.blacklist enforcement.
 *
 * Foundation-free and safe inside PID 1 launchd.
 */
#ifndef LITER8_LHOOK_BLACKLIST_H
#define LITER8_LHOOK_BLACKLIST_H

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../common/l8_jbroot.h"

#ifndef LHOOK_APPS_PREFIX
#define LHOOK_APPS_PREFIX "/private/var/containers/Bundle/Application"
#endif

#define LHOOK_PLIST_MAX_BYTES     (256u * 1024u)
#define LHOOK_BLACKLIST_MAX_BYTES (64u * 1024u)
#define LHOOK_BLACKLIST_REL       "etc/roothide.blacklist"
#define LHOOK_RHCONFIG_MAX_BYTES  (256u * 1024u)
#define LHOOK_RHCONFIG_REL        "var/mobile/Library/RootHide/RootHideConfig.plist"

struct lhook_bl_entry {
    char *text;
    size_t len;
    uint8_t is_path;
    uint8_t is_app;
};

struct lhook_bl_cache {
    int valid;
    char jbroot[L8_JBROOT_SCRATCH_MAX];
    dev_t dev;
    ino_t ino;
    off_t size;
    struct timespec mtime;
    struct timespec ctime;
    char *raw;
    struct lhook_bl_entry *entries;
    size_t count;
    int has_bundle_id_entries;
};

struct lhook_rhcfg_entry {
    char *bundle_id;
    uint8_t blacklisted;
};

struct lhook_rhcfg_cache {
    int valid;
    int present;
    char jbroot[L8_JBROOT_SCRATCH_MAX];
    dev_t dev;
    ino_t ino;
    off_t size;
    struct timespec mtime;
    struct timespec ctime;
    int blacklist_disabled;
    int whitelist_mode;
    struct lhook_rhcfg_entry *entries;
    size_t count;
};

struct lhook_bl_summary {
    int text_count;
    int plist_present;
    int blacklist_disabled;
    int whitelist_mode;
    int plist_blacklisted_count;
    int plist_allowed_count;
};

static pthread_mutex_t g_lhook_bl_mutex = PTHREAD_MUTEX_INITIALIZER;
static struct lhook_bl_cache g_lhook_bl_cache = {0};
static struct lhook_rhcfg_cache g_lhook_rhcfg_cache = {0};

static inline void lhook_bl_cache_clear_locked(void) {
    free(g_lhook_bl_cache.entries);
    free(g_lhook_bl_cache.raw);
    memset(&g_lhook_bl_cache, 0, sizeof(g_lhook_bl_cache));
}

static inline void lhook_rhcfg_cache_clear_locked(void) {
    if (g_lhook_rhcfg_cache.entries) {
        for (size_t i = 0; i < g_lhook_rhcfg_cache.count; i++) {
            free(g_lhook_rhcfg_cache.entries[i].bundle_id);
        }
        free(g_lhook_rhcfg_cache.entries);
    }
    memset(&g_lhook_rhcfg_cache, 0, sizeof(g_lhook_rhcfg_cache));
}

/* Builtin jailbreak apps never auto-blacklisted by RootHide whitelist mode. */
static inline int lhook_is_builtin_exempt_bundle_id(const char *bundle_id) {
    if (!bundle_id || bundle_id[0] == '\0') {
        return 0;
    }
    static const char *const k_exempt[] = {
        "org.coolstar.SileoStore",
        "com.roothide.manager",
        "com.roothide.patcher",
        "wiki.qaq.umbra.patcher",
        "xyz.willy.Zebra",
        "com.opa334.TrollStore",
        "com.opa334.TrollStoreLite",
        "wiki.qaq.irisin",
        "wiki.qaq.iGhostVT",
    };
    for (size_t i = 0; i < sizeof(k_exempt) / sizeof(k_exempt[0]); i++) {
        if (strcmp(bundle_id, k_exempt[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static inline int lhook_is_hex_char(char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'A' && c <= 'F') ||
           (c >= 'a' && c <= 'f');
}

/* Exact 36-char UUID (8-4-4-4-12), automatically rejecting 24-char .jbroot-*. */
static inline int lhook_is_uuid_segment(const char *seg, size_t len) {
    if (!seg || len != 36u) {
        return 0;
    }
    for (size_t i = 0; i < 36u; i++) {
        if (i == 8u || i == 13u || i == 18u || i == 23u) {
            if (seg[i] != '-') {
                return 0;
            }
        } else if (!lhook_is_hex_char(seg[i])) {
            return 0;
        }
    }
    return 1;
}

static inline size_t lhook_match_single_apps_prefix(const char *exec_path, const char *prefix) {
    size_t plen = l8_jbroot_trimmed_len(prefix);
    if (plen == 0 || (plen == 1u && prefix[0] == '/')) {
        return 0;
    }
    if (strncmp(exec_path, prefix, plen) == 0 && exec_path[plen] == '/') {
        return plen + 1u;
    }
    return 0;
}

static inline size_t lhook_match_apps_prefix_with_twin(const char *exec_path, const char *prefix) {
    size_t off = lhook_match_single_apps_prefix(exec_path, prefix);
    if (off != 0) {
        return off;
    }
    if (strncmp(prefix, "/private/var/", 13) == 0 || strncmp(prefix, "/private/tmp/", 13) == 0) {
        return lhook_match_single_apps_prefix(exec_path, prefix + 8);
    }
    if (strncmp(prefix, "/var/", 5) == 0 || strncmp(prefix, "/tmp/", 5) == 0) {
        if (strncmp(exec_path, "/private", 8) == 0) {
            off = lhook_match_single_apps_prefix(exec_path + 8, prefix);
            return off ? off + 8u : 0u;
        }
    }
    return 0;
}

static inline size_t lhook_skip_apps_prefix(const char *exec_path) {
    const char *const prefixes[] = {
        LHOOK_APPS_PREFIX,
        "/private/var/containers/Bundle/Application",
        "/var/containers/Bundle/Application",
    };
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
        size_t off = lhook_match_apps_prefix_with_twin(exec_path, prefixes[i]);
        if (off != 0) {
            return off;
        }
    }
    return 0;
}

/* Extract <prefix>/<UUID>/<Name>.app and <Name>.app from an executable path.
 * Covers both <Name>.app/<Binary> and <Name>.app/PlugIns/<Ext>.appex/<Binary>.
 * Returns 0 on match, -1 otherwise.
 */
static inline int lhook_extract_app_bundle(const char *exec_path,
                                           char *bundle_out, size_t bundle_size,
                                           char *app_name_out, size_t app_name_size) {
    if (!exec_path || exec_path[0] == '\0' || l8_jbroot_path_has_dotdot(exec_path)) {
        errno = EINVAL;
        return -1;
    }
    if ((bundle_out && bundle_size == 0) || (app_name_out && app_name_size == 0)) {
        errno = EINVAL;
        return -1;
    }

    size_t uuid_off = lhook_skip_apps_prefix(exec_path);
    if (uuid_off == 0) {
        errno = ENOENT;
        return -1;
    }

    const char *uuid_start = exec_path + uuid_off;
    const char *uuid_slash = strchr(uuid_start, '/');
    if (!uuid_slash) {
        errno = ENOENT;
        return -1;
    }
    size_t uuid_len = (size_t)(uuid_slash - uuid_start);
    if (!lhook_is_uuid_segment(uuid_start, uuid_len)) {
        errno = ENOENT;
        return -1;
    }

    const char *app_start = uuid_slash + 1;
    const char *app_slash = strchr(app_start, '/');
    if (!app_slash) {
        errno = ENOENT;
        return -1;
    }
    size_t app_len = (size_t)(app_slash - app_start);
    if (app_len <= 4u || memcmp(app_start + app_len - 4u, ".app", 4u) != 0) {
        errno = ENOENT;
        return -1;
    }

    const char *after = app_slash + 1;
    while (*after == '/') {
        after++;
    }
    if (*after == '\0') {
        errno = ENOENT;
        return -1;
    }

    size_t bundle_len = (size_t)(app_slash - exec_path);
    if (bundle_out && bundle_len >= bundle_size) {
        errno = ENAMETOOLONG;
        return -1;
    }
    if (app_name_out && app_len >= app_name_size) {
        errno = ENAMETOOLONG;
        return -1;
    }

    if (bundle_out && l8_jbroot_copy_out(bundle_out, bundle_size, exec_path, bundle_len) != 0) {
        return -1;
    }
    if (app_name_out && l8_jbroot_copy_out(app_name_out, app_name_size, app_start, app_len) != 0) {
        return -1;
    }
    return 0;
}

static inline char *lhook_read_bounded_regular(const char *path, size_t max_bytes,
                                               int require_root, int forbid_group_other_write,
                                               struct stat *out_st, size_t *out_len) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        return NULL;
    }
    if (!S_ISREG(st.st_mode)) {
        errno = EFTYPE;
        return NULL;
    }
    if (require_root && st.st_uid != 0) {
        errno = EACCES;
        return NULL;
    }
    if (forbid_group_other_write && (st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        errno = EACCES;
        return NULL;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)max_bytes) {
        errno = EFBIG;
        return NULL;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        return NULL;
    }
    struct stat fst;
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) ||
        fst.st_dev != st.st_dev || fst.st_ino != st.st_ino ||
        (require_root && fst.st_uid != 0) ||
        (forbid_group_other_write && (fst.st_mode & (S_IWGRP | S_IWOTH)) != 0) ||
        fst.st_size < 0 || (uint64_t)fst.st_size > (uint64_t)max_bytes) {
        close(fd);
        errno = EACCES;
        return NULL;
    }

    size_t expected = (size_t)fst.st_size;
    char *buf = (char *)malloc(expected + 2u);
    if (!buf) {
        close(fd);
        errno = ENOMEM;
        return NULL;
    }

    size_t total = 0;
    while (total < expected + 1u) {
        ssize_t n = read(fd, buf + total, (expected + 1u) - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(buf);
            close(fd);
            return NULL;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
        if (total > max_bytes) {
            free(buf);
            close(fd);
            errno = EFBIG;
            return NULL;
        }
    }
    close(fd);

    if (total > expected && total > max_bytes) {
        free(buf);
        errno = EFBIG;
        return NULL;
    }

    buf[total] = '\0';
    if (out_st) {
        *out_st = fst;
    }
    if (out_len) {
        *out_len = total;
    }
    return buf;
}

static inline uint64_t lhook_bplist_read_be(const uint8_t *p, size_t nbytes) {
    uint64_t v = 0;
    for (size_t i = 0; i < nbytes; i++) {
        v = (v << 8) | (uint64_t)p[i];
    }
    return v;
}

static inline size_t lhook_bplist_obj_offset(const uint8_t *buf, size_t offset_table_off,
                                             uint8_t offset_int_size, uint64_t num_objects,
                                             uint64_t idx) {
    if (idx >= num_objects) {
        return 0;
    }
    size_t entry = offset_table_off + (size_t)idx * (size_t)offset_int_size;
    uint64_t off = lhook_bplist_read_be(buf + entry, offset_int_size);
    if (off < 8u || off >= (uint64_t)offset_table_off) {
        return 0;
    }
    return (size_t)off;
}

static inline int lhook_bplist_read_len(const uint8_t *buf, size_t limit, size_t pos,
                                        uint8_t low, size_t *out_len, size_t *out_pos) {
    if (low < 0x0Fu) {
        *out_len = (size_t)low;
        *out_pos = pos;
        return 0;
    }
    if (pos >= limit) {
        return -1;
    }
    uint8_t marker = buf[pos++];
    if ((marker & 0xF0u) != 0x10u) {
        return -1;
    }
    uint8_t pow2 = marker & 0x0Fu;
    if (pow2 > 3u) {
        return -1;
    }
    size_t nbytes = (size_t)1u << pow2;
    if (nbytes > limit - pos) {
        return -1;
    }
    uint64_t val = lhook_bplist_read_be(buf + pos, nbytes);
    if (val > (uint64_t)limit) {
        return -1;
    }
    *out_len = (size_t)val;
    *out_pos = pos + nbytes;
    return 0;
}

static inline int lhook_bplist_key_is_bundle_id(const uint8_t *buf, size_t limit, size_t obj_off) {
    static const char k_key[] = "CFBundleIdentifier";
    static const size_t k_key_len = 18u;

    if (obj_off >= limit) {
        return 0;
    }
    uint8_t marker = buf[obj_off];
    uint8_t kind = marker & 0xF0u;
    size_t slen = 0;
    size_t pos = obj_off + 1u;
    if (lhook_bplist_read_len(buf, limit, pos, marker & 0x0Fu, &slen, &pos) != 0) {
        return 0;
    }
    if (slen != k_key_len) {
        return 0;
    }
    if (kind == 0x50u) {
        if (slen > limit - pos) {
            return 0;
        }
        return memcmp(buf + pos, k_key, k_key_len) == 0;
    }
    if (kind == 0x60u) {
        if (slen > (limit - pos) / 2u) {
            return 0;
        }
        for (size_t i = 0; i < k_key_len; i++) {
            if (buf[pos + i * 2u] != 0u || buf[pos + i * 2u + 1u] != (uint8_t)k_key[i]) {
                return 0;
            }
        }
        return 1;
    }
    return 0;
}

static inline int lhook_bplist_extract_string(const uint8_t *buf, size_t limit, size_t val_off,
                                              char *id_out, size_t id_size) {
    if (val_off >= limit) {
        return -1;
    }
    uint8_t marker = buf[val_off];
    uint8_t kind = marker & 0xF0u;
    size_t slen = 0;
    size_t pos = val_off + 1u;
    if (lhook_bplist_read_len(buf, limit, pos, marker & 0x0Fu, &slen, &pos) != 0) {
        return -1;
    }
    if (slen == 0) {
        return -1;
    }

    if (kind == 0x50u) {
        if (slen > limit - pos || slen >= id_size) {
            return -1;
        }
        for (size_t i = 0; i < slen; i++) {
            uint8_t c = buf[pos + i];
            if (c < 0x20u || c == 0x7Fu) {
                return -1;
            }
        }
        memcpy(id_out, buf + pos, slen);
        id_out[slen] = '\0';
        return 0;
    }

    if (kind == 0x60u) {
        if (slen > (limit - pos) / 2u) {
            return -1;
        }
        size_t out_len = 0;
        for (size_t i = 0; i < slen; i++) {
            uint16_t u1 = (uint16_t)(((uint16_t)buf[pos + i * 2u] << 8) |
                                     (uint16_t)buf[pos + i * 2u + 1u]);
            uint32_t cp = u1;
            if (u1 >= 0xD800u && u1 <= 0xDBFFu) {
                if (i + 1u >= slen) {
                    return -1;
                }
                i++;
                uint16_t u2 = (uint16_t)(((uint16_t)buf[pos + i * 2u] << 8) |
                                         (uint16_t)buf[pos + i * 2u + 1u]);
                if (u2 < 0xDC00u || u2 > 0xDFFFu) {
                    return -1;
                }
                cp = 0x10000u + (((uint32_t)(u1 - 0xD800u) << 10) | (uint32_t)(u2 - 0xDC00u));
            } else if (u1 >= 0xDC00u && u1 <= 0xDFFFu) {
                return -1;
            }

            if (cp < 0x20u || cp == 0x7Fu) {
                return -1;
            }
            if (cp <= 0x7Fu) {
                if (out_len + 1u >= id_size) return -1;
                id_out[out_len++] = (char)cp;
            } else if (cp <= 0x7FFu) {
                if (out_len + 2u >= id_size) return -1;
                id_out[out_len++] = (char)(0xC0u | (cp >> 6));
                id_out[out_len++] = (char)(0x80u | (cp & 0x3Fu));
            } else if (cp <= 0xFFFFu) {
                if (out_len + 3u >= id_size) return -1;
                id_out[out_len++] = (char)(0xE0u | (cp >> 12));
                id_out[out_len++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
                id_out[out_len++] = (char)(0x80u | (cp & 0x3Fu));
            } else {
                if (out_len + 4u >= id_size) return -1;
                id_out[out_len++] = (char)(0xF0u | (cp >> 18));
                id_out[out_len++] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
                id_out[out_len++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
                id_out[out_len++] = (char)(0x80u | (cp & 0x3Fu));
            }
        }
        if (out_len == 0) {
            return -1;
        }
        id_out[out_len] = '\0';
        return 0;
    }

    return -1;
}

static inline int lhook_bplist_read_bundle_id(const uint8_t *buf, size_t len,
                                              char *id_out, size_t id_size) {
    if (len < 40u || memcmp(buf, "bplist00", 8u) != 0) {
        return -1;
    }
    size_t trailer_off = len - 32u;
    uint8_t offset_int_size = buf[trailer_off + 6u];
    uint8_t object_ref_size = buf[trailer_off + 7u];
    if (offset_int_size == 0u || offset_int_size > 8u ||
        object_ref_size == 0u || object_ref_size > 8u) {
        return -1;
    }

    uint64_t num_objects = lhook_bplist_read_be(buf + trailer_off + 8u, 8u);
    uint64_t top_object = lhook_bplist_read_be(buf + trailer_off + 16u, 8u);
    uint64_t offset_table_off_u64 = lhook_bplist_read_be(buf + trailer_off + 24u, 8u);

    if (num_objects == 0u || num_objects > 65536u || top_object >= num_objects) {
        return -1;
    }
    if (offset_table_off_u64 < 8u || offset_table_off_u64 >= (uint64_t)trailer_off) {
        return -1;
    }
    size_t offset_table_off = (size_t)offset_table_off_u64;
    uint64_t table_bytes = num_objects * (uint64_t)offset_int_size;
    if (table_bytes > (uint64_t)(trailer_off - offset_table_off)) {
        return -1;
    }

    size_t top_off = lhook_bplist_obj_offset(buf, offset_table_off, offset_int_size,
                                             num_objects, top_object);
    if (top_off == 0 || (buf[top_off] & 0xF0u) != 0xD0u) {
        return -1;
    }

    size_t count = 0;
    size_t entries_pos = top_off + 1u;
    if (lhook_bplist_read_len(buf, offset_table_off, entries_pos,
                              buf[top_off] & 0x0Fu, &count, &entries_pos) != 0) {
        return -1;
    }
    if (count > (offset_table_off - entries_pos) / (2u * (size_t)object_ref_size)) {
        return -1;
    }

    for (size_t i = 0; i < count; i++) {
        uint64_t kref = lhook_bplist_read_be(
            buf + entries_pos + i * (size_t)object_ref_size, object_ref_size);
        uint64_t vref = lhook_bplist_read_be(
            buf + entries_pos + (count + i) * (size_t)object_ref_size, object_ref_size);
        if (kref >= num_objects || vref >= num_objects) {
            return -1;
        }
        size_t koff = lhook_bplist_obj_offset(buf, offset_table_off, offset_int_size,
                                              num_objects, kref);
        size_t voff = lhook_bplist_obj_offset(buf, offset_table_off, offset_int_size,
                                              num_objects, vref);
        if (koff == 0 || voff == 0) {
            return -1;
        }
        if (lhook_bplist_key_is_bundle_id(buf, offset_table_off, koff)) {
            return lhook_bplist_extract_string(buf, offset_table_off, voff, id_out, id_size);
        }
    }
    return -1;
}

static inline int lhook_xml_is_ws(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static inline const char *lhook_xml_find_str(const char *p, const char *end, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0 || (size_t)(end - p) < nlen) {
        return NULL;
    }
    const char *last = end - nlen;
    unsigned char first = (unsigned char)needle[0];
    const char *cur = p;
    while (cur <= last) {
        const char *hit = (const char *)memchr(cur, first, (size_t)(last - cur) + 1u);
        if (!hit) {
            return NULL;
        }
        if (memcmp(hit, needle, nlen) == 0) {
            return hit;
        }
        cur = hit + 1;
    }
    return NULL;
}

static inline const char *lhook_xml_find_tag_end(const char *p, const char *end) {
    char quote = 0;
    for (const char *cur = p; cur < end; cur++) {
        char c = *cur;
        if (quote) {
            if (c == quote) {
                quote = 0;
            }
        } else {
            if (c == '"' || c == '\'') {
                quote = c;
            } else if (c == '>') {
                return cur;
            }
        }
    }
    return NULL;
}

static inline const char *lhook_xml_skip_ws_and_comments(const char *p, const char *end) {
    while (p < end) {
        while (p < end && lhook_xml_is_ws(*p)) {
            p++;
        }
        if ((size_t)(end - p) >= 4u && memcmp(p, "<!--", 4u) == 0) {
            const char *ce = lhook_xml_find_str(p + 4, end, "-->");
            if (!ce) {
                return NULL;
            }
            p = ce + 3;
            continue;
        }
        break;
    }
    return p;
}

static inline int lhook_xml_read_bundle_id(const char *buf, size_t len,
                                           char *id_out, size_t id_size) {
    if (len == 0 || memchr(buf, '\0', len) != NULL) {
        return -1;
    }
    const char *p = buf;
    const char *end = buf + len;
    if (len >= 3u && (uint8_t)p[0] == 0xEFu && (uint8_t)p[1] == 0xBBu && (uint8_t)p[2] == 0xBFu) {
        p += 3;
    }
    p = lhook_xml_skip_ws_and_comments(p, end);
    if (!p || p >= end || *p != '<') {
        return -1;
    }

    int saw_plist = 0;
    int dict_depth = 0;
    int expect_bundle_id_string = 0;

    while (p < end) {
        p = lhook_xml_skip_ws_and_comments(p, end);
        if (!p) {
            return -1;
        }
        const char *lt = (const char *)memchr(p, '<', (size_t)(end - p));
        if (!lt) {
            break;
        }
        p = lt;
        if ((size_t)(end - p) >= 4u && memcmp(p, "<!--", 4u) == 0) {
            const char *ce = lhook_xml_find_str(p + 4, end, "-->");
            if (!ce) {
                return -1;
            }
            p = ce + 3;
            continue;
        }
        if ((size_t)(end - p) >= 2u && (p[1] == '?' || p[1] == '!')) {
            const char *gt = lhook_xml_find_tag_end(p + 2, end);
            if (!gt) {
                return -1;
            }
            p = gt + 1;
            continue;
        }

        const char *gt = lhook_xml_find_tag_end(p + 1, end);
        if (!gt) {
            return -1;
        }
        const char *tag_start = p + 1;
        int is_close = 0;
        if (tag_start < gt && *tag_start == '/') {
            is_close = 1;
            tag_start++;
        }
        while (tag_start < gt && lhook_xml_is_ws(*tag_start)) {
            tag_start++;
        }
        const char *name_end = tag_start;
        while (name_end < gt && !lhook_xml_is_ws(*name_end) && *name_end != '/') {
            name_end++;
        }
        size_t name_len = (size_t)(name_end - tag_start);
        int self_closing = (!is_close && gt > tag_start && gt[-1] == '/');

        p = gt + 1;

        if (!is_close && name_len == 5u && memcmp(tag_start, "plist", 5u) == 0) {
            saw_plist = 1;
            expect_bundle_id_string = 0;
            continue;
        }
        if (!saw_plist) {
            expect_bundle_id_string = 0;
            continue;
        }
        if (!is_close && name_len == 4u && memcmp(tag_start, "dict", 4u) == 0) {
            if (expect_bundle_id_string) {
                return -1;
            }
            if (!self_closing) {
                dict_depth++;
            }
            continue;
        }
        if (is_close && name_len == 4u && memcmp(tag_start, "dict", 4u) == 0) {
            if (expect_bundle_id_string) {
                return -1;
            }
            if (dict_depth > 0) {
                dict_depth--;
            }
            if (dict_depth == 0) {
                break;
            }
            continue;
        }

        if (dict_depth != 1) {
            continue;
        }

        if (!is_close && !self_closing && name_len == 3u && memcmp(tag_start, "key", 3u) == 0) {
            const char *close_key = lhook_xml_find_str(p, end, "</key>");
            if (!close_key) {
                return -1;
            }
            if (memchr(p, '<', (size_t)(close_key - p)) != NULL) {
                return -1;
            }
            const char *ks = p;
            const char *ke = close_key;
            while (ks < ke && lhook_xml_is_ws(*ks)) ks++;
            while (ke > ks && lhook_xml_is_ws(ke[-1])) ke--;
            expect_bundle_id_string = ((size_t)(ke - ks) == 18u &&
                                       memcmp(ks, "CFBundleIdentifier", 18u) == 0);
            p = close_key + 6;
            continue;
        }

        if (expect_bundle_id_string) {
            if (!is_close && !self_closing && name_len == 6u && memcmp(tag_start, "string", 6u) == 0) {
                const char *close_str = lhook_xml_find_str(p, end, "</string>");
                if (!close_str) {
                    return -1;
                }
                if (memchr(p, '<', (size_t)(close_str - p)) != NULL) {
                    return -1;
                }
                const char *vs = p;
                const char *ve = close_str;
                while (vs < ve && lhook_xml_is_ws(*vs)) vs++;
                while (ve > vs && lhook_xml_is_ws(ve[-1])) ve--;
                size_t vlen = (size_t)(ve - vs);
                if (vlen == 0 || vlen >= id_size) {
                    return -1;
                }
                for (size_t i = 0; i < vlen; i++) {
                    uint8_t c = (uint8_t)vs[i];
                    if (c < 0x20u || c == 0x7Fu) {
                        return -1;
                    }
                }
                memcpy(id_out, vs, vlen);
                id_out[vlen] = '\0';
                return 0;
            }
            /* Value for CFBundleIdentifier was non-string or empty <string/>. */
            return -1;
        }
    }
    return -1;
}

/* Read CFBundleIdentifier from <bundle_path>/Info.plist (XML or bplist00).
 * Rejects symlinks, missing files, >256KB files, and malformed/truncated plists.
 * Returns 0 on success, -1 on failure.
 */
static inline int lhook_read_bundle_id(const char *bundle_path, char *id_out, size_t id_size) {
    if (!bundle_path || bundle_path[0] == '\0' || !id_out || id_size == 0 ||
        l8_jbroot_path_has_dotdot(bundle_path)) {
        errno = EINVAL;
        return -1;
    }

    char plist_path[L8_JBROOT_SCRATCH_MAX];
    if (l8_jbroot_join(plist_path, sizeof(plist_path), bundle_path, "Info.plist") != 0) {
        return -1;
    }

    size_t len = 0;
    char *raw = lhook_read_bounded_regular(plist_path, LHOOK_PLIST_MAX_BYTES, 0, 0, NULL, &len);
    if (!raw) {
        return -1;
    }

    int rc;
    if (len >= 8u && memcmp(raw, "bplist00", 8u) == 0) {
        rc = lhook_bplist_read_bundle_id((const uint8_t *)raw, len, id_out, id_size);
    } else {
        rc = lhook_xml_read_bundle_id(raw, len, id_out, id_size);
    }
    free(raw);
    return rc;
}

static inline int lhook_bl_require_root(void) {
#if defined(LHOOK_BLACKLIST_SKIP_UID_CHECK) || defined(L8_JBROOT_SKIP_UID_CHECK)
    return 0;
#else
    return 1;
#endif
}

static inline int lhook_bl_parse_into_cache_locked(const char *jbroot, const char *bl_path) {
    struct stat st;
    if (lstat(bl_path, &st) != 0) {
        lhook_bl_cache_clear_locked();
        return (errno == ENOENT || errno == ENOTDIR) ? 0 : -1;
    }
    if (!S_ISREG(st.st_mode) ||
        (lhook_bl_require_root() && st.st_uid != 0) ||
        (st.st_mode & (S_IWGRP | S_IWOTH)) != 0 ||
        st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)LHOOK_BLACKLIST_MAX_BYTES) {
        lhook_bl_cache_clear_locked();
        return -1;
    }

    if (g_lhook_bl_cache.valid &&
        strcmp(g_lhook_bl_cache.jbroot, jbroot) == 0 &&
        g_lhook_bl_cache.dev == st.st_dev &&
        g_lhook_bl_cache.ino == st.st_ino &&
        g_lhook_bl_cache.size == st.st_size &&
        g_lhook_bl_cache.mtime.tv_sec == st.st_mtimespec.tv_sec &&
        g_lhook_bl_cache.mtime.tv_nsec == st.st_mtimespec.tv_nsec &&
        g_lhook_bl_cache.ctime.tv_sec == st.st_ctimespec.tv_sec &&
        g_lhook_bl_cache.ctime.tv_nsec == st.st_ctimespec.tv_nsec) {
        return 0;
    }

    struct stat fst;
    size_t raw_len = 0;
    char *raw = lhook_read_bounded_regular(bl_path, LHOOK_BLACKLIST_MAX_BYTES,
                                           lhook_bl_require_root(), 1, &fst, &raw_len);
    if (!raw) {
        lhook_bl_cache_clear_locked();
        return -1;
    }
    if (memchr(raw, '\0', raw_len) != NULL) {
        free(raw);
        lhook_bl_cache_clear_locked();
        return -1;
    }

    size_t cap = 16u;
    struct lhook_bl_entry *entries =
        (struct lhook_bl_entry *)calloc(cap, sizeof(struct lhook_bl_entry));
    if (!entries) {
        free(raw);
        lhook_bl_cache_clear_locked();
        return -1;
    }

    size_t count = 0;
    int has_bundle_ids = 0;
    char *cur = raw;
    char *end = raw + raw_len;
    while (cur < end) {
        char *nl = (char *)memchr(cur, '\n', (size_t)(end - cur));
        char *line_end = nl ? nl : end;
        char *next = nl ? (nl + 1) : end;

        char *s = cur;
        while (s < line_end && (*s == ' ' || *s == '\t')) s++;
        if (s < line_end && *s != '#' && *s != '\r') {
            char *e = line_end;
            while (e > s && (e[-1] == '\r' || e[-1] == ' ' || e[-1] == '\t')) e--;
            if (e > s) {
                *e = '\0';
                if (count == cap) {
                    size_t new_cap = cap * 2u;
                    struct lhook_bl_entry *grown = (struct lhook_bl_entry *)realloc(
                        entries, new_cap * sizeof(struct lhook_bl_entry));
                    if (!grown) {
                        free(entries);
                        free(raw);
                        lhook_bl_cache_clear_locked();
                        return -1;
                    }
                    entries = grown;
                    cap = new_cap;
                }
                size_t elen = (size_t)(e - s);
                uint8_t is_path = (s[0] == '/') ? 1u : 0u;
                uint8_t is_app = (!is_path && elen > 4u &&
                                  memcmp(s + elen - 4u, ".app", 4u) == 0) ? 1u : 0u;
                if (!is_path) {
                    has_bundle_ids = 1;
                }
                entries[count].text = s;
                entries[count].len = elen;
                entries[count].is_path = is_path;
                entries[count].is_app = is_app;
                count++;
            }
        }
        cur = next;
    }

    lhook_bl_cache_clear_locked();
    if (l8_jbroot_copy_out(g_lhook_bl_cache.jbroot, sizeof(g_lhook_bl_cache.jbroot),
                           jbroot, strlen(jbroot)) != 0) {
        free(entries);
        free(raw);
        return -1;
    }
    g_lhook_bl_cache.valid = 1;
    g_lhook_bl_cache.dev = fst.st_dev;
    g_lhook_bl_cache.ino = fst.st_ino;
    g_lhook_bl_cache.size = fst.st_size;
    g_lhook_bl_cache.mtime = fst.st_mtimespec;
    g_lhook_bl_cache.ctime = fst.st_ctimespec;
    g_lhook_bl_cache.raw = raw;
    g_lhook_bl_cache.entries = entries;
    g_lhook_bl_cache.count = count;
    g_lhook_bl_cache.has_bundle_id_entries = has_bundle_ids;
    return 0;
}

/* ----------------------------------------- RootHideConfig.plist parser */

static inline int lhook_rhcfg_append_entry(struct lhook_rhcfg_entry **entries,
                                           size_t *count, size_t *cap,
                                           const char *bundle_id, uint8_t blacklisted) {
    if (!bundle_id || bundle_id[0] == '\0') {
        return 0;
    }
    for (size_t i = 0; i < *count; i++) {
        if (strcmp((*entries)[i].bundle_id, bundle_id) == 0) {
            (*entries)[i].blacklisted = blacklisted;
            return 0;
        }
    }
    if (*count == *cap) {
        size_t new_cap = (*cap == 0) ? 16u : (*cap * 2u);
        if (new_cap > 4096u) {
            return -1;
        }
        struct lhook_rhcfg_entry *grown = (struct lhook_rhcfg_entry *)realloc(
            *entries, new_cap * sizeof(struct lhook_rhcfg_entry));
        if (!grown) {
            return -1;
        }
        *entries = grown;
        *cap = new_cap;
    }
    char *dup = strdup(bundle_id);
    if (!dup) {
        return -1;
    }
    (*entries)[*count].bundle_id = dup;
    (*entries)[*count].blacklisted = blacklisted;
    (*count)++;
    return 0;
}

static inline int lhook_bplist_read_bool_val(const uint8_t *buf, size_t limit, size_t val_off,
                                             int *out_bool) {
    if (val_off >= limit) {
        return -1;
    }
    uint8_t marker = buf[val_off];
    if (marker == 0x08u) {
        *out_bool = 0;
        return 0;
    }
    if (marker == 0x09u) {
        *out_bool = 1;
        return 0;
    }
    if ((marker & 0xF0u) == 0x10u) {
        uint8_t pow2 = marker & 0x0Fu;
        if (pow2 > 3u) {
            return -1;
        }
        size_t nbytes = (size_t)1u << pow2;
        if (nbytes > limit - (val_off + 1u)) {
            return -1;
        }
        uint64_t val = lhook_bplist_read_be(buf + val_off + 1u, nbytes);
        *out_bool = (val != 0u) ? 1 : 0;
        return 0;
    }
    return -1;
}

static inline int lhook_bplist_parse_rhcfg(const uint8_t *buf, size_t len,
                                           int *out_disabled, int *out_whitelist,
                                           struct lhook_rhcfg_entry **out_entries,
                                           size_t *out_count) {
    *out_disabled = 0;
    *out_whitelist = 0;
    *out_entries = NULL;
    *out_count = 0;

    if (len < 40u || memcmp(buf, "bplist00", 8u) != 0) {
        return -1;
    }
    size_t trailer_off = len - 32u;
    uint8_t offset_int_size = buf[trailer_off + 6u];
    uint8_t object_ref_size = buf[trailer_off + 7u];
    if (offset_int_size == 0u || offset_int_size > 8u ||
        object_ref_size == 0u || object_ref_size > 8u) {
        return -1;
    }

    uint64_t num_objects = lhook_bplist_read_be(buf + trailer_off + 8u, 8u);
    uint64_t top_object = lhook_bplist_read_be(buf + trailer_off + 16u, 8u);
    uint64_t offset_table_off_u64 = lhook_bplist_read_be(buf + trailer_off + 24u, 8u);
    if (num_objects == 0u || num_objects > 65536u || top_object >= num_objects) {
        return -1;
    }
    if (offset_table_off_u64 < 8u || offset_table_off_u64 >= (uint64_t)trailer_off) {
        return -1;
    }
    size_t offset_table_off = (size_t)offset_table_off_u64;
    if (num_objects * (uint64_t)offset_int_size > (uint64_t)(trailer_off - offset_table_off)) {
        return -1;
    }

    size_t top_off = lhook_bplist_obj_offset(buf, offset_table_off, offset_int_size,
                                             num_objects, top_object);
    if (top_off == 0 || (buf[top_off] & 0xF0u) != 0xD0u) {
        return -1;
    }

    size_t count = 0;
    size_t entries_pos = top_off + 1u;
    if (lhook_bplist_read_len(buf, offset_table_off, entries_pos,
                              buf[top_off] & 0x0Fu, &count, &entries_pos) != 0) {
        return -1;
    }
    if (count > (offset_table_off - entries_pos) / (2u * (size_t)object_ref_size)) {
        return -1;
    }

    struct lhook_rhcfg_entry *entries = NULL;
    size_t ecount = 0;
    size_t ecap = 0;
    char keybuf[256];
    char subkey[256];

    for (size_t i = 0; i < count; i++) {
        uint64_t kref = lhook_bplist_read_be(
            buf + entries_pos + i * (size_t)object_ref_size, object_ref_size);
        uint64_t vref = lhook_bplist_read_be(
            buf + entries_pos + (count + i) * (size_t)object_ref_size, object_ref_size);
        if (kref >= num_objects || vref >= num_objects) {
            goto fail;
        }
        size_t koff = lhook_bplist_obj_offset(buf, offset_table_off, offset_int_size,
                                              num_objects, kref);
        size_t voff = lhook_bplist_obj_offset(buf, offset_table_off, offset_int_size,
                                              num_objects, vref);
        if (koff == 0 || voff == 0) {
            goto fail;
        }
        if (lhook_bplist_extract_string(buf, offset_table_off, koff, keybuf, sizeof(keybuf)) != 0) {
            continue;
        }

        if (strcmp(keybuf, "blacklistDisabled") == 0) {
            int b = 0;
            if (lhook_bplist_read_bool_val(buf, offset_table_off, voff, &b) == 0) {
                *out_disabled = b;
            }
        } else if ((strcmp(keybuf, "appconfig") == 0 || strcmp(keybuf, "settings") == 0) &&
                   (buf[voff] & 0xF0u) == 0xD0u) {
            int is_appconfig = (strcmp(keybuf, "appconfig") == 0);
            size_t sub_count = 0;
            size_t sub_pos = voff + 1u;
            if (lhook_bplist_read_len(buf, offset_table_off, sub_pos,
                                      buf[voff] & 0x0Fu, &sub_count, &sub_pos) != 0) {
                goto fail;
            }
            if (sub_count > (offset_table_off - sub_pos) / (2u * (size_t)object_ref_size)) {
                goto fail;
            }
            for (size_t j = 0; j < sub_count; j++) {
                uint64_t skref = lhook_bplist_read_be(
                    buf + sub_pos + j * (size_t)object_ref_size, object_ref_size);
                uint64_t svref = lhook_bplist_read_be(
                    buf + sub_pos + (sub_count + j) * (size_t)object_ref_size, object_ref_size);
                if (skref >= num_objects || svref >= num_objects) {
                    goto fail;
                }
                size_t skoff = lhook_bplist_obj_offset(buf, offset_table_off, offset_int_size,
                                                       num_objects, skref);
                size_t svoff = lhook_bplist_obj_offset(buf, offset_table_off, offset_int_size,
                                                       num_objects, svref);
                if (skoff == 0 || svoff == 0) {
                    goto fail;
                }
                if (lhook_bplist_extract_string(buf, offset_table_off, skoff,
                                                subkey, sizeof(subkey)) != 0) {
                    continue;
                }
                int bval = 0;
                if (lhook_bplist_read_bool_val(buf, offset_table_off, svoff, &bval) != 0) {
                    continue;
                }
                if (is_appconfig) {
                    if (lhook_rhcfg_append_entry(&entries, &ecount, &ecap,
                                                 subkey, bval ? 1u : 0u) != 0) {
                        goto fail;
                    }
                } else if (strcmp(subkey, "whitelistMode") == 0) {
                    *out_whitelist = bval;
                }
            }
        }
    }

    *out_entries = entries;
    *out_count = ecount;
    return 0;

fail:
    for (size_t i = 0; i < ecount; i++) {
        free(entries[i].bundle_id);
    }
    free(entries);
    return -1;
}

static inline int lhook_xml_parse_rhcfg(const char *buf, size_t len,
                                        int *out_disabled, int *out_whitelist,
                                        struct lhook_rhcfg_entry **out_entries,
                                        size_t *out_count) {
    *out_disabled = 0;
    *out_whitelist = 0;
    *out_entries = NULL;
    *out_count = 0;

    if (len == 0 || memchr(buf, '\0', len) != NULL) {
        return -1;
    }
    const char *p = buf;
    const char *end = buf + len;
    if (len >= 3u && (uint8_t)p[0] == 0xEFu && (uint8_t)p[1] == 0xBBu && (uint8_t)p[2] == 0xBFu) {
        p += 3;
    }
    p = lhook_xml_skip_ws_and_comments(p, end);
    if (!p || p >= end || *p != '<') {
        return -1;
    }

    int saw_plist = 0;
    int dict_depth = 0;
    int array_depth = 0;
    /* section: 0=none/other, 1=appconfig, 2=settings */
    int section = 0;
    char top_key[64] = {0};
    char sub_key[256] = {0};
    int have_top_key = 0;
    int have_sub_key = 0;

    struct lhook_rhcfg_entry *entries = NULL;
    size_t ecount = 0;
    size_t ecap = 0;

    while (p < end) {
        p = lhook_xml_skip_ws_and_comments(p, end);
        if (!p) {
            goto fail;
        }
        const char *lt = (const char *)memchr(p, '<', (size_t)(end - p));
        if (!lt) {
            break;
        }
        p = lt;
        if ((size_t)(end - p) >= 4u && memcmp(p, "<!--", 4u) == 0) {
            const char *ce = lhook_xml_find_str(p + 4, end, "-->");
            if (!ce) goto fail;
            p = ce + 3;
            continue;
        }
        if ((size_t)(end - p) >= 2u && (p[1] == '?' || p[1] == '!')) {
            const char *gt = lhook_xml_find_tag_end(p + 2, end);
            if (!gt) goto fail;
            p = gt + 1;
            continue;
        }

        const char *gt = lhook_xml_find_tag_end(p + 1, end);
        if (!gt) goto fail;

        const char *tag_start = p + 1;
        int is_close = 0;
        if (tag_start < gt && *tag_start == '/') {
            is_close = 1;
            tag_start++;
        }
        while (tag_start < gt && lhook_xml_is_ws(*tag_start)) tag_start++;
        const char *name_end = tag_start;
        while (name_end < gt && !lhook_xml_is_ws(*name_end) && *name_end != '/') name_end++;
        size_t name_len = (size_t)(name_end - tag_start);
        int self_closing = (!is_close && gt > tag_start && gt[-1] == '/');
        p = gt + 1;

        if (!is_close && name_len == 5u && memcmp(tag_start, "plist", 5u) == 0) {
            saw_plist = 1;
            continue;
        }
        if (!saw_plist) {
            continue;
        }

        if (name_len == 5u && memcmp(tag_start, "array", 5u) == 0) {
            if (!is_close && !self_closing) {
                array_depth++;
            } else if (is_close && array_depth > 0) {
                array_depth--;
            }
            if (dict_depth == 1 && array_depth == 0) have_top_key = 0;
            if (dict_depth == 2 && array_depth == 0) have_sub_key = 0;
            continue;
        }

        if (name_len == 4u && memcmp(tag_start, "dict", 4u) == 0) {
            if (!is_close) {
                if (self_closing) {
                    if (dict_depth == 1 && array_depth == 0) have_top_key = 0;
                    if (dict_depth == 2 && array_depth == 0) have_sub_key = 0;
                } else {
                    if (dict_depth == 1 && array_depth == 0 && have_top_key) {
                        if (strcmp(top_key, "appconfig") == 0) section = 1;
                        else if (strcmp(top_key, "settings") == 0) section = 2;
                        else section = 0;
                        have_top_key = 0;
                    } else if (dict_depth >= 2) {
                        have_sub_key = 0;
                    }
                    dict_depth++;
                }
            } else {
                if (dict_depth == 2 && array_depth == 0) {
                    section = 0;
                    have_sub_key = 0;
                }
                if (dict_depth > 0) dict_depth--;
                if (dict_depth == 0) break;
            }
            continue;
        }

        if (array_depth > 0) {
            continue;
        }

        if (!is_close && !self_closing && name_len == 3u && memcmp(tag_start, "key", 3u) == 0) {
            const char *close_key = lhook_xml_find_str(p, end, "</key>");
            if (!close_key) goto fail;
            if (memchr(p, '<', (size_t)(close_key - p)) != NULL) goto fail;
            const char *ks = p;
            const char *ke = close_key;
            while (ks < ke && lhook_xml_is_ws(*ks)) ks++;
            while (ke > ks && lhook_xml_is_ws(ke[-1])) ke--;
            size_t klen = (size_t)(ke - ks);
            p = close_key + 6;

            if (dict_depth == 1) {
                if (klen > 0 && klen < sizeof(top_key)) {
                    memcpy(top_key, ks, klen);
                    top_key[klen] = '\0';
                    have_top_key = 1;
                } else {
                    have_top_key = 0;
                }
            } else if (dict_depth == 2 && section != 0) {
                if (klen > 0 && klen < sizeof(sub_key)) {
                    memcpy(sub_key, ks, klen);
                    sub_key[klen] = '\0';
                    have_sub_key = 1;
                } else {
                    have_sub_key = 0;
                }
            }
            continue;
        }

        int is_bool_val = 0;
        int bool_val = 0;
        if (!is_close && name_len == 4u && memcmp(tag_start, "true", 4u) == 0) {
            is_bool_val = 1;
            bool_val = 1;
        } else if (!is_close && name_len == 5u && memcmp(tag_start, "false", 5u) == 0) {
            is_bool_val = 1;
            bool_val = 0;
        } else if (!is_close && !self_closing &&
                   name_len == 7u && memcmp(tag_start, "integer", 7u) == 0) {
            const char *close_int = lhook_xml_find_str(p, end, "</integer>");
            if (!close_int) goto fail;
            const char *vs = p;
            const char *ve = close_int;
            while (vs < ve && lhook_xml_is_ws(*vs)) vs++;
            while (ve > vs && lhook_xml_is_ws(ve[-1])) ve--;
            is_bool_val = 1;
            bool_val = !((size_t)(ve - vs) == 1u && vs[0] == '0');
            p = close_int + 10;
        }

        if (is_bool_val) {
            if (dict_depth == 1 && have_top_key) {
                if (strcmp(top_key, "blacklistDisabled") == 0) {
                    *out_disabled = bool_val;
                }
                have_top_key = 0;
            } else if (dict_depth == 2 && have_sub_key) {
                if (section == 1) {
                    if (lhook_rhcfg_append_entry(&entries, &ecount, &ecap,
                                                 sub_key, bool_val ? 1u : 0u) != 0) {
                        goto fail;
                    }
                } else if (section == 2 && strcmp(sub_key, "whitelistMode") == 0) {
                    *out_whitelist = bool_val;
                }
                have_sub_key = 0;
            }
            continue;
        }

        /* Any other non-dict value tag clears pending key at current depth. */
        if (!is_close) {
            if (dict_depth == 1) have_top_key = 0;
            if (dict_depth == 2) have_sub_key = 0;
        }
    }

    if (!saw_plist) {
        goto fail;
    }
    *out_entries = entries;
    *out_count = ecount;
    return 0;

fail:
    for (size_t i = 0; i < ecount; i++) {
        free(entries[i].bundle_id);
    }
    free(entries);
    return -1;
}

static inline int lhook_rhcfg_uid_allowed(uid_t uid) {
    if (!lhook_bl_require_root()) {
        return 1;
    }
    /* RootHideConfig.plist is written by root (CLI/lhookctl) or mobile (501, RootHideManagerApp). */
    return uid == 0u || uid == 501u;
}

static inline int lhook_rhcfg_parse_into_cache_locked(const char *jbroot, const char *cfg_path) {
    struct stat st;
    if (lstat(cfg_path, &st) != 0) {
        lhook_rhcfg_cache_clear_locked();
        return (errno == ENOENT || errno == ENOTDIR) ? 0 : -1;
    }
    if (!S_ISREG(st.st_mode) ||
        !lhook_rhcfg_uid_allowed(st.st_uid) ||
        (st.st_mode & S_IWOTH) != 0 ||
        st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)LHOOK_RHCONFIG_MAX_BYTES) {
        lhook_rhcfg_cache_clear_locked();
        return -1;
    }

    if (g_lhook_rhcfg_cache.valid &&
        strcmp(g_lhook_rhcfg_cache.jbroot, jbroot) == 0 &&
        g_lhook_rhcfg_cache.dev == st.st_dev &&
        g_lhook_rhcfg_cache.ino == st.st_ino &&
        g_lhook_rhcfg_cache.size == st.st_size &&
        g_lhook_rhcfg_cache.mtime.tv_sec == st.st_mtimespec.tv_sec &&
        g_lhook_rhcfg_cache.mtime.tv_nsec == st.st_mtimespec.tv_nsec &&
        g_lhook_rhcfg_cache.ctime.tv_sec == st.st_ctimespec.tv_sec &&
        g_lhook_rhcfg_cache.ctime.tv_nsec == st.st_ctimespec.tv_nsec) {
        return 0;
    }

    struct stat fst;
    size_t raw_len = 0;
    char *raw = lhook_read_bounded_regular(cfg_path, LHOOK_RHCONFIG_MAX_BYTES, 0, 0, &fst, &raw_len);
    if (!raw) {
        lhook_rhcfg_cache_clear_locked();
        return -1;
    }
    if (!lhook_rhcfg_uid_allowed(fst.st_uid) || (fst.st_mode & S_IWOTH) != 0) {
        free(raw);
        lhook_rhcfg_cache_clear_locked();
        return -1;
    }

    int disabled = 0;
    int whitelist = 0;
    struct lhook_rhcfg_entry *entries = NULL;
    size_t count = 0;
    int rc;
    if (raw_len >= 8u && memcmp(raw, "bplist00", 8u) == 0) {
        rc = lhook_bplist_parse_rhcfg((const uint8_t *)raw, raw_len,
                                      &disabled, &whitelist, &entries, &count);
    } else {
        rc = lhook_xml_parse_rhcfg(raw, raw_len, &disabled, &whitelist, &entries, &count);
    }
    free(raw);
    if (rc != 0) {
        lhook_rhcfg_cache_clear_locked();
        return -1;
    }

    lhook_rhcfg_cache_clear_locked();
    if (l8_jbroot_copy_out(g_lhook_rhcfg_cache.jbroot, sizeof(g_lhook_rhcfg_cache.jbroot),
                           jbroot, strlen(jbroot)) != 0) {
        for (size_t i = 0; i < count; i++) free(entries[i].bundle_id);
        free(entries);
        return -1;
    }
    g_lhook_rhcfg_cache.valid = 1;
    g_lhook_rhcfg_cache.present = 1;
    g_lhook_rhcfg_cache.dev = fst.st_dev;
    g_lhook_rhcfg_cache.ino = fst.st_ino;
    g_lhook_rhcfg_cache.size = fst.st_size;
    g_lhook_rhcfg_cache.mtime = fst.st_mtimespec;
    g_lhook_rhcfg_cache.ctime = fst.st_ctimespec;
    g_lhook_rhcfg_cache.blacklist_disabled = disabled;
    g_lhook_rhcfg_cache.whitelist_mode = whitelist;
    g_lhook_rhcfg_cache.entries = entries;
    g_lhook_rhcfg_cache.count = count;
    return 0;
}

static inline int lhook_eval_bundle_id_locked(const char *bundle_id, int is_removable_app) {
    if (g_lhook_bl_cache.valid) {
        for (size_t i = 0; i < g_lhook_bl_cache.count; i++) {
            const struct lhook_bl_entry *ent = &g_lhook_bl_cache.entries[i];
            if (!ent->is_path && strcmp(bundle_id, ent->text) == 0) {
                return 1;
            }
        }
    }

    if (lhook_is_builtin_exempt_bundle_id(bundle_id)) {
        return 0;
    }

    if (!g_lhook_rhcfg_cache.valid || !g_lhook_rhcfg_cache.present ||
        g_lhook_rhcfg_cache.blacklist_disabled) {
        return 0;
    }

    for (size_t i = 0; i < g_lhook_rhcfg_cache.count; i++) {
        if (strcmp(g_lhook_rhcfg_cache.entries[i].bundle_id, bundle_id) == 0) {
            return g_lhook_rhcfg_cache.entries[i].blacklisted ? 1 : 0;
        }
    }

    if (g_lhook_rhcfg_cache.whitelist_mode && is_removable_app &&
        strncmp(bundle_id, "com.apple.", 10u) != 0) {
        return 1;
    }

    return 0;
}

/* Query whether a CFBundleIdentifier is blacklisted by etc/roothide.blacklist
 * or RootHideConfig.plist (including whitelistMode for non-Apple, non-exempt IDs).
 */
static inline int lhook_is_bundle_id_blacklisted(const char *bundle_id, const char *jbroot) {
    if (!bundle_id || bundle_id[0] == '\0' || !jbroot || jbroot[0] == '\0') {
        return 0;
    }
    char bl_path[L8_JBROOT_SCRATCH_MAX];
    char cfg_path[L8_JBROOT_SCRATCH_MAX];
    int have_bl = (l8_jbroot_join(bl_path, sizeof(bl_path), jbroot, LHOOK_BLACKLIST_REL) == 0);
    int have_cfg = (l8_jbroot_join(cfg_path, sizeof(cfg_path), jbroot, LHOOK_RHCONFIG_REL) == 0);

    pthread_mutex_lock(&g_lhook_bl_mutex);
    if (have_bl) (void)lhook_bl_parse_into_cache_locked(jbroot, bl_path);
    if (have_cfg) (void)lhook_rhcfg_parse_into_cache_locked(jbroot, cfg_path);
    int res = lhook_eval_bundle_id_locked(bundle_id, 1);
    pthread_mutex_unlock(&g_lhook_bl_mutex);
    return res;
}

static inline int lhook_get_blacklist_summary(const char *jbroot, struct lhook_bl_summary *out) {
    if (!jbroot || jbroot[0] == '\0' || !out) {
        errno = EINVAL;
        return -1;
    }
    memset(out, 0, sizeof(*out));
    char bl_path[L8_JBROOT_SCRATCH_MAX];
    char cfg_path[L8_JBROOT_SCRATCH_MAX];
    int have_bl = (l8_jbroot_join(bl_path, sizeof(bl_path), jbroot, LHOOK_BLACKLIST_REL) == 0);
    int have_cfg = (l8_jbroot_join(cfg_path, sizeof(cfg_path), jbroot, LHOOK_RHCONFIG_REL) == 0);

    pthread_mutex_lock(&g_lhook_bl_mutex);
    if (have_bl) (void)lhook_bl_parse_into_cache_locked(jbroot, bl_path);
    if (have_cfg) (void)lhook_rhcfg_parse_into_cache_locked(jbroot, cfg_path);
    if (g_lhook_bl_cache.valid) {
        out->text_count = (int)g_lhook_bl_cache.count;
    }
    if (g_lhook_rhcfg_cache.valid && g_lhook_rhcfg_cache.present) {
        out->plist_present = 1;
        out->blacklist_disabled = g_lhook_rhcfg_cache.blacklist_disabled;
        out->whitelist_mode = g_lhook_rhcfg_cache.whitelist_mode;
        for (size_t i = 0; i < g_lhook_rhcfg_cache.count; i++) {
            if (g_lhook_rhcfg_cache.entries[i].blacklisted) {
                out->plist_blacklisted_count++;
            } else {
                out->plist_allowed_count++;
            }
        }
    }
    pthread_mutex_unlock(&g_lhook_bl_mutex);
    return 0;
}

/* Check whether exec_path matches <jbroot>/etc/roothide.blacklist OR
 * <jbroot>/var/mobile/Library/RootHide/RootHideConfig.plist by:
 * - exact executable path (/...)
 * - .app basename (Foo.app)
 * - CFBundleIdentifier read from <bundle>/Info.plist (XML or bplist00)
 * - whitelistMode for non-Apple, non-exempt removable apps
 * Returns 1 if blacklisted, 0 otherwise (fail-safe).
 */
static inline int lhook_is_blacklisted(const char *exec_path, const char *jbroot) {
    if (!exec_path || exec_path[0] == '\0' || !jbroot || jbroot[0] == '\0') {
        return 0;
    }

    char bl_path[L8_JBROOT_SCRATCH_MAX];
    char cfg_path[L8_JBROOT_SCRATCH_MAX];
    int have_bl = (l8_jbroot_join(bl_path, sizeof(bl_path), jbroot, LHOOK_BLACKLIST_REL) == 0);
    int have_cfg = (l8_jbroot_join(cfg_path, sizeof(cfg_path), jbroot, LHOOK_RHCONFIG_REL) == 0);
    if (!have_bl && !have_cfg) {
        return 0;
    }

    char bundle_path[L8_JBROOT_SCRATCH_MAX];
    char app_name[256];
    int has_bundle = (lhook_extract_app_bundle(exec_path, bundle_path, sizeof(bundle_path),
                                               app_name, sizeof(app_name)) == 0);

    pthread_mutex_lock(&g_lhook_bl_mutex);
    if (have_bl) (void)lhook_bl_parse_into_cache_locked(jbroot, bl_path);
    if (have_cfg) (void)lhook_rhcfg_parse_into_cache_locked(jbroot, cfg_path);

    if (g_lhook_bl_cache.valid && g_lhook_bl_cache.count > 0) {
        for (size_t i = 0; i < g_lhook_bl_cache.count; i++) {
            const struct lhook_bl_entry *ent = &g_lhook_bl_cache.entries[i];
            if (ent->is_path && strcmp(exec_path, ent->text) == 0) {
                pthread_mutex_unlock(&g_lhook_bl_mutex);
                return 1;
            }
            if (has_bundle && ent->is_app && strcmp(app_name, ent->text) == 0) {
                pthread_mutex_unlock(&g_lhook_bl_mutex);
                return 1;
            }
        }
    }

    int whitelist_active = (g_lhook_rhcfg_cache.valid && g_lhook_rhcfg_cache.present &&
                            !g_lhook_rhcfg_cache.blacklist_disabled &&
                            g_lhook_rhcfg_cache.whitelist_mode);
    int need_plist_id = (g_lhook_bl_cache.valid && g_lhook_bl_cache.has_bundle_id_entries) ||
                        (g_lhook_rhcfg_cache.valid && g_lhook_rhcfg_cache.present &&
                         !g_lhook_rhcfg_cache.blacklist_disabled &&
                         (g_lhook_rhcfg_cache.count > 0 || g_lhook_rhcfg_cache.whitelist_mode));
    int check_bundle_id = (has_bundle && need_plist_id);
    pthread_mutex_unlock(&g_lhook_bl_mutex);

    if (!check_bundle_id) {
        return 0;
    }

    char bundle_id[256];
    if (lhook_read_bundle_id(bundle_path, bundle_id, sizeof(bundle_id)) != 0) {
        /* Fail closed in whitelist mode so an unreadable/oversized Info.plist
         * on a containerized app bundle never silently gets injected. */
        return whitelist_active ? 1 : 0;
    }

    pthread_mutex_lock(&g_lhook_bl_mutex);
    if (have_bl) (void)lhook_bl_parse_into_cache_locked(jbroot, bl_path);
    if (have_cfg) (void)lhook_rhcfg_parse_into_cache_locked(jbroot, cfg_path);
    int res = lhook_eval_bundle_id_locked(bundle_id, 1);
    pthread_mutex_unlock(&g_lhook_bl_mutex);
    return res;
}

#endif /* LITER8_LHOOK_BLACKLIST_H */
