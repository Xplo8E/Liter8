/* Shared pure-C99 runtime discovery and validation for Liter8 jailbreak roots.
 * Supports both default rootless (/private/var/jb) and RootHide
 * (/private/var/containers/Bundle/Application/.jbroot-<16-UPPERCASE-HEX>).
 *
 * Foundation-free and safe inside PID 1 launchd, System helpers, and
 * sandboxed TweakInject dylibs.
 */
#ifndef L8_JBROOT_H
#define L8_JBROOT_H

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>

#define L8_JBROOT_PREFIX      ".jbroot-"
#define L8_JBROOT_PREFIX_LEN  8
#define L8_JBROOT_HEX_LEN     16
#define L8_JBROOT_NAME_LEN    24  /* ".jbroot-" + 16 uppercase ASCII hex */

#ifndef L8_JBROOT_PATH_MAX
#define L8_JBROOT_PATH_MAX    256
#endif

#ifndef L8_JBROOT_ENV_ROOT
#define L8_JBROOT_ENV_ROOT    "__LHOOK_ROOT"
#endif

#ifndef L8_JBROOT_VAR_JB_PATH
#define L8_JBROOT_VAR_JB_PATH "/private/var/jb"
#endif

#ifndef L8_JBROOT_APPS_DIR
#define L8_JBROOT_APPS_DIR    "/private/var/containers/Bundle/Application"
#endif

#ifndef L8_JBROOT_APPGROUP_DIR
#define L8_JBROOT_APPGROUP_DIR "/private/var/mobile/Containers/Shared/AppGroup"
#endif

#ifdef PATH_MAX
#define L8_JBROOT_SCRATCH_MAX PATH_MAX
#else
#define L8_JBROOT_SCRATCH_MAX 1024
#endif

static inline size_t l8_jbroot_trimmed_len(const char *path) {
    size_t len = strlen(path);
    while (len > 1 && path[len - 1] == '/') {
        len--;
    }
    return len;
}

static inline int l8_jbroot_path_has_dotdot(const char *path) {
    const char *cur = path;
    while (*cur != '\0') {
        while (*cur == '/') {
            cur++;
        }
        if (*cur == '\0') {
            break;
        }
        const char *seg = cur;
        while (*cur != '\0' && *cur != '/') {
            cur++;
        }
        if ((size_t)(cur - seg) == 2u && seg[0] == '.' && seg[1] == '.') {
            return 1;
        }
    }
    return 0;
}

static inline int l8_jbroot_copy_out(char *out_buf, size_t out_size,
                                     const char *src, size_t src_len) {
    if (src_len >= out_size) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memmove(out_buf, src, src_len);
    out_buf[src_len] = '\0';
    return 0;
}

/* Upstream libroothide 64-bit XOR checksum: low byte equals XOR of bytes 1..7. */
static inline uint8_t l8_jbrand_checksum(uint64_t val) {
    return (uint8_t)(((val >> 8) ^ (val >> 16) ^ (val >> 24) ^
                      (val >> 32) ^ (val >> 40) ^ (val >> 48) ^
                      (val >> 56)) & 0xFFu);
}

static inline int l8_jbrand_is_valid(uint64_t val) {
    if (val == 0) {
        return 0;
    }
    return (uint8_t)(val & 0xFFu) == l8_jbrand_checksum(val);
}

/* Validate exact 24-byte ".jbroot-<16-UPPERCASE-HEX>" directory basename. */
static inline int l8_jbroot_is_valid_name(const char *name, uint64_t *out_jbrand) {
    if (!name) {
        return 0;
    }

    static const char k_prefix[] = L8_JBROOT_PREFIX;
    for (size_t i = 0; i < L8_JBROOT_PREFIX_LEN; i++) {
        if (name[i] != k_prefix[i]) {
            return 0;
        }
    }

    uint64_t val = 0;
    for (size_t i = 0; i < L8_JBROOT_HEX_LEN; i++) {
        char c = name[L8_JBROOT_PREFIX_LEN + i];
        uint64_t nibble;
        if (c >= '0' && c <= '9') {
            nibble = (uint64_t)(c - '0');
        } else if (c >= 'A' && c <= 'F') {
            nibble = (uint64_t)(c - 'A' + 10);
        } else {
            return 0;
        }
        val = (val << 4) | nibble;
    }

    if (name[L8_JBROOT_NAME_LEN] != '\0') {
        return 0;
    }
    if (!l8_jbrand_is_valid(val)) {
        return 0;
    }
    if (out_jbrand) {
        *out_jbrand = val;
    }
    return 1;
}

static inline int l8_jbroot_matches_apps_prefix(const char *path, const char *apps_dir) {
    size_t dir_len = l8_jbroot_trimmed_len(apps_dir);
    if (dir_len == 0 || (dir_len == 1 && apps_dir[0] == '/')) {
        return 0;
    }
    if (strncmp(path, apps_dir, dir_len) != 0) {
        return 0;
    }
    if (path[dir_len] != '/') {
        return 0;
    }
    return l8_jbroot_is_valid_name(path + dir_len + 1, NULL);
}

static inline int l8_jbroot_match_single_rootless(const char *path, const char *ref) {
    if (strcmp(path, ref) == 0) {
        return 1;
    }
    if (strncmp(ref, "/private/var/", 13) == 0 || strncmp(ref, "/private/tmp/", 13) == 0) {
        return strcmp(path, ref + 8) == 0;
    }
    if (strncmp(ref, "/var/", 5) == 0 || strncmp(ref, "/tmp/", 5) == 0) {
        return strncmp(path, "/private", 8) == 0 && strcmp(path + 8, ref) == 0;
    }
    return 0;
}

static inline int l8_jbroot_match_single_apps(const char *path, const char *apps_dir) {
    if (l8_jbroot_matches_apps_prefix(path, apps_dir)) {
        return 1;
    }
    if (strncmp(apps_dir, "/private/var/", 13) == 0 || strncmp(apps_dir, "/private/tmp/", 13) == 0) {
        return l8_jbroot_matches_apps_prefix(path, apps_dir + 8);
    }
    if (strncmp(apps_dir, "/var/", 5) == 0 || strncmp(apps_dir, "/tmp/", 5) == 0) {
        if (strncmp(path, "/private", 8) == 0) {
            return l8_jbroot_matches_apps_prefix(path + 8, apps_dir);
        }
    }
    return 0;
}

/* Validate a full jailbreak root path without hitting the filesystem. */
static inline int l8_jbroot_is_valid_path(const char *path, int *out_is_roothide) {
    if (!path || path[0] == '\0' || l8_jbroot_path_has_dotdot(path)) {
        return 0;
    }

    const char *const k_rootless_paths[] = {
        L8_JBROOT_VAR_JB_PATH,
        "/private/var/jb",
    };
    for (size_t i = 0; i < sizeof(k_rootless_paths) / sizeof(k_rootless_paths[0]); i++) {
        if (l8_jbroot_match_single_rootless(path, k_rootless_paths[i])) {
            if (out_is_roothide) {
                *out_is_roothide = 0;
            }
            return 1;
        }
    }

    const char *const k_apps_dirs[] = {
        L8_JBROOT_APPS_DIR,
        "/private/var/containers/Bundle/Application",
    };
    for (size_t i = 0; i < sizeof(k_apps_dirs) / sizeof(k_apps_dirs[0]); i++) {
        if (l8_jbroot_match_single_apps(path, k_apps_dirs[i])) {
            if (out_is_roothide) {
                *out_is_roothide = 1;
            }
            return 1;
        }
    }

    return 0;
}

/* Discover the active jailbreak root on disk, failing closed (EEXIST) if both
 * rootless and roothide roots or multiple valid .jbroot-* directories exist.
 */
static inline int l8_jbroot_discover(char *out_buf, size_t out_size, int *out_is_roothide) {
    if (!out_buf || out_size == 0) {
        errno = EINVAL;
        return -1;
    }

    struct stat st_jb;
    int has_rootless = 0;
    if (lstat(L8_JBROOT_VAR_JB_PATH, &st_jb) == 0) {
        if (S_ISDIR(st_jb.st_mode)) {
            has_rootless = 1;
        }
    } else if (errno != ENOENT && errno != ENOTDIR) {
        return -1;
    }

    int roothide_count = 0;
    char matched_path[L8_JBROOT_SCRATCH_MAX];
    size_t matched_len = 0;

    DIR *dir = opendir(L8_JBROOT_APPS_DIR);
    if (!dir) {
        if (errno != ENOENT) {
            return -1;
        }
    } else {
        size_t apps_len = l8_jbroot_trimmed_len(L8_JBROOT_APPS_DIR);
        size_t need_slash = (apps_len == 1 && L8_JBROOT_APPS_DIR[0] == '/') ? 0u : 1u;
        char candidate[L8_JBROOT_SCRATCH_MAX];

        for (;;) {
            errno = 0;
            struct dirent *ent = readdir(dir);
            if (!ent) {
                if (errno != 0) {
                    int saved = errno;
                    closedir(dir);
                    errno = saved;
                    return -1;
                }
                break;
            }
            if (!l8_jbroot_is_valid_name(ent->d_name, NULL)) {
                continue;
            }

            size_t cand_len = apps_len + need_slash + L8_JBROOT_NAME_LEN;
            if (cand_len >= sizeof(candidate)) {
                closedir(dir);
                errno = ENAMETOOLONG;
                return -1;
            }
            memcpy(candidate, L8_JBROOT_APPS_DIR, apps_len);
            if (need_slash) {
                candidate[apps_len] = '/';
            }
            memcpy(candidate + apps_len + need_slash, ent->d_name, L8_JBROOT_NAME_LEN + 1);

            struct stat st_rh;
            if (lstat(candidate, &st_rh) != 0) {
                continue;
            }
            if (!S_ISDIR(st_rh.st_mode)) {
                continue;
            }
#ifndef L8_JBROOT_SKIP_UID_CHECK
            if (st_rh.st_uid != 0) {
                continue;
            }
#endif
            roothide_count++;
            if (roothide_count == 1) {
                memcpy(matched_path, candidate, cand_len + 1);
                matched_len = cand_len;
            } else {
                closedir(dir);
                errno = EEXIST;
                return -1;
            }
        }
        closedir(dir);
    }

    if (has_rootless && roothide_count > 0) {
        errno = EEXIST;
        return -1;
    }
    if (roothide_count == 1) {
        if (l8_jbroot_copy_out(out_buf, out_size, matched_path, matched_len) != 0) {
            return -1;
        }
        if (out_is_roothide) {
            *out_is_roothide = 1;
        }
        return 0;
    }
    if (has_rootless) {
        size_t jb_len = l8_jbroot_trimmed_len(L8_JBROOT_VAR_JB_PATH);
        if (l8_jbroot_copy_out(out_buf, out_size, L8_JBROOT_VAR_JB_PATH, jb_len) != 0) {
            return -1;
        }
        if (out_is_roothide) {
            *out_is_roothide = 0;
        }
        return 0;
    }

    errno = ENOENT;
    return -1;
}

/* Extract the validated ".jbroot-<16-UPPERCASE-HEX>" basename from a RootHide
 * root path. Returns 0 on success, -1 (EINVAL/ENAMETOOLONG) for rootless or
 * invalid paths.
 */
static inline int l8_jbroot_basename(const char *jbroot, char *out_buf, size_t out_size) {
    if (!jbroot || jbroot[0] == '\0' || !out_buf || out_size == 0) {
        errno = EINVAL;
        return -1;
    }
    int is_rh = 0;
    if (!l8_jbroot_is_valid_path(jbroot, &is_rh) || !is_rh) {
        errno = EINVAL;
        return -1;
    }
    const char *slash = strrchr(jbroot, '/');
    const char *base = slash ? slash + 1 : jbroot;
    if (!l8_jbroot_is_valid_name(base, NULL)) {
        errno = EINVAL;
        return -1;
    }
    return l8_jbroot_copy_out(out_buf, out_size, base, L8_JBROOT_NAME_LEN);
}

/* Compute the matching secondary AppGroup data container path
 * (<L8_JBROOT_APPGROUP_DIR>/.jbroot-<16HEX>) without touching the filesystem.
 * Returns 0 on success, -1 for rootless/invalid roots or buffer overflow.
 */
static inline int l8_jbroot_secondary_path(const char *jbroot, char *out_buf, size_t out_size) {
    char base[L8_JBROOT_NAME_LEN + 1];
    if (l8_jbroot_basename(jbroot, base, sizeof(base)) != 0) {
        return -1;
    }
    size_t ag_len = l8_jbroot_trimmed_len(L8_JBROOT_APPGROUP_DIR);
    if (ag_len == 0) {
        errno = EINVAL;
        return -1;
    }
    size_t need_slash = (ag_len == 1 && L8_JBROOT_APPGROUP_DIR[0] == '/') ? 0u : 1u;
    size_t total = ag_len + need_slash + L8_JBROOT_NAME_LEN;
    if (total >= out_size) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(out_buf, L8_JBROOT_APPGROUP_DIR, ag_len);
    if (need_slash) {
        out_buf[ag_len] = '/';
    }
    memcpy(out_buf + ag_len + need_slash, base, L8_JBROOT_NAME_LEN + 1);
    return 0;
}

/* Discover and validate the matching secondary AppGroup container for a
 * RootHide root. Fails closed (EEXIST) if a foreign or duplicate .jbroot-*
 * entry exists in L8_JBROOT_APPGROUP_DIR, or if the matching entry is a
 * symlink, non-directory, or non-root-owned. Returns ENOENT when no secondary
 * AppGroup .jbroot-* exists (single-container backward compatibility).
 */
static inline int l8_jbroot_discover_secondary(const char *jbroot, char *out_buf, size_t out_size) {
    if (!out_buf || out_size == 0) {
        errno = EINVAL;
        return -1;
    }
    char expected_name[L8_JBROOT_NAME_LEN + 1];
    if (l8_jbroot_basename(jbroot, expected_name, sizeof(expected_name)) != 0) {
        return -1;
    }

    DIR *dir = opendir(L8_JBROOT_APPGROUP_DIR);
    if (!dir) {
        return -1;
    }

    size_t ag_len = l8_jbroot_trimmed_len(L8_JBROOT_APPGROUP_DIR);
    size_t need_slash = (ag_len == 1 && L8_JBROOT_APPGROUP_DIR[0] == '/') ? 0u : 1u;
    char candidate[L8_JBROOT_SCRATCH_MAX];
    char matched_path[L8_JBROOT_SCRATCH_MAX];
    size_t matched_len = 0;
    int found_match = 0;

    for (;;) {
        errno = 0;
        struct dirent *ent = readdir(dir);
        if (!ent) {
            if (errno != 0) {
                int saved = errno;
                closedir(dir);
                errno = saved;
                return -1;
            }
            break;
        }
        if (strncmp(ent->d_name, L8_JBROOT_PREFIX, L8_JBROOT_PREFIX_LEN) != 0) {
            continue;
        }

        size_t name_len = strlen(ent->d_name);
        size_t cand_len = ag_len + need_slash + name_len;
        if (cand_len >= sizeof(candidate)) {
            closedir(dir);
            errno = ENAMETOOLONG;
            return -1;
        }
        memcpy(candidate, L8_JBROOT_APPGROUP_DIR, ag_len);
        if (need_slash) {
            candidate[ag_len] = '/';
        }
        memcpy(candidate + ag_len + need_slash, ent->d_name, name_len + 1);

        struct stat st_ag;
        if (lstat(candidate, &st_ag) != 0) {
            continue;
        }

        if (strcmp(ent->d_name, expected_name) != 0) {
            /* Foreign or malformed .jbroot-* in AppGroup container -> fail closed. */
            if (l8_jbroot_is_valid_name(ent->d_name, NULL)) {
                closedir(dir);
                errno = EEXIST;
                return -1;
            }
            continue;
        }

        if (!S_ISDIR(st_ag.st_mode)) {
            closedir(dir);
            errno = EEXIST;
            return -1;
        }
#ifndef L8_JBROOT_SKIP_UID_CHECK
        if (st_ag.st_uid != 0) {
            closedir(dir);
            errno = EACCES;
            return -1;
        }
#endif
        found_match = 1;
        memcpy(matched_path, candidate, cand_len + 1);
        matched_len = cand_len;
    }
    closedir(dir);

    if (!found_match) {
        errno = ENOENT;
        return -1;
    }
    return l8_jbroot_copy_out(out_buf, out_size, matched_path, matched_len);
}

/* Derive and validate the jailbreak root from an address inside a loaded DSO
 * (e.g. a TweakInject shim) without performing directory scans.
 */
static inline int l8_jbroot_from_dso(const void *addr_in_image, char *out_buf,
                                     size_t out_size, int *out_is_roothide) {
    if (!addr_in_image || !out_buf || out_size == 0) {
        errno = EINVAL;
        return -1;
    }

    Dl_info info;
    memset(&info, 0, sizeof(info));
    if (dladdr(addr_in_image, &info) == 0 || !info.dli_fname || info.dli_fname[0] == '\0') {
        errno = ENOENT;
        return -1;
    }

    const char *const k_markers[] = {
        "/usr/lib/TweakInject/",
        "/usr/lib/ellekit/",
        "/usr/lib/",
    };

    const char *fname = info.dli_fname;
    char candidate[L8_JBROOT_SCRATCH_MAX];

    for (size_t i = 0; i < sizeof(k_markers) / sizeof(k_markers[0]); i++) {
        const char *cursor = fname;
        const char *match;
        while ((match = strstr(cursor, k_markers[i])) != NULL) {
            size_t prefix_len = (size_t)(match - fname);
            if (prefix_len > 0 && prefix_len < sizeof(candidate)) {
                memcpy(candidate, fname, prefix_len);
                candidate[prefix_len] = '\0';
                int is_rh = 0;
                if (l8_jbroot_is_valid_path(candidate, &is_rh)) {
                    if (l8_jbroot_copy_out(out_buf, out_size, candidate, prefix_len) != 0) {
                        return -1;
                    }
                    if (out_is_roothide) {
                        *out_is_roothide = is_rh;
                    }
                    return 0;
                }
            }
            cursor = match + 1;
        }
    }

    errno = ENOENT;
    return -1;
}

/* Safely join jbroot and rel_path, rejecting ".." path traversal components. */
static inline int l8_jbroot_join(char *out_buf, size_t out_size,
                                 const char *jbroot, const char *rel_path) {
    if (!out_buf || out_size == 0 || !jbroot || jbroot[0] == '\0' || !rel_path) {
        errno = EINVAL;
        return -1;
    }
    if (l8_jbroot_path_has_dotdot(jbroot) || l8_jbroot_path_has_dotdot(rel_path)) {
        errno = EINVAL;
        return -1;
    }

    size_t jb_len = l8_jbroot_trimmed_len(jbroot);
    while (*rel_path == '/') {
        rel_path++;
    }
    size_t rel_len = strlen(rel_path);

    if (rel_len == 0) {
        return l8_jbroot_copy_out(out_buf, out_size, jbroot, jb_len);
    }

    size_t need_slash = (jb_len == 1 && jbroot[0] == '/') ? 0u : 1u;
    if (jb_len > out_size - 1 || need_slash > out_size - 1 - jb_len ||
        rel_len > out_size - 1 - jb_len - need_slash) {
        errno = ENAMETOOLONG;
        return -1;
    }

    memmove(out_buf + jb_len + need_slash, rel_path, rel_len + 1);
    if (out_buf != jbroot) {
        memmove(out_buf, jbroot, jb_len);
    }
    if (need_slash) {
        out_buf[jb_len] = '/';
    }
    return 0;
}

#endif /* L8_JBROOT_H */
