/*
 * libroot.dylib - Pure-C99, jbserver-free libroot compatibility library for
 * Liter8 RootHide mode.
 *
 * Exports standard libroot symbols so tweaks linking @loader_path/.jbroot/usr/lib/libroot.dylib
 * resolve the randomized .jbroot-<16HEX> prefix via l8_jbroot_from_dso() (with
 * l8_jbroot_discover() fallback) and read the active boot-session UUID directly
 * from kern.bootsessionuuid.
 */
#include "libroot.h"
#include "../common/l8_jbroot.h"

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>

static pthread_once_t g_jbroot_once = PTHREAD_ONCE_INIT;
static char g_jbroot_buf[L8_JBROOT_SCRATCH_MAX] = {0};

static pthread_once_t g_boot_uuid_once = PTHREAD_ONCE_INIT;
static char g_boot_uuid_buf[64] = {0};

static void l8_libroot_init_jbroot(void) {
    char found[L8_JBROOT_SCRATCH_MAX];
    if (l8_jbroot_from_dso((const void *)&l8_libroot_init_jbroot, found, sizeof(found), NULL) == 0 ||
        l8_jbroot_discover(found, sizeof(found), NULL) == 0) {
        size_t len = l8_jbroot_trimmed_len(found);
        if (len < sizeof(g_jbroot_buf)) {
            memcpy(g_jbroot_buf, found, len);
            g_jbroot_buf[len] = '\0';
        }
    }
}

static void l8_libroot_init_boot_uuid(void) {
    char tmp[64] = {0};
    size_t sz = sizeof(tmp) - 1;
    if (sysctlbyname("kern.bootsessionuuid", tmp, &sz, NULL, 0) == 0 && sz > 0) {
        tmp[sizeof(tmp) - 1] = '\0';
        while (sz > 0 && (tmp[sz - 1] == '\0' || tmp[sz - 1] == '\n' || tmp[sz - 1] == '\r')) {
            tmp[--sz] = '\0';
        }
        if (sz > 0 && sz < sizeof(g_boot_uuid_buf)) {
            memcpy(g_boot_uuid_buf, tmp, sz + 1);
        }
    }
}

__attribute__((visibility("default")))
const char *libroot_get_root_prefix(void) {
    return "";
}

__attribute__((visibility("default")))
const char *libroot_get_jbroot_prefix(void) {
    pthread_once(&g_jbroot_once, l8_libroot_init_jbroot);
    return g_jbroot_buf;
}

__attribute__((visibility("default")))
const char *libroot_get_boot_uuid(void) {
    pthread_once(&g_boot_uuid_once, l8_libroot_init_boot_uuid);
    return g_boot_uuid_buf[0] != '\0' ? g_boot_uuid_buf : NULL;
}

__attribute__((visibility("default")))
const char *libroot_dyn_get_root_prefix(void) {
    return libroot_get_root_prefix();
}

__attribute__((visibility("default")))
const char *libroot_dyn_get_jbroot_prefix(void) {
    return libroot_get_jbroot_prefix();
}

__attribute__((visibility("default")))
const char *libroot_dyn_get_boot_uuid(void) {
    return libroot_get_boot_uuid();
}

static char *l8_libroot_format_path(const char *prefix, const char *path, char *buf) {
    if (!path) return NULL;
    char stack_buf[PATH_MAX];
    char *target = buf ? buf : stack_buf;
    size_t cap = PATH_MAX;

    if (!prefix || prefix[0] == '\0') {
        size_t plen = strlen(path);
        if (plen >= cap) return NULL;
        memcpy(target, path, plen + 1);
    } else {
        if (l8_jbroot_join(target, cap, prefix, path) != 0) {
            return NULL;
        }
    }
    return buf ? buf : strdup(target);
}

__attribute__((visibility("default")))
char *libroot_dyn_jbroot_path(const char *path, char *buf) {
    const char *prefix = libroot_get_jbroot_prefix();
    if (!prefix || prefix[0] == '\0') {
        return NULL;
    }
    if (path) {
        size_t prefix_len = l8_jbroot_trimmed_len(prefix);
        if (prefix_len > 0 &&
            strncmp(path, prefix, prefix_len) == 0 &&
            (path[prefix_len] == '/' || path[prefix_len] == '\0')) {
            size_t plen = strlen(path);
            if (buf) {
                if (plen >= PATH_MAX) return NULL;
                memcpy(buf, path, plen + 1);
                return buf;
            }
            return strdup(path);
        }
    }
    return l8_libroot_format_path(prefix, path, buf);
}

__attribute__((visibility("default")))
char *libroot_dyn_rootfs_path(const char *path, char *buf) {
    if (!path) return NULL;
    const char *prefix = libroot_get_jbroot_prefix();
    const char *stripped = path;
    if (prefix && prefix[0] != '\0') {
        size_t plen = l8_jbroot_trimmed_len(prefix);
        if (strncmp(path, prefix, plen) == 0 && (path[plen] == '/' || path[plen] == '\0')) {
            stripped = (path[plen] == '\0') ? "/" : (path + plen);
        }
    }
    return l8_libroot_format_path("", stripped, buf);
}
