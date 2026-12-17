/*
 * Minimal slot-A payload for rootless/RootHide application icons.
 *
 * iconservicesagent cannot read <jbroot>, so registered bundles there render a white
 * placeholder. The per-boot helper writes a read-extension token to a System-readable
 * mailbox. This constructor consumes it only in iconservicesagent and verifies the grant
 * by opening <jbroot>. Every other process returns after one name comparison.
 */

#include "../common/l8_jbroot.h"

#include <dlfcn.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern int proc_pidpath(int pid, void *buffer, unsigned int buffersize);

#define PATH_MAX_LOCAL 4096
#define TOKEN_MAX      8192

#ifndef SYSTEMHOOK_ICON_TARGET
#define SYSTEMHOOK_ICON_TARGET "iconservicesagent"
#endif
#ifndef SYSTEMHOOK_ICON_MAILBOX
#define SYSTEMHOOK_ICON_MAILBOX "/private/var/tmp/sbext.token"
#endif
#ifndef SYSTEMHOOK_ICON_RESULT
#define SYSTEMHOOK_ICON_RESULT "/private/var/tmp/sbext.iconservicesagent.result"
#endif

static const char *kTarget   = SYSTEMHOOK_ICON_TARGET;
static const char *kMailbox  = SYSTEMHOOK_ICON_MAILBOX;
static const char *kResult   = SYSTEMHOOK_ICON_RESULT;

typedef int64_t (*consume_t)(const char *token);
typedef const char *(*jbroot_fn_t)(void);

static void report(const char *message) {
    int fd = open(kResult, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0644);
    if (fd < 0) return;
    dprintf(fd, "pid %d %s\n", getpid(), message);
    close(fd);
}

static ssize_t read_token(char *buffer, size_t size) {
    int fd = open(kMailbox, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return -1;
    ssize_t got = read(fd, buffer, size - 1);
    close(fd);
    if (got <= 0) return got;

    while (got > 0 && (buffer[got - 1] == '\n' || buffer[got - 1] == '\r')) got--;
    buffer[got] = '\0';
    return got;
}

static int resolve_icon_jbroot_early(char *out, size_t out_size, int *out_is_roothide) {
    const char *env_root = getenv(L8_JBROOT_ENV_ROOT);
    int is_rh = 0;
    if (env_root && env_root[0] != '\0' && l8_jbroot_is_valid_path(env_root, &is_rh)) {
        int rc = l8_jbroot_copy_out(out, out_size, env_root, strlen(env_root));
        unsetenv(L8_JBROOT_ENV_ROOT);
        if (rc == 0) {
            if (out_is_roothide) *out_is_roothide = is_rh;
            return 0;
        }
    }

    jbroot_fn_t fn = (jbroot_fn_t)dlsym(RTLD_DEFAULT, "liter8_jbroot_path");
    const char *in_proc = fn ? fn() : NULL;
    if (in_proc && in_proc[0] != '\0' && l8_jbroot_is_valid_path(in_proc, &is_rh)) {
        if (l8_jbroot_copy_out(out, out_size, in_proc, strlen(in_proc)) == 0) {
            if (out_is_roothide) *out_is_roothide = is_rh;
            return 0;
        }
    }
    return -1;
}

__attribute__((constructor))
static void systemhook_icon_init(void) {
    char path[PATH_MAX_LOCAL] = {0};
    if (proc_pidpath(getpid(), path, sizeof path) <= 0) return;
    const char *name = strrchr(path, '/');
    name = name ? name + 1 : path;
    if (strcmp(name, kTarget) != 0) return;

    char jbroot[L8_JBROOT_SCRATCH_MAX] = {0};
    int is_roothide = 0;
    int have_root = (resolve_icon_jbroot_early(jbroot, sizeof(jbroot), &is_roothide) == 0);

    char token[TOKEN_MAX];
    ssize_t length = read_token(token, sizeof token);
    if (length <= 0 || !strchr(token, ';')) {
        report("no usable read token");
        return;
    }

    consume_t consume = (consume_t)dlsym(RTLD_DEFAULT, "sandbox_extension_consume");
    if (!consume) {
        report("sandbox_extension_consume unavailable");
        return;
    }
    if (consume(token) < 0) {
        report("read token rejected");
        return;
    }

    if (!have_root) {
        have_root = (l8_jbroot_discover(jbroot, sizeof(jbroot), &is_roothide) == 0);
    }
    if (!have_root) {
        report("token consumed but jbroot unavailable");
        return;
    }

    int fd = open(jbroot, O_RDONLY);
    if (fd < 0) {
        report(is_roothide
               ? "token consumed but roothide jbroot is still denied"
               : "token consumed but /var/jb is still denied");
        return;
    }
    close(fd);
    report(is_roothide
           ? "consume OK, roothide jbroot verified readable"
           : "consume OK, /var/jb verified readable");
}
