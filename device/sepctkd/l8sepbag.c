/*
 * l8sepbag — idempotent helper to create or verify <jbroot>/etc/l8sepbag.kb
 * for hardware SEPOS ctkd keybag persistence on --with-sep boots.
 *
 * Usage:
 *   l8sepbag [-h|--help] [path]   (default: <jbroot>/etc/l8sepbag.kb via l8_jbroot_discover)
 *
 * Behavior:
 *   - If the bag already exists as a trusted regular file, loads and unlocks it
 *     via AppleKeyStore to verify SEPOS accepts it, unloads the temporary handle,
 *     and exits 0 without overwriting (preserving existing SEP keys).
 *   - If the bag does not exist, creates a new no-passcode SEPOS keybag via
 *     aks_create_bag + aks_save_bag, writes it atomically (0644, fsync, rename),
 *     re-verifies load + unlock, and exits 0.
 *   - Refuses symlinks, non-regular files, or group/world-writable existing files.
 */

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../common/l8_jbroot.h"

#define MAX_BAG_BYTES 65536u

typedef int (*aks_create_bag_fn)(const void *, int, int32_t, int32_t *);
typedef int (*aks_save_bag_fn)(int32_t, void **, int *);
typedef int (*aks_load_bag_fn)(const void *, int, int32_t *);
typedef int (*aks_unlock_bag_fn)(int32_t, const void *, int);
typedef int (*aks_unload_bag_fn)(int32_t);

static int verify_bag_bytes(const void *buf, int len,
                            aks_load_bag_fn load_bag,
                            aks_unlock_bag_fn unlock_bag,
                            aks_unload_bag_fn unload_bag)
{
    int32_t h = -1;
    int rc = load_bag(buf, len, &h);
    if (rc != 0 || h <= 0) {
        fprintf(stderr, "[!] aks_load_bag failed: rc=0x%x handle=%d\n", rc, h);
        return 1;
    }
    int urc = unlock_bag(h, NULL, 0);
    if (unload_bag != NULL) {
        (void)unload_bag(h);
    }
    if (urc != 0) {
        fprintf(stderr, "[!] aks_unlock_bag(%d) failed: rc=0x%x\n", h, urc);
        return 1;
    }
    return 0;
}

static void print_usage(FILE *stream, const char *prog)
{
    const char *name = (prog != NULL && prog[0] != '\0') ? prog : "l8sepbag";
#ifdef L8SEPBAG_DEFAULT_PATH
    const char *def = L8SEPBAG_DEFAULT_PATH;
#else
    const char *def = "<jbroot>/etc/l8sepbag.kb";
#endif
    fprintf(stream, "usage: %s [-h|--help] [path]\n"
                    "  default path: %s\n",
            name, def);
}

int main(int argc, char **argv)
{
    if (argc > 2) {
        print_usage(stderr, argv[0]);
        return 2;
    }

#ifndef L8SEPBAG_DEFAULT_PATH
    char discovered_jbroot[L8_JBROOT_SCRATCH_MAX];
    char discovered_bag[L8_JBROOT_SCRATCH_MAX];
#endif
    const char *path = NULL;

    if (argc == 2) {
        if (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
            print_usage(stdout, argv[0]);
            return 0;
        }
        if (argv[1][0] == '-' || argv[1][0] == '\0') {
            fprintf(stderr, "[!] invalid argument: %s\n",
                    argv[1][0] == '\0' ? "(empty)" : argv[1]);
            print_usage(stderr, argv[0]);
            return 2;
        }
        path = argv[1];
    } else {
#ifdef L8SEPBAG_DEFAULT_PATH
        path = L8SEPBAG_DEFAULT_PATH;
#else
        if (l8_jbroot_discover(discovered_jbroot, sizeof(discovered_jbroot), NULL) != 0) {
            if (errno == EEXIST) {
                fprintf(stderr,
                        "[!] conflicting jailbreak roots detected (mixed-mode); "
                        "refusing default bag path\n");
            } else {
                fprintf(stderr, "[!] could not discover jailbreak root: %s\n",
                        strerror(errno));
            }
            return 1;
        }
        if (l8_jbroot_join(discovered_bag, sizeof(discovered_bag),
                           discovered_jbroot, "etc/l8sepbag.kb") != 0) {
            fprintf(stderr, "[!] could not construct default bag path: %s\n",
                    strerror(errno));
            return 1;
        }
        path = discovered_bag;
#endif
    }

    void *aks = dlopen(
        "/System/Library/PrivateFrameworks/AppleKeyStore.framework/AppleKeyStore",
        RTLD_NOW);
    if (aks == NULL) {
        fprintf(stderr, "[!] dlopen AppleKeyStore failed: %s\n", dlerror());
        return 1;
    }

    aks_create_bag_fn create_bag = (aks_create_bag_fn)dlsym(aks, "aks_create_bag");
    aks_save_bag_fn save_bag = (aks_save_bag_fn)dlsym(aks, "aks_save_bag");
    aks_load_bag_fn load_bag = (aks_load_bag_fn)dlsym(aks, "aks_load_bag");
    aks_unlock_bag_fn unlock_bag = (aks_unlock_bag_fn)dlsym(aks, "aks_unlock_bag");
    aks_unload_bag_fn unload_bag = (aks_unload_bag_fn)dlsym(aks, "aks_unload_bag");
    if (!create_bag || !save_bag || !load_bag || !unlock_bag) {
        fprintf(stderr, "[!] missing required AppleKeyStore symbols\n");
        return 1;
    }

    struct stat st;
    if (lstat(path, &st) == 0) {
        if (!S_ISREG(st.st_mode) || st.st_uid != 0 ||
            (st.st_mode & (S_IWGRP | S_IWOTH)) != 0 ||
            st.st_size <= 0 || (uint64_t)st.st_size > MAX_BAG_BYTES) {
            fprintf(stderr, "[!] refusing existing untrusted/invalid bag at %s\n", path);
            return 1;
        }
        int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) {
            perror("[!] open existing bag");
            return 1;
        }
        size_t len = (size_t)st.st_size;
        uint8_t *buf = (uint8_t *)malloc(len);
        if (!buf) {
            close(fd);
            return 1;
        }
        size_t got = 0;
        while (got < len) {
            ssize_t n = read(fd, buf + got, len - got);
            if (n <= 0) {
                if (n < 0 && errno == EINTR) continue;
                free(buf);
                close(fd);
                return 1;
            }
            got += (size_t)n;
        }
        close(fd);
        int rc = verify_bag_bytes(buf, (int)got, load_bag, unlock_bag, unload_bag);
        free(buf);
        if (rc == 0) {
            printf("[+] verified existing SEPOS keybag %s (%zu bytes)\n", path, got);
        }
        return rc;
    } else if (errno != ENOENT) {
        perror("[!] lstat bag");
        return 1;
    }

    int32_t handle = -1;
    int rc = create_bag(NULL, 0, 0, &handle);
    if (rc != 0 || handle <= 0) {
        fprintf(stderr, "[!] aks_create_bag failed: rc=0x%x handle=%d\n", rc, handle);
        return 1;
    }

    void *saved = NULL;
    int saved_len = 0;
    rc = save_bag(handle, &saved, &saved_len);
    if (unload_bag != NULL) {
        (void)unload_bag(handle);
    }
    if (rc != 0 || saved == NULL || saved_len <= 0 || (uint32_t)saved_len > MAX_BAG_BYTES) {
        fprintf(stderr, "[!] aks_save_bag failed: rc=0x%x len=%d\n", rc, saved_len);
        free(saved);
        return 1;
    }

    if (verify_bag_bytes(saved, saved_len, load_bag, unlock_bag, unload_bag) != 0) {
        free(saved);
        return 1;
    }

    size_t tmp_cap = strlen(path) + 16;
    char *tmp_path = (char *)malloc(tmp_cap);
    if (!tmp_path) {
        free(saved);
        return 1;
    }
    snprintf(tmp_path, tmp_cap, "%s.tmp.%d", path, (int)getpid());

    int out_fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (out_fd < 0) {
        perror("[!] create temp bag");
        free(tmp_path);
        free(saved);
        return 1;
    }
    size_t written = 0;
    while (written < (size_t)saved_len) {
        ssize_t n = write(out_fd, (const uint8_t *)saved + written, (size_t)saved_len - written);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            perror("[!] write temp bag");
            close(out_fd);
            unlink(tmp_path);
            free(tmp_path);
            free(saved);
            return 1;
        }
        written += (size_t)n;
    }
    if (fchmod(out_fd, 0644) != 0 || fsync(out_fd) != 0 || close(out_fd) != 0) {
        perror("[!] finalize temp bag");
        unlink(tmp_path);
        free(tmp_path);
        free(saved);
        return 1;
    }
    if (rename(tmp_path, path) != 0) {
        perror("[!] publish bag");
        unlink(tmp_path);
        free(tmp_path);
        free(saved);
        return 1;
    }

    printf("[+] created and verified SEPOS keybag %s (%d bytes)\n", path, saved_len);
    free(tmp_path);
    free(saved);
    return 0;
}
