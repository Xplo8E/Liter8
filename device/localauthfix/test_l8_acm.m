/*
 * Host test for l8_acm.m jbroot master-key resolution, parent directory
 * creation, and legacy /var/mobile/Library/l8acm.master migration.
 */
#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "l8_acm_core.h"

#ifdef L8_ACM_TEST_DYLIB

pthread_mutex_t gL8SwizzleLock = PTHREAD_MUTEX_INITIALIZER;
static const char *gTestProgname = NULL;

void l8_set_test_progname(const char *name) {
    gTestProgname = name;
}

const char *l8_progname(void) {
    return gTestProgname != NULL ? gTestProgname : getprogname();
}

#else

extern const char *l8_acm_master_path(void);

static int gFailures = 0;

static void check(const char *what, int cond) {
    printf("%-68s %s\n", what, cond ? "ok" : "FAIL");
    if (!cond) {
        gFailures++;
    }
}

static void write_file_bytes(const char *path, mode_t mode,
                             const uint8_t *bytes, size_t len) {
    unlink(path);
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) {
        perror("open write_file_bytes");
        exit(1);
    }
    size_t put = 0;
    while (put < len) {
        ssize_t n = write(fd, bytes + put, len - put);
        if (n <= 0) {
            perror("write write_file_bytes");
            exit(1);
        }
        put += (size_t)n;
    }
    close(fd);
    if (chmod(path, mode) != 0) {
        perror("chmod write_file_bytes");
        exit(1);
    }
}

static int read_file_bytes(const char *path, uint8_t *out, size_t len) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, out, len);
    close(fd);
    return n == (ssize_t)len ? 0 : -1;
}

int main(int argc, char **argv) {
    if (argc != 5) {
        fprintf(stderr, "usage: %s <mode:rootless|roothide> <dylib> <expected-jbroot> <sandbox>\n",
                argv[0]);
        return 2;
    }
    const char *mode = argv[1];
    const char *dylibPath = argv[2];
    const char *expectedJbroot = argv[3];
    const char *sandbox = argv[4];

    unsetenv("L8_ACM_MASTER_PATH");
    unsetenv("L8_ACM_LEGACY_PATH");

    void *h = dlopen(dylibPath, RTLD_NOW | RTLD_LOCAL);
    if (h == NULL) {
        fprintf(stderr, "dlopen(%s) failed: %s\n", dylibPath, dlerror());
        return 3;
    }

    const char *(*master_path_fn)(void) =
        (const char *(*)(void))dlsym(h, "l8_acm_master_path");
    void (*reset_fn)(void) =
        (void (*)(void))dlsym(h, "l8_acm_reset_for_test");
    BOOL (*load_fn)(uint8_t[L8_ACM_MASTER_LEN]) =
        (BOOL (*)(uint8_t[L8_ACM_MASTER_LEN]))dlsym(h, "l8_acm_load_master_for_test");
    void (*set_prog_fn)(const char *) =
        (void (*)(const char *))dlsym(h, "l8_set_test_progname");

    check("dlsym test symbols",
          master_path_fn != NULL && reset_fn != NULL &&
              load_fn != NULL && set_prog_fn != NULL);
    if (gFailures != 0) return 1;

    char expectedMaster[1024];
    snprintf(expectedMaster, sizeof(expectedMaster),
             "%s/var/mobile/Library/l8acm.master", expectedJbroot);

    const char *resolved = master_path_fn();
    check("without L8_ACM_MASTER_PATH resolves under <jbroot>/var/mobile/Library/l8acm.master",
          resolved != NULL && strcmp(resolved, expectedMaster) == 0);

    setenv("L8_ACM_MASTER_PATH", "/tmp/override-l8acm.master", 1);
    check("L8_ACM_MASTER_PATH env override is preserved",
          strcmp(master_path_fn(), "/tmp/override-l8acm.master") == 0);
    unsetenv("L8_ACM_MASTER_PATH");
    check("unset L8_ACM_MASTER_PATH returns resolved jbroot path",
          strcmp(master_path_fn(), expectedMaster) == 0);

    if (strcmp(mode, "rootless") == 0) {
        char missingLegacy[1024];
        snprintf(missingLegacy, sizeof(missingLegacy), "%s/no-such-legacy.master", sandbox);
        setenv("L8_ACM_LEGACY_PATH", missingLegacy, 1);
        set_prog_fn("Preferences");
        reset_fn();

        uint8_t minted[L8_ACM_MASTER_LEN] = {0};
        check("mint creates master under <jbroot>/var/mobile/Library",
              load_fn(minted) == YES);

        struct stat st;
        char dirVar[1024], dirMob[1024], dirLib[1024];
        snprintf(dirVar, sizeof(dirVar), "%s/var", expectedJbroot);
        snprintf(dirMob, sizeof(dirMob), "%s/var/mobile", expectedJbroot);
        snprintf(dirLib, sizeof(dirLib), "%s/var/mobile/Library", expectedJbroot);

        check("<jbroot>/var is 0755 dir",
              lstat(dirVar, &st) == 0 && S_ISDIR(st.st_mode) && (st.st_mode & 0777) == 0755);
        check("<jbroot>/var/mobile is 0755 dir",
              lstat(dirMob, &st) == 0 && S_ISDIR(st.st_mode) && (st.st_mode & 0777) == 0755);
        check("<jbroot>/var/mobile/Library is 0755 dir",
              lstat(dirLib, &st) == 0 && S_ISDIR(st.st_mode) && (st.st_mode & 0777) == 0755);
        check("minted l8acm.master is 0600 32-byte regular file",
              lstat(expectedMaster, &st) == 0 && S_ISREG(st.st_mode) &&
                  (st.st_mode & 0777) == 0600 && st.st_size == L8_ACM_MASTER_LEN);
    } else if (strcmp(mode, "roothide") == 0) {
        char legacyPath[1024], targetPath[1024];
        snprintf(legacyPath, sizeof(legacyPath), "%s/legacy-l8acm.master", sandbox);
        snprintf(targetPath, sizeof(targetPath), "%s/legacy-target.master", sandbox);

        uint8_t legacyBytes[L8_ACM_MASTER_LEN];
        for (size_t i = 0; i < L8_ACM_MASTER_LEN; i++) {
            legacyBytes[i] = (uint8_t)(0xA0u + i);
        }

        /* 1. Symlink legacy rejected; primary must not be created. */
        write_file_bytes(targetPath, 0600, legacyBytes, sizeof(legacyBytes));
        unlink(legacyPath);
        check("setup legacy symlink", symlink(targetPath, legacyPath) == 0);
        setenv("L8_ACM_LEGACY_PATH", legacyPath, 1);
        set_prog_fn("Preferences");
        reset_fn();
        uint8_t out[L8_ACM_MASTER_LEN] = {0};
        struct stat st;
        check("symlink legacy master rejected (fail closed)",
              load_fn(out) == NO &&
                  lstat(expectedMaster, &st) != 0 && errno == ENOENT);
        unlink(legacyPath);
        unlink(targetPath);

        /* 2. Bad mode (0666) and truncated (<32B) legacy rejected. */
        write_file_bytes(legacyPath, 0666, legacyBytes, sizeof(legacyBytes));
        reset_fn();
        check("0666 legacy master rejected",
              load_fn(out) == NO &&
                  lstat(expectedMaster, &st) != 0 && errno == ENOENT);
        write_file_bytes(legacyPath, 0600, legacyBytes, 16);
        reset_fn();
        check("16-byte truncated legacy master rejected",
              load_fn(out) == NO &&
                  lstat(expectedMaster, &st) != 0 && errno == ENOENT);

        /* 3. Valid legacy migrated by Preferences (unlinks legacy, preserves bytes). */
        write_file_bytes(legacyPath, 0600, legacyBytes, sizeof(legacyBytes));
        reset_fn();
        check("Preferences migrates valid legacy master to jbroot",
              load_fn(out) == YES &&
                  memcmp(out, legacyBytes, sizeof(legacyBytes)) == 0);
        uint8_t onDisk[L8_ACM_MASTER_LEN] = {0};
        check("migrated primary exists (0600), matches bytes, legacy unlinked",
              lstat(expectedMaster, &st) == 0 && S_ISREG(st.st_mode) &&
                  (st.st_mode & 0777) == 0600 &&
                  read_file_bytes(expectedMaster, onDisk, sizeof(onDisk)) == 0 &&
                  memcmp(onDisk, legacyBytes, sizeof(legacyBytes)) == 0 &&
                  lstat(legacyPath, &st) != 0 && errno == ENOENT);

        /* 4. coreauthd must skip legacy path even when primary absent. */
        unlink(expectedMaster);
        write_file_bytes(legacyPath, 0600, legacyBytes, sizeof(legacyBytes));
        set_prog_fn("coreauthd");
        reset_fn();
        check("coreauthd skips legacy path and mints independent primary",
              load_fn(out) == YES &&
                  memcmp(out, legacyBytes, sizeof(legacyBytes)) != 0 &&
                  lstat(legacyPath, &st) == 0);
        unlink(legacyPath);

        /* 5. Symlink under <jbroot>/var/mobile/Library fails closed. */
        unlink(expectedMaster);
        char dirLib[1024], symTarget[1024];
        snprintf(dirLib, sizeof(dirLib), "%s/var/mobile/Library", expectedJbroot);
        snprintf(symTarget, sizeof(symTarget), "%s/sym-lib-target", sandbox);
        mkdir(symTarget, 0755);
        rmdir(dirLib);
        check("setup Library symlink", symlink(symTarget, dirLib) == 0);
        write_file_bytes(legacyPath, 0600, legacyBytes, sizeof(legacyBytes));
        set_prog_fn("Preferences");
        reset_fn();
        check("migration refuses symlinked var/mobile/Library",
              load_fn(out) == NO && lstat(legacyPath, &st) == 0);
        unlink(dirLib);
        rmdir(symTarget);
        unlink(legacyPath);
    } else {
        fprintf(stderr, "unknown mode: %s\n", mode);
        return 2;
    }

    dlclose(h);
    if (gFailures != 0) {
        printf("FAIL: %d l8_acm host test(s) failed\n", gFailures);
        return 1;
    }
    printf("PASS: l8_acm %s host tests passed\n", mode);
    return 0;
}

#endif
