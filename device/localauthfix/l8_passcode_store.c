#define __STDC_WANT_LIB_EXT1__ 1
#include "l8_passcode_store.h"

#include <CommonCrypto/CommonCrypto.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../common/l8_jbroot.h"

_Static_assert(sizeof(l8_passcode_record_t) == L8_PC_RECORD_SIZE,
               "l8_passcode_record_t must be exactly 96 bytes");
_Static_assert(offsetof(l8_passcode_record_t, magic) == 0, "magic offset");
_Static_assert(offsetof(l8_passcode_record_t, version) == 4, "version offset");
_Static_assert(offsetof(l8_passcode_record_t, passcode_type) == 8, "passcode_type offset");
_Static_assert(offsetof(l8_passcode_record_t, pin_length) == 12, "pin_length offset");
_Static_assert(offsetof(l8_passcode_record_t, iterations) == 16, "iterations offset");
_Static_assert(offsetof(l8_passcode_record_t, failed_attempts) == 20, "failed_attempts offset");
_Static_assert(offsetof(l8_passcode_record_t, lockout_until_epoch) == 24, "lockout offset");
_Static_assert(offsetof(l8_passcode_record_t, salt) == 32, "salt offset");
_Static_assert(offsetof(l8_passcode_record_t, verifier) == 64, "verifier offset");

#define L8_PC_DEFAULT_PATH "/private/var/jb/var/mobile/Library/Preferences/com.liter8.passcode.db"
#define L8_PC_LEGACY_PATH "/var/mobile/Library/Preferences/com.liter8.passcode.db"
#define L8_PC_FREE_ATTEMPTS 4u

static pthread_mutex_t gStoreMutex = PTHREAD_MUTEX_INITIALIZER;

#ifdef LITER8_LOCALAUTH_TEST
extern const char *l8_progname(void);
#endif

static bool l8_is_coreauthd_runtime(void) {
#ifdef LITER8_LOCALAUTH_TEST
    const char *prog = l8_progname();
#else
    const char *prog = getprogname();
#endif
    return prog != NULL && strcmp(prog, "coreauthd") == 0;
}

static char gResolvedStorePath[L8_JBROOT_SCRATCH_MAX];
static pthread_once_t gStorePathOnce = PTHREAD_ONCE_INIT;

static void l8_init_store_path(void) {
    char jbroot[L8_JBROOT_SCRATCH_MAX];
    if (l8_jbroot_from_dso((const void *)&l8_init_store_path,
                           jbroot, sizeof(jbroot), NULL) != 0 ||
        l8_jbroot_join(gResolvedStorePath, sizeof(gResolvedStorePath),
                       jbroot, "var/mobile/Library/Preferences/com.liter8.passcode.db") != 0) {
        snprintf(gResolvedStorePath, sizeof(gResolvedStorePath), "%s", L8_PC_DEFAULT_PATH);
    }
}

static const char *l8_store_path(void) {
#ifdef LITER8_LOCALAUTH_TEST
    const char *env = getenv("L8_PASSCODE_STORE_PATH");
    if (env != NULL && env[0] != '\0') {
        return env;
    }
#endif
    pthread_once(&gStorePathOnce, l8_init_store_path);
    return gResolvedStorePath;
}

static const char *l8_legacy_store_path(void) {
    /* coreauthd runs under temporary-sandbox with read access only to
     * /private/var/jb; never attempt the legacy path there so absent DBs
     * return L8_PC_NOT_SET cleanly with zero sandbox denials. */
    if (l8_is_coreauthd_runtime()) {
        return NULL;
    }
#ifdef LITER8_LOCALAUTH_TEST
    const char *legacy_env = getenv("L8_PASSCODE_LEGACY_PATH");
    if (legacy_env != NULL && legacy_env[0] != '\0') {
        return legacy_env;
    }
    const char *env = getenv("L8_PASSCODE_STORE_PATH");
    if (env != NULL && env[0] != '\0') {
        return NULL;
    }
#endif
    return L8_PC_LEGACY_PATH;
}

static uint32_t l8_backoff_for_attempts(uint32_t failed_attempts) {
    if (failed_attempts <= L8_PC_FREE_ATTEMPTS) return 0u;
    switch (failed_attempts) {
        case 5u:
            return 5u;
        case 6u:
            return 15u;
        case 7u:
            return 30u;
        default:
            return 60u;
    }
}

static int l8_validate_record(const l8_passcode_record_t *rec) {
    if (rec == NULL) return L8_PC_ERR;
    if (memcmp(rec->magic, L8_PC_MAGIC, 4) != 0) return L8_PC_ERR;
    if (rec->version != L8_PC_VERSION) return L8_PC_ERR;
    if (rec->passcode_type > L8_PC_TYPE_CUSTOM_ALPHANUMERIC) return L8_PC_ERR;
    if (rec->pin_length > L8_PC_MAX_LEN) return L8_PC_ERR;
    if (rec->iterations != L8_PC_ITERATIONS) return L8_PC_ERR;
    if (rec->lockout_until_epoch < 0) return L8_PC_ERR;
    return L8_PC_OK;
}

static int l8_store_read_locked(const char *path, l8_passcode_record_t *out_rec) {
    if (path == NULL || path[0] == '\0' || out_rec == NULL) return L8_PC_ERR;

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return errno == ENOENT ? L8_PC_NOT_SET : L8_PC_ERR;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        return L8_PC_ERR;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return L8_PC_ERR;
    }
    if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        close(fd);
        return L8_PC_ERR;
    }
#ifdef LITER8_LOCALAUTH_TEST
    if (st.st_uid != geteuid() && st.st_uid != 0) {
        close(fd);
        return L8_PC_ERR;
    }
#else
    if (st.st_uid != 501 && st.st_uid != 0) {
        close(fd);
        return L8_PC_ERR;
    }
#endif
    if (st.st_size != (off_t)L8_PC_RECORD_SIZE) {
        close(fd);
        return L8_PC_ERR;
    }

    uint8_t raw[L8_PC_RECORD_SIZE + 1];
    size_t got = 0;
    while (got < L8_PC_RECORD_SIZE) {
        ssize_t n = read(fd, raw + got, L8_PC_RECORD_SIZE - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            memset_s(raw, sizeof(raw), 0, sizeof(raw));
            close(fd);
            return L8_PC_ERR;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    ssize_t extra = 0;
    do {
        extra = read(fd, raw + L8_PC_RECORD_SIZE, 1);
    } while (extra < 0 && errno == EINTR);
    close(fd);

    if (got != L8_PC_RECORD_SIZE || extra != 0) {
        memset_s(raw, sizeof(raw), 0, sizeof(raw));
        return L8_PC_ERR;
    }

    l8_passcode_record_t rec;
    memcpy(&rec, raw, L8_PC_RECORD_SIZE);
    memset_s(raw, sizeof(raw), 0, sizeof(raw));

    if (l8_validate_record(&rec) != L8_PC_OK) {
        memset_s(&rec, sizeof(rec), 0, sizeof(rec));
        return L8_PC_ERR;
    }

    *out_rec = rec;
    memset_s(&rec, sizeof(rec), 0, sizeof(rec));
    return L8_PC_OK;
}

static bool l8_path_under_var_mobile(const char *dir) {
    if (dir == NULL) return false;
    if (strstr(dir, "/var/mobile/") != NULL) return true;
    size_t len = strlen(dir);
    const char suffix[] = "/var/mobile";
    size_t suffix_len = sizeof(suffix) - 1;
    return len >= suffix_len &&
           strcmp(dir + (len - suffix_len), suffix) == 0;
}

static int l8_store_ensure_parent_dirs_locked(const char *path) {
    if (path == NULL || path[0] == '\0') return L8_PC_ERR;
    const char *last_slash = strrchr(path, '/');
    if (last_slash == NULL || last_slash == path) {
        return L8_PC_OK;
    }
    size_t dir_len = (size_t)(last_slash - path);
    if (dir_len >= PATH_MAX) {
        return L8_PC_ERR;
    }
    char cur[PATH_MAX];
    memcpy(cur, path, dir_len);
    cur[dir_len] = '\0';

    char *p = cur;
    if (*p == '/') {
        p++;
    }
    while (*p != '\0') {
        while (*p == '/') p++;
        if (*p == '\0') break;
        while (*p != '\0' && *p != '/') p++;
        char saved = *p;
        *p = '\0';

        struct stat st;
        if (lstat(cur, &st) == 0) {
            if (S_ISLNK(st.st_mode)) {
                /* Never traverse symlinks at or beneath var/mobile; allow
                 * pre-existing system ancestor symlinks such as /var or /tmp. */
                if (l8_path_under_var_mobile(cur)) {
                    return L8_PC_ERR;
                }
                struct stat target_st;
                if (stat(cur, &target_st) != 0 || !S_ISDIR(target_st.st_mode)) {
                    return L8_PC_ERR;
                }
            } else if (!S_ISDIR(st.st_mode)) {
                return L8_PC_ERR;
            }
        } else {
            if (errno != ENOENT) {
                return L8_PC_ERR;
            }
            bool created = false;
            if (mkdir(cur, 0755) == 0) {
                created = true;
            } else if (errno != EEXIST) {
                return L8_PC_ERR;
            }
            int dfd = open(cur, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (dfd < 0) {
                return L8_PC_ERR;
            }
            if (created) {
                if (fchmod(dfd, 0755) != 0) {
                    close(dfd);
                    return L8_PC_ERR;
                }
#ifndef LITER8_LOCALAUTH_TEST
                if (geteuid() == 0 && l8_path_under_var_mobile(cur)) {
                    if (fchown(dfd, 501, 501) != 0 || fchmod(dfd, 0755) != 0) {
                        close(dfd);
                        return L8_PC_ERR;
                    }
                }
#endif
            }
            close(dfd);
        }

        *p = saved;
        if (*p == '/') {
            p++;
        }
    }
    return L8_PC_OK;
}

static int l8_store_write_atomic_locked(const char *path, const l8_passcode_record_t *rec) {
    if (path == NULL || path[0] == '\0' || rec == NULL) return L8_PC_ERR;

    size_t path_len = strlen(path);
    if (path_len == 0 || path_len > PATH_MAX - 64) {
        return L8_PC_ERR;
    }

    const char *slash = strrchr(path, '/');
    char dir[PATH_MAX];
    bool has_dir = false;
    if (slash != NULL && slash > path) {
        size_t dir_len = (size_t)(slash - path);
        if (dir_len >= sizeof(dir)) {
            return L8_PC_ERR;
        }
        memcpy(dir, path, dir_len);
        dir[dir_len] = '\0';
        has_dir = true;
    } else if (slash == path) {
        strcpy(dir, "/");
        has_dir = true;
    }

    if (has_dir) {
        struct stat parent_st;
        if (lstat(dir, &parent_st) == 0) {
            if (S_ISLNK(parent_st.st_mode)) {
                if (l8_path_under_var_mobile(dir)) {
                    return L8_PC_ERR;
                }
                struct stat target_st;
                if (stat(dir, &target_st) != 0 || !S_ISDIR(target_st.st_mode)) {
                    return L8_PC_ERR;
                }
            } else if (!S_ISDIR(parent_st.st_mode)) {
                return L8_PC_ERR;
            }
        } else if (errno == ENOENT) {
            if (l8_store_ensure_parent_dirs_locked(path) != L8_PC_OK) {
                return L8_PC_ERR;
            }
        } else {
            return L8_PC_ERR;
        }
    }

    /* Refuse to replace a non-regular file (such as an attacker-planted symlink
     * or directory) at the target path. */
    struct stat existing_st;
    if (lstat(path, &existing_st) == 0 && !S_ISREG(existing_st.st_mode)) {
        return L8_PC_ERR;
    }

    char tmp[PATH_MAX];
    int fd = -1;
    for (int attempt = 0; attempt < 8; attempt++) {
        int n = snprintf(tmp, sizeof(tmp), "%s.tmp.%d.%u", path, (int)getpid(), arc4random());
        if (n < 0 || (size_t)n >= sizeof(tmp)) {
            return L8_PC_ERR;
        }
        fd = open(tmp, O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY | O_CLOEXEC, 0600);
        if (fd >= 0) break;
        if (errno != EEXIST) {
            return L8_PC_ERR;
        }
    }
    if (fd < 0) return L8_PC_ERR;

    int rc = L8_PC_ERR;
    if (fchmod(fd, 0600) != 0) goto out_unlink;

#ifndef LITER8_LOCALAUTH_TEST
    /* If root writes the DB on device while the parent directory is owned by
     * mobile (uid 501), preserve uid 501 so SpringBoard and Preferences can
     * still update failed_attempts and read the 0600 file. */
    if (geteuid() == 0 && has_dir) {
        struct stat dir_st;
        if (stat(dir, &dir_st) == 0 && dir_st.st_uid == 501) {
            (void)fchown(fd, 501, dir_st.st_gid);
            (void)fchmod(fd, 0600);
        }
    }
#endif

    const uint8_t *buf = (const uint8_t *)rec;
    size_t put = 0;
    while (put < L8_PC_RECORD_SIZE) {
        ssize_t written = write(fd, buf + put, L8_PC_RECORD_SIZE - put);
        if (written < 0) {
            if (errno == EINTR) continue;
            goto out_unlink;
        }
        if (written == 0) goto out_unlink;
        put += (size_t)written;
    }

    if (fsync(fd) != 0) goto out_unlink;
    if (close(fd) != 0) {
        fd = -1;
        goto out_unlink;
    }
    fd = -1;

    if (rename(tmp, path) != 0) goto out_unlink;
    rc = L8_PC_OK;
    goto out;

out_unlink:
    if (fd >= 0) close(fd);
    unlink(tmp);
out:
    return rc;
}

static int l8_store_read_with_fallback_locked(l8_passcode_record_t *out_rec,
                                              bool *out_from_legacy) {
    const char *primary = l8_store_path();
    const char *legacy = l8_legacy_store_path();
    if (out_from_legacy != NULL) *out_from_legacy = false;

    int rc = l8_store_read_locked(primary, out_rec);
    if (rc == L8_PC_NOT_SET && legacy != NULL &&
        (primary == NULL || strcmp(legacy, primary) != 0)) {
        rc = l8_store_read_locked(legacy, out_rec);
        if (rc == L8_PC_OK && out_from_legacy != NULL) {
            *out_from_legacy = true;
        }
    }
    return rc;
}

bool l8_passcode_store_is_set(void) {
    return l8_passcode_store_get_meta(NULL, NULL, NULL, NULL) == L8_PC_OK;
}

int l8_passcode_store_get_meta(uint32_t *out_type, uint32_t *out_len,
                               uint32_t *out_failed, int64_t *out_lockout_until) {
    l8_passcode_record_t rec;
    pthread_mutex_lock(&gStoreMutex);
    int rc = l8_store_read_with_fallback_locked(&rec, NULL);
    pthread_mutex_unlock(&gStoreMutex);
    if (rc == L8_PC_OK) {
        if (out_type != NULL) *out_type = rec.passcode_type;
        if (out_len != NULL) *out_len = rec.pin_length;
        if (out_failed != NULL) *out_failed = rec.failed_attempts;
        if (out_lockout_until != NULL) *out_lockout_until = rec.lockout_until_epoch;
    }
    memset_s(&rec, sizeof(rec), 0, sizeof(rec));
    return rc;
}

int l8_passcode_store_set(const char *passcode, size_t len,
                          uint32_t passcode_type, uint32_t pin_length) {
    if (passcode == NULL || len == 0 || len > L8_PC_MAX_LEN) return L8_PC_ERR;
    if (passcode_type > L8_PC_TYPE_CUSTOM_ALPHANUMERIC) return L8_PC_ERR;
    if (pin_length > L8_PC_MAX_LEN) return L8_PC_ERR;

    l8_passcode_record_t rec;
    memset(&rec, 0, sizeof(rec));
    memcpy(rec.magic, L8_PC_MAGIC, 4);
    rec.version = L8_PC_VERSION;
    rec.passcode_type = passcode_type;
    rec.pin_length = pin_length;
    rec.iterations = L8_PC_ITERATIONS;
    rec.failed_attempts = 0;
    rec.lockout_until_epoch = 0;
    arc4random_buf(rec.salt, sizeof(rec.salt));

    int kdf_rc = CCKeyDerivationPBKDF(kCCPBKDF2, passcode, len,
                                      rec.salt, sizeof(rec.salt),
                                      kCCPRFHmacAlgSHA256, L8_PC_ITERATIONS,
                                      rec.verifier, sizeof(rec.verifier));
    if (kdf_rc != kCCSuccess) {
        memset_s(&rec, sizeof(rec), 0, sizeof(rec));
        return L8_PC_ERR;
    }

    pthread_mutex_lock(&gStoreMutex);
    int rc = l8_store_write_atomic_locked(l8_store_path(), &rec);
    pthread_mutex_unlock(&gStoreMutex);

    memset_s(&rec, sizeof(rec), 0, sizeof(rec));
    return rc;
}

int l8_passcode_store_verify(const char *passcode, size_t len, int64_t now_epoch,
                             uint32_t *out_remaining_backoff) {
    if (out_remaining_backoff != NULL) *out_remaining_backoff = 0;
    if (passcode == NULL || now_epoch < 0) return L8_PC_ERR;
    if (len == 0 || len > L8_PC_MAX_LEN) return L8_PC_ERR;

    pthread_mutex_lock(&gStoreMutex);
    const char *primary = l8_store_path();
    const char *legacy = l8_legacy_store_path();
    l8_passcode_record_t rec;
    bool from_legacy = false;
    int rc = l8_store_read_with_fallback_locked(&rec, &from_legacy);
    if (rc != L8_PC_OK) {
        pthread_mutex_unlock(&gStoreMutex);
        memset_s(&rec, sizeof(rec), 0, sizeof(rec));
        return rc;
    }

    if (rec.lockout_until_epoch > 0 && now_epoch < rec.lockout_until_epoch) {
        int64_t rem = rec.lockout_until_epoch - now_epoch;
        if (out_remaining_backoff != NULL) {
            *out_remaining_backoff = rem > (int64_t)UINT32_MAX ? UINT32_MAX : (uint32_t)rem;
        }
        pthread_mutex_unlock(&gStoreMutex);
        memset_s(&rec, sizeof(rec), 0, sizeof(rec));
        return L8_PC_LOCKED_OUT;
    }

    uint8_t derived[L8_PC_VERIFIER_LEN];
    int kdf_rc = CCKeyDerivationPBKDF(kCCPBKDF2, passcode, len,
                                      rec.salt, sizeof(rec.salt),
                                      kCCPRFHmacAlgSHA256, rec.iterations,
                                      derived, sizeof(derived));
    if (kdf_rc != kCCSuccess) {
        pthread_mutex_unlock(&gStoreMutex);
        memset_s(derived, sizeof(derived), 0, sizeof(derived));
        memset_s(&rec, sizeof(rec), 0, sizeof(rec));
        return L8_PC_ERR;
    }

    int match = (timingsafe_bcmp(derived, rec.verifier, L8_PC_VERIFIER_LEN) == 0);
    memset_s(derived, sizeof(derived), 0, sizeof(derived));

    if (match) {
        bool counters_dirty = (rec.failed_attempts != 0 || rec.lockout_until_epoch != 0);
        if (counters_dirty) {
            rec.failed_attempts = 0;
            rec.lockout_until_epoch = 0;
        }
        if (from_legacy) {
            /* Migrate legacy record into /private/var/jb so sandboxed coreauthd
             * can read it; fall back to resetting counters in legacy if needed. */
            if (l8_store_write_atomic_locked(primary, &rec) == L8_PC_OK) {
                if (legacy != NULL) (void)unlink(legacy);
            } else if (counters_dirty && legacy != NULL) {
                (void)l8_store_write_atomic_locked(legacy, &rec);
            }
        } else if (counters_dirty) {
            /* Best-effort reset on valid match: a read-only/sandboxed verifier
             * must not reject a valid passcode if counter reset cannot write. */
            (void)l8_store_write_atomic_locked(primary, &rec);
        }
        pthread_mutex_unlock(&gStoreMutex);
        memset_s(&rec, sizeof(rec), 0, sizeof(rec));
        return L8_PC_OK;
    }

    if (rec.failed_attempts < UINT32_MAX) {
        rec.failed_attempts++;
    }
    uint32_t backoff = l8_backoff_for_attempts(rec.failed_attempts);
    if (backoff > 0) {
        if (now_epoch > INT64_MAX - (int64_t)backoff) {
            rec.lockout_until_epoch = INT64_MAX;
        } else {
            rec.lockout_until_epoch = now_epoch + (int64_t)backoff;
        }
    } else {
        rec.lockout_until_epoch = 0;
    }
    if (out_remaining_backoff != NULL) {
        *out_remaining_backoff = backoff;
    }

    if (from_legacy) {
        if (l8_store_write_atomic_locked(primary, &rec) == L8_PC_OK) {
            if (legacy != NULL) (void)unlink(legacy);
        } else if (legacy == NULL || l8_store_write_atomic_locked(legacy, &rec) != L8_PC_OK) {
            pthread_mutex_unlock(&gStoreMutex);
            memset_s(&rec, sizeof(rec), 0, sizeof(rec));
            return L8_PC_ERR;
        }
    } else if (l8_store_write_atomic_locked(primary, &rec) != L8_PC_OK) {
        pthread_mutex_unlock(&gStoreMutex);
        memset_s(&rec, sizeof(rec), 0, sizeof(rec));
        return L8_PC_ERR;
    }

    pthread_mutex_unlock(&gStoreMutex);
    memset_s(&rec, sizeof(rec), 0, sizeof(rec));
    return L8_PC_WRONG;
}

int l8_passcode_store_clear(void) {
    pthread_mutex_lock(&gStoreMutex);
    const char *path = l8_store_path();
    const char *legacy = l8_legacy_store_path();
    int rc = L8_PC_OK;
    if (path == NULL || path[0] == '\0') {
        rc = L8_PC_ERR;
    } else if (unlink(path) != 0 && errno != ENOENT) {
        rc = L8_PC_ERR;
    }
    if (legacy != NULL && legacy[0] != '\0' &&
        (path == NULL || strcmp(legacy, path) != 0)) {
        if (unlink(legacy) != 0 && errno != ENOENT) {
            rc = L8_PC_ERR;
        }
    }
    pthread_mutex_unlock(&gStoreMutex);
    return rc;
}
