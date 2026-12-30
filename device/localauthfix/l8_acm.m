/*
 * l8_acm - software credential crypto for LACACMHelper, LAClient, and
 * LACSExtractablePassword.
 *
 * Uses AES-256-CTR + HMAC-SHA256 (l8_acm_core) so credential encoding/decoding
 * and LACSExtractablePassword sealing operate in software when the marker is
 * enabled in Preferences or coreauthd, without ever storing plaintext NSString
 * in associated objects or hitting SEP ACM -3.
 */
#define __STDC_WANT_LIB_EXT1__ 1
#import "l8_hooking.h"
#import "l8_acm_core.h"

#include <CommonCrypto/CommonCrypto.h>
#include <dispatch/dispatch.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <os/log.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define L8_ACM_DEFAULT_MASTER "/private/var/jb/var/mobile/Library/l8acm.master"
#define L8_ACM_LEGACY_MASTER "/var/mobile/Library/l8acm.master"

static IMP gOriginalEncode;
static IMP gOriginalDecode;
static IMP gOriginalSeedWithReply;

static IMP gOriginalExtractableInitData;
static IMP gOriginalExtractableInitPassword;
static IMP gOriginalExtractableDataErr;
static IMP gOriginalExtractableData;
static IMP gOriginalUnmanagedInitData;
static IMP gOriginalUnmanagedInitPassword;
static IMP gOriginalUnmanagedDataErr;

static char kL8ExtractableBlobKey;

static uint8_t gMasterKey[L8_ACM_MASTER_LEN];
static BOOL gMasterLoaded = NO;
static pthread_mutex_t gMasterMutex = PTHREAD_MUTEX_INITIALIZER;
static uint8_t gEphemeralKey[L8_ACM_MASTER_LEN];

static atomic_bool gAcmHelperDone = ATOMIC_VAR_INIT(false);
static atomic_bool gAcmClientDone = ATOMIC_VAR_INIT(false);
static atomic_bool gAcmExtractableDone = ATOMIC_VAR_INIT(false);
static atomic_bool gAcmUnmanagedDone = ATOMIC_VAR_INIT(false);

BOOL l8_acm_installed(void) {
    return atomic_load(&gAcmHelperDone) && atomic_load(&gAcmClientDone) &&
           atomic_load(&gAcmExtractableDone);
}

static void l8_ensure_ephemeral_key(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        arc4random_buf(gEphemeralKey, sizeof(gEphemeralKey));
    });
}

#ifndef LITER8_ACM_MASTER
static char gResolvedMasterPath[L8_JBROOT_SCRATCH_MAX];
static pthread_once_t gMasterPathOnce = PTHREAD_ONCE_INIT;

static void l8_init_master_path(void) {
    char jbroot[L8_JBROOT_SCRATCH_MAX];
    if (l8_jbroot_from_dso((const void *)&l8_init_master_path,
                           jbroot, sizeof(jbroot), NULL) != 0 ||
        l8_jbroot_join(gResolvedMasterPath, sizeof(gResolvedMasterPath),
                       jbroot, "var/mobile/Library/l8acm.master") != 0) {
        snprintf(gResolvedMasterPath, sizeof(gResolvedMasterPath), "%s",
                 L8_ACM_DEFAULT_MASTER);
    }
}
#endif

#ifdef LITER8_LOCALAUTH_TEST
const char *l8_acm_master_path(void) {
    const char *env = getenv("L8_ACM_MASTER_PATH");
    if (env != NULL && env[0] != '\0') return env;
#ifdef LITER8_ACM_MASTER
    return LITER8_ACM_MASTER;
#else
    pthread_once(&gMasterPathOnce, l8_init_master_path);
    return gResolvedMasterPath;
#endif
}
#else
static const char *l8_acm_master_path(void) {
#ifdef LITER8_ACM_MASTER
    return LITER8_ACM_MASTER;
#else
    pthread_once(&gMasterPathOnce, l8_init_master_path);
    return gResolvedMasterPath;
#endif
}
#endif

static const char *l8_acm_legacy_master_path(void) {
    /* coreauthd runs under temporary-sandbox with read access only to
     * <jbroot>; never touch the legacy path there so absent keys do not
     * trigger sandbox denials. */
    if (l8_is_coreauthd_process()) {
        return NULL;
    }
#ifdef LITER8_LOCALAUTH_TEST
    const char *legacy_env = getenv("L8_ACM_LEGACY_PATH");
    if (legacy_env != NULL && legacy_env[0] != '\0') {
        return legacy_env;
    }
    const char *env = getenv("L8_ACM_MASTER_PATH");
    if (env != NULL && env[0] != '\0') {
        return NULL;
    }
#endif
    return L8_ACM_LEGACY_MASTER;
}

static BOOL l8_acm_validate_fd(int fd) {
    struct stat st;
    if (fstat(fd, &st) != 0) return NO;
    if (!S_ISREG(st.st_mode)) return NO;
    if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0) return NO;
    if (st.st_size != (off_t)L8_ACM_MASTER_LEN) return NO;
#ifdef LITER8_LOCALAUTH_TEST
    return st.st_uid == geteuid() || st.st_uid == 0;
#else
    return st.st_uid == 501 || st.st_uid == 0;
#endif
}

static BOOL l8_acm_read_full(int fd, uint8_t out[L8_ACM_MASTER_LEN]) {
    size_t got = 0;
    while (got < L8_ACM_MASTER_LEN) {
        ssize_t n = read(fd, out + got, L8_ACM_MASTER_LEN - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            return NO;
        }
        if (n == 0) return NO;
        got += (size_t)n;
    }
    return YES;
}

static BOOL l8_acm_path_under_var_mobile(const char *dir) {
    if (dir == NULL) return NO;
    if (strstr(dir, "/var/mobile/") != NULL) return YES;
    size_t len = strlen(dir);
    const char suffix[] = "/var/mobile";
    size_t suffix_len = sizeof(suffix) - 1;
    return len >= suffix_len &&
           strcmp(dir + (len - suffix_len), suffix) == 0;
}

static BOOL l8_acm_ensure_parent_dirs_locked(const char *path) {
    if (path == NULL || path[0] == '\0') return NO;
    const char *last_slash = strrchr(path, '/');
    if (last_slash == NULL || last_slash == path) {
        return YES;
    }
    size_t dir_len = (size_t)(last_slash - path);
    if (dir_len >= PATH_MAX) {
        return NO;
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
                if (l8_acm_path_under_var_mobile(cur)) {
                    return NO;
                }
                struct stat target_st;
                if (stat(cur, &target_st) != 0 || !S_ISDIR(target_st.st_mode)) {
                    return NO;
                }
            } else if (!S_ISDIR(st.st_mode)) {
                return NO;
            }
        } else {
            if (errno != ENOENT) {
                return NO;
            }
            BOOL created = NO;
            if (mkdir(cur, 0755) == 0) {
                created = YES;
            } else if (errno != EEXIST) {
                return NO;
            }
            int dfd = open(cur, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (dfd < 0) {
                return NO;
            }
            if (created) {
                if (fchmod(dfd, 0755) != 0) {
                    close(dfd);
                    return NO;
                }
#ifndef LITER8_LOCALAUTH_TEST
                if (geteuid() == 0 && l8_acm_path_under_var_mobile(cur)) {
                    if (fchown(dfd, 501, 501) != 0 || fchmod(dfd, 0755) != 0) {
                        close(dfd);
                        return NO;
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
    return YES;
}

static BOOL l8_acm_write_atomic_locked(const char *path,
                                       const uint8_t key[L8_ACM_MASTER_LEN],
                                       BOOL *out_eexist) {
    if (out_eexist != NULL) *out_eexist = NO;
    if (path == NULL || path[0] == '\0' || key == NULL) return NO;

    size_t path_len = strlen(path);
    if (path_len == 0 || path_len > PATH_MAX - 64) {
        return NO;
    }

    const char *slash = strrchr(path, '/');
    char dir[PATH_MAX];
    BOOL has_dir = NO;
    if (slash != NULL && slash > path) {
        size_t dir_len = (size_t)(slash - path);
        if (dir_len >= sizeof(dir)) {
            return NO;
        }
        memcpy(dir, path, dir_len);
        dir[dir_len] = '\0';
        has_dir = YES;
    } else if (slash == path) {
        strcpy(dir, "/");
        has_dir = YES;
    }

    if (has_dir) {
        struct stat parent_st;
        if (lstat(dir, &parent_st) == 0) {
            if (S_ISLNK(parent_st.st_mode)) {
                if (l8_acm_path_under_var_mobile(dir)) {
                    return NO;
                }
                struct stat target_st;
                if (stat(dir, &target_st) != 0 || !S_ISDIR(target_st.st_mode)) {
                    return NO;
                }
            } else if (!S_ISDIR(parent_st.st_mode)) {
                return NO;
            }
        } else if (errno == ENOENT) {
            if (!l8_acm_ensure_parent_dirs_locked(path)) {
                return NO;
            }
        } else {
            return NO;
        }
    }

    struct stat existing_st;
    if (lstat(path, &existing_st) == 0) {
        if (!S_ISREG(existing_st.st_mode)) {
            return NO;
        }
        if (out_eexist != NULL) *out_eexist = YES;
        return NO;
    }

    char temp[PATH_MAX];
    int fd = -1;
    for (int attempt = 0; attempt < 8; attempt++) {
        int n = snprintf(temp, sizeof(temp), "%s.new.%d.%u", path,
                         (int)getpid(), arc4random());
        if (n < 0 || (size_t)n >= sizeof(temp)) {
            return NO;
        }
        fd = open(temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                  0600);
        if (fd >= 0) break;
        if (errno != EEXIST) {
            return NO;
        }
    }
    if (fd < 0) return NO;

    BOOL ok = YES;
    if (fchmod(fd, 0600) != 0) ok = NO;
#ifndef LITER8_LOCALAUTH_TEST
    /* coreauthd runs as mobile (uid 501) on 22H390 (and Preferences also runs
     * as mobile); if a root-euid process ever creates l8acm.master before
     * mobile, hand ownership to mobile (uid 501) matching the parent directory
     * so Preferences and coreauthd are never locked out with EACCES. */
    if (ok && geteuid() == 0 && has_dir) {
        struct stat dir_st;
        if (stat(dir, &dir_st) == 0 && dir_st.st_uid == 501) {
            if (fchown(fd, 501, dir_st.st_gid) != 0 || fchmod(fd, 0600) != 0) {
                ok = NO;
            }
        }
    }
#endif
    if (ok) {
        size_t put = 0;
        while (put < L8_ACM_MASTER_LEN) {
            ssize_t n = write(fd, key + put, L8_ACM_MASTER_LEN - put);
            if (n < 0) {
                if (errno == EINTR) continue;
                ok = NO;
                break;
            }
            if (n == 0) {
                ok = NO;
                break;
            }
            put += (size_t)n;
        }
    }
    if (ok && fsync(fd) != 0) ok = NO;
    if (close(fd) != 0) ok = NO;

    if (ok && lstat(path, &existing_st) == 0) {
        if (S_ISREG(existing_st.st_mode) && out_eexist != NULL) {
            *out_eexist = YES;
        }
        ok = NO;
    }

    if (ok && rename(temp, path) == 0) {
        return YES;
    }
    unlink(temp);
    return NO;
}

static void l8_acm_load_master_locked(void) {
    if (gMasterLoaded) return;
    const char *path = l8_acm_master_path();
    if (path == NULL || path[0] == '\0') return;

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd >= 0) {
        BOOL ok = l8_acm_validate_fd(fd) && l8_acm_read_full(fd, gMasterKey);
        close(fd);
        if (ok) {
            gMasterLoaded = YES;
            return;
        }
        memset_s(gMasterKey, sizeof(gMasterKey), 0, sizeof(gMasterKey));
        return;
    }
    if (errno != ENOENT) return;

    BOOL raced = NO;
    const char *legacy = l8_acm_legacy_master_path();
    if (legacy != NULL && legacy[0] != '\0' && strcmp(legacy, path) != 0) {
        int lfd = open(legacy, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (lfd >= 0) {
            uint8_t candidate[L8_ACM_MASTER_LEN];
            BOOL ok = l8_acm_validate_fd(lfd) &&
                      l8_acm_read_full(lfd, candidate);
            close(lfd);
            if (!ok) {
                memset_s(candidate, sizeof(candidate), 0, sizeof(candidate));
                return;
            }
            BOOL existed = NO;
            if (l8_acm_write_atomic_locked(path, candidate, &existed)) {
                memcpy(gMasterKey, candidate, sizeof(gMasterKey));
                memset_s(candidate, sizeof(candidate), 0, sizeof(candidate));
                gMasterLoaded = YES;
                (void)unlink(legacy);
                return;
            }
            memset_s(candidate, sizeof(candidate), 0, sizeof(candidate));
            if (!existed) {
                return;
            }
            raced = YES;
        } else if (errno != ENOENT) {
            return;
        }
    }

    if (!raced) {
        uint8_t minted[L8_ACM_MASTER_LEN];
        arc4random_buf(minted, sizeof(minted));
        BOOL existed = NO;
        BOOL wrote = l8_acm_write_atomic_locked(path, minted, &existed);
        if (wrote) {
            memcpy(gMasterKey, minted, sizeof(gMasterKey));
            memset_s(minted, sizeof(minted), 0, sizeof(minted));
            gMasterLoaded = YES;
            return;
        }
        memset_s(minted, sizeof(minted), 0, sizeof(minted));
        if (!existed) return;
    }

    for (int attempt = 0; attempt < 50; attempt++) {
        fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (fd >= 0) {
            BOOL ok = l8_acm_validate_fd(fd) && l8_acm_read_full(fd, gMasterKey);
            close(fd);
            if (ok) {
                gMasterLoaded = YES;
                return;
            }
            memset_s(gMasterKey, sizeof(gMasterKey), 0, sizeof(gMasterKey));
            return;
        }
        usleep(10000);
    }
}

static BOOL l8_acm_load_master(void) {
    pthread_mutex_lock(&gMasterMutex);
    if (!gMasterLoaded) {
        l8_acm_load_master_locked();
    }
    BOOL loaded = gMasterLoaded;
    pthread_mutex_unlock(&gMasterMutex);
    return loaded;
}

#ifdef LITER8_LOCALAUTH_TEST
void l8_acm_reset_for_test(void) {
    pthread_mutex_lock(&gMasterMutex);
    gMasterLoaded = NO;
    memset_s(gMasterKey, sizeof(gMasterKey), 0, sizeof(gMasterKey));
    pthread_mutex_unlock(&gMasterMutex);
}

BOOL l8_acm_load_master_for_test(uint8_t out_key[L8_ACM_MASTER_LEN]) {
    pthread_mutex_lock(&gMasterMutex);
    if (!gMasterLoaded) {
        l8_acm_load_master_locked();
    }
    BOOL loaded = gMasterLoaded;
    if (loaded && out_key != NULL) {
        memcpy(out_key, gMasterKey, L8_ACM_MASTER_LEN);
    }
    pthread_mutex_unlock(&gMasterMutex);
    return loaded;
}
#endif

static void l8_acm_seedWithReply(id self, SEL sel, id reply) {
    if ((!l8_is_preferences_process() && !l8_is_coreauthd_process()) ||
        !l8_marker_enabled() || !l8_acm_load_master()) {
        ((void (*)(id, SEL, id))L8_LOAD_IMP(gOriginalSeedWithReply))(self, sel, reply);
        return;
    }
    uint8_t seed[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(gMasterKey, L8_ACM_MASTER_LEN, seed);
    id seedData = [NSData dataWithBytes:seed length:sizeof(seed)];
    memset_s(seed, sizeof(seed), 0, sizeof(seed));
    if (reply != nil) {
        ((void (^)(id, id))reply)(seedData, nil);
    }
}

static void l8_acm_bytes_of(id data, const void **bytes, size_t *len) {
    if (data == nil) {
        *bytes = NULL;
        *len = 0;
        return;
    }
    *bytes = ((const void *(*)(id, SEL))objc_msgSend)(data, sel_registerName("bytes"));
    *len = (size_t)((unsigned long (*)(id, SEL))objc_msgSend)(data, sel_registerName("length"));
}

static id l8_acm_secure_data(const void *bytes, size_t len) {
    Class secureData = NSClassFromString(@"LACSecureData");
    if (secureData != Nil) {
        return ((id (*)(id, SEL, const void *, unsigned long))objc_msgSend)(
            (id)secureData, sel_registerName("secureDataWithBytes:length:"), bytes,
            (unsigned long)len);
    }
    return [NSData dataWithBytes:bytes length:len];
}

static id l8_acm_encode(id self, SEL sel, id data, id seed, id ctx, id *error) {
    if ((!l8_is_preferences_process() && !l8_is_coreauthd_process()) ||
        !l8_marker_enabled() || !l8_acm_load_master()) {
        return ((id (*)(id, SEL, id, id, id, id *))L8_LOAD_IMP(gOriginalEncode))(
            self, sel, data, seed, ctx, error);
    }
    const void *dataBytes = NULL, *seedBytes = NULL, *ctxBytes = NULL;
    size_t dataLen = 0, seedLen = 0, ctxLen = 0;
    l8_acm_bytes_of(data, &dataBytes, &dataLen);
    l8_acm_bytes_of(seed, &seedBytes, &seedLen);
    l8_acm_bytes_of(ctx, &ctxBytes, &ctxLen);

    uint8_t *blob = NULL;
    size_t blobLen = 0;
    int rc = l8_acm_core_encode(gMasterKey, seedBytes, seedLen, ctxBytes, ctxLen, dataBytes,
                                dataLen, &blob, &blobLen);
    if (rc != 0) {
        if (error != NULL) *error = l8_make_lac_error(-1000, @"l8acm: encode failed");
        return nil;
    }
    id result = l8_acm_secure_data(blob, blobLen);
    memset_s(blob, blobLen, 0, blobLen);
    free(blob);
    return result;
}

static id l8_acm_decode(id self, SEL sel, id blobObj, id seed, id ctx, id *error) {
    const void *blobBytes = NULL;
    size_t blobLen = 0;
    l8_acm_bytes_of(blobObj, &blobBytes, &blobLen);
    if ((!l8_is_preferences_process() && !l8_is_coreauthd_process()) ||
        !l8_marker_enabled() || !l8_acm_core_is_our_blob(blobBytes, blobLen) ||
        !l8_acm_load_master()) {
        return ((id (*)(id, SEL, id, id, id, id *))L8_LOAD_IMP(gOriginalDecode))(
            self, sel, blobObj, seed, ctx, error);
    }
    const void *seedBytes = NULL, *ctxBytes = NULL;
    size_t seedLen = 0, ctxLen = 0;
    l8_acm_bytes_of(seed, &seedBytes, &seedLen);
    l8_acm_bytes_of(ctx, &ctxBytes, &ctxLen);

    uint8_t *plain = NULL;
    size_t plainLen = 0;
    int rc = l8_acm_core_decode(gMasterKey, seedBytes, seedLen, ctxBytes, ctxLen, blobBytes,
                                blobLen, &plain, &plainLen);
    if (rc == -2) {
        return ((id (*)(id, SEL, id, id, id, id *))L8_LOAD_IMP(gOriginalDecode))(
            self, sel, blobObj, seed, ctx, error);
    }
    if (rc == -3) {
        rc = l8_acm_core_decode(gMasterKey, NULL, 0, NULL, 0, blobBytes, blobLen, &plain,
                                &plainLen);
        if (rc == -3) {
            if (error != NULL) *error = l8_make_lac_error(-1008, @"Not found.");
            return nil;
        }
    }
    if (rc != 0) {
        if (error != NULL) *error = l8_make_lac_error(-1000, @"l8acm: decode failed");
        return nil;
    }
    id result = l8_acm_secure_data(plain, plainLen);
    memset_s(plain, plainLen > 0 ? plainLen : 1, 0, plainLen > 0 ? plainLen : 1);
    free(plain);
    return result;
}

/* Ephemeral L8CM seal/unseal for LACSExtractablePassword and
 * LACSUnmanagedExtractablePassword so both Preferences and the remote
 * LocalAuthenticationUIService passcode host never hit SEP ACM -3, while
 * keeping zero plaintext associated objects. */
static BOOL l8_extractable_active(void) {
    return l8_marker_enabled() &&
           (l8_is_preferences_process() || l8_is_coreauthd_process() ||
            l8_is_localauthui_process());
}

static BOOL l8_extractable_seal_data(id object, id data) {
    if (object == nil || data == nil || ![data isKindOfClass:[NSData class]]) return NO;
    const void *bytes = [(NSData *)data bytes];
    size_t len = (size_t)[(NSData *)data length];
    if (bytes == NULL || len == 0 || len > 4096) return NO;
    l8_ensure_ephemeral_key();
    uint8_t *blob = NULL;
    size_t blobLen = 0;
    if (l8_acm_core_encode(gEphemeralKey, "lacs", 4, NULL, 0, bytes, len,
                            &blob, &blobLen) != 0) return NO;
    NSData *blobData = [[[NSData alloc] initWithBytes:blob length:blobLen] autorelease];
    memset_s(blob, blobLen, 0, blobLen);
    free(blob);
    objc_setAssociatedObject(object, &kL8ExtractableBlobKey, blobData,
                             OBJC_ASSOCIATION_COPY_NONATOMIC);
    return YES;
}

static NSData *l8_extractable_unseal(id self) {
    NSData *blobData = objc_getAssociatedObject(self, &kL8ExtractableBlobKey);
    if (blobData == nil || ![blobData isKindOfClass:[NSData class]]) return nil;
    l8_ensure_ephemeral_key();
    uint8_t *plain = NULL;
    size_t plainLen = 0;
    if (l8_acm_core_decode(gEphemeralKey, "lacs", 4, NULL, 0,
                           [blobData bytes], [blobData length], &plain, &plainLen) != 0) {
        return nil;
    }
    NSData *res = [[[NSData alloc] initWithBytes:plain length:plainLen] autorelease];
    memset_s(plain, plainLen > 0 ? plainLen : 1, 0, plainLen > 0 ? plainLen : 1);
    free(plain);
    return res;
}

/* Both initWithData:error: hooks. The stock initializer cannot be called after
 * another one: on this SEP-less hybrid it consumes self (returns nil, releases
 * self) and a second initializer on self would use a dead object. So when the
 * hook applies it builds through the already captured initWithPassword:
 * original and seals the plaintext locally; otherwise it defers to stock,
 * which is safe only because nothing has touched self yet.
 *
 * Verified against the 24B156 credential services: both initializers return
 * self (not a tagged or replacement object), and initWithPassword: only
 * stores the password ivar, so it is valid on a freshly allocated self. */
static id l8_init_with_data_error(id self, SEL sel, id data, id *error,
                                  IMP pwOrig, IMP stockOrig) {
    if (error != NULL) *error = nil;
    if (!l8_extractable_active() || pwOrig == NULL || self == nil || data == nil ||
        ![data isKindOfClass:[NSData class]] || [(NSData *)data length] == 0 ||
        [(NSData *)data length] > 4096) {
        if (stockOrig != NULL) {
            return ((id (*)(id, SEL, id, id *))stockOrig)(self, sel, data, error);
        }
        [self release];
        return nil;
    }
    NSString *str = [[[NSString alloc] initWithData:(NSData *)data
                                            encoding:NSUTF8StringEncoding] autorelease];
    if (str == nil) {
        /* Cocoa init ownership: returning nil must release the unconsumed self. */
        [self release];
        if (error != NULL) *error = l8_make_lac_error(-1000, @"l8acm: invalid password data");
        return nil;
    }
    id result = ((id (*)(id, SEL, id))pwOrig)(
        self, sel_registerName("initWithPassword:"), str);
    if (result == nil) {
        /* pwOrig consumed and released self. */
        if (error != NULL) *error = l8_make_lac_error(-1000, @"l8acm: password init failed");
        return nil;
    }
    if (!l8_extractable_seal_data(result, data)) {
        /* Never report a successful init that data: cannot unseal: the caller
         * would then hit the crashing stock data: path. pwOrig already
         * transferred ownership of self into result (whether result == self
         * or a replacement object), so release result once and never self. */
        [result release];
        if (error != NULL) *error = l8_make_lac_error(-1000, @"l8acm: seal failed");
        return nil;
    }
    return result;
}

#ifdef LITER8_LOCALAUTH_TEST
/* Host-test entry points: exercise the shared helper with stand-in IMPs, and
 * read back a sealed plaintext, without the Swift credential classes. */
id l8_acm_test_init_data_error(id self, SEL sel, id data, id *error,
                               IMP pwOrig, IMP stockOrig) {
    return l8_init_with_data_error(self, sel, data, error, pwOrig, stockOrig);
}

NSData *l8_acm_test_unseal(id object) {
    return l8_extractable_unseal(object);
}
#endif

static id l8_extractable_initWithDataError(id self, SEL sel, id data, id *error) {
    return l8_init_with_data_error(self, sel, data, error,
                                   L8_LOAD_IMP(gOriginalExtractableInitPassword),
                                   L8_LOAD_IMP(gOriginalExtractableInitData));
}

static id l8_extractable_initWithPassword(id self, SEL sel, id password) {
    IMP orig = L8_LOAD_IMP(gOriginalExtractableInitPassword);
    id result = orig != NULL ? ((id (*)(id, SEL, id))orig)(self, sel, password) : nil;
    if (result != nil && l8_extractable_active() && [password isKindOfClass:[NSString class]]) {
        NSData *data = [(NSString *)password dataUsingEncoding:NSUTF8StringEncoding];
        (void)l8_extractable_seal_data(result, data);
    }
    return result;
}

static id l8_extractable_dataErr(id self, SEL sel, id *error) {
    if (l8_extractable_active()) {
        NSData *unsealed = l8_extractable_unseal(self);
        if (unsealed != nil) {
            if (error != NULL) *error = nil;
            return unsealed;
        }
    }
    IMP orig = L8_LOAD_IMP(gOriginalExtractableDataErr);
    return orig != NULL ? ((id (*)(id, SEL, id *))orig)(self, sel, error) : nil;
}

static id l8_extractable_data(id self, SEL sel) {
    if (l8_extractable_active()) {
        NSData *unsealed = l8_extractable_unseal(self);
        if (unsealed != nil) return unsealed;
    }
    IMP orig = L8_LOAD_IMP(gOriginalExtractableData);
    return orig != NULL ? ((id (*)(id, SEL))orig)(self, sel) : nil;
}

static id l8_unmanaged_initWithDataError(id self, SEL sel, id data, id *error) {
    return l8_init_with_data_error(self, sel, data, error,
                                   L8_LOAD_IMP(gOriginalUnmanagedInitPassword),
                                   L8_LOAD_IMP(gOriginalUnmanagedInitData));
}

static id l8_unmanaged_initWithPassword(id self, SEL sel, id password) {
    IMP orig = L8_LOAD_IMP(gOriginalUnmanagedInitPassword);
    id result = orig != NULL ? ((id (*)(id, SEL, id))orig)(self, sel, password) : nil;
    if (result != nil && l8_extractable_active() && [password isKindOfClass:[NSString class]]) {
        NSData *data = [(NSString *)password dataUsingEncoding:NSUTF8StringEncoding];
        (void)l8_extractable_seal_data(result, data);
    }
    return result;
}

static id l8_unmanaged_dataErr(id self, SEL sel, id *error) {
    if (l8_extractable_active()) {
        NSData *unsealed = l8_extractable_unseal(self);
        if (unsealed != nil) {
            if (error != NULL) *error = nil;
            return unsealed;
        }
    }
    IMP orig = L8_LOAD_IMP(gOriginalUnmanagedDataErr);
    return orig != NULL ? ((id (*)(id, SEL, id *))orig)(self, sel, error) : nil;
}

static const char *const kAcmEncodings[] = {"@@:@@@^@"};

void l8_acm_install_if_ready(void) {
    if (!l8_is_preferences_process() && !l8_is_coreauthd_process() &&
        !l8_is_localauthui_process()) return;

    if (!atomic_load(&gAcmHelperDone)) {
        Class cls = objc_lookUpClass("LACACMHelper");
        if (cls != Nil) {
            static dispatch_once_t once;
            dispatch_once(&once, ^{
                SEL encodeSel = sel_registerName("encodeData:seed:externalizedContext:error:");
                SEL decodeSel = sel_registerName("decodeData:seed:externalizedContext:error:");
                (void)l8_swap_any(class_getClassMethod(cls, encodeSel),
                                  "+encodeData:seed:externalizedContext:error:", 6,
                                  kAcmEncodings, 1, (IMP)l8_acm_encode, &gOriginalEncode);
                (void)l8_swap_any(class_getClassMethod(cls, decodeSel),
                                  "+decodeData:seed:externalizedContext:error:", 6,
                                  kAcmEncodings, 1, (IMP)l8_acm_decode, &gOriginalDecode);
                atomic_store(&gAcmHelperDone, true);
            });
        }
    }

    if (!atomic_load(&gAcmClientDone)) {
        Class client = objc_lookUpClass("LAClient");
        if (client != Nil) {
            static dispatch_once_t once;
            dispatch_once(&once, ^{
                static const char *const seedEncodings[] = {"v@:@?", "v@:@"};
                Method seedMethod = class_getInstanceMethod(
                    client, sel_registerName("credentialEncodingSeedWithReply:"));
                (void)l8_swap_any(seedMethod, "credentialEncodingSeedWithReply:", 3,
                                  seedEncodings, 2, (IMP)l8_acm_seedWithReply,
                                  &gOriginalSeedWithReply);
                atomic_store(&gAcmClientDone, true);
            });
        }
    }

    if (!atomic_load(&gAcmExtractableDone)) {
        Class ext = objc_lookUpClass("LACSExtractablePassword");
        if (ext != Nil) {
            static dispatch_once_t once;
            dispatch_once(&once, ^{
                static const char *const initErrEnc[] = {"@@:@^@"};
                static const char *const dataErrEnc[] = {"@@:^@"};
                static const char *const dataEnc[] = {"@@:"};
                static const char *const initPwEnc[] = {"@@:@"};
                (void)l8_swap_any(
                    class_getInstanceMethod(ext, sel_registerName("initWithData:error:")),
                    "LACSExtractablePassword initWithData:error:", 4, initErrEnc, 1,
                    (IMP)l8_extractable_initWithDataError, &gOriginalExtractableInitData);
                (void)l8_swap_any(
                    class_getInstanceMethod(ext, sel_registerName("initWithPassword:")),
                    "LACSExtractablePassword initWithPassword:", 3, initPwEnc, 1,
                    (IMP)l8_extractable_initWithPassword, &gOriginalExtractableInitPassword);
                (void)l8_swap_any(
                    class_getInstanceMethod(ext, sel_registerName("data:")),
                    "LACSExtractablePassword data:", 3, dataErrEnc, 1,
                    (IMP)l8_extractable_dataErr, &gOriginalExtractableDataErr);
                (void)l8_swap_any(
                    class_getInstanceMethod(ext, sel_registerName("data")),
                    "LACSExtractablePassword data", 2, dataEnc, 1,
                    (IMP)l8_extractable_data, &gOriginalExtractableData);
                atomic_store(&gAcmExtractableDone, true);
            });
        }
    }

    /* LocalAuthenticationUIService builds LACSUnmanagedExtractablePassword from
     * the typed passcode before sending the verification request to coreauthd. */
    if (!atomic_load(&gAcmUnmanagedDone)) {
        Class unmanaged = objc_lookUpClass("LACSUnmanagedExtractablePassword");
        if (unmanaged != Nil) {
            static dispatch_once_t once;
            dispatch_once(&once, ^{
                static const char *const initErrEnc[] = {"@@:@^@"};
                static const char *const initPwEnc[] = {"@@:@"};
                static const char *const dataErrEnc[] = {"@@:^@"};
                (void)l8_swap_any(
                    class_getInstanceMethod(unmanaged, sel_registerName("initWithData:error:")),
                    "LACSUnmanagedExtractablePassword initWithData:error:", 4, initErrEnc, 1,
                    (IMP)l8_unmanaged_initWithDataError, &gOriginalUnmanagedInitData);
                (void)l8_swap_any(
                    class_getInstanceMethod(unmanaged, sel_registerName("initWithPassword:")),
                    "LACSUnmanagedExtractablePassword initWithPassword:", 3, initPwEnc, 1,
                    (IMP)l8_unmanaged_initWithPassword, &gOriginalUnmanagedInitPassword);
                (void)l8_swap_any(
                    class_getInstanceMethod(unmanaged, sel_registerName("data:")),
                    "LACSUnmanagedExtractablePassword data:", 3, dataErrEnc, 1,
                    (IMP)l8_unmanaged_dataErr, &gOriginalUnmanagedDataErr);
                atomic_store(&gAcmUnmanagedDone, true);
            });
        }
    }
}
