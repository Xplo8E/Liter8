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
#include <os/log.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef LITER8_ACM_MASTER
#define LITER8_ACM_MASTER "/var/mobile/Library/l8acm.master"
#endif

static IMP gOriginalEncode;
static IMP gOriginalDecode;
static IMP gOriginalSeedWithReply;

static IMP gOriginalExtractableInitData;
static IMP gOriginalExtractableDataErr;
static IMP gOriginalExtractableData;

static char kL8ExtractableBlobKey;

static uint8_t gMasterKey[L8_ACM_MASTER_LEN];
static BOOL gMasterLoaded = NO;
static uint8_t gEphemeralKey[L8_ACM_MASTER_LEN];

static atomic_bool gAcmHelperDone = ATOMIC_VAR_INIT(false);
static atomic_bool gAcmClientDone = ATOMIC_VAR_INIT(false);
static atomic_bool gAcmExtractableDone = ATOMIC_VAR_INIT(false);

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

static const char *l8_acm_master_path(void) {
#ifdef LITER8_LOCALAUTH_TEST
    const char *env = getenv("L8_ACM_MASTER_PATH");
    if (env != NULL && env[0] != '\0') return env;
#endif
    return LITER8_ACM_MASTER;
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

static void l8_acm_load_master_locked(void) {
    if (gMasterLoaded) return;
    const char *path = l8_acm_master_path();
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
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

    char temp[1024];
    if (snprintf(temp, sizeof(temp), "%s.new.%d.%u", path, (int)getpid(), arc4random()) >=
        (int)sizeof(temp)) {
        return;
    }
    fd = open(temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd >= 0) {
        BOOL ok = YES;
#ifndef LITER8_LOCALAUTH_TEST
        /* If root (e.g. coreauthd) creates l8acm.master before mobile
         * (Preferences), hand ownership to mobile (uid 501) matching the
         * parent directory so Preferences is never locked out with EACCES. */
        if (geteuid() == 0) {
            const char *slash = strrchr(path, '/');
            if (slash != NULL && slash > path) {
                char dirbuf[1024];
                size_t dlen = (size_t)(slash - path);
                if (dlen < sizeof(dirbuf)) {
                    memcpy(dirbuf, path, dlen);
                    dirbuf[dlen] = '\0';
                    struct stat dir_st;
                    if (stat(dirbuf, &dir_st) == 0 && dir_st.st_uid == 501) {
                        if (fchown(fd, 501, dir_st.st_gid) != 0) ok = NO;
                    }
                }
            }
        }
#endif
        if (ok && fchmod(fd, 0600) != 0) ok = NO;
        if (ok) arc4random_buf(gMasterKey, L8_ACM_MASTER_LEN);
        if (ok) {
            size_t put = 0;
            while (put < L8_ACM_MASTER_LEN) {
                ssize_t n = write(fd, gMasterKey + put, L8_ACM_MASTER_LEN - put);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    ok = NO;
                    break;
                }
                if (n == 0) { ok = NO; break; }
                put += (size_t)n;
            }
        }
        if (ok && fsync(fd) != 0) ok = NO;
        if (close(fd) != 0) ok = NO;
        if (ok && rename(temp, path) == 0) {
            gMasterLoaded = YES;
            return;
        }
        unlink(temp);
        memset_s(gMasterKey, sizeof(gMasterKey), 0, sizeof(gMasterKey));
        if (!ok) return;
    } else if (errno != EEXIST) {
        return;
    }

    for (int attempt = 0; attempt < 50; attempt++) {
        fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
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
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&mu);
    if (!gMasterLoaded) {
        l8_acm_load_master_locked();
    }
    BOOL loaded = gMasterLoaded;
    pthread_mutex_unlock(&mu);
    return loaded;
}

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

/* Ephemeral L8CM seal/unseal for LACSExtractablePassword in Preferences so
 * -[LAPSPasscode data] / -[LACSExtractablePassword data:] never hits SEP ACM -3
 * while keeping zero plaintext associated objects. */
static id l8_extractable_initWithDataError(id self, SEL sel, id data, id *error) {
    id result = ((id (*)(id, SEL, id, id *))L8_LOAD_IMP(gOriginalExtractableInitData))(
        self, sel, data, error);
    if (result != nil && l8_is_preferences_process() && l8_marker_enabled() &&
        data != nil && [data isKindOfClass:[NSData class]]) {
        l8_ensure_ephemeral_key();
        const void *bytes = [(NSData *)data bytes];
        size_t len = (size_t)[(NSData *)data length];
        if (bytes != NULL && len > 0 && len <= 4096) {
            uint8_t *blob = NULL;
            size_t blobLen = 0;
            if (l8_acm_core_encode(gEphemeralKey, "lacs", 4, NULL, 0, bytes, len,
                                    &blob, &blobLen) == 0) {
                NSData *blobData = [[[NSData alloc] initWithBytes:blob length:blobLen] autorelease];
                memset_s(blob, blobLen, 0, blobLen);
                free(blob);
                objc_setAssociatedObject(result, &kL8ExtractableBlobKey, blobData,
                                         OBJC_ASSOCIATION_COPY_NONATOMIC);
            }
        }
    }
    return result;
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

static id l8_extractable_dataErr(id self, SEL sel, id *error) {
    if (l8_is_preferences_process() && l8_marker_enabled()) {
        NSData *unsealed = l8_extractable_unseal(self);
        if (unsealed != nil) {
            if (error != NULL) *error = nil;
            return unsealed;
        }
    }
    return ((id (*)(id, SEL, id *))L8_LOAD_IMP(gOriginalExtractableDataErr))(self, sel, error);
}

static id l8_extractable_data(id self, SEL sel) {
    if (l8_is_preferences_process() && l8_marker_enabled()) {
        NSData *unsealed = l8_extractable_unseal(self);
        if (unsealed != nil) return unsealed;
    }
    return ((id (*)(id, SEL))L8_LOAD_IMP(gOriginalExtractableData))(self, sel);
}

static const char *const kAcmEncodings[] = {"@@:@@@^@"};

void l8_acm_install_if_ready(void) {
    if (!l8_is_preferences_process() && !l8_is_coreauthd_process()) return;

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
                (void)l8_swap_any(
                    class_getInstanceMethod(ext, sel_registerName("initWithData:error:")),
                    "LACSExtractablePassword initWithData:error:", 4, initErrEnc, 1,
                    (IMP)l8_extractable_initWithDataError, &gOriginalExtractableInitData);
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
}
