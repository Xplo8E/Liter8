#define __STDC_WANT_LIB_EXT1__ 1
#include "l8_acm_core.h"

#include <CommonCrypto/CommonCrypto.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

static int l8_sha256(const void *data, size_t len, uint8_t out[CC_SHA256_DIGEST_LENGTH]) {
    if ((data == NULL && len > 0) || len > (size_t)UINT32_MAX || out == NULL) {
        return -1;
    }
    CC_SHA256(data, (CC_LONG)len, out);
    return 0;
}

/* HKDF-SHA256 (RFC 5869) with a single output block of want_len bytes; the
 * two derived keys never need more than one expand round. Returns 0 on
 * success; an allocation or parameter failure is reported rather than silently
 * answered with zero keys. */
static int l8_hkdf_sha256(const uint8_t master[L8_ACM_MASTER_LEN],
                          const uint8_t salt[CC_SHA256_DIGEST_LENGTH],
                          const char *info, size_t info_len,
                          uint8_t *out, size_t want_len) {
    if (master == NULL || salt == NULL || out == NULL || want_len == 0 ||
        want_len > CC_SHA256_DIGEST_LENGTH || (info == NULL && info_len > 0)) {
        return -1;
    }
    size_t info_full = 0;
    if (__builtin_add_overflow(info_len, (size_t)1, &info_full)) {
        return -1;
    }

    uint8_t prk[CC_SHA256_DIGEST_LENGTH];
    uint8_t block[CC_SHA256_DIGEST_LENGTH];
    uint8_t *t_input = malloc(info_full);
    if (t_input == NULL) {
        return -1;
    }

    /* extract: PRK = HMAC-SHA256(salt, IKM) */
    CCHmac(kCCHmacAlgSHA256, salt, CC_SHA256_DIGEST_LENGTH, master, L8_ACM_MASTER_LEN, prk);
    /* expand round 1: T(1) = HMAC(PRK, info || 0x01) */
    if (info_len > 0) {
        memcpy(t_input, info, info_len);
    }
    t_input[info_len] = 0x01;
    CCHmac(kCCHmacAlgSHA256, prk, CC_SHA256_DIGEST_LENGTH, t_input, info_full, block);
    memcpy(out, block, want_len);

    memset_s(prk, sizeof(prk), 0, sizeof(prk));
    memset_s(block, sizeof(block), 0, sizeof(block));
    memset_s(t_input, info_full, 0, info_full);
    free(t_input);
    return 0;
}

/* Returns 0 on success, -1 on failure; zeroes both key outputs on any failure. */
static int l8_derive_keys(const uint8_t master[L8_ACM_MASTER_LEN],
                          const void *seed, size_t seed_len,
                          const void *ctx, size_t ctx_len,
                          uint8_t key_enc[32], uint8_t key_mac[32]) {
    if (master == NULL || key_enc == NULL || key_mac == NULL ||
        (seed == NULL && seed_len > 0) || (ctx == NULL && ctx_len > 0)) {
        if (key_enc != NULL) memset_s(key_enc, 32, 0, 32);
        if (key_mac != NULL) memset_s(key_mac, 32, 0, 32);
        return -1;
    }

    size_t bound = 0;
    if (__builtin_add_overflow(seed_len, ctx_len, &bound) || bound > (size_t)UINT32_MAX) {
        memset_s(key_enc, 32, 0, 32);
        memset_s(key_mac, 32, 0, 32);
        return -1;
    }

    uint8_t salt[CC_SHA256_DIGEST_LENGTH];
    size_t alloc_len = bound > 0 ? bound : 1;
    uint8_t *bound_buf = malloc(alloc_len);
    if (bound_buf == NULL) {
        memset_s(key_enc, 32, 0, 32);
        memset_s(key_mac, 32, 0, 32);
        return -1;
    }
    if (seed_len > 0) memcpy(bound_buf, seed, seed_len);
    if (ctx_len > 0) memcpy(bound_buf + seed_len, ctx, ctx_len);

    int rc = l8_sha256(bound_buf, bound, salt);
    memset_s(bound_buf, alloc_len, 0, alloc_len);
    free(bound_buf);

    if (rc == 0) {
        rc = l8_hkdf_sha256(master, salt, "l8acm-enc", 9, key_enc, 32);
    }
    if (rc == 0) {
        rc = l8_hkdf_sha256(master, salt, "l8acm-mac", 9, key_mac, 32);
    }
    memset_s(salt, sizeof(salt), 0, sizeof(salt));
    if (rc != 0) {
        memset_s(key_enc, 32, 0, 32);
        memset_s(key_mac, 32, 0, 32);
    }
    return rc;
}

/* MAC input: header || len64(seed) || seed || len64(ctx) || ctx || ct.
 * The length prefixes keep the seed/context binding unambiguous. */
static int l8_compute_mac(const uint8_t key_mac[32], const uint8_t *header,
                          size_t header_len, const void *seed, size_t seed_len,
                          const void *ctx, size_t ctx_len, const uint8_t *ct,
                          size_t ct_len, uint8_t mac[L8_ACM_MAC_LEN]) {
    if (key_mac == NULL || header == NULL || mac == NULL ||
        (seed == NULL && seed_len > 0) || (ctx == NULL && ctx_len > 0) ||
        (ct == NULL && ct_len > 0)) {
        return -1;
    }

    size_t input_len = 0;
    if (__builtin_add_overflow(header_len, (size_t)16, &input_len) ||
        __builtin_add_overflow(input_len, seed_len, &input_len) ||
        __builtin_add_overflow(input_len, ctx_len, &input_len) ||
        __builtin_add_overflow(input_len, ct_len, &input_len)) {
        return -1;
    }

    size_t alloc_len = input_len > 0 ? input_len : 1;
    uint8_t *input = malloc(alloc_len);
    if (input == NULL) return -1;

    size_t at = 0;
    memcpy(input + at, header, header_len);
    at += header_len;
    for (int i = 0; i < 8; i++) input[at + i] = (uint8_t)((uint64_t)seed_len >> (8 * (7 - i)));
    at += 8;
    if (seed_len > 0) memcpy(input + at, seed, seed_len);
    at += seed_len;
    for (int i = 0; i < 8; i++) input[at + i] = (uint8_t)((uint64_t)ctx_len >> (8 * (7 - i)));
    at += 8;
    if (ctx_len > 0) memcpy(input + at, ctx, ctx_len);
    at += ctx_len;
    if (ct_len > 0) memcpy(input + at, ct, ct_len);
    at += ct_len;

    CCHmac(kCCHmacAlgSHA256, key_mac, 32, input, at, mac);
    memset_s(input, alloc_len, 0, alloc_len);
    free(input);
    return 0;
}

static int l8_ctr_xor(const uint8_t key[32], const uint8_t nonce[L8_ACM_NONCE_LEN],
                      const uint8_t *in, size_t len, uint8_t *out) {
    if (key == NULL || nonce == NULL || (len > 0 && (in == NULL || out == NULL))) {
        return -1;
    }
    CCCryptorRef cryptor = NULL;
    size_t moved = 0;
    if (CCCryptorCreateWithMode(kCCEncrypt, kCCModeCTR, kCCAlgorithmAES, ccNoPadding,
                                nonce, key, 32, NULL, 0, 0, 0,
                                &cryptor) != kCCSuccess) {
        return -1;
    }
    if (len > 0) {
        if (CCCryptorUpdate(cryptor, in, len, out, len, &moved) != kCCSuccess ||
            moved != len) {
            CCCryptorRelease(cryptor);
            return -1;
        }
    }
    CCCryptorRelease(cryptor);
    return 0;
}

int l8_acm_core_is_our_blob(const void *blob, size_t blob_len) {
    return blob != NULL && blob_len >= L8_ACM_HEADER_LEN + L8_ACM_MAC_LEN &&
           memcmp(blob, "L8CM", 4) == 0 && ((const uint8_t *)blob)[4] == 0x01;
}

int l8_acm_core_encode(const uint8_t master[L8_ACM_MASTER_LEN],
                       const void *seed, size_t seed_len,
                       const void *ctx, size_t ctx_len,
                       const void *data, size_t data_len,
                       uint8_t **out, size_t *out_len) {
    if (master == NULL || out == NULL || out_len == NULL ||
        (data == NULL && data_len > 0) || (seed == NULL && seed_len > 0) ||
        (ctx == NULL && ctx_len > 0)) {
        return -1;
    }
    size_t blob_len = 0;
    if (__builtin_add_overflow((size_t)L8_ACM_HEADER_LEN, data_len, &blob_len) ||
        __builtin_add_overflow(blob_len, (size_t)L8_ACM_MAC_LEN, &blob_len)) {
        return -1;
    }

    uint8_t key_enc[32];
    uint8_t key_mac[32];
    memset(key_enc, 0, sizeof(key_enc));
    memset(key_mac, 0, sizeof(key_mac));

    uint8_t *blob = malloc(blob_len);
    if (blob == NULL) return -1;

    if (l8_derive_keys(master, seed, seed_len, ctx, ctx_len, key_enc, key_mac) != 0) {
        memset_s(key_enc, sizeof(key_enc), 0, sizeof(key_enc));
        memset_s(key_mac, sizeof(key_mac), 0, sizeof(key_mac));
        memset_s(blob, blob_len, 0, blob_len);
        free(blob);
        return -1;
    }
    memcpy(blob, "L8CM", 4);
    blob[4] = 0x01;
    memset(blob + 5, 0, 3);
    arc4random_buf(blob + L8_ACM_HEADER_LEN - L8_ACM_NONCE_LEN, L8_ACM_NONCE_LEN);

    if (l8_ctr_xor(key_enc, blob + L8_ACM_HEADER_LEN - L8_ACM_NONCE_LEN,
                   data, data_len, blob + L8_ACM_HEADER_LEN) != 0) {
        memset_s(key_enc, sizeof(key_enc), 0, sizeof(key_enc));
        memset_s(key_mac, sizeof(key_mac), 0, sizeof(key_mac));
        memset_s(blob, blob_len, 0, blob_len);
        free(blob);
        return -1;
    }
    int rc = l8_compute_mac(key_mac, blob, L8_ACM_HEADER_LEN, seed, seed_len,
                            ctx, ctx_len, blob + L8_ACM_HEADER_LEN, data_len,
                            blob + L8_ACM_HEADER_LEN + data_len);
    memset_s(key_enc, sizeof(key_enc), 0, sizeof(key_enc));
    memset_s(key_mac, sizeof(key_mac), 0, sizeof(key_mac));
    if (rc != 0) {
        memset_s(blob, blob_len, 0, blob_len);
        free(blob);
        return -1;
    }
    *out = blob;
    *out_len = blob_len;
    return 0;
}

int l8_acm_core_decode(const uint8_t master[L8_ACM_MASTER_LEN],
                       const void *seed, size_t seed_len,
                       const void *ctx, size_t ctx_len,
                       const void *blob, size_t blob_len,
                       uint8_t **out, size_t *out_len) {
    if (master == NULL || out == NULL || out_len == NULL ||
        (seed == NULL && seed_len > 0) || (ctx == NULL && ctx_len > 0)) {
        return -1;
    }
    if (!l8_acm_core_is_our_blob(blob, blob_len)) return -2;

    const uint8_t *b = blob;
    size_t ct_len = blob_len - L8_ACM_HEADER_LEN - L8_ACM_MAC_LEN;

    uint8_t key_enc[32];
    uint8_t key_mac[32];
    uint8_t mac[L8_ACM_MAC_LEN];
    memset(key_enc, 0, sizeof(key_enc));
    memset(key_mac, 0, sizeof(key_mac));

    if (l8_derive_keys(master, seed, seed_len, ctx, ctx_len, key_enc, key_mac) != 0) {
        memset_s(key_enc, sizeof(key_enc), 0, sizeof(key_enc));
        memset_s(key_mac, sizeof(key_mac), 0, sizeof(key_mac));
        return -1;
    }
    int rc = l8_compute_mac(key_mac, b, L8_ACM_HEADER_LEN, seed, seed_len,
                            ctx, ctx_len, b + L8_ACM_HEADER_LEN, ct_len, mac);
    memset_s(key_mac, sizeof(key_mac), 0, sizeof(key_mac));
    if (rc != 0) {
        memset_s(key_enc, sizeof(key_enc), 0, sizeof(key_enc));
        memset_s(mac, sizeof(mac), 0, sizeof(mac));
        return -1;
    }

    int ok = (timingsafe_bcmp(mac, b + L8_ACM_HEADER_LEN + ct_len, L8_ACM_MAC_LEN) == 0);
    memset_s(mac, sizeof(mac), 0, sizeof(mac));
    if (!ok) {
        memset_s(key_enc, sizeof(key_enc), 0, sizeof(key_enc));
        return -3;
    }

    size_t plain_alloc = ct_len > 0 ? ct_len : 1;
    uint8_t *plain = malloc(plain_alloc);
    if (plain == NULL) {
        memset_s(key_enc, sizeof(key_enc), 0, sizeof(key_enc));
        return -1;
    }
    if (l8_ctr_xor(key_enc, b + L8_ACM_HEADER_LEN - L8_ACM_NONCE_LEN,
                   b + L8_ACM_HEADER_LEN, ct_len, plain) != 0) {
        memset_s(key_enc, sizeof(key_enc), 0, sizeof(key_enc));
        memset_s(plain, plain_alloc, 0, plain_alloc);
        free(plain);
        return -1;
    }
    memset_s(key_enc, sizeof(key_enc), 0, sizeof(key_enc));
    *out = plain;
    *out_len = ct_len;
    return 0;
}
