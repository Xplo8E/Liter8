/*
 * l8_passcode_store - PBKDF2-HMAC-SHA256 domestic passcode store.
 *
 * Stores a fixed 96-byte binary record on disk (never plaintext), atomic on
 * write and fail-closed on read. In production builds the database path is
 * fixed to /var/mobile/Library/Preferences/com.liter8.passcode.db; only
 * LITER8_LOCALAUTH_TEST allows overriding via L8_PASSCODE_STORE_PATH.
 */
#ifndef L8_PASSCODE_STORE_H
#define L8_PASSCODE_STORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define L8_PC_MAGIC "L8PC"
#define L8_PC_VERSION 1u
#define L8_PC_ITERATIONS 100000u
#define L8_PC_SALT_LEN 32u
#define L8_PC_VERIFIER_LEN 32u
#define L8_PC_RECORD_SIZE 96u
#define L8_PC_MAX_LEN 256u

#define L8_PC_TYPE_SIMPLE_6 0u
#define L8_PC_TYPE_SIMPLE_4 1u
#define L8_PC_TYPE_CUSTOM_NUMERIC 2u
#define L8_PC_TYPE_CUSTOM_ALPHANUMERIC 3u

#define L8_PC_OK 0
#define L8_PC_WRONG 1
#define L8_PC_LOCKED_OUT 2
#define L8_PC_NOT_SET 3
#define L8_PC_ERR (-1)

typedef struct l8_passcode_record {
    char magic[4];
    uint32_t version;
    uint32_t passcode_type;
    uint32_t pin_length;
    uint32_t iterations;
    uint32_t failed_attempts;
    int64_t lockout_until_epoch;
    uint8_t salt[L8_PC_SALT_LEN];
    uint8_t verifier[L8_PC_VERIFIER_LEN];
} l8_passcode_record_t;

bool l8_passcode_store_is_set(void);

int l8_passcode_store_get_meta(uint32_t *out_type, uint32_t *out_len,
                               uint32_t *out_failed, int64_t *out_lockout_until);

int l8_passcode_store_set(const char *passcode, size_t len,
                          uint32_t passcode_type, uint32_t pin_length);

int l8_passcode_store_verify(const char *passcode, size_t len, int64_t now_epoch,
                             uint32_t *out_remaining_backoff);

int l8_passcode_store_clear(void);

#endif
