#!/bin/bash
# Host self-test for the l8keychain interposer: blob round-trip through the
# real replacement functions, gate behavior (marker, progname, keybag,
# keyclass), HMAC-failure handling, and the pass-through wiring to stub
# replacees. Everything runs against temporary paths via the compiled-in
# override macros; no device needed. Compile errors are NOT masked: no
# pipelines on the compile command.
set -e
cd "$(dirname "$0")"
OUT="${OUT:-/tmp/l8kc-hosttest}"

cat > .host-test-main.c <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The test defines the "real" replacees so pass-through is observable: any
 * call that reaches here was declined by the shim, and the stub reports it
 * through a flag the assertions check. */
int stub_hits = 0;
int stub_unwrap_rc = 0xe00002f0;

int aks_wrap_key(const void *source, int source_len, int keyclass,
                 int keybag, void *out_buf, int *dest_len, int *actual_class)
{
    (void)source; (void)source_len; (void)keyclass; (void)keybag;
    (void)out_buf; (void)dest_len; (void)actual_class;
    stub_hits++;
    return 0xe00002f0; /* what the real one returns with no key available */
}

int aks_unwrap_key(const void *source, int source_len, int keyclass,
                   int keybag, void *out_buf, int *dest_len)
{
    (void)source; (void)source_len; (void)keyclass; (void)keybag;
    (void)out_buf; (void)dest_len;
    stub_hits++;
    return stub_unwrap_rc;
}

/* The shim's declarations must bind to these stubs. */
#include "l8keychain.m"

static int failures;

static void check(const char *what, int condition)
{
    printf("%-52s %s\n", what, condition ? "ok" : "FAIL");
    if (!condition)
        failures++;
}

int main(void)
{
    const uint8_t secret[40] = "photo library gate would store this much";
    uint8_t out[512];
    int dest_len;
    int actual_class;
    int rc;

    /* Off by default: the marker files do not exist in the sandbox. */
    dest_len = (int)sizeof(out);
    rc = l8_aks_wrap_key(secret, 40, 6, 0, out, &dest_len, &actual_class);
    check("dormant without marker (pass-through)", stub_hits == 1 && rc == 0xe00002f0);

    /* Create the enable marker. */
    FILE *f = fopen(L8KEYCHAIN_MARKER_DATA, "w");
    check("marker creatable", f != NULL);
    if (f) fclose(f);

    stub_hits = 0;
    dest_len = (int)sizeof(out);
    rc = l8_aks_wrap_key(secret, 40, 6, 0, out, &dest_len, &actual_class);
    check("wrap class 6 succeeds", rc == 0);
    check("wrap reports blob length", dest_len == (int)blob_length_for(40));
    check("wrap sets actual_class", actual_class == 6);
    check("wrap carries L8KC magic", dest_len > 24 && memcmp(out, "L8KC", 4) == 0);
    check("wrap carries class byte", out[5] == 6);
    check("wrap is not plaintext", memcmp(out + 24, secret, 8) != 0);

    uint8_t back[512];
    int back_len = (int)sizeof(back);
    rc = l8_aks_unwrap_key(out, dest_len, 6, 0, back, &back_len);
    check("unwrap round-trips", rc == 0 && back_len == 40 && memcmp(back, secret, 40) == 0);

    /* A second wrap of the same plaintext must decrypt to the same bytes
     * under a fresh nonce, and the two blobs must differ. */
    uint8_t out2[512];
    int dest_len2 = (int)sizeof(out2);
    rc = l8_aks_unwrap_key(out, dest_len, 6, 0, back, &back_len);
    rc = l8_aks_wrap_key(secret, 40, 6, 0, out2, &dest_len2, &actual_class);
    check("fresh nonce makes distinct blob", dest_len == dest_len2 && memcmp(out, out2, (size_t)dest_len) != 0);
    check("second blob unwraps too",
          l8_aks_unwrap_key(out2, dest_len2, 6, 0, back, &back_len) == 0 &&
          back_len == 40 && memcmp(back, secret, 40) == 0);

    /* Metadata class shares the mechanism. */
    uint8_t meta[256];
    int meta_len = (int)sizeof(meta);
    rc = l8_aks_wrap_key(secret, 40, 39, 0, meta, &meta_len, &actual_class);
    check("wrap class 39 (metadata) succeeds", rc == 0 && meta_len == (int)blob_length_for(40));
    back_len = (int)sizeof(back);
    rc = l8_aks_unwrap_key(meta, meta_len, 39, 0, back, &back_len);
    check("unwrap class 39 round-trips", rc == 0 && back_len == 40);

    /* Class 7 (ck): the class wifid's AirPort password add actually uses
     * (measured on device 2026-11-04), and class 10 (cku). */
    uint8_t ck[256];
    int ck_len = (int)sizeof(ck);
    rc = l8_aks_wrap_key(secret, 40, 7, 0, ck, &ck_len, &actual_class);
    check("wrap class 7 (ck, Wi-Fi) succeeds", rc == 0 && ck_len == (int)blob_length_for(40));
    back_len = (int)sizeof(back);
    rc = l8_aks_unwrap_key(ck, ck_len, 7, 0, back, &back_len);
    check("unwrap class 7 round-trips", rc == 0 && back_len == 40 && memcmp(back, secret, 40) == 0);
    uint8_t cku[256];
    int cku_len = (int)sizeof(cku);
    rc = l8_aks_wrap_key(secret, 40, 10, 0, cku, &cku_len, &actual_class);
    check("wrap class 10 (cku) succeeds", rc == 0);
    back_len = (int)sizeof(back);
    rc = l8_aks_unwrap_key(cku, cku_len, 10, 0, back, &back_len);
    check("unwrap class 10 round-trips", rc == 0 && back_len == 40);

    /* A class-7 blob does not unwrap as class 6: cross-class stays a
     * pass-through for every served class, not only the old two. */
    stub_hits = 0;
    back_len = (int)sizeof(back);
    rc = l8_aks_unwrap_key(ck, ck_len, 6, 0, back, &back_len);
    check("cross-class 7->6 unwrap passes through", stub_hits == 1 && rc == 0xe00002f0);

    /* Cross-class unwrap is a pass-through: a class-6 blob does not belong
     * to class 39, and the shim must not silently cross-decrypt. */
    stub_hits = 0;
    back_len = (int)sizeof(back);
    rc = l8_aks_unwrap_key(out, dest_len, 39, 0, back, &back_len);
    check("cross-class unwrap passes through", stub_hits == 1 && rc == 0xe00002f0);

    /* A non-device keybag is never ours. */
    stub_hits = 0;
    dest_len = (int)sizeof(out);
    rc = l8_aks_wrap_key(secret, 40, 6, 3, out, &dest_len, &actual_class);
    check("non-device keybag passes through", stub_hits == 1 && rc == 0xe00002f0);

    /* An unknown class is never ours. Class 13 is outside the keychain
     * item-secret classes (6..12) and extended classes (38..44). */
    stub_hits = 0;
    dest_len = (int)sizeof(out);
    rc = l8_aks_wrap_key(secret, 40, 13, 0, out, &dest_len, &actual_class);
    check("unserved class 13 passes through", stub_hits == 1 && rc == 0xe00002f0);

    /* Class 8 (dk) is served (observed live in rapportd on 22H390). */
    stub_hits = 0;
    dest_len = (int)sizeof(out);
    rc = l8_aks_wrap_key(secret, 40, 8, 0, out, &dest_len, &actual_class);
    check("served class 8 wraps", stub_hits == 0 && rc == 0 && dest_len == 96);

    /* A blob with a corrupted MAC must fail, not decrypt. Re-wrap a fresh
     * class-6 blob first: the earlier tests reuse out as scratch. */
    dest_len = (int)sizeof(out);
    rc = l8_aks_wrap_key(secret, 40, 6, 0, out, &dest_len, &actual_class);
    check("fresh class-6 wrap for tamper test", rc == 0);
    out[dest_len - 1] ^= 0x40;
    back_len = (int)sizeof(back);
    rc = l8_aks_unwrap_key(out, dest_len, 6, 0, back, &back_len);
    check("tampered blob refuses to decrypt", rc == 0xe00002fc && back_len == (int)sizeof(back));

    /* A non-L8KC blob passes through (an AKS blob from a previous life). */
    stub_hits = 0;
    uint8_t legacy[64];
    memset(legacy, 0xAB, sizeof(legacy));
    back_len = (int)sizeof(back);
    rc = l8_aks_unwrap_key(legacy, (int)sizeof(legacy), 6, 0, back, &back_len);
    check("non-L8KC blob passes through", stub_hits == 1 && rc == 0xe00002f0);

    /* The oversize guard. */
    stub_hits = 0;
    dest_len = (int)sizeof(out);
    rc = l8_aks_wrap_key(out, L8KEYCHAIN_MAXIMUM_ITEM_BYTES + 1, 6, 0, out,
                         &dest_len, &actual_class);
    check("oversize item passes through", stub_hits == 1 && rc == 0xe00002f0);

    /* NULL args are declined, never dereferenced. */
    stub_hits = 0;
    rc = l8_aks_wrap_key(NULL, 40, 6, 0, out, &dest_len, &actual_class);
    check("NULL source declined", stub_hits == 1);

    /* ------------------------------------------------------------------
     * RFC 3394 compact wrap/unwrap (iOS 18 securityd 32 -> 40-byte path)
     * ------------------------------------------------------------------ */
    const uint8_t key32[32] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
        0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x01
    };
    const int served_classes[4] = { 6, 7, 10, 39 };
    uint8_t wrapped_by_class[4][40];

    for (size_t i = 0; i < 4; i++) {
        int cls = served_classes[i];
        uint8_t wbuf[48];
        memset(wbuf, 0xDD, sizeof(wbuf));
        int wlen = 40;
        actual_class = -1;
        stub_hits = 0;
        rc = l8_aks_wrap_key(key32, 32, cls, 0, wbuf, &wlen, &actual_class);

        int guard_ok = 1;
        for (size_t g = 40; g < sizeof(wbuf); g++) {
            if (wbuf[g] != 0xDD)
                guard_ok = 0;
        }
        char label[64];
        snprintf(label, sizeof(label), "rfc3394 wrap class %d (32->40)", cls);
        check(label, stub_hits == 0 && rc == 0 && wlen == 40 &&
              actual_class == cls && memcmp(wbuf, key32, 8) != 0 && guard_ok);
        memcpy(wrapped_by_class[i], wbuf, 40);

        uint8_t ubuf[40];
        memset(ubuf, 0xEE, sizeof(ubuf));
        int ulen = 32;
        stub_hits = 0;
        rc = l8_aks_unwrap_key(wbuf, 40, cls, 0, ubuf, &ulen);
        guard_ok = 1;
        for (size_t g = 32; g < sizeof(ubuf); g++) {
            if (ubuf[g] != 0xEE)
                guard_ok = 0;
        }
        snprintf(label, sizeof(label), "rfc3394 unwrap class %d (40->32)", cls);
        check(label, stub_hits == 0 && rc == 0 && ulen == 32 &&
              memcmp(ubuf, key32, 32) == 0 && guard_ok);
    }

    /* Per-class key isolation: same plaintext yields distinct wrapped bytes. */
    check("rfc3394 class 6 and 7 ciphertexts differ",
          memcmp(wrapped_by_class[0], wrapped_by_class[1], 40) != 0);

    /* Optional actual_class == NULL is tolerated on RFC 3394 wrap. */
    {
        uint8_t wbuf[40];
        int wlen = 40;
        stub_hits = 0;
        rc = l8_aks_wrap_key(key32, 32, 6, 0, wbuf, &wlen, NULL);
        check("rfc3394 wrap allows NULL actual_class",
              stub_hits == 0 && rc == 0 && wlen == 40);
    }

    /* Intermediate compact size (< 88) uses RFC 3394; >= 88 keeps L8KC. */
    {
        uint8_t mid[88];
        int mid_len = 64;
        stub_hits = 0;
        rc = l8_aks_wrap_key(key32, 32, 6, 0, mid, &mid_len, &actual_class);
        check("rfc3394 chosen when dest_len 64 < 88",
              stub_hits == 0 && rc == 0 && mid_len == 40);

        int l8_len = 88;
        stub_hits = 0;
        rc = l8_aks_wrap_key(key32, 32, 6, 0, mid, &l8_len, &actual_class);
        check("L8KC chosen at exact threshold dest_len 88",
              stub_hits == 0 && rc == 0 && l8_len == 88 &&
              memcmp(mid, "L8KC", 4) == 0);
    }

    /* Tampered 40-byte RFC 3394 blob must fail integrity and fall through
     * without clobbering out_buf or dest_len. */
    {
        uint8_t tampered[40];
        memcpy(tampered, wrapped_by_class[0], 40);
        tampered[0] ^= 0x01;
        uint8_t ubuf[32];
        memset(ubuf, 0xCC, sizeof(ubuf));
        int ulen = 32;
        stub_hits = 0;
        rc = l8_aks_unwrap_key(tampered, 40, 6, 0, ubuf, &ulen);
        int untouched = 1;
        for (size_t g = 0; g < sizeof(ubuf); g++) {
            if (ubuf[g] != 0xCC)
                untouched = 0;
        }
        check("rfc3394 tampered head falls through cleanly",
              stub_hits == 1 && (unsigned)rc == 0xe00002f0u && ulen == 32 && untouched);

        memcpy(tampered, wrapped_by_class[0], 40);
        tampered[39] ^= 0x80;
        memset(ubuf, 0xCC, sizeof(ubuf));
        ulen = 32;
        stub_hits = 0;
        rc = l8_aks_unwrap_key(tampered, 40, 6, 0, ubuf, &ulen);
        untouched = 1;
        for (size_t g = 0; g < sizeof(ubuf); g++) {
            if (ubuf[g] != 0xCC)
                untouched = 0;
        }
        check("rfc3394 tampered tail falls through cleanly",
              stub_hits == 1 && (unsigned)rc == 0xe00002f0u && ulen == 32 && untouched);
    }

    /* Cross-class RFC 3394 unwrap (class 7 wrapped, class 10 unwrapped)
     * must fail integrity check and fall through without clobbering out_buf. */
    {
        uint8_t ubuf[32];
        memset(ubuf, 0xCC, sizeof(ubuf));
        int ulen = 32;
        stub_hits = 0;
        rc = l8_aks_unwrap_key(wrapped_by_class[1], 40, 10, 0, ubuf, &ulen);
        int untouched = 1;
        for (size_t g = 0; g < sizeof(ubuf); g++) {
            if (ubuf[g] != 0xCC)
                untouched = 0;
        }
        check("rfc3394 cross-class 7->10 falls through",
              stub_hits == 1 && (unsigned)rc == 0xe00002f0u && ulen == 32 && untouched);
    }

    /* Wrap buffer too small (39 < 40) falls through without overrun. */
    {
        uint8_t sbuf[48];
        memset(sbuf, 0xDD, sizeof(sbuf));
        int slen = 39;
        actual_class = -1;
        stub_hits = 0;
        rc = l8_aks_wrap_key(key32, 32, 10, 0, sbuf, &slen, &actual_class);
        int untouched = 1;
        for (size_t g = 0; g < sizeof(sbuf); g++) {
            if (sbuf[g] != 0xDD)
                untouched = 0;
        }
        check("rfc3394 wrap too small (39 < 40) falls through",
              stub_hits == 1 && (unsigned)rc == 0xe00002f0u && slen == 39 &&
              actual_class == -1 && untouched);
    }

    /* Unwrap buffer too small (31 < 32) falls through without overrun. */
    {
        uint8_t ubuf[40];
        memset(ubuf, 0xCC, sizeof(ubuf));
        int ulen = 31;
        stub_hits = 0;
        rc = l8_aks_unwrap_key(wrapped_by_class[0], 40, 6, 0, ubuf, &ulen);
        int untouched = 1;
        for (size_t g = 0; g < sizeof(ubuf); g++) {
            if (ubuf[g] != 0xCC)
                untouched = 0;
        }
        check("rfc3394 unwrap too small (31 < 32) falls through",
              stub_hits == 1 && (unsigned)rc == 0xe00002f0u && ulen == 31 && untouched);
    }

    /* Non-multiple-of-8 source with compact buffer falls through cleanly. */
    {
        uint8_t odd[33];
        memset(odd, 0x5A, sizeof(odd));
        uint8_t obuf[48];
        memset(obuf, 0xDD, sizeof(obuf));
        int olen = 41;
        stub_hits = 0;
        rc = l8_aks_wrap_key(odd, 33, 6, 0, obuf, &olen, &actual_class);
        check("rfc3394 non-8-byte-aligned falls through",
              stub_hits == 1 && (unsigned)rc == 0xe00002f0u && olen == 41);
    }

    /* Unserved class and foreign keybag stay pass-through at 40-byte size. */
    {
        uint8_t wbuf[40];
        int wlen = 40;
        stub_hits = 0;
        rc = l8_aks_wrap_key(key32, 32, 13, 0, wbuf, &wlen, &actual_class);
        check("rfc3394 unserved class 13 passes through",
              stub_hits == 1 && (unsigned)rc == 0xe00002f0u);

        wlen = 40;
        stub_hits = 0;
        rc = l8_aks_wrap_key(key32, 32, 6, 3, wbuf, &wlen, &actual_class);
        check("rfc3394 foreign keybag passes through",
              stub_hits == 1 && (unsigned)rc == 0xe00002f0u);
    }

    /* Heap scratch path (> 128 bytes): 256-byte wrap into 264-byte buffer. */
    {
        uint8_t big_in[256];
        for (size_t i = 0; i < sizeof(big_in); i++)
            big_in[i] = (uint8_t)(i ^ 0xA5);
        uint8_t big_ct[264];
        int big_ct_len = 264;
        stub_hits = 0;
        rc = l8_aks_wrap_key(big_in, 256, 7, 0, big_ct, &big_ct_len, &actual_class);
        check("rfc3394 heap wrap (256->264)",
              stub_hits == 0 && rc == 0 && big_ct_len == 264);

        uint8_t big_out[256];
        int big_out_len = 256;
        stub_hits = 0;
        rc = l8_aks_unwrap_key(big_ct, 264, 7, 0, big_out, &big_out_len);
        check("rfc3394 heap unwrap (264->256)",
              stub_hits == 0 && rc == 0 && big_out_len == 256 &&
              memcmp(big_out, big_in, 256) == 0);
    }

    /* iOS 18 extended ks_crypt keychain classes (38..44) round-trip via RFC 3394. */
    {
        const int ext_classes[] = { 38, 40, 41, 42, 43, 44 };
        for (size_t i = 0; i < sizeof(ext_classes) / sizeof(ext_classes[0]); i++) {
            int cls = ext_classes[i];
            uint8_t wbuf[40], ubuf[32];
            int wlen = 40, ulen = 32;
            stub_hits = 0;
            rc = l8_aks_wrap_key(key32, 32, cls, 0, wbuf, &wlen, &actual_class);
            int u_rc = l8_aks_unwrap_key(wbuf, 40, cls, 0, ubuf, &ulen);
            char label[64];
            snprintf(label, sizeof(label), "rfc3394 round-trip iOS18 ext class %d", cls);
            check(label, stub_hits == 0 && rc == 0 && wlen == 40 &&
                  u_rc == 0 && ulen == 32 && memcmp(ubuf, key32, 32) == 0);
        }
        /* Stale unwrap returning 0xe00002e2 from empty slot 0 translates to drop (0xe00002fc). */
        uint8_t stale[40];
        memset(stale, 0x5A, sizeof(stale));
        uint8_t ubuf[32];
        int ulen = 32;
        stub_hits = 0;
        stub_unwrap_rc = 0xe00002e2;
        rc = l8_aks_unwrap_key(stale, 40, 42, 0, ubuf, &ulen);
        stub_unwrap_rc = 0xe00002f0;
        check("stale unwrap 0xe00002e2 translates to drop",
              stub_hits == 1 && (unsigned)rc == 0xe00002fcu);
    }

    remove(L8KEYCHAIN_MARKER_DATA);

    /* Marker removed: compact RFC 3394 wrap/unwrap returns to pass-through. */
    {
        uint8_t wbuf[40];
        int wlen = 40;
        stub_hits = 0;
        rc = l8_aks_wrap_key(key32, 32, 6, 0, wbuf, &wlen, &actual_class);
        check("rfc3394 wrap dormant without marker",
              stub_hits == 1 && (unsigned)rc == 0xe00002f0u);

        uint8_t ubuf[32];
        int ulen = 32;
        stub_hits = 0;
        rc = l8_aks_unwrap_key(wrapped_by_class[0], 40, 6, 0, ubuf, &ulen);
        check("rfc3394 unwrap dormant without marker",
              stub_hits == 1 && (unsigned)rc == 0xe00002f0u);
    }

    remove(L8KEYCHAIN_MASTER_PATH);

    if (failures) {
        printf("\n%d FAILURES\n", failures);
        return 1;
    }
    printf("\nall l8keychain host tests passed\n");
    return 0;
}
EOF

# The harness includes l8keychain.m with the override macros active: sandbox
# paths, host test target name, and interpose-as-nothing (the harness calls
# the replacements directly).
xcrun clang -arch arm64 \
    -D'DYLD_INTERPOSE(r,a)=' \
    "-DL8KEYCHAIN_MARKER_UID=$(id -u)" \
    -DL8KEYCHAIN_TARGET_PROGRAM='"securityd-host-test"' \
    -DL8KEYCHAIN_MARKER_SYSTEM='"/tmp/l8kc-sandbox/marker-system"' \
    -DL8KEYCHAIN_MARKER_DATA='"/tmp/l8kc-sandbox/marker-data"' \
    -DL8KEYCHAIN_MASTER_PATH='"/tmp/l8kc-sandbox/master"' \
    -o "$OUT" .host-test-main.c

mkdir -p /tmp/l8kc-sandbox
# getprogname() in the harness binary is the binary name; the shim checks
# against the overridden target name, so the binary must carry it.
cp "$OUT" "/tmp/l8kc-sandbox/securityd-host-test" 2>/dev/null || true
"/tmp/l8kc-sandbox/securityd-host-test"
rc=$?
rm -f "$OUT" "/tmp/l8kc-sandbox/securityd-host-test" .host-test-main.c
exit $rc
