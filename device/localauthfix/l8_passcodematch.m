/*
 * l8_passcodematch - confirm-step passcode equality hook for Preferences.
 *
 * During Set/Change Passcode, -[LAPSPasscode isEqual:] compares the first and
 * confirmation entries. On SEP-less / slot-0-less boots the stock path
 * extracts plaintext via LACSExtractablePassword -> ACM decrypt and throws
 * NSInternalInconsistencyException.
 *
 * This section hooks initWithPasscode:type:, initWithLocalizedPasscode:type:,
 * and isEqual: on LAPSPasscode. It NEVER retains plaintext NSString objects:
 * on init it encodes the UTF-8 bytes into a transient stack/heap buffer,
 * computes a 32-byte per-process random-keyed HMAC-SHA256 digest, immediately
 * scrubs the temporary buffer with memset_s, and attaches ONLY the 32-byte
 * digest for constant-time comparison in isEqual:.
 *
 * Marker-gated and process-scoped to Preferences.
 */
#define __STDC_WANT_LIB_EXT1__ 1
#import "l8_hooking.h"

#include <CommonCrypto/CommonCrypto.h>
#include <dispatch/dispatch.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

static char kL8PasscodeDigestKey;

static IMP gOriginalInitPasscode;
static IMP gOriginalInitLocalized;
static IMP gOriginalIsEqual;

static uint8_t gProcessHmacKey[CC_SHA256_DIGEST_LENGTH];
static atomic_bool gMatchInstalled = ATOMIC_VAR_INIT(false);

BOOL l8_passcodematch_installed(void) {
    return atomic_load(&gMatchInstalled);
}

static void l8_ensure_hmac_key(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        arc4random_buf(gProcessHmacKey, sizeof(gProcessHmacKey));
    });
}

static NSData *l8_compute_passcode_digest(NSString *string) {
    if (string == nil || ![string isKindOfClass:[NSString class]]) return nil;
    NSUInteger charLen = [string length];
    if (charLen == 0) return nil;

    NSUInteger maxBytes = [string maximumLengthOfBytesUsingEncoding:NSUTF8StringEncoding];
    if (maxBytes == 0 || maxBytes > 4096) return nil;

    char stackBuf[256];
    size_t bufCap = maxBytes <= sizeof(stackBuf) ? sizeof(stackBuf) : maxBytes;
    char *buf = bufCap <= sizeof(stackBuf) ? stackBuf : (char *)malloc(bufCap);
    if (buf == NULL) return nil;

    NSUInteger usedLen = 0;
    NSRange remaining = NSMakeRange(0, charLen);
    BOOL ok = [string getBytes:buf
                     maxLength:bufCap
                    usedLength:&usedLen
                      encoding:NSUTF8StringEncoding
                       options:0
                         range:NSMakeRange(0, charLen)
                remainingRange:&remaining];
    NSData *digestData = nil;
    if (ok && remaining.length == 0 && usedLen > 0) {
        l8_ensure_hmac_key();
        uint8_t digest[CC_SHA256_DIGEST_LENGTH];
        CCHmac(kCCHmacAlgSHA256, gProcessHmacKey, sizeof(gProcessHmacKey),
               buf, usedLen, digest);
        digestData = [[[NSData alloc] initWithBytes:digest length:sizeof(digest)] autorelease];
        memset_s(digest, sizeof(digest), 0, sizeof(digest));
    }

    memset_s(buf, bufCap, 0, bufCap);
    if (buf != stackBuf) {
        free(buf);
    }
    return digestData;
}

static id l8_passcode_init(id self, SEL sel, id string, id type, IMP original) {
    if (original == NULL) return nil;
    id result = ((id (*)(id, SEL, id, id))original)(self, sel, string, type);
    if (result != nil && l8_is_preferences_process() && l8_marker_enabled()) {
        NSData *digest = l8_compute_passcode_digest((NSString *)string);
        if (digest != nil) {
            objc_setAssociatedObject(result, &kL8PasscodeDigestKey, digest,
                                     OBJC_ASSOCIATION_COPY_NONATOMIC);
        }
    }
    return result;
}

static id l8_passcode_initPasscode(id self, SEL sel, id string, id type) {
    return l8_passcode_init(self, sel, string, type, L8_LOAD_IMP(gOriginalInitPasscode));
}

static id l8_passcode_initLocalized(id self, SEL sel, id string, id type) {
    return l8_passcode_init(self, sel, string, type, L8_LOAD_IMP(gOriginalInitLocalized));
}

static BOOL l8_passcode_isEqual(id self, SEL sel, id other) {
    if (l8_is_preferences_process() && l8_marker_enabled()) {
        if (self == other) return YES;
        if (other == nil) return NO;
        NSData *d1 = objc_getAssociatedObject(self, &kL8PasscodeDigestKey);
        NSData *d2 = objc_getAssociatedObject(other, &kL8PasscodeDigestKey);
        if (d1 != nil && d2 != nil &&
            [d1 isKindOfClass:[NSData class]] && [d2 isKindOfClass:[NSData class]] &&
            [d1 length] == CC_SHA256_DIGEST_LENGTH &&
            [d2 length] == CC_SHA256_DIGEST_LENGTH) {
            return timingsafe_bcmp([d1 bytes], [d2 bytes], CC_SHA256_DIGEST_LENGTH) == 0;
        }
    }
    IMP orig = L8_LOAD_IMP(gOriginalIsEqual);
    if (orig != NULL) {
        return ((BOOL (*)(id, SEL, id))orig)(self, sel, other);
    }
    return self == other;
}

void l8_passcodematch_install_if_ready(void) {
    if (!l8_is_preferences_process()) return;
    Class cls = objc_lookUpClass("LAPSPasscode");
    if (cls == Nil) return;

    static dispatch_once_t once;
    dispatch_once(&once, ^{
        static const char *const initEncodings[] = {"@@:@@"};
        static const char *const isEqualEncodings[] = {"B@:@", "c@:@"};

        (void)l8_swap_any(class_getInstanceMethod(cls, sel_registerName("initWithPasscode:type:")),
                          "LAPSPasscode initWithPasscode:type:", 4, initEncodings, 1,
                          (IMP)l8_passcode_initPasscode, &gOriginalInitPasscode);
        (void)l8_swap_any(class_getInstanceMethod(cls, sel_registerName("initWithLocalizedPasscode:type:")),
                          "LAPSPasscode initWithLocalizedPasscode:type:", 4, initEncodings, 1,
                          (IMP)l8_passcode_initLocalized, &gOriginalInitLocalized);
        (void)l8_swap_any(class_getInstanceMethod(cls, sel_registerName("isEqual:")),
                          "LAPSPasscode isEqual:", 3, isEqualEncodings, 2,
                          (IMP)l8_passcode_isEqual, &gOriginalIsEqual);
        atomic_store(&gMatchInstalled, true);
    });
}
