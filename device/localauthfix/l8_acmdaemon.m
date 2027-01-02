/*
 * l8_acmdaemon - daemon-side ContextPluginACM credential read-back cache
 * strictly scoped to coreauthd.
 *
 * Unlike earlier builds, this does NOT touch any passcode-set state file;
 * passcode presence is governed authoritatively by l8_passcode_store.
 */
#define __STDC_WANT_LIB_EXT1__ 1
#import "l8_hooking.h"

#include <dispatch/dispatch.h>
#include <pthread.h>
#include <stdatomic.h>
#include <string.h>

#define L8_ACMD_MAX_BLOB 1024
#define L8_ACMD_TYPES 4

static pthread_mutex_t gStoreLock = PTHREAD_MUTEX_INITIALIZER;
static struct {
    int live;
    long type;
    uint8_t bytes[L8_ACMD_MAX_BLOB];
    size_t len;
} gStored[L8_ACMD_TYPES];

static IMP gOriginalDaemonSetCredential;
static IMP gOriginalDaemonCredentialOfType;

static atomic_bool gDaemonInstalled = ATOMIC_VAR_INIT(false);

BOOL l8_acmdaemon_installed(void) {
    return atomic_load(&gDaemonInstalled);
}

static void l8_acmdaemon_store(long type, const void *bytes, size_t len) {
    if (bytes == NULL || len == 0 || len > L8_ACMD_MAX_BLOB) return;
    pthread_mutex_lock(&gStoreLock);
    for (int i = 0; i < L8_ACMD_TYPES; i++) {
        if (gStored[i].live && gStored[i].type == type) {
            memset_s(gStored[i].bytes, sizeof(gStored[i].bytes), 0,
                     sizeof(gStored[i].bytes));
            memcpy(gStored[i].bytes, bytes, len);
            gStored[i].len = len;
            pthread_mutex_unlock(&gStoreLock);
            return;
        }
    }
    for (int i = 0; i < L8_ACMD_TYPES; i++) {
        if (!gStored[i].live) {
            gStored[i].live = 1;
            gStored[i].type = type;
            memcpy(gStored[i].bytes, bytes, len);
            gStored[i].len = len;
            break;
        }
    }
    pthread_mutex_unlock(&gStoreLock);
}

static BOOL l8_acmdaemon_fetch(long type, uint8_t *out, size_t *outLen) {
    pthread_mutex_lock(&gStoreLock);
    for (int i = 0; i < L8_ACMD_TYPES; i++) {
        if (gStored[i].live && gStored[i].type == type &&
            gStored[i].len <= L8_ACMD_MAX_BLOB) {
            memcpy(out, gStored[i].bytes, gStored[i].len);
            *outLen = gStored[i].len;
            pthread_mutex_unlock(&gStoreLock);
            return YES;
        }
    }
    pthread_mutex_unlock(&gStoreLock);
    return NO;
}

static const void *l8_acmdaemon_bytes_of(id data, size_t *len) {
    if (data == nil) {
        *len = 0;
        return NULL;
    }
    const void *bytes = ((const void *(*)(id, SEL))objc_msgSend)(data, sel_registerName("bytes"));
    *len = (size_t)((unsigned long (*)(id, SEL))objc_msgSend)(data, sel_registerName("length"));
    return bytes;
}

static NSData *l8_acmdaemon_reply_data(const void *bytes, size_t len) {
    /* LocalAuthentication's XPC reply signature for credentialOfType:reply:
     * expects NSData * (v24@?0@"NSData"8@"NSError"16). Stock ModuleACM
     * unwraps LACSecureData via -[LACSecureData data] before replying;
     * returning LACSecureData directly throws NSInvalidArgumentException in
     * -[NSXPCEncoder _checkObject:] on iOS 27 (24B156) because LACSecureData
     * inherits from NSObject without NSSecureCoding. */
    return [NSData dataWithBytes:bytes length:len];
}

static void l8_daemon_setCredential(id self, SEL sel, id data, long type, id options,
                                    id originator, id reply) {
    if (l8_is_coreauthd_process() && l8_marker_enabled()) {
        size_t len = 0;
        const void *bytes = l8_acmdaemon_bytes_of(data, &len);
        if (bytes != NULL && len > 0 && len <= L8_ACMD_MAX_BLOB) {
            l8_acmdaemon_store(type, bytes, len);
        }
    }
    ((void (*)(id, SEL, id, long, id, id, id))L8_LOAD_IMP(gOriginalDaemonSetCredential))(
        self, sel, data, type, options, originator, reply);
}

static void l8_daemon_credentialOfType(id self, SEL sel, long type, id originator, id reply) {
    if (l8_is_coreauthd_process() && l8_marker_enabled() && reply != nil) {
        uint8_t blob[L8_ACMD_MAX_BLOB];
        size_t len = 0;
        if (l8_acmdaemon_fetch(type, blob, &len)) {
            NSData *data = l8_acmdaemon_reply_data(blob, len);
            memset_s(blob, sizeof(blob), 0, sizeof(blob));
            if (data != nil) {
                ((void (^)(id, id))reply)(data, nil);
                return;
            }
        }
        memset_s(blob, sizeof(blob), 0, sizeof(blob));
    }
    ((void (*)(id, SEL, long, id, id))L8_LOAD_IMP(gOriginalDaemonCredentialOfType))(
        self, sel, type, originator, reply);
}

void l8_acmdaemon_install_if_ready(void) {
    if (!l8_is_coreauthd_process()) return;
    Class plugin = objc_lookUpClass("ContextPluginACM");
    if (plugin == Nil) return;

    static dispatch_once_t once;
    dispatch_once(&once, ^{
        static const char *const setEncodings[] = {"v@:@q@@@?", "v@:@q@@@@"};
        static const char *const ofTypeEncodings[] = {"v@:q@@?", "v@:q@@"};
        (void)l8_swap_any(
            class_getInstanceMethod(plugin, sel_registerName("setCredential:type:options:"
                                                             "originator:reply:")),
            "ContextPluginACM setCredential:type:options:originator:reply:", 7,
            setEncodings, 2, (IMP)l8_daemon_setCredential, &gOriginalDaemonSetCredential);
        (void)l8_swap_any(
            class_getInstanceMethod(plugin, sel_registerName("credentialOfType:"
                                                             "originator:reply:")),
            "ContextPluginACM credentialOfType:originator:reply:", 5,
            ofTypeEncodings, 2, (IMP)l8_daemon_credentialOfType,
            &gOriginalDaemonCredentialOfType);
        atomic_store(&gDaemonInstalled, true);
    });
}
