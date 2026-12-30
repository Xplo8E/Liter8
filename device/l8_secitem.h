/*
 * Helpers shared by the shims that interpose Security.framework (l8pair,
 * l8wifi, l8remotepairing). Static inline, so each dylib keeps a private copy
 * and exports nothing new. Marker checks stay in each shim: every one guards
 * its own path.
 */
#ifndef L8_SECITEM_H
#define L8_SECITEM_H

#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

/* Overridable so a test can compile a shim into a harness that calls the
 * hooks directly, without dyld interposition. */
#ifndef DYLD_INTERPOSE
#define DYLD_INTERPOSE(_replacement, _replacee)                                      \
    __attribute__((used)) static struct {                                            \
        const void *replacement;                                                     \
        const void *replacee;                                                        \
    } _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = {      \
        (const void *)(unsigned long)&_replacement,                                  \
        (const void *)(unsigned long)&_replacee                                      \
    };
#endif

static pthread_once_t g_l8_sec_use_sys_once = PTHREAD_ONCE_INIT;
static CFTypeRef g_l8_sec_use_sys_keychain = NULL;

static inline void l8_resolve_use_system_keychain_once(void)
{
    const CFTypeRef *address = (const CFTypeRef *)dlsym(RTLD_DEFAULT, "kSecUseSystemKeychain");
    g_l8_sec_use_sys_keychain = address != NULL ? *address : NULL;
}

/* The value of a Security constant that has no public declaration, or NULL
 * when this build does not export it. Caches kSecUseSystemKeychain so hot
 * SecItem* paths avoid repeated dlsym() walks under the dyld lock. */
static inline CFTypeRef private_security_constant(const char *name)
{
    if (name != NULL && strcmp(name, "kSecUseSystemKeychain") == 0) {
        pthread_once(&g_l8_sec_use_sys_once, l8_resolve_use_system_keychain_once);
        return g_l8_sec_use_sys_keychain;
    }
    const CFTypeRef *address = (const CFTypeRef *)dlsym(RTLD_DEFAULT, name);
    return address != NULL ? *address : NULL;
}

/* Whether dictionary holds exactly expected under key; false for any NULL. */
static inline bool dictionary_value_equals(CFDictionaryRef dictionary,
                                           CFTypeRef key,
                                           CFTypeRef expected)
{
    if (dictionary == NULL || key == NULL || expected == NULL) {
        return false;
    }
    CFTypeRef value = CFDictionaryGetValue(dictionary, key);
    return value != NULL && CFEqual(value, expected);
}

/* Write all of bytes, continuing after short writes; false on any failure. */
static inline bool write_all(int descriptor, const uint8_t *bytes, size_t length)
{
    size_t total = 0;
    while (total < length) {
        ssize_t amount = write(descriptor, bytes + total, length - total);
        if (amount <= 0) {
            return false;
        }
        total += (size_t)amount;
    }
    return true;
}

#endif
