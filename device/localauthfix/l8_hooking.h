/*
 * Shared plumbing for the l8localauth swizzle sections: the kill-switch
 * marker, process scoping, encoding-letter helper, thread-safe guarded swap,
 * and common LACError builder. Single source of truth across all sections.
 */
#ifndef L8_HOOKING_H
#define L8_HOOKING_H

#ifndef __STDC_WANT_LIB_EXT1__
#define __STDC_WANT_LIB_EXT1__ 1
#endif

#import <Foundation/Foundation.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <dispatch/dispatch.h>
#include <os/log.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../common/l8_jbroot.h"

/* Shared swizzle serialization lock (defined in l8localauth.m). */
extern pthread_mutex_t gL8SwizzleLock;

#define L8_LOAD_IMP(var) \
    ((IMP)__atomic_load_n((void *const *)&(var), __ATOMIC_ACQUIRE))

/* Section entry points. */
void l8_acm_install_if_ready(void);
BOOL l8_acm_installed(void);

#ifdef LITER8_LOCALAUTH_TEST
/* Host-test seams for the initWithData:error: seal in l8_acm.m. */
id l8_acm_test_init_data_error(id self, SEL sel, id data, id *error,
                               IMP pwOrig, IMP stockOrig);
NSData *l8_acm_test_unseal(id object);
#endif

void l8_acmpool_install_if_ready(void);
BOOL l8_acmpool_installed(void);

void l8_acmdaemon_install_if_ready(void);
BOOL l8_acmdaemon_installed(void);

void l8_passcodematch_install_if_ready(void);
BOOL l8_passcodematch_installed(void);

void l8_springboard_install_if_ready(void);
BOOL l8_springboard_installed(void);

/* Process-name helpers (defined in l8localauth.m). */
const char *l8_progname(void);
#ifdef LITER8_LOCALAUTH_TEST
void l8_set_test_progname(const char *name);
#endif

static inline BOOL l8_is_springboard_process(void) {
    const char *p = l8_progname();
    return p != NULL && strcmp(p, "SpringBoard") == 0;
}

static inline BOOL l8_is_preferences_process(void) {
    const char *p = l8_progname();
    return p != NULL && strcmp(p, "Preferences") == 0;
}

static inline BOOL l8_is_coreauthd_process(void) {
    const char *p = l8_progname();
    return p != NULL && strcmp(p, "coreauthd") == 0;
}

/* Remote passcode/passphrase UI host launched by coreauthd/MechanismUI. It
 * builds LACSUnmanagedExtractablePassword from the typed passcode before the
 * XPC reply to coreauthd, so the software credential hooks must cover it too. */
static inline BOOL l8_is_localauthui_process(void) {
    const char *p = l8_progname();
    return p != NULL && strcmp(p, "LocalAuthenticationUIService") == 0;
}

static inline BOOL l8_is_allowed_process(void) {
    return l8_is_springboard_process() || l8_is_preferences_process() ||
           l8_is_coreauthd_process() || l8_is_localauthui_process();
}

#define LITER8_LOCALAUTH_DEFAULT_MARKER "/private/var/jb/.liter8-localauth"

static inline const char *l8_marker_path(void) {
#ifdef LITER8_LOCALAUTH_TEST
    const char *env = getenv("L8_LOCALAUTH_MARKER_PATH");
    if (env != NULL && env[0] != '\0') return env;
#endif
#ifdef LITER8_LOCALAUTH_MARKER
    return LITER8_LOCALAUTH_MARKER;
#else
    static char s_marker[L8_JBROOT_SCRATCH_MAX];
    static dispatch_once_t s_once;
    dispatch_once(&s_once, ^{
        char jbroot[L8_JBROOT_SCRATCH_MAX];
        if (l8_jbroot_from_dso((const void *)&l8_marker_path, jbroot,
                               sizeof(jbroot), NULL) != 0 ||
            l8_jbroot_join(s_marker, sizeof(s_marker), jbroot,
                           ".liter8-localauth") != 0) {
            snprintf(s_marker, sizeof(s_marker), "%s",
                     LITER8_LOCALAUTH_DEFAULT_MARKER);
        }
    });
    return s_marker;
#endif
}

/* Single source of truth for the runtime kill-switch marker:
 * must be a regular file (lstat refuses symlinks), not group/world writable,
 * owned by root (uid 0) on device or geteuid() in host tests. */
static inline BOOL l8_marker_enabled(void) {
    struct stat st;
    const char *path = l8_marker_path();
    if (path == NULL || lstat(path, &st) != 0) return NO;
    if (!S_ISREG(st.st_mode)) return NO;
    if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0) return NO;
#ifdef LITER8_LOCALAUTH_TEST
    return st.st_uid == geteuid();
#else
    return st.st_uid == 0;
#endif
}

/* Strip frame-offset digits from an ObjC type encoding, failing closed if the
 * encoding is NULL or exceeds the destination buffer. */
static inline BOOL l8_encoding_letters(const char *encoding, char *out, size_t size) {
    if (encoding == NULL || out == NULL || size == 0) return NO;
    size_t n = 0;
    const char *p = encoding;
    for (; *p != '\0'; p++) {
        if (*p >= '0' && *p <= '9') continue;
        if (n + 1 >= size) {
            out[0] = '\0';
            return NO;
        }
        out[n++] = *p;
    }
    out[n] = '\0';
    return n > 0;
}

/* Thread-safe swizzle helper: verifies method existence, exact argument count,
 * and exact stripped type-encoding match against candidates before replacing
 * the IMP under gL8SwizzleLock. Publishes *original with release semantics
 * before method_setImplementation and preserves idempotency on repeat calls. */
static inline BOOL l8_swap_any(Method method, const char *name, unsigned arguments,
                               const char *const *candidates, unsigned candidate_count,
                               IMP replacement, IMP *original) {
    if (method == NULL || replacement == NULL || original == NULL ||
        candidates == NULL || candidate_count == 0) {
        return NO;
    }
    if (method_getNumberOfArguments(method) != arguments) return NO;

    char letters[160];
    if (!l8_encoding_letters(method_getTypeEncoding(method), letters, sizeof(letters))) {
        return NO;
    }

    BOOL matched = NO;
    for (unsigned i = 0; i < candidate_count; i++) {
        if (candidates[i] != NULL && strcmp(letters, candidates[i]) == 0) {
            matched = YES;
            break;
        }
    }
    if (!matched) {
        os_log_error(OS_LOG_DEFAULT,
                     "l8localauth: %{public}s encoding is %{public}s, expected %{public}s; "
                     "not hooked",
                     name ? name : "?", letters, candidates[0] ? candidates[0] : "?");
        return NO;
    }

    pthread_mutex_lock(&gL8SwizzleLock);
    IMP current = method_getImplementation(method);
    if (current == replacement) {
        pthread_mutex_unlock(&gL8SwizzleLock);
        return YES;
    }
    __atomic_store_n((void **)original, (void *)current, __ATOMIC_RELEASE);
    IMP prev = method_setImplementation(method, replacement);
    if (prev != NULL && prev != current && prev != replacement) {
        __atomic_store_n((void **)original, (void *)prev, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&gL8SwizzleLock);
    return YES;
}

static inline BOOL l8_swap_exact(Method method, const char *name, unsigned arguments,
                                 const char *expected, IMP replacement, IMP *original) {
    return l8_swap_any(method, name, arguments, &expected, 1, replacement, original);
}

static inline NSError *l8_make_lac_error(NSInteger code, NSString *debug) {
    Class lacError = NSClassFromString(@"LACError");
    SEL factory = sel_registerName("errorWithCode:debugDescription:");
    if (lacError != Nil && ((BOOL (*)(id, SEL, SEL))objc_msgSend)(
                               (id)lacError, sel_registerName("respondsToSelector:"),
                               factory)) {
        return ((id (*)(id, SEL, NSInteger, NSString *))objc_msgSend)(
            (id)lacError, factory, code, debug);
    }
    NSDictionary *info = debug != nil ? @{NSDebugDescriptionErrorKey: debug} : nil;
    return [NSError errorWithDomain:@"com.apple.LocalAuthentication" code:code userInfo:info];
}

#endif
