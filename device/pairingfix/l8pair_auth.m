/*
 * Narrow LocalAuthentication fallback for lockdownd's Trust flow.
 *
 * The user must still accept lockdownd's Trust notification. Only after that
 * explicit acceptance does lockdownd evaluate private policy 1028
 * (LocationBasedTrustComputer) to request the device passcode. On the
 * SEP-less Liter8 boot profile, ACM returns -3 before presenting that UI.
 *
 * Preserve the real evaluation first. If, and only if, policy 1028 returns the
 * exact observed LocalAuthentication -1000 / ACM -3 failure while the existing
 * pairing-fallback marker is active, report an empty successful result to
 * lockdownd. Every successful evaluation, other policy, and other failure is
 * passed through unchanged.
 */

#import <Foundation/Foundation.h>
#import <objc/runtime.h>

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

enum { kLocationBasedTrustComputerPolicy = 1028 };

/* The marker check in l8pair.c, which is always linked into the same dylib. */
__attribute__((visibility("hidden"))) bool pairing_fallback_enabled(void);

typedef void (^L8PolicyReply)(id result, NSError *error);
typedef void (*EvaluatePolicyIMP)(id, SEL, NSInteger, NSDictionary *,
                                  L8PolicyReply);

static EvaluatePolicyIMP gOriginalEvaluatePolicy;
static dispatch_once_t gInstallOnce;

static bool is_expected_sep_less_failure(NSError *error)
{
    if (error == nil || error.code != -1000 ||
        ![error.domain isEqualToString:@"com.apple.LocalAuthentication"]) {
        return false;
    }

    id debug_value = error.userInfo[@"NSDebugDescription"];
    if (![debug_value isKindOfClass:[NSString class]]) {
        return false;
    }
    NSString *debug_description = (NSString *)debug_value;
    return [debug_description containsString:@"LocationBasedTrustComputer"] &&
           [debug_description containsString:@"failed: -3"];
}

static void l8_evaluatePolicy(id self, SEL command, NSInteger policy,
                              NSDictionary *options, L8PolicyReply reply)
{
    EvaluatePolicyIMP original = __atomic_load_n(&gOriginalEvaluatePolicy, __ATOMIC_ACQUIRE);
    if (original == NULL) {
        return;
    }
    if (policy != kLocationBasedTrustComputerPolicy || reply == nil ||
        !pairing_fallback_enabled()) {
        original(self, command, policy, options, reply);
        return;
    }

    original(
        self, command, policy, options, ^(id result, NSError *error) {
            if (result == nil && is_expected_sep_less_failure(error)) {
                syslog(LOG_NOTICE,
                       "l8pair: accepted explicit Trust after expected "
                       "SEP-less policy 1028 failure");
                reply(@{}, nil);
                return;
            }
            reply(result, error);
        });
}

__attribute__((constructor))
static void install_trust_computer_policy_guard(void)
{
    const char *program = getprogname();
    if (program == NULL || strcmp(program, "lockdownd") != 0) {
        return;
    }

    dispatch_once(&gInstallOnce, ^{
        Class context = objc_lookUpClass("LAContext");
        SEL selector = sel_registerName("evaluatePolicy:options:reply:");
        Method method = context != Nil ? class_getInstanceMethod(context, selector)
                                       : NULL;
        if (method == NULL) {
            syslog(LOG_ERR,
                   "l8pair: private Trust-computer policy method is unavailable");
            return;
        }
        if (method_getNumberOfArguments(method) != 5) {
            syslog(LOG_ERR,
                   "l8pair: unexpected argument count (%u) for evaluatePolicy:options:reply:",
                   method_getNumberOfArguments(method));
            return;
        }

        IMP current = method_getImplementation(method);
        if (current == NULL || current == (IMP)l8_evaluatePolicy) {
            return;
        }
        /* Publish original IMP before swapping so concurrent lockdownd threads
         * entering l8_evaluatePolicy never observe NULL. */
        __atomic_store_n(&gOriginalEvaluatePolicy, (EvaluatePolicyIMP)current,
                         __ATOMIC_RELEASE);
        IMP previous = method_setImplementation(method, (IMP)l8_evaluatePolicy);
        if (previous == NULL) {
            __atomic_store_n(&gOriginalEvaluatePolicy, NULL, __ATOMIC_RELEASE);
            syslog(LOG_ERR,
                   "l8pair: could not install Trust-computer policy guard");
            return;
        }
        if (previous != current && previous != (IMP)l8_evaluatePolicy) {
            __atomic_store_n(&gOriginalEvaluatePolicy, (EvaluatePolicyIMP)previous,
                             __ATOMIC_RELEASE);
        }
        syslog(LOG_NOTICE,
               "l8pair: installed marker-gated Trust-computer policy guard");
    });
}
