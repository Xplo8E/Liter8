/*
 * l8_acmpool - daemon-side ACM pool accounting override for coreauthd.
 *
 * Scoped strictly to coreauthd and active only when l8_marker_enabled().
 */
#define __STDC_WANT_LIB_EXT1__ 1
#import "l8_hooking.h"

#include <dispatch/dispatch.h>
#include <stdatomic.h>

static const unsigned long long kL8PoolSize = 64;

static IMP gOriginalPoolSize;
static IMP gOriginalPoolFree;
static IMP gOriginalPoolFreeForLA;
static IMP gOriginalPoolReservedForLA;

static atomic_bool gPoolInstalled = ATOMIC_VAR_INIT(false);

BOOL l8_acmpool_installed(void) {
    return atomic_load(&gPoolInstalled);
}

static unsigned long long l8_pool_answer_or_forward(id self, SEL sel, IMP original) {
    if (l8_is_coreauthd_process() && l8_marker_enabled()) {
        l8_acmdaemon_install_if_ready();
        return kL8PoolSize;
    }
    return ((unsigned long long (*)(id, SEL))original)(self, sel);
}

static unsigned long long l8_pool_size_override(id self, SEL sel) {
    return l8_pool_answer_or_forward(self, sel, L8_LOAD_IMP(gOriginalPoolSize));
}

static unsigned long long l8_pool_free_override(id self, SEL sel) {
    return l8_pool_answer_or_forward(self, sel, L8_LOAD_IMP(gOriginalPoolFree));
}

static unsigned long long l8_pool_free_for_la_override(id self, SEL sel) {
    return l8_pool_answer_or_forward(self, sel, L8_LOAD_IMP(gOriginalPoolFreeForLA));
}

static unsigned long long l8_pool_reserved_for_la_override(id self, SEL sel) {
    return l8_pool_answer_or_forward(self, sel, L8_LOAD_IMP(gOriginalPoolReservedForLA));
}

void l8_acmpool_install_if_ready(void) {
    if (!l8_is_coreauthd_process()) return;
    Class cls = objc_lookUpClass("LACACMPoolInfo");
    if (cls == Nil) return;

    static dispatch_once_t once;
    dispatch_once(&once, ^{
        static const char *const kCandidates[] = {"Q@:", "q@:"};
        struct {
            const char *name;
            IMP *original;
            IMP replacement;
        } hooks[] = {
            {"size", &gOriginalPoolSize, (IMP)l8_pool_size_override},
            {"free", &gOriginalPoolFree, (IMP)l8_pool_free_override},
            {"freeForLA", &gOriginalPoolFreeForLA, (IMP)l8_pool_free_for_la_override},
            {"reservedForLA", &gOriginalPoolReservedForLA, (IMP)l8_pool_reserved_for_la_override},
        };
        for (unsigned i = 0; i < sizeof(hooks) / sizeof(hooks[0]); i++) {
            SEL sel = sel_registerName(hooks[i].name);
            (void)l8_swap_any(class_getInstanceMethod(cls, sel), hooks[i].name, 2,
                              kCandidates, 2, hooks[i].replacement, hooks[i].original);
        }
        atomic_store(&gPoolInstalled, true);
    });
}
