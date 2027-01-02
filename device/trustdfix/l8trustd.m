/*
 * l8trustd.dylib - user-domain trust store enabler for the SEP-less boot.
 *
 * trustd refuses to create the user- and admin-domain trust stores when
 * os_variant_uses_ephemeral_storage("com.apple.security") answers true; it
 * logs "variant does not allow file writes" once and then every
 * trust_store_* XPC operation on those domains fails -26276 ("unable to
 * initialize trust store for user domain"), silently, for the lifetime of
 * the process. profiled hits this when importing a certificate payload and
 * rolls the whole profile installation back, so no .mobileconfig carrying a
 * certificate can ever be installed.
 *
 * On this boot the DT SEP workaround (no-effaceable-storage, content-protect
 * removed - both load-bearing for boot) puts the whole OS in ephemeral mode,
 * so the answer is globally true. The E07 rule applies: never flip the global
 * flag, neutralize the consumer's view inside the daemon instead - the same
 * shape as the keybagd fix. With the answer flipped inside trustd only,
 * trustd builds /private/var/protected/trustd/private/TrustStore.sqlite3
 * exactly as it does on any persistent-storage device.
 *
 * Delivery is the securityd/l8keychain precedent, not TweakInject: trustd is
 * in lhook's compiled-in kHardDeny list, so no TweakInject dylib can ever
 * load into it. provision appends an LC_LOAD_WEAK_DYLIB to trustd for this
 * path and re-signs preserving Apple's identity and entitlements
 * (patch_trustd_for_truststore in sshrd_provision.sh).
 *
 * Scope: all conditions must hold for the flip -
 *   - the real answer was true (a false answer forwards untouched)
 *   - the subsystem is com.apple.security (trustd's MobileAsset and other
 *     variant answers stay stock)
 *   - the hosting process is trustd (getprogname; this dylib is weak-loaded
 *     only by trustd, the check guards against accidental reuse)
 *   - the enable marker below exists with safe ownership
 * Every flip is logged at Default level so a capture shows it firing:
 *   l8trustd: ephemeral-storage(com.apple.security) true -> false (pid %d)
 *
 * Kill switch: remove the marker. It is checked on every gated call, so
 * deleting it returns trustd to stock behaviour without a restart. The
 * marker must be a root-owned regular file (checked via lstat) with no group
 * or other write bits, the same trust model l8keychain uses for its master.
 *
 * Self-test (no device, no injection): build.sh compiles this source with
 * -DLITER8_TRUSTD_TEST, which replaces os_variant_uses_ephemeral_storage
 * with a controllable fake so the flip path is exercised on any host, and
 * stubs getprogname. Marker path is -D-overridable for the sandbox.
 */

#include <os/log.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#ifdef LITER8_TRUSTD_TEST
/* Host harness: a controllable flag instead of the real OS variant state,
 * so the flip path runs even on a Mac whose own answer is false. */
static bool l8trustd_test_flag;
#define os_variant_uses_ephemeral_storage(subsystem) l8trustd_test_flag
static const char *l8trustd_test_progname;
#define getprogname() l8trustd_test_progname
#else
extern bool os_variant_uses_ephemeral_storage(const char *subsystem);
#endif

#ifndef LITER8_TRUSTD_MARKER
#define LITER8_TRUSTD_MARKER "/usr/lib/.liter8-trustd"
#endif

#define DYLD_INTERPOSE(_replacement, _replacee)                                      \
    __attribute__((used)) static struct {                                           \
        const void *replacement;                                                    \
        const void *replacee;                                                      \
    } _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = {    \
        (const void *)(unsigned long)&_replacement,                                 \
        (const void *)(unsigned long)&_replacee                                     \
    };

/* Root-owned (or own-euid in host tests) regular file via lstat with no group
 * or other write bits, so a symlink or marker another account can flip never
 * enables the interposer. */
static bool
l8trustd_marker_enabled(void)
{
    struct stat st;
    if (lstat(LITER8_TRUSTD_MARKER, &st) != 0)
        return false;
    if (!S_ISREG(st.st_mode))
        return false;
#ifdef LITER8_TRUSTD_TEST
    if (st.st_uid != 0 && st.st_uid != geteuid())
        return false;
#else
    if (st.st_uid != 0)
        return false;
#endif
    return (st.st_mode & 0022) == 0;
}

/* trustd's calls reach the replacement; the forward below binds to the
 * original inside this image, the same no-recursion property l8keychain
 * relies on. */
static bool
l8trustd_os_variant_uses_ephemeral_storage(const char *subsystem)
{
    bool real = os_variant_uses_ephemeral_storage(subsystem);
    if (!real)
        return real;
    if (subsystem == NULL || strcmp(subsystem, "com.apple.security") != 0)
        return real;
    const char *prog = getprogname();
    if (prog == NULL || strcmp(prog, "trustd") != 0)
        return real;
    if (!l8trustd_marker_enabled())
        return real;
    os_log(OS_LOG_DEFAULT,
           "l8trustd: ephemeral-storage(%{public}s) true -> false (pid %d)",
           subsystem, getpid());
    return false;
}

/* The host test compiles this source into a harness that calls the
 * replacement directly, without dyld, so the interpose section is guarded
 * the same way l8keychain guards its own. */
#ifndef LITER8_TRUSTD_TEST
DYLD_INTERPOSE(l8trustd_os_variant_uses_ephemeral_storage,
               os_variant_uses_ephemeral_storage);
#endif

#ifdef LITER8_TRUSTD_TEST
static int failures;

static void
expect(const char *what, bool got, bool want)
{
    if (got != want) {
        printf("FAIL: %s (got %d, want %d)\n", what, got, want);
        failures++;
    } else {
        printf("ok: %s\n", what);
    }
}

static void
put_marker(mode_t mode)
{
    FILE *m = fopen(LITER8_TRUSTD_MARKER, "w");
    if (m == NULL) {
        perror("could not create the test marker");
        exit(1);
    }
    fclose(m);
    chmod(LITER8_TRUSTD_MARKER, mode);
}

int
main(void)
{
    const char *const security = "com.apple.security";

    /* A false real answer forwards with nothing else mattering. */
    l8trustd_test_progname = "trustd";
    put_marker(0600);
    l8trustd_test_flag = false;
    expect("false real answer forwards",
           l8trustd_os_variant_uses_ephemeral_storage(security), false);

    l8trustd_test_flag = true;

    /* Not trustd: forwards even with everything else enabling. */
    l8trustd_test_progname = "Preferences";
    expect("non-trustd forwards",
           l8trustd_os_variant_uses_ephemeral_storage(security), true);

    /* Wrong subsystem inside trustd: forwards. */
    l8trustd_test_progname = "trustd";
    expect("other subsystem forwards",
           l8trustd_os_variant_uses_ephemeral_storage("com.apple.trustd"),
           true);

    /* The flip itself. */
    expect("trustd with marker flips to false",
           l8trustd_os_variant_uses_ephemeral_storage(security), false);

    /* No marker: forwards. */
    unlink(LITER8_TRUSTD_MARKER);
    expect("trustd without marker forwards",
           l8trustd_os_variant_uses_ephemeral_storage(security), true);

    /* Unsafe marker modes, directories, and symlinks must not enable the flip. */
    put_marker(0620);
    expect("group-writable marker refuses the flip",
           l8trustd_os_variant_uses_ephemeral_storage(security), true);
    put_marker(0602);
    expect("other-writable marker refuses the flip",
           l8trustd_os_variant_uses_ephemeral_storage(security), true);

    unlink(LITER8_TRUSTD_MARKER);
    mkdir(LITER8_TRUSTD_MARKER, 0700);
    expect("directory marker refuses the flip",
           l8trustd_os_variant_uses_ephemeral_storage(security), true);
    rmdir(LITER8_TRUSTD_MARKER);

    char sym_target[1024];
    snprintf(sym_target, sizeof(sym_target), "%s.target", LITER8_TRUSTD_MARKER);
    FILE *tf = fopen(sym_target, "w");
    if (tf == NULL) {
        perror("could not create test symlink target");
        exit(1);
    }
    fclose(tf);
    chmod(sym_target, 0600);
    if (symlink(sym_target, LITER8_TRUSTD_MARKER) != 0) {
        perror("could not create test symlink marker");
        exit(1);
    }
    expect("symlink marker refuses the flip",
           l8trustd_os_variant_uses_ephemeral_storage(security), true);
    unlink(LITER8_TRUSTD_MARKER);
    unlink(sym_target);

    if (failures) {
        printf("FAILED %d case(s)\n", failures);
        return 1;
    }
    printf("PASS: scope guards (real answer, procname, subsystem, marker modes/types)\n");
    return 0;
}
#endif
