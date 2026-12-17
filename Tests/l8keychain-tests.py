#!/usr/bin/env python3
"""Exercise the software keychain shim's decision contract on macOS.

l8keychain is built for iOS and loaded into securityd on the device, so the
behaviour that matters here is the decision logic: which keychain classes
and keybag handles the shim claims, which calls it leaves to the real
AppleKeyStore client, and what it does while the marker is absent. Those
decisions are compiled from the real source rather than reimplemented, so a
change to l8keychain.m that widens or narrows the contract fails here.

The shim source is included directly so its replacements can be called
without dyld interposition, which does not fire for symbols defined in the
same image. The two aks_* entry points it would call on a device are
defined here as probes, so a pass-through is observable.

The marker, the master-key path and the target program name are compiled in
as overrides, so the test never touches a device path and can present
itself as the shim's host process.
"""
import pathlib
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "device/keychainprobe"

HARNESS = r"""
#include <CommonCrypto/CommonCrypto.h>
#include <stdio.h>
#include <string.h>

/* The probes stand in for the real AppleKeyStore client. A shim that
 * passes a call through lands here; a shim that claims the call does not. */
int probe_calls = 0;
int stub_unwrap_rc = 0xe00002f0;

int aks_wrap_key(const void *source, int source_len, int keyclass,
                 int keybag, void *out_buf, int *dest_len, int *actual_class)
{
    (void)source; (void)source_len; (void)keyclass; (void)keybag;
    (void)out_buf; (void)dest_len; (void)actual_class;
    probe_calls++;
    return 0xe00002f0;
}

int aks_unwrap_key(const void *source, int source_len, int keyclass,
                   int keybag, void *out_buf, int *dest_len)
{
    (void)source; (void)source_len; (void)keyclass; (void)keybag;
    (void)out_buf; (void)dest_len;
    probe_calls++;
    return stub_unwrap_rc;
}

/* The shim's interpose tuples are not wanted here: its functions are called
 * directly, and the tuples would only rebind the probe. */
#define DYLD_INTERPOSE(_replacement, _replacee)

#include "l8keychain.m"

static int failures = 0;

static void check(const char *what, int condition) {
    printf("%-52s %s\n", what, condition ? "ok" : "FAIL");
    if (!condition) failures++;
}

int main(void) {
    const unsigned char secret[] = "liter8 keychain milestone payload";
    unsigned char out[256];
    int out_len = (int)sizeof(out);
    int actual_class = 0;
    int rc;

    /* Dormant without the marker: everything passes through. */
    rc = l8_aks_wrap_key(secret, 32, 6, 0, out, &out_len, &actual_class);
    check("dormant without marker passes through",
          probe_calls == 1 && (unsigned)rc == 0xe00002f0u);

    FILE *f = fopen(L8KEYCHAIN_MARKER_SYSTEM, "w");
    check("marker creatable", f != NULL);
    if (f) fclose(f);

    /* A world-writable marker must not enable the shim: an unprivileged
     * process could otherwise turn it on. */
    chmod(L8KEYCHAIN_MARKER_SYSTEM, 0666);

    probe_calls = 0;
    rc = l8_aks_wrap_key(secret, 32, 6, 0, out, &out_len, &actual_class);
    check("world-writable marker ignored",
          probe_calls == 1 && (unsigned)rc == 0xe00002f0u);

    /* A directory must not enable the shim either. */
    remove(L8KEYCHAIN_MARKER_SYSTEM);
    mkdir(L8KEYCHAIN_MARKER_SYSTEM, 0777);
    probe_calls = 0;
    rc = l8_aks_wrap_key(secret, 32, 6, 0, out, &out_len, &actual_class);
    check("directory marker ignored", probe_calls == 1 && (unsigned)rc == 0xe00002f0u);
    rmdir(L8KEYCHAIN_MARKER_SYSTEM);

    /* A regular marker owned by this user enables the shim (on the device
     * the requirement is root; the sandbox test runs unprivileged). */
    f = fopen(L8KEYCHAIN_MARKER_SYSTEM, "w");
    if (f) fclose(f);

    rc = l8_aks_wrap_key(secret, 32, 6, 0, out, &out_len, &actual_class);
    check("wrap class 6 succeeds",
          rc == 0 && out_len == (int)blob_length_for(32) && actual_class == 6);
    check("wrap carries L8KC magic", out_len > 24 && memcmp(out, "L8KC", 4) == 0);
    check("wrap class byte", out[5] == 6);

    /* Capacity gate: a destination smaller than the L8KC envelope
     * (source_len + 56) must pass through rather than overrun the caller's
     * buffer - the request gate only checks dest_len for non-NULL. */
    probe_calls = 0;
    int small_len = 8;
    rc = l8_aks_wrap_key(secret, 32, 6, 0, out, &small_len, &actual_class);
    check("undersized wrap destination passes through",
          probe_calls == 1 && (unsigned)rc == 0xe00002f0u && small_len == 8);

    unsigned char back[256];
    int back_len = (int)sizeof(back);
    rc = l8_aks_unwrap_key(out, out_len, 6, 0, back, &back_len);
    check("unwrap round-trips",
          rc == 0 && back_len == 32 && memcmp(back, secret, 32) == 0);

    /* A second wrap uses a fresh nonce, so blobs differ but both unwrap. */
    unsigned char out2[256];
    int out2_len = (int)sizeof(out2);
    rc = l8_aks_wrap_key(secret, 32, 6, 0, out2, &out2_len, &actual_class);
    check("fresh nonce makes distinct blob",
          out2_len == out_len && memcmp(out, out2, (size_t)out_len) != 0);
    back_len = (int)sizeof(back);
    rc = l8_aks_unwrap_key(out2, out2_len, 6, 0, back, &back_len);
    check("second blob unwraps",
          rc == 0 && back_len == 32 && memcmp(back, secret, 32) == 0);

    /* Tamper the MAC: refuse, do not decrypt. */
    out[out_len - 1] ^= 0x40;
    back_len = (int)sizeof(back);
    rc = l8_aks_unwrap_key(out, out_len, 6, 0, back, &back_len);
    check("tampered blob refuses", (unsigned)rc == (unsigned)kAKSStatusDrop);

    /* Cross-class unwrap passes through: a class-6 blob does not belong to
     * class 39, and the shim must not silently cross-decrypt. */
    probe_calls = 0;
    back_len = (int)sizeof(back);
    rc = l8_aks_unwrap_key(out, out_len, 39, 0, back, &back_len);
    check("cross-class unwrap passes through",
          probe_calls == 1 && (unsigned)rc == 0xe00002f0u);

    /* A foreign keybag handle is never ours. */
    probe_calls = 0;
    out_len = (int)sizeof(out);
    rc = l8_aks_wrap_key(secret, 32, 6, 3, out, &out_len, &actual_class);
    check("foreign keybag passes through",
          probe_calls == 1 && (unsigned)rc == 0xe00002f0u);

    /* Class 8 (kKeyClassDK, used by rapportd / iCloud) is served. */
    probe_calls = 0;
    out_len = (int)sizeof(out);
    rc = l8_aks_wrap_key(secret, 32, 8, 0, out, &out_len, &actual_class);
    check("served class 8 wraps cleanly",
          rc == 0 && probe_calls == 0 && actual_class == 8);
    back_len = (int)sizeof(back);
    rc = l8_aks_unwrap_key(out, out_len, 8, 0, back, &back_len);
    check("served class 8 unwraps cleanly",
          rc == 0 && back_len == 32 && memcmp(back, secret, 32) == 0);

    /* An unserved class passes through. */
    probe_calls = 0;
    out_len = (int)sizeof(out);
    rc = l8_aks_wrap_key(secret, 32, 13, 0, out, &out_len, &actual_class);
    check("unserved class 13 passes through",
          probe_calls == 1 && (unsigned)rc == 0xe00002f0u);

    /* Negative regression checks: recoverable master-key faults must never
     * compute MACs over zeroed gMaster or return kAKSStatusDrop on valid
     * L8KC or RFC-3394 blobs. */
    unsigned char rfc_blob[40];
    int rfc_len = (int)sizeof(rfc_blob);
    probe_calls = 0;
    rc = l8_aks_wrap_key(secret, 32, 6, 0, rfc_blob, &rfc_len, &actual_class);
    check("rfc3394 wrap class 6 (32->40) succeeds",
          rc == 0 && rfc_len == 40 && probe_calls == 0);

    uint8_t saved_master[32];
    FILE *mf = fopen(L8KEYCHAIN_MASTER_PATH, "rb");
    check("read minted master for fault recovery test",
          mf != NULL && fread(saved_master, 1, sizeof(saved_master), mf) == 32);
    if (mf) fclose(mf);

    /* 1. Wrong-mode (0644) master file: L8KC and RFC-3394 refuse drop. */
    chmod(L8KEYCHAIN_MASTER_PATH, 0644);
    gHaveMaster = false;
    secure_zero(gMaster, sizeof(gMaster));
    uint8_t mk_buf[32];
    memset(mk_buf, 0xAA, sizeof(mk_buf));
    check("mac_key returns false on wrong-mode master and zeros out",
          !mac_key(mk_buf) && mk_buf[0] == 0 && mk_buf[31] == 0);

    probe_calls = 0;
    back_len = (int)sizeof(back);
    rc = l8_aks_unwrap_key(out2, out2_len, 6, 0, back, &back_len);
    check("wrong-mode master L8KC unwrap refuses without kAKSStatusDrop",
          probe_calls == 0 &&
          (unsigned)rc == (unsigned)kAKSStatusNotPermitted &&
          (unsigned)rc != (unsigned)kAKSStatusDrop);

    probe_calls = 0;
    stub_unwrap_rc = (int)kAKSStatusNotPermitted;
    back_len = (int)sizeof(back);
    rc = l8_aks_unwrap_key(rfc_blob, rfc_len, 6, 0, back, &back_len);
    stub_unwrap_rc = 0xe00002f0;
    check("wrong-mode master RFC-3394 does not translate to kAKSStatusDrop",
          probe_calls == 1 &&
          (unsigned)rc == (unsigned)kAKSStatusNotPermitted &&
          (unsigned)rc != (unsigned)kAKSStatusDrop);

    /* 2. Truncated (<32-byte) master file: L8KC and RFC-3394 refuse drop. */
    chmod(L8KEYCHAIN_MASTER_PATH, 0600);
    mf = fopen(L8KEYCHAIN_MASTER_PATH, "wb");
    check("write truncated 16-byte master",
          mf != NULL && fwrite(saved_master, 1, 16, mf) == 16);
    if (mf) fclose(mf);
    chmod(L8KEYCHAIN_MASTER_PATH, 0600);
    gHaveMaster = false;
    secure_zero(gMaster, sizeof(gMaster));

    probe_calls = 0;
    back_len = (int)sizeof(back);
    rc = l8_aks_unwrap_key(out2, out2_len, 6, 0, back, &back_len);
    check("truncated <32B master L8KC unwrap refuses without kAKSStatusDrop",
          probe_calls == 0 &&
          (unsigned)rc == (unsigned)kAKSStatusNotPermitted &&
          (unsigned)rc != (unsigned)kAKSStatusDrop);

    probe_calls = 0;
    stub_unwrap_rc = (int)kAKSStatusNotPermitted;
    back_len = (int)sizeof(back);
    rc = l8_aks_unwrap_key(rfc_blob, rfc_len, 6, 0, back, &back_len);
    stub_unwrap_rc = 0xe00002f0;
    check("truncated <32B master RFC-3394 does not translate to kAKSStatusDrop",
          probe_calls == 1 &&
          (unsigned)rc == (unsigned)kAKSStatusNotPermitted &&
          (unsigned)rc != (unsigned)kAKSStatusDrop);

    /* 3. Symlink master file: refused via O_NOFOLLOW without drop. */
    char sym_target[512];
    snprintf(sym_target, sizeof(sym_target), "%s.symtarget", L8KEYCHAIN_MASTER_PATH);
    FILE *tf = fopen(sym_target, "wb");
    if (tf) { fwrite(saved_master, 1, 32, tf); fclose(tf); }
    chmod(sym_target, 0600);
    remove(L8KEYCHAIN_MASTER_PATH);
    check("create symlink master", symlink(sym_target, L8KEYCHAIN_MASTER_PATH) == 0);
    gHaveMaster = false;
    secure_zero(gMaster, sizeof(gMaster));

    probe_calls = 0;
    back_len = (int)sizeof(back);
    rc = l8_aks_unwrap_key(out2, out2_len, 6, 0, back, &back_len);
    check("symlink master L8KC unwrap refuses without kAKSStatusDrop",
          probe_calls == 0 &&
          (unsigned)rc == (unsigned)kAKSStatusNotPermitted &&
          (unsigned)rc != (unsigned)kAKSStatusDrop);
    remove(L8KEYCHAIN_MASTER_PATH);
    remove(sym_target);

    /* 4. Recoverable master fault clears once valid 32B 0600 master restored. */
    mf = fopen(L8KEYCHAIN_MASTER_PATH, "wb");
    check("restore valid 32B master",
          mf != NULL && fwrite(saved_master, 1, 32, mf) == 32);
    if (mf) fclose(mf);
    chmod(L8KEYCHAIN_MASTER_PATH, 0600);
    gHaveMaster = false;
    secure_zero(gMaster, sizeof(gMaster));

    back_len = (int)sizeof(back);
    rc = l8_aks_unwrap_key(out2, out2_len, 6, 0, back, &back_len);
    check("L8KC blob still unwraps after master fault recovery",
          rc == 0 && back_len == 32 && memcmp(back, secret, 32) == 0);

    back_len = (int)sizeof(back);
    rc = l8_aks_unwrap_key(rfc_blob, rfc_len, 6, 0, back, &back_len);
    check("RFC-3394 blob still unwraps after master fault recovery",
          rc == 0 && back_len == 32 && memcmp(back, secret, 32) == 0);

    /* Stale non-L8KC blob with valid master still translates 0xe00002e2 -> drop. */
    uint8_t stale_aks[40];
    memset(stale_aks, 0x5A, sizeof(stale_aks));
    probe_calls = 0;
    stub_unwrap_rc = (int)kAKSStatusNotPermitted;
    back_len = (int)sizeof(back);
    rc = l8_aks_unwrap_key(stale_aks, (int)sizeof(stale_aks), 6, 0, back, &back_len);
    stub_unwrap_rc = 0xe00002f0;
    check("valid master still translates stale 0xe00002e2 to drop",
          probe_calls == 1 && (unsigned)rc == (unsigned)kAKSStatusDrop);

    remove(L8KEYCHAIN_MARKER_SYSTEM);
    remove(L8KEYCHAIN_MASTER_PATH);

    if (failures) {
        printf("\n%d FAILURES\n", failures);
        return 1;
    }
    printf("all l8keychain decision-contract checks passed\n");
    return 0;
}
"""


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="l8-keychain-") as work:
        work = pathlib.Path(work)
        marker = work / "marker"
        master = work / "master.key"

        harness_c = work / "harness.c"
        harness_c.write_text(HARNESS)

        flags = [
            "-Wall", "-Wextra", "-Werror",
            f'-DL8KEYCHAIN_MARKER_SYSTEM="{marker}"',
            # The Data-volume legacy marker is never created in the sandbox,
            # so only the System marker gates the shim in this test.
            '-DL8KEYCHAIN_MARKER_DATA="/nonexistent"',
            # The test binary presents itself as keybagd so the process gate
            # opens.
            '-DL8KEYCHAIN_TARGET_PROGRAM="keybagdtest"',
            # The marker must be root-owned on the device. The test runs as
            # an ordinary user, so the required owner is this user instead.
            "-DL8KEYCHAIN_MARKER_UID=geteuid()",
            "-I", str(SRC),
        ]

        binary = work / "keybagdtest"
        subprocess.run([
            "xcrun", "clang", *flags,
            f'-DL8KEYCHAIN_MASTER_PATH="{master}"',
            str(harness_c),
            "-framework", "CoreFoundation",
            "-o", str(binary),
        ], check=True)

        result = subprocess.run([str(binary)], capture_output=True, text=True)
        if result.returncode != 0:
            raise SystemExit(f"FAIL\n{result.stdout}{result.stderr}")

        # Verify atomic master minting leaves no temporary files behind, and an
        # uncreatable master path fails cleanly without leaving a partial file.
        leftovers = [p.name for p in work.iterdir() if ".tmp." in p.name]
        if leftovers:
            raise SystemExit(f"FAIL: leftover temp files after minting: {leftovers}")

        unwritable_dir = work / "ro-dir"
        unwritable_dir.mkdir(mode=0o555)
        ro_master = unwritable_dir / "master.key"
        ro_marker = work / "ro-marker"
        ro_marker.write_text("")
        # Smoke-check atomic minting failure path: wrap falls through without creating partial master.
        probe_c = work / "ro_probe.c"
        probe_c.write_text(r"""
#include <stdio.h>
int aks_wrap_key(const void *s, int sl, int kc, int kb, void *o, int *dl, int *ac) {
    (void)s; (void)sl; (void)kc; (void)kb; (void)o; (void)dl; (void)ac;
    return 0xe00002f0;
}
int aks_unwrap_key(const void *s, int sl, int kc, int kb, void *o, int *dl) {
    (void)s; (void)sl; (void)kc; (void)kb; (void)o; (void)dl;
    return 0xe00002f0;
}
#define DYLD_INTERPOSE(_r, _a)
#include "l8keychain.m"
int main(void) {
    const unsigned char secret[32] = {1};
    unsigned char out[128];
    int out_len = sizeof(out);
    int actual_class = 0;
    int rc = l8_aks_wrap_key(secret, 32, 6, 0, out, &out_len, &actual_class);
    unsigned char fake_l8kc[88] = {'L', '8', 'K', 'C', 1, 6, 0, 0};
    int back_len = sizeof(out);
    int urc = l8_aks_unwrap_key(fake_l8kc, sizeof(fake_l8kc), 6, 0, out, &back_len);
    return ((unsigned)rc == 0xe00002f0u &&
            (unsigned)urc == (unsigned)kAKSStatusNotPermitted &&
            !gHaveMaster) ? 0 : 1;
}
""")
        probe_bin = work / "keybagdtest-ro-probe"
        subprocess.run([
            "xcrun", "clang",
            "-Wall", "-Wextra", "-Werror",
            f'-DL8KEYCHAIN_MARKER_SYSTEM="{ro_marker}"',
            '-DL8KEYCHAIN_MARKER_DATA="/nonexistent"',
            '-DL8KEYCHAIN_TARGET_PROGRAM="keybagdtest-ro-probe"',
            "-DL8KEYCHAIN_MARKER_UID=geteuid()",
            "-I", str(SRC),
            f'-DL8KEYCHAIN_MASTER_PATH="{ro_master}"',
            str(probe_c),
            "-framework", "CoreFoundation",
            "-o", str(probe_bin),
        ], check=True)
        ro_res = subprocess.run([str(probe_bin)], capture_output=True, text=True)
        unwritable_dir.chmod(0o755)
        if ro_res.returncode != 0:
            raise SystemExit(f"FAIL: read-only master dir check failed\n{ro_res.stdout}{ro_res.stderr}")
        if list(unwritable_dir.iterdir()):
            raise SystemExit(f"FAIL: unwritable dir unexpectedly contains {list(unwritable_dir.iterdir())}")


if __name__ == "__main__":
    main()
