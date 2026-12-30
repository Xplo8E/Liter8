#!/usr/bin/env python3
"""Compile the real gate/controller and exercise persistent flags and spawn exclusions on macOS."""
import os
import pathlib
import shutil
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "device/launchdhook"
COMMON = ROOT / "device/common"


def c_str(val: str) -> str:
    return '"' + val.replace("\\", "\\\\").replace('"', '\\"') + '"'


def test_session_flags() -> None:
    with tempfile.TemporaryDirectory(prefix="l8-lhook-session-") as work:
        work = pathlib.Path(work)
        marker = work / "enabled"
        ctl, probe = work / "lhookctl", work / "probe"
        flags = ["-Wall", "-Wextra", "-Werror", "-DLHOOK_SESSION_SKIP_UID_CHECK",
                 f'-DLHOOK_ENABLE_PATH="{marker}"', "-I", str(SRC)]
        subprocess.run(["xcrun", "clang", *flags, str(SRC / "lhookctl.c"), "-o", str(ctl)], check=True)
        source = work / "probe.c"
        source.write_text('#include "lhook_session.h"\nint main(void) { return !lhook_session_enabled(); }\n')
        subprocess.run(["xcrun", "clang", *flags, str(source), "-o", str(probe)], check=True)

        def enabled():
            return subprocess.run([str(probe)]).returncode == 0

        assert not enabled(), "absent flag must disable"
        marker.touch()
        assert not enabled(), "legacy empty flag must disable"
        subprocess.run([str(ctl), "enable"], check=True)
        assert enabled(), "controller must authorize current session"
        current = marker.read_bytes()
        assert len(current) == 36 and marker.stat().st_mode & 0o777 == 0o644
        marker.write_bytes(current + b"\n")
        assert enabled(), "sysctl redirection newline must be accepted"
        for invalid in [b"invalid", current + b"garbage", b"00000000-0000-0000-0000-000000000000", bytes(64)]:
            marker.write_bytes(invalid)
            assert not enabled(), "old boot or malformed flag must disable"
        subprocess.run([str(ctl), "enable"], check=True)
        assert enabled()
        subprocess.run([str(ctl), "disable"], check=True)
        assert not marker.exists() and not enabled()
        subprocess.run([str(ctl), "disable"], check=True)
        print("PASS: absent, legacy, malformed, previous-session flags; enable/disable; readable atomic marker")


SPAWN_EXCLUSION_HARNESS_C = r"""
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef TEST_FORCE_ISSETUGID
static int mock_issetugid(void) { return 1; }
#define issetugid() mock_issetugid()
#endif

#define LHOOK_NO_CONSTRUCTOR 1
static int mock_22h390_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                                    void *newp, size_t newlen) {
    (void)name; (void)oldp; (void)oldlenp; (void)newp; (void)newlen;
    errno = ENOENT;
    return -1;
}

#define LHOOK_TEST_SYSCTLBYNAME mock_22h390_sysctlbyname
#include "lhook.c"

static int failures = 0;
static void check(const char *what, int cond) {
    printf("%-68s %s\n", what, cond ? "ok" : "FAIL");
    if (!cond) failures++;
}

static int g_spawn_calls = 0;
static char g_captured_env[64][4096];
static int g_captured_env_count = 0;

static int mock_real_spawn(pid_t *pid, const char *path,
                           const posix_spawn_file_actions_t *actions,
                           const posix_spawnattr_t *attr,
                           char *const argv[], char *const envp[]) {
    (void)path; (void)actions; (void)attr; (void)argv;
    g_spawn_calls++;
    g_captured_env_count = 0;
    for (int i = 0; envp && envp[i] && i < 64; i++) {
        snprintf(g_captured_env[i], sizeof(g_captured_env[i]), "%s", envp[i]);
        g_captured_env_count++;
    }
    if (pid) *pid = 12345;
    return 0;
}

static int find_captured_env(const char *prefix) {
    size_t len = strlen(prefix);
    for (int i = 0; i < g_captured_env_count; i++) {
        if (strncmp(g_captured_env[i], prefix, len) == 0) return i;
    }
    return -1;
}

static void assert_stripped_spawn(const char *label, const char *target_path) {
    char *argv[] = { (char *)target_path, NULL };
    char *dirty_env[] = {
        "PATH=/usr/bin",
        "DYLD_INSERT_LIBRARIES=" LHOOK_SELF_PATH ":" LHOOK_PAYLOAD_A ":/usr/lib/third.dylib",
        "__LHOOK_ROOT=" TEST_JBROOT_PATH,
        "LITER8_SANDBOX_READ_TOKEN=dirty-read-tok",
        "LITER8_SANDBOX_EXEC_TOKEN=dirty-exec-tok",
        "_SafeMode=1",
        "_MSSafeMode=1",
        NULL,
    };
    char *sole_env[] = {
        "PATH=/usr/bin",
        "DYLD_INSERT_LIBRARIES=" LHOOK_SELF_PATH ":" LHOOK_PAYLOAD_A,
        "__LHOOK_ROOT=" TEST_JBROOT_PATH,
        "LITER8_SANDBOX_READ_TOKEN=dirty-read-tok",
        "LITER8_SANDBOX_EXEC_TOKEN=dirty-exec-tok",
        NULL,
    };
    char *clean_env[] = { "PATH=/usr/bin", NULL };
    pid_t pid = 0;
    char msg[128];

    int before = g_spawn_calls;
    check(label, spawn_common(mock_real_spawn, &pid, target_path, NULL, NULL, argv, dirty_env) == 0 &&
                 g_spawn_calls == before + 1);
    int idx_ins = find_captured_env("DYLD_INSERT_LIBRARIES=");
    snprintf(msg, sizeof(msg), "%s strips lhook/systemhook, keeps third.dylib", label);
    check(msg, idx_ins >= 0 && strcmp(g_captured_env[idx_ins], "DYLD_INSERT_LIBRARIES=/usr/lib/third.dylib") == 0);
    snprintf(msg, sizeof(msg), "%s strips __LHOOK_ROOT", label);
    check(msg, find_captured_env("__LHOOK_ROOT=") == -1);
    snprintf(msg, sizeof(msg), "%s strips LITER8_SANDBOX_READ_TOKEN", label);
    check(msg, find_captured_env("LITER8_SANDBOX_READ_TOKEN=") == -1);
    snprintf(msg, sizeof(msg), "%s strips LITER8_SANDBOX_EXEC_TOKEN", label);
    check(msg, find_captured_env("LITER8_SANDBOX_EXEC_TOKEN=") == -1);
    snprintf(msg, sizeof(msg), "%s preserves PATH", label);
    check(msg, find_captured_env("PATH=/usr/bin") >= 0);

    before = g_spawn_calls;
    spawn_common(mock_real_spawn, &pid, target_path, NULL, NULL, argv, sole_env);
    snprintf(msg, sizeof(msg), "%s removes sole-our DYLD_INSERT_LIBRARIES", label);
    check(msg, g_spawn_calls == before + 1 && find_captured_env("DYLD_INSERT_LIBRARIES=") == -1 &&
               find_captured_env("__LHOOK_ROOT=") == -1 &&
               find_captured_env("LITER8_SANDBOX_READ_TOKEN=") == -1 &&
               find_captured_env("LITER8_SANDBOX_EXEC_TOKEN=") == -1);

    before = g_spawn_calls;
    spawn_common(mock_real_spawn, &pid, target_path, NULL, NULL, argv, clean_env);
    snprintf(msg, sizeof(msg), "%s clean env injects nothing", label);
    check(msg, g_spawn_calls == before + 1 && find_captured_env("DYLD_INSERT_LIBRARIES=") == -1 &&
               find_captured_env("__LHOOK_ROOT=") == -1 &&
               find_captured_env("LITER8_SANDBOX_READ_TOKEN=") == -1 &&
               find_captured_env("LITER8_SANDBOX_EXEC_TOKEN=") == -1);
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;

#ifdef TEST_FORCE_ISSETUGID
    if (strcmp(argv[1], "issetugid") == 0) {
        setenv("__LHOOK_ROOT", TEST_JBROOT_PATH, 1);
        setenv("LITER8_SANDBOX_READ_TOKEN", "dirty-read", 1);
        setenv("LITER8_SANDBOX_EXEC_TOKEN", "dirty-exec", 1);
        setenv("DYLD_INSERT_LIBRARIES", LHOOK_SELF_PATH ":" LHOOK_PAYLOAD_A ":/usr/lib/third.dylib", 1);
        int rc = liter8_load_tweaks();
        check("liter8_load_tweaks returns 0 under issetugid()", rc == 0);
        check("issetugid() still scrubs __LHOOK_ROOT", getenv("__LHOOK_ROOT") == NULL);
        check("issetugid() still scrubs LITER8_SANDBOX_READ_TOKEN", getenv("LITER8_SANDBOX_READ_TOKEN") == NULL);
        check("issetugid() still scrubs LITER8_SANDBOX_EXEC_TOKEN", getenv("LITER8_SANDBOX_EXEC_TOKEN") == NULL);
        const char *ins = getenv("DYLD_INSERT_LIBRARIES");
        check("issetugid() still strips our DYLD_INSERT_LIBRARIES entries",
              ins != NULL && strcmp(ins, "/usr/lib/third.dylib") == 0);
        return failures ? 1 : 0;
    }
    return 2;
#else
    if (strcmp(argv[1], "default_deny_and_suid") == 0) {
        char jbroot[L8_JBROOT_SCRATCH_MAX];
        int is_rh = -1;
        check("discovers rootless jbroot",
              lhook_get_jbroot(jbroot, sizeof(jbroot), &is_rh) == 0 &&
              is_rh == 0 && strcmp(jbroot, TEST_JBROOT_PATH) == 0);

        /* Setuid tool basenames must always be denied. */
        const char *setuid_tools[] = {
            "sudo", "/var/jb/usr/bin/sudo", "su", "/var/jb/usr/bin/su",
            "/var/jb/usr/bin/passwd", "/var/jb/usr/bin/login",
            "/var/jb/usr/bin/chpass", "/var/jb/usr/bin/newgrp",
            "/var/jb/usr/bin/quota", "/var/jb/usr/sbin/shshd",
            "/Applications/Sileo.app/giveMeRoot",
        };
        for (size_t i = 0; i < sizeof(setuid_tools) / sizeof(setuid_tools[0]); i++) {
            check("kSetuidDeny tool denied", denied_at(setuid_tools[i], jbroot) == 1);
        }

        /* FairPlay and os_log_set_client_type-trapping daemons must be denied by default. */
        check("fairplayd denied by default (kDefaultDeny)",
              denied_at("/usr/libexec/fairplayd", jbroot) == 1);
        check("fairplayd.H2 denied by default (kDefaultDeny)",
              denied_at("/usr/libexec/fairplayd.H2", jbroot) == 1);
        check("usermanagerd denied by default (kDefaultDeny)",
              denied_at("/usr/libexec/usermanagerd", jbroot) == 1);
        check("irisind denied by default (kDefaultDeny)",
              denied_at("/var/jb/usr/libexec/irisind", jbroot) == 1);
        check("irisin-install denied by default (kDefaultDeny)",
              denied_at("/var/jb/usr/libexec/irisin-install", jbroot) == 1);
        check("irisin-cli denied by default (kDefaultDeny)",
              denied_at("/var/jb/usr/bin/irisin-cli", jbroot) == 1);

        /* Custom setuid/setgid temp files (not in kSetuidDeny) must have inject=0 and strip env. */
        assert_stripped_spawn("chmod 04755 temp binary", TEST_SUID_BIN);
        assert_stripped_spawn("chmod 02755 temp binary", TEST_SGID_BIN);
        assert_stripped_spawn("basename sudo", "sudo");
        assert_stripped_spawn("path /var/jb/usr/bin/sudo", "/var/jb/usr/bin/sudo");
        assert_stripped_spawn("basename su", "su");
        assert_stripped_spawn("fairplayd default deny", "/usr/libexec/fairplayd");
        assert_stripped_spawn("fairplayd.H2 default deny", "/usr/libexec/fairplayd.H2");
        assert_stripped_spawn("usermanagerd default deny", "/usr/libexec/usermanagerd");
        assert_stripped_spawn("irisind default deny", "/var/jb/usr/libexec/irisind");
        assert_stripped_spawn("irisin-install default deny", "/var/jb/usr/libexec/irisin-install");
        assert_stripped_spawn("irisin-cli default deny", "/var/jb/usr/bin/irisin-cli");

        /* Regular non-setuid binary (zsh) still injects normally when session is active. */
        check("zsh is allowed", denied_at(TEST_ZSH_BIN, jbroot) == 0);
        char *zsh_argv[] = { TEST_ZSH_BIN, NULL };
        char *clean_env[] = { "PATH=/usr/bin", NULL };
        pid_t pid = 0;
        int before = g_spawn_calls;
        check("spawn_common injects regular non-setuid zsh",
              spawn_common(mock_real_spawn, &pid, TEST_ZSH_BIN, NULL, NULL, zsh_argv, clean_env) == 0 &&
              g_spawn_calls == before + 1);
        int idx_ins = find_captured_env("DYLD_INSERT_LIBRARIES=");
        check("zsh gets DYLD_INSERT_LIBRARIES with kSelf only (kIcons scoped to iconservicesagent)",
              idx_ins >= 0 &&
              strcmp(g_captured_env[idx_ins], "DYLD_INSERT_LIBRARIES=" LHOOK_SELF_PATH) == 0);
        int idx_root = find_captured_env("__LHOOK_ROOT=");
        check("zsh gets __LHOOK_ROOT",
              idx_root >= 0 && strcmp(g_captured_env[idx_root], "__LHOOK_ROOT=" TEST_JBROOT_PATH) == 0);
        int idx_read = find_captured_env("LITER8_SANDBOX_READ_TOKEN=");
        int idx_exec = find_captured_env("LITER8_SANDBOX_EXEC_TOKEN=");
        check("zsh gets LITER8_SANDBOX_READ_TOKEN", idx_read >= 0 && strchr(g_captured_env[idx_read], ';') != NULL);
        check("zsh gets LITER8_SANDBOX_EXEC_TOKEN", idx_exec >= 0 && strchr(g_captured_env[idx_exec], ';') != NULL);
        return failures ? 1 : 0;
    }

    if (strcmp(argv[1], "with_lhook_deny") == 0) {
        /* With etc/lhook.deny copied from device/launchdhook/lhook.deny:
         * fairplayd & fairplayd.H2 stay denied via file, and sudo/su remain
         * unconditionally denied via kSetuidDeny even though absent from lhook.deny. */
        check("fairplayd denied with lhook.deny", denied_at("/usr/libexec/fairplayd", TEST_JBROOT_PATH) == 1);
        check("fairplayd.H2 denied with lhook.deny", denied_at("/usr/libexec/fairplayd.H2", TEST_JBROOT_PATH) == 1);
        check("usermanagerd denied with lhook.deny", denied_at("/usr/libexec/usermanagerd", TEST_JBROOT_PATH) == 1);
        check("irisind denied with lhook.deny", denied_at("/var/jb/usr/libexec/irisind", TEST_JBROOT_PATH) == 1);
        check("irisin-install denied with lhook.deny", denied_at("/var/jb/usr/libexec/irisin-install", TEST_JBROOT_PATH) == 1);
        check("irisin-cli denied with lhook.deny", denied_at("/var/jb/usr/bin/irisin-cli", TEST_JBROOT_PATH) == 1);
        check("sudo still denied despite lhook.deny override", denied_at("sudo", TEST_JBROOT_PATH) == 1);
        check("su still denied despite lhook.deny override", denied_at("su", TEST_JBROOT_PATH) == 1);
        check("zsh remains allowed with lhook.deny", denied_at(TEST_ZSH_BIN, TEST_JBROOT_PATH) == 0);
        return failures ? 1 : 0;
    }

    if (strcmp(argv[1], "legacy_lhook_deny_without_usermanagerd") == 0) {
        /* Even when a pre-upgrade etc/lhook.deny exists and omits usermanagerd,
         * kHardDeny must still block usermanagerd unconditionally. */
        check("usermanagerd hard-denied despite legacy lhook.deny", denied_at("/usr/libexec/usermanagerd", TEST_JBROOT_PATH) == 1);
        check("zsh remains allowed with legacy lhook.deny", denied_at(TEST_ZSH_BIN, TEST_JBROOT_PATH) == 0);
        return failures ? 1 : 0;
    }
    return 2;
#endif
}
"""


def test_setuid_and_fairplay_exclusions() -> None:
    deny_lines = [
        line.strip()
        for line in (SRC / "lhook.deny").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert "fairplayd" in deny_lines, f"fairplayd missing from lhook.deny: {deny_lines}"
    assert "fairplayd.H2" in deny_lines, f"fairplayd.H2 missing from lhook.deny: {deny_lines}"
    assert "usermanagerd" in deny_lines, f"usermanagerd missing from lhook.deny: {deny_lines}"
    for irisin_tool in ("irisind", "irisin-install", "irisin-cli"):
        assert irisin_tool in deny_lines, f"{irisin_tool} missing from lhook.deny: {deny_lines}"
    install_sshrd = (SRC / "install-sshrd.sh").read_text(encoding="utf-8")
    for irisin_tool in ("irisind", "irisin-install", "irisin-cli"):
        assert irisin_tool in install_sshrd, f"{irisin_tool} missing from install-sshrd.sh"

    with tempfile.TemporaryDirectory(prefix="l8-lhook-suid-") as work:
        work = pathlib.Path(work).resolve()
        var_jb = work / "var/jb"
        apps_dir = work / "apps"
        (var_jb / "usr/bin").mkdir(parents=True)
        (var_jb / "usr/lib").mkdir(parents=True)
        (var_jb / "etc").mkdir(parents=True)
        apps_dir.mkdir(parents=True)

        mock_self = work / "usr_lib_lhook"
        mock_icons = work / "usr_lib_systemhook.dylib"
        mock_self.write_bytes(b"")
        mock_icons.write_bytes(b"")
        (var_jb / "usr/lib/TweakLoader.dylib").write_bytes(b"")

        # Enable session using real lhookctl so session_on == 1.
        ctl = work / "lhookctl"
        ctl_flags = [
            "-std=c99", "-Wall", "-Wextra", "-Werror",
            "-I", str(SRC), "-I", str(COMMON),
            "-DL8_JBROOT_SKIP_UID_CHECK",
            f"-DL8_JBROOT_VAR_JB_PATH={c_str(str(var_jb))}",
            f"-DL8_JBROOT_APPS_DIR={c_str(str(apps_dir))}",
            f"-DLHOOK_APPS_PREFIX={c_str(str(apps_dir))}",
        ]
        subprocess.run(["xcrun", "clang", *ctl_flags, str(SRC / "lhookctl.c"), "-o", str(ctl)], check=True)
        subprocess.run([str(ctl), "enable"], check=True)

        suid_bin = work / "custom_suid_helper"
        suid_bin.write_bytes(b"\xfe\xed\xfa\xcf")
        suid_bin.chmod(0o4755)

        sgid_bin = work / "custom_sgid_helper"
        sgid_bin.write_bytes(b"\xfe\xed\xfa\xcf")
        sgid_bin.chmod(0o2755)

        zsh_bin = var_jb / "usr/bin/zsh"
        zsh_bin.write_bytes(b"\xfe\xed\xfa\xcf")
        zsh_bin.chmod(0o755)

        harness_c = work / "test_exclusions.c"
        harness_c.write_text(SPAWN_EXCLUSION_HARNESS_C)
        harness_bin = work / "test_exclusions"

        flags = [
            "-std=c99", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-I", str(SRC), "-I", str(COMMON),
            "-DL8_JBROOT_SKIP_UID_CHECK",
            f"-DL8_JBROOT_VAR_JB_PATH={c_str(str(var_jb))}",
            f"-DL8_JBROOT_APPS_DIR={c_str(str(apps_dir))}",
            f"-DLHOOK_APPS_PREFIX={c_str(str(apps_dir))}",
            f"-DLHOOK_SELF_PATH={c_str(str(mock_self))}",
            f"-DLHOOK_PAYLOAD_A={c_str(str(mock_icons))}",
            f"-DTEST_JBROOT_PATH={c_str(str(var_jb))}",
            f"-DTEST_SUID_BIN={c_str(str(suid_bin))}",
            f"-DTEST_SGID_BIN={c_str(str(sgid_bin))}",
            f"-DTEST_ZSH_BIN={c_str(str(zsh_bin))}",
        ]
        subprocess.run(["xcrun", "clang", *flags, str(harness_c), "-o", str(harness_bin)], check=True)
        res1 = subprocess.run([str(harness_bin), "default_deny_and_suid"], capture_output=True, text=True)
        assert res1.returncode == 0, res1.stdout + res1.stderr
        print(res1.stdout, end="")

        # Also verify with shipped device/launchdhook/lhook.deny deployed to <jbroot>/etc/lhook.deny
        shutil.copyfile(SRC / "lhook.deny", var_jb / "etc/lhook.deny")
        os.chmod(var_jb / "etc/lhook.deny", 0o644)
        res2 = subprocess.run([str(harness_bin), "with_lhook_deny"], capture_output=True, text=True)
        assert res2.returncode == 0, res2.stdout + res2.stderr
        print(res2.stdout, end="")

        # Verify kHardDeny still blocks usermanagerd even with a legacy lhook.deny omitting it
        (var_jb / "etc/lhook.deny").write_text("launchd\nfairplayd\n", encoding="utf-8")
        os.chmod(var_jb / "etc/lhook.deny", 0o644)
        res2b = subprocess.run([str(harness_bin), "legacy_lhook_deny_without_usermanagerd"], capture_output=True, text=True)
        assert res2b.returncode == 0, res2b.stdout + res2b.stderr
        print(res2b.stdout, end="")

        # Verify liter8_load_tweaks() issetugid() belt-and-suspenders exit
        ugid_bin = work / "test_issetugid"
        subprocess.run(
            ["xcrun", "clang", *flags, "-DTEST_FORCE_ISSETUGID=1", str(harness_c), "-o", str(ugid_bin)],
            check=True,
        )
        res3 = subprocess.run([str(ugid_bin), "issetugid"], capture_output=True, text=True)
        assert res3.returncode == 0, res3.stdout + res3.stderr
        print(res3.stdout, end="")
        print("PASS: setuid/setgid exclusion, kSetuidDeny, fairplayd/fairplayd.H2 deny, issetugid guard, and zsh injection verified")


SANDBOX_SESSION_HARNESS_C = r'''
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <os/log.h>
#include <pthread.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>

static int g_sysctl_mode = 0; /* 0: allow boot UUID, 1: EPERM (Seatbelt), 2: ENOENT */
static const char g_mock_uuid[] = "11111111-2222-3333-4444-555555555555";
static int test_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                             void *newp, size_t newlen) {
    (void)newp;
    (void)newlen;
    if (name && strcmp(name, "kern.bootsessionuuid") == 0) {
        if (g_sysctl_mode == 1) {
            errno = EPERM;
            return -1;
        }
        if (g_sysctl_mode == 2) {
            errno = ENOENT;
            return -1;
        }
        size_t need = strlen(g_mock_uuid) + 1;
        if (!oldlenp) {
            errno = EINVAL;
            return -1;
        }
        if (oldp && *oldlenp >= need) {
            memcpy(oldp, g_mock_uuid, need);
        }
        *oldlenp = need;
        return 0;
    }
    return sysctlbyname(name, oldp, oldlenp, newp, newlen);
}

static int g_dlopen_calls = 0;
static char g_last_dlopen[512] = {0};
static int g_dlopen_saw_session_env = -1;
static void *test_dlopen(const char *path, int mode) {
    (void)mode;
    g_dlopen_calls++;
    snprintf(g_last_dlopen, sizeof(g_last_dlopen), "%s", path ? path : "");
    g_dlopen_saw_session_env = (getenv("LITER8_BOOT_SESSION") != NULL);
    return (void *)(uintptr_t)0x1;
}

static int g_consume_calls = 0;
static int64_t mock_consume(const char *token) {
    g_consume_calls++;
    if (token && strcmp(token, "bad-token") == 0) {
        return -1;
    }
    return 0;
}

static void *test_dlsym(void *handle, const char *sym) {
    if (sym && strcmp(sym, "sandbox_extension_consume") == 0) {
        return (void *)(uintptr_t)mock_consume;
    }
    if (sym && strcmp(sym, "sandbox_extension_issue_file") == 0) {
        return NULL;
    }
    return dlsym(handle, sym);
}

static const char *g_mock_progname = NULL;
static const char *test_getprogname(void) {
    return g_mock_progname ? g_mock_progname : getprogname();
}

#define sysctlbyname test_sysctlbyname
#define dlopen test_dlopen
#define dlsym test_dlsym
#define LHOOK_NO_CONSTRUCTOR 1
static int mock_22h390_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                                    void *newp, size_t newlen) {
    (void)name; (void)oldp; (void)oldlenp; (void)newp; (void)newlen;
    errno = ENOENT;
    return -1;
}

#define LHOOK_TEST_SYSCTLBYNAME mock_22h390_sysctlbyname
#define getprogname test_getprogname
#include "lhook.c"
#undef getprogname

static int g_spawn_calls = 0;
static char *g_captured_env[64] = {0};
static size_t g_captured_count = 0;

static void reset_captured_env(void) {
    for (size_t i = 0; i < g_captured_count; i++) {
        free(g_captured_env[i]);
        g_captured_env[i] = NULL;
    }
    g_captured_count = 0;
}

static int mock_spawn_capture(pid_t *pid, const char *path,
                              const posix_spawn_file_actions_t *actions,
                              const posix_spawnattr_t *attr,
                              char *const argv[], char *const envp[]) {
    (void)path;
    (void)actions;
    (void)attr;
    (void)argv;
    if (pid) *pid = 4321;
    g_spawn_calls++;
    reset_captured_env();
    for (size_t i = 0; envp && envp[i] && g_captured_count < 64; i++) {
        g_captured_env[g_captured_count++] = strdup(envp[i]);
    }
    return 0;
}

static const char *find_captured_env(const char *prefix) {
    size_t len = strlen(prefix);
    for (size_t i = 0; i < g_captured_count; i++) {
        if (strncmp(g_captured_env[i], prefix, len) == 0) {
            return g_captured_env[i] + len;
        }
    }
    return NULL;
}

static void write_flag_file(const char *path, const char *content, mode_t mode) {
    unlink(path);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { perror("open flag"); exit(1); }
    size_t len = strlen(content);
    if (write(fd, content, len) != (ssize_t)len) { perror("write flag"); exit(1); }
    close(fd);
    if (chmod(path, mode) != 0) { perror("chmod flag"); exit(1); }
}

static void prepare_injected_env(const char *session, const char *read_tok, const char *exec_tok) {
    setenv("__LHOOK_ROOT", TEST_JBROOT_PATH, 1);
    setenv("DYLD_INSERT_LIBRARIES", LHOOK_SELF_PATH ":" LHOOK_PAYLOAD_A, 1);
    if (session) setenv("LITER8_BOOT_SESSION", session, 1);
    else unsetenv("LITER8_BOOT_SESSION");
    if (read_tok) setenv("LITER8_SANDBOX_READ_TOKEN", read_tok, 1);
    else unsetenv("LITER8_SANDBOX_READ_TOKEN");
    if (exec_tok) setenv("LITER8_SANDBOX_EXEC_TOKEN", exec_tok, 1);
    else unsetenv("LITER8_SANDBOX_EXEC_TOKEN");
}

static void check(int cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        exit(1);
    }
}

int main(void) {
    char enable_path[512];
    snprintf(enable_path, sizeof(enable_path), "%s/.lhook_enabled", TEST_JBROOT_PATH);
    char link_path[512];
    snprintf(link_path, sizeof(link_path), "%s/.lhook_enabled_target", TEST_JBROOT_PATH);
    char loader_path[512];
    snprintf(loader_path, sizeof(loader_path), "%s/usr/lib/TweakLoader.dylib", TEST_JBROOT_PATH);

    write_flag_file(enable_path, "11111111-2222-3333-4444-555555555555\n", 0644);
    write_flag_file(link_path, "11111111-2222-3333-4444-555555555555", 0644);

    /* 1. Unsandboxed parent spawns app: propagates LITER8_BOOT_SESSION and strips for denied target. */
    g_sysctl_mode = 0;
    char *base_argv[] = { "App", NULL };
    char *base_env[] = { "PATH=/usr/bin", NULL };
    check(spawn_common(mock_spawn_capture, NULL, "/Applications/App.app/App", NULL, NULL, base_argv, base_env) == 0,
          "unsandboxed spawn succeeds");
    const char *got_session = find_captured_env("LITER8_BOOT_SESSION=");
    check(got_session && strcmp(got_session, g_mock_uuid) == 0,
          "unsandboxed spawn_common sets LITER8_BOOT_SESSION to real boot UUID");
    check(find_captured_env("DYLD_INSERT_LIBRARIES=") != NULL,
          "unsandboxed spawn_common sets DYLD_INSERT_LIBRARIES");

    char *spoof_env[] = {
        "PATH=/usr/bin",
        "DYLD_INSERT_LIBRARIES=/usr/lib/lhook:/usr/lib/third.dylib",
        "LITER8_BOOT_SESSION=11111111-2222-3333-4444-555555555555",
        NULL
    };
    check(spawn_common(mock_spawn_capture, NULL, "/usr/libexec/fairplayd.H2", NULL, NULL, base_argv, spoof_env) == 0,
          "denied spawn succeeds");
    check(find_captured_env("LITER8_BOOT_SESSION=") == NULL,
          "denied target strips LITER8_BOOT_SESSION");
    const char *ins = find_captured_env("DYLD_INSERT_LIBRARIES=");
    check(ins && strcmp(ins, "/usr/lib/third.dylib") == 0,
          "denied target keeps only unrelated insert libraries");

    /* 2. Sandboxed container child (sysctl EPERM): matching session loads TweakLoader and scrubs env. */
    g_sysctl_mode = 1;
    g_dlopen_calls = 0;
    prepare_injected_env(g_mock_uuid, "good-read", "good-exec");
    int rc = liter8_load_tweaks();
    check(rc == 1, "sandboxed child with matching LITER8_BOOT_SESSION loads tweaks");
    check(g_dlopen_calls == 1, "TweakLoader dlopen called once");
    check(strcmp(g_last_dlopen, loader_path) == 0, "dlopen targeted <jbroot>/usr/lib/TweakLoader.dylib");
    check(g_dlopen_saw_session_env == 0, "LITER8_BOOT_SESSION scrubbed from environ before dlopen");
    check(getenv("LITER8_BOOT_SESSION") == NULL, "LITER8_BOOT_SESSION absent after liter8_load_tweaks");
    check(getenv("__LHOOK_ROOT") == NULL, "__LHOOK_ROOT absent after liter8_load_tweaks");
    check(getenv("LITER8_SANDBOX_READ_TOKEN") == NULL, "READ token absent after liter8_load_tweaks");

    /* 2b. Sandboxed child with exact 36-byte (no trailing newline) flag also loads. */
    write_flag_file(enable_path, g_mock_uuid, 0644);
    g_dlopen_calls = 0;
    prepare_injected_env(g_mock_uuid, "good-read", "good-exec");
    check(liter8_load_tweaks() == 1 && g_dlopen_calls == 1,
          "sandboxed child accepts exact 36-byte .lhook_enabled without newline");

    /* 3. Sandboxed parent (post-scrub) spawns grandchild under EPERM: propagates verified session & tokens. */
    check(spawn_common(mock_spawn_capture, NULL, "/Applications/Child.app/Child", NULL, NULL, base_argv, base_env) == 0,
          "sandboxed parent spawn succeeds");
    got_session = find_captured_env("LITER8_BOOT_SESSION=");
    check(got_session && strcmp(got_session, g_mock_uuid) == 0,
          "sandboxed parent propagates cached LITER8_BOOT_SESSION after scrub");
    const char *got_rtok = find_captured_env("LITER8_SANDBOX_READ_TOKEN=");
    check(got_rtok && strcmp(got_rtok, "good-read") == 0,
          "sandboxed parent propagates saved READ token");

    /* 3b. Spoofed LITER8_BOOT_SESSION passed to denied spawn is still stripped. */
    check(spawn_common(mock_spawn_capture, NULL, "/usr/libexec/fairplayd.H2", NULL, NULL, base_argv, spoof_env) == 0,
          "sandboxed parent denied spawn succeeds");
    check(find_captured_env("LITER8_BOOT_SESSION=") == NULL,
          "sandboxed parent strips LITER8_BOOT_SESSION on denied target");

    /* 3c. lhookctl disable while running immediately stops future sandboxed-parent spawns. */
    unlink(enable_path);
    check(spawn_common(mock_spawn_capture, NULL, "/Applications/Child2.app/Child2", NULL, NULL, base_argv, base_env) == 0,
          "disabled session spawn succeeds");
    check(find_captured_env("LITER8_BOOT_SESSION=") == NULL &&
          find_captured_env("DYLD_INSERT_LIBRARIES=") == NULL,
          "unlinked .lhook_enabled disables sandboxed parent injection immediately");

    /* Restore valid flag for negative tests. */
    write_flag_file(enable_path, "11111111-2222-3333-4444-555555555555\n", 0644);

    /* 4. Uninjected/failed child never leaks cached g_saved_session into subsequent calls. */
    g_dlopen_calls = 0;
    prepare_injected_env(NULL, "good-read", "good-exec");
    check(liter8_load_tweaks() == 0 && g_dlopen_calls == 0,
          "missing LITER8_BOOT_SESSION under EPERM fails closed");
    check(spawn_common(mock_spawn_capture, NULL, "/Applications/Child3.app/Child3", NULL, NULL, base_argv, spoof_env) == 0,
          "uninjected sandboxed parent spawn succeeds");
    check(find_captured_env("LITER8_BOOT_SESSION=") == NULL &&
          find_captured_env("DYLD_INSERT_LIBRARIES=") != NULL &&
          strcmp(find_captured_env("DYLD_INSERT_LIBRARIES="), "/usr/lib/third.dylib") == 0,
          "uninjected sandboxed parent refuses caller-supplied LITER8_BOOT_SESSION in envp and strips it");

    /* 5. Exhaustive fail-closed matrix under EPERM. */
    const char *bad_sessions[] = {
        "not-a-uuid",
        "11111111-2222-3333-4444-555555555555-extra",
        "111111112222-3333-4444-555555555555",
        "11111111-2222-3333-4444-55555555555g",
        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    };
    for (size_t i = 0; i < sizeof(bad_sessions) / sizeof(bad_sessions[0]); i++) {
        g_dlopen_calls = 0;
        prepare_injected_env(bad_sessions[i], "good-read", "good-exec");
        check(liter8_load_tweaks() == 0 && g_dlopen_calls == 0,
              "malformed or mismatched LITER8_BOOT_SESSION under EPERM fails closed");
        check(getenv("LITER8_BOOT_SESSION") == NULL,
              "scrubs even invalid LITER8_BOOT_SESSION from environ");
    }

    /* Missing file */
    unlink(enable_path);
    g_dlopen_calls = 0;
    prepare_injected_env(g_mock_uuid, "good-read", "good-exec");
    check(liter8_load_tweaks() == 0 && g_dlopen_calls == 0, "missing .lhook_enabled fails closed");

    /* Symlink .lhook_enabled */
    check(symlink(link_path, enable_path) == 0, "create symlink flag");
    g_dlopen_calls = 0;
    prepare_injected_env(g_mock_uuid, "good-read", "good-exec");
    check(liter8_load_tweaks() == 0 && g_dlopen_calls == 0, "symlink .lhook_enabled fails closed (O_NOFOLLOW)");
    unlink(enable_path);

    /* Group-writable and world-writable .lhook_enabled */
    write_flag_file(enable_path, g_mock_uuid, 0664);
    g_dlopen_calls = 0;
    prepare_injected_env(g_mock_uuid, "good-read", "good-exec");
    check(liter8_load_tweaks() == 0 && g_dlopen_calls == 0, "group-writable .lhook_enabled fails closed");
    write_flag_file(enable_path, g_mock_uuid, 0646);
    g_dlopen_calls = 0;
    prepare_injected_env(g_mock_uuid, "good-read", "good-exec");
    check(liter8_load_tweaks() == 0 && g_dlopen_calls == 0, "world-writable .lhook_enabled fails closed");

    /* Trailing garbage inside .lhook_enabled */
    write_flag_file(enable_path, "11111111-2222-3333-4444-555555555555 extra\n", 0644);
    g_dlopen_calls = 0;
    prepare_injected_env(g_mock_uuid, "good-read", "good-exec");
    check(liter8_load_tweaks() == 0 && g_dlopen_calls == 0, "trailing garbage in .lhook_enabled fails closed");

    /* Bad READ sandbox token refuses load (fresh token state, as in process startup) */
    for (size_t g = 0; g < GRANT_COUNT; g++) {
        free(g_saved_tokens[g]);
        g_saved_tokens[g] = NULL;
    }
    write_flag_file(enable_path, "11111111-2222-3333-4444-555555555555\n", 0644);
    g_dlopen_calls = 0;
    prepare_injected_env(g_mock_uuid, "bad-token", "good-exec");
    check(liter8_load_tweaks() == -1 && g_dlopen_calls == 0, "refused READ grant fails closed");
    check(g_saved_session[0] == '\0', "refused READ grant does not cache g_saved_session");
    for (size_t g = 0; g < GRANT_COUNT; g++) {
        free(g_saved_tokens[g]);
        g_saved_tokens[g] = NULL;
    }

    /* Non-EPERM sysctl failure (ENOENT) refuses env fallback */
    g_sysctl_mode = 2;
    g_dlopen_calls = 0;
    prepare_injected_env(g_mock_uuid, "good-read", "good-exec");
    check(liter8_load_tweaks() == 0 && g_dlopen_calls == 0, "non-EPERM sysctl error refuses env fallback");

    /* Unsandboxed spoof prevention: real boot UUID != (.lhook_enabled & LITER8_BOOT_SESSION) */
    g_sysctl_mode = 0;
    write_flag_file(enable_path, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n", 0644);
    g_dlopen_calls = 0;
    prepare_injected_env("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "good-read", "good-exec");
    check(liter8_load_tweaks() == 0 && g_dlopen_calls == 0,
          "unsandboxed process ignores stale LITER8_BOOT_SESSION matching old flag");

    /* DISABLE_TWEAKS=1 disables liter8_load_tweaks while preserving DISABLE_TWEAKS;
     * DISABLE_TWEAKS=0 restores normal tweak loading. */
    write_flag_file(enable_path, g_mock_uuid, 0644);
    g_sysctl_mode = 1;
    g_dlopen_calls = 0;
    setenv("DISABLE_TWEAKS", "1", 1);
    prepare_injected_env(g_mock_uuid, "good-read", "good-exec");
    check(liter8_load_tweaks() == 0 && g_dlopen_calls == 0,
          "DISABLE_TWEAKS=1 suppresses TweakLoader dlopen");
    check(getenv("DISABLE_TWEAKS") != NULL && strcmp(getenv("DISABLE_TWEAKS"), "1") == 0,
          "DISABLE_TWEAKS=1 remains set in child environ");
    check(getenv("LITER8_BOOT_SESSION") == NULL && getenv("__LHOOK_ROOT") == NULL,
          "DISABLE_TWEAKS=1 still scrubs internal Liter8 env keys");

    g_dlopen_calls = 0;
    setenv("DISABLE_TWEAKS", "0", 1);
    prepare_injected_env(g_mock_uuid, "good-read", "good-exec");
    check(liter8_load_tweaks() == 1 && g_dlopen_calls == 1,
          "DISABLE_TWEAKS=0 allows TweakLoader dlopen");
    unsetenv("DISABLE_TWEAKS");

    /* Sandboxed xpcproxy under EPERM must NOT dlopen tweaks, yet MUST preserve
     * a verified LITER8_BOOT_SESSION so spawn_common propagates injection. */
    g_mock_progname = "xpcproxy";
    g_sysctl_mode = 1;
    g_dlopen_calls = 0;
    prepare_injected_env(g_mock_uuid, "good-read", "good-exec");
    check(liter8_load_tweaks() == 0 && g_dlopen_calls == 0,
          "xpcproxy returns 0 without loading tweaks");
    check(strcmp(g_saved_session, g_mock_uuid) == 0,
          "xpcproxy preserves verified LITER8_BOOT_SESSION under EPERM");
    check(spawn_common(mock_spawn_capture, NULL, "/Applications/FromProxy.app/FromProxy", NULL, NULL, base_argv, base_env) == 0,
          "xpcproxy SETEXEC spawn succeeds");
    got_session = find_captured_env("LITER8_BOOT_SESSION=");
    check(got_session && strcmp(got_session, g_mock_uuid) == 0,
          "xpcproxy propagates preserved LITER8_BOOT_SESSION");

    g_dlopen_calls = 0;
    prepare_injected_env("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "good-read", "good-exec");
    check(liter8_load_tweaks() == 0 && g_dlopen_calls == 0 && g_saved_session[0] == '\0',
          "xpcproxy rejects mismatched LITER8_BOOT_SESSION under EPERM");
    g_mock_progname = NULL;

    reset_captured_env();
    printf("sandbox boot session fallback and fail-closed tests ok\n");
    return 0;
}
'''


def test_sandbox_boot_session_fallback() -> None:
    with tempfile.TemporaryDirectory(prefix="l8-lhook-sbx-session-") as work:
        work = pathlib.Path(work)
        var_jb = work / "var/jb"
        apps_dir = work / "apps"
        (var_jb / "usr/lib").mkdir(parents=True)
        (var_jb / "etc").mkdir(parents=True)
        apps_dir.mkdir(parents=True)

        mock_self = work / "usr_lib_lhook"
        mock_self.write_text("")
        mock_icons = work / "usr_lib_systemhook.dylib"
        mock_icons.write_text("")
        loader = var_jb / "usr/lib/TweakLoader.dylib"
        loader.write_text("")

        harness_c = work / "test_sandbox_session.c"
        harness_c.write_text(SANDBOX_SESSION_HARNESS_C)
        harness_bin = work / "test_sandbox_session"

        flags = [
            "-std=c99", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-I", str(SRC), "-I", str(COMMON),
            "-DL8_JBROOT_SKIP_UID_CHECK",
            f"-DL8_JBROOT_VAR_JB_PATH={c_str(str(var_jb))}",
            f"-DL8_JBROOT_APPS_DIR={c_str(str(apps_dir))}",
            f"-DLHOOK_APPS_PREFIX={c_str(str(apps_dir))}",
            f"-DLHOOK_SELF_PATH={c_str(str(mock_self))}",
            f"-DLHOOK_PAYLOAD_A={c_str(str(mock_icons))}",
            f"-DTEST_JBROOT_PATH={c_str(str(var_jb))}",
        ]
        subprocess.run(["xcrun", "clang", *flags, str(harness_c), "-o", str(harness_bin)], check=True)
        res = subprocess.run([str(harness_bin)], capture_output=True, text=True)
        assert res.returncode == 0, res.stdout + res.stderr
        print(res.stdout, end="")
        print("PASS: sandbox boot-session propagation, fail-closed checks, and TweakLoader dlopen verified")


HYBRID27_GATE_HARNESS_C = r'''
#include <errno.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define LHOOK_NO_CONSTRUCTOR 1
static int mock_22h390_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                                    void *newp, size_t newlen) {
    (void)name; (void)oldp; (void)oldlenp; (void)newp; (void)newlen;
    errno = ENOENT;
    return -1;
}

#define LHOOK_TEST_SYSCTLBYNAME mock_22h390_sysctlbyname
#include "lhook.c"

static int failures = 0;
static void check(int cond, const char *what) {
    printf("%-68s %s\n", what, cond ? "ok" : "FAIL");
    if (!cond) failures++;
}

static int g_spawn_calls = 0;
static char g_captured_env[64][4096];
static int g_captured_env_count = 0;

static int mock_real_spawn(pid_t *pid, const char *path,
                           const posix_spawn_file_actions_t *actions,
                           const posix_spawnattr_t *attr,
                           char *const argv[], char *const envp[]) {
    (void)path; (void)actions; (void)attr; (void)argv;
    g_spawn_calls++;
    g_captured_env_count = 0;
    for (int i = 0; envp && envp[i] && i < 64; i++) {
        snprintf(g_captured_env[i], sizeof(g_captured_env[i]), "%s", envp[i]);
        g_captured_env_count++;
    }
    if (pid) *pid = 4242;
    return 0;
}

static const char *find_env_value(const char *key_eq) {
    size_t len = strlen(key_eq);
    for (int i = 0; i < g_captured_env_count; i++) {
        if (strncmp(g_captured_env[i], key_eq, len) == 0) {
            return g_captured_env[i] + len;
        }
    }
    return NULL;
}

static void write_file_mode(const char *path, const char *body, mode_t mode) {
    unlink(path);
    FILE *f = fopen(path, "w");
    if (!f) { perror(path); exit(2); }
    if (body) fputs(body, f);
    fclose(f);
    if (chmod(path, mode) != 0) { perror("chmod"); exit(2); }
}

int main(void) {
    const char *uuid = TEST_BOOT_UUID;
    snprintf(g_saved_session, sizeof(g_saved_session), "%s", uuid);

    char *argv_zsh[] = { TEST_ZSH_BIN, NULL };
    char *argv_fairplay[] = { "/usr/libexec/fairplayd", NULL };
    char *clean_env[] = { "PATH=/usr/bin", NULL };
    pid_t pid = 0;

    /* 1. Session ON + dylib readable, marker absent -> stock DYLD_INSERT_LIBRARIES only */
    check(hybrid27_should_inject(TEST_JBROOT_PATH) == 0, "hybrid27_should_inject is 0 when marker missing");
    check(spawn_common(mock_real_spawn, &pid, TEST_ZSH_BIN, NULL, NULL, argv_zsh, clean_env) == 0,
          "spawn without marker succeeds");
    const char *ins = find_env_value("DYLD_INSERT_LIBRARIES=");
    check(ins && strcmp(ins, LHOOK_SELF_PATH) == 0 &&
          strstr(ins, LHOOK_HYBRID27_PATH) == NULL,
          "without marker, DYLD_INSERT_LIBRARIES matches stock kSelf (no kIcons on zsh)");

    /* 2. Marker symlink is rejected */
    write_file_mode(TEST_REGULAR_TARGET, "marker\n", 0644);
    unlink(LHOOK_HYBRID27_MARKER_PATH);
    if (symlink(TEST_REGULAR_TARGET, LHOOK_HYBRID27_MARKER_PATH) != 0) {
        perror("symlink");
        return 2;
    }
    check(hybrid27_should_inject(TEST_JBROOT_PATH) == 0, "symlink .liter8-hybrid27 marker rejected");
    spawn_common(mock_real_spawn, &pid, TEST_ZSH_BIN, NULL, NULL, argv_zsh, clean_env);
    ins = find_env_value("DYLD_INSERT_LIBRARIES=");
    check(ins && strstr(ins, LHOOK_HYBRID27_PATH) == NULL,
          "symlink marker adds zero l8hybrid27 entries");

    /* 3. Group-writable and world-writable markers are rejected */
    write_file_mode(LHOOK_HYBRID27_MARKER_PATH, "", 0664);
    check(hybrid27_should_inject(TEST_JBROOT_PATH) == 0, "group-writable 0664 marker rejected");
    write_file_mode(LHOOK_HYBRID27_MARKER_PATH, "", 0646);
    check(hybrid27_should_inject(TEST_JBROOT_PATH) == 0, "world-writable 0646 marker rejected");

    /* 4. Trusted 0644 marker without readable dylib is rejected */
    write_file_mode(LHOOK_HYBRID27_MARKER_PATH, "", 0644);
    if (chmod(LHOOK_HYBRID27_PATH, 0000) != 0) { perror("chmod 0000"); return 2; }
    check(hybrid27_should_inject(TEST_JBROOT_PATH) == 0, "unreadable l8hybrid27.dylib rejected");
    unlink(LHOOK_HYBRID27_PATH);
    check(hybrid27_should_inject(TEST_JBROOT_PATH) == 0, "missing l8hybrid27.dylib rejected");

    /* 5. Restore readable dylib: session OFF -> zero injection and strips inherited hybrid27 */
    write_file_mode(LHOOK_HYBRID27_PATH, "", 0755);
    unlink(TEST_ENABLE_PATH);
    char *dirty_env[] = {
        "PATH=/usr/bin",
        "DYLD_INSERT_LIBRARIES=" LHOOK_SELF_PATH ":" LHOOK_HYBRID27_PATH ":/usr/lib/l8hybrid27.dylib:/usr/lib/third.dylib",
        "__LHOOK_ROOT=" TEST_JBROOT_PATH,
        NULL,
    };
    spawn_common(mock_real_spawn, &pid, TEST_ZSH_BIN, NULL, NULL, argv_zsh, dirty_env);
    ins = find_env_value("DYLD_INSERT_LIBRARIES=");
    check(ins && strcmp(ins, "/usr/lib/third.dylib") == 0,
          "session OFF strips l8hybrid27.dylib and /usr/lib/l8hybrid27.dylib");

    /* 6. Session ON + trusted marker + readable dylib -> appends kHybrid27 */
    char uuid_line[80];
    snprintf(uuid_line, sizeof(uuid_line), "%s\n", uuid);
    write_file_mode(TEST_ENABLE_PATH, uuid_line, 0644);
    check(hybrid27_should_inject(TEST_JBROOT_PATH) == 1, "trusted marker + readable dylib enables injection");
    spawn_common(mock_real_spawn, &pid, TEST_ZSH_BIN, NULL, NULL, argv_zsh, clean_env);
    ins = find_env_value("DYLD_INSERT_LIBRARIES=");
    check(ins && strcmp(ins, LHOOK_SELF_PATH ":" LHOOK_HYBRID27_PATH) == 0,
          "active session + trusted marker appends l8hybrid27.dylib");

    /* 7. Denied spawn strips both custom and production l8hybrid27 paths */
    spawn_common(mock_real_spawn, &pid, "/usr/libexec/fairplayd", NULL, NULL, argv_fairplay, dirty_env);
    ins = find_env_value("DYLD_INSERT_LIBRARIES=");
    check(ins && strcmp(ins, "/usr/lib/third.dylib") == 0,
          "denied fairplayd spawn strips l8hybrid27 paths, preserves third.dylib");

    /* 8. Works without TweakLoader.dylib too (still appends kHybrid27) */
    unlink(TEST_LOADER_PATH);
    spawn_common(mock_real_spawn, &pid, TEST_ZSH_BIN, NULL, NULL, argv_zsh, clean_env);
    ins = find_env_value("DYLD_INSERT_LIBRARIES=");
    check(ins && strcmp(ins, LHOOK_SELF_PATH ":" LHOOK_HYBRID27_PATH) == 0,
          "trusted marker still injects kHybrid27 without TweakLoader.dylib");

    /* 9. scrub_child_env strips l8hybrid27 paths from current process env */
    setenv("DYLD_INSERT_LIBRARIES",
           LHOOK_SELF_PATH ":" LHOOK_HYBRID27_PATH ":/usr/lib/l8hybrid27.dylib:/usr/lib/third.dylib",
           1);
    scrub_child_env(TEST_JBROOT_PATH);
    const char *scrubbed = getenv("DYLD_INSERT_LIBRARIES");
    check(scrubbed && strcmp(scrubbed, "/usr/lib/third.dylib") == 0,
          "scrub_child_env strips l8hybrid27 paths and preserves third.dylib");

    /* 10. PID 1 early-boot sysctlbyname interposer (System-volume marker gated) */
    unlink(LHOOK_HYBRID27_MARKER_PATH);
    unlink(LHOOK_HYBRID27_PID1_MARKER_PATH);
    char sbuf[128] = {0};
    size_t slen = sizeof(sbuf);
    errno = 0;
    int src = my_sysctlbyname("hw.jetsam_properties_product_type", sbuf, &slen, NULL, 0);
    check(src == -1 && errno == ENOENT,
          "PID 1 sysctlbyname returns ENOENT when both hybrid27 markers absent");

    write_file_mode(LHOOK_HYBRID27_PID1_MARKER_PATH, "1\n", 0644);
    slen = sizeof(sbuf);
    src = my_sysctlbyname("hw.jetsam_properties_product_type", sbuf, &slen, NULL, 0);
    check(src == 0 && strcmp(sbuf, "D431") == 0,
          "PID 1 sysctlbyname synthesizes D431 when System marker armed");

    const char *mpath = "/System/Library/LaunchDaemons/com.apple.jetsamproperties.D431.plist";
    src = my_sysctlbyname("hw.mempath", NULL, NULL, (void *)mpath, strlen(mpath) + 1);
    check(src == 0, "PID 1 sysctlbyname accepts hw.mempath write when System marker armed");

    slen = sizeof(sbuf);
    src = my_sysctlbyname("hw.mempath", sbuf, &slen, NULL, 0);
    check(src == 0 && strcmp(sbuf, mpath) == 0,
          "PID 1 sysctlbyname reads back written hw.mempath");

    unlink(LHOOK_HYBRID27_PID1_MARKER_PATH);
    slen = sizeof(sbuf);
    errno = 0;
    src = my_sysctlbyname("hw.jetsam_properties_product_type", sbuf, &slen, NULL, 0);
    check(src == -1 && errno == ENOENT,
          "PID 1 sysctlbyname immediately returns ENOENT when System marker removed");

    return failures ? 1 : 0;
}
'''


def test_hybrid27_marker_gating() -> None:
    with tempfile.TemporaryDirectory(prefix="l8-lhook-hybrid27-") as work:
        work = pathlib.Path(work).resolve()
        var_jb = work / "var/jb"
        apps_dir = work / "apps"
        (var_jb / "usr/lib").mkdir(parents=True)
        (var_jb / "etc").mkdir(parents=True)
        apps_dir.mkdir(parents=True)

        mock_self = work / "usr_lib_lhook"
        mock_self.write_text("")
        mock_icons = work / "usr_lib_systemhook.dylib"
        mock_icons.write_text("")
        mock_hybrid27 = work / "usr_lib_l8hybrid27.dylib"
        mock_hybrid27.write_text("")
        loader = var_jb / "usr/lib/TweakLoader.dylib"
        loader.write_text("")

        zsh_bin = work / "zsh"
        zsh_bin.write_text("#!/bin/sh\n")
        zsh_bin.chmod(0o755)
        boot_uuid = subprocess.check_output(
            ["sysctl", "-n", "kern.bootsessionuuid"], text=True
        ).strip()
        enable_file = var_jb / ".lhook_enabled"
        enable_file.write_text(f"{boot_uuid}\n")
        marker_file = var_jb / ".liter8-hybrid27"
        pid1_marker_file = work / "usr_lib_hybrid27_pid1_marker"
        reg_target = work / "regular_target"

        harness_c = work / "test_hybrid27.c"
        harness_c.write_text(HYBRID27_GATE_HARNESS_C)
        harness_bin = work / "test_hybrid27"

        flags = [
            "-std=c99", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-I", str(SRC), "-I", str(COMMON),
            "-DL8_JBROOT_SKIP_UID_CHECK",
            f"-DL8_JBROOT_VAR_JB_PATH={c_str(str(var_jb))}",
            f"-DL8_JBROOT_APPS_DIR={c_str(str(apps_dir))}",
            f"-DLHOOK_APPS_PREFIX={c_str(str(apps_dir))}",
            f"-DLHOOK_SELF_PATH={c_str(str(mock_self))}",
            f"-DLHOOK_PAYLOAD_A={c_str(str(mock_icons))}",
            f"-DLHOOK_HYBRID27_PATH={c_str(str(mock_hybrid27))}",
            f"-DLHOOK_HYBRID27_MARKER_PATH={c_str(str(marker_file))}",
            f"-DLHOOK_HYBRID27_PID1_MARKER_PATH={c_str(str(pid1_marker_file))}",
            f"-DTEST_JBROOT_PATH={c_str(str(var_jb))}",
            f"-DTEST_ENABLE_PATH={c_str(str(enable_file))}",
            f"-DTEST_LOADER_PATH={c_str(str(loader))}",
            f"-DTEST_REGULAR_TARGET={c_str(str(reg_target))}",
            f"-DTEST_ZSH_BIN={c_str(str(zsh_bin))}",
            f"-DTEST_BOOT_UUID={c_str(boot_uuid)}",
        ]
        subprocess.run(["xcrun", "clang", *flags, str(harness_c), "-o", str(harness_bin)], check=True)
        res = subprocess.run([str(harness_bin)], capture_output=True, text=True)
        assert res.returncode == 0, res.stdout + res.stderr
        print(res.stdout, end="")
        print("PASS: hybrid27 marker gating and stock pass-through verified cleanly")


HYBRID27_ROOTHIDE_HARNESS_C = r'''
#include <errno.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define LHOOK_NO_CONSTRUCTOR 1
static int mock_22h390_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                                    void *newp, size_t newlen) {
    (void)name; (void)oldp; (void)oldlenp; (void)newp; (void)newlen;
    errno = ENOENT;
    return -1;
}

#define LHOOK_TEST_SYSCTLBYNAME mock_22h390_sysctlbyname
#include "lhook.c"

static int failures = 0;
static void check(int cond, const char *what) {
    printf("%-68s %s\n", what, cond ? "ok" : "FAIL");
    if (!cond) failures++;
}

static char g_captured_env[64][4096];
static int g_captured_env_count = 0;

static int mock_real_spawn(pid_t *pid, const char *path,
                           const posix_spawn_file_actions_t *actions,
                           const posix_spawnattr_t *attr,
                           char *const argv[], char *const envp[]) {
    (void)path; (void)actions; (void)attr; (void)argv;
    g_captured_env_count = 0;
    for (int i = 0; envp && envp[i] && i < 64; i++) {
        snprintf(g_captured_env[i], sizeof(g_captured_env[i]), "%s", envp[i]);
        g_captured_env_count++;
    }
    if (pid) *pid = 5252;
    return 0;
}

static const char *find_env_value(const char *key_eq) {
    size_t len = strlen(key_eq);
    for (int i = 0; i < g_captured_env_count; i++) {
        if (strncmp(g_captured_env[i], key_eq, len) == 0) {
            return g_captured_env[i] + len;
        }
    }
    return NULL;
}

static void write_file_mode(const char *path, const char *body, mode_t mode) {
    unlink(path);
    FILE *f = fopen(path, "w");
    if (!f) { perror(path); exit(2); }
    if (body) fputs(body, f);
    fclose(f);
    if (chmod(path, mode) != 0) { perror("chmod"); exit(2); }
}

int main(int argc, char **argv) {
    const char *uuid = TEST_BOOT_UUID;
    snprintf(g_saved_session, sizeof(g_saved_session), "%s", uuid);

    if (argc == 2 && strcmp(argv[1], "strict_uid") == 0) {
        check(hybrid27_should_inject(TEST_JBROOT_PATH) == 0,
              "strict UID mode rejects non-root RootHide .liter8-hybrid27 marker");
        char sbuf[64] = {0};
        size_t slen = sizeof(sbuf);
        errno = 0;
        check(my_sysctlbyname("hw.jetsam_properties_product_type", sbuf, &slen, NULL, 0) == -1 &&
              errno == ENOENT,
              "strict UID mode keeps PID 1 sysctlbyname disabled for non-root marker");
        return failures ? 1 : 0;
    }

    char *argv_zsh[] = { TEST_ZSH_BIN, NULL };
    char *clean_env[] = { "PATH=/usr/bin", NULL };
    pid_t pid = 0;
    char sbuf[128] = {0};
    size_t slen = sizeof(sbuf);

    /* 1. RootHide jbroot with NO /var/jb and NO .liter8-hybrid27 -> dormant */
    unlink(TEST_RH_MARKER_PATH);
    unlink(LHOOK_HYBRID27_PID1_MARKER_PATH);
    check(hybrid27_should_inject(TEST_JBROOT_PATH) == 0,
          "roothide hybrid27_should_inject(jbroot) is 0 when marker absent");
    check(hybrid27_should_inject(NULL) == 0,
          "roothide hybrid27_should_inject(NULL) is 0 when marker absent");
    check(spawn_common(mock_real_spawn, &pid, TEST_ZSH_BIN, NULL, NULL, argv_zsh, clean_env) == 0,
          "roothide spawn without hybrid27 marker succeeds");
    const char *ins = find_env_value("DYLD_INSERT_LIBRARIES=");
    check(ins && strcmp(ins, LHOOK_SELF_PATH) == 0,
          "roothide without hybrid27 marker does not inject l8hybrid27.dylib");
    errno = 0;
    slen = sizeof(sbuf);
    check(my_sysctlbyname("hw.jetsam_properties_product_type", sbuf, &slen, NULL, 0) == -1 &&
          errno == ENOENT,
          "roothide sysctlbyname returns ENOENT when both markers absent");

    /* 2. Symlink and writable markers inside RootHide <jbroot> are rejected */
    write_file_mode(TEST_REGULAR_TARGET, "marker\n", 0644);
    if (symlink(TEST_REGULAR_TARGET, TEST_RH_MARKER_PATH) != 0) {
        perror("symlink");
        return 2;
    }
    check(hybrid27_should_inject(TEST_JBROOT_PATH) == 0,
          "roothide symlink .liter8-hybrid27 rejected");
    unlink(TEST_RH_MARKER_PATH);

    write_file_mode(TEST_RH_MARKER_PATH, "1\n", 0664);
    check(hybrid27_should_inject(TEST_JBROOT_PATH) == 0,
          "roothide group-writable 0664 .liter8-hybrid27 rejected");
    write_file_mode(TEST_RH_MARKER_PATH, "1\n", 0646);
    check(hybrid27_should_inject(TEST_JBROOT_PATH) == 0,
          "roothide world-writable 0646 .liter8-hybrid27 rejected");

    /* 3. Foreign /private/var/jb path is rejected when absent / non-jbroot */
    check(hybrid27_should_inject("/private/var/jb") == 0,
          "foreign /private/var/jb rejected in roothide test layout");
    check(hybrid27_should_inject(TEST_VAR_JB_PATH) == 0,
          "absent var/jb path rejected");

    /* 4. Valid 0644 marker inside RootHide <jbroot> (NO var/jb on disk) enables injection + sysctl */
    write_file_mode(TEST_RH_MARKER_PATH, "1\n", 0644);
    check(hybrid27_should_inject(TEST_JBROOT_PATH) == 1,
          "roothide hybrid27_should_inject(jbroot) is 1 with trusted marker");
    check(hybrid27_should_inject(NULL) == 1,
          "roothide hybrid27_should_inject(NULL) discovers <jbroot> dynamically");
    check(spawn_common(mock_real_spawn, &pid, TEST_ZSH_BIN, NULL, NULL, argv_zsh, clean_env) == 0,
          "roothide spawn with hybrid27 marker succeeds");
    ins = find_env_value("DYLD_INSERT_LIBRARIES=");
    check(ins && strcmp(ins, LHOOK_SELF_PATH ":" LHOOK_HYBRID27_PATH) == 0,
          "roothide active session + <jbroot>/.liter8-hybrid27 injects l8hybrid27.dylib");
    const char *got_root = find_env_value("__LHOOK_ROOT=");
    check(got_root && strcmp(got_root, TEST_JBROOT_PATH) == 0,
          "roothide spawn sets __LHOOK_ROOT to .jbroot-<16HEX>");

    slen = sizeof(sbuf);
    memset(sbuf, 0, sizeof(sbuf));
    check(my_sysctlbyname("hw.jetsam_properties_product_type", sbuf, &slen, NULL, 0) == 0 &&
          strcmp(sbuf, "D431") == 0,
          "roothide sysctlbyname synthesizes D431 via <jbroot>/.liter8-hybrid27");

    /* 5. Removing <jbroot>/.liter8-hybrid27 disables injection & sysctl immediately */
    unlink(TEST_RH_MARKER_PATH);
    check(hybrid27_should_inject(TEST_JBROOT_PATH) == 0,
          "removing <jbroot>/.liter8-hybrid27 disables hybrid27_should_inject");
    spawn_common(mock_real_spawn, &pid, TEST_ZSH_BIN, NULL, NULL, argv_zsh, clean_env);
    ins = find_env_value("DYLD_INSERT_LIBRARIES=");
    check(ins && strcmp(ins, LHOOK_SELF_PATH) == 0,
          "removing <jbroot>/.liter8-hybrid27 stops l8hybrid27.dylib injection");
    slen = sizeof(sbuf);
    errno = 0;
    check(my_sysctlbyname("hw.jetsam_properties_product_type", sbuf, &slen, NULL, 0) == -1 &&
          errno == ENOENT,
          "removing <jbroot>/.liter8-hybrid27 restores ENOENT on sysctlbyname");

    return failures ? 1 : 0;
}
'''


def test_hybrid27_roothide_dynamic_marker() -> None:
    with tempfile.TemporaryDirectory(prefix="l8-lhook-hybrid27-rh-") as work:
        work = pathlib.Path(work).resolve()
        apps_dir = work / "apps"
        jbroot = apps_dir / ".jbroot-A1B2C3D4E5F60710"
        var_jb = work / "var/jb"
        (jbroot / "usr/lib").mkdir(parents=True)
        (jbroot / "etc").mkdir(parents=True)
        var_jb.parent.mkdir(parents=True)
        # Deliberately do NOT create var_jb!

        mock_self = work / "usr_lib_lhook"
        mock_self.write_text("")
        mock_icons = work / "usr_lib_systemhook.dylib"
        mock_icons.write_text("")
        mock_hybrid27 = work / "usr_lib_l8hybrid27.dylib"
        mock_hybrid27.write_text("")
        loader = jbroot / "usr/lib/TweakLoader.dylib"
        loader.write_text("")

        zsh_bin = work / "zsh"
        zsh_bin.write_text("#!/bin/sh\n")
        zsh_bin.chmod(0o755)
        boot_uuid = subprocess.check_output(
            ["sysctl", "-n", "kern.bootsessionuuid"], text=True
        ).strip()
        enable_file = jbroot / ".lhook_enabled"
        enable_file.write_text(f"{boot_uuid}\n")
        rh_marker_file = jbroot / ".liter8-hybrid27"
        pid1_marker_file = work / "usr_lib_hybrid27_pid1_marker"
        reg_target = work / "regular_target"

        harness_c = work / "test_hybrid27_rh.c"
        harness_c.write_text(HYBRID27_ROOTHIDE_HARNESS_C)
        harness_bin = work / "test_hybrid27_rh"

        base_flags = [
            "-std=c99", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-I", str(SRC), "-I", str(COMMON),
            f"-DL8_JBROOT_VAR_JB_PATH={c_str(str(var_jb))}",
            f"-DL8_JBROOT_APPS_DIR={c_str(str(apps_dir))}",
            f"-DLHOOK_APPS_PREFIX={c_str(str(apps_dir))}",
            f"-DLHOOK_SELF_PATH={c_str(str(mock_self))}",
            f"-DLHOOK_PAYLOAD_A={c_str(str(mock_icons))}",
            f"-DLHOOK_HYBRID27_PATH={c_str(str(mock_hybrid27))}",
            f"-DLHOOK_HYBRID27_PID1_MARKER_PATH={c_str(str(pid1_marker_file))}",
            f"-DTEST_JBROOT_PATH={c_str(str(jbroot))}",
            f"-DTEST_VAR_JB_PATH={c_str(str(var_jb))}",
            f"-DTEST_RH_MARKER_PATH={c_str(str(rh_marker_file))}",
            f"-DTEST_REGULAR_TARGET={c_str(str(reg_target))}",
            f"-DTEST_ZSH_BIN={c_str(str(zsh_bin))}",
            f"-DTEST_BOOT_UUID={c_str(boot_uuid)}",
        ]
        subprocess.run(
            ["xcrun", "clang", *base_flags, "-DL8_JBROOT_SKIP_UID_CHECK", str(harness_c), "-o", str(harness_bin)],
            check=True,
        )
        res = subprocess.run([str(harness_bin)], capture_output=True, text=True)
        assert res.returncode == 0, res.stdout + res.stderr
        print(res.stdout, end="")

        if os.geteuid() != 0:
            rh_marker_file.write_text("1\n")
            rh_marker_file.chmod(0o644)
            strict_bin = work / "test_hybrid27_rh_strict"
            subprocess.run(
                ["xcrun", "clang", *base_flags, str(harness_c), "-o", str(strict_bin)],
                check=True,
            )
            res_strict = subprocess.run([str(strict_bin), "strict_uid"], capture_output=True, text=True)
            assert res_strict.returncode == 0, res_strict.stdout + res_strict.stderr
            print(res_strict.stdout, end="")
            rh_marker_file.unlink()

        print("PASS: RootHide dynamic <jbroot>/.liter8-hybrid27 gating verified cleanly")


HYBRID27_EARLY_AND_TRACE_HARNESS_C = r'''
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static pid_t g_mock_pid = 1;
static pthread_mutex_t g_con_mutex = PTHREAD_MUTEX_INITIALIZER;
static char g_console_buf[16384];
static size_t g_console_len = 0;
static const int kMockConsoleFd = 987654;

static pid_t test_getpid(void) {
    return g_mock_pid;
}

static int test_open(const char *path, int oflag, ...) {
    if (path && strcmp(path, "/dev/console") == 0) {
        return kMockConsoleFd;
    }
    if (oflag & O_CREAT) {
        va_list ap;
        va_start(ap, oflag);
        mode_t mode = (mode_t)va_arg(ap, int);
        va_end(ap);
        return open(path, oflag, mode);
    }
    return open(path, oflag);
}

static ssize_t test_write(int fd, const void *buf, size_t nbyte) {
    if (fd == kMockConsoleFd) {
        pthread_mutex_lock(&g_con_mutex);
        size_t avail = sizeof(g_console_buf) - 1 - g_console_len;
        size_t copy = nbyte < avail ? nbyte : avail;
        if (copy > 0) {
            memcpy(g_console_buf + g_console_len, buf, copy);
            g_console_len += copy;
            g_console_buf[g_console_len] = '\0';
        }
        pthread_mutex_unlock(&g_con_mutex);
        return (ssize_t)nbyte;
    }
    return write(fd, buf, nbyte);
}

static int test_close(int fd) {
    if (fd == kMockConsoleFd) {
        return 0;
    }
    return close(fd);
}

static int mock_22h390_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                                    void *newp, size_t newlen) {
    if (name && strcmp(name, "kern.bootsessionuuid") == 0) {
        size_t need = strlen(TEST_BOOT_UUID) + 1;
        if (!oldlenp) { errno = EINVAL; return -1; }
        if (oldp && *oldlenp >= need) memcpy(oldp, TEST_BOOT_UUID, need);
        *oldlenp = need;
        return 0;
    }
    (void)newp; (void)newlen;
    errno = ENOENT;
    return -1;
}

#define getpid test_getpid
#define open test_open
#define write test_write
#define close test_close
#define LHOOK_NO_CONSTRUCTOR 1
#define LHOOK_TEST_SYSCTLBYNAME mock_22h390_sysctlbyname
#include "lhook.c"
#undef getpid
#undef open
#undef write
#undef close

static int failures = 0;
static void check(int cond, const char *what) {
    printf("%-68s %s\n", what, cond ? "ok" : "FAIL");
    if (!cond) failures++;
}

static void reset_console(void) {
    pthread_mutex_lock(&g_con_mutex);
    g_console_len = 0;
    g_console_buf[0] = '\0';
    pthread_mutex_unlock(&g_con_mutex);
}

static size_t count_substr(const char *hay, const char *needle) {
    size_t n = 0;
    size_t nlen = strlen(needle);
    if (nlen == 0) return 0;
    for (const char *p = hay; (p = strstr(p, needle)) != NULL; p += nlen) {
        n++;
    }
    return n;
}

static char g_captured_env[64][4096];
static int g_captured_env_count = 0;
static pthread_mutex_t g_spawn_mutex = PTHREAD_MUTEX_INITIALIZER;

static int mock_real_spawn(pid_t *pid, const char *path,
                           const posix_spawn_file_actions_t *actions,
                           const posix_spawnattr_t *attr,
                           char *const argv[], char *const envp[]) {
    (void)path; (void)actions; (void)attr; (void)argv;
    pthread_mutex_lock(&g_spawn_mutex);
    g_captured_env_count = 0;
    for (int i = 0; envp && envp[i] && i < 64; i++) {
        snprintf(g_captured_env[i], sizeof(g_captured_env[i]), "%s", envp[i]);
        g_captured_env_count++;
    }
    pthread_mutex_unlock(&g_spawn_mutex);
    if (pid) *pid = 7777;
    return 0;
}

static const char *find_env_value(const char *key_eq) {
    size_t len = strlen(key_eq);
    for (int i = 0; i < g_captured_env_count; i++) {
        if (strncmp(g_captured_env[i], key_eq, len) == 0) {
            return g_captured_env[i] + len;
        }
    }
    return NULL;
}

static void write_file_mode(const char *path, const char *body, mode_t mode) {
    unlink(path);
    FILE *f = fopen(path, "w");
    if (!f) { perror(path); exit(2); }
    if (body) fputs(body, f);
    fclose(f);
    if (chmod(path, mode) != 0) { perror("chmod"); exit(2); }
}

static void *concurrent_spawn_worker(void *arg) {
    (void)arg;
    char *argv_bb[] = { "/usr/libexec/backboardd", NULL };
    char *clean_env[] = { "PATH=/usr/bin", NULL };
    pid_t pid = 0;
    for (int i = 0; i < 8; i++) {
        (void)spawn_common(mock_real_spawn, &pid, "/usr/libexec/backboardd", NULL, NULL, argv_bb, clean_env);
    }
    return NULL;
}

int main(int argc, char **argv) {
    char *argv_bb[] = { "/usr/libexec/backboardd", NULL };
    char *clean_env[] = { "PATH=/usr/bin", NULL };
    pid_t pid = 0;

    if (argc == 2 && strcmp(argv[1], "strict_uid") == 0) {
        g_mock_pid = 1;
        reset_console();
        spawn_common(mock_real_spawn, &pid, "/usr/libexec/backboardd", NULL, NULL, argv_bb, clean_env);
        check(find_env_value("DYLD_INSERT_LIBRARIES=") == NULL,
              "strict UID rejects non-root .liter8-hybrid27-pid1 for backboardd");
        check(g_console_len == 0,
              "strict UID rejects non-root .liter8-hybrid27-trace console output");
        return failures ? 1 : 0;
    }

    /* 1. Data unmounted (jbroot absent) + both markers absent -> 100% stock pass-through */
    unlink(LHOOK_HYBRID27_PID1_MARKER_PATH);
    unlink(LHOOK_HYBRID27_TRACE_MARKER_PATH);
    write_file_mode(LHOOK_HYBRID27_PATH, "", 0755);
    g_mock_pid = 1;
    reset_console();
    check(spawn_common(mock_real_spawn, &pid, "/usr/libexec/backboardd", NULL, NULL, argv_bb, clean_env) == 0,
          "stock early-boot backboardd spawn succeeds");
    check(find_env_value("DYLD_INSERT_LIBRARIES=") == NULL,
          "stock early-boot backboardd has zero DYLD_INSERT_LIBRARIES");
    check(g_console_len == 0,
          "stock early-boot writes zero /dev/console output");

    /* 2. Early-boot .liter8-hybrid27-pid1 armed WITHOUT Data/jbroot or .lhook_enabled */
    write_file_mode(LHOOK_HYBRID27_PID1_MARKER_PATH, "1\n", 0644);
    check(spawn_common(mock_real_spawn, &pid, "/usr/libexec/backboardd", NULL, NULL, argv_bb, clean_env) == 0,
          "early-boot backboardd spawn with pid1 marker succeeds");
    const char *ins = find_env_value("DYLD_INSERT_LIBRARIES=");
    check(ins && strcmp(ins, LHOOK_HYBRID27_PATH) == 0,
          "early-boot backboardd injects ONLY l8hybrid27.dylib without .lhook_enabled");
    check(find_env_value("__LHOOK_ROOT=") == NULL &&
          find_env_value("LITER8_BOOT_SESSION=") == NULL &&
          find_env_value("LITER8_SANDBOX_READ_TOKEN=") == NULL,
          "early-boot backboardd does not leak __LHOOK_ROOT/session/tokens");

    /* Dirty inherited env on early-boot backboardd strips lhook/systemhook, keeps third.dylib */
    char *dirty_env[] = {
        "PATH=/usr/bin",
        "DYLD_INSERT_LIBRARIES=" LHOOK_SELF_PATH ":" LHOOK_PAYLOAD_A ":/usr/lib/third.dylib",
        "__LHOOK_ROOT=" TEST_JBROOT_PATH,
        "LITER8_BOOT_SESSION=" TEST_BOOT_UUID,
        "LITER8_SANDBOX_READ_TOKEN=dirty-tok",
        NULL,
    };
    spawn_common(mock_real_spawn, &pid, "/usr/libexec/backboardd", NULL, NULL, argv_bb, dirty_env);
    ins = find_env_value("DYLD_INSERT_LIBRARIES=");
    check(ins && strcmp(ins, LHOOK_HYBRID27_PATH ":/usr/lib/third.dylib") == 0,
          "early-boot backboardd with dirty env strips lhook/systemhook and injects l8hybrid27.dylib");
    check(find_env_value("__LHOOK_ROOT=") == NULL &&
          find_env_value("LITER8_BOOT_SESSION=") == NULL &&
          find_env_value("LITER8_SANDBOX_READ_TOKEN=") == NULL,
          "early-boot backboardd strips stale __LHOOK_ROOT/session/tokens");

    /* 3. kHardDeny processes + setuid binaries MUST stay uninjected even when pid1 marker armed */
    const char *hard_targets[] = {
        "launchd", "/sbin/launchd", "/usr/libexec/amfid", "/usr/libexec/trustd",
        "/usr/libexec/securityd", "/usr/libexec/configd", "/usr/libexec/notifyd",
        "/usr/libexec/logd", "/usr/libexec/opendirectoryd", "/usr/libexec/keybagd",
        "/usr/libexec/watchdogd", "/usr/libexec/usermanagerd",
        "/System/Library/Frameworks/GSS.framework/Helpers/GSSCred",
        "/usr/libexec/lskdd", "/usr/libexec/fairplaydeviceidentityd",
        "/usr/libexec/adid", "/usr/sbin/absd",
        "/System/Library/Frameworks/AudioToolbox.framework/XPCServices/AudioConverterService.xpc/AudioConverterService",
        "/usr/bin/dropbear", "/usr/sbin/sshd",
        "sudo", TEST_SUID_BIN,
    };
    for (size_t i = 0; i < sizeof(hard_targets) / sizeof(hard_targets[0]); i++) {
        char *t_argv[] = { (char *)hard_targets[i], NULL };
        spawn_common(mock_real_spawn, &pid, hard_targets[i], NULL, NULL, t_argv, clean_env);
        check(find_env_value("DYLD_INSERT_LIBRARIES=") == NULL,
              "kHardDeny/setuid target stays uninjected in early boot");
        spawn_common(mock_real_spawn, &pid, hard_targets[i], NULL, NULL, t_argv, dirty_env);
        ins = find_env_value("DYLD_INSERT_LIBRARIES=");
        check(ins && strcmp(ins, "/usr/lib/third.dylib") == 0,
              "kHardDeny/setuid target strips inherited hybrid27/lhook");
    }

    /* 4. Normal hybrid boot WITHOUT .liter8-hybrid27-trace produces ZERO /dev/console output */
    char sbuf[128] = {0};
    size_t slen = sizeof(sbuf);
    check(my_sysctlbyname("hw.jetsam_properties_product_type", sbuf, &slen, NULL, 0) == 0 &&
          strcmp(sbuf, "D431") == 0,
          "pid1 sysctlbyname works without trace marker");
    const char *mpath = "/System/Library/LaunchDaemons/com.apple.jetsamproperties.D431.plist";
    check(my_sysctlbyname("hw.mempath", NULL, NULL, (void *)mpath, strlen(mpath) + 1) == 0,
          "pid1 hw.mempath write works without trace marker");
    hybrid27_pid1_console("[lhook-h27] should-not-appear\n", NULL);
    check(g_console_len == 0,
          "normal hybrid boot without .liter8-hybrid27-trace emits zero /dev/console bytes");

    /* 5. Untrusted .liter8-hybrid27-trace markers (symlink, 0664, 0646) stay silent */
    write_file_mode(TEST_REGULAR_TARGET, "1\n", 0644);
    if (symlink(TEST_REGULAR_TARGET, LHOOK_HYBRID27_TRACE_MARKER_PATH) != 0) return 2;
    hybrid27_pid1_console("[lhook-h27] symlink-trace\n", NULL);
    check(g_console_len == 0, "symlink .liter8-hybrid27-trace suppressed");
    unlink(LHOOK_HYBRID27_TRACE_MARKER_PATH);

    write_file_mode(LHOOK_HYBRID27_TRACE_MARKER_PATH, "1\n", 0664);
    hybrid27_pid1_console("[lhook-h27] gwritable-trace\n", NULL);
    check(g_console_len == 0, "0664 .liter8-hybrid27-trace suppressed");

    write_file_mode(LHOOK_HYBRID27_TRACE_MARKER_PATH, "1\n", 0646);
    hybrid27_pid1_console("[lhook-h27] owritable-trace\n", NULL);
    check(g_console_len == 0, "0646 .liter8-hybrid27-trace suppressed");

    /* 6. Trusted 0644 .liter8-hybrid27-trace enables gated logging + post-validation sysctl log + atomic cap 8 */
    write_file_mode(LHOOK_HYBRID27_TRACE_MARKER_PATH, "1\n", 0644);
    reset_console();

    /* Invalid sysctl args must NOT emit [lhook-h27] sysctl logs */
    errno = 0;
    check(my_sysctlbyname("hw.jetsam_properties_product_type", sbuf, NULL, NULL, 0) == -1 && errno == EINVAL,
          "invalid product_type oldlenp=NULL fails EINVAL");
    errno = 0;
    check(my_sysctlbyname("hw.mempath", NULL, NULL, (void *)mpath, 0) == -1 && errno == EINVAL,
          "invalid mempath newlen=0 fails EINVAL");
    char huge[1025];
    memset(huge, 'a', sizeof(huge));
    errno = 0;
    check(my_sysctlbyname("hw.mempath", NULL, NULL, huge, sizeof(huge)) == -1 && errno == EOVERFLOW,
          "oversized mempath fails EOVERFLOW");
    check(g_console_len == 0,
          "failed sysctl validation emits zero [lhook-h27] console logs");

    slen = sizeof(sbuf);
    check(my_sysctlbyname("hw.jetsam_properties_product_type", sbuf, &slen, NULL, 0) == 0,
          "valid product_type succeeds with trace marker");
    check(my_sysctlbyname("hw.mempath", NULL, NULL, (void *)mpath, strlen(mpath) + 1) == 0,
          "valid mempath write succeeds with trace marker");
    check(strstr(g_console_buf, "[lhook-h27] sysctl hw.jetsam_properties_product_type -> D431\n") != NULL &&
          strstr(g_console_buf, "[lhook-h27] sysctl hw.mempath\n") != NULL,
          "trace marker logs validated sysctl overrides");

    /* Multi-threaded spawn logging is atomically capped at 8 lines */
    reset_console();
    pthread_t th[4];
    for (int i = 0; i < 4; i++) {
        if (pthread_create(&th[i], NULL, concurrent_spawn_worker, NULL) != 0) return 2;
    }
    for (int i = 0; i < 4; i++) {
        pthread_join(th[i], NULL);
    }
    size_t logged = count_substr(g_console_buf, "[lhook-h27] spawn ");
    check(logged == 8, "concurrent PID 1 spawns atomically cap [lhook-h27] spawn logs at 8");

    /* 7. Untrusted/missing l8hybrid27.dylib or pid1 marker disables early-boot injection */
    unlink(LHOOK_HYBRID27_PATH);
    spawn_common(mock_real_spawn, &pid, "/usr/libexec/backboardd", NULL, NULL, argv_bb, clean_env);
    check(find_env_value("DYLD_INSERT_LIBRARIES=") == NULL,
          "missing l8hybrid27.dylib prevents early-boot injection");

    write_file_mode(LHOOK_HYBRID27_PATH, "", 0777);
    spawn_common(mock_real_spawn, &pid, "/usr/libexec/backboardd", NULL, NULL, argv_bb, clean_env);
    check(find_env_value("DYLD_INSERT_LIBRARIES=") == NULL,
          "world-writable l8hybrid27.dylib rejected");

    write_file_mode(LHOOK_HYBRID27_PATH, "", 0755);
    unlink(LHOOK_HYBRID27_PID1_MARKER_PATH);
    if (symlink(TEST_REGULAR_TARGET, LHOOK_HYBRID27_PID1_MARKER_PATH) != 0) return 2;
    spawn_common(mock_real_spawn, &pid, "/usr/libexec/backboardd", NULL, NULL, argv_bb, clean_env);
    check(find_env_value("DYLD_INSERT_LIBRARIES=") == NULL,
          "symlink .liter8-hybrid27-pid1 rejected");
    unlink(LHOOK_HYBRID27_PID1_MARKER_PATH);

    /* 8. With Data mounted + .lhook_enabled active + pid1 marker armed, backboardd gets kSelf:kHybrid27 (kIcons scoped to iconservicesagent) */
    if (mkdir(TEST_JBROOT_PATH, 0755) != 0) return 2;
    char jb_usr_lib[512];
    snprintf(jb_usr_lib, sizeof(jb_usr_lib), "%s/usr", TEST_JBROOT_PATH);
    if (mkdir(jb_usr_lib, 0755) != 0) return 2;
    snprintf(jb_usr_lib, sizeof(jb_usr_lib), "%s/usr/lib", TEST_JBROOT_PATH);
    if (mkdir(jb_usr_lib, 0755) != 0) return 2;
    write_file_mode(TEST_ENABLE_PATH, TEST_BOOT_UUID "\n", 0644);
    write_file_mode(LHOOK_HYBRID27_PID1_MARKER_PATH, "1\n", 0644);

    /* Reset cached g_jbroot_cached as if launchd discovered Data mounting */
    pthread_mutex_lock(&g_jbroot_mutex);
    g_jbroot_cached = 0;
    pthread_mutex_unlock(&g_jbroot_mutex);

    spawn_common(mock_real_spawn, &pid, "/usr/libexec/backboardd", NULL, NULL, argv_bb, clean_env);
    ins = find_env_value("DYLD_INSERT_LIBRARIES=");
    check(ins && strcmp(ins, LHOOK_SELF_PATH ":" LHOOK_HYBRID27_PATH) == 0,
          "active session + pid1 marker injects kSelf:l8hybrid27.dylib on backboardd");

    return failures ? 1 : 0;
}
'''


def test_hybrid27_early_boot_and_trace_gating() -> None:
    with tempfile.TemporaryDirectory(prefix="l8-lhook-h27-early-") as work:
        work = pathlib.Path(work).resolve()
        var_jb = work / "var/jb"
        apps_dir = work / "apps"
        (var_jb.parent).mkdir(parents=True)
        apps_dir.mkdir(parents=True)

        mock_self = work / "usr_lib_lhook"
        mock_self.write_text("")
        mock_icons = work / "usr_lib_systemhook.dylib"
        mock_icons.write_text("")
        mock_hybrid27 = work / "usr_lib_l8hybrid27.dylib"
        mock_hybrid27.write_text("")
        mock_hybrid27.chmod(0o755)
        suid_bin = work / "custom_suid"
        suid_bin.write_bytes(b"\xfe\xed\xfa\xcf")
        suid_bin.chmod(0o4755)

        pid1_marker = work / "usr_lib_hybrid27_pid1_marker"
        trace_marker = work / "usr_lib_hybrid27_trace_marker"
        reg_target = work / "regular_target"
        enable_file = var_jb / ".lhook_enabled"
        boot_uuid = subprocess.check_output(
            ["sysctl", "-n", "kern.bootsessionuuid"], text=True
        ).strip()

        harness_c = work / "test_early_trace.c"
        harness_c.write_text(HYBRID27_EARLY_AND_TRACE_HARNESS_C)
        harness_bin = work / "test_early_trace"

        base_flags = [
            "-std=c99", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-I", str(SRC), "-I", str(COMMON),
            f"-DL8_JBROOT_VAR_JB_PATH={c_str(str(var_jb))}",
            f"-DL8_JBROOT_APPS_DIR={c_str(str(apps_dir))}",
            f"-DLHOOK_APPS_PREFIX={c_str(str(apps_dir))}",
            f"-DLHOOK_SELF_PATH={c_str(str(mock_self))}",
            f"-DLHOOK_PAYLOAD_A={c_str(str(mock_icons))}",
            f"-DLHOOK_HYBRID27_PATH={c_str(str(mock_hybrid27))}",
            f"-DLHOOK_HYBRID27_PID1_MARKER_PATH={c_str(str(pid1_marker))}",
            f"-DLHOOK_HYBRID27_TRACE_MARKER_PATH={c_str(str(trace_marker))}",
            f"-DTEST_JBROOT_PATH={c_str(str(var_jb))}",
            f"-DTEST_ENABLE_PATH={c_str(str(enable_file))}",
            f"-DTEST_REGULAR_TARGET={c_str(str(reg_target))}",
            f"-DTEST_SUID_BIN={c_str(str(suid_bin))}",
            f"-DTEST_BOOT_UUID={c_str(boot_uuid)}",
        ]
        subprocess.run(
            ["xcrun", "clang", *base_flags, "-DL8_JBROOT_SKIP_UID_CHECK", str(harness_c), "-o", str(harness_bin)],
            check=True,
        )
        res = subprocess.run([str(harness_bin)], capture_output=True, text=True)
        assert res.returncode == 0, res.stdout + res.stderr
        print(res.stdout, end="")

        if os.geteuid() != 0:
            if enable_file.exists():
                enable_file.unlink()
            pid1_marker.write_text("1\n")
            pid1_marker.chmod(0o644)
            trace_marker.write_text("1\n")
            trace_marker.chmod(0o644)
            strict_bin = work / "test_early_trace_strict"
            subprocess.run(
                ["xcrun", "clang", *base_flags, str(harness_c), "-o", str(strict_bin)],
                check=True,
            )
            res_strict = subprocess.run([str(strict_bin), "strict_uid"], capture_output=True, text=True)
            assert res_strict.returncode == 0, res_strict.stdout + res_strict.stderr
            print(res_strict.stdout, end="")

        print("PASS: early-boot backboardd l8hybrid27 injection and .liter8-hybrid27-trace gating verified")


FCHOWNAT_DISABLE_TWEAKS_TRACE_HARNESS_C = r'''
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static pid_t g_mock_pid = 1;
static int g_fchownat_calls = 0;
static int g_fchownat_flags[8];
static int g_fchownat_rc[8];
static int g_fchownat_err[8];

static pid_t test_getpid(void) {
    return g_mock_pid;
}

static int mock_fchownat(int dirfd, const char *path, uid_t owner, gid_t group, int flag) {
    (void)dirfd; (void)path; (void)owner; (void)group;
    int idx = g_fchownat_calls;
    if (idx < 8) {
        g_fchownat_flags[idx] = flag;
        g_fchownat_calls++;
        if (g_fchownat_rc[idx] != 0) {
            errno = g_fchownat_err[idx];
        }
        return g_fchownat_rc[idx];
    }
    errno = EIO;
    return -1;
}

static int mock_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                             void *newp, size_t newlen) {
    if (name && strcmp(name, "kern.bootsessionuuid") == 0) {
        size_t need = strlen(TEST_BOOT_UUID) + 1;
        if (!oldlenp) { errno = EINVAL; return -1; }
        if (oldp && *oldlenp >= need) memcpy(oldp, TEST_BOOT_UUID, need);
        *oldlenp = need;
        return 0;
    }
    (void)newp; (void)newlen;
    errno = ENOENT;
    return -1;
}

#define getpid test_getpid
#define LHOOK_NO_CONSTRUCTOR 1
#define LHOOK_TEST_FCHOWNAT mock_fchownat
#define LHOOK_TEST_SYSCTLBYNAME mock_sysctlbyname
#include "lhook.c"
#undef getpid

static int failures = 0;
static void check(int cond, const char *what) {
    printf("%-68s %s\n", what, cond ? "ok" : "FAIL");
    if (!cond) failures++;
}

static char g_captured_env[64][4096];
static int g_captured_env_count = 0;

static int mock_real_spawn(pid_t *pid, const char *path,
                           const posix_spawn_file_actions_t *actions,
                           const posix_spawnattr_t *attr,
                           char *const argv[], char *const envp[]) {
    (void)path; (void)actions; (void)attr; (void)argv;
    g_captured_env_count = 0;
    for (int i = 0; envp && envp[i] && i < 64; i++) {
        snprintf(g_captured_env[i], sizeof(g_captured_env[i]), "%s", envp[i]);
        g_captured_env_count++;
    }
    if (pid) *pid = 8888;
    return 0;
}

static const char *find_env_value(const char *key_eq) {
    size_t len = strlen(key_eq);
    for (int i = 0; i < g_captured_env_count; i++) {
        if (strncmp(g_captured_env[i], key_eq, len) == 0) {
            return g_captured_env[i] + len;
        }
    }
    return NULL;
}

static void write_file_mode(const char *path, const char *body, mode_t mode) {
    unlink(path);
    FILE *f = fopen(path, "w");
    if (!f) { perror(path); exit(2); }
    if (body) fputs(body, f);
    fclose(f);
    if (chmod(path, mode) != 0) { perror("chmod"); exit(2); }
}

static void reset_fchownat_mock(int rc0, int err0, int rc1, int err1) {
    g_fchownat_calls = 0;
    memset(g_fchownat_flags, -1, sizeof(g_fchownat_flags));
    g_fchownat_rc[0] = rc0; g_fchownat_err[0] = err0;
    g_fchownat_rc[1] = rc1; g_fchownat_err[1] = err1;
}

int main(void) {
    pid_t pid = 0;
    char *app_argv[] = { "/Applications/IrisinChild.app/IrisinChild", NULL };

    /* 1. DISABLE_TWEAKS=1 suppresses all injection on non-boot-critical apps while keeping l8hybrid27.dylib on boot-critical daemons */
    write_file_mode(LHOOK_HYBRID27_PATH, "", 0755);
    write_file_mode(LHOOK_HYBRID27_PID1_MARKER_PATH, "1\n", 0644);
    write_file_mode(TEST_ENABLE_PATH, TEST_BOOT_UUID "\n", 0644);
    g_mock_pid = 1;

    char *disable_env[] = { "PATH=/usr/bin", "DISABLE_TWEAKS=1", NULL };
    check(spawn_common(mock_real_spawn, &pid, "/Applications/IrisinChild.app/IrisinChild",
                       NULL, NULL, app_argv, disable_env) == 0,
          "spawn with DISABLE_TWEAKS=1 succeeds");
    const char *ins = find_env_value("DYLD_INSERT_LIBRARIES=");
    check(ins == NULL,
          "DISABLE_TWEAKS=1 omits kSelf/systemhook/l8hybrid27 on non-boot-critical app");
    check(find_env_value("__LHOOK_ROOT=") == NULL,
          "DISABLE_TWEAKS=1 skips __LHOOK_ROOT tweak env");
    const char *dt_val = find_env_value("DISABLE_TWEAKS=");
    check(dt_val && strcmp(dt_val, "1") == 0,
          "DISABLE_TWEAKS=1 preserved in child env");

    char *bb_argv[] = { "/usr/libexec/backboardd", NULL };
    check(spawn_common(mock_real_spawn, &pid, "/usr/libexec/backboardd",
                       NULL, NULL, bb_argv, disable_env) == 0,
          "boot-critical backboardd spawn with DISABLE_TWEAKS=1 succeeds");
    ins = find_env_value("DYLD_INSERT_LIBRARIES=");
    check(ins && strcmp(ins, LHOOK_HYBRID27_PATH) == 0,
          "DISABLE_TWEAKS=1 preserves l8hybrid27.dylib on boot-critical backboardd");

    /* Without hybrid27 pid1 marker, DISABLE_TWEAKS=1 leaves DYLD_INSERT_LIBRARIES completely unset */
    unlink(LHOOK_HYBRID27_PID1_MARKER_PATH);
    check(spawn_common(mock_real_spawn, &pid, "/Applications/IrisinChild.app/IrisinChild",
                       NULL, NULL, app_argv, disable_env) == 0,
          "spawn with DISABLE_TWEAKS=1 (no h27 marker) succeeds");
    check(find_env_value("DYLD_INSERT_LIBRARIES=") == NULL,
          "DISABLE_TWEAKS=1 without h27 marker leaves DYLD_INSERT_LIBRARIES unset");

    /* DISABLE_TWEAKS=0 behaves normally (kIcons omitted for non-iconservicesagent) */
    write_file_mode(LHOOK_HYBRID27_PID1_MARKER_PATH, "1\n", 0644);
    char *zero_env[] = { "PATH=/usr/bin", "DISABLE_TWEAKS=0", NULL };
    check(spawn_common(mock_real_spawn, &pid, "/Applications/IrisinChild.app/IrisinChild",
                       NULL, NULL, app_argv, zero_env) == 0,
          "spawn with DISABLE_TWEAKS=0 succeeds");
    ins = find_env_value("DYLD_INSERT_LIBRARIES=");
    check(ins && strcmp(ins, LHOOK_SELF_PATH ":" LHOOK_HYBRID27_PATH) == 0,
          "DISABLE_TWEAKS=0 injects kSelf:l8hybrid27.dylib (no kIcons)");

    /* 2. my_fchownat PID 1 socket EINVAL fallback & fail-closed boundaries */
    /* 2a. Stock success passes through in 1 call */
    reset_fchownat_mock(0, 0, 0, 0);
    errno = 0;
    check(my_fchownat(AT_FDCWD, "/var/run/mDNSResponder", 0, 0, 0x800) == 0 &&
          g_fchownat_calls == 1,
          "fchownat stock success executes single call");

    /* 2b. Non-PID-1 never retries even on EINVAL + 0x800 */
    g_mock_pid = 2;
    reset_fchownat_mock(-1, EINVAL, 0, 0);
    errno = 0;
    check(my_fchownat(AT_FDCWD, "/var/run/lockdownd", 0, 0, 0x800) == -1 &&
          errno == EINVAL && g_fchownat_calls == 1,
          "non-PID-1 does not retry fchownat EINVAL");

    /* 2c. PID 1 with missing / symlink / world-writable marker never retries */
    g_mock_pid = 1;
    unlink(LHOOK_HYBRID27_PID1_MARKER_PATH);
    reset_fchownat_mock(-1, EINVAL, 0, 0);
    errno = 0;
    check(my_fchownat(AT_FDCWD, "/var/run/lockdownd", 0, 0, 0x800) == -1 &&
          errno == EINVAL && g_fchownat_calls == 1,
          "PID 1 without marker does not retry fchownat");

    if (symlink(TEST_REGULAR_TARGET, LHOOK_HYBRID27_PID1_MARKER_PATH) != 0) return 2;
    reset_fchownat_mock(-1, EINVAL, 0, 0);
    check(my_fchownat(AT_FDCWD, "/var/run/lockdownd", 0, 0, 0x800) == -1 &&
          errno == EINVAL && g_fchownat_calls == 1,
          "PID 1 with symlink marker does not retry fchownat");
    unlink(LHOOK_HYBRID27_PID1_MARKER_PATH);

    write_file_mode(LHOOK_HYBRID27_PID1_MARKER_PATH, "1\n", 0666);
    reset_fchownat_mock(-1, EINVAL, 0, 0);
    check(my_fchownat(AT_FDCWD, "/var/run/lockdownd", 0, 0, 0x800) == -1 &&
          errno == EINVAL && g_fchownat_calls == 1,
          "PID 1 with world-writable marker does not retry fchownat");

    /* 2d. Trusted PID 1 marker + non-EINVAL (EPERM) never retries */
    write_file_mode(LHOOK_HYBRID27_PID1_MARKER_PATH, "1\n", 0644);
    reset_fchownat_mock(-1, EPERM, 0, 0);
    errno = 0;
    check(my_fchownat(AT_FDCWD, "/var/run/racoon", 0, 0, 0x800) == -1 &&
          errno == EPERM && g_fchownat_calls == 1,
          "PID 1 non-EINVAL error passes through without retry");

    /* 2e. Trusted PID 1 marker + EINVAL with only allowed flag bits (0 or AT_SYMLINK_NOFOLLOW) never retries */
    reset_fchownat_mock(-1, EINVAL, 0, 0);
    check(my_fchownat(AT_FDCWD, "/var/run/mDNSResponder", 0, 0, AT_SYMLINK_NOFOLLOW) == -1 &&
          errno == EINVAL && g_fchownat_calls == 1,
          "PID 1 EINVAL without extra flag bits does not retry");

    /* 2f. Trusted PID 1 marker + EINVAL + 0x800 retries once with 0 and succeeds */
    reset_fchownat_mock(-1, EINVAL, 0, 0);
    check(my_fchownat(AT_FDCWD, "/var/run/mDNSResponder", 0, 0, 0x800) == 0 &&
          g_fchownat_calls == 2 && g_fchownat_flags[0] == 0x800 && g_fchownat_flags[1] == 0,
          "PID 1 EINVAL + 0x800 retries with flag=0 and succeeds");

    /* 2g. Preserves AT_SYMLINK_NOFOLLOW while clearing 0x800 */
    reset_fchownat_mock(-1, EINVAL, 0, 0);
    check(my_fchownat(AT_FDCWD, "/var/run/lockdownd", 0, 0, 0x800 | AT_SYMLINK_NOFOLLOW) == 0 &&
          g_fchownat_calls == 2 &&
          g_fchownat_flags[0] == (0x800 | AT_SYMLINK_NOFOLLOW) &&
          g_fchownat_flags[1] == AT_SYMLINK_NOFOLLOW,
          "PID 1 EINVAL + (0x800|AT_SYMLINK_NOFOLLOW) preserves AT_SYMLINK_NOFOLLOW");

    /* 2h. Retry failure preserves retry errno */
    reset_fchownat_mock(-1, EINVAL, -1, EPERM);
    errno = 0;
    check(my_fchownat(AT_FDCWD, "/var/run/racoon", 0, 0, 0x800) == -1 &&
          errno == EPERM && g_fchownat_calls == 2,
          "PID 1 fchownat retry failure preserves retry errno");

    /* 3. O_NOFOLLOW protects LHOOK_HYBRID27_TRACE_LOG_PATH against symlink hijacking */
    write_file_mode(LHOOK_HYBRID27_TRACE_MARKER_PATH, "1\n", 0644);
    write_file_mode(TEST_REGULAR_TARGET, "DO_NOT_OVERWRITE", 0644);
    unlink(LHOOK_HYBRID27_TRACE_LOG_PATH);
    if (symlink(TEST_REGULAR_TARGET, LHOOK_HYBRID27_TRACE_LOG_PATH) != 0) return 2;
    hybrid27_pid1_trace_file("[lhook-h27] injected\n", 22);
    FILE *sec = fopen(TEST_REGULAR_TARGET, "r");
    char sec_buf[64] = {0};
    if (sec) {
        size_t nr = fread(sec_buf, 1, sizeof(sec_buf) - 1, sec);
        sec_buf[nr] = '\0';
        fclose(sec);
    }
    check(strcmp(sec_buf, "DO_NOT_OVERWRITE") == 0,
          "hybrid27_pid1_trace_file refuses symlink target via O_NOFOLLOW");
    unlink(LHOOK_HYBRID27_TRACE_LOG_PATH);

    hybrid27_pid1_trace_file("[lhook-h27] regular-ok\n", 24);
    FILE *lf = fopen(LHOOK_HYBRID27_TRACE_LOG_PATH, "r");
    char log_buf[256] = {0};
    if (lf) {
        size_t nr = fread(log_buf, 1, sizeof(log_buf) - 1, lf);
        log_buf[nr] = '\0';
        fclose(lf);
    }
    check(strcmp(log_buf, "[lhook-h27] regular-ok\n") == 0,
          "hybrid27_pid1_trace_file writes regular log file cleanly");

    /* 4. Async-signal-safe crash handler runs in forked child & writes dump via raw write + _exit */
    unlink(LHOOK_HYBRID27_TRACE_LOG_PATH);
    fflush(stdout);
    pid_t child = fork();
    if (child < 0) return 2;
    if (child == 0) {
        g_mock_pid = 1;
        hybrid27_pid1_install_crash_handler();
        kill(getpid(), SIGABRT);
        _exit(99);
    }
    int status = 0;
    while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    check(WIFEXITED(status) && WEXITSTATUS(status) == 128 + SIGABRT,
          "async-signal-safe crash handler exits via _exit(128 + SIGABRT)");
    FILE *cf = fopen(LHOOK_HYBRID27_TRACE_LOG_PATH, "r");
    char crash_buf[1024] = {0};
    if (cf) {
        size_t nr = fread(crash_buf, 1, sizeof(crash_buf) - 1, cf);
        crash_buf[nr] = '\0';
        fclose(cf);
    }
    check(strstr(crash_buf, "[lhook-h27] SIGNAL sig=6") != NULL &&
          strstr(crash_buf, "pc=0x") != NULL &&
          strstr(crash_buf, "lr=0x") != NULL,
          "crash handler emits register/signal dump to trace file");

    return failures ? 1 : 0;
}
'''


def test_fchownat_disable_tweaks_and_trace_safety() -> None:
    lhook_src = (SRC / "lhook.c").read_text(encoding="utf-8")
    handler_start = lhook_src.index("static void hybrid27_pid1_crash_handler(")
    handler_end = lhook_src.index("static void hybrid27_pid1_install_crash_handler(", handler_start)
    handler_body = lhook_src[handler_start:handler_end]
    for unsafe_fn in ("snprintf(", "dladdr(", "_dyld_get_image_vmaddr_slide(", "raise("):
        assert unsafe_fn not in handler_body, f"non-async-signal-safe {unsafe_fn} in crash handler"
    assert "_exit(" in handler_body, "crash handler must terminate via _exit()"
    trace_start = lhook_src.index("static void hybrid27_pid1_trace_file(")
    trace_end = lhook_src.index("static void hybrid27_pid1_console(", trace_start)
    trace_body = lhook_src[trace_start:trace_end]
    assert "O_NOFOLLOW" in trace_body and "F_FULLFSYNC" not in trace_body, trace_body

    with tempfile.TemporaryDirectory(prefix="l8-lhook-p0p1-") as work:
        work = pathlib.Path(work).resolve()
        var_jb = work / "var/jb"
        apps_dir = work / "apps"
        (var_jb / "usr/lib").mkdir(parents=True)
        apps_dir.mkdir(parents=True)
        (var_jb / "usr/lib/TweakLoader.dylib").write_bytes(b"")

        mock_self = work / "usr_lib_lhook"
        mock_self.write_text("")
        mock_icons = work / "usr_lib_systemhook.dylib"
        mock_icons.write_text("")
        mock_hybrid27 = work / "usr_lib_l8hybrid27.dylib"
        mock_hybrid27.write_text("")
        mock_hybrid27.chmod(0o755)
        pid1_marker = work / "usr_lib_hybrid27_pid1_marker"
        trace_marker = work / "usr_lib_hybrid27_trace_marker"
        trace_log = work / "h27-spawn.log"
        reg_target = work / "regular_target"
        enable_file = var_jb / ".lhook_enabled"
        boot_uuid = subprocess.check_output(
            ["sysctl", "-n", "kern.bootsessionuuid"], text=True
        ).strip()

        harness_c = work / "test_p0p1.c"
        harness_c.write_text(FCHOWNAT_DISABLE_TWEAKS_TRACE_HARNESS_C)
        harness_bin = work / "test_p0p1"
        flags = [
            "-std=c99", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-DL8_JBROOT_SKIP_UID_CHECK",
            "-DLHOOK_TEST_CRASH_HANDLER",
            "-I", str(SRC), "-I", str(COMMON),
            f"-DL8_JBROOT_VAR_JB_PATH={c_str(str(var_jb))}",
            f"-DL8_JBROOT_APPS_DIR={c_str(str(apps_dir))}",
            f"-DLHOOK_APPS_PREFIX={c_str(str(apps_dir))}",
            f"-DLHOOK_SELF_PATH={c_str(str(mock_self))}",
            f"-DLHOOK_PAYLOAD_A={c_str(str(mock_icons))}",
            f"-DLHOOK_HYBRID27_PATH={c_str(str(mock_hybrid27))}",
            f"-DLHOOK_HYBRID27_PID1_MARKER_PATH={c_str(str(pid1_marker))}",
            f"-DLHOOK_HYBRID27_TRACE_MARKER_PATH={c_str(str(trace_marker))}",
            f"-DLHOOK_HYBRID27_TRACE_LOG_PATH={c_str(str(trace_log))}",
            f"-DTEST_ENABLE_PATH={c_str(str(enable_file))}",
            f"-DTEST_REGULAR_TARGET={c_str(str(reg_target))}",
            f"-DTEST_BOOT_UUID={c_str(boot_uuid)}",
        ]
        subprocess.run(["xcrun", "clang", *flags, str(harness_c), "-o", str(harness_bin)], check=True)
        res = subprocess.run([str(harness_bin)], capture_output=True, text=True)
        assert res.returncode == 0, res.stdout + res.stderr
        print(res.stdout, end="")
        print("PASS: fchownat PID 1 fallback, DISABLE_TWEAKS=1, and trace O_NOFOLLOW/crash signal-safety verified")


JETSAM_HARNESS_C = r"""#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Included up front so the mock below can use the real types; the include
 * guard makes lhook.c's own include a no-op. The mock is declared first
 * because LHOOK_TEST_MEMORYSTATUS suppresses the header's own extern. */
#define LHOOK_TEST_MEMORYSTATUS 1
#define LHOOK_JETSAM_ENABLE_SYSCALL 1
int memorystatus_control(uint32_t command, int32_t pid, uint32_t flags,
                         void *buffer, size_t buffersize);
#include "lhook_jetsam.h"

/* Test memorystatus_control(): records the last request and can refuse it. */
static int g_ms_calls = 0;
static int g_ms_gets = 0;
static int g_ms_sets = 0;
static uint32_t g_ms_last_cmd = 0;
static uint32_t g_ms_last_size = 0;
static int32_t g_ms_last_pid = 0;
static lhook_memlimit_props_t g_ms_get_reply;
static lhook_memlimit_props_t g_ms_last_set;
static int g_ms_fail_get = 0;
static int g_ms_fail_set = 0;

int memorystatus_control(uint32_t command, int32_t pid, uint32_t flags,
                         void *buffer, size_t buffersize) {
    (void)flags;
    g_ms_calls++;
    g_ms_last_cmd = command;
    g_ms_last_size = (uint32_t)buffersize;
    g_ms_last_pid = pid;
    if (command == LHOOK_MEMORYSTATUS_CMD_GET_MEMLIMIT_PROPERTIES) {
        g_ms_gets++;
        if (g_ms_fail_get) { errno = EPERM; return -1; }
        if (buffer) memcpy(buffer, &g_ms_get_reply, sizeof(g_ms_get_reply));
        return 0;
    }
    if (command == LHOOK_MEMORYSTATUS_CMD_SET_MEMLIMIT_PROPERTIES) {
        g_ms_sets++;
        if (buffer) memcpy(&g_ms_last_set, buffer, sizeof(g_ms_last_set));
        if (g_ms_fail_set) { errno = EPERM; return -1; }
        return 0;
    }
    errno = EINVAL;
    return -1;
}

/* Counts open() of one watched path so the stat-keyed cache can be checked:
 * a warm cache must not touch the config file at all. */
static const char *g_watched_path = NULL;
static int g_watched_opens = 0;

int open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    if (g_watched_path && path && strcmp(path, g_watched_path) == 0) g_watched_opens++;
    return openat(AT_FDCWD, path, flags, mode);
}

#define LHOOK_NO_CONSTRUCTOR 1
static int mock_22h390_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                                    void *newp, size_t newlen) {
    (void)name; (void)oldp; (void)oldlenp; (void)newp; (void)newlen;
    errno = ENOENT;
    return -1;
}

#define LHOOK_TEST_SYSCTLBYNAME mock_22h390_sysctlbyname
#include "lhook.c"

static int failures = 0;
static void check(const char *what, int cond) {
    printf("%-78s %s\n", what, cond ? "ok" : "FAIL");
    if (!cond) failures++;
}

static int g_spawn_calls = 0;
static int g_spawn_ret = 0;

static int mock_real_spawn(pid_t *pid, const char *path,
                           const posix_spawn_file_actions_t *actions,
                           const posix_spawnattr_t *attr,
                           char *const argv[], char *const envp[]) {
    (void)path; (void)actions; (void)attr; (void)argv; (void)envp;
    g_spawn_calls++;
    if (pid) *pid = 4242;
    return g_spawn_ret;
}

static void reset_ms(void) {
    g_ms_calls = g_ms_gets = g_ms_sets = 0;
    g_ms_last_cmd = 0;
    g_ms_last_size = 0;
    g_ms_last_pid = 0;
    g_ms_fail_get = g_ms_fail_set = 0;
    memset(&g_ms_get_reply, 0, sizeof(g_ms_get_reply));
    memset(&g_ms_last_set, 0, sizeof(g_ms_last_set));
}

static void write_file(const char *path, const char *content, mode_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) { perror(path); exit(2); }
    ssize_t n = write(fd, content, strlen(content));
    (void)n;
    close(fd);
    if (chmod(path, mode) != 0) { perror(path); exit(2); }
}

static void test_parse_buffer(void) {
    int v = 0;
    char digit[2] = {0, 0};
    char pair[3] = {0, 0, 0};
    for (char d = '1'; d <= '5'; d++) {
        digit[0] = d;
        char label[64];
        snprintf(label, sizeof(label), "parse_buffer accepts \"%c\"", d);
        check(label, lhook_jetsam_parse_buffer(digit, 1, &v) == 0 && v == d - '0');
        pair[0] = d; pair[1] = '\n';
        snprintf(label, sizeof(label), "parse_buffer accepts \"%c\\n\"", d);
        check(label, lhook_jetsam_parse_buffer(pair, 2, &v) == 0 && v == d - '0');
    }
    struct { const char *buf; size_t len; } bad[] = {
        { "", 0 }, { "0", 1 }, { "6", 1 }, { "2\n\n", 3 }, { "2x", 2 },
        { " 2", 2 }, { "2\0", 2 }, { "-1", 2 }, { "99", 2 },
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        v = 99;
        char label[72];
        snprintf(label, sizeof(label), "parse_buffer rejects input %zu (len %zu)", i, bad[i].len);
        check(label, lhook_jetsam_parse_buffer(bad[i].buf, bad[i].len, &v) == -1 && v == 1);
    }
    v = 7;
    check("parse_buffer rejects NULL buf and resets to 1",
          lhook_jetsam_parse_buffer(NULL, 1, &v) == -1 && v == 1);
    check("parse_buffer rejects NULL out_val", lhook_jetsam_parse_buffer("3", 1, NULL) == -1);
}

static void test_scale_limit_mb(void) {
    check("scale multiplier=1 leaves limit unchanged",
          lhook_jetsam_scale_limit_mb(1000, 1) == 1000);
    check("scale current=-1 (no limit sentinel) unchanged",
          lhook_jetsam_scale_limit_mb(-1, 3) == -1);
    check("scale current=0 unchanged", lhook_jetsam_scale_limit_mb(0, 3) == 0);
    check("scale current=-50 unchanged", lhook_jetsam_scale_limit_mb(-50, 5) == -50);
    for (int m = 2; m <= 5; m++) {
        char label[64];
        snprintf(label, sizeof(label), "scale 200 MB by %dx", m);
        check(label, lhook_jetsam_scale_limit_mb(200, m) == 200 * m);
    }
    check("scale INT32_MAX by 2 clamps to INT32_MAX",
          lhook_jetsam_scale_limit_mb(INT32_MAX, 2) == INT32_MAX);
    check("scale INT32_MAX/2 by 5 clamps to INT32_MAX",
          lhook_jetsam_scale_limit_mb(INT32_MAX / 2, 5) == INT32_MAX);
    check("scale multiplier=6 (out of range) unchanged",
          lhook_jetsam_scale_limit_mb(200, 6) == 200);
    check("scale multiplier=0 unchanged", lhook_jetsam_scale_limit_mb(200, 0) == 200);
    check("scale multiplier=-1 unchanged", lhook_jetsam_scale_limit_mb(200, -1) == 200);
    check("scale never lowers a positive limit",
          lhook_jetsam_scale_limit_mb(1, 5) >= 1);
}

static void test_read_at(const char *dir) {
    char path[PATH_MAX];
    char target[PATH_MAX];
    int v = 99, from_file = 99;
    const char *reason = NULL;

    snprintf(path, sizeof(path), "%s/absent", dir);
    check("read_at absent file -> 1/default, rc 0",
          lhook_jetsam_read_at(path, &v, &from_file, &reason) == 0 &&
          v == 1 && from_file == 0 && reason && strcmp(reason, "default") == 0);

    snprintf(path, sizeof(path), "%s/valid", dir);
    write_file(path, "3\n", 0644);
    v = 0; from_file = 0; reason = NULL;
    check("read_at valid \"3\\n\" -> 3/file",
          lhook_jetsam_read_at(path, &v, &from_file, &reason) == 0 &&
          v == 3 && from_file == 1 && reason && strcmp(reason, "file") == 0);

    snprintf(path, sizeof(path), "%s/valid_bare", dir);
    write_file(path, "5", 0644);
    v = 0;
    check("read_at valid bare \"5\" -> 5",
          lhook_jetsam_read_at(path, &v, NULL, NULL) == 0 && v == 5);

    snprintf(path, sizeof(path), "%s/corrupt", dir);
    write_file(path, "9\n", 0644);
    v = 5; reason = NULL;
    check("read_at corrupt content -> -1/invalid_content, value 1",
          lhook_jetsam_read_at(path, &v, &from_file, &reason) == -1 &&
          v == 1 && reason && strcmp(reason, "invalid_content") == 0);

    snprintf(path, sizeof(path), "%s/oversize", dir);
    write_file(path, "3\n....................\n", 0644);
    v = 5; reason = NULL;
    check("read_at oversize (>8 B) -> -1/bad_size, value 1",
          lhook_jetsam_read_at(path, &v, NULL, &reason) == -1 &&
          v == 1 && reason && strcmp(reason, "bad_size") == 0);

    snprintf(path, sizeof(path), "%s/empty", dir);
    write_file(path, "", 0644);
    v = 5;
    check("read_at empty file -> -1, value 1",
          lhook_jetsam_read_at(path, &v, NULL, NULL) == -1 && v == 1);

    snprintf(path, sizeof(path), "%s/writable", dir);
    write_file(path, "3\n", 0666);
    v = 5; reason = NULL;
    check("read_at group/world-writable -> -1/bad_mode, value 1",
          lhook_jetsam_read_at(path, &v, NULL, &reason) == -1 &&
          v == 1 && reason && strcmp(reason, "bad_mode") == 0);

    snprintf(target, sizeof(target), "%s/symlink_target", dir);
    write_file(target, "4\n", 0644);
    snprintf(path, sizeof(path), "%s/symlink", dir);
    (void)symlink(target, path);
    v = 5; reason = NULL;
    check("read_at symlink -> -1/not_regular, value 1",
          lhook_jetsam_read_at(path, &v, NULL, &reason) == -1 &&
          v == 1 && reason && strcmp(reason, "not_regular") == 0);

    snprintf(path, sizeof(path), "%s/fifo", dir);
    (void)mkfifo(path, 0644);
    v = 5; reason = NULL;
    check("read_at FIFO -> -1/not_regular without hanging",
          lhook_jetsam_read_at(path, &v, NULL, &reason) == -1 &&
          v == 1 && reason && strcmp(reason, "not_regular") == 0);

    v = 9;
    check("read_at NULL path -> -1, value 1",
          lhook_jetsam_read_at(NULL, &v, NULL, NULL) == -1 && v == 1);
    v = 9;
    check("read_at empty path -> -1, value 1",
          lhook_jetsam_read_at("", &v, NULL, NULL) == -1 && v == 1);
}

static void test_write_reset_at(const char *dir) {
    char etc[PATH_MAX], cfg[PATH_MAX];
    snprintf(etc, sizeof(etc), "%s/etc_new", dir);
    snprintf(cfg, sizeof(cfg), "%s/lhook.jetsam", etc);
    check("write_at creates etc dir and config",
          lhook_jetsam_write_at(etc, cfg, 4) == 0);
    struct stat st;
    char content[16] = {0};
    int fd = open(cfg, O_RDONLY);
    ssize_t n = fd >= 0 ? read(fd, content, sizeof(content) - 1) : -1;
    if (fd >= 0) close(fd);
    check("write_at content is \"4\\n\" with mode 0644",
          n == 2 && strcmp(content, "4\n") == 0 &&
          stat(cfg, &st) == 0 && (st.st_mode & 07777) == 0644);

    int v = 0;
    check("written file reads back through read_at",
          lhook_jetsam_read_at(cfg, &v, NULL, NULL) == 0 && v == 4);

    check("write_at rejects value 0 with EINVAL",
          lhook_jetsam_write_at(etc, cfg, 0) == -1 && errno == EINVAL);
    check("write_at rejects value 6 with EINVAL",
          lhook_jetsam_write_at(etc, cfg, 6) == -1 && errno == EINVAL);
    check("write_at rejects NULL etc_dir",
          lhook_jetsam_write_at(NULL, cfg, 3) == -1 && errno == EINVAL);
    check("write_at rejects NULL config_path",
          lhook_jetsam_write_at(etc, NULL, 3) == -1 && errno == EINVAL);

    char link_etc[PATH_MAX], link_cfg[PATH_MAX], real_etc[PATH_MAX];
    snprintf(link_etc, sizeof(link_etc), "%s/etc_link", dir);
    snprintf(real_etc, sizeof(real_etc), "%s/etc_link_real", dir);
    snprintf(link_cfg, sizeof(link_cfg), "%s/lhook.jetsam", real_etc);
    if (mkdir(real_etc, 0755) != 0) { perror(real_etc); exit(2); }
    (void)symlink(real_etc, link_etc);
    check("write_at rejects symlinked etc dir",
          lhook_jetsam_write_at(link_etc, link_cfg, 3) == -1);

    char file_etc[PATH_MAX];
    snprintf(file_etc, sizeof(file_etc), "%s/etc_is_file", dir);
    write_file(file_etc, "x", 0644);
    check("write_at rejects etc dir that is a regular file",
          lhook_jetsam_write_at(file_etc, cfg, 3) == -1);

    char wide_etc[PATH_MAX], wide_cfg[PATH_MAX];
    snprintf(wide_etc, sizeof(wide_etc), "%s/etc_wide", dir);
    snprintf(wide_cfg, sizeof(wide_cfg), "%s/etc_wide/lhook.jetsam", dir);
    if (mkdir(wide_etc, 0700) != 0) { perror(wide_etc); exit(2); }
    if (chmod(wide_etc, 0777) != 0) { perror(wide_etc); exit(2); }
    check("write_at rejects group/world-writable etc dir",
          lhook_jetsam_write_at(wide_etc, wide_cfg, 3) == -1);

    check("reset_at unlinks the config",
          lhook_jetsam_reset_at(cfg) == 0 && access(cfg, F_OK) != 0);
    check("reset_at on a missing file returns 0 (ENOENT ok)",
          lhook_jetsam_reset_at(cfg) == 0);
    check("reset_at rejects NULL with EINVAL",
          lhook_jetsam_reset_at(NULL) == -1 && errno == EINVAL);
}

static void test_apply(void) {
    struct { int32_t a; uint32_t aa; int32_t i; uint32_t ia; } cases[] = {
        { 400, LHOOK_MEMORYSTATUS_MEMLIMIT_ATTR_FATAL, 200, LHOOK_MEMORYSTATUS_MEMLIMIT_ATTR_FATAL },
        { 400, 0u, 200, 0u },
        { 400, LHOOK_MEMORYSTATUS_MEMLIMIT_ATTR_FATAL, 200, 0u },
        { 400, 0u, 200, LHOOK_MEMORYSTATUS_MEMLIMIT_ATTR_FATAL },
    };
    for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
        reset_ms();
        g_ms_get_reply.memlimit_active = cases[c].a;
        g_ms_get_reply.memlimit_active_attr = cases[c].aa;
        g_ms_get_reply.memlimit_inactive = cases[c].i;
        g_ms_get_reply.memlimit_inactive_attr = cases[c].ia;
        check("apply returns 0", lhook_jetsam_apply(777, 3) == 0);
        char label[96];
        snprintf(label, sizeof(label), "apply case %zu GET then SET, 16-byte buffers", c);
        check(label, g_ms_gets == 1 && g_ms_sets == 1 &&
                    g_ms_last_cmd == LHOOK_MEMORYSTATUS_CMD_SET_MEMLIMIT_PROPERTIES &&
                    g_ms_last_pid == 777 && g_ms_last_size == 16);
        snprintf(label, sizeof(label), "apply case %zu preserves both attr words verbatim", c);
        check(label, g_ms_last_set.memlimit_active_attr == cases[c].aa &&
                    g_ms_last_set.memlimit_inactive_attr == cases[c].ia);
        snprintf(label, sizeof(label), "apply case %zu scales active and inactive", c);
        check(label, g_ms_last_set.memlimit_active == cases[c].a * 3 &&
                    g_ms_last_set.memlimit_inactive == cases[c].i * 3);
    }

    reset_ms();
    g_ms_get_reply.memlimit_active = -1;
    g_ms_get_reply.memlimit_inactive = 0;
    check("apply skips SET when both limits are -1/0",
          lhook_jetsam_apply(777, 3) == 0 && g_ms_gets == 1 && g_ms_sets == 0);

    reset_ms();
    g_ms_get_reply.memlimit_active = 400;
    g_ms_get_reply.memlimit_active_attr = LHOOK_MEMORYSTATUS_MEMLIMIT_ATTR_FATAL;
    g_ms_get_reply.memlimit_inactive = -1;
    g_ms_get_reply.memlimit_inactive_attr = 0u;
    check("apply scales positive active while leaving -1 inactive untouched",
          lhook_jetsam_apply(777, 3) == 0 && g_ms_gets == 1 && g_ms_sets == 1 &&
          g_ms_last_set.memlimit_active == 1200 &&
          g_ms_last_set.memlimit_active_attr == LHOOK_MEMORYSTATUS_MEMLIMIT_ATTR_FATAL &&
          g_ms_last_set.memlimit_inactive == -1 &&
          g_ms_last_set.memlimit_inactive_attr == 0u);

    reset_ms();
    g_ms_get_reply.memlimit_active = 400;
    g_ms_get_reply.memlimit_inactive = 200;
    check("apply multiplier=1 is a no-op",
          lhook_jetsam_apply(777, 1) == 0 && g_ms_calls == 0);

    reset_ms();
    check("apply pid<=0 is a no-op", lhook_jetsam_apply(0, 3) == 0 && g_ms_calls == 0);
    check("apply pid=-1 is a no-op", lhook_jetsam_apply(-1, 3) == 0 && g_ms_calls == 0);
    check("apply multiplier=6 is a no-op", lhook_jetsam_apply(777, 6) == 0 && g_ms_calls == 0);

    reset_ms();
    g_ms_fail_get = 1;
    check("apply returns -1 when GET fails", lhook_jetsam_apply(777, 3) == -1 && g_ms_sets == 0);

    reset_ms();
    g_ms_get_reply.memlimit_active = 400;
    g_ms_get_reply.memlimit_inactive = 200;
    g_ms_fail_set = 1;
    check("apply returns -1 when SET fails", lhook_jetsam_apply(777, 3) == -1 && g_ms_sets == 1);
}

static void test_spawn_common(const char *var_jb) {
    char jbroot[L8_JBROOT_SCRATCH_MAX];
    check("host harness discovers the test jbroot",
          lhook_get_jbroot(jbroot, sizeof(jbroot), NULL) == 0 &&
          strcmp(jbroot, var_jb) == 0);

    char etc[PATH_MAX], cfg[PATH_MAX];
    snprintf(etc, sizeof(etc), "%s/etc", var_jb);
    snprintf(cfg, sizeof(cfg), "%s/lhook.jetsam", etc);
    (void)lhook_jetsam_reset_at(cfg);

    const char *target = "/usr/bin/true";
    char *argv_ok[] = { (char *)target, NULL };
    char *clean_env[] = { "PATH=/usr/bin", NULL };
    pid_t pid = 0;

    g_spawn_ret = 0;
    reset_ms();
    g_ms_get_reply.memlimit_active = 300;
    g_ms_get_reply.memlimit_inactive = 150;
    spawn_common(mock_real_spawn, &pid, target, NULL, NULL, argv_ok, clean_env);
    check("spawn: absent config -> multiplier 1, memorystatus_control not called",
          g_ms_calls == 0);

    if (lhook_jetsam_write_at(etc, cfg, 3) != 0) { perror(cfg); exit(2); }
    g_watched_path = cfg;

    reset_ms();
    g_watched_opens = 0;
    pid = 0;
    g_ms_get_reply.memlimit_active = 300;
    g_ms_get_reply.memlimit_inactive = 150;
    int rc = spawn_common(mock_real_spawn, &pid, target, NULL, NULL, argv_ok, clean_env);
    check("spawn: config 3 -> one GET and one SET for the new pid",
          rc == 0 && pid == 4242 && g_ms_gets == 1 && g_ms_sets == 1 &&
          g_ms_last_pid == 4242);
    check("spawn: SET carries scaled limits and preserved attrs",
          g_ms_last_set.memlimit_active == 900 && g_ms_last_set.memlimit_inactive == 450);
    check("spawn cache: first read opens the config once", g_watched_opens == 1);

    reset_ms();
    g_watched_opens = 0;
    g_ms_get_reply.memlimit_active = 300;
    g_ms_get_reply.memlimit_inactive = 150;
    pid = 0;
    (void)spawn_common(mock_real_spawn, &pid, target, NULL, NULL, argv_ok, clean_env);
    check("spawn cache: unchanged file -> warm hit with zero open() calls",
          g_watched_opens == 0 && g_ms_sets == 1 &&
          g_ms_last_set.memlimit_active == 900);

    if (lhook_jetsam_write_at(etc, cfg, 5) != 0) { perror(cfg); exit(2); }
    reset_ms();
    g_watched_opens = 0;
    g_ms_get_reply.memlimit_active = 100;
    g_ms_get_reply.memlimit_inactive = 100;
    pid = 0;
    (void)spawn_common(mock_real_spawn, &pid, target, NULL, NULL, argv_ok, clean_env);
    check("spawn cache: rewritten file is re-read and 5x applied",
          g_watched_opens == 1 && g_ms_sets == 1 &&
          g_ms_last_set.memlimit_active == 500);

    if (lhook_jetsam_reset_at(cfg) != 0) { perror(cfg); exit(2); }
    reset_ms();
    (void)spawn_common(mock_real_spawn, &pid, target, NULL, NULL, argv_ok, clean_env);
    check("spawn cache: removed file falls back to multiplier 1",
          g_ms_calls == 0);
    g_watched_path = NULL;

    /* Re-enable 3x before the negative-path spawn tests so they prove the
     * guards themselves block memorystatus_control rather than passing
     * vacuously on multiplier 1. */
    if (lhook_jetsam_write_at(etc, cfg, 3) != 0) { perror(cfg); exit(2); }
    reset_ms();
    g_ms_get_reply.memlimit_active = 300;
    g_ms_get_reply.memlimit_inactive = 150;
    pid = 0;
    rc = spawn_common(mock_real_spawn, &pid, "/usr/bin/sudo", NULL, NULL, argv_ok, clean_env);
    check("spawn: denied target (/usr/bin/sudo) never calls memorystatus_control",
          rc == 0 && g_ms_calls == 0);

    g_spawn_ret = 1;
    reset_ms();
    g_ms_get_reply.memlimit_active = 300;
    g_ms_get_reply.memlimit_inactive = 150;
    pid = 0;
    rc = spawn_common(mock_real_spawn, &pid, target, NULL, NULL, argv_ok, clean_env);
    check("spawn: real() failure -> rc preserved, memorystatus_control not called",
          rc == 1 && g_ms_calls == 0);
    g_spawn_ret = 0;

    reset_ms();
    g_ms_get_reply.memlimit_active = 300;
    g_ms_get_reply.memlimit_inactive = 150;
    rc = spawn_common(mock_real_spawn, NULL, target, NULL, NULL, argv_ok, clean_env);
    check("spawn: pid == NULL -> no memorystatus_control",
          rc == 0 && g_ms_calls == 0);

    posix_spawnattr_t attr;
    if (posix_spawnattr_init(&attr) != 0) { perror("posix_spawnattr_init"); exit(2); }
    if (posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETEXEC) != 0) { perror("setflags"); exit(2); }
    reset_ms();
    g_ms_get_reply.memlimit_active = 300;
    g_ms_get_reply.memlimit_inactive = 150;
    pid = 0;
    rc = spawn_common(mock_real_spawn, &pid, target, NULL, &attr, argv_ok, clean_env);
    check("spawn: POSIX_SPAWN_SETEXEC -> no memorystatus_control",
          rc == 0 && g_ms_calls == 0);
    (void)posix_spawnattr_destroy(&attr);

    /* Prove the 3x config used above was actually live on an allowed spawn. */
    reset_ms();
    g_ms_get_reply.memlimit_active = 300;
    g_ms_get_reply.memlimit_inactive = 150;
    pid = 0;
    rc = spawn_common(mock_real_spawn, &pid, target, NULL, NULL, argv_ok, clean_env);
    check("spawn: same 3x config scales an allowed spawn (negative guards non-vacuous)",
          rc == 0 && g_ms_sets == 1 && g_ms_last_set.memlimit_active == 900);

    /* rc and errno must survive the hook unchanged whether the kernel call
     * succeeds or fails. The baseline is a spawn where the hook does not run
     * (multiplier 1), because spawn_common itself may leave errno set. */
    if (lhook_jetsam_reset_at(cfg) != 0) { perror(cfg); exit(2); }
    reset_ms();
    pid = 0;
    rc = spawn_common(mock_real_spawn, &pid, target, NULL, NULL, argv_ok, clean_env);
    int rc_base = rc;
    int errno_base = errno;
    check("spawn: baseline (multiplier 1) leaves memorystatus_control alone",
          g_ms_calls == 0);

    if (lhook_jetsam_write_at(etc, cfg, 2) != 0) { perror(cfg); exit(2); }
    reset_ms();
    g_ms_get_reply.memlimit_active = 300;
    g_ms_get_reply.memlimit_inactive = 150;
    pid = 0;
    rc = spawn_common(mock_real_spawn, &pid, target, NULL, NULL, argv_ok, clean_env);
    check("spawn: rc and errno preserved when memorystatus_control succeeds",
          rc == rc_base && errno == errno_base && g_ms_sets == 1);

    reset_ms();
    g_ms_get_reply.memlimit_active = 300;
    g_ms_get_reply.memlimit_inactive = 150;
    g_ms_fail_set = 1;
    pid = 0;
    rc = spawn_common(mock_real_spawn, &pid, target, NULL, NULL, argv_ok, clean_env);
    check("spawn: rc and errno preserved when memorystatus_control fails (EPERM)",
          rc == rc_base && errno == errno_base && g_ms_gets == 1 && g_ms_sets == 1);
    (void)lhook_jetsam_reset_at(cfg);
}

int main(void) {
    test_parse_buffer();
    test_scale_limit_mb();
    test_apply();

    char tmpl[] = "/tmp/l8-jetsam-XXXXXX";
    char *dir = mkdtemp(tmpl);
    if (!dir) { perror("mkdtemp"); return 2; }
    test_read_at(dir);
    test_write_reset_at(dir);
    test_spawn_common(TEST_JBROOT_PATH);
    return failures ? 1 : 0;
}
"""


def test_jetsam_multiplier() -> None:
    with tempfile.TemporaryDirectory(prefix="l8-lhook-jetsam-") as work:
        work = pathlib.Path(work).resolve()
        var_jb = work / "var/jb"
        apps_dir = work / "apps"
        (var_jb / "usr/lib").mkdir(parents=True)
        apps_dir.mkdir(parents=True)
        (var_jb / "usr/lib/TweakLoader.dylib").write_bytes(b"")

        mock_self = work / "usr_lib_lhook"
        mock_icons = work / "usr_lib_systemhook.dylib"
        mock_self.write_bytes(b"")
        mock_icons.write_bytes(b"")

        enable_file = var_jb / ".lhook_enabled"
        boot_uuid = subprocess.check_output(
            ["sysctl", "-n", "kern.bootsessionuuid"], text=True
        ).strip()
        enable_file.write_text(boot_uuid)
        enable_file.chmod(0o644)

        harness_c = work / "test_jetsam.c"
        harness_c.write_text(JETSAM_HARNESS_C)
        harness_bin = work / "test_jetsam"
        flags = [
            "-std=c99", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-I", str(SRC), "-I", str(COMMON),
            "-DL8_JBROOT_SKIP_UID_CHECK",
            "-DLHOOK_TEST_ASSUME_PID1=1",
            f"-DL8_JBROOT_VAR_JB_PATH={c_str(str(var_jb))}",
            f"-DL8_JBROOT_APPS_DIR={c_str(str(apps_dir))}",
            f"-DLHOOK_APPS_PREFIX={c_str(str(apps_dir))}",
            f"-DLHOOK_SELF_PATH={c_str(str(mock_self))}",
            f"-DLHOOK_PAYLOAD_A={c_str(str(mock_icons))}",
            f"-DTEST_JBROOT_PATH={c_str(str(var_jb))}",
        ]
        subprocess.run(["xcrun", "clang", *flags, str(harness_c), "-o", str(harness_bin)], check=True)
        res = subprocess.run([str(harness_bin)], capture_output=True, text=True)
        assert res.returncode == 0, res.stdout + res.stderr
        print(res.stdout, end="")
        print("PASS: jetsam parse/read/write/reset/apply guards, attr preservation, spawn integration and cache verified")


def test_early_localauth_loading() -> None:
    harness_c = r"""
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define LHOOK_NO_CONSTRUCTOR 1
static int mock_22h390_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                                    void *newp, size_t newlen) {
    (void)name; (void)oldp; (void)oldlenp; (void)newp; (void)newlen;
    errno = ENOENT;
    return -1;
}
#define LHOOK_TEST_SYSCTLBYNAME mock_22h390_sysctlbyname
static const char *g_mock_prog = "SpringBoard";
#define getprogname() g_mock_prog
#include "lhook.c"
#undef getprogname

static int failures = 0;
static void check(const char *what, int cond) {
    printf("%-68s %s\n", what, cond ? "ok" : "FAIL");
    if (!cond) failures++;
}

static char g_captured_env[64][4096];
static int g_captured_env_count = 0;
static int mock_real_spawn(pid_t *pid, const char *path,
                           const posix_spawn_file_actions_t *actions,
                           const posix_spawnattr_t *attr,
                           char *const argv[], char *const envp[]) {
    (void)path; (void)actions; (void)attr; (void)argv;
    g_captured_env_count = 0;
    for (int i = 0; envp && envp[i] && i < 64; i++) {
        snprintf(g_captured_env[i], sizeof(g_captured_env[i]), "%s", envp[i]);
        g_captured_env_count++;
    }
    if (pid) *pid = 4242;
    return 0;
}

static const char *find_env_value(const char *prefix) {
    size_t len = strlen(prefix);
    for (int i = 0; i < g_captured_env_count; i++) {
        if (strncmp(g_captured_env[i], prefix, len) == 0) {
            return g_captured_env[i] + len;
        }
    }
    return NULL;
}

static void write_file_mode(const char *path, const void *data, size_t len, mode_t mode) {
    unlink(path);
    FILE *f = fopen(path, "wb");
    if (!f) { perror(path); exit(2); }
    if (len > 0 && fwrite(data, 1, len, f) != len) { perror("fwrite"); exit(2); }
    fclose(f);
    if (chmod(path, mode) != 0) { perror("chmod"); exit(2); }
}

static void write_valid_db(const char *path, mode_t mode) {
    unsigned char rec[96];
    memset(rec, 0, sizeof(rec));
    memcpy(rec, "L8PC", 4);
    rec[4] = 1; /* version 1 */
    rec[8] = 0; /* SIMPLE_6 */
    rec[12] = 6; /* pin_length 6 */
    /* iterations = 100000 (0x000186a0) LE */
    rec[16] = 0xa0; rec[17] = 0x86; rec[18] = 0x01; rec[19] = 0x00;
    write_file_mode(path, rec, sizeof(rec), mode);
}

static int has_env_val(const char *prefix) {
    return find_env_value(prefix) != NULL;
}

int main(void) {
    const char *jb = TEST_JBROOT_PATH;
    const char *auto_m = TEST_AUTO_MARKER;
    const char *la_m = TEST_LA_MARKER;
    const char *safe_m = TEST_SAFE_MARKER;
    const char *db_p = TEST_DB_PATH;
    const char *legacy_p = LHOOK_PASSCODE_DB_LEGACY_PATH;
    const char *dylib_p = TEST_LA_DYLIB;
    const char *loaded_p = TEST_LOADED_MARKER;

    char *clean_env[] = { "PATH=/usr/bin", NULL };
    char *dis_env[] = { "PATH=/usr/bin", "DISABLE_TWEAKS=1", NULL };
    char *sb_argv[] = { "/System/Library/CoreServices/SpringBoard.app/SpringBoard", NULL };
    char *laui_argv[] = { "/Applications/LocalAuthenticationUIService.app/LocalAuthenticationUIService", NULL };
    char *ca_argv[] = { "/System/Library/Frameworks/LocalAuthentication.framework/Support/coreauthd", NULL };
    char *xp_ca_argv[] = { "/usr/libexec/xpcproxy", "com.apple.CoreAuthentication.daemon", NULL };
    char *xp_other_argv[] = { "/usr/libexec/xpcproxy", "com.apple.notifyd", NULL };
    char *prefs_argv[] = { "/Applications/Preferences.app/Preferences", NULL };
    pid_t pid = 0;

    /* 1. Absent markers/DB -> zero early injection */
    spawn_common(mock_real_spawn, &pid, sb_argv[0], NULL, NULL, sb_argv, clean_env);
    check("absent markers/DB: SpringBoard uninjected", !has_env_val("DYLD_INSERT_LIBRARIES="));

    /* 2. Valid markers + valid DB + trusted dylib -> enabled for auth targets only */
    write_file_mode(auto_m, "", 0, 0644);
    write_file_mode(la_m, "", 0, 0644);
    write_valid_db(db_p, 0600);
    chmod(dylib_p, 0755);

    spawn_common(mock_real_spawn, &pid, sb_argv[0], NULL, NULL, sb_argv, clean_env);
    check("enabled: SpringBoard inserts ONLY kSelf (no TweakLoader/l8localauth)",
          has_env_val("DYLD_INSERT_LIBRARIES=") &&
          strcmp(find_env_value("DYLD_INSERT_LIBRARIES="), LHOOK_SELF_PATH) == 0);
    check("enabled: SpringBoard sets __LHOOK_ROOT without LITER8_BOOT_SESSION",
          has_env_val("__LHOOK_ROOT=") &&
          strcmp(find_env_value("__LHOOK_ROOT="), jb) == 0 &&
          !has_env_val("LITER8_BOOT_SESSION="));
    check("enabled: SpringBoard receives READ and EXEC grants",
          has_env_val("LITER8_SANDBOX_READ_TOKEN=") &&
          has_env_val("LITER8_SANDBOX_EXEC_TOKEN="));

    spawn_common(mock_real_spawn, &pid, laui_argv[0], NULL, NULL, laui_argv, clean_env);
    check("enabled: LocalAuthenticationUIService inserts kSelf",
          has_env_val("DYLD_INSERT_LIBRARIES=") &&
          strcmp(find_env_value("DYLD_INSERT_LIBRARIES="), LHOOK_SELF_PATH) == 0);

    spawn_common(mock_real_spawn, &pid, xp_ca_argv[0], NULL, NULL, xp_ca_argv, clean_env);
    check("enabled: xpcproxy(CoreAuthentication.daemon) inserts kSelf + grants",
          has_env_val("DYLD_INSERT_LIBRARIES=") &&
          strcmp(find_env_value("DYLD_INSERT_LIBRARIES="), LHOOK_SELF_PATH) == 0 &&
          has_env_val("LITER8_SANDBOX_EXEC_TOKEN="));

    spawn_common(mock_real_spawn, &pid, ca_argv[0], NULL, NULL, ca_argv, clean_env);
    check("enabled: coreauthd inserts kSelf",
          has_env_val("DYLD_INSERT_LIBRARIES=") &&
          strcmp(find_env_value("DYLD_INSERT_LIBRARIES="), LHOOK_SELF_PATH) == 0);

    spawn_common(mock_real_spawn, &pid, xp_other_argv[0], NULL, NULL, xp_other_argv, clean_env);
    check("enabled: unrelated xpcproxy stays uninjected",
          !has_env_val("DYLD_INSERT_LIBRARIES="));

    spawn_common(mock_real_spawn, &pid, prefs_argv[0], NULL, NULL, prefs_argv, clean_env);
    check("enabled: Preferences stays uninjected before session enable",
          !has_env_val("DYLD_INSERT_LIBRARIES="));

    spawn_common(mock_real_spawn, &pid, sb_argv[0], NULL, NULL, sb_argv, dis_env);
    check("DISABLE_TWEAKS=1 suppresses early localauth on SpringBoard",
          !has_env_val("DYLD_INSERT_LIBRARIES="));

    /* 3. Negative gates */
    write_file_mode(safe_m, "", 0, 0644);
    spawn_common(mock_real_spawn, &pid, sb_argv[0], NULL, NULL, sb_argv, clean_env);
    check(".safe_mode suppresses early localauth", !has_env_val("DYLD_INSERT_LIBRARIES="));
    unlink(safe_m);

    unlink(la_m);
    spawn_common(mock_real_spawn, &pid, sb_argv[0], NULL, NULL, sb_argv, clean_env);
    check("missing .liter8-localauth disables early localauth", !has_env_val("DYLD_INSERT_LIBRARIES="));
    write_file_mode(la_m, "", 0, 0666);
    spawn_common(mock_real_spawn, &pid, sb_argv[0], NULL, NULL, sb_argv, clean_env);
    check("0666 .liter8-localauth disables early localauth", !has_env_val("DYLD_INSERT_LIBRARIES="));
    write_file_mode(la_m, "", 0, 0644);

    unlink(auto_m);
    spawn_common(mock_real_spawn, &pid, sb_argv[0], NULL, NULL, sb_argv, clean_env);
    check("missing .lhook_autoenable disables early localauth", !has_env_val("DYLD_INSERT_LIBRARIES="));
    write_file_mode(auto_m, "", 0, 0664);
    spawn_common(mock_real_spawn, &pid, sb_argv[0], NULL, NULL, sb_argv, clean_env);
    check("0664 .lhook_autoenable disables early localauth", !has_env_val("DYLD_INSERT_LIBRARIES="));
    write_file_mode(auto_m, "", 0, 0644);

    chmod(dylib_p, 0775);
    spawn_common(mock_real_spawn, &pid, sb_argv[0], NULL, NULL, sb_argv, clean_env);
    check("group-writable l8localauth.dylib disables early localauth", !has_env_val("DYLD_INSERT_LIBRARIES="));
    chmod(dylib_p, 0755);

    /* Corrupt/wrong-size/world-writable DBs */
    unsigned char bad_rec[96];
    memset(bad_rec, 0, sizeof(bad_rec));
    memcpy(bad_rec, "NOPE", 4);
    write_file_mode(db_p, bad_rec, sizeof(bad_rec), 0600);
    spawn_common(mock_real_spawn, &pid, sb_argv[0], NULL, NULL, sb_argv, clean_env);
    check("bad magic DB disables early localauth", !has_env_val("DYLD_INSERT_LIBRARIES="));

    write_file_mode(db_p, bad_rec, 64, 0600);
    spawn_common(mock_real_spawn, &pid, sb_argv[0], NULL, NULL, sb_argv, clean_env);
    check("wrong-size DB disables early localauth", !has_env_val("DYLD_INSERT_LIBRARIES="));

    write_valid_db(db_p, 0666);
    spawn_common(mock_real_spawn, &pid, sb_argv[0], NULL, NULL, sb_argv, clean_env);
    check("0666 DB disables early localauth", !has_env_val("DYLD_INSERT_LIBRARIES="));

    /* Legacy DB fallback allowed for SpringBoard, refused for coreauthd */
    unlink(db_p);
    write_valid_db(legacy_p, 0600);
    spawn_common(mock_real_spawn, &pid, sb_argv[0], NULL, NULL, sb_argv, clean_env);
    check("legacy DB fallback allowed for SpringBoard",
          has_env_val("DYLD_INSERT_LIBRARIES="));
    spawn_common(mock_real_spawn, &pid, ca_argv[0], NULL, NULL, ca_argv, clean_env);
    check("legacy DB fallback refused for coreauthd",
          !has_env_val("DYLD_INSERT_LIBRARIES="));
    unlink(legacy_p);
    write_valid_db(db_p, 0600);

    /* 4. Constructor path: liter8_load_tweaks() dlopens l8localauth.dylib when session_on == 0 */
    unlink(loaded_p);
    g_mock_prog = "Preferences";
    setenv("__LHOOK_ROOT", jb, 1);
    check("liter8_load_tweaks(Preferences) skips early localauth", liter8_load_tweaks() == 0);
    check("Preferences did not run mock l8localauth constructor", access(loaded_p, F_OK) != 0);

    g_mock_prog = "SpringBoard";
    setenv("__LHOOK_ROOT", jb, 1);
    check("liter8_load_tweaks(SpringBoard) loads early l8localauth", liter8_load_tweaks() == 1);
    check("SpringBoard ran mock l8localauth constructor", access(loaded_p, F_OK) == 0);

    return failures ? 1 : 0;
}
"""
    mock_dylib_c = r"""
#include <fcntl.h>
#include <unistd.h>
__attribute__((constructor))
static void mark_loaded(void) {
    int fd = open(TEST_LOADED_MARKER, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) close(fd);
}
"""
    with tempfile.TemporaryDirectory(prefix="l8-lhook-early-la-") as work:
        work = pathlib.Path(work).resolve()
        jbroot = work / "var/jb"
        apps_dir = work / "apps"
        (jbroot / "usr/lib/TweakInject").mkdir(parents=True)
        (jbroot / "var/mobile/Library/Preferences").mkdir(parents=True)
        apps_dir.mkdir(parents=True)

        mock_self = work / "usr_lib_lhook"
        mock_self.write_bytes(b"")
        mock_h27 = work / "usr_lib_l8hybrid27.dylib"
        mock_h27_pid1 = work / "usr_lib_h27_pid1"
        legacy_db = work / "legacy_passcode.db"
        loaded_marker = work / "la_loaded"
        dylib_out = jbroot / "usr/lib/TweakInject/l8localauth.dylib"
        mock_dylib_src = work / "mock_la.c"
        mock_dylib_src.write_text(mock_dylib_c)
        subprocess.run([
            "xcrun", "clang", "-dynamiclib", "-O2", "-Wall", "-Wextra", "-Werror",
            f"-DTEST_LOADED_MARKER={c_str(str(loaded_marker))}",
            str(mock_dylib_src), "-o", str(dylib_out),
        ], check=True)

        harness_file = work / "test_early_la.c"
        harness_file.write_text(harness_c)
        harness_bin = work / "test_early_la"
        flags = [
            "-std=c99", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-I", str(SRC), "-I", str(COMMON),
            "-DL8_JBROOT_SKIP_UID_CHECK",
            f"-DL8_JBROOT_VAR_JB_PATH={c_str(str(jbroot))}",
            f"-DL8_JBROOT_APPS_DIR={c_str(str(apps_dir))}",
            f"-DLHOOK_APPS_PREFIX={c_str(str(apps_dir))}",
            f"-DLHOOK_SELF_PATH={c_str(str(mock_self))}",
            f"-DLHOOK_HYBRID27_PATH={c_str(str(mock_h27))}",
            f"-DLHOOK_HYBRID27_PID1_MARKER_PATH={c_str(str(mock_h27_pid1))}",
            f"-DLHOOK_PASSCODE_DB_LEGACY_PATH={c_str(str(legacy_db))}",
            f"-DTEST_JBROOT_PATH={c_str(str(jbroot))}",
            f"-DTEST_AUTO_MARKER={c_str(str(jbroot / '.lhook_autoenable'))}",
            f"-DTEST_LA_MARKER={c_str(str(jbroot / '.liter8-localauth'))}",
            f"-DTEST_SAFE_MARKER={c_str(str(jbroot / '.safe_mode'))}",
            f"-DTEST_DB_PATH={c_str(str(jbroot / 'var/mobile/Library/Preferences/com.liter8.passcode.db'))}",
            f"-DTEST_LA_DYLIB={c_str(str(dylib_out))}",
            f"-DTEST_LOADED_MARKER={c_str(str(loaded_marker))}",
        ]
        subprocess.run(["xcrun", "clang", *flags, str(harness_file), "-o", str(harness_bin)], check=True)
        res = subprocess.run([str(harness_bin)], capture_output=True, text=True)
        assert res.returncode == 0, res.stdout + res.stderr
        print(res.stdout, end="")
        print("PASS: early-boot localauth injection, negative gates, legacy DB scoping, and dlopen constructor verified")


if __name__ == "__main__":
    test_session_flags()
    test_setuid_and_fairplay_exclusions()
    test_sandbox_boot_session_fallback()
    test_hybrid27_marker_gating()
    test_hybrid27_roothide_dynamic_marker()
    test_hybrid27_early_boot_and_trace_gating()
    test_fchownat_disable_tweaks_and_trace_safety()
    test_jetsam_multiplier()
    test_early_localauth_loading()
