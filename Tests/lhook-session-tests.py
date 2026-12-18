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
        flags = ["-Wall", "-Wextra", "-Werror", f'-DLHOOK_ENABLE_PATH="{marker}"', "-I", str(SRC)]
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

        /* Custom setuid/setgid temp files (not in kSetuidDeny) must have inject=0 and strip env. */
        assert_stripped_spawn("chmod 04755 temp binary", TEST_SUID_BIN);
        assert_stripped_spawn("chmod 02755 temp binary", TEST_SGID_BIN);
        assert_stripped_spawn("basename sudo", "sudo");
        assert_stripped_spawn("path /var/jb/usr/bin/sudo", "/var/jb/usr/bin/sudo");
        assert_stripped_spawn("basename su", "su");
        assert_stripped_spawn("fairplayd default deny", "/usr/libexec/fairplayd");
        assert_stripped_spawn("fairplayd.H2 default deny", "/usr/libexec/fairplayd.H2");
        assert_stripped_spawn("usermanagerd default deny", "/usr/libexec/usermanagerd");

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
        check("zsh gets DYLD_INSERT_LIBRARIES with kSelf and kIcons",
              idx_ins >= 0 &&
              strcmp(g_captured_env[idx_ins], "DYLD_INSERT_LIBRARIES=" LHOOK_SELF_PATH ":" LHOOK_PAYLOAD_A) == 0);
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
#include "lhook.c"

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
    check(ins && strcmp(ins, LHOOK_SELF_PATH ":" LHOOK_PAYLOAD_A) == 0 &&
          strstr(ins, LHOOK_HYBRID27_PATH) == NULL,
          "without marker, DYLD_INSERT_LIBRARIES matches stock kSelf:kIcons");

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
    check(ins && strcmp(ins, LHOOK_SELF_PATH ":" LHOOK_PAYLOAD_A ":" LHOOK_HYBRID27_PATH) == 0,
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
    check(ins && strcmp(ins, LHOOK_SELF_PATH ":" LHOOK_PAYLOAD_A ":" LHOOK_HYBRID27_PATH) == 0,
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
    check(src == 0 && strcmp(sbuf, "iPhone12,5") == 0,
          "PID 1 sysctlbyname synthesizes iPhone12,5 when System marker armed");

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
    check(ins && strcmp(ins, LHOOK_SELF_PATH ":" LHOOK_PAYLOAD_A) == 0,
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
    check(ins && strcmp(ins, LHOOK_SELF_PATH ":" LHOOK_PAYLOAD_A ":" LHOOK_HYBRID27_PATH) == 0,
          "roothide active session + <jbroot>/.liter8-hybrid27 injects l8hybrid27.dylib");
    const char *got_root = find_env_value("__LHOOK_ROOT=");
    check(got_root && strcmp(got_root, TEST_JBROOT_PATH) == 0,
          "roothide spawn sets __LHOOK_ROOT to .jbroot-<16HEX>");

    slen = sizeof(sbuf);
    memset(sbuf, 0, sizeof(sbuf));
    check(my_sysctlbyname("hw.jetsam_properties_product_type", sbuf, &slen, NULL, 0) == 0 &&
          strcmp(sbuf, "iPhone12,5") == 0,
          "roothide sysctlbyname synthesizes iPhone12,5 via <jbroot>/.liter8-hybrid27");

    /* 5. Removing <jbroot>/.liter8-hybrid27 disables injection & sysctl immediately */
    unlink(TEST_RH_MARKER_PATH);
    check(hybrid27_should_inject(TEST_JBROOT_PATH) == 0,
          "removing <jbroot>/.liter8-hybrid27 disables hybrid27_should_inject");
    spawn_common(mock_real_spawn, &pid, TEST_ZSH_BIN, NULL, NULL, argv_zsh, clean_env);
    ins = find_env_value("DYLD_INSERT_LIBRARIES=");
    check(ins && strcmp(ins, LHOOK_SELF_PATH ":" LHOOK_PAYLOAD_A) == 0,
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


if __name__ == "__main__":
    test_session_flags()
    test_setuid_and_fairplay_exclusions()
    test_sandbox_boot_session_fallback()
    test_hybrid27_marker_gating()
    test_hybrid27_roothide_dynamic_marker()
