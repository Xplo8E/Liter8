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

        /* FairPlay daemons must be denied by default (without etc/lhook.deny). */
        check("fairplayd denied by default (kDefaultDeny)",
              denied_at("/usr/libexec/fairplayd", jbroot) == 1);
        check("fairplayd.H2 denied by default (kDefaultDeny)",
              denied_at("/usr/libexec/fairplayd.H2", jbroot) == 1);

        /* Custom setuid/setgid temp files (not in kSetuidDeny) must have inject=0 and strip env. */
        assert_stripped_spawn("chmod 04755 temp binary", TEST_SUID_BIN);
        assert_stripped_spawn("chmod 02755 temp binary", TEST_SGID_BIN);
        assert_stripped_spawn("basename sudo", "sudo");
        assert_stripped_spawn("path /var/jb/usr/bin/sudo", "/var/jb/usr/bin/sudo");
        assert_stripped_spawn("basename su", "su");
        assert_stripped_spawn("fairplayd default deny", "/usr/libexec/fairplayd");
        assert_stripped_spawn("fairplayd.H2 default deny", "/usr/libexec/fairplayd.H2");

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
        check("sudo still denied despite lhook.deny override", denied_at("sudo", TEST_JBROOT_PATH) == 1);
        check("su still denied despite lhook.deny override", denied_at("su", TEST_JBROOT_PATH) == 1);
        check("zsh remains allowed with lhook.deny", denied_at(TEST_ZSH_BIN, TEST_JBROOT_PATH) == 0);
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


if __name__ == "__main__":
    test_session_flags()
    test_setuid_and_fairplay_exclusions()
