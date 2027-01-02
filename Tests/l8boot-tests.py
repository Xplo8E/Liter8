#!/usr/bin/env python3
"""Compile the real l8boot on macOS with redirected paths and exercise it.

Covers the SSH PATH links, including what is already sitting in a
world-writable /tmp, and the lhook auto-enable opt-in. Ownership by another
account cannot be produced without root, so ownership is checked against the
running user here and against root on the device.
"""
import os
import pathlib
import shutil
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "device/boothelper/l8boot.c"
SESSION = ROOT / "device/launchdhook"

VALID_JBROOT_1 = ".jbroot-A1B2C3D4E5F60710"
VALID_JBROOT_2 = ".jbroot-1122334455667700"


def c_string_literal(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def test_static_rootless_overrides() -> None:
    with tempfile.TemporaryDirectory(prefix="l8-boot-") as work:
        work = pathlib.Path(work)
        tmp, jb = work / "tmp", work / "jb"
        for d in (tmp, jb / "usr/bin", jb / "usr/sbin"):
            d.mkdir(parents=True)
        usr_bin, usr_sbin = str(jb / "usr/bin"), str(jb / "usr/sbin")
        marker, flag = jb / ".lhook_autoenable", jb / ".lhook_enabled"
        sep_ctkd_marker = jb / ".liter8-sep-ctkd"
        real_act_marker = jb / ".liter8-real-activate"
        icloud_marker = jb / ".liter8-icloud"
        localauth_marker = jb / ".liter8-localauth"
        persona_marker = jb / ".liter8-persona"
        files_marker = jb / ".liter8-files"
        binary = work / "l8boot"
        defines = {
            "L8BOOT_TMP": str(tmp), "L8BOOT_USR_BIN": usr_bin, "L8BOOT_USR_SBIN": usr_sbin,
            "L8BOOT_AUTO_MARKER": str(marker), "LHOOK_ENABLE_PATH": str(flag),
            "L8BOOT_SEP_CTKD_MARKER": str(sep_ctkd_marker),
            "L8BOOT_REAL_ACT_MARKER": str(real_act_marker),
            "L8BOOT_ICLOUD_MARKER": str(icloud_marker),
            "L8BOOT_LOCALAUTH_MARKER": str(localauth_marker),
            "L8BOOT_PERSONA_MARKER": str(persona_marker),
            "L8BOOT_FILES_MARKER": str(files_marker),
            # pid 1 has been up far longer than the settle time, and must never be
            # killed, so the restart is compiled out here.
            "L8BOOT_SB_NAME": "launchd",
        }
        flags = ["-Wall", "-Wextra", "-Werror", "-I", str(SESSION),
                 f"-DL8BOOT_OWNER_UID={os.getuid()}", "-DLHOOK_SESSION_SKIP_UID_CHECK", "-DL8BOOT_RESPRING=0"]
        flags += [f'-D{name}={c_string_literal(value)}' for name, value in defines.items()]
        subprocess.run(["xcrun", "clang", *flags, str(SRC), "-o", str(binary)], check=True)

        def run(mode):
            return subprocess.run([str(binary), mode], capture_output=True, text=True)

        def assert_links():
            assert os.readlink(tmp / "bin") == usr_bin
            assert os.readlink(tmp / "usr/bin") == usr_sbin
            st = (tmp / "usr").lstat()
            assert (tmp / "usr").is_dir() and not (tmp / "usr").is_symlink()
            assert st.st_mode & 0o022 == 0, "/tmp/usr must not be group or other writable"

        def displaced(name):
            return sorted(p.name for p in tmp.glob(f"{name}.liter8-displaced.*"))

        assert run("links").returncode == 0
        assert_links()
        assert run("links").returncode == 0 and "linked" not in run("links").stdout, "second run must be a no-op"
        assert not displaced("bin") and not displaced("usr")

        # Something else at /tmp/bin: a planted file, then a link to the wrong place.
        (tmp / "bin").unlink()
        (tmp / "bin").write_text("planted")
        assert run("links").returncode == 0
        assert_links() is None and len(displaced("bin")) == 1
        (tmp / "bin").unlink()
        (tmp / "bin").symlink_to(work)
        assert run("links").returncode == 0
        assert_links() is None and len(displaced("bin")) == 2

        # /tmp/usr replaced by a link, then by a world-writable directory.
        (tmp / "usr/bin").unlink()
        (tmp / "usr").rmdir()
        (tmp / "usr").symlink_to(work)
        assert run("links").returncode == 0
        assert_links() is None and len(displaced("usr")) == 1
        (tmp / "usr").chmod(0o777)
        assert run("links").returncode == 0
        assert_links() is None and len(displaced("usr")) == 2

        # Auto-enable: only for a well-formed opt-in marker, never otherwise.
        res_absent = run("auto")
        assert res_absent.returncode == 0 and not flag.exists(), "absent marker must not enable"
        assert "iconservicesagent" not in res_absent.stdout
        marker.write_text("")
        marker.chmod(0o666)
        res_writable = run("auto")
        assert res_writable.returncode == 0 and not flag.exists(), "writable marker must not enable"
        assert "iconservicesagent" not in res_writable.stdout
        marker.chmod(0o644)
        out = run("auto").stdout
        assert "injection enabled for this boot" in out, out
        assert "would restart iconservicesagent" in out, f"missing iconservicesagent restart on publish: {out}"
        assert "marker armed, would restart" not in out, f"unexpected daemon restart with no opt-in markers: {out}"
        assert len(flag.read_bytes()) == 36 and flag.stat().st_mode & 0o777 == 0o644
        out_already = run("auto").stdout
        assert "already enabled" in out_already, "second run must not republish"
        assert "iconservicesagent" not in out_already, "must not restart iconservicesagent when already enabled"

        # Opt-in SEP/iCloud/localauth/persona/files daemon restarts: reject group/world-writable
        # and symlink markers, restart only the exact daemons whose trusted markers
        # are armed.
        flag.unlink()
        sep_ctkd_marker.write_text("")
        sep_ctkd_marker.chmod(0o666)
        target_file = work / "real-marker"
        target_file.write_text("")
        target_file.chmod(0o644)
        real_act_marker.symlink_to(target_file)
        localauth_marker.write_text("")
        localauth_marker.chmod(0o620)  # group-writable must be rejected
        out = run("auto").stdout
        assert "injection enabled for this boot" in out, out
        assert "marker armed, would restart" not in out, f"unsafe markers must not trigger restarts: {out}"

        flag.unlink()
        localauth_marker.unlink()
        localauth_marker.symlink_to(target_file)
        out = run("auto").stdout
        assert "injection enabled for this boot" in out, out
        assert "marker armed, would restart" not in out, f"symlink .liter8-localauth must not restart coreauthd: {out}"

        # Armed SEP/iCloud markers without .liter8-localauth must NOT restart coreauthd.
        flag.unlink()
        localauth_marker.unlink()
        sep_ctkd_marker.chmod(0o644)
        real_act_marker.unlink()
        real_act_marker.write_text("")
        real_act_marker.chmod(0o644)
        icloud_marker.write_text("")
        icloud_marker.chmod(0o644)
        out = run("auto").stdout
        for daemon in ("ctkd", "mobileactivationd", "akd", "accountsd"):
            assert f"would restart {daemon}" in out, f"missing {daemon} restart in: {out}"
        assert "coreauthd" not in out, f"coreauthd must not restart without .liter8-localauth: {out}"
        assert "fileproviderd" not in out, f"fileproviderd must not restart without .liter8-files: {out}"

        # Trusted .liter8-localauth restarts coreauthd alongside the existing opt-in daemons,
        # without restarting persona/files daemons while .liter8-persona/.liter8-files are absent.
        flag.unlink()
        localauth_marker.write_text("")
        localauth_marker.chmod(0o644)
        out = run("auto").stdout
        for daemon in ("ctkd", "mobileactivationd", "akd", "accountsd", "coreauthd"):
            assert f"would restart {daemon}" in out, f"missing {daemon} restart in: {out}"
        for daemon in ("installd", "installcoordinationd", "appstored", "fileproviderd"):
            assert daemon not in out, f"{daemon} must not restart without its marker: {out}"

        # Trusted .liter8-localauth alone restarts only coreauthd.
        flag.unlink()
        sep_ctkd_marker.unlink()
        real_act_marker.unlink()
        icloud_marker.unlink()
        out = run("auto").stdout
        assert "would restart coreauthd" in out, f"missing coreauthd restart in: {out}"
        for daemon in ("ctkd", "mobileactivationd", "akd", "accountsd",
                       "installd", "installcoordinationd", "appstored", "fileproviderd"):
            assert daemon not in out, f"unexpected {daemon} restart in: {out}"

        # Reject malformed/symlink/writable .liter8-persona markers.
        localauth_marker.unlink()
        flag.unlink()
        persona_marker.write_text("")
        persona_marker.chmod(0o666)
        out = run("auto").stdout
        assert "injection enabled for this boot" in out, out
        assert "marker armed, would restart" not in out, f"world-writable .liter8-persona must be rejected: {out}"

        flag.unlink()
        persona_marker.chmod(0o620)
        out = run("auto").stdout
        assert "marker armed, would restart" not in out, f"group-writable .liter8-persona must be rejected: {out}"

        flag.unlink()
        persona_marker.unlink()
        persona_marker.mkdir()
        out = run("auto").stdout
        assert "marker armed, would restart" not in out, f"directory .liter8-persona must be rejected: {out}"
        persona_marker.rmdir()

        flag.unlink()
        persona_marker.symlink_to(target_file)
        out = run("auto").stdout
        assert "marker armed, would restart" not in out, f"symlink .liter8-persona must be rejected: {out}"
        persona_marker.unlink()

        # Trusted .liter8-persona alone restarts only installd, installcoordinationd, and appstored.
        flag.unlink()
        persona_marker.write_text("")
        persona_marker.chmod(0o644)
        out = run("auto").stdout
        for daemon in ("installd", "installcoordinationd", "appstored"):
            assert f"would restart {daemon}" in out, f"missing {daemon} restart in: {out}"
        for daemon in ("ctkd", "mobileactivationd", "akd", "accountsd", "coreauthd", "fileproviderd"):
            assert daemon not in out, f"unexpected {daemon} restart in: {out}"

        # Reject malformed/symlink/writable .liter8-files markers.
        persona_marker.unlink()
        flag.unlink()
        files_marker.write_text("")
        files_marker.chmod(0o666)
        out = run("auto").stdout
        assert "marker armed, would restart" not in out, f"world-writable .liter8-files must be rejected: {out}"

        flag.unlink()
        files_marker.chmod(0o620)
        out = run("auto").stdout
        assert "marker armed, would restart" not in out, f"group-writable .liter8-files must be rejected: {out}"

        flag.unlink()
        files_marker.unlink()
        files_marker.mkdir()
        out = run("auto").stdout
        assert "marker armed, would restart" not in out, f"directory .liter8-files must be rejected: {out}"
        files_marker.rmdir()

        flag.unlink()
        files_marker.symlink_to(target_file)
        out = run("auto").stdout
        assert "marker armed, would restart" not in out, f"symlink .liter8-files must be rejected: {out}"
        files_marker.unlink()

        # Trusted .liter8-files alone restarts only fileproviderd (plus iconservicesagent on publish).
        flag.unlink()
        files_marker.write_text("")
        files_marker.chmod(0o644)
        out = run("auto").stdout
        assert "would restart fileproviderd" in out, f"missing fileproviderd restart in: {out}"
        assert "would restart iconservicesagent" in out, f"missing iconservicesagent restart in: {out}"
        for daemon in ("ctkd", "mobileactivationd", "akd", "accountsd",
                       "coreauthd", "installd", "installcoordinationd", "appstored"):
            assert daemon not in out, f"unexpected {daemon} restart in: {out}"

        # Combined: all opt-in markers armed restarts every opted-in daemon.
        flag.unlink()
        sep_ctkd_marker.write_text("")
        sep_ctkd_marker.chmod(0o644)
        real_act_marker.write_text("")
        real_act_marker.chmod(0o644)
        icloud_marker.write_text("")
        icloud_marker.chmod(0o644)
        localauth_marker.write_text("")
        localauth_marker.chmod(0o644)
        persona_marker.write_text("")
        persona_marker.chmod(0o644)
        out = run("auto").stdout
        for daemon in ("ctkd", "mobileactivationd", "akd", "accountsd",
                       "coreauthd", "installd", "installcoordinationd", "appstored",
                       "fileproviderd", "iconservicesagent"):
            assert f"would restart {daemon}" in out, f"missing {daemon} restart in: {out}"


def test_dynamic_dual_mode_roothide_and_rootless() -> None:
    with tempfile.TemporaryDirectory(prefix="l8-boot-dual-") as work:
        work = pathlib.Path(work)
        tmp = work / "tmp"
        var_jb = work / "private/var/jb"
        apps = work / "private/var/containers/Bundle/Application"
        tmp.mkdir(parents=True)
        apps.mkdir(parents=True)

        binary = work / "l8boot_dual"
        flags = [
            "-Wall",
            "-Wextra",
            "-Werror",
            "-I", str(SESSION),
            f"-DL8BOOT_TMP={c_string_literal(str(tmp))}",
            f"-DL8BOOT_OWNER_UID={os.getuid()}", "-DLHOOK_SESSION_SKIP_UID_CHECK",
            "-DL8BOOT_RESPRING=0",
            f"-DL8BOOT_SB_NAME={c_string_literal('launchd')}",
            f"-DL8_JBROOT_VAR_JB_PATH={c_string_literal(str(var_jb))}",
            f"-DL8_JBROOT_APPS_DIR={c_string_literal(str(apps))}",
            "-DL8_JBROOT_SKIP_UID_CHECK",
        ]
        subprocess.run(["xcrun", "clang", *flags, str(SRC), "-o", str(binary)], check=True)

        def run(mode):
            return subprocess.run([str(binary), mode], capture_output=True, text=True)

        # 1. Neither rootless nor roothide present (ENOENT): links fails closed, auto is no-op.
        res_empty_links = run("links")
        assert res_empty_links.returncode != 0, "links must fail closed when no jbroot exists"
        assert not (tmp / "bin").exists() and not (tmp / "bin").is_symlink()
        res_empty_auto = run("auto")
        assert res_empty_auto.returncode == 0, res_empty_auto.stderr

        # 2. RootHide mode: links skips /tmp/bin and /tmp/usr/bin and cleans pre-existing symlinks.
        jbroot = apps / VALID_JBROOT_1
        (jbroot / "usr/bin").mkdir(parents=True)
        (jbroot / "usr/sbin").mkdir(parents=True)

        res_rh_links = run("links")
        assert res_rh_links.returncode == 0, res_rh_links.stdout + res_rh_links.stderr
        assert not (tmp / "bin").exists() and not (tmp / "bin").is_symlink()
        assert not (tmp / "usr").exists() and not (tmp / "usr").is_symlink()

        # Pre-existing symlinks at /tmp/bin and /tmp/usr/bin must be removed.
        (tmp / "bin").symlink_to(jbroot / "usr/bin")
        (tmp / "usr").mkdir()
        (tmp / "usr/bin").symlink_to("/nonexistent/stale")
        res_rh_clean = run("links")
        assert res_rh_clean.returncode == 0, res_rh_clean.stdout + res_rh_clean.stderr
        assert not (tmp / "bin").exists() and not (tmp / "bin").is_symlink()
        assert not (tmp / "usr/bin").exists() and not (tmp / "usr/bin").is_symlink()

        # Non-symlink regular files/dirs at /tmp/bin and /tmp/usr/bin must NOT be blown away.
        (tmp / "bin").write_text("keep-file")
        (tmp / "usr/bin").mkdir()
        res_rh_keep = run("links")
        assert res_rh_keep.returncode == 0, res_rh_keep.stdout + res_rh_keep.stderr
        assert (tmp / "bin").is_file() and (tmp / "bin").read_text() == "keep-file"
        assert (tmp / "usr/bin").is_dir() and not (tmp / "usr/bin").is_symlink()
        (tmp / "bin").unlink()
        (tmp / "usr/bin").rmdir()
        (tmp / "usr").rmdir()

        # Symlink at /tmp/usr must NOT be traversed to unlink an outside bin symlink.
        outside = work / "outside"
        outside.mkdir()
        (outside / "bin").symlink_to("/some/target")
        (tmp / "usr").symlink_to(outside)
        res_rh_no_traverse = run("links")
        assert res_rh_no_traverse.returncode == 0, res_rh_no_traverse.stdout + res_rh_no_traverse.stderr
        assert (outside / "bin").is_symlink(), "must not traverse /tmp/usr symlink"
        (tmp / "usr").unlink()

        # 3. RootHide auto: resolves .lhook_autoenable, .lhook_enabled, and opt-in markers under <jbroot>.
        rh_auto = jbroot / ".lhook_autoenable"
        rh_flag = jbroot / ".lhook_enabled"
        assert run("auto").returncode == 0 and not rh_flag.exists()

        rh_auto.write_text("")
        rh_auto.chmod(0o644)
        (jbroot / ".liter8-sep-ctkd").write_text("")
        (jbroot / ".liter8-sep-ctkd").chmod(0o644)
        (jbroot / ".liter8-real-activate").write_text("")
        (jbroot / ".liter8-real-activate").chmod(0o644)
        (jbroot / ".liter8-icloud").write_text("")
        (jbroot / ".liter8-icloud").chmod(0o644)
        (jbroot / ".liter8-localauth").write_text("")
        (jbroot / ".liter8-localauth").chmod(0o644)
        (jbroot / ".liter8-persona").write_text("")
        (jbroot / ".liter8-persona").chmod(0o644)
        (jbroot / ".liter8-roothide-hooks").write_text("")
        (jbroot / ".liter8-roothide-hooks").chmod(0o644)
        (jbroot / ".liter8-cfprefsd-hook").write_text("")
        (jbroot / ".liter8-cfprefsd-hook").chmod(0o644)
        # Plant a stale /tmp/bin symlink to verify auto also cleans it in roothide mode.
        (tmp / "bin").symlink_to(jbroot / "usr/bin")

        out = run("auto").stdout
        assert "injection enabled for this boot" in out, out
        assert len(rh_flag.read_bytes()) == 36 and rh_flag.stat().st_mode & 0o777 == 0o644
        assert not (tmp / "bin").exists() and not (tmp / "bin").is_symlink()
        for daemon in ("ctkd", "mobileactivationd", "akd", "accountsd",
                       "coreauthd", "installd", "installcoordinationd", "appstored",
                       "lsd", "cfprefsd", "iconservicesagent"):
            assert f"would restart {daemon}" in out, f"missing {daemon} in: {out}"
        assert "fileproviderd" not in out, f"fileproviderd must not restart without .liter8-files: {out}"
        assert "already enabled" in run("auto").stdout

        # Armed .liter8-files in RootHide mode restarts fileproviderd on publish.
        rh_flag.unlink()
        (jbroot / ".liter8-files").write_text("")
        (jbroot / ".liter8-files").chmod(0o644)
        out_rh_files = run("auto").stdout
        assert "would restart fileproviderd" in out_rh_files, f"missing fileproviderd in: {out_rh_files}"
        assert "would restart iconservicesagent" in out_rh_files, out_rh_files

        # 4. Mixed-mode conflict (var/jb + .jbroot-*): fail closed without creating links or flags.
        (var_jb / "usr/bin").mkdir(parents=True)
        (var_jb / "usr/sbin").mkdir(parents=True)
        (var_jb / ".lhook_autoenable").write_text("")
        (var_jb / ".lhook_autoenable").chmod(0o644)
        rh_flag.unlink()
        res_mixed_links = run("links")
        assert res_mixed_links.returncode != 0, "mixed-mode links must fail closed"
        assert not (tmp / "bin").exists() and not (tmp / "bin").is_symlink()
        res_mixed_auto = run("auto")
        assert not rh_flag.exists() and not (var_jb / ".lhook_enabled").exists(), (
            f"mixed-mode auto must not arm flags: {res_mixed_auto.stdout}"
        )

        # 5. Rootless mode via dynamic discovery: remove .jbroot-*, keep var/jb.
        shutil.rmtree(jbroot)
        # Even if RootHide-only markers are manually dropped under /var/jb, rootless
        # mode must NOT restart lsd or cfprefsd.
        (var_jb / ".liter8-roothide-hooks").write_text("")
        (var_jb / ".liter8-roothide-hooks").chmod(0o644)
        (var_jb / ".liter8-cfprefsd-hook").write_text("")
        (var_jb / ".liter8-cfprefsd-hook").chmod(0o644)
        res_rl_links = run("links")
        assert res_rl_links.returncode == 0, res_rl_links.stdout + res_rl_links.stderr
        assert os.readlink(tmp / "bin") == str(var_jb / "usr/bin")
        assert os.readlink(tmp / "usr/bin") == str(var_jb / "usr/sbin")
        out_rl = run("auto").stdout
        assert "injection enabled for this boot" in out_rl, out_rl
        assert "would restart lsd" not in out_rl, out_rl
        assert "would restart cfprefsd" not in out_rl, out_rl
        assert "would restart iconservicesagent" in out_rl, out_rl
        assert "fileproviderd" not in out_rl, out_rl
        assert len((var_jb / ".lhook_enabled").read_bytes()) == 36
        (var_jb / ".lhook_enabled").unlink()
        (var_jb / ".liter8-files").write_text("")
        (var_jb / ".liter8-files").chmod(0o644)
        out_rl_files = run("auto").stdout
        assert "would restart fileproviderd" in out_rl_files, out_rl_files


SUID_HARNESS_C = r"""
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/param.h>
#include <unistd.h>

static int g_statfs_calls = 0;
static int g_statfs_fail = 0;
static uint32_t g_flags = 0;
static uint32_t g_after_flags = 0;
static int g_mount_calls = 0;
static int g_mount_rc = 0;
static int g_mount_updates_flags = 1;
static char g_last_mount_opts[128] = {0};
static char g_last_mount_target[1024] = {0};
static int g_last_argc = 0;
static char g_last_args[8][256];

static int mock_statfs(const char *path, struct statfs *buf) {
    if (strcmp(path, L8BOOT_VAR_MOUNT) != 0) {
        errno = ENOENT;
        return -1;
    }
    g_statfs_calls++;
    if (g_statfs_fail) {
        errno = ENOENT;
        return -1;
    }
    memset(buf, 0, sizeof(*buf));
    buf->f_flags = g_flags;
    return 0;
}

static int mock_run_mount(char *const argv[]) {
    g_mount_calls++;
    g_last_argc = 0;
    for (int i = 0; argv[i] != NULL && i < 8; i++) {
        snprintf(g_last_args[i], sizeof(g_last_args[i]), "%s", argv[i]);
        g_last_argc++;
    }
    if (g_last_argc >= 5) {
        snprintf(g_last_mount_opts, sizeof(g_last_mount_opts), "%s", g_last_args[3]);
        snprintf(g_last_mount_target, sizeof(g_last_mount_target), "%s", g_last_args[4]);
    }
    if (g_mount_updates_flags) {
        g_flags = g_after_flags;
    }
    return g_mount_rc;
}

#define L8BOOT_NO_MAIN 1
#define L8BOOT_STATFS mock_statfs
#define L8BOOT_RUN_MOUNT mock_run_mount
#include "l8boot.c"

static int fail(const char *msg) {
    fprintf(stderr, "FAIL: %s\n", msg);
    return 1;
}

static void reset_state(uint32_t initial_flags, uint32_t post_flags, int mount_rc) {
    g_statfs_calls = 0;
    g_statfs_fail = 0;
    g_flags = initial_flags;
    g_after_flags = post_flags;
    g_mount_calls = 0;
    g_mount_rc = mount_rc;
    g_mount_updates_flags = 1;
    memset(g_last_mount_opts, 0, sizeof(g_last_mount_opts));
    memset(g_last_mount_target, 0, sizeof(g_last_mount_target));
    g_last_argc = 0;
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;

    if (strcmp(argv[1], "already_suid") == 0) {
        reset_state(MNT_NODEV | MNT_NOATIME | MNT_CPROTECT | MNT_DONTBROWSE, 0, 0);
        char *suid_argv[] = { "l8boot", "suid", NULL };
        if (l8boot_main(2, suid_argv) != 0) return fail("already_suid should exit 0");
        if (g_mount_calls != 0) return fail("already_suid must not call mount");
        return 0;
    }

    if (strcmp(argv[1], "preserve_flags") == 0) {
        uint32_t initial = MNT_NOSUID | MNT_NODEV | MNT_NOATIME | MNT_CPROTECT | MNT_DONTBROWSE;
        uint32_t cleared = MNT_NODEV | MNT_NOATIME | MNT_CPROTECT | MNT_DONTBROWSE;
        reset_state(initial, cleared, 0);
        char *suid_argv[] = { "l8boot", "suid", NULL };
        if (l8boot_main(2, suid_argv) != 0) return fail("preserve_flags suid should exit 0");
        if (g_mount_calls != 1) return fail("expected 1 mount call");
        if (g_last_argc != 5 ||
            strcmp(g_last_args[0], "mount") != 0 ||
            strcmp(g_last_args[1], "-u") != 0 ||
            strcmp(g_last_args[2], "-o") != 0 ||
            strcmp(g_last_args[3], "suid,nodev,noatime,nobrowse,protect") != 0 ||
            strcmp(g_last_args[4], L8BOOT_VAR_MOUNT) != 0) {
            return fail("mount argv mismatch");
        }
        /* Second invocation must be an idempotent no-op. */
        if (l8boot_main(2, suid_argv) != 0) return fail("second suid should exit 0");
        if (g_mount_calls != 1) return fail("second suid must be a no-op");
        return 0;
    }

    if (strcmp(argv[1], "preserve_noexec_ro") == 0) {
        uint32_t initial = MNT_NOSUID | MNT_NOEXEC | MNT_RDONLY;
        uint32_t cleared = MNT_NOEXEC | MNT_RDONLY;
        reset_state(initial, cleared, 0);
        char *suid_argv[] = { "l8boot", "suid", NULL };
        if (l8boot_main(2, suid_argv) != 0) return fail("noexec/ro suid should exit 0");
        if (strcmp(g_last_mount_opts, "suid,noexec,ro") != 0) {
            return fail("expected suid,noexec,ro options");
        }
        return 0;
    }

    if (strcmp(argv[1], "nodev_lost_warn") == 0) {
        uint32_t initial = MNT_NOSUID | MNT_NODEV;
        reset_state(initial, 0, 0);
        char *suid_argv[] = { "l8boot", "suid", NULL };
        if (l8boot_main(2, suid_argv) != 0) return fail("nodev lost still cleared nosuid");
        return 0;
    }

    if (strcmp(argv[1], "mount_fail_suid") == 0) {
        uint32_t initial = MNT_NOSUID | MNT_NODEV | MNT_CPROTECT;
        reset_state(initial, initial, 1);
        char *suid_argv[] = { "l8boot", "suid", NULL };
        if (l8boot_main(2, suid_argv) != 1) return fail("failed remount must exit 1 for suid subcommand");
        if (g_mount_calls != 1) return fail("expected 1 mount call");
        return 0;
    }

    if (strcmp(argv[1], "mount_fail_auto") == 0) {
        uint32_t initial = MNT_NOSUID | MNT_NODEV | MNT_CPROTECT;
        reset_state(initial, initial, 1);
        char *auto_argv[] = { "l8boot", "auto", NULL };
        if (l8boot_main(2, auto_argv) != 0) return fail("mount failure must not abort l8boot auto");
        if (g_mount_calls != 1) return fail("auto should attempt ensure_var_suid once");
        return 0;
    }

    if (strcmp(argv[1], "mount_fail_normal") == 0) {
        uint32_t initial = MNT_NOSUID | MNT_NODEV;
        reset_state(initial, initial, 1);
        char *norm_argv[] = { "l8boot", NULL };
        int rc = l8boot_main(1, norm_argv);
        if (rc != 0) return fail("mount failure must not abort normal boot l8boot");
        if (g_mount_calls != 1) return fail("normal boot must invoke ensure_var_suid before fork");
        return 0;
    }

    if (strcmp(argv[1], "statfs_fail") == 0) {
        reset_state(0, 0, 0);
        g_statfs_fail = 1;
        char *suid_argv[] = { "l8boot", "suid", NULL };
        if (l8boot_main(2, suid_argv) != 1) return fail("statfs failure must exit 1 for suid");
        char *auto_argv[] = { "l8boot", "auto", NULL };
        if (l8boot_main(2, auto_argv) != 0) return fail("statfs failure must not abort auto");
        return 0;
    }

    return 2;
}
"""


SUID_SPAWN_HARNESS_C = r"""
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/param.h>
#include <unistd.h>

static int state_statfs(const char *path, struct statfs *buf) {
    if (strcmp(path, L8BOOT_VAR_MOUNT) != 0) {
        errno = ENOENT;
        return -1;
    }
    FILE *f = fopen(TEST_FLAGS_FILE, "r");
    if (!f) {
        errno = ENOENT;
        return -1;
    }
    unsigned long flags = 0;
    int scanned = fscanf(f, "%lx", &flags);
    fclose(f);
    if (scanned != 1) {
        errno = EIO;
        return -1;
    }
    memset(buf, 0, sizeof(*buf));
    buf->f_flags = (uint32_t)flags;
    return 0;
}

#define L8BOOT_NO_MAIN 1
#define L8BOOT_STATFS state_statfs
#include "l8boot.c"

int main(int argc, char **argv) {
    return l8boot_main(argc, argv);
}
"""


def test_ensure_var_suid() -> None:
    with tempfile.TemporaryDirectory(prefix="l8-boot-suid-") as work:
        work = pathlib.Path(work)
        tmp = work / "tmp"
        jb = work / "private/var/jb"
        apps = work / "private/var/containers/Bundle/Application"
        var_mount = work / "var_mount"
        for d in (tmp, jb / "usr/bin", jb / "usr/sbin", apps, var_mount):
            d.mkdir(parents=True)

        harness_c = work / "suid_harness.c"
        harness_c.write_text(SUID_HARNESS_C)
        harness_bin = work / "suid_harness"
        common_flags = [
            "-Wall", "-Wextra", "-Werror",
            "-I", str(SESSION),
            "-I", str(SRC.parent),
            f"-DL8BOOT_TMP={c_string_literal(str(tmp))}",
            f"-DL8BOOT_VAR_MOUNT={c_string_literal(str(var_mount))}",
            f"-DL8BOOT_OWNER_UID={os.getuid()}", "-DLHOOK_SESSION_SKIP_UID_CHECK",
            "-DL8BOOT_RESPRING=0",
            f"-DL8BOOT_SB_NAME={c_string_literal('launchd')}",
            f"-DL8_JBROOT_VAR_JB_PATH={c_string_literal(str(jb))}",
            f"-DL8_JBROOT_APPS_DIR={c_string_literal(str(apps))}",
            "-DL8_JBROOT_SKIP_UID_CHECK",
        ]
        subprocess.run(["xcrun", "clang", *common_flags, str(harness_c), "-o", str(harness_bin)], check=True)

        def run_case(case: str) -> subprocess.CompletedProcess:
            return subprocess.run([str(harness_bin), case], capture_output=True, text=True)

        # 1. Already-suid mount -> idempotent no-op.
        r1 = run_case("already_suid")
        assert r1.returncode == 0, r1.stdout + r1.stderr

        # 2. MNT_NOSUID | MNT_NODEV | MNT_NOATIME | MNT_CPROTECT | MNT_DONTBROWSE
        #    passes -u -o suid,nodev,noatime,nobrowse,protect and logs old/new flags.
        r2 = run_case("preserve_flags")
        assert r2.returncode == 0, r2.stdout + r2.stderr
        assert "suid,nodev,noatime,nobrowse,protect" in r2.stdout, r2.stdout
        assert "old_flags=" in r2.stdout and "exit=0" in r2.stdout and "new_flags=" in r2.stdout, r2.stdout
        assert "WARNING" not in r2.stdout, r2.stdout

        # 3. MNT_NOEXEC | MNT_RDONLY preservation.
        r3 = run_case("preserve_noexec_ro")
        assert r3.returncode == 0, r3.stdout + r3.stderr
        assert "suid,noexec,ro" in r3.stdout, r3.stdout

        # 4. Warning when MNT_NODEV is lost.
        r4 = run_case("nodev_lost_warn")
        assert r4.returncode == 0, r4.stdout + r4.stderr
        assert "WARNING: MNT_NODEV was lost" in r4.stdout, r4.stdout

        # 5. Mount failure: suid exits non-zero (verified inside harness), auto & normal boot continue non-fatally.
        r5 = run_case("mount_fail_suid")
        assert r5.returncode == 0, r5.stdout + r5.stderr
        assert "old_flags=" in r5.stdout and "exit=1" in r5.stdout and "new_flags=" in r5.stdout, r5.stdout
        assert "WARNING: MNT_NOSUID remained set" in r5.stdout, r5.stdout

        auto_marker = jb / ".lhook_autoenable"
        flag = jb / ".lhook_enabled"
        auto_marker.write_text("")
        auto_marker.chmod(0o644)
        r6 = run_case("mount_fail_auto")
        assert r6.returncode == 0, r6.stdout + r6.stderr
        assert flag.is_file(), "mount failure must not prevent l8boot auto from enabling"
        assert "WARNING: MNT_NOSUID remained set" in r6.stdout, r6.stdout

        auto_marker.unlink()
        flag.unlink()
        r7 = run_case("mount_fail_normal")
        assert r7.returncode == 0, r7.stdout + r7.stderr
        assert os.readlink(tmp / "bin") == str(jb / "usr/bin")
        assert "WARNING: MNT_NOSUID remained set" in r7.stdout, r7.stdout

        # 6. statfs failure: suid exits non-zero, auto still runs non-fatally.
        auto_marker.write_text("")
        auto_marker.chmod(0o644)
        r8 = run_case("statfs_fail")
        assert r8.returncode == 0, r8.stdout + r8.stderr
        assert "statfs(" in r8.stdout and "failed:" in r8.stdout, r8.stdout
        assert flag.is_file(), "statfs failure must not abort l8boot auto"

        # 7. Real posix_spawn + waitpid path via L8BOOT_MOUNT_BIN.
        flags_file = work / "flags.hex"
        argv_log = work / "mount_argv.txt"
        fake_mount = work / "fake_mount"
        fake_mount_c = work / "fake_mount.c"
        fake_mount_c.write_text(
            '#include <stdio.h>\n'
            '#include <stdlib.h>\n'
            '#include <string.h>\n'
            'int main(int argc, char **argv) {\n'
            '    FILE *log = fopen(getenv("TEST_ARGV_LOG"), "w");\n'
            '    for (int i = 0; i < argc; i++) fprintf(log, "%s\\n", argv[i]);\n'
            '    fclose(log);\n'
            '    const char *mode = getenv("TEST_MOUNT_MODE");\n'
            '    if (mode && strcmp(mode, "fail") == 0) return 1;\n'
            '    FILE *f = fopen(getenv("TEST_FLAGS_FILE"), "w");\n'
            '    fprintf(f, "%s\\n", getenv("TEST_NEW_FLAGS"));\n'
            '    fclose(f);\n'
            '    return 0;\n'
            '}\n'
        )
        subprocess.run(["xcrun", "clang", "-Wall", "-Wextra", "-Werror",
                        str(fake_mount_c), "-o", str(fake_mount)], check=True)

        spawn_c = work / "suid_spawn.c"
        spawn_c.write_text(SUID_SPAWN_HARNESS_C)
        spawn_bin = work / "suid_spawn"
        subprocess.run([
            "xcrun", "clang", *common_flags,
            f"-DL8BOOT_MOUNT_BIN={c_string_literal(str(fake_mount))}",
            f"-DTEST_FLAGS_FILE={c_string_literal(str(flags_file))}",
            str(spawn_c), "-o", str(spawn_bin),
        ], check=True)

        # MNT_NOSUID(0x8) | MNT_NODEV(0x10) | MNT_CPROTECT(0x80) | MNT_DONTBROWSE(0x100000) | MNT_NOATIME(0x10000000)
        nosuid_flags = 0x10100098
        suid_flags = 0x10100090
        flags_file.write_text(f"{nosuid_flags:x}\n")
        env = os.environ.copy()
        env["TEST_ARGV_LOG"] = str(argv_log)
        env["TEST_FLAGS_FILE"] = str(flags_file)
        env["TEST_NEW_FLAGS"] = f"{suid_flags:x}"
        env["TEST_MOUNT_MODE"] = "ok"
        rs1 = subprocess.run([str(spawn_bin), "suid"], env=env, capture_output=True, text=True)
        assert rs1.returncode == 0, rs1.stdout + rs1.stderr
        recorded = argv_log.read_text().splitlines()
        assert recorded == ["mount", "-u", "-o", "suid,nodev,noatime,nobrowse,protect", str(var_mount)], recorded

        # Real waitpid exit=1 path
        flags_file.write_text(f"{nosuid_flags:x}\n")
        env["TEST_MOUNT_MODE"] = "fail"
        rs2 = subprocess.run([str(spawn_bin), "suid"], env=env, capture_output=True, text=True)
        assert rs2.returncode == 1, rs2.stdout + rs2.stderr
        assert "exit=1" in rs2.stdout and "WARNING: MNT_NOSUID remained set" in rs2.stdout, rs2.stdout

        # Real posix_spawn ENOENT path (missing mount binary)
        missing_bin = work / "suid_spawn_missing"
        subprocess.run([
            "xcrun", "clang", *common_flags,
            f"-DL8BOOT_MOUNT_BIN={c_string_literal(str(work / 'no_such_mount'))}",
            f"-DTEST_FLAGS_FILE={c_string_literal(str(flags_file))}",
            str(spawn_c), "-o", str(missing_bin),
        ], check=True)
        flag.unlink()
        rs3 = subprocess.run([str(missing_bin), "suid"], capture_output=True, text=True)
        assert rs3.returncode == 1, rs3.stdout + rs3.stderr
        assert "posix_spawn(" in rs3.stdout, rs3.stdout
        rs4 = subprocess.run([str(missing_bin), "auto"], capture_output=True, text=True)
        assert rs4.returncode == 0 and flag.is_file(), rs4.stdout + rs4.stderr


def test_irisin_daemon_bootstrap() -> None:
    """Verify wiki.qaq.irisind bootstrap runs early in auto_enable, passes exact
    JSON payload + DISABLE_TWEAKS=1, rejects symlinks/group-writable files, and
    remains fail-soft on non-zero exit."""
    with tempfile.TemporaryDirectory(prefix="l8-boot-irisin-") as work:
        work = pathlib.Path(work).resolve()
        tmp = work / "tmp"
        var_jb = work / "var/jb"
        apps = work / "apps"
        jbroot = apps / VALID_JBROOT_1
        for d in (tmp, jbroot / "usr/bin", jbroot / "usr/sbin",
                  jbroot / "Library/LaunchDaemons", jbroot / "usr/libexec"):
            d.mkdir(parents=True)
        (var_jb.parent).mkdir(parents=True, exist_ok=True)

        binary = work / "l8boot_irisin"
        defines = {
            "L8BOOT_TMP": str(tmp),
            "L8_JBROOT_VAR_JB_PATH": str(var_jb),
            "L8_JBROOT_APPS_DIR": str(apps),
            "L8BOOT_SB_NAME": "launchd",
        }
        flags = ["-Wall", "-Wextra", "-Werror", "-I", str(SESSION),
                 f"-DL8BOOT_OWNER_UID={os.getuid()}", "-DLHOOK_SESSION_SKIP_UID_CHECK", "-DL8BOOT_RESPRING=0",
                 "-DL8_JBROOT_SKIP_UID_CHECK"]
        flags += [f"-D{name}={c_string_literal(value)}" for name, value in defines.items()]
        subprocess.run(["xcrun", "clang", *flags, str(SRC), "-o", str(binary)], check=True)

        def run(mode: str) -> subprocess.CompletedProcess:
            return subprocess.run([str(binary), mode], capture_output=True, text=True)

        # 1. Absent plist/binary -> quiet no-op, exit 0
        res_absent = run("auto")
        assert res_absent.returncode == 0, res_absent.stdout + res_absent.stderr
        assert "irisind" not in res_absent.stdout, res_absent.stdout

        # 2. Trusted plist + executable irisin-install -> spawns even without .lhook_autoenable
        trace = work / "irisin-trace.log"
        plist = jbroot / "Library/LaunchDaemons/wiki.qaq.irisind.plist"
        plist.write_text("<plist><dict><key>Label</key><string>wiki.qaq.irisind</string></dict></plist>\n")
        plist.chmod(0o644)

        installer = jbroot / "usr/libexec/irisin-install"
        installer.write_text(
            f"#!/bin/sh\npayload=$(cat)\nprintf '%s|%s\\n' \"$DISABLE_TWEAKS\" \"$payload\" >> '{trace}'\n"
        )
        installer.chmod(0o755)

        res_ok = run("auto")
        assert res_ok.returncode == 0, res_ok.stdout + res_ok.stderr
        assert "bootstrapped wiki.qaq.irisind" in res_ok.stdout, res_ok.stdout
        assert trace.read_text() == '1|{"bootstrapIrisinDaemon":{}}\n', repr(trace.read_text())

        # 3. Symlink irisin-install -> refused, does not spawn stub, exit 0
        trace.unlink()
        evil = work / "evil-target"
        evil.write_text(f"#!/bin/sh\necho PWNED >> '{trace}'\n")
        evil.chmod(0o755)
        installer.unlink()
        installer.symlink_to(evil)
        res_sym = run("auto")
        assert res_sym.returncode == 0, res_sym.stdout + res_sym.stderr
        assert "untrusted" in res_sym.stdout and not trace.exists(), res_sym.stdout

        # 4. Group/world-writable plist -> refused, does not spawn stub, exit 0
        installer.unlink()
        installer.write_text(f"#!/bin/sh\necho RUN >> '{trace}'\n")
        installer.chmod(0o755)
        plist.chmod(0o664)
        res_mode = run("auto")
        assert res_mode.returncode == 0, res_mode.stdout + res_mode.stderr
        assert "untrusted" in res_mode.stdout and not trace.exists(), res_mode.stdout

        # 5. Non-zero irisin-install exit -> fail-soft; auto-enable still completes cleanly
        plist.chmod(0o644)
        installer.write_text("#!/bin/sh\nexit 42\n")
        installer.chmod(0o755)
        auto_marker = jbroot / ".lhook_autoenable"
        auto_marker.write_text("")
        auto_marker.chmod(0o644)
        res_failsoft = run("auto")
        assert res_failsoft.returncode == 0, res_failsoft.stdout + res_failsoft.stderr
        assert "exited with status 42 (non-fatal)" in res_failsoft.stdout, res_failsoft.stdout
        assert "injection enabled for this boot" in res_failsoft.stdout, res_failsoft.stdout
        assert (jbroot / ".lhook_enabled").is_file()

        # 6. Strict root-ownership check rejects uid != 0 on irisin-install / plist
        if os.geteuid() != 0:
            trace.unlink(missing_ok=True)
            (jbroot / ".lhook_enabled").unlink(missing_ok=True)
            installer.write_text(f"#!/bin/sh\necho PWNED >> '{trace}'\n")
            installer.chmod(0o755)
            strict_bin = work / "l8boot_irisin_strict"
            strict_flags = ["-Wall", "-Wextra", "-Werror", "-I", str(SESSION),
                            "-DL8BOOT_OWNER_UID=0", "-DL8BOOT_RESPRING=0",
                            "-DL8_JBROOT_SKIP_UID_CHECK"]
            strict_flags += [f"-D{name}={c_string_literal(value)}" for name, value in defines.items()]
            subprocess.run(["xcrun", "clang", *strict_flags, str(SRC), "-o", str(strict_bin)], check=True)
            res_strict = subprocess.run([str(strict_bin), "auto"], capture_output=True, text=True)
            assert res_strict.returncode == 0, res_strict.stdout + res_strict.stderr
            assert "untrusted" in res_strict.stdout and not trace.exists(), res_strict.stdout


def test_jbroot_launchdaemons_bootstrap() -> None:
    """Verify l8boot bootstraps trusted jbroot LaunchDaemons (e.g. wiki.qaq.ighostvtd.plist)."""
    with tempfile.TemporaryDirectory(prefix="l8-boot-ld-") as work:
        work = pathlib.Path(work)
        tmp = work / "tmp"
        apps = work / "Bundle/Application"
        jbroot = apps / VALID_JBROOT_1
        ld_dir = jbroot / "Library/LaunchDaemons"
        usr_bin = jbroot / "usr/bin"
        for d in (tmp, ld_dir, usr_bin, jbroot / "usr/sbin"):
            d.mkdir(parents=True)

        trace = work / "launchctl.trace"
        fake_launchctl = usr_bin / "launchctl"
        fake_launchctl.write_text(
            "#!/bin/sh\n"
            f"printf '%s|%s\\n' \"$DISABLE_TWEAKS\" \"$*\" >> '{trace}'\n"
            "case \"$*\" in\n"
            "  *fail.plist) exit 37 ;;\n"
            "esac\n"
            "exit 0\n"
        )
        fake_launchctl.chmod(0o755)

        igh_plist = ld_dir / "wiki.qaq.ighostvtd.plist"
        igh_plist.write_text("<plist/>")
        igh_plist.chmod(0o644)

        # Irisin plist must be skipped here (handled by bootstrap_irisin_daemon).
        irisin_plist = ld_dir / "wiki.qaq.irisind.plist"
        irisin_plist.write_text("<plist/>")
        irisin_plist.chmod(0o644)

        # World-writable plist and symlink must be skipped as untrusted.
        bad_plist = ld_dir / "untrusted.plist"
        bad_plist.write_text("<plist/>")
        bad_plist.chmod(0o666)
        sym_plist = ld_dir / "symlink.plist"
        sym_plist.symlink_to(igh_plist)

        # Non-zero exit from one plist must be fail-soft and not abort others.
        fail_plist = ld_dir / "fail.plist"
        fail_plist.write_text("<plist/>")
        fail_plist.chmod(0o644)

        binary = work / "l8boot_ld"
        defines = {
            "L8BOOT_TMP": str(tmp),
            "L8_JBROOT_APPS_DIR": str(apps),
            "L8_JBROOT_ROOTLESS_PATH": str(work / "no_var_jb"),
            "L8BOOT_SB_NAME": "launchd",
        }
        flags = ["-Wall", "-Wextra", "-Werror", "-I", str(SESSION),
                 f"-DL8BOOT_OWNER_UID={os.getuid()}", "-DLHOOK_SESSION_SKIP_UID_CHECK", "-DL8BOOT_RESPRING=0",
                 "-DL8_JBROOT_SKIP_UID_CHECK"]
        flags += [f"-D{name}={c_string_literal(value)}" for name, value in defines.items()]
        subprocess.run(["xcrun", "clang", *flags, str(SRC), "-o", str(binary)], check=True)

        res = subprocess.run([str(binary), "auto"], capture_output=True, text=True)
        assert res.returncode == 0, res.stdout + res.stderr
        assert "bootstrapped LaunchDaemon wiki.qaq.ighostvtd.plist" in res.stdout, res.stdout
        assert "launchctl bootstrap fail.plist exited with status 37 (non-fatal)" in res.stdout, res.stdout
        assert "untrusted" in res.stdout, res.stdout
        lines = trace.read_text().splitlines()
        assert any(l == f"1|bootstrap system {igh_plist}" for l in lines), lines
        assert any(l == f"1|bootstrap system {fail_plist}" for l in lines), lines
        assert not any("wiki.qaq.irisind.plist" in l for l in lines), lines
        assert not any("untrusted.plist" in l for l in lines), lines
        assert not any("symlink.plist" in l for l in lines), lines


def test_ios_sdk_compile() -> None:
    sdk_probe = subprocess.run(
        ["xcrun", "--sdk", "iphoneos", "--show-sdk-path"],
        capture_output=True, text=True,
    )
    if sdk_probe.returncode != 0 or not sdk_probe.stdout.strip():
        raise AssertionError("iPhoneOS SDK required to test l8boot.c")
    sdk = sdk_probe.stdout.strip()
    with tempfile.TemporaryDirectory(prefix="l8-boot-ios-") as work:
        out_bin = pathlib.Path(work) / "l8boot"
        subprocess.run([
            "xcrun", "clang", "-isysroot", sdk,
            "-arch", "arm64", "-arch", "arm64e",
            "-miphoneos-version-min=15.0", "-O2", "-Wall", "-Wextra", "-Werror",
            "-I", str(SESSION), str(SRC), "-o", str(out_bin),
        ], check=True)
        archs = subprocess.run(["lipo", "-archs", str(out_bin)], capture_output=True, text=True, check=True).stdout.split()
        assert "arm64" in archs and "arm64e" in archs, archs


def test_post_install_hooks_roothide_and_rootless() -> None:
    """Verify l8boot runs trusted roothide-fixlinks + tweaksign post-mount in
    order with DISABLE_TWEAKS=1 before irisin-install, skips roothide-fixlinks
    in rootless mode, rejects symlinks/writable scripts/parent dirs/wrong uid,
    and remains fail-soft on non-zero exits."""
    with tempfile.TemporaryDirectory(prefix="l8-boot-hooks-") as work:
        work = pathlib.Path(work).resolve()
        tmp = work / "tmp"
        var_jb = work / "var/jb"
        apps = work / "apps"
        jbroot = apps / VALID_JBROOT_1
        for d in (tmp, jbroot / "usr/bin", jbroot / "usr/sbin",
                  jbroot / "usr/libexec/liter8", jbroot / "Library/LaunchDaemons"):
            d.mkdir(parents=True)
        var_jb.parent.mkdir(parents=True, exist_ok=True)

        binary = work / "l8boot_hooks"
        defines = {
            "L8BOOT_TMP": str(tmp),
            "L8_JBROOT_VAR_JB_PATH": str(var_jb),
            "L8_JBROOT_APPS_DIR": str(apps),
            "L8BOOT_SB_NAME": "launchd",
        }
        flags = ["-Wall", "-Wextra", "-Werror", "-I", str(SESSION),
                 f"-DL8BOOT_OWNER_UID={os.getuid()}", "-DLHOOK_SESSION_SKIP_UID_CHECK", "-DL8BOOT_RESPRING=0",
                 "-DL8_JBROOT_SKIP_UID_CHECK"]
        flags += [f"-D{name}={c_string_literal(value)}" for name, value in defines.items()]
        subprocess.run(["xcrun", "clang", *flags, str(SRC), "-o", str(binary)], check=True)

        def run(bin_path: pathlib.Path = binary) -> subprocess.CompletedProcess:
            return subprocess.run([str(bin_path), "auto"], capture_output=True, text=True)

        # 1. Absent hooks -> quiet no-op
        res_absent = run()
        assert res_absent.returncode == 0, res_absent.stdout + res_absent.stderr
        assert "roothide-fixlinks" not in res_absent.stdout
        assert "tweaksign" not in res_absent.stdout

        # 2. RootHide: trusted roothide-fixlinks -> tweaksign -> irisin-install, all DISABLE_TWEAKS=1
        trace = work / "hooks-trace.log"
        rf = jbroot / "usr/libexec/liter8/roothide-fixlinks"
        ts = jbroot / "usr/libexec/liter8/tweaksign"
        plist = jbroot / "Library/LaunchDaemons/wiki.qaq.irisind.plist"
        installer = jbroot / "usr/libexec/irisin-install"
        rf.write_text(f"#!/bin/sh\necho \"fixlinks:$DISABLE_TWEAKS\" >> '{trace}'\n")
        rf.chmod(0o755)
        ts.write_text(f"#!/bin/sh\necho \"tweaksign:$DISABLE_TWEAKS\" >> '{trace}'\n")
        ts.chmod(0o755)
        plist.write_text("<plist/>")
        plist.chmod(0o644)
        installer.write_text(f"#!/bin/sh\ncat >/dev/null\necho \"irisin:$DISABLE_TWEAKS\" >> '{trace}'\n")
        installer.chmod(0o755)

        res_ok = run()
        assert res_ok.returncode == 0, res_ok.stdout + res_ok.stderr
        assert "ran roothide-fixlinks" in res_ok.stdout, res_ok.stdout
        assert "ran tweaksign" in res_ok.stdout, res_ok.stdout
        assert trace.read_text().splitlines() == [
            "fixlinks:1",
            "tweaksign:1",
            "irisin:1",
        ], trace.read_text()

        # 3. Symlinked roothide-fixlinks and group-writable tweaksign rejected
        trace.unlink()
        evil = work / "evil-hook"
        evil.write_text(f"#!/bin/sh\necho EVIL >> '{trace}'\n")
        evil.chmod(0o755)
        rf.unlink()
        rf.symlink_to(evil)
        ts.chmod(0o775)
        res_bad = run()
        assert res_bad.returncode == 0, res_bad.stdout + res_bad.stderr
        assert "untrusted" in res_bad.stdout, res_bad.stdout
        assert not trace.exists() or "EVIL" not in trace.read_text()
        assert "tweaksign:" not in (trace.read_text() if trace.exists() else "")

        # 4. Group-writable parent directory (usr/libexec/liter8) rejected
        rf.unlink()
        rf.write_text(f"#!/bin/sh\necho \"fixlinks:$DISABLE_TWEAKS\" >> '{trace}'\n")
        rf.chmod(0o755)
        ts.chmod(0o755)
        rf.parent.chmod(0o775)
        trace.unlink(missing_ok=True)
        res_dir = run()
        assert res_dir.returncode == 0, res_dir.stdout + res_dir.stderr
        assert "untrusted" in res_dir.stdout, res_dir.stdout
        lines_dir = trace.read_text().splitlines()
        assert lines_dir == ["irisin:1"], lines_dir
        rf.parent.chmod(0o755)

        # 5. Non-zero hook exits remain fail-soft and auto-enable still completes
        rf.write_text("#!/bin/sh\nexit 19\n")
        rf.chmod(0o755)
        ts.write_text("#!/bin/sh\nexit 23\n")
        ts.chmod(0o755)
        auto_marker = jbroot / ".lhook_autoenable"
        auto_marker.write_text("")
        auto_marker.chmod(0o644)
        res_fail = run()
        assert res_fail.returncode == 0, res_fail.stdout + res_fail.stderr
        assert "roothide-fixlinks exited with status 19 (non-fatal)" in res_fail.stdout, res_fail.stdout
        assert "tweaksign exited with status 23 (non-fatal)" in res_fail.stdout, res_fail.stdout
        assert "injection enabled for this boot" in res_fail.stdout, res_fail.stdout
        assert (jbroot / ".lhook_enabled").is_file()

        # 6. Strict root-ownership check rejects uid != 0
        if os.geteuid() != 0:
            trace.unlink(missing_ok=True)
            rf.write_text(f"#!/bin/sh\necho PWN_RF >> '{trace}'\n")
            rf.chmod(0o755)
            ts.write_text(f"#!/bin/sh\necho PWN_TS >> '{trace}'\n")
            ts.chmod(0o755)
            strict_bin = work / "l8boot_hooks_strict"
            strict_flags = ["-Wall", "-Wextra", "-Werror", "-I", str(SESSION),
                            "-DL8BOOT_OWNER_UID=0", "-DL8BOOT_RESPRING=0",
                            "-DL8_JBROOT_SKIP_UID_CHECK"]
            strict_flags += [f"-D{name}={c_string_literal(value)}" for name, value in defines.items()]
            subprocess.run(["xcrun", "clang", *strict_flags, str(SRC), "-o", str(strict_bin)], check=True)
            res_strict = run(strict_bin)
            assert res_strict.returncode == 0, res_strict.stdout + res_strict.stderr
            assert not trace.exists(), trace.read_text()

    # 7. Rootless mode skips roothide-fixlinks and runs tweaksign only
    with tempfile.TemporaryDirectory(prefix="l8-boot-hooks-rl-") as work:
        work = pathlib.Path(work).resolve()
        tmp = work / "tmp"
        var_jb = work / "var/jb"
        apps = work / "apps"
        for d in (tmp, apps, var_jb / "usr/bin", var_jb / "usr/sbin", var_jb / "usr/libexec/liter8"):
            d.mkdir(parents=True)
        trace = work / "rl-trace.log"
        rf = var_jb / "usr/libexec/liter8/roothide-fixlinks"
        ts = var_jb / "usr/libexec/liter8/tweaksign"
        rf.write_text(f"#!/bin/sh\necho \"fixlinks:$DISABLE_TWEAKS\" >> '{trace}'\n")
        rf.chmod(0o755)
        ts.write_text(f"#!/bin/sh\necho \"tweaksign:$DISABLE_TWEAKS\" >> '{trace}'\n")
        ts.chmod(0o755)
        binary = work / "l8boot_hooks_rl"
        defines = {
            "L8BOOT_TMP": str(tmp),
            "L8_JBROOT_VAR_JB_PATH": str(var_jb),
            "L8_JBROOT_APPS_DIR": str(apps),
            "L8BOOT_SB_NAME": "launchd",
        }
        flags = ["-Wall", "-Wextra", "-Werror", "-I", str(SESSION),
                 f"-DL8BOOT_OWNER_UID={os.getuid()}", "-DLHOOK_SESSION_SKIP_UID_CHECK", "-DL8BOOT_RESPRING=0",
                 "-DL8_JBROOT_SKIP_UID_CHECK"]
        flags += [f"-D{name}={c_string_literal(value)}" for name, value in defines.items()]
        subprocess.run(["xcrun", "clang", *flags, str(SRC), "-o", str(binary)], check=True)
        res_rl = subprocess.run([str(binary), "auto"], capture_output=True, text=True)
        assert res_rl.returncode == 0, res_rl.stdout + res_rl.stderr
        assert "roothide-fixlinks" not in res_rl.stdout, res_rl.stdout
        assert "ran tweaksign" in res_rl.stdout, res_rl.stdout
        assert trace.read_text().splitlines() == ["tweaksign:1"], trace.read_text()


if __name__ == "__main__":
    test_static_rootless_overrides()
    test_dynamic_dual_mode_roothide_and_rootless()
    test_ensure_var_suid()
    test_irisin_daemon_bootstrap()
    test_jbroot_launchdaemons_bootstrap()
    test_post_install_hooks_roothide_and_rootless()
    test_ios_sdk_compile()
    print("PASS: PATH links fresh, idempotent and replacing planted entries; "
          "auto-enable, opt-in SEP/iCloud/localauth/persona/files + iconservicesagent restarts, "
          "ensure_var_suid, and dual-mode RootHide/rootless discovery verified")
