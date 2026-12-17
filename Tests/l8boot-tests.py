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
        binary = work / "l8boot"
        defines = {
            "L8BOOT_TMP": str(tmp), "L8BOOT_USR_BIN": usr_bin, "L8BOOT_USR_SBIN": usr_sbin,
            "L8BOOT_AUTO_MARKER": str(marker), "LHOOK_ENABLE_PATH": str(flag),
            "L8BOOT_SEP_CTKD_MARKER": str(sep_ctkd_marker),
            "L8BOOT_REAL_ACT_MARKER": str(real_act_marker),
            "L8BOOT_ICLOUD_MARKER": str(icloud_marker),
            "L8BOOT_LOCALAUTH_MARKER": str(localauth_marker),
            "L8BOOT_PERSONA_MARKER": str(persona_marker),
            # pid 1 has been up far longer than the settle time, and must never be
            # killed, so the restart is compiled out here.
            "L8BOOT_SB_NAME": "launchd",
        }
        flags = ["-Wall", "-Wextra", "-Werror", "-I", str(SESSION),
                 f"-DL8BOOT_OWNER_UID={os.getuid()}", "-DL8BOOT_RESPRING=0"]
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
        assert run("auto").returncode == 0 and not flag.exists(), "absent marker must not enable"
        marker.write_text("")
        marker.chmod(0o666)
        assert run("auto").returncode == 0 and not flag.exists(), "writable marker must not enable"
        marker.chmod(0o644)
        out = run("auto").stdout
        assert "injection enabled for this boot" in out, out
        assert "would restart" not in out, f"unexpected daemon restart with no opt-in markers: {out}"
        assert len(flag.read_bytes()) == 36 and flag.stat().st_mode & 0o777 == 0o644
        assert "already enabled" in run("auto").stdout, "second run must not republish"

        # Opt-in SEP/iCloud/localauth/persona daemon restarts: reject group/world-writable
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
        assert "would restart" not in out, f"unsafe markers must not trigger restarts: {out}"

        flag.unlink()
        localauth_marker.unlink()
        localauth_marker.symlink_to(target_file)
        out = run("auto").stdout
        assert "injection enabled for this boot" in out, out
        assert "would restart" not in out, f"symlink .liter8-localauth must not restart coreauthd: {out}"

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

        # Trusted .liter8-localauth restarts coreauthd alongside the existing opt-in daemons,
        # without restarting persona daemons while .liter8-persona is absent.
        flag.unlink()
        localauth_marker.write_text("")
        localauth_marker.chmod(0o644)
        out = run("auto").stdout
        for daemon in ("ctkd", "mobileactivationd", "akd", "accountsd", "coreauthd"):
            assert f"would restart {daemon}" in out, f"missing {daemon} restart in: {out}"
        for daemon in ("installd", "installcoordinationd", "appstored"):
            assert daemon not in out, f"{daemon} must not restart without .liter8-persona: {out}"

        # Trusted .liter8-localauth alone restarts only coreauthd.
        flag.unlink()
        sep_ctkd_marker.unlink()
        real_act_marker.unlink()
        icloud_marker.unlink()
        out = run("auto").stdout
        assert "would restart coreauthd" in out, f"missing coreauthd restart in: {out}"
        for daemon in ("ctkd", "mobileactivationd", "akd", "accountsd",
                       "installd", "installcoordinationd", "appstored"):
            assert daemon not in out, f"unexpected {daemon} restart in: {out}"

        # Reject malformed/symlink/writable .liter8-persona markers.
        localauth_marker.unlink()
        flag.unlink()
        persona_marker.write_text("")
        persona_marker.chmod(0o666)
        out = run("auto").stdout
        assert "injection enabled for this boot" in out, out
        assert "would restart" not in out, f"world-writable .liter8-persona must be rejected: {out}"

        flag.unlink()
        persona_marker.chmod(0o620)
        out = run("auto").stdout
        assert "would restart" not in out, f"group-writable .liter8-persona must be rejected: {out}"

        flag.unlink()
        persona_marker.unlink()
        persona_marker.mkdir()
        out = run("auto").stdout
        assert "would restart" not in out, f"directory .liter8-persona must be rejected: {out}"
        persona_marker.rmdir()

        flag.unlink()
        persona_marker.symlink_to(target_file)
        out = run("auto").stdout
        assert "would restart" not in out, f"symlink .liter8-persona must be rejected: {out}"
        persona_marker.unlink()

        # Trusted .liter8-persona alone restarts only installd, installcoordinationd, and appstored.
        flag.unlink()
        persona_marker.write_text("")
        persona_marker.chmod(0o644)
        out = run("auto").stdout
        for daemon in ("installd", "installcoordinationd", "appstored"):
            assert f"would restart {daemon}" in out, f"missing {daemon} restart in: {out}"
        for daemon in ("ctkd", "mobileactivationd", "akd", "accountsd", "coreauthd"):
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
        out = run("auto").stdout
        for daemon in ("ctkd", "mobileactivationd", "akd", "accountsd",
                       "coreauthd", "installd", "installcoordinationd", "appstored"):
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
            f"-DL8BOOT_OWNER_UID={os.getuid()}",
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
                       "lsd", "cfprefsd"):
            assert f"would restart {daemon}" in out, f"missing {daemon} in: {out}"
        assert "already enabled" in run("auto").stdout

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
        assert len((var_jb / ".lhook_enabled").read_bytes()) == 36


if __name__ == "__main__":
    test_static_rootless_overrides()
    test_dynamic_dual_mode_roothide_and_rootless()
    print("PASS: PATH links fresh, idempotent and replacing planted entries; "
          "auto-enable, opt-in SEP/iCloud/localauth/persona daemon restarts, "
          "and dual-mode RootHide/rootless discovery verified")
