#!/usr/bin/env python3
"""Compile the real l8boot on macOS with redirected paths and exercise it.

Covers the SSH PATH links, including what is already sitting in a
world-writable /tmp, and the lhook auto-enable opt-in. Ownership by another
account cannot be produced without root, so ownership is checked against the
running user here and against root on the device.
"""
import os
import pathlib
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "device/boothelper/l8boot.c"
SESSION = ROOT / "device/launchdhook"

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
    flags += [f'-D{name}="{value}"' for name, value in defines.items()]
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

    # Opt-in SEP/iCloud/localauth daemon restarts: reject group/world-writable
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

    print("PASS: PATH links fresh, idempotent and replacing planted entries; "
          "auto-enable and opt-in SEP/iCloud/localauth/persona daemon restarts require well-formed markers")
