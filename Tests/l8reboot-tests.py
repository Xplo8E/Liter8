#!/usr/bin/env python3
"""Host behavioral, wrapper, and iOS SDK build tests for device/reboot/l8reboot."""

import os
import plistlib
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
REBOOT_DIR = ROOT / "device/reboot"
SRC = REBOOT_DIR / "l8reboot.c"
WRAPPER = REBOOT_DIR / "l8reboot-wrapper.sh"
BUILD_SH = REBOOT_DIR / "build.sh"
SESSION_HDR = ROOT / "device/launchdhook/lhook_session.h"
COMMON_HDR = ROOT / "device/common/l8_jbroot.h"
TOOLS_LDID = ROOT / "tools/ldid_macosx_arm64"

VALID_JBROOT_1 = ".jbroot-A1B2C3D4E5F60710"
VALID_JBROOT_2 = ".jbroot-1122334455667700"

PATCHED_VERSION = (
    "Darwin Kernel Version 27.0.0: Fri Sep 1 00:00:00 PDT 2026; "
    "root:xnu-12377.1.9~1/PATCHED_ARM64_T8030"
)
STOCK_VERSION = (
    "Darwin Kernel Version 27.0.0: Fri Sep 1 00:00:00 PDT 2026; "
    "root:xnu-12377.1.9~1/RELEASE_ARM64_T8030"
)


def compile_host_l8reboot(
    work: Path,
    *,
    name: str,
    uname_version: str | None,
    require_root: int,
    dry_run: int,
    enable_path: Path | None = None,
    var_jb_path: Path | None = None,
    apps_dir: Path | None = None,
    extra_flags: list[str] | None = None,
) -> Path:
    binary = work / name
    flags = [
        "-Wall",
        "-Wextra",
        "-Werror",
        "-I",
        str(SESSION_HDR.parent),
        f"-DL8REBOOT_REQUIRE_ROOT={require_root}",
        f"-DL8REBOOT_DRY_RUN={dry_run}",
    ]
    if enable_path is not None:
        flags.append(f"-DLHOOK_ENABLE_PATH={c_string_literal(str(enable_path))}")
    if var_jb_path is not None:
        flags.append(f"-DL8_JBROOT_VAR_JB_PATH={c_string_literal(str(var_jb_path))}")
    if apps_dir is not None:
        flags.append(f"-DL8_JBROOT_APPS_DIR={c_string_literal(str(apps_dir))}")
    if var_jb_path is not None or apps_dir is not None:
        flags.append("-DL8_JBROOT_SKIP_UID_CHECK")
    if require_root == 0:
        flags.append("-DLHOOK_SESSION_SKIP_UID_CHECK")
    if uname_version is not None:
        flags.append(f"-DL8REBOOT_UNAME_VERSION={c_string_literal(uname_version)}")
    if extra_flags:
        flags.extend(extra_flags)
    subprocess.run(["xcrun", "clang", *flags, str(SRC), "-o", str(binary)], check=True)
    return binary


def c_string_literal(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def resolve_ios_sdk() -> str | None:
    env_sdk = os.environ.get("LITER8_IOS_SDK", "").strip()
    if env_sdk:
        return env_sdk if Path(env_sdk).is_dir() else None
    result = subprocess.run(
        ["xcrun", "--sdk", "iphoneos", "--show-sdk-path"],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        return None
    sdk = result.stdout.strip()
    return sdk if sdk and Path(sdk).is_dir() else None


def resolve_ldid() -> str:
    if TOOLS_LDID.exists():
        try:
            probe = subprocess.run([str(TOOLS_LDID), "-v"], capture_output=True, text=True)
        except OSError:
            probe = None
        if probe is not None and "Link Identity Editor" in (probe.stdout + probe.stderr):
            return str(TOOLS_LDID)
    which_ldid = shutil.which("ldid")
    if which_ldid:
        return which_ldid
    raise RuntimeError("No working ldid binary found")


class L8RebootHostTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="l8-reboot-host-")
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.flag = self.work / ".lhook_enabled"

    def test_status_patched_kernel_and_session_state(self) -> None:
        binary = compile_host_l8reboot(
            self.work,
            name="l8reboot_patched_status",
            uname_version=PATCHED_VERSION,
            require_root=0,
            dry_run=1,
            enable_path=self.flag,
        )

        # Absent session flag -> JAILBROKEN + lhook_session=off
        res = subprocess.run([str(binary), "status"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        lines = res.stdout.splitlines()
        self.assertEqual(lines[0], "JAILBROKEN")
        self.assertEqual(lines[1], f"euid={os.geteuid()} lhook_session=off")

        # Valid current boot-session UUID -> lhook_session=on
        boot_uuid = subprocess.check_output(
            ["sysctl", "-n", "kern.bootsessionuuid"], text=True
        ).strip()
        self.flag.write_text(boot_uuid)
        res_on = subprocess.run([str(binary), "status"], capture_output=True, text=True)
        self.assertEqual(res_on.returncode, 0, res_on.stderr)
        lines_on = res_on.stdout.splitlines()
        self.assertEqual(lines_on[0], "JAILBROKEN")
        self.assertEqual(lines_on[1], f"euid={os.geteuid()} lhook_session=on")

        # Stale/mismatched UUID -> lhook_session=off
        self.flag.write_text("00000000-0000-0000-0000-000000000000")
        res_stale = subprocess.run([str(binary), "status"], capture_output=True, text=True)
        self.assertEqual(res_stale.returncode, 0, res_stale.stderr)
        self.assertEqual(
            res_stale.stdout.splitlines()[1], f"euid={os.geteuid()} lhook_session=off"
        )

    def test_status_stock_kernel(self) -> None:
        binary = compile_host_l8reboot(
            self.work,
            name="l8reboot_stock_status",
            uname_version=STOCK_VERSION,
            require_root=0,
            dry_run=1,
            enable_path=self.flag,
        )
        res = subprocess.run([str(binary), "status"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 1)
        lines = res.stdout.splitlines()
        self.assertEqual(lines[0], "NOT_JAILBROKEN")
        self.assertEqual(lines[1], f"euid={os.geteuid()} lhook_session=off")

    def test_status_real_uname_on_host_is_not_jailbroken(self) -> None:
        # Exercise the real uname(&u) branch without L8REBOOT_UNAME_VERSION.
        binary = compile_host_l8reboot(
            self.work,
            name="l8reboot_real_uname",
            uname_version=None,
            require_root=0,
            dry_run=1,
            enable_path=self.flag,
        )
        res = subprocess.run([str(binary), "status"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 1)
        lines = res.stdout.splitlines()
        self.assertEqual(lines[0], "NOT_JAILBROKEN")
        self.assertEqual(lines[1], f"euid={os.geteuid()} lhook_session=off")

    def test_refuses_on_stock_kernel_without_unlinking_session(self) -> None:
        binary = compile_host_l8reboot(
            self.work,
            name="l8reboot_stock_refuse",
            uname_version=STOCK_VERSION,
            require_root=0,
            dry_run=1,
            enable_path=self.flag,
        )
        self.flag.write_text("keep-me")
        res = subprocess.run([str(binary)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 1)
        self.assertIn(
            "refusing userspace reboot: kernel is not Liter8-patched", res.stderr
        )
        self.assertNotIn("DRY_RUN:", res.stdout)
        self.assertTrue(self.flag.exists(), "stock refusal must not unlink .lhook_enabled")

    def test_refuses_when_non_root_without_unlinking_session(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("non-root check requires an unprivileged user")
        binary = compile_host_l8reboot(
            self.work,
            name="l8reboot_nonroot_refuse",
            uname_version=PATCHED_VERSION,
            require_root=1,
            dry_run=1,
            enable_path=self.flag,
        )
        self.flag.write_text("keep-me")
        res = subprocess.run([str(binary)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 1)
        self.assertIn("root", res.stderr.lower())
        self.assertNotIn("DRY_RUN:", res.stdout)
        self.assertTrue(self.flag.exists(), "non-root refusal must not unlink .lhook_enabled")

    def test_dry_run_unlinks_session_and_tolerates_enoent(self) -> None:
        binary = compile_host_l8reboot(
            self.work,
            name="l8reboot_dry_run",
            uname_version=PATCHED_VERSION,
            require_root=0,
            dry_run=1,
            enable_path=self.flag,
        )

        # Case 1: .lhook_enabled exists -> unlinked before dry-run reboot3
        self.flag.write_text("stale-or-active-uuid")
        res = subprocess.run([str(binary)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse(self.flag.exists(), ".lhook_enabled must be unlinked")
        self.assertIn("DRY_RUN: reboot3(0x2000000000000000)", res.stdout)

        # Case 2: .lhook_enabled already absent (ENOENT) -> still succeeds
        res_absent = subprocess.run([str(binary)], capture_output=True, text=True)
        self.assertEqual(res_absent.returncode, 0, res_absent.stderr)
        self.assertIn("DRY_RUN: reboot3(0x2000000000000000)", res_absent.stdout)

        # Case 3: unlink fails with errno != ENOENT (directory) -> fail closed
        self.flag.mkdir()
        res_dir = subprocess.run([str(binary)], capture_output=True, text=True)
        self.assertEqual(res_dir.returncode, 1)
        self.assertNotIn("DRY_RUN:", res_dir.stdout)
        self.assertTrue(self.flag.is_dir())

    def test_invalid_arguments_exit_2(self) -> None:
        binary = compile_host_l8reboot(
            self.work,
            name="l8reboot_args",
            uname_version=PATCHED_VERSION,
            require_root=0,
            dry_run=1,
            enable_path=self.flag,
        )
        self.flag.write_text("keep-me")
        for args in (["invalid"], ["status", "extra"], ["--help"]):
            with self.subTest(args=args):
                res = subprocess.run([str(binary), *args], capture_output=True, text=True)
                self.assertEqual(res.returncode, 2)
                self.assertIn("usage: l8reboot [status]", res.stderr)
                self.assertTrue(self.flag.exists())

    def test_dynamic_roothide_and_rootless_discovery(self) -> None:
        var_jb = self.work / "private/var/jb"
        apps = self.work / "private/var/containers/Bundle/Application"
        apps.mkdir(parents=True)
        binary = compile_host_l8reboot(
            self.work,
            name="l8reboot_dynamic",
            uname_version=PATCHED_VERSION,
            require_root=0,
            dry_run=1,
            var_jb_path=var_jb,
            apps_dir=apps,
        )

        boot_uuid = subprocess.check_output(
            ["sysctl", "-n", "kern.bootsessionuuid"], text=True
        ).strip()

        # 1. Neither rootless nor roothide present (ENOENT): status reports off, reboot proceeds cleanly.
        res_empty_status = subprocess.run([str(binary), "status"], capture_output=True, text=True)
        self.assertEqual(res_empty_status.returncode, 0, res_empty_status.stderr)
        self.assertEqual(res_empty_status.stdout.splitlines()[0], "JAILBROKEN")
        self.assertIn("lhook_session=off", res_empty_status.stdout)

        res_empty_reboot = subprocess.run([str(binary)], capture_output=True, text=True)
        self.assertEqual(res_empty_reboot.returncode, 0, res_empty_reboot.stderr)
        self.assertIn("DRY_RUN: reboot3(0x2000000000000000)", res_empty_reboot.stdout)

        # 2. RootHide mode: status reads <jbroot>/.lhook_enabled and reboot unlinks it.
        jbroot = apps / VALID_JBROOT_1
        jbroot.mkdir()
        rh_flag = jbroot / ".lhook_enabled"
        rh_flag.write_text(boot_uuid)

        res_rh_status = subprocess.run([str(binary), "status"], capture_output=True, text=True)
        self.assertEqual(res_rh_status.returncode, 0, res_rh_status.stderr)
        self.assertIn("lhook_session=on", res_rh_status.stdout)

        res_rh_reboot = subprocess.run([str(binary)], capture_output=True, text=True)
        self.assertEqual(res_rh_reboot.returncode, 0, res_rh_reboot.stderr)
        self.assertFalse(rh_flag.exists(), "roothide .lhook_enabled must be unlinked")
        self.assertIn("DRY_RUN: reboot3(0x2000000000000000)", res_rh_reboot.stdout)

        res_rh_after = subprocess.run([str(binary), "status"], capture_output=True, text=True)
        self.assertEqual(res_rh_after.returncode, 0, res_rh_after.stderr)
        self.assertIn("lhook_session=off", res_rh_after.stdout)

        # 3. Symlinked .jbroot-* must NOT be followed to unlink inside its target.
        spoof_target = self.work / "spoof_target"
        spoof_target.mkdir()
        spoof_flag = spoof_target / ".lhook_enabled"
        spoof_flag.write_text(boot_uuid)
        jbroot.rmdir()
        jbroot.symlink_to(spoof_target)
        res_symlink = subprocess.run([str(binary)], capture_output=True, text=True)
        self.assertEqual(res_symlink.returncode, 0, res_symlink.stderr)
        self.assertTrue(spoof_flag.exists(), "symlinked .jbroot-* must be ignored")
        jbroot.unlink()

        # 4. Mixed-mode conflict (/var/jb + .jbroot-* -> EEXIST): fail closed before reboot3.
        jbroot.mkdir()
        var_jb.mkdir(parents=True)
        rh_flag.write_text(boot_uuid)
        rl_flag = var_jb / ".lhook_enabled"
        rl_flag.write_text(boot_uuid)

        res_mixed_status = subprocess.run([str(binary), "status"], capture_output=True, text=True)
        self.assertNotEqual(res_mixed_status.returncode, 0)

        res_mixed_reboot = subprocess.run([str(binary)], capture_output=True, text=True)
        self.assertNotEqual(res_mixed_reboot.returncode, 0)
        self.assertNotIn("DRY_RUN:", res_mixed_reboot.stdout)
        self.assertTrue(rh_flag.exists(), "mixed-mode refusal must not unlink roothide flag")
        self.assertTrue(rl_flag.exists(), "mixed-mode refusal must not unlink rootless flag")

        # 5. Multiple valid .jbroot-* dirs (EEXIST): fail closed before reboot3.
        shutil.rmtree(var_jb)
        jbroot2 = apps / VALID_JBROOT_2
        jbroot2.mkdir()
        rh_flag2 = jbroot2 / ".lhook_enabled"
        rh_flag2.write_text(boot_uuid)

        res_multi_reboot = subprocess.run([str(binary)], capture_output=True, text=True)
        self.assertNotEqual(res_multi_reboot.returncode, 0)
        self.assertNotIn("DRY_RUN:", res_multi_reboot.stdout)
        self.assertTrue(rh_flag.exists())
        self.assertTrue(rh_flag2.exists())

        # 6. Rootless mode via dynamic discovery: remove .jbroot-*, restore var/jb.
        shutil.rmtree(jbroot)
        shutil.rmtree(jbroot2)
        var_jb.mkdir(parents=True)
        rl_flag.write_text(boot_uuid)

        res_rl_status = subprocess.run([str(binary), "status"], capture_output=True, text=True)
        self.assertEqual(res_rl_status.returncode, 0, res_rl_status.stderr)
        self.assertIn("lhook_session=on", res_rl_status.stdout)

        res_rl_reboot = subprocess.run([str(binary)], capture_output=True, text=True)
        self.assertEqual(res_rl_reboot.returncode, 0, res_rl_reboot.stderr)
        self.assertFalse(rl_flag.exists(), "rootless .lhook_enabled must be unlinked dynamically")
        self.assertIn("DRY_RUN: reboot3(0x2000000000000000)", res_rl_reboot.stdout)

    def test_reboot3_failure_restores_enable_flag_only_if_present(self) -> None:
        binary = compile_host_l8reboot(
            self.work,
            name="l8reboot_fail_restore",
            uname_version=PATCHED_VERSION,
            require_root=0,
            dry_run=0,
            enable_path=self.flag,
            extra_flags=["-DL8REBOOT_MOCK_REBOOT3_RC=-1", "-DL8REBOOT_MOCK_REBOOT3_ERRNO=1"],
        )

        # Case 1: .lhook_enabled existed -> restored with exact contents and mode after reboot3 fails
        boot_uuid = subprocess.check_output(
            ["sysctl", "-n", "kern.bootsessionuuid"], text=True
        ).strip()
        self.flag.write_text(boot_uuid)
        self.flag.chmod(0o640)
        res = subprocess.run([str(binary)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 1)
        self.assertIn("reboot3 failed (rc=-1, errno=1:", res.stderr)
        self.assertTrue(self.flag.is_file(), ".lhook_enabled must be restored on reboot3 failure")
        self.assertEqual(self.flag.read_text(), boot_uuid)
        self.assertEqual(stat.S_IMODE(self.flag.stat().st_mode), 0o640)

        # Case 2: .lhook_enabled did NOT exist -> must NOT be fabricated on reboot3 failure
        self.flag.unlink()
        res_absent = subprocess.run([str(binary)], capture_output=True, text=True)
        self.assertEqual(res_absent.returncode, 1)
        self.assertIn("reboot3 failed", res_absent.stderr)
        self.assertFalse(self.flag.exists(), "must not create .lhook_enabled when absent before reboot3")

        # Case 3: oversized .lhook_enabled -> fail closed without unlinking
        self.flag.write_bytes(b"X" * 300)
        res_big = subprocess.run([str(binary)], capture_output=True, text=True)
        self.assertEqual(res_big.returncode, 1)
        self.assertIn("failed to snapshot", res_big.stderr)
        self.assertTrue(self.flag.is_file())
        self.assertEqual(len(self.flag.read_bytes()), 300)

    def test_source_never_calls_reboot_or_kill(self) -> None:
        src_text = SRC.read_text()
        # Strip C comments before scanning for forbidden calls.
        no_comments = re.sub(r"/\*.*?\*/", "", src_text, flags=re.DOTALL)
        no_comments = re.sub(r"//.*", "", no_comments)
        self.assertIsNone(re.search(r"\breboot\s*\(", no_comments))
        self.assertIsNone(re.search(r"\bkill\s*\(", no_comments))


class L8RebootWrapperTests(unittest.TestCase):
    def test_wrapper_syntax_permissions_and_contract(self) -> None:
        self.assertTrue(WRAPPER.is_file(), f"missing {WRAPPER}")
        mode = stat.S_IMODE(WRAPPER.stat().st_mode)
        self.assertTrue(mode & stat.S_IXUSR, "wrapper must be executable by owner")
        self.assertTrue(os.access(WRAPPER, os.X_OK), "wrapper must be executable")

        syntax = subprocess.run(["sh", "-n", str(WRAPPER)], capture_output=True, text=True)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

        content = WRAPPER.read_text()
        self.assertTrue(content.startswith("#!/bin/sh\n"))
        self.assertIn("set -eu", content)
        self.assertIn("/usr/local/bin/l8reboot", content)
        self.assertIn('exec /usr/local/bin/l8reboot "$@"', content)

    def test_wrapper_runtime_missing_and_forwarding(self) -> None:
        with tempfile.TemporaryDirectory(prefix="l8-reboot-wrap-") as tmp:
            work = Path(tmp)
            target = work / "l8reboot"
            staged_wrapper = work / "l8reboot-wrapper.sh"
            staged_wrapper.write_text(
                WRAPPER.read_text().replace("/usr/local/bin/l8reboot", str(target))
            )
            staged_wrapper.chmod(0o755)

            # Missing target -> exit 127 with clear stderr
            missing = subprocess.run(
                [str(staged_wrapper)], capture_output=True, text=True
            )
            self.assertEqual(missing.returncode, 127)
            self.assertIn("not found (run fw provision first)", missing.stderr)

            # Existing executable target -> forwards 0 args and N args verbatim
            target.write_text('#!/bin/sh\nprintf "argc=%d" "$#"\nfor a in "$@"; do printf "|%s" "$a"; done\nprintf "\\n"\n')
            target.chmod(0o755)

            zero = subprocess.run(
                [str(staged_wrapper)], capture_output=True, text=True
            )
            self.assertEqual(zero.returncode, 0, zero.stderr)
            self.assertEqual(zero.stdout.strip(), "argc=0")

            status = subprocess.run(
                [str(staged_wrapper), "status"], capture_output=True, text=True
            )
            self.assertEqual(status.returncode, 0, status.stderr)
            self.assertEqual(status.stdout.strip(), "argc=1|status")


class L8RebootIOSSDKBuildTests(unittest.TestCase):
    def test_build_sh_cross_compile_and_signature(self) -> None:
        sdk = resolve_ios_sdk()
        if sdk is None:
            self.skipTest("iPhoneOS SDK unavailable (set LITER8_IOS_SDK or install Xcode)")

        self.assertTrue(os.access(BUILD_SH, os.X_OK), "build.sh must be executable")
        syntax = subprocess.run(["sh", "-n", str(BUILD_SH)], capture_output=True, text=True)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

        with tempfile.TemporaryDirectory(prefix="l8-reboot-sdk-") as tmp:
            stage = Path(tmp)
            stage_reboot = stage / "device/reboot"
            stage_hook = stage / "device/launchdhook"
            stage_common = stage / "device/common"
            stage_tools = stage / "tools"
            stage_reboot.mkdir(parents=True)
            stage_hook.mkdir(parents=True)
            stage_common.mkdir(parents=True)
            stage_tools.mkdir(parents=True)

            for item in REBOOT_DIR.iterdir():
                if item.name == "l8reboot":
                    continue
                shutil.copy2(item, stage_reboot / item.name)
            shutil.copy2(SESSION_HDR, stage_hook / SESSION_HDR.name)
            shutil.copy2(COMMON_HDR, stage_common / COMMON_HDR.name)
            if TOOLS_LDID.exists():
                shutil.copy2(TOOLS_LDID, stage_tools / TOOLS_LDID.name)

            env = os.environ.copy()
            build_res = subprocess.run(
                [str(stage_reboot / "build.sh")],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                build_res.returncode,
                0,
                f"build.sh failed:\nSTDOUT:\n{build_res.stdout}\nSTDERR:\n{build_res.stderr}",
            )

            built = stage_reboot / "l8reboot"
            self.assertTrue(built.is_file(), "build.sh did not produce l8reboot")

            archs = subprocess.check_output(["lipo", "-archs", str(built)], text=True).split()
            self.assertEqual(sorted(archs), ["arm64", "arm64e"])

            cs_dv = subprocess.run(
                ["codesign", "-dv", str(built)], capture_output=True, text=True
            )
            cs_text = cs_dv.stdout + cs_dv.stderr
            self.assertEqual(cs_dv.returncode, 0, cs_text)
            self.assertIn("flags=0x2(adhoc)", cs_text)
            self.assertIn("Identifier=com.liter8.l8reboot", cs_text)

            cs_v = subprocess.run(
                ["codesign", "-v", str(built)], capture_output=True, text=True
            )
            self.assertEqual(cs_v.returncode, 0, cs_v.stdout + cs_v.stderr)

            ldid = resolve_ldid()
            for arch in ("arm64", "arm64e"):
                slice_path = stage / f"l8reboot.{arch}"
                subprocess.run(
                    ["lipo", "-thin", arch, str(built), "-output", str(slice_path)],
                    check=True,
                )
                ent_raw = subprocess.check_output([ldid, "-e", str(slice_path)], text=True)
                self.assertNotIn("get-task-allow", ent_raw)
                self.assertNotIn("task_for_pid-allow", ent_raw)
                ents = plistlib.loads(ent_raw.encode("utf-8"))
                self.assertEqual(
                    ents,
                    {
                        "com.apple.private.xpc.launchd.userspace-reboot": True,
                        "platform-application": True,
                        "com.apple.private.security.no-container": True,
                        "com.apple.private.security.storage.AppBundles": True,
                        "com.apple.private.security.storage.AppDataContainers": True,
                    },
                )

                otool = subprocess.check_output(
                    ["otool", "-arch", arch, "-l", str(built)], text=True
                )
                self.assertNotIn("__interpose", otool)

                imports = set(
                    subprocess.check_output(
                        ["nm", "-arch", arch, "-u", str(built)], text=True
                    ).splitlines()
                )
                self.assertIn("_reboot3", imports)
                self.assertNotIn("_reboot", imports)
                self.assertNotIn("_kill", imports)

    def test_resolve_ldid_falls_back_on_oserror(self) -> None:
        with (
            patch.object(Path, "exists", return_value=True),
            patch("subprocess.run", side_effect=OSError(86, "Bad CPU type in executable")),
            patch("shutil.which", return_value="/usr/local/bin/ldid"),
        ):
            self.assertEqual(resolve_ldid(), "/usr/local/bin/ldid")


if __name__ == "__main__":
    unittest.main(verbosity=2)
