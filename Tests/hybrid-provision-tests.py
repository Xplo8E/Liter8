#!/usr/bin/env python3
"""Unit and mocked-SSHRD integration tests for prepare-bundle and fw hybrid-provision."""

from __future__ import annotations

import hashlib
import json
import os
import plistlib
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import device_hybrid_provision  # noqa: E402
import hybrid_rootfs  # noqa: E402
from liter8_workflow import WorkflowError  # noqa: E402


def _write_bytes(path: Path, data: bytes) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def _make_fake_trees(tmp: Path) -> tuple[Path, Path, Path, dict]:
    boot_root = tmp / "boot-rootfs"
    user_root = tmp / "userland-rootfs"
    cryptex_os = tmp / "cryptex-os"

    # Boot rootfs donor files (AGXMetalA12 + JetsamProperties)
    _write_bytes(boot_root / "System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12", b"AGX-A12-BIN")
    _write_bytes(boot_root / "System/Library/LaunchDaemons/com.apple.jetsamproperties.D331p.plist", b"JETSAM-D331P")

    # Userland rootfs (24B156-like)
    launchd_sha = _write_bytes(user_root / "sbin/launchd", b"FAKE-LAUNCHD-24B156")
    cache_bytes = plistlib.dumps({"LaunchDaemons": {"a": {}, "b": {}}}, fmt=plistlib.FMT_BINARY)
    cache_sha = _write_bytes(user_root / "System/Library/xpc/launchd.plist", cache_bytes)
    sysver_bytes = plistlib.dumps(
        {"ProductVersion": "27.2.1", "ProductBuildVersion": "24B156"}, fmt=plistlib.FMT_XML
    )
    _write_bytes(user_root / "System/Library/CoreServices/SystemVersion.plist", sysver_bytes)
    _write_bytes(user_root / "System/Library/LaunchDaemons/com.apple.jetsamproperties.D431.plist", b"JETSAM-D431")

    # Cryptex1,SystemOS minimal DSC
    _write_bytes(
        cryptex_os / "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e",
        b"dyld_v1  arm64e\x00" + b"\x00" * 64,
    )

    guards = {
        "launchdSHA256": launchd_sha,
        "launchdCacheSHA256": cache_sha,
        "launchdCacheDaemonCount": 2,
        "productVersion": "27.2.1",
        "build": "24B156",
    }
    return boot_root, user_root, cryptex_os, guards


class HybridProvisionTests(unittest.TestCase):
    def test_prepare_bundle_check_and_materialize(self) -> None:
        with tempfile.TemporaryDirectory(prefix="l8-hbundle-") as td:
            tmp = Path(td)
            boot_root, user_root, cryptex_os, guards = _make_fake_trees(tmp)
            stage = tmp / "bundle"

            dry = hybrid_rootfs.prepare_hybrid_bundle(
                boot_root, user_root, cryptex_os, stage, guards, check_only=True
            )
            self.assertTrue(dry["checkOnly"])
            self.assertTrue(dry["omit_cryptex1_canary"])
            self.assertEqual(dry["donorFileCount"], 2)
            self.assertEqual(dry["stagedDonorFiles"], 0)
            self.assertFalse((stage / "hybrid-bundle.json").exists())

            real = hybrid_rootfs.prepare_hybrid_bundle(
                boot_root, user_root, cryptex_os, stage, guards, check_only=False
            )
            self.assertFalse(real["checkOnly"])
            self.assertEqual(real["stagedDonorFiles"], 2)
            self.assertTrue((stage / "hybrid-bundle.json").is_file())
            self.assertTrue((stage / "donor-overlay/System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12").is_file())

            validated = device_hybrid_provision.validate_hybrid_bundle_dir(stage)
            self.assertEqual(validated["schema"], 1)
            self.assertTrue(validated["omit_cryptex1_canary"])

    def test_validate_hybrid_bundle_dir_rejects_bad_states(self) -> None:
        with tempfile.TemporaryDirectory(prefix="l8-hbundle-bad-") as td:
            tmp = Path(td)
            bundle = tmp / "bundle"
            bundle.mkdir()
            with self.assertRaises(WorkflowError):
                device_hybrid_provision.validate_hybrid_bundle_dir(bundle)

            (bundle / "hybrid-bundle.json").write_text(
                json.dumps({"schema": 1, "omit_cryptex1_canary": False}), encoding="utf-8"
            )
            with self.assertRaises(WorkflowError):
                device_hybrid_provision.validate_hybrid_bundle_dir(bundle)

            (bundle / "hybrid-bundle.json").write_text(
                json.dumps({"schema": 1, "omit_cryptex1_canary": True, "checkOnly": True}),
                encoding="utf-8",
            )
            with self.assertRaises(WorkflowError):
                device_hybrid_provision.validate_hybrid_bundle_dir(bundle)

    def test_sshrd_hybrid_transplant_mocked_ssh(self) -> None:
        with tempfile.TemporaryDirectory(prefix="l8-htransplant-") as td:
            tmp = Path(td)
            boot_root, user_root, cryptex_os, guards = _make_fake_trees(tmp)
            stage = tmp / "bundle"
            hybrid_rootfs.prepare_hybrid_bundle(
                boot_root, user_root, cryptex_os, stage, guards, check_only=False
            )

            log_file = tmp / "ssh.log"
            mock_ssh = tmp / "mock-ssh"
            mock_scp = tmp / "mock-scp"
            mock_ssh.write_text(
                f"""#!/bin/sh
echo "SSH: $*" >> "{log_file}"
case "$*" in
  *mount*)
    if [ "${{MOCK_NOT_SSHRD:-0}}" = "1" ]; then
      echo "/dev/disk1s1 on / (apfs)"
    else
      echo "/dev/md0 on / (hfs, local)"
    fi
    ;;
  *"find /mnt6"*)
    if [ "${{MOCK_CANARY:-0}}" = "1" ]; then
      echo "/mnt6/cryptex1"
    fi
    ;;
  *)
    exit 0
    ;;
esac
""",
                encoding="utf-8",
            )
            mock_scp.write_text(
                f"""#!/bin/sh
echo "SCP: $*" >> "{log_file}"
exit 0
""",
                encoding="utf-8",
            )
            mock_ssh.chmod(0o755)
            mock_scp.chmod(0o755)

            base_env = {
                **os.environ,
                "LITER8_RESOURCE_DIR": str(ROOT),
                "LITER8_HYBRID_BUNDLE": str(stage),
                "LITER8_SSH_BIN": str(mock_ssh),
                "LITER8_SCP_BIN": str(mock_scp),
            }

            # 1. Refuses non-SSHRD
            rc = device_hybrid_provision.run_hybrid_provision({**base_env, "MOCK_NOT_SSHRD": "1"})
            self.assertNotEqual(rc, 0)

            # 2. Refuses Preboot cryptex1 canary
            rc = device_hybrid_provision.run_hybrid_provision({**base_env, "MOCK_CANARY": "1"})
            self.assertNotEqual(rc, 0)

            # 3. --check succeeds cleanly
            rc = device_hybrid_provision.run_hybrid_provision({**base_env, "LITER8_CHECK_ONLY": "1"})
            self.assertEqual(rc, 0)

            # 4. Apply succeeds and arms both markers
            rc = device_hybrid_provision.run_hybrid_provision(base_env)
            self.assertEqual(rc, 0)
            log_text = log_file.read_text(encoding="utf-8")
            self.assertIn("/mnt1/usr/lib/.liter8-hybrid27-pid1", log_text)
            self.assertIn("/mnt2/jb/.liter8-hybrid27", log_text)

            # 5. Rollback disarms both markers
            rc = device_hybrid_provision.run_hybrid_provision(
                {**base_env, "LITER8_HYBRID_ROLLBACK": "1"}
            )
            self.assertEqual(rc, 0)
            log_text = log_file.read_text(encoding="utf-8")
            self.assertIn("rm -f /mnt1/usr/lib/.liter8-hybrid27-pid1 /mnt2/jb/.liter8-hybrid27", log_text)

    def _setup_fs_mock_ssh(self, tmp: Path) -> tuple[Path, Path, Path, Path, Path]:
        """Create a filesystem-backed mock SSH/SCP harness for sshrd_hybrid_transplant.sh."""
        mnt_root = tmp / "fake-dev-mnt"
        for sub in ("mnt1/usr/lib", "mnt2", "mnt6"):
            (mnt_root / sub).mkdir(parents=True, exist_ok=True)
        fake_bin = tmp / "fake-bin"
        fake_bin.mkdir(parents=True, exist_ok=True)

        (fake_bin / "mount").write_text(
            "#!/bin/sh\n"
            'if [ "${MOCK_NOT_SSHRD:-0}" = "1" ]; then\n'
            '  echo "/dev/disk1s1 on / (apfs)"\n'
            "else\n"
            '  echo "/dev/md0 on / (hfs, local)"\n'
            "fi\n",
            encoding="utf-8",
        )
        (fake_bin / "chown").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (fake_bin / "sync").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        for tool in ("mount", "chown", "sync"):
            (fake_bin / tool).chmod(0o755)

        log_file = tmp / "fs-ssh.log"
        mock_ssh = tmp / "fs-mock-ssh"
        mock_scp = tmp / "fs-mock-scp"

        mock_ssh_body = r"""#!/usr/bin/env python3
import os
import re
import subprocess
import sys
from pathlib import Path

mnt_root = Path(os.environ["FAKE_MNT_ROOT"])
log_file = Path(os.environ["FAKE_SSH_LOG"])
fake_bin = os.environ["FAKE_BIN_DIR"]
raw_cmd = " ".join(sys.argv[1:])
with log_file.open("a", encoding="utf-8") as fh:
    fh.write("SSH: " + raw_cmd + "\n")

rewritten = re.sub(
    r"(?<![A-Za-z0-9_])(/mnt[126])(?=/|\s|'|$|\")",
    lambda m: str(mnt_root / m.group(1)[1:]),
    raw_cmd,
)
env = os.environ.copy()
env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
proc = subprocess.run(["/bin/sh", "-c", rewritten], env=env)
sys.exit(proc.returncode)
"""
        mock_ssh.write_text(mock_ssh_body, encoding="utf-8")
        mock_scp.write_text(
            f"""#!/usr/bin/env python3
import shutil
import sys
from pathlib import Path

mnt_root = Path({str(mnt_root)!r})
log_file = Path({str(log_file)!r})
src = Path(sys.argv[1])
dst = sys.argv[2]
with log_file.open("a", encoding="utf-8") as fh:
    fh.write(f"SCP: {{src}} -> {{dst}}\\n")
for prefix in ("/mnt1", "/mnt2", "/mnt6"):
    if dst == prefix or dst.startswith(prefix + "/"):
        rel = dst[1:]
        target = mnt_root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, target)
        sys.exit(0)
sys.exit(1)
""",
            encoding="utf-8",
        )
        mock_ssh.chmod(0o755)
        mock_scp.chmod(0o755)
        return mnt_root, mock_ssh, mock_scp, log_file, fake_bin

    def test_resolve_jb_mode_and_forwarding(self) -> None:
        self.assertEqual(device_hybrid_provision.resolve_jb_mode({}), "rootless")
        self.assertEqual(
            device_hybrid_provision.resolve_jb_mode({"LITER8_JB_MODE": "rootless"}),
            "rootless",
        )
        self.assertEqual(
            device_hybrid_provision.resolve_jb_mode({"LITER8_JB_MODE": "roothide"}),
            "roothide",
        )
        for bad in ("", "invalid", "RootHide", "jailbreak"):
            with self.assertRaisesRegex(WorkflowError, "LITER8_JB_MODE"):
                device_hybrid_provision.resolve_jb_mode({"LITER8_JB_MODE": bad})

        with tempfile.TemporaryDirectory(prefix="l8-hmode-") as td:
            tmp = Path(td)
            boot_root, user_root, cryptex_os, guards = _make_fake_trees(tmp)
            stage = tmp / "bundle"
            hybrid_rootfs.prepare_hybrid_bundle(
                boot_root, user_root, cryptex_os, stage, guards, check_only=False
            )
            env_dump = tmp / "env.json"
            fake_res = tmp / "res"
            fake_res.joinpath("device").mkdir(parents=True)
            fake_transplant = fake_res / "device/sshrd_hybrid_transplant.sh"
            fake_transplant.write_text(
                f'#!/bin/zsh\npython3 -c \'import json, os, sys; open(sys.argv[1], "w").write(json.dumps(dict(os.environ)))\' "{env_dump}"\n',
                encoding="utf-8",
            )
            fake_transplant.chmod(0o755)

            clean_base = {k: v for k, v in os.environ.items() if k != "LITER8_JB_MODE"}
            clean_base.update(
                {
                    "LITER8_RESOURCE_DIR": str(fake_res),
                    "LITER8_HYBRID_BUNDLE": str(stage),
                }
            )
            # Invalid LITER8_JB_MODE raises WorkflowError before invoking script
            with self.assertRaisesRegex(WorkflowError, "LITER8_JB_MODE"):
                device_hybrid_provision.run_hybrid_provision(
                    {**clean_base, "LITER8_JB_MODE": "bogus"}
                )
            self.assertFalse(env_dump.exists())

            # Unset defaults to explicit rootless
            self.assertEqual(device_hybrid_provision.run_hybrid_provision(clean_base), 0)
            captured = json.loads(env_dump.read_text(encoding="utf-8"))
            self.assertEqual(captured["LITER8_JB_MODE"], "rootless")

            # Explicit roothide is forwarded
            self.assertEqual(
                device_hybrid_provision.run_hybrid_provision(
                    {**clean_base, "LITER8_JB_MODE": "roothide"}
                ),
                0,
            )
            captured = json.loads(env_dump.read_text(encoding="utf-8"))
            self.assertEqual(captured["LITER8_JB_MODE"], "roothide")

            # Direct script invocation rejects invalid LITER8_JB_MODE
            real_sh = ROOT / "device/sshrd_hybrid_transplant.sh"
            bad_proc = subprocess.run(
                ["zsh", str(real_sh), "--rollback"],
                env={**clean_base, "LITER8_JB_MODE": "bogus"},
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(bad_proc.returncode, 0)
            self.assertIn("LITER8_JB_MODE", bad_proc.stderr)

    def test_sshrd_hybrid_transplant_roothide_apply_check_rollback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="l8-htransplant-rh-") as td:
            tmp = Path(td)
            boot_root, user_root, cryptex_os, guards = _make_fake_trees(tmp)
            stage = tmp / "bundle"
            hybrid_rootfs.prepare_hybrid_bundle(
                boot_root, user_root, cryptex_os, stage, guards, check_only=False
            )

            mnt_root, mock_ssh, mock_scp, log_file, fake_bin = self._setup_fs_mock_ssh(tmp)
            apps_dir = mnt_root / "mnt2/containers/Bundle/Application"
            jbroot = apps_dir / ".jbroot-A1B2C3D4E5F60710"
            jbroot.mkdir(parents=True)

            base_env = {
                **os.environ,
                "LITER8_RESOURCE_DIR": str(ROOT),
                "LITER8_HYBRID_BUNDLE": str(stage),
                "LITER8_SSH_BIN": str(mock_ssh),
                "LITER8_SCP_BIN": str(mock_scp),
                "FAKE_MNT_ROOT": str(mnt_root),
                "FAKE_SSH_LOG": str(log_file),
                "FAKE_BIN_DIR": str(fake_bin),
                "LITER8_JB_MODE": "roothide",
                "LITER8_JBROOT_SKIP_UID_CHECK": "1",
            }

            # 1. Apply arms /mnt1/usr/lib/.liter8-hybrid27-pid1 and <jbroot>/.liter8-hybrid27, never /mnt2/jb
            rc = device_hybrid_provision.run_hybrid_provision(base_env)
            self.assertEqual(rc, 0)
            pid1_marker = mnt_root / "mnt1/usr/lib/.liter8-hybrid27-pid1"
            rh_marker = jbroot / ".liter8-hybrid27"
            self.assertTrue(pid1_marker.is_file() and not pid1_marker.is_symlink())
            self.assertEqual(stat.S_IMODE(pid1_marker.stat().st_mode), 0o644)
            self.assertTrue(rh_marker.is_file() and not rh_marker.is_symlink())
            self.assertEqual(stat.S_IMODE(rh_marker.stat().st_mode), 0o644)
            mnt2_jb = mnt_root / "mnt2/jb"
            self.assertFalse(mnt2_jb.exists() or mnt2_jb.is_symlink())

            # 2. --check inspects <jbroot>/.liter8-hybrid27 without creating /mnt2/jb
            log_file.write_text("", encoding="utf-8")
            rc = device_hybrid_provision.run_hybrid_provision(
                {**base_env, "LITER8_CHECK_ONLY": "1"}
            )
            self.assertEqual(rc, 0)
            check_log = log_file.read_text(encoding="utf-8")
            self.assertIn(".jbroot-A1B2C3D4E5F60710/.liter8-hybrid27", check_log)
            self.assertNotIn("/mnt2/jb/.liter8-hybrid27", check_log)
            self.assertFalse(mnt2_jb.exists() or mnt2_jb.is_symlink())

            # 3. --rollback removes both markers and never creates /mnt2/jb
            rc = device_hybrid_provision.run_hybrid_provision(
                {**base_env, "LITER8_HYBRID_ROLLBACK": "1"}
            )
            self.assertEqual(rc, 0)
            self.assertFalse(pid1_marker.exists())
            self.assertFalse(rh_marker.exists())
            self.assertFalse(mnt2_jb.exists() or mnt2_jb.is_symlink())

            # 4. --rollback when no .jbroot-* exists still removes System PID 1 marker cleanly
            pid1_marker.write_bytes(b"")
            jbroot.rmdir()
            rc = device_hybrid_provision.run_hybrid_provision(
                {**base_env, "LITER8_HYBRID_ROLLBACK": "1"}
            )
            self.assertEqual(rc, 0)
            self.assertFalse(pid1_marker.exists())
            self.assertFalse(mnt2_jb.exists() or mnt2_jb.is_symlink())

            # 5. --rollback when Application dir is missing still removes System PID 1 marker cleanly
            pid1_marker.write_bytes(b"")
            apps_dir.rmdir()
            rc = device_hybrid_provision.run_hybrid_provision(
                {**base_env, "LITER8_HYBRID_ROLLBACK": "1"}
            )
            self.assertEqual(rc, 0)
            self.assertFalse(pid1_marker.exists())
            self.assertFalse(mnt2_jb.exists() or mnt2_jb.is_symlink())

    def test_sshrd_hybrid_transplant_roothide_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="l8-htransplant-rh-bad-") as td:
            tmp = Path(td)
            boot_root, user_root, cryptex_os, guards = _make_fake_trees(tmp)
            stage = tmp / "bundle"
            hybrid_rootfs.prepare_hybrid_bundle(
                boot_root, user_root, cryptex_os, stage, guards, check_only=False
            )

            mnt_root, mock_ssh, mock_scp, log_file, fake_bin = self._setup_fs_mock_ssh(tmp)
            apps_dir = mnt_root / "mnt2/containers/Bundle/Application"
            valid1 = apps_dir / ".jbroot-A1B2C3D4E5F60710"
            valid2 = apps_dir / ".jbroot-1122334455667700"
            pid1_marker = mnt_root / "mnt1/usr/lib/.liter8-hybrid27-pid1"

            base_env = {
                **os.environ,
                "LITER8_RESOURCE_DIR": str(ROOT),
                "LITER8_HYBRID_BUNDLE": str(stage),
                "LITER8_SSH_BIN": str(mock_ssh),
                "LITER8_SCP_BIN": str(mock_scp),
                "FAKE_MNT_ROOT": str(mnt_root),
                "FAKE_SSH_LOG": str(log_file),
                "FAKE_BIN_DIR": str(fake_bin),
                "LITER8_JB_MODE": "roothide",
                "LITER8_JBROOT_SKIP_UID_CHECK": "1",
            }

            def run_expect_fail(env_overrides: dict[str, str], expected_err: str) -> None:
                args = ["zsh", str(ROOT / "device/sshrd_hybrid_transplant.sh")]
                if env_overrides.get("LITER8_HYBRID_ROLLBACK") == "1":
                    args.append("--rollback")
                else:
                    args.extend(["--bundle", str(stage)])
                    if env_overrides.get("LITER8_CHECK_ONLY") == "1":
                        args.append("--check")
                proc = subprocess.run(
                    args,
                    env={**base_env, **env_overrides},
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn(expected_err, proc.stderr)
                self.assertNotEqual(
                    device_hybrid_provision.run_hybrid_provision({**base_env, **env_overrides}),
                    0,
                )

            # 1. Missing Application directory fails apply and --check
            run_expect_fail({}, "/mnt2/containers/Bundle/Application is missing")
            run_expect_fail({"LITER8_CHECK_ONLY": "1"}, "/mnt2/containers/Bundle/Application is missing")
            self.assertFalse(pid1_marker.exists())

            # 2. Missing .jbroot-* (empty Application dir) fails apply and --check
            apps_dir.mkdir(parents=True)
            run_expect_fail({}, "no valid RootHide .jbroot-* found")
            run_expect_fail({"LITER8_CHECK_ONLY": "1"}, "no valid RootHide .jbroot-* found")

            # 3. Symlink Application dir fails apply, --check, and --rollback
            apps_dir.rmdir()
            apps_target = tmp / "apps-target"
            apps_target.mkdir()
            apps_dir.symlink_to(apps_target)
            for extra in ({}, {"LITER8_CHECK_ONLY": "1"}, {"LITER8_HYBRID_ROLLBACK": "1"}):
                run_expect_fail(extra, "is a symlink or non-directory")
            apps_dir.unlink()
            apps_dir.mkdir()

            # 4. Mixed-mode /mnt2/jb conflict (dir, file, and dangling symlink) fails closed
            valid1.mkdir()
            mnt2_jb = mnt_root / "mnt2/jb"
            for setup_conflict, cleanup_conflict in (
                (lambda: mnt2_jb.mkdir(), lambda: mnt2_jb.rmdir()),
                (lambda: mnt2_jb.write_bytes(b"x"), lambda: mnt2_jb.unlink()),
                (lambda: mnt2_jb.symlink_to(tmp / "dangling"), lambda: mnt2_jb.unlink()),
            ):
                setup_conflict()
                for extra in ({}, {"LITER8_CHECK_ONLY": "1"}, {"LITER8_HYBRID_ROLLBACK": "1"}):
                    run_expect_fail(extra, "forbidden /mnt2/jb exists in roothide mode")
                self.assertFalse(pid1_marker.exists())
                self.assertFalse((valid1 / ".liter8-hybrid27").exists())
                cleanup_conflict()

            # 5. Duplicate valid .jbroot-* fails closed
            valid2.mkdir()
            for extra in ({}, {"LITER8_CHECK_ONLY": "1"}, {"LITER8_HYBRID_ROLLBACK": "1"}):
                run_expect_fail(extra, "multiple valid RootHide .jbroot-* directories")
            valid2.rmdir()
            valid1.rmdir()

            # 6. Invalid checksum, all-zero, and lowercase .jbroot-* fail closed
            for bad_name in (
                ".jbroot-A1B2C3D4E5F60711",
                ".jbroot-0000000000000000",
                ".jbroot-a1b2c3d4e5f60710",
            ):
                bad_dir = apps_dir / bad_name
                bad_dir.mkdir()
                run_expect_fail({}, f"invalid RootHide jbroot name or XOR checksum: {bad_name}")
                self.assertFalse((bad_dir / ".liter8-hybrid27").exists())
                bad_dir.rmdir()

            # 7. Symlink and regular-file .jbroot-* fail closed
            real_target = tmp / "real-jbroot"
            real_target.mkdir()
            valid1.symlink_to(real_target)
            run_expect_fail({}, "RootHide jbroot must not be a symlink")
            valid1.unlink()

            valid1.write_bytes(b"not-a-dir")
            run_expect_fail({}, "RootHide jbroot entry is not a directory")
            valid1.unlink()

            # 8. Non-root owner fails closed when LITER8_JBROOT_SKIP_UID_CHECK != 1
            if os.geteuid() != 0:
                valid1.mkdir()
                strict_env = {k: v for k, v in base_env.items() if k != "LITER8_JBROOT_SKIP_UID_CHECK"}
                proc = subprocess.run(
                    ["zsh", str(ROOT / "device/sshrd_hybrid_transplant.sh"), "--bundle", str(stage)],
                    env=strict_env,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("expected 0", proc.stderr)
                self.assertNotEqual(device_hybrid_provision.run_hybrid_provision(strict_env), 0)
                self.assertFalse((valid1 / ".liter8-hybrid27").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
