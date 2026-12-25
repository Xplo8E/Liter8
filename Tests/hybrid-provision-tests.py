#!/usr/bin/env python3
"""Unit and mocked-SSHRD integration tests for prepare-bundle and fw hybrid-provision."""

from __future__ import annotations

import hashlib
import json
import os
import plistlib
import shutil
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

            mnt_root, mock_ssh, mock_scp, log_file, fake_bin = self._setup_fs_mock_ssh(tmp)

            base_env = {
                **os.environ,
                "LITER8_RESOURCE_DIR": str(ROOT),
                "LITER8_HYBRID_BUNDLE": str(stage),
                "LITER8_SSH_BIN": str(mock_ssh),
                "LITER8_SCP_BIN": str(mock_scp),
                "FAKE_MNT_ROOT": str(mnt_root),
                "FAKE_SSH_LOG": str(log_file),
                "FAKE_BIN_DIR": str(fake_bin),
            }

            # 1. Refuses non-SSHRD
            rc = device_hybrid_provision.run_hybrid_provision({**base_env, "MOCK_NOT_SSHRD": "1"})
            self.assertNotEqual(rc, 0)

            # 2. Refuses Preboot cryptex1 canary
            canary = mnt_root / "mnt6/cryptex1"
            canary.touch()
            rc = device_hybrid_provision.run_hybrid_provision(base_env)
            self.assertNotEqual(rc, 0)
            canary.unlink()

            # 3. --check succeeds cleanly before apply
            rc = device_hybrid_provision.run_hybrid_provision({**base_env, "LITER8_CHECK_ONLY": "1"})
            self.assertEqual(rc, 0)

            # 4. Apply succeeds, deploys donor overlay + dylib, and arms both markers
            rc = device_hybrid_provision.run_hybrid_provision(base_env)
            self.assertEqual(rc, 0)
            log_text = log_file.read_text(encoding="utf-8")
            self.assertIn("/mnt1/usr/lib/.liter8-hybrid27-pid1", log_text)
            self.assertIn("/mnt2/jb/.liter8-hybrid27", log_text)
            agx_dst = mnt_root / "mnt1/System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12"
            jetsam_dst = mnt_root / "mnt1/System/Library/LaunchDaemons/com.apple.jetsamproperties.D331p.plist"
            self.assertEqual(agx_dst.read_bytes(), b"AGX-A12-BIN")
            self.assertEqual(jetsam_dst.read_bytes(), b"JETSAM-D331P")
            self.assertTrue((mnt_root / "mnt1/usr/lib/.liter8-hybrid27-pid1").is_file())
            self.assertTrue((mnt_root / "mnt2/jb/.liter8-hybrid27").is_file())

            # 5. Rollback disarms both markers, trace marker/log, and transplanted donor files & dylib
            trace_marker = mnt_root / "mnt1/usr/lib/.liter8-hybrid27-trace"
            trace_marker.write_bytes(b"1\n")
            mnt2_tmp = mnt_root / "mnt2/tmp"
            mnt2_tmp.mkdir(parents=True, exist_ok=True)
            spawn_log = mnt2_tmp / "h27-spawn.log"
            spawn_log.write_text("trace\n", encoding="utf-8")

            rc = device_hybrid_provision.run_hybrid_provision(
                {**base_env, "LITER8_HYBRID_ROLLBACK": "1"}
            )
            self.assertEqual(rc, 0)
            log_text = log_file.read_text(encoding="utf-8")
            self.assertIn("rm -f /mnt1/usr/lib/.liter8-hybrid27-pid1 /mnt2/jb/.liter8-hybrid27", log_text)
            self.assertFalse(trace_marker.exists())
            self.assertFalse(spawn_log.exists())
            self.assertFalse(agx_dst.exists())
            self.assertFalse(jetsam_dst.exists())
            self.assertFalse(agx_dst.parent.exists())
            self.assertFalse((mnt_root / "mnt1/usr/lib/l8hybrid27.dylib").exists())

            # Negative: if /mnt2/tmp is a symlink, --rollback must NOT traverse it to unlink outside log
            outside_tmp = tmp / "outside-tmp"
            outside_tmp.mkdir(parents=True, exist_ok=True)
            outside_log = outside_tmp / "h27-spawn.log"
            outside_log.write_text("keep\n", encoding="utf-8")
            mnt2_tmp.rmdir()
            mnt2_tmp.symlink_to(outside_tmp)
            rc = device_hybrid_provision.run_hybrid_provision(
                {**base_env, "LITER8_HYBRID_ROLLBACK": "1"}
            )
            self.assertEqual(rc, 0)
            self.assertTrue(outside_log.is_file(), "rollback must not follow /mnt2/tmp symlink")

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

            # 3. --rollback removes both markers plus trace marker/log and never creates /mnt2/jb
            trace_marker = mnt_root / "mnt1/usr/lib/.liter8-hybrid27-trace"
            trace_marker.write_bytes(b"1\n")
            mnt2_tmp = mnt_root / "mnt2/tmp"
            mnt2_tmp.mkdir(parents=True, exist_ok=True)
            spawn_log = mnt2_tmp / "h27-spawn.log"
            spawn_log.write_text("trace\n", encoding="utf-8")

            rc = device_hybrid_provision.run_hybrid_provision(
                {**base_env, "LITER8_HYBRID_ROLLBACK": "1"}
            )
            self.assertEqual(rc, 0)
            self.assertFalse(pid1_marker.exists())
            self.assertFalse(rh_marker.exists())
            self.assertFalse(trace_marker.exists())
            self.assertFalse(spawn_log.exists())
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

    def test_sshrd_hybrid_transplant_path_preservation_and_donor_overlay(self) -> None:
        with tempfile.TemporaryDirectory(prefix="l8-htransplant-full-") as td:
            tmp = Path(td)
            boot_root, user_root, cryptex_os, guards = _make_fake_trees(tmp)
            # Also add an executable donor binary to verify mode 0755 & pre-existing backup/restore.
            exec_rel = "System/Library/PrivateFrameworks/MTLCompiler.framework/MTLCompilerHelper"
            exec_src = boot_root / exec_rel
            exec_src.parent.mkdir(parents=True, exist_ok=True)
            exec_src.write_bytes(b"MTL-BIN-NEW")
            exec_src.chmod(0o755)

            stage = tmp / "bundle"
            hybrid_rootfs.prepare_hybrid_bundle(
                boot_root, user_root, cryptex_os, stage, guards, check_only=False
            )

            # 1. Verify ssh_run appends to PATH rather than overwriting, and mount check doesn't clobber PATH.
            fake_sshpass_bin = tmp / "fake-sshpass-bin"
            fake_sshpass_bin.mkdir()
            sshpass_log = tmp / "sshpass.log"
            (fake_sshpass_bin / "sshpass").write_text(
                f"""#!/usr/bin/env python3
import sys
from pathlib import Path
Path({str(sshpass_log)!r}).open("a", encoding="utf-8").write(" ".join(sys.argv[1:]) + "\\n")
cmd = sys.argv[-1]
if "mount" in cmd:
    print("/dev/md0 on / (hfs, local)")
""",
                encoding="utf-8",
            )
            (fake_sshpass_bin / "sshpass").chmod(0o755)
            clean_env = {k: v for k, v in os.environ.items() if k not in ("LITER8_SSH_BIN", "LITER8_SCP_BIN")}
            clean_env["PATH"] = f"{fake_sshpass_bin}:{clean_env.get('PATH', '')}"
            # --rollback in rootless mode only calls mount, rm/ls, state check, sync -> proves PATH construction
            p_path = subprocess.run(
                ["zsh", str(ROOT / "device/sshrd_hybrid_transplant.sh"), "--rollback"],
                env=clean_env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_path.returncode, 0, p_path.stdout + p_path.stderr)
            sshpass_text = sshpass_log.read_text(encoding="utf-8")
            self.assertIn(
                'export PATH="${PATH:+${PATH}:}/usr/local/bin:/usr/local/sbin:/usr/bin:/usr/sbin:/bin:/sbin"; mount 2>/dev/null || true',
                sshpass_text,
            )
            self.assertNotIn("PATH=/usr/local/bin:/usr/local/sbin:/usr/bin:/usr/sbin:/bin:/sbin mount", sshpass_text)

            # 2. Full filesystem-backed test with simulated BusyBox tar (no --numeric-owner),
            #    tracked chown 0:0 + id=0 + ls -ldn, pre-existing donor backup, and /mnt6/Cryptexes.
            mnt_root, mock_ssh, mock_scp, log_file, fake_bin = self._setup_fs_mock_ssh(tmp)
            chown_map_path = tmp / "chown_map.json"
            chown_map_path.write_text("{}", encoding="utf-8")
            chown_log = tmp / "chown.log"
            chown_log.write_text("", encoding="utf-8")

            # Seed pre-existing file on /mnt1 at exec_rel + /mnt6/Cryptexes/{OS,App}
            preexisting_exec = mnt_root / "mnt1" / exec_rel
            preexisting_exec.parent.mkdir(parents=True, exist_ok=True)
            preexisting_exec.write_bytes(b"MTL-BIN-STOCK-OLD")
            preexisting_exec.chmod(0o755)
            (mnt_root / "mnt6/Cryptexes/OS/System/Library/Caches").mkdir(parents=True, exist_ok=True)
            (mnt_root / "mnt6/Cryptexes/OS/System/Library/Caches/dsc").write_bytes(b"dsc")
            (mnt_root / "mnt6/Cryptexes/App").mkdir(parents=True, exist_ok=True)
            (mnt_root / "mnt6/Cryptexes/App/app.plist").write_bytes(b"app")

            # Fake id -> 0, chown -> tracks 0:0 in chown_map + chown_log, ls -> overrides uid/gid for -n
            (fake_bin / "id").write_text("#!/bin/sh\necho 0\n", encoding="utf-8")
            (fake_bin / "chown").write_text(
                r"""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

args = sys.argv[1:]
recursive = False
while args and args[0].startswith("-"):
    opt = args.pop(0)
    if "R" in opt:
        recursive = True
owner = args.pop(0)
uid, gid = owner.split(":", 1)
map_file = Path(os.environ["TEST_CHOWN_MAP"])
data = json.loads(map_file.read_text(encoding="utf-8"))
with Path(os.environ["TEST_CHOWN_LOG"]).open("a", encoding="utf-8") as logf:
    logf.write(f"{owner} {'-R ' if recursive else ''}{' '.join(args)}\n")
for target in args:
    p = Path(target)
    if not (p.exists() or p.is_symlink()):
        sys.exit(1)
    paths = [p]
    if recursive and p.is_dir() and not p.is_symlink():
        for root, dirs, files in os.walk(p, followlinks=False):
            for name in dirs + files:
                paths.append(Path(root) / name)
    for item in paths:
        key = os.path.abspath(str(item)) if item.is_symlink() else os.path.realpath(str(item))
        data[key] = [uid, gid]
map_file.write_text(json.dumps(data), encoding="utf-8")
""",
                encoding="utf-8",
            )
            (fake_bin / "ls").write_text(
                r"""#!/usr/bin/env python3
import json, os, subprocess, sys
from pathlib import Path

args = sys.argv[1:]
proc = subprocess.run(["/bin/ls", *args], capture_output=True, text=True)
if proc.returncode != 0:
    sys.stderr.write(proc.stderr)
    sys.exit(proc.returncode)
has_numeric = any(a.startswith("-") and "n" in a[1:] for a in args)
if not has_numeric:
    sys.stdout.write(proc.stdout)
    sys.exit(0)
cmap = json.loads(Path(os.environ["TEST_CHOWN_MAP"]).read_text(encoding="utf-8"))
targets = [a for a in args if not a.startswith("-")]
out = []
for idx, line in enumerate(proc.stdout.splitlines(keepends=True)):
    parts = line.split(None, 8)
    if len(parts) >= 9 and not line.startswith("total "):
        raw_name = parts[8].rstrip("\n").split(" -> ", 1)[0]
        src = raw_name if (os.path.exists(raw_name) or os.path.islink(raw_name)) else (targets[idx] if idx < len(targets) else raw_name)
        key = os.path.abspath(src) if os.path.islink(src) else os.path.realpath(src)
        uid, gid = cmap.get(key, ["501", "20"])
        line = f"{parts[0]} {parts[1]} {uid} {gid} {parts[4]} {parts[5]} {parts[6]} {parts[7]} {parts[8]}"
    out.append(line)
sys.stdout.write("".join(out))
""",
                encoding="utf-8",
            )
            # Simulate BusyBox tar rejecting --numeric-owner
            (fake_bin / "tar").write_text(
                r"""#!/bin/sh
for a in "$@"; do
  if [ "$a" = "--numeric-owner" ]; then
    echo "tar: unrecognized option '--numeric-owner'" >&2
    exit 1
  fi
done
exec /usr/bin/tar "$@"
""",
                encoding="utf-8",
            )
            for t in ("id", "chown", "ls", "tar"):
                (fake_bin / t).chmod(0o755)

            env = {
                **os.environ,
                "LITER8_RESOURCE_DIR": str(ROOT),
                "LITER8_HYBRID_BUNDLE": str(stage),
                "LITER8_SSH_BIN": str(mock_ssh),
                "LITER8_SCP_BIN": str(mock_scp),
                "FAKE_MNT_ROOT": str(mnt_root),
                "FAKE_SSH_LOG": str(log_file),
                "FAKE_BIN_DIR": str(fake_bin),
                "TEST_CHOWN_MAP": str(chown_map_path),
                "TEST_CHOWN_LOG": str(chown_log),
            }

            rc = device_hybrid_provision.run_hybrid_provision(env)
            self.assertEqual(rc, 0)

            agx_dst = mnt_root / "mnt1/System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12"
            jetsam_dst = mnt_root / "mnt1/System/Library/LaunchDaemons/com.apple.jetsamproperties.D331p.plist"
            self.assertEqual(agx_dst.read_bytes(), b"AGX-A12-BIN")
            self.assertEqual(jetsam_dst.read_bytes(), b"JETSAM-D331P")
            self.assertEqual(preexisting_exec.read_bytes(), b"MTL-BIN-NEW")
            self.assertEqual(stat.S_IMODE(preexisting_exec.stat().st_mode), 0o755)
            self.assertEqual(
                (mnt_root / f"mnt1/{exec_rel}.liter8-hybrid27-orig").read_bytes(),
                b"MTL-BIN-STOCK-OLD",
            )

            # Verify chown never ran -R on /mnt1 or /mnt2, and did cover donor files, markers, dylib, and /mnt6/Cryptexes/{OS,App}.
            chown_entries = chown_log.read_text(encoding="utf-8").splitlines()
            self.assertFalse(any(f"-R {mnt_root / 'mnt1'}" in line or f"-R {mnt_root / 'mnt2'}" in line for line in chown_entries), chown_entries)
            self.assertTrue(any(str(agx_dst) in line for line in chown_entries), chown_entries)
            self.assertTrue(any(str(mnt_root / "mnt6/Cryptexes/OS") in line for line in chown_entries), chown_entries)
            self.assertTrue(any(str(mnt_root / "mnt6/Cryptexes/App") in line for line in chown_entries), chown_entries)

            # Re-apply must preserve original backup MTL-BIN-STOCK-OLD (idempotency)
            rc2 = device_hybrid_provision.run_hybrid_provision(env)
            self.assertEqual(rc2, 0)
            self.assertEqual(
                (mnt_root / f"mnt1/{exec_rel}.liter8-hybrid27-orig").read_bytes(),
                b"MTL-BIN-STOCK-OLD",
            )

            # --check succeeds with 0:0 ownership + matching donor SHA-256
            chk_ok = device_hybrid_provision.run_hybrid_provision({**env, "LITER8_CHECK_ONLY": "1"})
            self.assertEqual(chk_ok, 0)

            # Non-0:0 ownership on a donor file must fail --check
            cmap = json.loads(chown_map_path.read_text(encoding="utf-8"))
            agx_key = os.path.realpath(str(agx_dst))
            saved_owner = cmap[agx_key]
            cmap[agx_key] = ["501", "20"]
            chown_map_path.write_text(json.dumps(cmap), encoding="utf-8")
            chk_bad_owner = subprocess.run(
                ["zsh", str(ROOT / "device/sshrd_hybrid_transplant.sh"), "--bundle", str(stage), "--check"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(chk_bad_owner.returncode, 0)
            self.assertIn("expected 0:0", chk_bad_owner.stderr)
            cmap[agx_key] = saved_owner
            chown_map_path.write_text(json.dumps(cmap), encoding="utf-8")

            # Tampered donor file content must fail --check SHA-256 readback
            agx_dst.write_bytes(b"TAMPERED")
            chk_bad_sha = subprocess.run(
                ["zsh", str(ROOT / "device/sshrd_hybrid_transplant.sh"), "--bundle", str(stage), "--check"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(chk_bad_sha.returncode, 0)
            self.assertIn("SHA-256 mismatch", chk_bad_sha.stderr)

            # --rollback restores preexisting exec file from backup and removes new donor files & dylib
            rc_rb = device_hybrid_provision.run_hybrid_provision({**env, "LITER8_HYBRID_ROLLBACK": "1"})
            self.assertEqual(rc_rb, 0)
            self.assertEqual(preexisting_exec.read_bytes(), b"MTL-BIN-STOCK-OLD")
            self.assertFalse((mnt_root / f"mnt1/{exec_rel}.liter8-hybrid27-orig").exists())
            self.assertFalse(agx_dst.exists())
            self.assertFalse(agx_dst.parent.exists())
            self.assertFalse(jetsam_dst.exists())
            self.assertFalse((mnt_root / "mnt1/usr/lib/l8hybrid27.dylib").exists())
            self.assertFalse((mnt_root / "mnt1/usr/lib/.liter8-hybrid27-pid1").exists())
            self.assertFalse((mnt_root / "mnt2/jb/.liter8-hybrid27").exists())

            # Staged donor corruption on host fails before modifying /mnt1
            (stage / "donor-overlay/System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12").write_bytes(b"CORRUPT")
            bad_stage = subprocess.run(
                ["zsh", str(ROOT / "device/sshrd_hybrid_transplant.sh"), "--bundle", str(stage)],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(bad_stage.returncode, 0)
            self.assertIn("integrity mismatch", bad_stage.stderr)
            self.assertFalse(agx_dst.exists())

    def test_roothide_arms_localauth_cleanly_and_skips_when_stale_passcode_db_present(self):
        with tempfile.TemporaryDirectory(prefix="l8-htransplant-la-") as td:
            tmp = Path(td)
            boot_root, user_root, cryptex_os, guards = _make_fake_trees(tmp)
            stage = tmp / "bundle"
            hybrid_rootfs.prepare_hybrid_bundle(
                boot_root, user_root, cryptex_os, stage, guards, check_only=False
            )

            mnt_root, mock_ssh, mock_scp, log_file, fake_bin = self._setup_fs_mock_ssh(tmp)
            jb_name = ".jbroot-A1B2C3D4E5F60710"
            jbroot = mnt_root / f"mnt2/containers/Bundle/Application/{jb_name}"
            (jbroot / "usr/lib/TweakInject").mkdir(parents=True)
            (jbroot / "usr/lib/TweakInject/l8localauth.dylib").write_bytes(b"MOCK-LOCALAUTH")

            env = {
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

            # 1. Fresh install (no com.liter8.passcode.db): arms <jbroot>/.liter8-localauth
            rc = device_hybrid_provision.run_hybrid_provision(env)
            self.assertEqual(rc, 0)
            self.assertTrue((jbroot / ".liter8-localauth").is_file())

            # 2. Existing stale com.liter8.passcode.db with disarmed marker: leaves disarmed
            (jbroot / ".liter8-localauth").unlink()
            stale_db = (
                mnt_root
                / f"mnt2/mobile/Containers/Shared/AppGroup/{jb_name}/var/mobile/Library/Preferences/com.liter8.passcode.db"
            )
            stale_db.parent.mkdir(parents=True, exist_ok=True)
            stale_db.write_bytes(b"STALE-PASSCODE-DB")

            rc2 = device_hybrid_provision.run_hybrid_provision(env)
            self.assertEqual(rc2, 0)
            self.assertFalse((jbroot / ".liter8-localauth").exists())

    def test_preboot_cryptex_auto_syncs_over_existing_22h390_and_verifies_subcache19(self):
        with tempfile.TemporaryDirectory(prefix="l8-htransplant-cr-") as td:
            tmp = Path(td)
            boot_root, user_root, cryptex_os, guards = _make_fake_trees(tmp)
            stage = tmp / "bundle"
            hybrid_rootfs.prepare_hybrid_bundle(
                boot_root, user_root, cryptex_os, stage, guards, check_only=False
            )

            # Populate staged patched .01 and .19 subcaches + manifest records
            dyld_dir = stage / "preboot-stage/Cryptexes/OS/System/Library/Caches/com.apple.dyld"
            sc01_bytes = b"PATCHED-SUBCACHE-01-DATA"
            sc19_bytes = b"PATCHED-SUBCACHE-19-DATA"
            (dyld_dir / "dyld_shared_cache_arm64e.01").write_bytes(sc01_bytes)
            (dyld_dir / "dyld_shared_cache_arm64e.19").write_bytes(sc19_bytes)

            c_manifest_path = stage / "preboot-stage/hybrid-cryptex-manifest.json"
            c_manifest = json.loads(c_manifest_path.read_text(encoding="utf-8"))
            c_manifest["dscA12VAMaskPatch"] = {
                "applied": True,
                "target": "Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e.01",
                "postPatchHeadSHA256": hashlib.sha256(sc01_bytes).hexdigest(),
                "headerBytesHashed": 65536,
            }
            c_manifest["dscA12BasebandBootStrategyPatch"] = {
                "applied": True,
                "target": "Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e.19",
                "postPatchHeadSHA256": hashlib.sha256(sc19_bytes).hexdigest(),
                "headerBytesHashed": 65536,
            }
            c_manifest_path.write_text(json.dumps(c_manifest, indent=2), encoding="utf-8")

            # Verify verify_staged_bundle validates .19 header and rejects tampered .19
            self.assertTrue(hybrid_rootfs.verify_staged_bundle(stage)["verified"])
            (dyld_dir / "dyld_shared_cache_arm64e.19").write_bytes(b"TAMPERED-19")
            with self.assertRaisesRegex(hybrid_rootfs.HybridRootfsError, "subcache .19"):
                hybrid_rootfs.verify_staged_bundle(stage)
            (dyld_dir / "dyld_shared_cache_arm64e.19").write_bytes(sc19_bytes)

            mnt_root, mock_ssh, mock_scp, log_file, fake_bin = self._setup_fs_mock_ssh(tmp)
            # Pre-populate /mnt6/Cryptexes/OS with stale 22H390 DSC (fresh 22H390 restore state)
            mnt6_dyld = mnt_root / "mnt6/Cryptexes/OS/System/Library/Caches/com.apple.dyld"
            mnt6_dyld.mkdir(parents=True)
            (mnt6_dyld / "dyld_shared_cache_arm64e").write_bytes(b"OLD-22H390-DSC")

            env = {
                **os.environ,
                "LITER8_RESOURCE_DIR": str(ROOT),
                "LITER8_HYBRID_BUNDLE": str(stage),
                "LITER8_SSH_BIN": str(mock_ssh),
                "LITER8_SCP_BIN": str(mock_scp),
                "FAKE_MNT_ROOT": str(mnt_root),
                "FAKE_SSH_LOG": str(log_file),
                "FAKE_BIN_DIR": str(fake_bin),
            }

            # 1. Without --sync-cryptex, mismatching /mnt6/Cryptexes/OS auto-syncs 24B156 Cryptexes
            rc = device_hybrid_provision.run_hybrid_provision(env)
            self.assertEqual(rc, 0)
            self.assertEqual((mnt6_dyld / "dyld_shared_cache_arm64e.01").read_bytes(), sc01_bytes)
            self.assertEqual((mnt6_dyld / "dyld_shared_cache_arm64e.19").read_bytes(), sc19_bytes)

            # 2. Second run sees matching headers and skips re-syncing
            log_file.write_text("", encoding="utf-8")
            rc2 = device_hybrid_provision.run_hybrid_provision(env)
            self.assertEqual(rc2, 0)
            self.assertNotIn(".Cryptexes.liter8-stage", log_file.read_text(encoding="utf-8"))

            # 3. Symlink LITER8_HYBRID_RUNTIME_DIR fails closed
            bad_link = tmp / "rt-link"
            bad_link.symlink_to(tmp)
            with self.assertRaisesRegex(device_hybrid_provision.WorkflowError, "non-symlink directory"):
                device_hybrid_provision.run_hybrid_provision({
                    **env,
                    "LITER8_HYBRID_RUNTIME_DIR": str(bad_link),
                })

    def test_l8reboot_pin_written_trace_disarmed_and_sc19_mode_0755(self) -> None:
        l8reboot_bin = ROOT / "device/reboot/l8reboot"
        if not l8reboot_bin.is_file():
            self.skipTest("device/reboot/l8reboot binary missing")
        want_sha = hashlib.sha256(l8reboot_bin.read_bytes()).hexdigest()

        with tempfile.TemporaryDirectory(prefix="l8-htransplant-pin-") as td:
            tmp = Path(td)
            boot_root, user_root, cryptex_os, guards = _make_fake_trees(tmp)
            stage = tmp / "bundle"
            hybrid_rootfs.prepare_hybrid_bundle(
                boot_root, user_root, cryptex_os, stage, guards, check_only=False
            )
            rt_dir = stage / "runtime-overlay"
            (rt_dir / "usr/local/bin").mkdir(parents=True)
            shutil.copy2(l8reboot_bin, rt_dir / "usr/local/bin/l8reboot")

            mnt_root, mock_ssh, mock_scp, log_file, fake_bin = self._setup_fs_mock_ssh(tmp)
            (mnt_root / "mnt2/root").mkdir(parents=True, exist_ok=True)
            trace_marker = mnt_root / "mnt1/usr/lib/.liter8-hybrid27-trace"
            trace_marker.write_bytes(b"1\n")
            mnt2_tmp = mnt_root / "mnt2/tmp"
            mnt2_tmp.mkdir(parents=True, exist_ok=True)
            spawn_log = mnt2_tmp / "h27-spawn.log"
            spawn_log.write_text("stale trace\n", encoding="utf-8")
            sc19 = mnt_root / "mnt6/Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e.19"
            sc19.parent.mkdir(parents=True, exist_ok=True)
            sc19.write_bytes(b"SC19")
            sc19.chmod(0o644)

            env = {
                **os.environ,
                "LITER8_RESOURCE_DIR": str(ROOT),
                "LITER8_HYBRID_BUNDLE": str(stage),
                "LITER8_SSH_BIN": str(mock_ssh),
                "LITER8_SCP_BIN": str(mock_scp),
                "FAKE_MNT_ROOT": str(mnt_root),
                "FAKE_SSH_LOG": str(log_file),
                "FAKE_BIN_DIR": str(fake_bin),
            }

            # 1. Normal apply installs l8reboot, writes 0600 l8reboot.sha256, disarms trace, sets .19 -> 0755
            rc = device_hybrid_provision.run_hybrid_provision(env)
            self.assertEqual(rc, 0)
            pin = mnt_root / "mnt2/root/.liter8/l8reboot.sha256"
            self.assertTrue(pin.is_file())
            self.assertEqual(pin.read_text(encoding="utf-8"), want_sha + "\n")
            self.assertEqual(stat.S_IMODE(pin.stat().st_mode), 0o600)
            self.assertFalse(trace_marker.exists())
            self.assertFalse(spawn_log.exists())
            self.assertEqual(stat.S_IMODE(sc19.stat().st_mode), 0o755)

            # 2. --check verifies l8reboot.sha256 and fails if tampered
            rc_chk = device_hybrid_provision.run_hybrid_provision({**env, "LITER8_CHECK_ONLY": "1"})
            self.assertEqual(rc_chk, 0)
            pin.write_text("0" * 64 + "\n", encoding="utf-8")
            rc_bad = device_hybrid_provision.run_hybrid_provision({**env, "LITER8_CHECK_ONLY": "1"})
            self.assertNotEqual(rc_bad, 0)

            # 3. Explicit LITER8_HYBRID_TRACE=1 arms trace marker
            rc_tr = device_hybrid_provision.run_hybrid_provision({**env, "LITER8_HYBRID_TRACE": "1"})
            self.assertEqual(rc_tr, 0)
            self.assertTrue(trace_marker.is_file())
            self.assertEqual(pin.read_text(encoding="utf-8"), want_sha + "\n")


if __name__ == "__main__":
    unittest.main(verbosity=2)
