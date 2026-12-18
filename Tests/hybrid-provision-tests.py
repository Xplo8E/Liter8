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


if __name__ == "__main__":
    unittest.main(verbosity=2)
