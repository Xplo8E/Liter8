#!/usr/bin/env python3
"""Unit and regression tests for `scripts/hybrid_wireless_overlay.py`."""

from __future__ import annotations

import hashlib
import io
import json
import os
import plistlib
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import hybrid_wireless_overlay as hwo  # noqa: E402
from hybrid_wireless_overlay import (  # noqa: E402
    BCMWLAN_DEXT_BINARY_RELPATH,
    BCMWLAN_DEXT_RELPATH,
    BLUETOOTH_FIRMWARE_DIR_RELPATH,
    HybridWirelessOverlayError,
    WIRELESS_MANIFEST_NAME,
    WIRELESS_OVERLAY_SCHEMA,
    apply_wireless_overlay_to_rootfs,
    build_wireless_donor_files,
    collect_wireless_overlay_entries,
    main,
    sha256_compose_bound,
    stage_wireless_overlay,
    verify_wifi_files_against_dext,
    verify_wireless_overlay,
)


def _write_bytes(path: Path, data: bytes, mode: int | None = None) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    if mode is not None:
        path.chmod(mode)
    return hashlib.sha256(data).hexdigest()


def _make_dext_binary(wifi_payloads: dict[str, bytes]) -> bytes:
    """Build a minimal 64-bit Mach-O file containing IOFileValidation bound-SHA records."""
    buf = bytearray(b"\xcf\xfa\xed\xfe" + b"\x00" * 0x1200)
    for dext_relpath, payload in sorted(wifi_payloads.items()):
        key_sha, bound_sha = sha256_compose_bound(dext_relpath, payload)
        buf.extend(key_sha)
        buf.extend(bound_sha)
    return bytes(buf)


def _build_synthetic_22_and_24_roots(tmp: Path) -> tuple[Path, Path, dict[str, bytes]]:
    boot_root = tmp / "boot-22H390"
    target_root = tmp / "target-24B156"

    wifi_payloads = {
        "Firmware/C-4377__s-B1/aladdink.trx": b"BCM4377B1-TRX-TEST",
        "Firmware/C-4377__s-B1/perf/geniek-perf.clmb": b"GENIEK-PERF-CLMB",
        "Firmware/C-4377__s-B2/geniek.trx": b"BCM4377B2-TRX-TEST",
        "PlatformConfig/iOS/aladdink-PlatformConfig.plist": plistlib.dumps(
            {"ModuleName": "aladdink", "ChipID": 0x4377}
        ),
        "PlatformConfig/iOS/geniek-PlatformConfig.plist": plistlib.dumps(
            {"ModuleName": "geniek", "ChipID": 0x4377}
        ),
    }

    for dext_relpath, payload in wifi_payloads.items():
        _write_bytes(boot_root / BCMWLAN_DEXT_RELPATH / dext_relpath, payload)

    bt_payloads = {
        "BCM4377B2_21.1.238.6949_PCIE_Genie_OS_MUR_20221212.bin": b"BT-BIN-TEST",
        "BCM4377B2_CRBv1_Genie_OS_MUR_K_R_20180716.ptb": b"BT-PTB-TEST",
    }
    for name, payload in bt_payloads.items():
        _write_bytes(boot_root / BLUETOOTH_FIRMWARE_DIR_RELPATH / name, payload)

    # Target 24B156 rootfs contains 24B156 dext executable + C-4378 / Hei/Tala / BCM4378B1
    dext_bin = _make_dext_binary(wifi_payloads)
    _write_bytes(target_root / BCMWLAN_DEXT_BINARY_RELPATH, dext_bin, mode=0o755)
    _write_bytes(target_root / BCMWLAN_DEXT_RELPATH / "Info.plist", b"24B156-INFO-PLIST")
    _write_bytes(
        target_root / BCMWLAN_DEXT_RELPATH / "_CodeSignature/CodeResources",
        b"24B156-CODESIG",
    )
    _write_bytes(
        target_root / BCMWLAN_DEXT_RELPATH / "Firmware/C-4378__s-B1/hei.trx",
        b"24B156-C4378",
    )
    _write_bytes(
        target_root / BCMWLAN_DEXT_RELPATH / "PlatformConfig/iOS/hei-PlatformConfig.plist",
        b"24B156-HEI-CFG",
    )
    _write_bytes(
        target_root / BLUETOOTH_FIRMWARE_DIR_RELPATH / "BCM4378B1_24.2.550.4125_PCIE_Hei.bin",
        b"24B156-BCM4378-BIN",
    )
    return boot_root, target_root, wifi_payloads


class HybridWirelessOverlayTests(unittest.TestCase):
    def test_collect_stage_apply_and_verify_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            boot_root, target_root, _ = _build_synthetic_22_and_24_roots(tmp)
            dext_bin = target_root / BCMWLAN_DEXT_BINARY_RELPATH

            report = collect_wireless_overlay_entries(boot_root, dext_binary=dext_bin)
            self.assertEqual(report["schema"], WIRELESS_OVERLAY_SCHEMA)
            self.assertEqual(report["wifiFirmwareCount"], 3)
            self.assertEqual(report["wifiPlatformConfigCount"], 2)
            self.assertEqual(report["bluetoothFirmwareCount"], 2)
            self.assertEqual(report["bluetoothBinCount"], 1)
            self.assertEqual(report["bluetoothPtbCount"], 1)
            self.assertEqual(report["totalCount"], 7)
            self.assertEqual(report["ioFileValidation"]["verifiedCount"], 5)

            donor_files = build_wireless_donor_files(boot_root, dext_binary=dext_bin)
            self.assertEqual(len(donor_files), 7)
            self.assertEqual(
                {d["category"] for d in donor_files},
                {"wifi_firmware", "wifi_platform_config", "bluetooth_firmware"},
            )

            staging_dir = tmp / "staging"
            dry = stage_wireless_overlay(boot_root, staging_dir, dext_binary=dext_bin, check_only=True)
            self.assertTrue(dry["checkOnly"])
            self.assertFalse((staging_dir / WIRELESS_MANIFEST_NAME).exists())

            staged = stage_wireless_overlay(boot_root, staging_dir, dext_binary=dext_bin, check_only=False)
            self.assertFalse(staged["checkOnly"])
            manifest_path = Path(staged["manifestPath"])
            overlay_dir = Path(staged["overlayDir"])
            self.assertTrue(manifest_path.is_file())
            self.assertTrue(overlay_dir.is_dir())

            verify_staged = verify_wireless_overlay(
                overlay_dir, manifest_path=manifest_path, dext_binary=dext_bin
            )
            self.assertEqual(verify_staged["verifiedCount"], 7)

            # Pre-apply dry-run check reports 7 pending writes.
            check_before = apply_wireless_overlay_to_rootfs(
                overlay_dir,
                target_root,
                manifest_path=manifest_path,
                check_only=True,
            )
            self.assertEqual(check_before["pendingCount"], 7)
            self.assertEqual(check_before["written"], 0)
            self.assertFalse((target_root / BCMWLAN_DEXT_RELPATH / "Firmware/C-4377__s-B1").exists())

            # First apply writes all 7 files while preserving 24B156 dext & C-4378/BCM4378B1 assets.
            applied = apply_wireless_overlay_to_rootfs(
                overlay_dir, target_root, manifest_path=manifest_path
            )
            self.assertEqual(applied["written"], 7)
            self.assertEqual(applied["updated"], 0)
            self.assertEqual(applied["alreadyPresent"], 0)

            self.assertEqual(
                (target_root / BCMWLAN_DEXT_RELPATH / "Info.plist").read_bytes(),
                b"24B156-INFO-PLIST",
            )
            self.assertEqual(
                (target_root / BCMWLAN_DEXT_RELPATH / "_CodeSignature/CodeResources").read_bytes(),
                b"24B156-CODESIG",
            )
            self.assertEqual(
                (target_root / BCMWLAN_DEXT_RELPATH / "Firmware/C-4378__s-B1/hei.trx").read_bytes(),
                b"24B156-C4378",
            )
            self.assertEqual(
                (
                    target_root
                    / BLUETOOTH_FIRMWARE_DIR_RELPATH
                    / "BCM4378B1_24.2.550.4125_PCIE_Hei.bin"
                ).read_bytes(),
                b"24B156-BCM4378-BIN",
            )

            # Idempotent re-apply skips unchanged matching files cleanly.
            reapplied = apply_wireless_overlay_to_rootfs(
                overlay_dir, target_root, manifest_path=manifest_path
            )
            self.assertEqual(reapplied["alreadyPresent"], 7)
            self.assertEqual(reapplied["written"], 0)
            self.assertEqual(reapplied["updated"], 0)

            verified_target = verify_wireless_overlay(target_root, manifest_path=manifest_path)
            self.assertEqual(verified_target["verifiedCount"], 7)
            self.assertEqual(verified_target["ioFileValidation"]["verifiedCount"], 5)

    def test_rejects_corrupted_wifi_firmware_against_dext_iofilevalidation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            boot_root, target_root, _ = _build_synthetic_22_and_24_roots(tmp)
            dext_bin = target_root / BCMWLAN_DEXT_BINARY_RELPATH

            # Tamper with C-4377 firmware payload so IOFileValidation bound SHA mismatches.
            fw_file = boot_root / BCMWLAN_DEXT_RELPATH / "Firmware/C-4377__s-B2/geniek.trx"
            fw_file.write_bytes(b"CORRUPTED-FIRMWARE")

            with self.assertRaises(HybridWirelessOverlayError) as ctx:
                verify_wifi_files_against_dext(boot_root, dext_bin)
            self.assertIn("bound SHA-256 mismatch", str(ctx.exception))

    def test_rejects_missing_dext_key_hash(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            boot_root, target_root, _ = _build_synthetic_22_and_24_roots(tmp)
            _write_bytes(
                boot_root / BCMWLAN_DEXT_RELPATH / "Firmware/C-4377__s-B1/extra-unknown.bin",
                b"UNKNOWN",
            )
            with self.assertRaises(HybridWirelessOverlayError) as ctx:
                verify_wifi_files_against_dext(boot_root, target_root / BCMWLAN_DEXT_BINARY_RELPATH)
            self.assertIn("key digest missing", str(ctx.exception))

    def test_rejects_symlinks_traversal_missing_bt_and_reserved_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            boot_root, target_root, _ = _build_synthetic_22_and_24_roots(tmp)

            # 1. Symlink inside BT firmware directory must fail closed.
            sym_bt = boot_root / BLUETOOTH_FIRMWARE_DIR_RELPATH / "BCM4377B2_evil.bin"
            sym_bt.symlink_to("/etc/passwd")
            with self.assertRaises(HybridWirelessOverlayError) as ctx:
                collect_wireless_overlay_entries(boot_root)
            self.assertIn("symlink", str(ctx.exception))
            sym_bt.unlink()

            # 2. Missing .ptb calibration files must fail closed.
            for p in (boot_root / BLUETOOTH_FIRMWARE_DIR_RELPATH).glob("*.ptb"):
                p.unlink()
            with self.assertRaises(HybridWirelessOverlayError) as ctx:
                collect_wireless_overlay_entries(boot_root)
            self.assertIn("expected both .bin and .ptb", str(ctx.exception))

            # Rebuild clean roots and test reserved path rejection in manifest.
        with tempfile.TemporaryDirectory() as td2:
            tmp2 = Path(td2)
            boot_root, target_root, _ = _build_synthetic_22_and_24_roots(tmp2)
            staging_dir = tmp2 / "staging"
            staged = stage_wireless_overlay(boot_root, staging_dir)
            manifest_path = Path(staged["manifestPath"])
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["donorFiles"].append({
                "relativePath": f"{BCMWLAN_DEXT_RELPATH}/Info.plist",
                "sha256": "a" * 64,
                "size": 10,
                "category": "wifi_platform_config",
            })
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

            with self.assertRaises(HybridWirelessOverlayError) as ctx:
                apply_wireless_overlay_to_rootfs(
                    staged["overlayDir"], target_root, manifest_path=manifest_path
                )
            self.assertIn("disallowed", str(ctx.exception))

            # Path traversal in sha256_compose_bound also fails closed.
            with self.assertRaises(HybridWirelessOverlayError):
                sha256_compose_bound("../escape", b"data")

    def test_verify_detects_post_apply_target_tampering_and_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            boot_root, target_root, _ = _build_synthetic_22_and_24_roots(tmp)
            staging_dir = tmp / "staging"

            out = io.StringIO()
            with redirect_stdout(out):
                rc = main([
                    "stage",
                    "--boot-rootfs", str(boot_root),
                    "--staging-dir", str(staging_dir),
                    "--dext-binary", str(target_root / BCMWLAN_DEXT_BINARY_RELPATH),
                ])
            self.assertEqual(rc, 0)
            manifest_path = staging_dir / WIRELESS_MANIFEST_NAME
            overlay_dir = staging_dir / "overlay"

            with redirect_stdout(io.StringIO()):
                rc_apply = main([
                    "apply",
                    "--source-root", str(overlay_dir),
                    "--target-rootfs", str(target_root),
                    "--manifest", str(manifest_path),
                ])
            self.assertEqual(rc_apply, 0)

            with redirect_stdout(io.StringIO()):
                rc_verify = main([
                    "verify",
                    "--root", str(target_root),
                    "--manifest", str(manifest_path),
                ])
            self.assertEqual(rc_verify, 0)

            # Corrupt a deployed BT file and confirm verify exits 1 cleanly.
            bt_deployed = (
                target_root
                / BLUETOOTH_FIRMWARE_DIR_RELPATH
                / "BCM4377B2_CRBv1_Genie_OS_MUR_K_R_20180716.ptb"
            )
            bt_deployed.write_bytes(b"TAMPERED-PTB")
            rc_bad = main([
                "verify",
                "--root", str(target_root),
                "--manifest", str(manifest_path),
            ])
            self.assertEqual(rc_bad, 1)


if __name__ == "__main__":
    unittest.main()
