#!/usr/bin/env python3
"""Unit and negative tests for scripts/hybrid_board_assets.py."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import hybrid_board_assets as hba  # noqa: E402


_FILE_SUFFIXES = (
    ".plist",
    ".afpp",
    ".metallib",
    ".hwx",
    ".net",
    ".precompilation_info",
    ".shape",
)


def _populate_synthetic_donor(root: Path, board: str = "D331p") -> list[str]:
    profile = hba.SUPPORTED_BOARDS[board]
    created: list[str] = []
    for _, rel in hba.asset_roots_for_board(profile):
        p = root / rel
        if rel.endswith(_FILE_SUFFIXES):
            p.parent.mkdir(parents=True, exist_ok=True)
            payload = f"donor:{rel}".encode("utf-8")
            p.write_bytes(payload)
            created.append(rel)
        else:
            f = p / "sample.bin"
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(f"donor:{rel}/sample.bin".encode("utf-8"))
            created.append(f"{rel}/sample.bin")
    return sorted(created)


class HybridBoardAssetsTests(unittest.TestCase):
    def test_plan_and_stage_missing_assets_and_idempotency(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            donor = base / "donor"
            target = base / "target"
            out = base / "staged"
            donor.mkdir()
            target.mkdir()
            expected = _populate_synthetic_donor(donor, "D331p")

            # Pre-populate one file in target to verify existing files are skipped cleanly.
            existing = "usr/share/kpep/a12.plist"
            (target / existing).parent.mkdir(parents=True, exist_ok=True)
            (target / existing).write_bytes(b"target-already-has-it")

            plan = hba.plan_board_assets(donor, target, "D331pAP")
            self.assertEqual(plan["board"], "D331p")
            self.assertEqual(plan["aneArch"], "h11")
            self.assertEqual(plan["categories"], ["ane", "audio", "camera", "platform"])
            self.assertEqual(plan["alreadyPresentCount"], 1)
            self.assertEqual(plan["missingCount"], len(expected) - 1)
            planned_paths = [item["path"] for item in plan["files"]]  # type: ignore[index]
            self.assertNotIn(existing, planned_paths)

            staged = hba.stage_board_assets(donor, target, out, "D331p")
            self.assertEqual(staged, plan)
            manifest = json.loads((out / "hybrid-board-assets-manifest.json").read_text())
            self.assertEqual(manifest, plan)
            for item in plan["files"]:  # type: ignore[index]
                fp = out / item["path"]
                self.assertTrue(fp.is_file())
                self.assertEqual(hashlib.sha256(fp.read_bytes()).hexdigest(), item["sha256"])

            # Repeated invocation must be idempotent and leave no temp dirs behind.
            rerun = hba.stage_board_assets(donor, target, out, "D331p")
            self.assertEqual(rerun, plan)
            leftovers = [p.name for p in base.iterdir() if p.name.startswith(".l8-board-assets-")]
            self.assertEqual(leftovers, [])

    def test_category_filter_selects_only_requested_subset(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            donor = base / "donor"
            target = base / "target"
            donor.mkdir()
            target.mkdir()
            _populate_synthetic_donor(donor, "D331p")

            plan = hba.plan_board_assets(donor, target, "D331p", categories=["audio"])
            self.assertEqual(plan["categories"], ["audio"])
            self.assertEqual(plan["missingCount"], 4)
            planned_paths = [f["path"] for f in plan["files"]]  # type: ignore[index]
            self.assertIn("System/Library/Audio/Tunings/IRs/D331p/sample.bin", planned_paths)
            self.assertTrue(all(f["category"] == "audio" for f in plan["files"]))  # type: ignore[index]

    def test_camera_category_includes_full_disparity_v3_and_ub_bundles_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            donor = base / "donor"
            target = base / "target"
            donor.mkdir()
            target.mkdir()
            _populate_synthetic_donor(donor, "D331p")

            # Add unused g12p slice to UB.bundle and verify it is excluded.
            unused_g12p = donor / "System/Library/VideoProcessors/UB.bundle/g12p/pipelines.g12p"
            unused_g12p.parent.mkdir(parents=True, exist_ok=True)
            unused_g12p.write_bytes(b"unused-g12p")

            # Pre-populate 24B156 top-level MetalFilter files to prove we keep target versions.
            mf = target / "System/Library/VideoProcessors/MetalFilter.bundle"
            (mf / "_CodeSignature").mkdir(parents=True, exist_ok=True)
            (mf / "Info.plist").write_bytes(b"target-mf-plist")
            (mf / "default.metallib").write_bytes(b"target-mf-metallib")

            plan = hba.plan_board_assets(donor, target, "D331p", categories=["camera"])
            planned_paths = {f["path"] for f in plan["files"]}  # type: ignore[index]
            for bundle in ("DisparityV3.bundle", "UB.bundle"):
                prefix = f"System/Library/VideoProcessors/{bundle}"
                self.assertIn(f"{prefix}/Info.plist", planned_paths)
                self.assertIn(f"{prefix}/default.metallib", planned_paths)
                self.assertIn(f"{prefix}/_CodeSignature/sample.bin", planned_paths)
                self.assertIn(f"{prefix}/g11p/sample.bin", planned_paths)
            self.assertNotIn("System/Library/VideoProcessors/UB.bundle/g12p/pipelines.g12p", planned_paths)
            for bundle in ("DepthProcessorV1.bundle", "MattingV2.bundle", "MetalFilter.bundle", "SDOFRenderingV3.bundle", "VideoStabilizationV2.bundle"):
                prefix = f"System/Library/VideoProcessors/{bundle}"
                self.assertIn(f"{prefix}/g11p/sample.bin", planned_paths)
                self.assertNotIn(f"{prefix}/Info.plist", planned_paths)
                self.assertNotIn(f"{prefix}/default.metallib", planned_paths)
                self.assertNotIn(f"{prefix}/_CodeSignature/sample.bin", planned_paths)

    def test_ane_category_includes_h11_scene_intelligence_and_imaging_networks_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            donor = base / "donor"
            target = base / "target"
            donor.mkdir()
            target.mkdir()
            _populate_synthetic_donor(donor, "D331p")

            # Add excluded A13+ deep_fusion H12/H11 files and verify neither is staged.
            for unused in (
                "System/Library/ImagingNetworks/deep_fusion.H11.espresso.hwx",
                "System/Library/ImagingNetworks/deep_fusion_lowlight.H11.espresso.hwx",
                "System/Library/ImagingNetworks/deep_fusion.H12.espresso.hwx",
                "System/Library/PrivateFrameworks/SceneIntelligence.framework/h12/SceneSegmentationV9G_h12.bundle/H12.bundle/H12.e5",
            ):
                up = donor / unused
                up.parent.mkdir(parents=True, exist_ok=True)
                up.write_bytes(b"excluded")

            plan = hba.plan_board_assets(donor, target, "D331p", categories=["ane"])
            self.assertEqual(plan["aneArch"], "h11")
            self.assertEqual(plan["categories"], ["ane"])
            self.assertEqual(plan["missingCount"], 32)  # 1 SceneIntelligence/h11 dir + 7*4 espresso + 3 E5 bundles
            self.assertTrue(all(f["category"] == "ane" for f in plan["files"]))  # type: ignore[index]
            planned_paths = {f["path"] for f in plan["files"]}  # type: ignore[index]
            self.assertIn(
                "System/Library/PrivateFrameworks/SceneIntelligence.framework/h11/sample.bin",
                planned_paths,
            )
            self.assertIn(
                "System/Library/ImagingNetworks/hairnet-v1.H11.espresso.hwx",
                planned_paths,
            )
            self.assertIn(
                "System/Library/ImagingNetworks/smartcam_5_2_0.H11.E5.espresso.bundle/sample.bin",
                planned_paths,
            )
            self.assertNotIn("System/Library/ImagingNetworks/deep_fusion.H11.espresso.hwx", planned_paths)
            self.assertNotIn("System/Library/ImagingNetworks/deep_fusion_lowlight.H11.espresso.hwx", planned_paths)
            self.assertNotIn("System/Library/ImagingNetworks/deep_fusion.H12.espresso.hwx", planned_paths)
            self.assertNotIn(
                "System/Library/PrivateFrameworks/SceneIntelligence.framework/h12/SceneSegmentationV9G_h12.bundle/H12.bundle/H12.e5",
                planned_paths,
            )

    def test_ane_category_rejects_missing_h11_donor_and_unknown_category(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            donor = base / "donor"
            target = base / "target"
            donor.mkdir()
            target.mkdir()
            _populate_synthetic_donor(donor, "D331p")

            with self.assertRaises(hba.BoardAssetError):
                hba.plan_board_assets(donor, target, "D331p", categories=["nonexistent"])

            (donor / "System/Library/ImagingNetworks/hairnet-v1.H11.espresso.hwx").unlink()
            with self.assertRaises(hba.BoardAssetError):
                hba.plan_board_assets(donor, target, "D331p", categories=["ane"])

    def test_rejects_unknown_board_missing_donor_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            donor = base / "donor"
            target = base / "target"
            donor.mkdir()
            target.mkdir()

            with self.assertRaises(hba.BoardAssetError):
                hba.plan_board_assets(donor, target, "D421")

            with self.assertRaises(hba.BoardAssetError):
                hba.plan_board_assets(donor, target, "D331p")

            _populate_synthetic_donor(donor, "D331p")
            # Replace a donor file with a symlink -> must fail closed.
            sym_target = base / "outside.plist"
            sym_target.write_bytes(b"secret")
            kpep = donor / "usr/share/kpep/a12.plist"
            kpep.unlink()
            os.symlink(sym_target, kpep)
            with self.assertRaises(hba.BoardAssetError):
                hba.plan_board_assets(donor, target, "D331p")

            # Restore donor file and place a symlink in target -> must fail closed.
            kpep.unlink()
            kpep.write_bytes(b"donor:a12")
            t_kpep = target / "usr/share/kpep/a12.plist"
            t_kpep.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(sym_target, t_kpep)
            with self.assertRaises(hba.BoardAssetError):
                hba.plan_board_assets(donor, target, "D331p")

    def test_rejects_traversal_path(self) -> None:
        with self.assertRaises(hba.BoardAssetError):
            hba._validate_rel_path("../etc/passwd")
        with self.assertRaises(hba.BoardAssetError):
            hba._validate_rel_path("/abs/path")


if __name__ == "__main__":
    unittest.main()
