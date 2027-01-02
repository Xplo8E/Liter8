#!/usr/bin/env python3
# pyright: reportMissingImports=false
"""Unit and negative tests for scripts/hybrid_board_assets.py."""

from __future__ import annotations

import hashlib
import json
import os
import plistlib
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


_CAPTURE_REL = "System/Library/PrivateFrameworks/CMCapture.framework"


def _minimal_d331p_capture_session(*, overrides: object = None) -> dict:
    dual: dict = {
        "uniqueName": "Back Dual Camera",
        "baseCaptureDeviceUniqueName": "Back Camera",
        "mediaType": "vide",
        "stillImageDepthDataType": 1,
        "synchronizedStreamsSwitchOverParameters": {"minFocusDistanceChange": 15},
        "synchronizedStreamsSlaveFrameRates": {
            "NominalSlaveFrameRate": 3,
            "ElevatedSlaveFrameRate": 7,
            "ElevatedSlaveFrameRateZoomFactorRange": [1.5, 2.5],
        },
    }
    if overrides is not None:
        dual["synchronizedStreamsBaseZoomFactorOverrides"] = overrides
    return {
        "AVCaptureDevices": [
            {"uniqueName": "Back Camera", "mediaType": "vide"},
            {
                "uniqueName": "Back Telephoto Camera",
                "baseCaptureDeviceUniqueName": "Back Camera",
                "mediaType": "vide",
            },
            dual,
        ]
    }


def _minimal_d331p_camera_setup() -> dict:
    return {
        "TuningParameters": {
            "DefaultSensorIDs": {
                "PortTypeBack": "0x0403",
                "PortTypeBackTelephoto": "0x0356",
            },
            "PortTypeBackTelephoto": {
                "0x0356": {
                    "BasicStillParameters": {
                        "Calibration": {
                            "defaultFocalLengthWideMicrometers": 4000.0,
                            "defaultFocalLengthTeleMicrometers": 6600.0,
                        }
                    }
                }
            },
        }
    }


def _minimal_24b156_reference_plist(*, overrides: object = None) -> dict:
    dual: dict = {
        "uniqueName": "Back Dual Camera",
        "baseCaptureDeviceUniqueName": "Back Camera",
        "mediaType": "vide",
    }
    if overrides is not None:
        dual["synchronizedStreamsBaseZoomFactorOverrides"] = overrides
    return {
        "AVCaptureDevices": [
            {"uniqueName": "Back Camera", "mediaType": "vide"},
            dual,
        ]
    }


def _write_plist(path: Path, obj: dict) -> bytes:
    data = plistlib.dumps(obj, fmt=plistlib.FMT_BINARY)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return data


def _install_capture_fixtures(
    donor: Path,
    target: Path,
    *,
    session: dict | None = None,
    setup: dict | None = None,
    reference: dict | None | bool = True,
) -> tuple[bytes, bytes]:
    session_bytes = _write_plist(
        donor / _CAPTURE_REL / "D331p" / "AVCaptureSession.plist",
        session if session is not None else _minimal_d331p_capture_session(),
    )
    setup_bytes = _write_plist(
        donor / _CAPTURE_REL / "D331p" / "CameraSetup.plist",
        setup if setup is not None else _minimal_d331p_camera_setup(),
    )
    if reference is True:
        _write_plist(
            target / _CAPTURE_REL / "D431" / "AVCaptureSession.plist",
            _minimal_24b156_reference_plist(
                overrides={"PortTypeBackWide": 1.0, "PortTypeBackTelephoto": 1.976}
            ),
        )
        _write_plist(
            target / _CAPTURE_REL / "iOS" / "AVCaptureSession.plist",
            {"UnrelatedBasePlist": True},
        )
    elif isinstance(reference, dict):
        _write_plist(target / _CAPTURE_REL / "D431" / "AVCaptureSession.plist", reference)
    return session_bytes, setup_bytes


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

    def test_stage_adds_d331p_sync_base_zoom_when_24b156_schema_expects(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            donor = base / "donor"
            target = base / "target"
            out = base / "staged"
            donor.mkdir()
            target.mkdir()
            _populate_synthetic_donor(donor, "D331p")
            donor_session, donor_setup = _install_capture_fixtures(donor, target)
            rel_session = f"{_CAPTURE_REL}/D331p/AVCaptureSession.plist"

            plan = hba.plan_board_assets(donor, target, "D331p")
            self.assertEqual(
                next(e["sha256"] for e in plan["files"] if e["path"] == rel_session),  # type: ignore[index]
                hashlib.sha256(donor_session).hexdigest(),
            )

            staged = hba.stage_board_assets(donor, target, out, "D331p")
            staged_session = (out / rel_session).read_bytes()
            parsed = plistlib.loads(staged_session)
            donor_parsed = plistlib.loads(donor_session)
            dual = next(
                d for d in parsed["AVCaptureDevices"] if d.get("uniqueName") == "Back Dual Camera"
            )
            donor_dual = next(
                d for d in donor_parsed["AVCaptureDevices"] if d.get("uniqueName") == "Back Dual Camera"
            )
            self.assertEqual(
                dual["synchronizedStreamsBaseZoomFactorOverrides"],
                {"PortTypeBackWide": 1.0, "PortTypeBackTelephoto": 2.0},
            )
            for key, value in donor_dual.items():
                if key == "synchronizedStreamsSwitchOverParameters":
                    continue
                self.assertEqual(dual[key], value)
            self.assertEqual(
                dual["synchronizedStreamsSwitchOverParameters"],
                {
                    "minFocusDistanceChange": 15,
                    "teleExposureLimitsDisabled": True,
                },
            )
            self.assertEqual(dual["stillImageDepthDataType"], 1)
            self.assertEqual((out / f"{_CAPTURE_REL}/D331p/CameraSetup.plist").read_bytes(), donor_setup)

            manifest_entry = next(
                e for e in staged["files"] if e["path"] == rel_session  # type: ignore[index]
            )
            self.assertEqual(manifest_entry["sha256"], hashlib.sha256(staged_session).hexdigest())
            self.assertEqual(manifest_entry["size"], len(staged_session))
            self.assertEqual(manifest_entry["bootSHA256"], hashlib.sha256(donor_session).hexdigest())
            self.assertEqual(
                staged["totalMissingBytes"],
                sum(e["size"] for e in staged["files"]),  # type: ignore[index]
            )
            self.assertEqual(
                json.loads((out / "hybrid-board-assets-manifest.json").read_text()),
                staged,
            )

            rerun = hba.stage_board_assets(donor, target, out, "D331p")
            self.assertEqual(rerun, staged)
            self.assertEqual((out / rel_session).read_bytes(), staged_session)

    def test_stage_preserves_existing_d331p_sync_base_zoom_and_adds_tele_override(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            donor = base / "donor"
            target = base / "target"
            out = base / "staged"
            donor.mkdir()
            target.mkdir()
            _populate_synthetic_donor(donor, "D331p")
            existing = {"PortTypeBackWide": 1.0, "PortTypeBackTelephoto": 1.5}
            donor_session, _ = _install_capture_fixtures(
                donor,
                target,
                session=_minimal_d331p_capture_session(overrides=existing),
            )
            rel_session = f"{_CAPTURE_REL}/D331p/AVCaptureSession.plist"

            staged = hba.stage_board_assets(donor, target, out, "D331p")
            staged_session = (out / rel_session).read_bytes()
            parsed = plistlib.loads(staged_session)
            dual = next(
                d for d in parsed["AVCaptureDevices"] if d.get("uniqueName") == "Back Dual Camera"
            )
            self.assertEqual(dual["synchronizedStreamsBaseZoomFactorOverrides"], existing)
            self.assertEqual(
                dual["synchronizedStreamsSwitchOverParameters"],
                {"minFocusDistanceChange": 15, "teleExposureLimitsDisabled": True},
            )
            manifest_entry = next(
                e for e in staged["files"] if e["path"] == rel_session  # type: ignore[index]
            )
            self.assertEqual(manifest_entry["sha256"], hashlib.sha256(staged_session).hexdigest())
            self.assertEqual(manifest_entry["bootSHA256"], hashlib.sha256(donor_session).hexdigest())

    def test_stage_skips_when_both_d331p_capture_overrides_present(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            donor = base / "donor"
            target = base / "target"
            out = base / "staged"
            donor.mkdir()
            target.mkdir()
            _populate_synthetic_donor(donor, "D331p")
            session = _minimal_d331p_capture_session(
                overrides={"PortTypeBackWide": 1.0, "PortTypeBackTelephoto": 1.5}
            )
            session["AVCaptureDevices"][2]["synchronizedStreamsSwitchOverParameters"][
                "teleExposureLimitsDisabled"
            ] = False
            donor_session, _ = _install_capture_fixtures(
                donor, target, session=session
            )
            rel_session = f"{_CAPTURE_REL}/D331p/AVCaptureSession.plist"

            staged = hba.stage_board_assets(donor, target, out, "D331p")
            self.assertEqual((out / rel_session).read_bytes(), donor_session)
            manifest_entry = next(
                e for e in staged["files"] if e["path"] == rel_session  # type: ignore[index]
            )
            self.assertEqual(manifest_entry["sha256"], hashlib.sha256(donor_session).hexdigest())
            self.assertNotIn("bootSHA256", manifest_entry)

    def test_stage_rejects_non_boolean_tele_exposure_override(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            donor = base / "donor"
            target = base / "target"
            out = base / "staged"
            donor.mkdir()
            target.mkdir()
            _populate_synthetic_donor(donor, "D331p")
            session = _minimal_d331p_capture_session()
            session["AVCaptureDevices"][2]["synchronizedStreamsSwitchOverParameters"][
                "teleExposureLimitsDisabled"
            ] = "yes"
            _install_capture_fixtures(donor, target, session=session)
            with self.assertRaises(hba.BoardAssetError):
                hba.stage_board_assets(donor, target, out, "D331p")
            self.assertFalse(out.exists())

    def test_stage_skips_sync_base_zoom_when_24b156_schema_lacks_key(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            donor = base / "donor"
            target = base / "target"
            out = base / "staged"
            donor.mkdir()
            target.mkdir()
            _populate_synthetic_donor(donor, "D331p")
            donor_session, _ = _install_capture_fixtures(
                donor,
                target,
                reference=_minimal_24b156_reference_plist(),
            )
            rel_session = f"{_CAPTURE_REL}/D331p/AVCaptureSession.plist"

            staged = hba.stage_board_assets(donor, target, out, "D331p")
            self.assertEqual((out / rel_session).read_bytes(), donor_session)
            manifest_entry = next(
                e for e in staged["files"] if e["path"] == rel_session  # type: ignore[index]
            )
            self.assertEqual(manifest_entry["sha256"], hashlib.sha256(donor_session).hexdigest())

    def test_stage_fails_closed_on_unexpected_d331p_or_reference_structure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            donor = base / "donor"
            target = base / "target"
            out = base / "staged"
            donor.mkdir()
            target.mkdir()
            _populate_synthetic_donor(donor, "D331p")

            # Malformed existing override value must fail closed, not overwrite.
            _install_capture_fixtures(
                donor,
                target,
                session=_minimal_d331p_capture_session(overrides=["unexpected"]),
            )
            with self.assertRaises(hba.BoardAssetError):
                hba.stage_board_assets(donor, target, out, "D331p")
            self.assertFalse(out.exists())
            self.assertEqual(
                [p.name for p in base.iterdir() if p.name.startswith(".l8-board-assets-")],
                [],
            )

            # Missing telephoto constituent must fail closed.
            session = _minimal_d331p_capture_session()
            session["AVCaptureDevices"] = [
                d for d in session["AVCaptureDevices"] if d["uniqueName"] != "Back Telephoto Camera"
            ]
            _install_capture_fixtures(donor, target, session=session)
            with self.assertRaises(hba.BoardAssetError):
                hba.stage_board_assets(donor, target, out, "D331p")

            # Malformed 24B156 reference schema fails closed.
            _install_capture_fixtures(
                donor,
                target,
                reference=_minimal_24b156_reference_plist(overrides={"PortTypeBackWide": 1.0}),
            )
            with self.assertRaises(hba.BoardAssetError):
                hba.plan_board_assets(donor, target, "D331p")


if __name__ == "__main__":
    unittest.main()
