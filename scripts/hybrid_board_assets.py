#!/usr/bin/env python3
"""Plan and stage missing donor board-specific assets for hybrid rootfs overlays.

Addresses the missing iOS 18.7.12 (22H390) A12 board assets absent from iOS 27
(24B156) roots — notably VirtualAudio / MediaExperience tunings (audiomxd),
CMCapture / ISP / MediaToolbox / g11p camera processors (cameracaptured),
EventTimingProfiles, PPM BatteryModels, ThermalMonitor plists, and kpep a12.

This module is standalone so callers (such as scripts/hybrid_rootfs.py) can
invoke it without duplicating board asset logic or bypassing containment checks.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import plistlib
import shutil
import stat
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Sequence, Tuple


class BoardAssetError(RuntimeError):
    """Raised on invalid inputs, unknown boards, unsafe paths, or hash mismatches."""


@dataclass(frozen=True)
class BoardProfile:
    board_tag: str      # e.g. "D331p"
    lower_tag: str      # e.g. "d331p"
    gpu_tag: str        # e.g. "g11p"
    soc_kpep: str       # e.g. "a12"
    ane_arch: str = "h11"
    has_battery_model: bool = True


# Known A12 donor profiles for 22H390. Unknown boards fail closed.
SUPPORTED_BOARDS: Dict[str, BoardProfile] = {
    "D321": BoardProfile(board_tag="D321", lower_tag="d321", gpu_tag="g11p", soc_kpep="a12", has_battery_model=True),
    "D331": BoardProfile(board_tag="D331", lower_tag="d331", gpu_tag="g11p", soc_kpep="a12", has_battery_model=False),
    "D331p": BoardProfile(board_tag="D331p", lower_tag="d331p", gpu_tag="g11p", soc_kpep="a12", has_battery_model=True),
}

# VideoProcessor bundles removed in 24B156 that 24B156 CMCapture / AppleCVAPhoto
# still load on A12: stage top-level metadata, Metal library, signature, and
# target GPU pipeline dir (omitting unused sibling GPU slices such as g12p).
_FULL_VIDEO_PROCESSOR_BUNDLES: Tuple[str, ...] = (
    "DisparityV3.bundle",
    "UB.bundle",
)

# VideoProcessor bundles still shipped by 24B156: keep 24B156's top-level
# Info.plist / default.metallib / _CodeSignature and add only the donor GPU dir.
_GPU_ONLY_VIDEO_PROCESSOR_BUNDLES: Tuple[str, ...] = (
    "DepthProcessorV1.bundle",
    "MattingV2.bundle",
    "MetalFilter.bundle",
    "SDOFRenderingV3.bundle",
    "VideoStabilizationV2.bundle",
)

_VIDEO_PROCESSOR_BUNDLES: Tuple[str, ...] = (
    _FULL_VIDEO_PROCESSOR_BUNDLES + _GPU_ONLY_VIDEO_PROCESSOR_BUNDLES
)

# Pre-existing ANE ImagingNetworks models removed as H11 slices in 24B156
# (A13+ deep_fusion / deep_fusion_lowlight are intentionally excluded for h11).
_IMAGING_NETWORK_ESPRESSO_MODELS: Tuple[str, ...] = (
    "hairnet-v1",
    "personsemantics-preview",
    "rgbbasedpersonsegmentation-u8",
    "subject_tracking_initializer_v2",
    "subject_tracking_tracker_v2",
    "tap_to_box_v2_fp16",
    "text_localization-1_11_0",
)

_IMAGING_NETWORK_ESPRESSO_SUFFIXES: Tuple[str, ...] = (
    "espresso.hwx",
    "espresso.net",
    "espresso.precompilation_info",
    "espresso.shape",
)

_IMAGING_NETWORK_E5_BUNDLES: Tuple[str, ...] = (
    "personsemantics-preview",
    "personsemantics-u8-v3",
    "smartcam_5_2_0",
)

_VALID_CATEGORIES: frozenset[str] = frozenset({"audio", "camera", "platform", "ane"})

_CAPTURE_FRAMEWORK_RELPATH = "System/Library/PrivateFrameworks/CMCapture.framework"
_AVCAPTURE_SESSION_BASENAME = "AVCaptureSession.plist"
_CAMERA_SETUP_BASENAME = "CameraSetup.plist"
_SYNC_BASE_ZOOM_OVERRIDES_KEY = "synchronizedStreamsBaseZoomFactorOverrides"
_SYNC_BASE_ZOOM_PORT_TYPES = ("PortTypeBackWide", "PortTypeBackTelephoto")
# Round 13 measured 2x switching from PortTypeBackTelephoto back to
# PortTypeBack after a few frames. 22H390 tele AE properties are read under
# 24B156 userland, so BWBravoStreamSelector can treat every tele frame as at
# max gain/EIT and take its exposure-limit fallback. Disable that optional
# switch-over gate; focus-distance and other stream-selection checks remain.
_SYNC_TELE_EXPOSURE_LIMITS_DISABLED_KEY = "teleExposureLimitsDisabled"

# D331p Back Dual Camera telephoto/wide base zoom factor.
# The 22H390 D331p cameracaptured volatile source table measures
# BravoSwitchOverVideoZoomFactors = [2.0] (and WithoutFudge = [2.0]) for the
# built-in_video:3 virtual device. The CameraSetup.plist 6600/4000 um physical
# focal lengths are not the AVFoundation FOV zoom ratio: 24B156 D431 ships the
# same 6600/4000 focal calibration with a 1.976 base zoom override. Use the
# measured D331p 2x telephoto ratio rather than copying D431's 1.976.
_D331P_SYNC_BASE_ZOOM_OVERRIDES: dict[str, float] = {
    "PortTypeBackWide": 1.0,
    "PortTypeBackTelephoto": 2.0,
}


def _capture_session_rel_path(board_tag: str) -> str:
    return f"{_CAPTURE_FRAMEWORK_RELPATH}/{board_tag}/{_AVCAPTURE_SESSION_BASENAME}"


def _load_plist_dict(raw: bytes, label: str) -> dict[str, object]:
    try:
        parsed = plistlib.loads(raw)
    except Exception as exc:
        raise BoardAssetError(f"Invalid plist for {label}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise BoardAssetError(f"Plist root is not a dictionary for {label}")
    return parsed


def _target_24b156_expects_sync_base_zoom(target_root: Path) -> bool:
    """Detect the 24B156 schema from the target CMCapture board plists."""
    framework = target_root / _CAPTURE_FRAMEWORK_RELPATH
    if not os.path.lexists(framework):
        return False
    if framework.is_symlink() or not framework.is_dir():
        raise BoardAssetError(f"24B156 CMCapture.framework is not a directory: {framework}")
    expects = False
    for entry in sorted(framework.iterdir()):
        if entry.is_symlink() or not entry.is_dir():
            continue
        plist_path = entry / _AVCAPTURE_SESSION_BASENAME
        if not os.path.lexists(plist_path):
            continue
        try:
            st = os.lstat(plist_path)
        except OSError as exc:
            raise BoardAssetError(f"Cannot inspect 24B156 capture plist {plist_path}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise BoardAssetError(f"Unexpected 24B156 capture plist: {plist_path}")
        data = _load_plist_dict(plist_path.read_bytes(), f"24B156 reference {plist_path}")
        devices = data.get("AVCaptureDevices")
        if devices is None:
            continue  # Shared iOS base plist, not a board schema.
        if not isinstance(devices, list):
            raise BoardAssetError(f"Unexpected AVCaptureDevices in 24B156 reference {plist_path}")
        for device in devices:
            if not isinstance(device, dict):
                raise BoardAssetError(f"Unexpected device entry in 24B156 reference {plist_path}")
            if device.get("uniqueName") != "Back Dual Camera":
                continue
            if _SYNC_BASE_ZOOM_OVERRIDES_KEY not in device:
                continue
            overrides = device[_SYNC_BASE_ZOOM_OVERRIDES_KEY]
            if not isinstance(overrides, dict) or any(
                port not in overrides for port in _SYNC_BASE_ZOOM_PORT_TYPES
            ):
                raise BoardAssetError(
                    f"Unexpected {_SYNC_BASE_ZOOM_OVERRIDES_KEY} structure in "
                    f"24B156 reference {plist_path}"
                )
            expects = True
    return expects


def _validate_d331p_camera_setup(donor_root: Path) -> None:
    rel = f"{_CAPTURE_FRAMEWORK_RELPATH}/D331p/{_CAMERA_SETUP_BASENAME}"
    setup_path = _ensure_contained_no_symlink(donor_root, _validate_rel_path(rel), label="donor")
    if not setup_path.is_file():
        raise BoardAssetError(f"Missing D331p CameraSetup.plist: {rel}")
    data = _load_plist_dict(setup_path.read_bytes(), rel)
    tuning = data.get("TuningParameters")
    if not isinstance(tuning, dict):
        raise BoardAssetError("D331p CameraSetup.plist missing TuningParameters")
    sensor_ids = tuning.get("DefaultSensorIDs")
    if not isinstance(sensor_ids, dict):
        raise BoardAssetError("D331p CameraSetup.plist missing DefaultSensorIDs")
    wide_id = sensor_ids.get("PortTypeBack")
    tele_id = sensor_ids.get("PortTypeBackTelephoto")
    if (
        not isinstance(wide_id, str)
        or not isinstance(tele_id, str)
        or not wide_id
        or not tele_id
        or wide_id == tele_id
    ):
        raise BoardAssetError("D331p CameraSetup.plist port sensors are missing or not distinct")

    focal_pairs: list[tuple[float, float]] = []

    def _walk(node: object) -> None:
        if isinstance(node, dict):
            if (
                "defaultFocalLengthWideMicrometers" in node
                or "defaultFocalLengthTeleMicrometers" in node
            ):
                wide = node.get("defaultFocalLengthWideMicrometers")
                tele = node.get("defaultFocalLengthTeleMicrometers")
                if (
                    isinstance(wide, bool)
                    or isinstance(tele, bool)
                    or not isinstance(wide, (int, float))
                    or not isinstance(tele, (int, float))
                ):
                    raise BoardAssetError("D331p CameraSetup.plist has invalid focal calibration")
                focal_pairs.append((float(wide), float(tele)))
            for value in node.values():
                _walk(value)
        elif isinstance(node, list):
            for value in node:
                _walk(value)

    _walk(tuning)
    if not any(tele > wide > 0 for wide, tele in focal_pairs):
        raise BoardAssetError("D331p CameraSetup.plist lacks positive wide/tele focal calibration")


def _complete_capture_session_for_board(
    board_tag: str,
    raw: bytes,
    donor_root: Path,
    target_root: Path,
) -> tuple[bytes | None, dict[str, object] | None]:
    """Return transformed D331p AVCaptureSession bytes only when 24B156 expects it."""
    if board_tag != "D331p":
        return None, None
    if not _target_24b156_expects_sync_base_zoom(target_root):
        return None, None

    fmt = plistlib.FMT_BINARY if raw.startswith(b"bplist") else plistlib.FMT_XML
    data = _load_plist_dict(raw, "D331p AVCaptureSession.plist")
    devices = data.get("AVCaptureDevices")
    if not isinstance(devices, list):
        raise BoardAssetError("D331p AVCaptureSession.plist missing AVCaptureDevices list")
    by_name: dict[str, list[dict[str, object]]] = {}
    for device in devices:
        if not isinstance(device, dict):
            raise BoardAssetError("D331p AVCaptureSession.plist has non-dictionary device")
        name = device.get("uniqueName")
        if isinstance(name, str):
            by_name.setdefault(name, []).append(device)

    for required in ("Back Camera", "Back Telephoto Camera", "Back Dual Camera"):
        if len(by_name.get(required, ())) != 1:
            raise BoardAssetError(f"D331p AVCaptureSession.plist lacks unique device {required!r}")

    dual = by_name["Back Dual Camera"][0]
    tele = by_name["Back Telephoto Camera"][0]
    if dual.get("baseCaptureDeviceUniqueName") != "Back Camera":
        raise BoardAssetError("D331p Back Dual Camera has unexpected base capture device")
    if tele.get("baseCaptureDeviceUniqueName") != "Back Camera":
        raise BoardAssetError("D331p Back Telephoto Camera has unexpected base capture device")
    for companion in ("synchronizedStreamsSwitchOverParameters", "synchronizedStreamsSlaveFrameRates"):
        if not isinstance(dual.get(companion), dict):
            raise BoardAssetError(f"D331p Back Dual Camera missing synchronized key {companion!r}")

    existing_overrides = dual.get(_SYNC_BASE_ZOOM_OVERRIDES_KEY)
    if existing_overrides is not None and (
        not isinstance(existing_overrides, dict)
        or any(port not in existing_overrides for port in _SYNC_BASE_ZOOM_PORT_TYPES)
    ):
        raise BoardAssetError(
            f"Existing {_SYNC_BASE_ZOOM_OVERRIDES_KEY} on D331p Back Dual Camera has unexpected structure"
        )
    switch_over = dual["synchronizedStreamsSwitchOverParameters"]
    assert isinstance(switch_over, dict)
    existing_limits_disabled = switch_over.get(_SYNC_TELE_EXPOSURE_LIMITS_DISABLED_KEY)
    if existing_limits_disabled is not None and not isinstance(existing_limits_disabled, bool):
        raise BoardAssetError(
            f"Existing {_SYNC_TELE_EXPOSURE_LIMITS_DISABLED_KEY} on D331p Back Dual Camera is not a boolean"
        )

    if existing_overrides is not None and existing_limits_disabled is not None:
        return None, {"status": "already-present", "value": dict(existing_overrides)}

    _validate_d331p_camera_setup(donor_root)
    if existing_overrides is None:
        dual[_SYNC_BASE_ZOOM_OVERRIDES_KEY] = dict(_D331P_SYNC_BASE_ZOOM_OVERRIDES)
    if existing_limits_disabled is None:
        switch_over[_SYNC_TELE_EXPOSURE_LIMITS_DISABLED_KEY] = True
    new_raw = plistlib.dumps(data, fmt=fmt, sort_keys=False)
    reparsed = _load_plist_dict(new_raw, "completed D331p AVCaptureSession.plist")
    re_devices = reparsed.get("AVCaptureDevices")
    if not isinstance(re_devices, list):
        raise BoardAssetError("Serialized D331p AVCaptureSession.plist lost AVCaptureDevices")
    re_dual = next(
        (
            dev
            for dev in re_devices
            if isinstance(dev, dict) and dev.get("uniqueName") == "Back Dual Camera"
        ),
        None,
    )
    expected_overrides = (
        existing_overrides if existing_overrides is not None else _D331P_SYNC_BASE_ZOOM_OVERRIDES
    )
    if not isinstance(re_dual, dict) or re_dual.get(_SYNC_BASE_ZOOM_OVERRIDES_KEY) != expected_overrides:
        raise BoardAssetError("Serialized D331p AVCaptureSession.plist failed override verification")
    re_switch = re_dual.get("synchronizedStreamsSwitchOverParameters")
    if not isinstance(re_switch, dict) or re_switch.get(_SYNC_TELE_EXPOSURE_LIMITS_DISABLED_KEY) is not True:
        raise BoardAssetError("Serialized D331p AVCaptureSession.plist failed telephoto limit override verification")
    return new_raw, {"status": "applied", "value": dict(expected_overrides)}

def complete_staged_board_assets(
    staged_root: Path,
    overlay: object,
    donor_root: Path,
    target_root: Path,
) -> list[dict[str, object]]:
    """Apply per-board capture plist schema completions to staged donor files."""
    if not isinstance(overlay, dict):
        raise BoardAssetError("overlay manifest must be a dictionary")
    board_meta = overlay.get("boardAssets")
    if not isinstance(board_meta, dict):
        return []
    board_tag = board_meta.get("board")
    if not isinstance(board_tag, str):
        return []
    rel = _capture_session_rel_path(board_tag)
    donor_entries = overlay.get("donorFiles")
    if not isinstance(donor_entries, list):
        raise BoardAssetError("overlay donorFiles must be a list")
    matches = [
        entry
        for entry in donor_entries
        if isinstance(entry, dict) and entry.get("relativePath") == rel
    ]
    if not matches:
        return []
    if len(matches) != 1:
        raise BoardAssetError(f"Duplicate staged board capture plist entries for {rel}")
    entry = matches[0]
    if entry.get("entryType", "file") != "file":
        raise BoardAssetError(f"Board capture plist is not a regular file: {rel}")
    staged_path = _ensure_contained_no_symlink(
        Path(staged_root).resolve(strict=True), _validate_rel_path(rel), label="staged"
    )
    if not staged_path.is_file():
        raise BoardAssetError(f"Staged board capture plist is missing: {rel}")
    new_raw, report = _complete_capture_session_for_board(
        board_tag,
        staged_path.read_bytes(),
        donor_root.resolve(strict=True),
        target_root.resolve(strict=True),
    )
    if report is None:
        return []
    if new_raw is not None:
        staged_path.write_bytes(new_raw)
        new_sha = _sha256_file(staged_path)
        try:
            new_size = os.lstat(staged_path).st_size
        except OSError as exc:
            raise BoardAssetError(f"Cannot stat staged capture plist {rel}: {exc}") from exc
        if entry.get("sha256") != new_sha or entry.get("size") != new_size:
            entry.setdefault("bootSHA256", entry.get("sha256"))
            entry.setdefault("bootSize", entry.get("size"))
            entry["sha256"] = new_sha
            entry["size"] = new_size
    return [{"relativePath": rel, "board": board_tag, **report}]


def asset_roots_for_board(profile: BoardProfile) -> List[Tuple[str, str]]:
    """Return `(category, relative_path)` entries required for `profile`."""
    b = profile.board_tag
    bl = profile.lower_tag
    g = profile.gpu_tag
    roots: List[Tuple[str, str]] = [
        ("audio", f"Library/Audio/Tunings/{b}"),
        ("audio", f"System/Library/Audio/Tunings/{b}"),
        ("audio", f"System/Library/Audio/Tunings/IRs/{b}"),
        ("audio", f"System/Library/PrivateFrameworks/MediaExperience.framework/{b}"),
        ("camera", f"System/Library/PrivateFrameworks/CMCapture.framework/{b}"),
        ("camera", f"System/Library/Isp/afpp/{bl}/ispane.afpp"),
        ("camera", f"System/Library/PrivateFrameworks/ACTFramework.framework/{b}"),
        ("camera", f"System/Library/Frameworks/MediaToolbox.framework/{b}"),
        ("camera", f"System/Library/PrivateFrameworks/CMImaging.framework/{g}"),
        ("camera", f"System/Library/PrivateFrameworks/Portrait.framework/{g}"),
        ("camera", f"System/Library/PrivateFrameworks/AppleCVAPhoto.framework/Resources/{g}"),
        ("platform", f"System/Library/EventTimingProfiles/{b}.Default.plist"),
        ("platform", f"System/Library/EventTimingProfiles/{b}.Touch.plist"),
        ("platform", f"System/Library/ThermalMonitor/{b}AP-Info.plist"),
        ("platform", f"usr/share/kpep/{profile.soc_kpep}.plist"),
    ]
    for bundle in _FULL_VIDEO_PROCESSOR_BUNDLES:
        base = f"System/Library/VideoProcessors/{bundle}"
        roots.append(("camera", f"{base}/Info.plist"))
        roots.append(("camera", f"{base}/default.metallib"))
        roots.append(("camera", f"{base}/_CodeSignature"))
        roots.append(("camera", f"{base}/{g}"))
    for bundle in _GPU_ONLY_VIDEO_PROCESSOR_BUNDLES:
        roots.append(("camera", f"System/Library/VideoProcessors/{bundle}/{g}"))
    if profile.has_battery_model:
        roots.append(("platform", f"System/Library/PPM/BatteryModels/{b}"))
    ane_lower = profile.ane_arch.lower()
    ane_upper = profile.ane_arch.upper()
    roots.append(("ane", f"System/Library/PrivateFrameworks/SceneIntelligence.framework/{ane_lower}"))
    for model in _IMAGING_NETWORK_ESPRESSO_MODELS:
        for suffix in _IMAGING_NETWORK_ESPRESSO_SUFFIXES:
            roots.append(("ane", f"System/Library/ImagingNetworks/{model}.{ane_upper}.{suffix}"))
    for bundle in _IMAGING_NETWORK_E5_BUNDLES:
        roots.append(("ane", f"System/Library/ImagingNetworks/{bundle}.{ane_upper}.E5.espresso.bundle"))
    return roots


def _normalize_board(raw: str) -> BoardProfile:
    key = raw.strip()
    if key.endswith("AP") or key.endswith("ap"):
        key = key[:-2]
    for name, profile in SUPPORTED_BOARDS.items():
        if name.lower() == key.lower():
            return profile
    supported = ", ".join(sorted(SUPPORTED_BOARDS))
    raise BoardAssetError(f"Unsupported board '{raw}'; expected one of: {supported}")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _total_planned_bytes(files: Sequence[object]) -> int:
    total = 0
    for item in files:
        if not isinstance(item, dict):
            continue
        size = item.get("size")
        if isinstance(size, int) and not isinstance(size, bool):
            total += size
    return total


def _validate_rel_path(rel: str) -> Path:
    p = Path(rel)
    if p.is_absolute() or ".." in p.parts or not p.parts:
        raise BoardAssetError(f"Unsafe relative path: {rel!r}")
    return p


def _ensure_contained_no_symlink(root: Path, rel: Path, *, label: str) -> Path:
    root_real = root.resolve(strict=True)
    current = root_real
    for part in rel.parts:
        current = current / part
        try:
            st = os.lstat(current)
        except OSError as exc:
            raise BoardAssetError(f"Cannot lstat {current}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise BoardAssetError(f"Refusing symlink in {label}: {current}")
    resolved = current.resolve(strict=True)
    try:
        resolved.relative_to(root_real)
    except ValueError as exc:
        raise BoardAssetError(f"Path escapes {label} root: {resolved}") from exc
    return resolved


def _collect_donor_files(donor_root: Path, rel_root: str) -> List[Tuple[str, Path]]:
    rel = _validate_rel_path(rel_root)
    candidate = donor_root / rel
    if not os.path.lexists(candidate):
        raise BoardAssetError(f"Required donor asset missing: {rel_root}")
    base = _ensure_contained_no_symlink(donor_root, rel, label="donor")
    try:
        st = os.lstat(base)
    except OSError as exc:
        raise BoardAssetError(f"Cannot lstat donor asset {base}: {exc}") from exc
    if stat.S_ISREG(st.st_mode):
        return [(rel.as_posix(), base)]
    if not stat.S_ISDIR(st.st_mode):
        raise BoardAssetError(f"Donor asset is neither regular file nor directory: {rel_root}")

    collected: List[Tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        dirnames.sort()
        filenames.sort()
        dpath = Path(dirpath)
        for dname in dirnames:
            sub = dpath / dname
            try:
                dst = os.lstat(sub)
            except OSError as exc:
                raise BoardAssetError(f"Cannot lstat donor directory {sub}: {exc}") from exc
            if stat.S_ISLNK(dst.st_mode):
                raise BoardAssetError(f"Refusing symlink directory in donor tree: {sub}")
        for fname in filenames:
            fpath = dpath / fname
            try:
                fst = os.lstat(fpath)
            except OSError as exc:
                raise BoardAssetError(f"Cannot lstat donor file {fpath}: {exc}") from exc
            if stat.S_ISLNK(fst.st_mode):
                raise BoardAssetError(f"Refusing symlink file in donor tree: {fpath}")
            if not stat.S_ISREG(fst.st_mode):
                raise BoardAssetError(f"Refusing non-regular file in donor tree: {fpath}")
            rel_item = fpath.relative_to(donor_root.resolve(strict=True)).as_posix()
            collected.append((rel_item, fpath))
    if not collected:
        raise BoardAssetError(f"Required donor asset directory is empty: {rel_root}")
    return collected


def plan_board_assets(
    donor_root: Path,
    target_root: Path,
    board: str,
    categories: Sequence[str] | None = None,
) -> Dict[str, object]:
    profile = _normalize_board(board)
    if not donor_root.is_dir():
        raise BoardAssetError(f"Donor root is not a directory: {donor_root}")
    if not target_root.is_dir():
        raise BoardAssetError(f"Target root is not a directory: {target_root}")
    allowed_categories = set(categories) if categories else set(_VALID_CATEGORIES)
    unknown = allowed_categories - _VALID_CATEGORIES
    if unknown:
        raise BoardAssetError(f"Unknown categories: {sorted(unknown)}")

    target_real = target_root.resolve(strict=True)
    donor_real = donor_root.resolve(strict=True)
    planned: List[Dict[str, object]] = []
    already_present: List[str] = []
    seen_rel: set[str] = set()

    for category, rel_root in asset_roots_for_board(profile):
        if category not in allowed_categories:
            continue
        for rel_str, donor_file in _collect_donor_files(donor_root, rel_root):
            if rel_str in seen_rel:
                raise BoardAssetError(f"Duplicate asset entry in plan: {rel_str}")
            seen_rel.add(rel_str)
            rel_path = _validate_rel_path(rel_str)
            target_path = target_real / rel_path
            if os.path.lexists(target_path):
                # Never follow symlink in target tree.
                try:
                    tst = os.lstat(target_path)
                except OSError as exc:
                    raise BoardAssetError(f"Cannot lstat target path {target_path}: {exc}") from exc
                if stat.S_ISLNK(tst.st_mode):
                    raise BoardAssetError(f"Refusing to shadow symlink in target root: {rel_str}")
                already_present.append(rel_str)
                continue
            try:
                donor_stat = os.lstat(donor_file)
            except OSError as exc:
                raise BoardAssetError(f"Cannot lstat donor file {donor_file}: {exc}") from exc
            sha256 = _sha256_file(donor_file)
            if rel_str == _capture_session_rel_path(profile.board_tag):
                _complete_capture_session_for_board(
                    profile.board_tag, donor_file.read_bytes(), donor_real, target_real
                )
            planned.append({
                "category": category,
                "path": rel_str,
                "size": donor_stat.st_size,
                "mode": oct(stat.S_IMODE(donor_stat.st_mode)),
                "sha256": sha256,
            })

    return {
        "schemaVersion": 1,
        "board": profile.board_tag,
        "gpu": profile.gpu_tag,
        "socKpep": profile.soc_kpep,
        "aneArch": profile.ane_arch,
        "categories": sorted(allowed_categories),
        "missingCount": len(planned),
        "alreadyPresentCount": len(already_present),
        "totalMissingBytes": _total_planned_bytes(planned),
        "files": planned,
    }


def stage_board_assets(
    donor_root: Path,
    target_root: Path,
    output_dir: Path,
    board: str,
    categories: Sequence[str] | None = None,
) -> Dict[str, object]:
    """Atomically stage planned missing donor files into `output_dir` with manifest."""
    plan = plan_board_assets(donor_root, target_root, board, categories=categories)
    donor_real = donor_root.resolve(strict=True)
    target_real = target_root.resolve(strict=True)
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    stage_dir = Path(tempfile.mkdtemp(prefix=".l8-board-assets-", dir=str(output_dir.parent)))
    try:
        for entry in plan["files"]:  # type: ignore[index]
            rel_path = _validate_rel_path(str(entry["path"]))
            src = _ensure_contained_no_symlink(donor_real, rel_path, label="donor")
            dst = stage_dir / rel_path
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst, follow_symlinks=False)
            copied_sha = _sha256_file(dst)
            if copied_sha != entry["sha256"]:
                raise BoardAssetError(f"SHA-256 mismatch after staging {rel_path}")
            copied_size = os.lstat(dst).st_size
            if copied_size != entry["size"]:
                raise BoardAssetError(f"Size mismatch after staging {rel_path}")
            if str(entry["path"]) == _capture_session_rel_path(str(plan["board"])):
                new_raw, report = _complete_capture_session_for_board(
                    str(plan["board"]), dst.read_bytes(), donor_real, target_real
                )
                if report is not None and new_raw is not None:
                    dst.write_bytes(new_raw)
                    entry["bootSHA256"] = entry["sha256"]
                    entry["bootSize"] = entry["size"]
                    entry["sha256"] = _sha256_file(dst)
                    entry["size"] = os.lstat(dst).st_size

        plan["totalMissingBytes"] = _total_planned_bytes(plan["files"])  # type: ignore[index]
        manifest_path = stage_dir / "hybrid-board-assets-manifest.json"
        manifest_bytes = (json.dumps(plan, indent=2, sort_keys=True) + "\n").encode("utf-8")
        manifest_path.write_bytes(manifest_bytes)

        # Idempotent replace of output_dir: if it already exists with identical manifest, keep it.
        if output_dir.exists():
            existing_manifest = output_dir / "hybrid-board-assets-manifest.json"
            if existing_manifest.is_file() and existing_manifest.read_bytes() == manifest_bytes:
                shutil.rmtree(stage_dir)
                return plan
            backup = Path(tempfile.mkdtemp(prefix=".l8-board-assets-old-", dir=str(output_dir.parent)))
            backup.rmdir()
            output_dir.rename(backup)
            try:
                stage_dir.rename(output_dir)
            except Exception:
                backup.rename(output_dir)
                raise
            shutil.rmtree(backup)
        else:
            stage_dir.rename(output_dir)
        return plan
    except Exception:
        if stage_dir.exists():
            shutil.rmtree(stage_dir, ignore_errors=True)
        raise


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Plan/stage missing donor board assets for hybrid rootfs.")
    parser.add_argument("--donor-root", required=True, type=Path, help="Clean mounted donor (22H390) rootfs")
    parser.add_argument("--target-root", required=True, type=Path, help="Clean mounted target (24B156) rootfs")
    parser.add_argument("--board", required=True, help="Target board tag (D321, D331, D331p; AP suffix allowed)")
    parser.add_argument(
        "--category",
        action="append",
        dest="categories",
        choices=tuple(sorted(_VALID_CATEGORIES)),
        help="Optional subset of asset categories (repeatable; defaults to all)",
    )
    parser.add_argument("--output-dir", type=Path, help="Staging output directory (required unless --dry-run)")
    parser.add_argument("--dry-run", action="store_true", help="Print plan JSON without writing files")
    args = parser.parse_args(argv)

    try:
        if args.dry_run:
            plan = plan_board_assets(args.donor_root, args.target_root, args.board, categories=args.categories)
        else:
            if args.output_dir is None:
                raise BoardAssetError("--output-dir is required unless --dry-run is set")
            plan = stage_board_assets(
                args.donor_root,
                args.target_root,
                args.output_dir,
                args.board,
                categories=args.categories,
            )
    except BoardAssetError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(plan, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
