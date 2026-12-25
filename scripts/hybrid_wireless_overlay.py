#!/usr/bin/env python3
"""Wi-Fi (AppleBCMWLAN BCM4377) and Bluetooth (BCM4377B2) overlay builder and verifier
for iOS 27.2.1 (24B156) on iOS 18.7.12 (22H390) A12 hybrid bring-up.

This module isolates all host-side staging, verification, and rootfs overlay
application for the two 22H390 wireless firmware sets missing from 24B156 A13+
donor images:

1. Wi-Fi (`com.apple.DriverKit-AppleBCMWLAN.dext`):
   - `Firmware/C-4377__s-B1/**`
   - `Firmware/C-4377__s-B2/**`
   - `PlatformConfig/iOS/aladdink-PlatformConfig.plist`
   - `PlatformConfig/iOS/geniek-PlatformConfig.plist`
   (Verified against 24B156 `AppleBCMWLAN` dext's `IOFileValidationRequestImageVerify`
   bound-SHA tables without modifying the 24B156 dext executable, `Info.plist`,
   `_CodeSignature/`, or `C-4378__*` / `hei`/`tala` assets.)

2. Bluetooth (`/usr/share/firmware/bluetooth`):
   - `BCM4377B2_*.bin` and `BCM4377B2_*.ptb` firmware & calibration assets
     preserving 24B156's existing `BCM4378B1_*` files.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import plistlib
import shutil
import stat
import struct
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any, Mapping, Sequence

try:
    from liter8_workflow import WorkflowError
except ImportError:  # pragma: no cover - fallback when imported without package shim
    class WorkflowError(RuntimeError):
        pass

try:
    from rootfs import sha256_file
except ImportError:  # pragma: no cover
    def sha256_file(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
        return digest.hexdigest()


class HybridWirelessOverlayError(WorkflowError):
    """Fail-closed error for hybrid Wi-Fi / Bluetooth firmware overlay checks."""


WIRELESS_OVERLAY_SCHEMA = "liter8.hybrid-wireless-overlay.v1"
WIRELESS_MANIFEST_NAME = "wireless-overlay-manifest.json"

BCMWLAN_DEXT_RELPATH = "System/Library/DriverExtensions/com.apple.DriverKit-AppleBCMWLAN.dext"
BCMWLAN_DEXT_BINARY_RELPATH = f"{BCMWLAN_DEXT_RELPATH}/com.apple.DriverKit-AppleBCMWLAN"

WIFI_FIRMWARE_SUBDIRS: tuple[str, ...] = (
    "Firmware/C-4377__s-B1",
    "Firmware/C-4377__s-B2",
)
WIFI_PLATFORM_CONFIG_SUBPATHS: tuple[str, ...] = (
    "PlatformConfig/iOS/aladdink-PlatformConfig.plist",
    "PlatformConfig/iOS/geniek-PlatformConfig.plist",
)

BLUETOOTH_FIRMWARE_DIR_RELPATH = "usr/share/firmware/bluetooth"
BLUETOOTH_CHIP_PREFIX = "BCM4377B2_"
BLUETOOTH_ALLOWED_SUFFIXES: tuple[str, ...] = (".bin", ".ptb")

RESERVED_DEXT_RELATIVE_PREFIXES: tuple[str, ...] = (
    "com.apple.DriverKit-AppleBCMWLAN",
    "Info.plist",
    "AppleBCMWLANV3Signposts.plist",
    "_CodeSignature",
    "Firmware/C-4378",
    "PlatformConfig/iOS/hei-",
    "PlatformConfig/iOS/tala-",
)

MACHO_64_LE_MAGICS = (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")


def _require_directory_root(path: Path, label: str) -> Path:
    if not path.exists():
        raise HybridWirelessOverlayError(f"missing {label}: {path}")
    if path.is_symlink():
        raise HybridWirelessOverlayError(f"{label} must not be a symbolic link: {path}")
    if not path.is_dir():
        raise HybridWirelessOverlayError(f"{label} must be a directory: {path}")
    try:
        return path.resolve(strict=True)
    except OSError as error:
        raise HybridWirelessOverlayError(f"could not resolve {label}: {path}") from error


def _validate_relative_subpath(relpath: str, *, label: str = "relative path") -> tuple[str, ...]:
    if not isinstance(relpath, str) or not relpath:
        raise HybridWirelessOverlayError(f"empty {label}")
    if "\x00" in relpath or "\\" in relpath or relpath.startswith("/"):
        raise HybridWirelessOverlayError(f"unsafe {label}: {relpath!r}")
    parts = relpath.split("/")
    for part in parts:
        if part in ("", ".", ".."):
            raise HybridWirelessOverlayError(f"unsafe {label} segment {part!r} in {relpath!r}")
    return tuple(parts)


def _resolve_contained_directory(
    root: Path,
    resolved_root: Path,
    relpath: str,
    *,
    label: str,
) -> Path:
    parts = _validate_relative_subpath(relpath, label=label)
    current = root
    for part in parts:
        current = current / part
        if not current.exists():
            raise HybridWirelessOverlayError(f"missing required directory {relpath!r} under {label}: {root}")
        if current.is_symlink():
            raise HybridWirelessOverlayError(f"directory path must not traverse symbolic link: {current}")
        if not current.is_dir():
            raise HybridWirelessOverlayError(f"expected directory at {current}, found non-directory")
    try:
        resolved = current.resolve(strict=True)
    except OSError as error:
        raise HybridWirelessOverlayError(f"could not resolve {current}: {error}") from error
    if not resolved.is_relative_to(resolved_root):
        raise HybridWirelessOverlayError(f"directory escapes {label}: {current}")
    return current


def _resolve_contained_regular_file(
    root: Path,
    resolved_root: Path,
    relpath: str,
    *,
    label: str,
    required: bool = True,
) -> Path | None:
    parts = _validate_relative_subpath(relpath, label=label)
    current = root
    for part in parts[:-1]:
        current = current / part
        if not current.exists():
            if not required:
                return None
            raise HybridWirelessOverlayError(f"missing parent directory for {relpath!r} under {label}: {root}")
        if current.is_symlink():
            raise HybridWirelessOverlayError(f"path must not traverse symbolic link: {current}")
        if not current.is_dir():
            raise HybridWirelessOverlayError(f"expected directory along {relpath!r} under {label}: {current}")

    candidate = current / parts[-1]
    if candidate.is_symlink():
        raise HybridWirelessOverlayError(f"file must not be a symbolic link in {label}: {candidate}")
    if not candidate.exists():
        if not required:
            return None
        raise HybridWirelessOverlayError(f"missing required file {relpath!r} in {label}: {candidate}")
    mode = candidate.lstat().st_mode
    if not stat.S_ISREG(mode):
        raise HybridWirelessOverlayError(f"expected regular file at {candidate}")
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as error:
        raise HybridWirelessOverlayError(f"could not resolve {candidate}: {error}") from error
    if not resolved.is_relative_to(resolved_root):
        raise HybridWirelessOverlayError(f"file escapes {label}: {candidate}")
    return candidate


def _write_json_atomically(destination: Path, payload: Mapping[str, Any]) -> None:
    if destination.is_symlink():
        raise HybridWirelessOverlayError(f"manifest destination must not be a symbolic link: {destination}")
    if destination.exists() and destination.is_dir():
        raise HybridWirelessOverlayError(f"manifest destination is a directory: {destination}")
    if destination.parent.is_symlink():
        raise HybridWirelessOverlayError(f"manifest parent must not be a symbolic link: {destination.parent}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            prefix=f".{destination.name}.tmp-",
            dir=destination.parent,
            delete=False,
        ) as handle:
            temp_path = Path(handle.name)
            handle.write(encoded)
            handle.flush()
        os.replace(temp_path, destination)
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)


def _sha256_checked(path: Path) -> str:
    try:
        return sha256_file(path)
    except OSError as error:
        raise HybridWirelessOverlayError(f"failed to read {path} for SHA-256: {error}") from error


def _is_allowed_overlay_relpath(relpath: str) -> bool:
    """Restrict overlay writes strictly to A12 BCM4377 Wi-Fi and BT paths."""
    _validate_relative_subpath(relpath, label="overlay relativePath")
    dext_prefix = f"{BCMWLAN_DEXT_RELPATH}/"
    if relpath.startswith(dext_prefix):
        subpath = relpath[len(dext_prefix):]
        for reserved in RESERVED_DEXT_RELATIVE_PREFIXES:
            if subpath == reserved or subpath.startswith(reserved):
                return False
        if subpath in WIFI_PLATFORM_CONFIG_SUBPATHS:
            return True
        return any(subpath.startswith(f"{fw_dir}/") for fw_dir in WIFI_FIRMWARE_SUBDIRS)

    bt_prefix = f"{BLUETOOTH_FIRMWARE_DIR_RELPATH}/"
    if relpath.startswith(bt_prefix):
        name = relpath[len(bt_prefix):]
        if "/" in name:
            return False
        return name.startswith(BLUETOOTH_CHIP_PREFIX) and name.endswith(BLUETOOTH_ALLOWED_SUFFIXES)

    return False


def sha256_compose_bound(dext_relpath: str, payload: bytes) -> tuple[bytes, bytes]:
    """Compute AppleBCMWLAN `IOFileValidationRequestImageVerify` `(key_sha, bound_sha)`.

    Matches `sha256ComposeBound` (`IOFileValidation` inside DriverKit DSC):
      key_sha   = SHA256(utf8(dext_relpath))
      bound_sha = SHA256(uint64_be(len(payload)) || key_sha || payload)
    """
    _validate_relative_subpath(dext_relpath, label="dext-relative path")
    key_sha = hashlib.sha256(dext_relpath.encode("utf-8")).digest()
    bound_sha = hashlib.sha256(struct.pack(">Q", len(payload)) + key_sha + payload).digest()
    return key_sha, bound_sha


def verify_wifi_files_against_dext(
    source_root: Path | str,
    dext_binary: Path | str,
    entries: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Verify Wi-Fi firmware/PlatformConfig entries against a dext binary's `IOFileValidation` tables.

    Semantically discovers each entry's 64-byte `(key_sha, bound_sha)` record
    anywhere inside the supplied `com.apple.DriverKit-AppleBCMWLAN` Mach-O binary
    using zero hardcoded offsets. Fails closed on missing/mismatched records.
    """
    root_path = Path(source_root)
    resolved_root = _require_directory_root(root_path, "source root")

    bin_path = Path(dext_binary)
    if bin_path.is_symlink():
        raise HybridWirelessOverlayError(f"AppleBCMWLAN dext binary must not be a symlink: {bin_path}")
    if not bin_path.exists() or not stat.S_ISREG(bin_path.lstat().st_mode):
        raise HybridWirelessOverlayError(f"missing regular AppleBCMWLAN dext binary: {bin_path}")

    dext_bytes = bin_path.read_bytes()
    if len(dext_bytes) < 0x1000 or dext_bytes[:4] not in MACHO_64_LE_MAGICS:
        raise HybridWirelessOverlayError(f"expected thin 64-bit Mach-O AppleBCMWLAN dext binary: {bin_path}")

    if entries is None:
        collected = collect_wireless_overlay_entries(root_path, dext_binary=None)
        wifi_entries = [
            e for e in collected["donorFiles"]
            if e["category"] in ("wifi_firmware", "wifi_platform_config")
        ]
    else:
        wifi_entries = [
            e for e in entries
            if e.get("category") in ("wifi_firmware", "wifi_platform_config")
        ]

    if not wifi_entries:
        raise HybridWirelessOverlayError("no Wi-Fi overlay entries to verify against AppleBCMWLAN dext")

    dext_prefix = f"{BCMWLAN_DEXT_RELPATH}/"
    verified_count = 0
    for entry in wifi_entries:
        relpath = entry["relativePath"]
        if not relpath.startswith(dext_prefix):
            raise HybridWirelessOverlayError(f"unexpected Wi-Fi entry path outside dext bundle: {relpath!r}")
        dext_relpath = relpath[len(dext_prefix):]
        file_path = _resolve_contained_regular_file(
            root_path, resolved_root, relpath, label="source root", required=True
        )
        assert file_path is not None
        payload = file_path.read_bytes()
        key_sha, bound_sha = sha256_compose_bound(dext_relpath, payload)

        # Locate key_sha uniquely or match an adjacent bound_sha record.
        matched = False
        search_start = 0
        while True:
            idx = dext_bytes.find(key_sha, search_start)
            if idx < 0:
                break
            if idx + 64 <= len(dext_bytes) and dext_bytes[idx + 32 : idx + 64] == bound_sha:
                matched = True
                break
            search_start = idx + 1

        if not matched:
            if dext_bytes.find(key_sha) < 0:
                raise HybridWirelessOverlayError(
                    f"IOFileValidation key digest missing in AppleBCMWLAN dext for {dext_relpath!r}"
                )
            raise HybridWirelessOverlayError(
                f"IOFileValidation bound SHA-256 mismatch in AppleBCMWLAN dext for {dext_relpath!r}"
            )
        verified_count += 1

    return {
        "dextBinary": str(bin_path.resolve()),
        "dextBinarySHA256": _sha256_checked(bin_path),
        "verifiedCount": verified_count,
    }


def _collect_directory_files_strict(
    root: Path,
    resolved_root: Path,
    dir_relpath: str,
    *,
    category: str,
    label: str,
) -> list[dict[str, Any]]:
    target_dir = _resolve_contained_directory(root, resolved_root, dir_relpath, label=label)
    entries: list[dict[str, Any]] = []
    for current_dir, dirnames, filenames in os.walk(target_dir, topdown=True, followlinks=False):
        dirnames.sort()
        filenames.sort()
        cur_path = Path(current_dir)
        for dname in dirnames:
            sub = cur_path / dname
            if sub.is_symlink():
                raise HybridWirelessOverlayError(f"unexpected symlinked directory in {label}: {sub}")
        for fname in filenames:
            if fname in ("", ".", "..", ".DS_Store") or "/" in fname or "\x00" in fname:
                raise HybridWirelessOverlayError(f"disallowed filename {fname!r} in {label}: {cur_path}")
            fpath = cur_path / fname
            if fpath.is_symlink():
                raise HybridWirelessOverlayError(f"unexpected symlink in {label}: {fpath}")
            st = fpath.lstat()
            if not stat.S_ISREG(st.st_mode):
                raise HybridWirelessOverlayError(f"expected regular file in {label}: {fpath}")
            if not fpath.resolve(strict=True).is_relative_to(resolved_root):
                raise HybridWirelessOverlayError(f"file escapes {label}: {fpath}")
            if st.st_size <= 0:
                raise HybridWirelessOverlayError(f"empty firmware file in {label}: {fpath}")
            rel = fpath.relative_to(root).as_posix()
            if not _is_allowed_overlay_relpath(rel):
                raise HybridWirelessOverlayError(f"disallowed overlay path {rel!r}")
            entries.append({
                "relativePath": rel,
                "sha256": _sha256_checked(fpath),
                "size": st.st_size,
                "category": category,
            })

    if not entries:
        raise HybridWirelessOverlayError(f"no files found in {dir_relpath!r} under {label}: {root}")
    return entries


def _validate_plist_regular_file(path: Path, relpath: str) -> None:
    try:
        parsed = plistlib.loads(path.read_bytes())
    except Exception as error:  # noqa: BLE001 - fail closed on any malformed plist
        raise HybridWirelessOverlayError(f"invalid property list {relpath!r}: {error}") from error
    if not isinstance(parsed, dict) or not parsed:
        raise HybridWirelessOverlayError(f"PlatformConfig plist must be a non-empty dict: {relpath!r}")


def collect_wireless_overlay_entries(
    boot_rootfs: Path | str,
    *,
    dext_binary: Path | str | None = None,
) -> dict[str, Any]:
    """Discover and validate all A12 Wi-Fi + Bluetooth donor overlay files from `22H390` rootfs."""
    root = Path(boot_rootfs)
    resolved_root = _require_directory_root(root, "22H390 boot rootfs")

    # 1. Wi-Fi C-4377 firmware trees
    wifi_fw_entries: list[dict[str, Any]] = []
    for fw_subdir in WIFI_FIRMWARE_SUBDIRS:
        rel_dir = f"{BCMWLAN_DEXT_RELPATH}/{fw_subdir}"
        wifi_fw_entries.extend(
            _collect_directory_files_strict(
                root,
                resolved_root,
                rel_dir,
                category="wifi_firmware",
                label="22H390 boot rootfs",
            )
        )

    # 2. Wi-Fi PlatformConfig plists (`aladdink`, `geniek`)
    wifi_cfg_entries: list[dict[str, Any]] = []
    for cfg_subpath in WIFI_PLATFORM_CONFIG_SUBPATHS:
        rel = f"{BCMWLAN_DEXT_RELPATH}/{cfg_subpath}"
        fpath = _resolve_contained_regular_file(
            root, resolved_root, rel, label="22H390 boot rootfs", required=True
        )
        assert fpath is not None
        size = fpath.lstat().st_size
        if size <= 0:
            raise HybridWirelessOverlayError(f"empty PlatformConfig plist: {fpath}")
        _validate_plist_regular_file(fpath, rel)
        wifi_cfg_entries.append({
            "relativePath": rel,
            "sha256": _sha256_checked(fpath),
            "size": size,
            "category": "wifi_platform_config",
        })

    # 3. Bluetooth BCM4377B2 firmware (.bin + .ptb)
    bt_dir = _resolve_contained_directory(
        root, resolved_root, BLUETOOTH_FIRMWARE_DIR_RELPATH, label="22H390 boot rootfs"
    )
    bt_entries: list[dict[str, Any]] = []
    bt_bin_count = 0
    bt_ptb_count = 0
    for child in sorted(bt_dir.iterdir(), key=lambda p: p.name):
        if child.name.startswith(".") or not child.name.startswith(BLUETOOTH_CHIP_PREFIX):
            continue
        if not child.name.endswith(BLUETOOTH_ALLOWED_SUFFIXES):
            continue
        if child.is_symlink():
            raise HybridWirelessOverlayError(f"Bluetooth firmware must not be a symlink: {child}")
        st = child.lstat()
        if not stat.S_ISREG(st.st_mode):
            raise HybridWirelessOverlayError(f"Bluetooth firmware must be a regular file: {child}")
        if not child.resolve(strict=True).is_relative_to(resolved_root):
            raise HybridWirelessOverlayError(f"Bluetooth firmware escapes rootfs: {child}")
        if st.st_size <= 0:
            raise HybridWirelessOverlayError(f"empty Bluetooth firmware file: {child}")
        rel = child.relative_to(root).as_posix()
        if child.name.endswith(".bin"):
            bt_bin_count += 1
        elif child.name.endswith(".ptb"):
            bt_ptb_count += 1
        bt_entries.append({
            "relativePath": rel,
            "sha256": _sha256_checked(child),
            "size": st.st_size,
            "category": "bluetooth_firmware",
        })

    if bt_bin_count == 0 or bt_ptb_count == 0:
        raise HybridWirelessOverlayError(
            f"expected both .bin and .ptb {BLUETOOTH_CHIP_PREFIX}* files in {bt_dir} "
            f"(found bin={bt_bin_count}, ptb={bt_ptb_count})"
        )

    all_entries = sorted(
        wifi_fw_entries + wifi_cfg_entries + bt_entries,
        key=lambda e: e["relativePath"],
    )

    iofileval_report: dict[str, Any] | None = None
    if dext_binary is not None:
        iofileval_report = verify_wifi_files_against_dext(
            root, dext_binary, wifi_fw_entries + wifi_cfg_entries
        )

    total_bytes = sum(int(entry["size"]) for entry in all_entries)
    return {
        "schema": WIRELESS_OVERLAY_SCHEMA,
        "bootRootfs": str(resolved_root),
        "wifiFirmwareCount": len(wifi_fw_entries),
        "wifiPlatformConfigCount": len(wifi_cfg_entries),
        "bluetoothFirmwareCount": len(bt_entries),
        "bluetoothBinCount": bt_bin_count,
        "bluetoothPtbCount": bt_ptb_count,
        "totalCount": len(all_entries),
        "totalBytes": total_bytes,
        "ioFileValidation": iofileval_report,
        "donorFiles": all_entries,
    }


def build_wireless_donor_files(
    boot_rootfs: Path | str,
    *,
    dext_binary: Path | str | None = None,
) -> list[dict[str, Any]]:
    """Return Track-E compatible `donorFiles` records (`relativePath`, `sha256`, `size`, `category`)."""
    report = collect_wireless_overlay_entries(boot_rootfs, dext_binary=dext_binary)
    return list(report["donorFiles"])


def _copy_file_atomically(source: Path, destination: Path, *, mode: int = 0o644) -> None:
    if destination.is_symlink():
        raise HybridWirelessOverlayError(f"refusing to overwrite symbolic link destination: {destination}")
    if destination.exists() and not stat.S_ISREG(destination.lstat().st_mode):
        raise HybridWirelessOverlayError(f"refusing to overwrite non-regular destination: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            prefix=f".{destination.name}.tmp-",
            dir=destination.parent,
            delete=False,
        ) as handle:
            temp_path = Path(handle.name)
            with source.open("rb") as src_stream:
                shutil.copyfileobj(src_stream, handle, length=1024 * 1024)
            handle.flush()
        os.chmod(temp_path, mode)
        os.replace(temp_path, destination)
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)


def _replace_directory_atomically(staged_temp: Path, destination: Path, *, token: str) -> None:
    if destination.is_symlink():
        raise HybridWirelessOverlayError(f"staging destination must not be a symlink: {destination}")
    backup = destination.parent / f".{destination.name}.backup-{token}"
    if backup.exists() or backup.is_symlink():
        raise HybridWirelessOverlayError(f"unexpected backup path already exists: {backup}")
    had_existing = destination.exists()
    if had_existing and not destination.is_dir():
        raise HybridWirelessOverlayError(f"staging destination exists and is not a directory: {destination}")
    if had_existing:
        os.replace(destination, backup)
    try:
        os.replace(staged_temp, destination)
    except Exception:
        if had_existing and backup.exists() and not destination.exists():
            os.replace(backup, destination)
        raise
    else:
        if had_existing and backup.exists():
            shutil.rmtree(backup, ignore_errors=True)


def stage_wireless_overlay(
    boot_rootfs: Path | str,
    staging_dir: Path | str,
    *,
    dext_binary: Path | str | None = None,
    check_only: bool = False,
) -> dict[str, Any]:
    """Collect, validate, and atomically stage wireless overlay files + manifest into `staging_dir`."""
    boot_path = Path(boot_rootfs)
    resolved_boot = _require_directory_root(boot_path, "22H390 boot rootfs")

    report = collect_wireless_overlay_entries(boot_path, dext_binary=dext_binary)
    entries = report["donorFiles"]

    stage_path = Path(staging_dir)
    if stage_path.is_symlink():
        raise HybridWirelessOverlayError(f"staging directory must not be a symbolic link: {stage_path}")
    manifest_path = stage_path / WIRELESS_MANIFEST_NAME
    payload_root = stage_path / "overlay"

    if not check_only:
        stage_path.mkdir(parents=True, exist_ok=True)
        resolved_stage = _require_directory_root(stage_path, "staging directory")
        token = uuid.uuid4().hex
        temp_payload = stage_path / f".overlay.staging-{token}"
        try:
            temp_payload.mkdir(parents=False, exist_ok=False)
            for entry in entries:
                rel = entry["relativePath"]
                src = _resolve_contained_regular_file(
                    boot_path, resolved_boot, rel, label="22H390 boot rootfs", required=True
                )
                assert src is not None
                dst = temp_payload / rel
                _copy_file_atomically(src, dst, mode=0o644)
                staged_sha = _sha256_checked(dst)
                if staged_sha != entry["sha256"]:
                    raise HybridWirelessOverlayError(f"staged digest mismatch for {rel!r}")
            _replace_directory_atomically(temp_payload, payload_root, token=token)
        finally:
            if temp_payload.exists():
                shutil.rmtree(temp_payload, ignore_errors=True)

        manifest_payload = {
            **report,
            "checkOnly": False,
            "overlayDir": str(payload_root.resolve()),
        }
        if not manifest_path.resolve(strict=False).is_relative_to(resolved_stage):
            raise HybridWirelessOverlayError("manifest escapes staging directory")
        _write_json_atomically(manifest_path, manifest_payload)
        return {
            **manifest_payload,
            "manifestPath": str(manifest_path.resolve()),
        }

    return {
        **report,
        "checkOnly": True,
        "overlayDir": str(payload_root),
        "manifestPath": str(manifest_path),
    }


def _load_wireless_manifest(manifest_path: Path) -> dict[str, Any]:
    if manifest_path.is_symlink():
        raise HybridWirelessOverlayError(f"manifest must not be a symlink: {manifest_path}")
    if not manifest_path.exists() or not stat.S_ISREG(manifest_path.lstat().st_mode):
        raise HybridWirelessOverlayError(f"missing wireless overlay manifest: {manifest_path}")
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise HybridWirelessOverlayError(f"failed to parse {manifest_path}: {error}") from error
    if not isinstance(data, dict) or data.get("schema") != WIRELESS_OVERLAY_SCHEMA:
        raise HybridWirelessOverlayError(f"unsupported wireless overlay manifest schema in {manifest_path}")
    if data.get("checkOnly") is True:
        raise HybridWirelessOverlayError(f"manifest is a --check dry-run manifest: {manifest_path}")
    donor_files = data.get("donorFiles")
    if not isinstance(donor_files, list) or not donor_files:
        raise HybridWirelessOverlayError(f"manifest has empty or invalid donorFiles: {manifest_path}")

    seen: set[str] = set()
    for item in donor_files:
        if not isinstance(item, Mapping):
            raise HybridWirelessOverlayError("manifest donorFiles entry must be a mapping")
        rel = item.get("relativePath")
        sha = item.get("sha256")
        size = item.get("size")
        cat = item.get("category")
        if not isinstance(rel, str) or not _is_allowed_overlay_relpath(rel):
            raise HybridWirelessOverlayError(f"disallowed or invalid relativePath in manifest: {rel!r}")
        if rel in seen:
            raise HybridWirelessOverlayError(f"duplicate relativePath in manifest: {rel!r}")
        seen.add(rel)
        if not isinstance(sha, str) or len(sha) != 64:
            raise HybridWirelessOverlayError(f"invalid sha256 for {rel!r}")
        if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
            raise HybridWirelessOverlayError(f"invalid size for {rel!r}")
        if cat not in ("wifi_firmware", "wifi_platform_config", "bluetooth_firmware"):
            raise HybridWirelessOverlayError(f"invalid category {cat!r} for {rel!r}")
    return data


def apply_wireless_overlay_to_rootfs(
    source_root: Path | str,
    target_rootfs: Path | str,
    *,
    manifest_path: Path | str | None = None,
    dext_binary: Path | str | None = None,
    check_only: bool = False,
) -> dict[str, Any]:
    """Apply validated Wi-Fi + Bluetooth overlay onto `target_rootfs` (or check without mutating).

    Preserves 24B156's `AppleBCMWLAN.dext` executable, `Info.plist`,
    `_CodeSignature/`, `C-4378__*`, `hei`/`tala` PlatformConfigs, and
    `BCM4378B1_*` Bluetooth files. Idempotent across repeated invocations.
    """
    src_path = Path(source_root)
    resolved_src = _require_directory_root(src_path, "overlay source root")
    dst_path = Path(target_rootfs)
    resolved_dst = _require_directory_root(dst_path, "target rootfs")

    # Require target 24B156 AppleBCMWLAN.dext & BT firmware dir to exist before overlaying.
    _resolve_contained_directory(dst_path, resolved_dst, BCMWLAN_DEXT_RELPATH, label="target rootfs")
    target_dext_bin = _resolve_contained_regular_file(
        dst_path, resolved_dst, BCMWLAN_DEXT_BINARY_RELPATH, label="target rootfs", required=True
    )
    assert target_dext_bin is not None
    _resolve_contained_directory(
        dst_path, resolved_dst, BLUETOOTH_FIRMWARE_DIR_RELPATH, label="target rootfs"
    )

    effective_dext = Path(dext_binary) if dext_binary is not None else target_dext_bin

    if manifest_path is not None:
        manifest = _load_wireless_manifest(Path(manifest_path))
        entries = list(manifest["donorFiles"])
        for entry in entries:
            rel = entry["relativePath"]
            sfile = _resolve_contained_regular_file(
                src_path, resolved_src, rel, label="overlay source root", required=True
            )
            assert sfile is not None
            if sfile.lstat().st_size != entry["size"]:
                raise HybridWirelessOverlayError(f"source size mismatch for {rel!r}")
            if _sha256_checked(sfile) != entry["sha256"]:
                raise HybridWirelessOverlayError(f"source SHA-256 mismatch for {rel!r}")
        iofileval_report = verify_wifi_files_against_dext(src_path, effective_dext, entries)
    else:
        collected = collect_wireless_overlay_entries(src_path, dext_binary=effective_dext)
        entries = collected["donorFiles"]
        iofileval_report = collected["ioFileValidation"]

    already_present = 0
    written = 0
    updated = 0
    pending_writes: list[str] = []

    for entry in entries:
        rel = entry["relativePath"]
        if not _is_allowed_overlay_relpath(rel):
            raise HybridWirelessOverlayError(f"refusing disallowed destination path {rel!r}")
        src_file = _resolve_contained_regular_file(
            src_path, resolved_src, rel, label="overlay source root", required=True
        )
        assert src_file is not None

        existing_dst = _resolve_contained_regular_file(
            dst_path, resolved_dst, rel, label="target rootfs", required=False
        )
        if existing_dst is not None:
            if (
                existing_dst.lstat().st_size == entry["size"]
                and _sha256_checked(existing_dst) == entry["sha256"]
            ):
                already_present += 1
                continue
            if check_only:
                pending_writes.append(rel)
                continue
            _copy_file_atomically(src_file, existing_dst, mode=0o644)
            if _sha256_checked(existing_dst) != entry["sha256"]:
                raise HybridWirelessOverlayError(f"post-write SHA-256 mismatch at {existing_dst}")
            updated += 1
        else:
            if check_only:
                pending_writes.append(rel)
                continue
            dst_file = dst_path / rel
            # Validate parent chain containment after ensuring missing intermediate dirs only get created inside dst.
            _copy_file_atomically(src_file, dst_file, mode=0o644)
            verified_dst = _resolve_contained_regular_file(
                dst_path, resolved_dst, rel, label="target rootfs", required=True
            )
            assert verified_dst is not None
            if _sha256_checked(verified_dst) != entry["sha256"]:
                raise HybridWirelessOverlayError(f"post-write SHA-256 mismatch at {verified_dst}")
            written += 1

    return {
        "schema": WIRELESS_OVERLAY_SCHEMA,
        "targetRootfs": str(resolved_dst),
        "totalEntries": len(entries),
        "alreadyPresent": already_present,
        "written": written,
        "updated": updated,
        "pendingCount": len(pending_writes),
        "pendingPaths": pending_writes,
        "checkOnly": check_only,
        "ioFileValidation": iofileval_report,
    }


def verify_wireless_overlay(
    root: Path | str,
    *,
    manifest_path: Path | str | None = None,
    dext_binary: Path | str | None = None,
) -> dict[str, Any]:
    """Verify staged overlay or applied rootfs has all required Wi-Fi & BT files intact."""
    target = Path(root)
    resolved_target = _require_directory_root(target, "wireless overlay target")

    if manifest_path is not None:
        manifest = _load_wireless_manifest(Path(manifest_path))
        entries = list(manifest["donorFiles"])
        for entry in entries:
            rel = entry["relativePath"]
            fpath = _resolve_contained_regular_file(
                target, resolved_target, rel, label="wireless overlay target", required=True
            )
            assert fpath is not None
            st = fpath.lstat()
            if st.st_size != entry["size"]:
                raise HybridWirelessOverlayError(
                    f"size mismatch for {rel!r}: expected {entry['size']}, got {st.st_size}"
                )
            actual_sha = _sha256_checked(fpath)
            if actual_sha != entry["sha256"]:
                raise HybridWirelessOverlayError(
                    f"SHA-256 mismatch for {rel!r}: expected {entry['sha256']}, got {actual_sha}"
                )
        effective_dext = dext_binary
        if effective_dext is None:
            candidate = _resolve_contained_regular_file(
                target, resolved_target, BCMWLAN_DEXT_BINARY_RELPATH, label="target", required=False
            )
            if candidate is not None:
                effective_dext = candidate
        iofileval_report = (
            verify_wifi_files_against_dext(target, effective_dext, entries)
            if effective_dext is not None
            else None
        )
        return {
            "schema": WIRELESS_OVERLAY_SCHEMA,
            "verifiedRoot": str(resolved_target),
            "verifiedCount": len(entries),
            "totalBytes": sum(int(e["size"]) for e in entries),
            "ioFileValidation": iofileval_report,
        }

    effective_dext = dext_binary
    if effective_dext is None:
        candidate = _resolve_contained_regular_file(
            target, resolved_target, BCMWLAN_DEXT_BINARY_RELPATH, label="target", required=False
        )
        if candidate is not None:
            effective_dext = candidate

    report = collect_wireless_overlay_entries(target, dext_binary=effective_dext)
    return {
        "schema": WIRELESS_OVERLAY_SCHEMA,
        "verifiedRoot": str(resolved_target),
        "verifiedCount": report["totalCount"],
        "wifiFirmwareCount": report["wifiFirmwareCount"],
        "wifiPlatformConfigCount": report["wifiPlatformConfigCount"],
        "bluetoothFirmwareCount": report["bluetoothFirmwareCount"],
        "totalBytes": report["totalBytes"],
        "ioFileValidation": report["ioFileValidation"],
    }


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hybrid_wireless_overlay.py",
        description="Stage, apply, and verify A12 BCM4377 Wi-Fi & Bluetooth overlays for hybrid iOS 27.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_collect = sub.add_parser("collect", help="Collect & validate wireless files from 22H390 boot rootfs")
    p_collect.add_argument("--boot-rootfs", type=Path, required=True)
    p_collect.add_argument("--dext-binary", type=Path, default=None)
    p_collect.add_argument("--manifest-out", type=Path, default=None)

    p_stage = sub.add_parser("stage", help="Stage wireless overlay + manifest cleanly")
    p_stage.add_argument("--boot-rootfs", type=Path, required=True)
    p_stage.add_argument("--staging-dir", type=Path, required=True)
    p_stage.add_argument("--dext-binary", type=Path, default=None)
    p_stage.add_argument("--check", action="store_true")

    p_apply = sub.add_parser("apply", help="Apply wireless overlay onto target 24B156 hybrid rootfs")
    p_apply.add_argument("--source-root", type=Path, required=True)
    p_apply.add_argument("--target-rootfs", type=Path, required=True)
    p_apply.add_argument("--manifest", type=Path, default=None)
    p_apply.add_argument("--dext-binary", type=Path, default=None)
    p_apply.add_argument("--check", action="store_true")

    p_verify = sub.add_parser("verify", help="Verify staged overlay or rootfs wireless files")
    p_verify.add_argument("--root", type=Path, required=True)
    p_verify.add_argument("--manifest", type=Path, default=None)
    p_verify.add_argument("--dext-binary", type=Path, default=None)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.command == "collect":
            result = collect_wireless_overlay_entries(args.boot_rootfs, dext_binary=args.dext_binary)
            if args.manifest_out is not None:
                _write_json_atomically(args.manifest_out, result)
        elif args.command == "stage":
            result = stage_wireless_overlay(
                args.boot_rootfs,
                args.staging_dir,
                dext_binary=args.dext_binary,
                check_only=args.check,
            )
        elif args.command == "apply":
            result = apply_wireless_overlay_to_rootfs(
                args.source_root,
                args.target_rootfs,
                manifest_path=args.manifest,
                dext_binary=args.dext_binary,
                check_only=args.check,
            )
        elif args.command == "verify":
            result = verify_wireless_overlay(
                args.root,
                manifest_path=args.manifest,
                dext_binary=args.dext_binary,
            )
        else:  # pragma: no cover
            raise HybridWirelessOverlayError(f"unsupported command: {args.command}")
    except HybridWirelessOverlayError as error:
        print(json.dumps({"error": str(error)}), file=sys.stderr)
        return 1

    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
