#!/usr/bin/env python3
"""Host-side hybrid rootfs validation, Cryptex1 Preboot staging, and donor overlay planning.

Pure Python standard-library orchestration (no PyUSB / device transport).
Binary offsets, kernel signatures, and board-specific decisions remain in Swift;
this module validates reviewed rootfs guards, plans/stages unpacked Cryptex1
Preboot trees without a ``cryptex1`` canary, and semantically discovers A12
donor graphics/Jetsam deltas between the boot and userland rootfs trees.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import plistlib
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import uuid
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any
from xml.parsers.expat import ExpatError

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from liter8_workflow import WorkflowError  # noqa: E402
from rootfs import setup_controller_count as _rootfs_setup_controller_count, sha256_file  # noqa: E402


CRYPTEX_MANIFEST_NAME = "hybrid-cryptex-manifest.json"
OVERLAY_MANIFEST_NAME = "hybrid-overlay-manifest.json"
BUNDLE_MANIFEST_NAME = "hybrid-bundle.json"
CRYPTEX_SCHEMA = 1
OVERLAY_SCHEMA = 1
BUNDLE_SCHEMA = 1

LAUNCHD_RELPATH = "sbin/launchd"
LAUNCHD_CACHE_RELPATH = "System/Library/xpc/launchd.plist"
SYSTEM_VERSION_RELPATH = "System/Library/CoreServices/SystemVersion.plist"
SETUP_BINARY_RELPATH = "Applications/Setup.app/Setup"

DYLD_CACHE_DIR_RELPATH = "System/Library/Caches/com.apple.dyld"
DYLD_CACHE_PREFIX = "dyld_shared_cache_"
DSC_HEADER_READ_BYTES = 65536
DSC_ARM64E_MAGIC = b"dyld_v1  arm64e"
DSC_PRIMARY_NAME = "dyld_shared_cache_arm64e"
DSC_SUBCACHE_01_NAME = "dyld_shared_cache_arm64e.01"
DSC_SUBCACHE_01_RELPATH = f"{DYLD_CACHE_DIR_RELPATH}/{DSC_SUBCACHE_01_NAME}"
DSC_SUBCACHE_01_STAGE_RELPATH = f"Cryptexes/OS/{DSC_SUBCACHE_01_RELPATH}"
DSC_VA_MASK_RECORDS_NAME = "dsc-a12-va-mask-records.json"
DSC_SUBCACHE_19_NAME = "dyld_shared_cache_arm64e.19"
DSC_SUBCACHE_19_RELPATH = f"{DYLD_CACHE_DIR_RELPATH}/{DSC_SUBCACHE_19_NAME}"
DSC_SUBCACHE_19_STAGE_RELPATH = f"Cryptexes/OS/{DSC_SUBCACHE_19_RELPATH}"
DSC_BASEBAND_BOOT_STRATEGY_RECORDS_NAME = "dsc-a12-baseband-boot-strategy-records.json"
DSC_TELEPHONY_CAPABILITIES_RECORDS_NAME = "dsc-a12-telephony-capabilities-records.json"
DSC_SUBCACHE_11_NAME = "dyld_shared_cache_arm64e.11"
DSC_SUBCACHE_11_RELPATH = f"{DYLD_CACHE_DIR_RELPATH}/{DSC_SUBCACHE_11_NAME}"
DSC_SUBCACHE_11_STAGE_RELPATH = f"Cryptexes/OS/{DSC_SUBCACHE_11_RELPATH}"
DSC_CAMERA_CAPS_AVF_RECORDS_NAME = "dsc-a12-camera-caps-avf-records.json"
DSC_SUBCACHE_13_NAME = "dyld_shared_cache_arm64e.13"
DSC_SUBCACHE_13_RELPATH = f"{DYLD_CACHE_DIR_RELPATH}/{DSC_SUBCACHE_13_NAME}"
DSC_SUBCACHE_13_STAGE_RELPATH = f"Cryptexes/OS/{DSC_SUBCACHE_13_RELPATH}"
DSC_CAMERA_CAPS_CM_RECORDS_NAME = "dsc-a12-camera-caps-cm-records.json"
DSC_CAMERA_CVA_CM_RECORDS_NAME = "dsc-a12-camera-cva-cm-records.json"
DSC_SUBCACHE_25_DATA_NAME = "dyld_shared_cache_arm64e.25.dylddata"
DSC_SUBCACHE_25_DATA_RELPATH = f"{DYLD_CACHE_DIR_RELPATH}/{DSC_SUBCACHE_25_DATA_NAME}"
DSC_SUBCACHE_25_DATA_STAGE_RELPATH = f"Cryptexes/OS/{DSC_SUBCACHE_25_DATA_RELPATH}"
DSC_CAMERA_CAPS_DATA_RECORDS_NAME = "dsc-a12-camera-caps-data-records.json"
DSC_SUBCACHE_69_NAME = "dyld_shared_cache_arm64e.69"
DSC_SUBCACHE_69_RELPATH = f"{DYLD_CACHE_DIR_RELPATH}/{DSC_SUBCACHE_69_NAME}"
DSC_SUBCACHE_69_STAGE_RELPATH = f"Cryptexes/OS/{DSC_SUBCACHE_69_RELPATH}"
DSC_SPLASHBOARD_PROTCLASS_RECORDS_NAME = "dsc-unencrypted-splashboard-protclass-records.json"

EXTENSIONS_DIR_RELPATH = "System/Library/Extensions"
AGX_BUNDLE_PATTERNS = ("AGXMetalG11*.bundle", "AGXMetalA12*.bundle")
AGX_A12_BUNDLE_NAME = "AGXMetalA12.bundle"
AGX_A12_IMAGE_RELPATH = f"{EXTENSIONS_DIR_RELPATH}/{AGX_A12_BUNDLE_NAME}/AGXMetalA12"
MTL_COMPILER_RELPATH = "System/Library/PrivateFrameworks/MTLCompiler.framework"
QUARTZCORE_FRAMEWORK_RELPATH = "System/Library/Frameworks/QuartzCore.framework"
QUARTZCORE_METALLIB_RELPATH = f"{QUARTZCORE_FRAMEWORK_RELPATH}/default.metallib"
QUARTZCORE_PIPELINELIB_RELPATH = f"{QUARTZCORE_FRAMEWORK_RELPATH}/default.pipelinelib"
# Metallib fat container + slice identities (22H390 QuartzCore/default.metallib is a
# 2-slice fat archive: AIR slice + APPLEGPU slice for g11p/A12, cpusubtype 0x72).
METALLIB_FAT_MAGIC = 0xCAFEBABE
METALLIB_FAT_MAGIC_64 = 0xCAFEBABF
METALLIB_CPU_TYPE_AIR = 0x01000017
METALLIB_CPU_TYPE_APPLEGPU = 0x01000013
A12_G11P_GPU_SUBTYPE = 0x72
VIDEO_PLUGINS_DIR_RELPATH = "System/Library/Video/Plug-Ins"
VIDEO_ENCODER_BUNDLE_NAME = "AppleVideoEncoder.bundle"
VIDEO_MCTF_BUNDLE_NAME = "AppleMCTF.bundle"
VIDEO_PLUGIN_BUNDLES = (
    (VIDEO_ENCODER_BUNDLE_NAME, "video_encoder_bundle"),
    (VIDEO_MCTF_BUNDLE_NAME, "video_plugin_bundle"),
)
VIRTUALAUDIO_RELPATH = "Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio"
LAUNCH_DAEMONS_RELPATH = "System/Library/LaunchDaemons"
JETSAM_PREFIX = "com.apple.jetsamproperties."
JETSAM_SUFFIX = ".plist"


class HybridRootfsError(WorkflowError):
    """Fail-closed error for hybrid rootfs, Cryptex staging, or overlay planning."""


def _require_directory_root(path: Path, label: str) -> Path:
    """Validate that a root tree exists as a non-symlink directory."""
    if not isinstance(path, Path):
        path = Path(path)
    if path.is_symlink():
        raise HybridRootfsError(f"{label} must not be a symbolic link: {path}")
    if not path.exists():
        raise HybridRootfsError(f"{label} does not exist: {path}")
    if not path.is_dir():
        raise HybridRootfsError(f"{label} must be a directory: {path}")
    try:
        return path.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise HybridRootfsError(f"could not resolve {label} ({path}): {error}") from error


def _validate_relative_subpath(relative: str | Path) -> tuple[str, ...]:
    """Reject empty, absolute, backslash, or traversal path components."""
    raw = str(relative)
    if not raw or "\x00" in raw or "\\" in raw or raw.startswith("/"):
        raise HybridRootfsError(f"unsafe relative path: {raw!r}")
    parts = Path(raw).parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise HybridRootfsError(f"path traversal component in relative path: {raw!r}")
    return parts


def _check_symlink_containment(
    entry: Path,
    root: Path,
    resolved_root: Path,
    *,
    label: str,
) -> Path:
    """Reject absolute symlinks, lexical escapes, loops, and resolved root escapes."""
    try:
        raw_target = os.readlink(entry)
    except OSError as error:
        raise HybridRootfsError(f"could not read symlink in {label}: {entry}: {error}") from error
    if "\x00" in raw_target:
        raise HybridRootfsError(f"symlink contains NUL byte in {label}: {entry}")
    if os.path.isabs(raw_target):
        raise HybridRootfsError(
            f"unsafe absolute symlink escapes {label}: {entry.relative_to(root)} -> {raw_target}"
        )

    rel_parent = entry.parent.relative_to(root)
    normalized = os.path.normpath(os.path.join(str(rel_parent), raw_target))
    if (
        normalized == os.pardir
        or normalized.startswith(os.pardir + os.sep)
        or os.path.isabs(normalized)
    ):
        raise HybridRootfsError(
            f"symlink escapes {label}: {entry.relative_to(root)} -> {raw_target}"
        )

    try:
        resolved_target = (entry.parent / raw_target).resolve()
    except (OSError, RuntimeError) as error:
        raise HybridRootfsError(
            f"unresolvable or cyclic symlink in {label}: {entry.relative_to(root)} -> {error}"
        ) from error
    if not resolved_target.is_relative_to(resolved_root):
        raise HybridRootfsError(
            f"symlink escapes {label}: {entry.relative_to(root)} -> {resolved_target}"
        )
    # resolve(strict=False) on Python 3.15+ returns without error on symlink loops;
    # probe strict=True to catch ELOOP while permitting dangling internal links.
    try:
        entry.resolve(strict=True)
    except FileNotFoundError:
        pass
    except (OSError, RuntimeError) as error:
        raise HybridRootfsError(
            f"unresolvable or cyclic symlink in {label}: {entry.relative_to(root)} -> {error}"
        ) from error
    return resolved_target


def _resolve_contained_regular_file(
    root: Path,
    resolved_root: Path,
    relative: str,
    *,
    label: str,
    required: bool = True,
) -> Path | None:
    """Verify every path segment stays inside ``root`` and leaf is a regular file."""
    parts = _validate_relative_subpath(relative)
    current = root
    for index, part in enumerate(parts):
        current = current / part
        is_last = index == len(parts) - 1
        if current.is_symlink():
            _check_symlink_containment(current, root, resolved_root, label=label)
            if is_last:
                raise HybridRootfsError(
                    f"{label} {relative} must not be a symbolic link: {current}"
                )
            raise HybridRootfsError(
                f"{label} intermediate component must not be a symbolic link: {current}"
            )
        if not current.exists():
            if not required:
                return None
            raise HybridRootfsError(f"{label} is missing {relative}: {current}")
        if is_last:
            mode = current.lstat().st_mode
            if not stat.S_ISREG(mode):
                raise HybridRootfsError(f"{label} {relative} must be a regular file: {current}")
            try:
                resolved_leaf = current.resolve(strict=True)
            except (OSError, RuntimeError) as error:
                raise HybridRootfsError(
                    f"could not resolve {label} {relative}: {error}"
                ) from error
            if not resolved_leaf.is_relative_to(resolved_root):
                raise HybridRootfsError(f"{label} {relative} escapes root: {current}")
            return current
        if not current.is_dir():
            raise HybridRootfsError(f"{label} expected directory at {current}")
    raise AssertionError("unreachable")


def _resolve_contained_optional_dir(
    root: Path,
    resolved_root: Path,
    relative: str,
    *,
    label: str,
) -> Path | None:
    """Validate an optional directory path inside ``root`` without following escaping links."""
    parts = _validate_relative_subpath(relative)
    current = root
    for part in parts:
        current = current / part
        if current.is_symlink():
            _check_symlink_containment(current, root, resolved_root, label=label)
            raise HybridRootfsError(
                f"{label} directory component must not be a symbolic link: {current}"
            )
        if not current.exists():
            return None
        if not current.is_dir():
            raise HybridRootfsError(f"{label} expected directory at {current}")
        try:
            if not current.resolve(strict=True).is_relative_to(resolved_root):
                raise HybridRootfsError(f"{label} path escapes root: {current}")
        except (OSError, RuntimeError) as error:
            raise HybridRootfsError(f"could not resolve {label} path {current}: {error}") from error
    return current


def _validate_tree(root: Path, resolved_root: Path, *, label: str) -> dict[str, int]:
    """Walk a directory tree rejecting escaping symlinks, loops, and special files."""
    file_count = 0
    symlink_count = 0
    directory_count = 0
    total_bytes = 0

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        current_dir = Path(dirpath)
        for name in dirnames:
            if name in ("", ".", "..") or "/" in name or "\x00" in name:
                raise HybridRootfsError(f"unsafe directory name in {label}: {name!r}")
            entry = current_dir / name
            if entry.is_symlink():
                _check_symlink_containment(entry, root, resolved_root, label=label)
                symlink_count += 1
            else:
                mode = entry.lstat().st_mode
                if not stat.S_ISDIR(mode):
                    raise HybridRootfsError(f"unexpected non-directory in {label}: {entry}")
                directory_count += 1

        for name in filenames:
            if name in ("", ".", "..") or "/" in name or "\x00" in name:
                raise HybridRootfsError(f"unsafe filename in {label}: {name!r}")
            entry = current_dir / name
            if entry.is_symlink():
                _check_symlink_containment(entry, root, resolved_root, label=label)
                symlink_count += 1
                continue
            mode = entry.lstat().st_mode
            if not stat.S_ISREG(mode):
                raise HybridRootfsError(
                    f"unsupported special file in {label} (expected regular file): {entry}"
                )
            try:
                if not entry.resolve(strict=True).is_relative_to(resolved_root):
                    raise HybridRootfsError(f"file escapes {label}: {entry}")
            except (OSError, RuntimeError) as error:
                raise HybridRootfsError(f"could not resolve file in {label}: {entry}") from error
            file_count += 1
            total_bytes += entry.lstat().st_size

    return {
        "fileCount": file_count,
        "symlinkCount": symlink_count,
        "directoryCount": directory_count,
        "totalBytes": total_bytes,
    }


def _require_nonempty_str(mapping: Mapping[str, Any], key: str, *, context: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        raise HybridRootfsError(f"{context} is missing a valid {key}")
    return value.strip()


def _require_positive_int(mapping: Mapping[str, Any], key: str, *, context: str) -> int:
    value = mapping.get(key)
    if isinstance(value, bool):
        raise HybridRootfsError(f"{context} has boolean for integer guard {key}")
    if isinstance(value, int):
        if value <= 0:
            raise HybridRootfsError(f"{context} has non-positive {key}: {value}")
        return value
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped.isdigit():
            raise HybridRootfsError(f"{context} has invalid integer {key}: {value!r}")
        parsed = int(stripped, 10)
        if parsed <= 0 or str(parsed) != stripped:
            raise HybridRootfsError(f"{context} has invalid integer {key}: {value!r}")
        return parsed
    raise HybridRootfsError(f"{context} is missing a valid integer {key}")


def _write_json_atomically(destination: Path, payload: Mapping[str, Any]) -> None:
    """Atomically publish deterministic JSON without leaving temp files on failure."""
    if destination.is_symlink():
        raise HybridRootfsError(f"manifest destination must not be a symbolic link: {destination}")
    if destination.exists() and destination.is_dir():
        raise HybridRootfsError(f"manifest destination must be a file, not a directory: {destination}")
    if destination.parent.is_symlink():
        raise HybridRootfsError(
            f"manifest parent directory must not be a symbolic link: {destination.parent}"
        )
    destination.parent.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(payload, indent=2, sort_keys=True) + "\n"

    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            prefix=f".{destination.name}.tmp-",
            dir=destination.parent,
            delete=False,
        ) as handle:
            temporary = Path(handle.name)
            handle.write(encoded)
            handle.flush()
        os.replace(temporary, destination)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _sha256_file_checked(path: Path) -> str:
    try:
        return sha256_file(path)
    except OSError as error:
        raise HybridRootfsError(f"could not read {path} for SHA-256: {error}") from error


def _sha256_prefix(path: Path, max_bytes: int = DSC_HEADER_READ_BYTES) -> tuple[str, int]:
    """Hash the leading header bytes of a large file without reading the entire image."""
    try:
        with path.open("rb") as stream:
            chunk = stream.read(max_bytes)
    except OSError as error:
        raise HybridRootfsError(f"could not read header bytes from {path}: {error}") from error
    return hashlib.sha256(chunk).hexdigest(), len(chunk)


def validate_hybrid_userland_rootfs(
    rootfs_mount: Path,
    guards: Mapping[str, Any],
    patch_setup_path: Path | None = None,
) -> dict[str, Any]:
    """Validate a hybrid userland rootfs mount against explicit Swift-supplied guards."""
    if not isinstance(guards, Mapping):
        raise HybridRootfsError("hybrid userland guards must be a mapping")

    mount = Path(rootfs_mount)
    resolved_root = _require_directory_root(mount, "userland rootfs mount")

    expected_launchd = _require_nonempty_str(guards, "launchdSHA256", context="hybrid guards")
    expected_cache = _require_nonempty_str(guards, "launchdCacheSHA256", context="hybrid guards")
    expected_daemons = _require_positive_int(
        guards, "launchdCacheDaemonCount", context="hybrid guards"
    )

    launchd_path = _resolve_contained_regular_file(
        mount, resolved_root, LAUNCHD_RELPATH, label="userland rootfs", required=True
    )
    assert launchd_path is not None
    actual_launchd = _sha256_file_checked(launchd_path)
    if actual_launchd != expected_launchd:
        raise HybridRootfsError(
            f"mounted /{LAUNCHD_RELPATH} SHA-256 is {actual_launchd}, expected {expected_launchd}"
        )

    cache_path = _resolve_contained_regular_file(
        mount, resolved_root, LAUNCHD_CACHE_RELPATH, label="userland rootfs", required=True
    )
    assert cache_path is not None
    actual_cache = _sha256_file_checked(cache_path)
    if actual_cache != expected_cache:
        raise HybridRootfsError(
            f"mounted /{LAUNCHD_CACHE_RELPATH} SHA-256 is {actual_cache}, expected {expected_cache}"
        )

    try:
        cache_doc = plistlib.loads(cache_path.read_bytes())
        launch_daemons = cache_doc["LaunchDaemons"]
    except (OSError, ValueError, ExpatError, KeyError, TypeError) as error:
        raise HybridRootfsError(
            f"mounted /{LAUNCHD_CACHE_RELPATH} is not a usable service cache: {error}"
        ) from error
    if not isinstance(launch_daemons, dict) or len(launch_daemons) != expected_daemons:
        actual_count: Any = len(launch_daemons) if isinstance(launch_daemons, dict) else "invalid"
        raise HybridRootfsError(
            f"mounted /{LAUNCHD_CACHE_RELPATH} has {actual_count} daemons, "
            f"expected {expected_daemons}"
        )
    actual_daemons = len(launch_daemons)

    # Optional SystemVersion verification when productVersion/build guards are provided.
    expected_version = guards.get("productVersion")
    expected_build = guards.get("build")
    require_system_version = (
        expected_version is not None or expected_build is not None
    )
    if expected_version is not None and (
        not isinstance(expected_version, str) or not expected_version.strip()
    ):
        raise HybridRootfsError("hybrid guards contain invalid productVersion")
    if expected_build is not None and (
        not isinstance(expected_build, str) or not expected_build.strip()
    ):
        raise HybridRootfsError("hybrid guards contain invalid build")

    actual_version: str | None = None
    actual_build: str | None = None
    sv_path = _resolve_contained_regular_file(
        mount,
        resolved_root,
        SYSTEM_VERSION_RELPATH,
        label="userland rootfs",
        required=require_system_version,
    )
    if sv_path is not None:
        try:
            sv_doc = plistlib.loads(sv_path.read_bytes())
        except (OSError, ValueError, ExpatError) as error:
            raise HybridRootfsError(
                f"mounted /{SYSTEM_VERSION_RELPATH} is not a valid property list"
            ) from error
        if not isinstance(sv_doc, dict):
            raise HybridRootfsError(
                f"mounted /{SYSTEM_VERSION_RELPATH} is not a property list dictionary"
            )
        raw_ver = sv_doc.get("ProductVersion")
        raw_bld = sv_doc.get("ProductBuildVersion")
        actual_version = str(raw_ver) if raw_ver is not None else None
        actual_build = str(raw_bld) if raw_bld is not None else None
        if expected_version is not None and actual_version != expected_version:
            raise HybridRootfsError(
                f"mounted root filesystem ProductVersion is {actual_version!r}, "
                f"expected {expected_version!r}"
            )
        if expected_build is not None and actual_build != expected_build:
            raise HybridRootfsError(
                f"mounted root filesystem build is {actual_build!r}, expected {expected_build!r}"
            )

    actual_setup_methods: int | None = None
    if patch_setup_path is not None:
        patcher = Path(patch_setup_path)
        if patcher.is_symlink():
            raise HybridRootfsError(f"patch_setup.py must not be a symbolic link: {patcher}")
        expected_setup = _require_positive_int(
            guards, "setupControllerMethodCount", context="hybrid guards"
        )
        setup_path = _resolve_contained_regular_file(
            mount, resolved_root, SETUP_BINARY_RELPATH, label="userland rootfs", required=True
        )
        assert setup_path is not None
        try:
            actual_setup_methods = _rootfs_setup_controller_count(setup_path, patcher)
        except WorkflowError as error:
            raise HybridRootfsError(str(error)) from error
        if actual_setup_methods <= 0 or actual_setup_methods != expected_setup:
            raise HybridRootfsError(
                f"mounted /{SETUP_BINARY_RELPATH} has {actual_setup_methods} "
                f"controllerNeedsToRun methods, expected {expected_setup}"
            )

    return {
        "rootfsMount": str(resolved_root),
        "launchdSHA256": actual_launchd,
        "launchdCacheSHA256": actual_cache,
        "launchdCacheDaemonCount": actual_daemons,
        "setupVerified": patch_setup_path is not None,
        "setupControllerMethodCount": actual_setup_methods,
        "productVersion": actual_version,
        "build": actual_build,
    }


def _inspect_cryptex_dsc(
    cryptex_os_root: Path,
    resolved_os_root: Path,
) -> dict[str, Any]:
    """Locate and verify dyld_shared_cache_* entries inside Cryptex1,SystemOS."""
    dyld_dir = _resolve_contained_optional_dir(
        cryptex_os_root,
        resolved_os_root,
        DYLD_CACHE_DIR_RELPATH,
        label="Cryptex OS root",
    )
    if dyld_dir is None:
        raise HybridRootfsError(
            f"Cryptex OS root is missing {DYLD_CACHE_DIR_RELPATH}: {cryptex_os_root}"
        )

    candidates = sorted(
        (entry for entry in dyld_dir.iterdir() if entry.name.startswith(DYLD_CACHE_PREFIX)),
        key=lambda p: p.name,
    )
    if not candidates:
        raise HybridRootfsError(
            f"Cryptex OS root has no {DYLD_CACHE_PREFIX}* file under {DYLD_CACHE_DIR_RELPATH}"
        )

    dsc_files: list[dict[str, Any]] = []
    for entry in candidates:
        if entry.is_symlink():
            _check_symlink_containment(
                entry, cryptex_os_root, resolved_os_root, label="Cryptex OS root"
            )
            raise HybridRootfsError(
                f"dyld shared cache entry must not be a symbolic link: {entry}"
            )
        mode = entry.lstat().st_mode
        if not stat.S_ISREG(mode):
            raise HybridRootfsError(
                f"dyld shared cache entry must be a regular file: {entry}"
            )
        size = entry.lstat().st_size
        if size <= 0:
            raise HybridRootfsError(f"dyld shared cache entry is empty (0 bytes): {entry}")
        header_sha, bytes_hashed = _sha256_prefix(entry)
        rel_path = entry.relative_to(cryptex_os_root).as_posix()
        dsc_files.append({
            "relativePath": rel_path,
            "size": size,
            "headerBytesHashed": bytes_hashed,
            "headerSHA256": header_sha,
        })

    # Prefer the unsuffixed primary cache (e.g. dyld_shared_cache_arm64e) over
    # split subcaches like .01 or .map when selecting the primary header record.
    base_candidates = [
        item for item in dsc_files
        if "." not in Path(item["relativePath"]).name
    ]
    primary = base_candidates[0] if base_candidates else dsc_files[0]
    metadata_sha256 = hashlib.sha256(
        json.dumps(dsc_files, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return {
        "directory": DYLD_CACHE_DIR_RELPATH,
        "primaryFile": primary["relativePath"],
        "primarySize": primary["size"],
        "primaryHeaderBytesHashed": primary["headerBytesHashed"],
        "primaryHeaderSHA256": primary["headerSHA256"],
        "metadataSHA256": metadata_sha256,
        "fileCount": len(dsc_files),
        "totalBytes": sum(item["size"] for item in dsc_files),
        "files": dsc_files,
    }


def _copy_validated_tree(src_root: Path, dst_root: Path) -> None:
    """Copy a pre-validated directory tree preserving regular files and safe internal symlinks."""
    dst_root.mkdir(parents=True, exist_ok=False)
    created_dirs: list[tuple[Path, int]] = []

    for dirpath, dirnames, filenames in os.walk(src_root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        src_dir = Path(dirpath)
        rel_dir = src_dir.relative_to(src_root)
        dst_dir = dst_root / rel_dir if str(rel_dir) != "." else dst_root

        for name in dirnames:
            src_entry = src_dir / name
            dst_entry = dst_dir / name
            if src_entry.is_symlink():
                os.symlink(os.readlink(src_entry), dst_entry)
            else:
                src_mode = stat.S_IMODE(src_entry.lstat().st_mode)
                dst_entry.mkdir(exist_ok=False)
                # Ensure owner write/exec while staging files inside; finalize mode later.
                os.chmod(dst_entry, src_mode | stat.S_IRWXU)
                created_dirs.append((dst_entry, src_mode))

        for name in filenames:
            src_entry = src_dir / name
            dst_entry = dst_dir / name
            if src_entry.is_symlink():
                os.symlink(os.readlink(src_entry), dst_entry)
            else:
                shutil.copy2(src_entry, dst_entry, follow_symlinks=False)

    # Restore source permissions plus owner-write so repeated runs can replace cleanly.
    for dir_path, orig_mode in reversed(created_dirs):
        os.chmod(dir_path, orig_mode | stat.S_IWUSR)


def _replace_directory_atomically(staged_dir: Path, target_dir: Path, *, token: str) -> None:
    """Atomically swap ``staged_dir`` into ``target_dir``, preserving prior contents on failure."""
    if target_dir.is_symlink():
        raise HybridRootfsError(f"staging target must not be a symbolic link: {target_dir}")
    if target_dir.exists() and not target_dir.is_dir():
        raise HybridRootfsError(f"staging target must be a directory: {target_dir}")

    backup_old = target_dir.parent / f".{target_dir.name}.previous-{token}"
    moved_existing = False
    try:
        if target_dir.exists():
            os.replace(target_dir, backup_old)
            moved_existing = True
        try:
            os.replace(staged_dir, target_dir)
        except BaseException:
            if moved_existing and backup_old.exists() and not target_dir.exists():
                os.replace(backup_old, target_dir)
            raise
        if moved_existing and backup_old.exists():
            shutil.rmtree(backup_old)
    finally:
        if backup_old.exists() and target_dir.exists():
            shutil.rmtree(backup_old, ignore_errors=True)


def _stage_directory_atomically(src_root: Path, target_dir: Path) -> None:
    """Stage ``src_root`` into ``target_dir`` without leaving partial trees on failure."""
    parent = target_dir.parent
    if parent.is_symlink():
        raise HybridRootfsError(f"staging parent must not be a symbolic link: {parent}")
    if target_dir.is_symlink():
        raise HybridRootfsError(f"staging target must not be a symbolic link: {target_dir}")
    if target_dir.exists() and not target_dir.is_dir():
        raise HybridRootfsError(f"staging target must be a directory: {target_dir}")

    parent.mkdir(parents=True, exist_ok=True)
    token = uuid.uuid4().hex
    temp_stage = parent / f".{target_dir.name}.staging-{token}"

    try:
        _copy_validated_tree(src_root, temp_stage)
        _replace_directory_atomically(temp_stage, target_dir, token=token)
    finally:
        if temp_stage.exists():
            shutil.rmtree(temp_stage, ignore_errors=True)


def _ensure_staging_paths_safe(staging_dir: Path) -> None:
    """Verify neither ``staging_dir`` nor any managed Cryptex child is a symlink."""
    if staging_dir.is_symlink():
        raise HybridRootfsError(f"staging directory must not be a symbolic link: {staging_dir}")
    if staging_dir.exists() and not staging_dir.is_dir():
        raise HybridRootfsError(f"staging path exists and is not a directory: {staging_dir}")

    cryptex_dir = staging_dir / "Cryptexes"
    for candidate in (
        cryptex_dir,
        cryptex_dir / "OS",
        cryptex_dir / "App",
        cryptex_dir / "cryptex1",
        staging_dir / "cryptex1",
        staging_dir / CRYPTEX_MANIFEST_NAME,
        staging_dir / DSC_VA_MASK_RECORDS_NAME,
        staging_dir / DSC_BASEBAND_BOOT_STRATEGY_RECORDS_NAME,
    ):
        if candidate.is_symlink():
            raise HybridRootfsError(f"staging child must not be a symbolic link: {candidate}")


def _resolve_liter8_executable(liter8_bin: Path | str | None = None) -> Path:
    """Locate and validate the running Liter8 Swift executable for semantic patching."""
    raw = str(liter8_bin) if liter8_bin is not None else os.environ.get("LITER8_SELF", "")
    raw = raw.strip()
    if not raw:
        raise HybridRootfsError(
            "LITER8_SELF (or explicit --liter8-bin) is required to apply dsc-a12-va-mask "
            f"to {DSC_SUBCACHE_01_NAME}"
        )
    candidate = Path(raw).expanduser()
    if not candidate.exists():
        raise HybridRootfsError(f"Liter8 executable does not exist: {candidate}")
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise HybridRootfsError(
            f"could not resolve Liter8 executable {candidate}: {error}"
        ) from error
    if not resolved.is_file():
        raise HybridRootfsError(f"Liter8 executable is not a regular file: {resolved}")
    if not os.access(resolved, os.X_OK):
        raise HybridRootfsError(f"Liter8 executable is not executable: {resolved}")
    return resolved


def _read_magic_prefix(path: Path, length: int = len(DSC_ARM64E_MAGIC)) -> bytes:
    """Read leading magic bytes from a validated file."""
    try:
        with path.open("rb") as stream:
            return stream.read(length)
    except OSError as error:
        raise HybridRootfsError(f"could not read magic header from {path}: {error}") from error


def _apply_dsc_subcache_patch(
    stage_root: Path | str,
    *,
    plan_name: str,
    subcache_name: str,
    subcache_stage_relpath: str,
    default_records_name: str,
    liter8_bin: Path | str | None = None,
    records_out: Path | str | None = None,
) -> dict[str, Any]:
    """Patch a staged ``dyld_shared_cache_arm64e.*`` subcache via Swift CLI.

    Skips gracefully only when the subcache is absent or does not carry the
    ``b"dyld_v1  arm64e"`` magic header (synthetic non-DSC test fixtures).
    Any real ``dyld_v1  arm64e`` subcache fails closed if ``LITER8_SELF`` /
    ``liter8_bin`` is missing, exits non-zero, or fails to produce valid patch
    records.
    """
    stage = Path(stage_root)
    resolved_stage = _require_directory_root(stage, "Cryptex staging root")
    staged_os = _resolve_contained_optional_dir(
        stage, resolved_stage, "Cryptexes/OS", label="Cryptex staging root"
    )
    if staged_os is None:
        raise HybridRootfsError(f"Cryptex staging root is missing Cryptexes/OS: {stage}")

    dsc_path = _resolve_contained_regular_file(
        stage,
        resolved_stage,
        subcache_stage_relpath,
        label="Cryptex staging root",
        required=False,
    )
    if dsc_path is None:
        return {
            "applied": False,
            "reason": "absent",
            "target": subcache_stage_relpath,
            "recordCount": 0,
            "prePatchHeadSHA256": None,
            "postPatchHeadSHA256": None,
            "recordsPath": None,
        }

    magic = _read_magic_prefix(dsc_path)
    pre_head_sha, pre_bytes_hashed = _sha256_prefix(dsc_path)
    if not magic.startswith(DSC_ARM64E_MAGIC):
        return {
            "applied": False,
            "reason": "non_dsc_magic",
            "target": subcache_stage_relpath,
            "recordCount": 0,
            "prePatchHeadSHA256": pre_head_sha,
            "postPatchHeadSHA256": None,
            "headerBytesHashed": pre_bytes_hashed,
            "recordsPath": None,
        }

    liter8_executable = _resolve_liter8_executable(liter8_bin)

    records_dest = Path(records_out) if records_out is not None else (resolved_stage / default_records_name)
    if records_dest.is_symlink():
        raise HybridRootfsError(f"patch records destination must not be a symbolic link: {records_dest}")
    if records_dest.exists() and records_dest.is_dir():
        raise HybridRootfsError(f"patch records destination must be a file, not a directory: {records_dest}")
    records_dest.parent.mkdir(parents=True, exist_ok=True)
    resolved_records = records_dest.parent.resolve(strict=True) / records_dest.name
    if resolved_records == dsc_path.resolve(strict=True):
        raise HybridRootfsError(f"records_out must differ from target {subcache_name}")

    pre_size = dsc_path.lstat().st_size
    orig_mode = stat.S_IMODE(dsc_path.lstat().st_mode)
    tmp_out = dsc_path.parent / f".{dsc_path.name}.patched-{uuid.uuid4().hex}"

    command = [
        str(liter8_executable),
        "apply",
        "userland",
        plan_name,
        str(dsc_path),
        str(tmp_out),
        "--records-out",
        str(resolved_records),
    ]
    try:
        try:
            proc = subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
            )
        except OSError as error:
            raise HybridRootfsError(
                f"failed to invoke Liter8 {plan_name} patcher ({liter8_executable}): {error}"
            ) from error
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()
            suffix = f": {detail}" if detail else ""
            raise HybridRootfsError(
                f"Liter8 {plan_name} exited with status {proc.returncode}{suffix}"
            )
        if tmp_out.is_symlink() or not tmp_out.exists() or not stat.S_ISREG(tmp_out.lstat().st_mode):
            raise HybridRootfsError(
                f"Liter8 {plan_name} succeeded without producing patched output: {tmp_out}"
            )
        if tmp_out.lstat().st_size <= 0:
            raise HybridRootfsError(f"patched target became empty: {tmp_out}")
        os.chmod(tmp_out, orig_mode)
        os.replace(tmp_out, dsc_path)
    finally:
        if tmp_out.exists() or tmp_out.is_symlink():
            try:
                tmp_out.unlink()
            except OSError:
                pass

    if dsc_path.is_symlink() or not stat.S_ISREG(dsc_path.lstat().st_mode):
        raise HybridRootfsError(f"patched target is no longer a regular file: {dsc_path}")
    post_size = dsc_path.lstat().st_size
    if post_size <= 0:
        raise HybridRootfsError(f"patched target became empty: {dsc_path}")

    if resolved_records.is_symlink() or not resolved_records.is_file():
        raise HybridRootfsError(
            f"Liter8 {plan_name} succeeded without writing patch records: {resolved_records}"
        )
    try:
        records_data = json.loads(resolved_records.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise HybridRootfsError(
            f"could not parse {plan_name} records {resolved_records}: {error}"
        ) from error
    if not isinstance(records_data, list):
        raise HybridRootfsError(
            f"{plan_name} records must be a JSON array: {resolved_records}"
        )

    post_head_sha, post_bytes_hashed = _sha256_prefix(dsc_path)
    return {
        "applied": True,
        "target": subcache_stage_relpath,
        "recordCount": len(records_data),
        "prePatchHeadSHA256": pre_head_sha,
        "postPatchHeadSHA256": post_head_sha,
        "headerBytesHashed": post_bytes_hashed,
        "prePatchSize": pre_size,
        "postPatchSize": post_size,
        "recordsPath": str(resolved_records),
    }


def apply_dsc_a12_va_mask_patch(
    stage_root: Path | str,
    *,
    liter8_bin: Path | str | None = None,
    records_out: Path | str | None = None,
) -> dict[str, Any]:
    """Patch staged ``dyld_shared_cache_arm64e.01`` for A12 VA-mask via Swift CLI."""
    return _apply_dsc_subcache_patch(
        stage_root,
        plan_name="dsc-a12-va-mask",
        subcache_name=DSC_SUBCACHE_01_NAME,
        subcache_stage_relpath=DSC_SUBCACHE_01_STAGE_RELPATH,
        default_records_name=DSC_VA_MASK_RECORDS_NAME,
        liter8_bin=liter8_bin,
        records_out=records_out,
    )


def apply_dsc_a12_baseband_boot_strategy_patch(
    stage_root: Path | str,
    *,
    liter8_bin: Path | str | None = None,
    records_out: Path | str | None = None,
) -> dict[str, Any]:
    """Patch staged ``dyld_shared_cache_arm64e.19`` for A12 baseband boot strategy via Swift CLI."""
    return _apply_dsc_subcache_patch(
        stage_root,
        plan_name="dsc-a12-baseband-boot-strategy",
        subcache_name=DSC_SUBCACHE_19_NAME,
        subcache_stage_relpath=DSC_SUBCACHE_19_STAGE_RELPATH,
        default_records_name=DSC_BASEBAND_BOOT_STRATEGY_RECORDS_NAME,
        liter8_bin=liter8_bin,
        records_out=records_out,
    )


def apply_dsc_a12_telephony_capabilities_patch(
    stage_root: Path | str,
    *,
    liter8_bin: Path | str | None = None,
    records_out: Path | str | None = None,
) -> dict[str, Any]:
    """Patch staged ``dyld_shared_cache_arm64e.19`` for A12 CarrierSpace/WirelessModem capabilities."""
    return _apply_dsc_subcache_patch(
        stage_root,
        plan_name="dsc-a12-telephony-capabilities",
        subcache_name=DSC_SUBCACHE_19_NAME,
        subcache_stage_relpath=DSC_SUBCACHE_19_STAGE_RELPATH,
        default_records_name=DSC_TELEPHONY_CAPABILITIES_RECORDS_NAME,
        liter8_bin=liter8_bin,
        records_out=records_out,
    )


def apply_dsc_a12_camera_caps_data_patch(
    stage_root: Path | str,
    *,
    liter8_bin: Path | str | None = None,
    records_out: Path | str | None = None,
) -> dict[str, Any]:
    """Patch staged ``dyld_shared_cache_arm64e.25.dylddata`` for authentic A12 camera capability tables."""
    return _apply_dsc_subcache_patch(
        stage_root,
        plan_name="dsc-a12-camera-caps-data",
        subcache_name=DSC_SUBCACHE_25_DATA_NAME,
        subcache_stage_relpath=DSC_SUBCACHE_25_DATA_STAGE_RELPATH,
        default_records_name=DSC_CAMERA_CAPS_DATA_RECORDS_NAME,
        liter8_bin=liter8_bin,
        records_out=records_out,
    )


def apply_dsc_a12_camera_caps_avf_patch(
    stage_root: Path | str,
    *,
    liter8_bin: Path | str | None = None,
    records_out: Path | str | None = None,
) -> dict[str, Any]:
    """Patch staged ``dyld_shared_cache_arm64e.11`` (AVFCapture) to use relocated A12 camera capability table."""
    return _apply_dsc_subcache_patch(
        stage_root,
        plan_name="dsc-a12-camera-caps-avf",
        subcache_name=DSC_SUBCACHE_11_NAME,
        subcache_stage_relpath=DSC_SUBCACHE_11_STAGE_RELPATH,
        default_records_name=DSC_CAMERA_CAPS_AVF_RECORDS_NAME,
        liter8_bin=liter8_bin,
        records_out=records_out,
    )


def apply_dsc_a12_camera_caps_cm_patch(
    stage_root: Path | str,
    *,
    liter8_bin: Path | str | None = None,
    records_out: Path | str | None = None,
) -> dict[str, Any]:
    """Patch staged ``dyld_shared_cache_arm64e.13`` (CMCapture) to use relocated A12 camera capability table."""
    return _apply_dsc_subcache_patch(
        stage_root,
        plan_name="dsc-a12-camera-caps-cm",
        subcache_name=DSC_SUBCACHE_13_NAME,
        subcache_stage_relpath=DSC_SUBCACHE_13_STAGE_RELPATH,
        default_records_name=DSC_CAMERA_CAPS_CM_RECORDS_NAME,
        liter8_bin=liter8_bin,
        records_out=records_out,
    )


def apply_dsc_a12_camera_cva_cm_patch(
    stage_root: Path | str,
    *,
    liter8_bin: Path | str | None = None,
    records_out: Path | str | None = None,
) -> dict[str, Any]:
    """Restore the A12 ``D33x`` CVAVideoPipelineDevice enums in staged ``.13`` (CMCapture).

    The resolver reads the ``"N104"`` ``__CFConstantString`` from the sibling
    ``.25.dylddata``, so that subcache must already be staged. It only ever
    rewrites the 4-byte model prefix and one ``mov w8`` immediate, both inside
    ``CMCapture`` in ``.13``; an A13 ``N104`` userland (``iPhone12,1``) keeps its
    own model name and never satisfies the ``D33x`` block anchor, so this fails
    closed there instead of altering it.
    """
    return _apply_dsc_subcache_patch(
        stage_root,
        plan_name="dsc-a12-camera-cva-cm",
        subcache_name=DSC_SUBCACHE_13_NAME,
        subcache_stage_relpath=DSC_SUBCACHE_13_STAGE_RELPATH,
        default_records_name=DSC_CAMERA_CVA_CM_RECORDS_NAME,
        liter8_bin=liter8_bin,
        records_out=records_out,
    )


def apply_dsc_unencrypted_splashboard_protclass_patch(
    stage_root: Path | str,
    *,
    liter8_bin: Path | str | None = None,
    records_out: Path | str | None = None,
) -> dict[str, Any]:
    """Patch staged ``dyld_shared_cache_arm64e.69`` (SplashBoard) to use Class C on unencrypted Data."""
    return _apply_dsc_subcache_patch(
        stage_root,
        plan_name="dsc-unencrypted-splashboard-protclass",
        subcache_name=DSC_SUBCACHE_69_NAME,
        subcache_stage_relpath=DSC_SUBCACHE_69_STAGE_RELPATH,
        default_records_name=DSC_SPLASHBOARD_PROTCLASS_RECORDS_NAME,
        liter8_bin=liter8_bin,
        records_out=records_out,
    )


def _build_cryptex_manifest(
    *,
    resolved_staging: Path,
    manifest_path: Path,
    resolved_os_root: Path,
    os_stats: Mapping[str, Any],
    dsc_info: Mapping[str, Any],
    patch_meta: Mapping[str, Any],
    baseband_patch_meta: Mapping[str, Any] | None,
    app_section: Mapping[str, Any] | None,
    extra_dsc_patches: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Assemble deterministic ``hybrid-cryptex-manifest.json`` payload."""
    total_files = os_stats["fileCount"] + (app_section["fileCount"] if app_section else 0)
    total_bytes = os_stats["totalBytes"] + (app_section["totalBytes"] if app_section else 0)
    payload: dict[str, Any] = {
        "schema": CRYPTEX_SCHEMA,
        "omit_cryptex1_canary": True,
        "stagingDir": str(resolved_staging),
        "manifestPath": str(manifest_path),
        "layout": {
            "osTarget": "Cryptexes/OS",
            "appTarget": "Cryptexes/App" if app_section is not None else None,
            "systemSymlinkTargets": {
                "/System/Cryptexes/OS": "../../private/preboot/Cryptexes/OS",
                "/System/Cryptexes/App": "../../private/preboot/Cryptexes/App",
            },
        },
        "dsc": dict(dsc_info),
        "dscA12VAMaskPatch": dict(patch_meta),
        "cryptexOS": {
            "sourceRoot": str(resolved_os_root),
            "targetSubpath": "Cryptexes/OS",
            **os_stats,
        },
        "cryptexApp": dict(app_section) if app_section is not None else None,
        "totalFileCount": total_files,
        "totalBytes": total_bytes,
    }
    if baseband_patch_meta is not None:
        payload["dscA12BasebandBootStrategyPatch"] = dict(baseband_patch_meta)
    if extra_dsc_patches:
        for key, meta in extra_dsc_patches.items():
            payload[key] = dict(meta)
    return payload


def plan_cryptex_preboot_staging(
    cryptex_os_root: Path,
    cryptex_app_root: Path | None,
    staging_dir: Path,
    *,
    liter8_bin: Path | str | None = None,
    check_only: bool = False,
) -> dict[str, Any]:
    """Validate and stage (or dry-run plan) unpacked Cryptex1 Preboot trees.

    Omits the ``cryptex1`` canary so iOS 27 ``dyld`` skips ``graftdmg`` when
    booting above the ``22H390`` A12 kernel. When ``dyld_shared_cache_arm64e.01``
    or ``.19`` carries the ``b"dyld_v1  arm64e"`` header, invokes Swift
    ``dsc-a12-va-mask`` / ``dsc-a12-baseband-boot-strategy`` on the staged copy
    and computes manifest digests after patching.
    """
    os_root = Path(cryptex_os_root)
    resolved_os_root = _require_directory_root(os_root, "Cryptex OS root")
    os_stats = _validate_tree(os_root, resolved_os_root, label="Cryptex OS root")
    dsc_info = _inspect_cryptex_dsc(os_root, resolved_os_root)

    src_dsc01 = _resolve_contained_regular_file(
        os_root,
        resolved_os_root,
        DSC_SUBCACHE_01_RELPATH,
        label="Cryptex OS root",
        required=False,
    )
    needs_va_mask_patch = False
    pre_dsc01_head_sha: str | None = None
    pre_dsc01_bytes_hashed = 0
    if src_dsc01 is not None:
        magic = _read_magic_prefix(src_dsc01)
        pre_dsc01_head_sha, pre_dsc01_bytes_hashed = _sha256_prefix(src_dsc01)
        needs_va_mask_patch = magic.startswith(DSC_ARM64E_MAGIC)

    src_dsc19 = _resolve_contained_regular_file(
        os_root,
        resolved_os_root,
        DSC_SUBCACHE_19_RELPATH,
        label="Cryptex OS root",
        required=False,
    )
    needs_baseband_patch = False
    pre_dsc19_head_sha: str | None = None
    pre_dsc19_bytes_hashed = 0
    if src_dsc19 is not None:
        magic19 = _read_magic_prefix(src_dsc19)
        pre_dsc19_head_sha, pre_dsc19_bytes_hashed = _sha256_prefix(src_dsc19)
        needs_baseband_patch = magic19.startswith(DSC_ARM64E_MAGIC)

    app_section: dict[str, Any] | None = None
    app_root: Path | None = None
    if cryptex_app_root is not None:
        app_root = Path(cryptex_app_root)
        resolved_app_root = _require_directory_root(app_root, "Cryptex App root")
        app_stats = _validate_tree(app_root, resolved_app_root, label="Cryptex App root")
        app_section = {
            "sourceRoot": str(resolved_app_root),
            "targetSubpath": "Cryptexes/App",
            **app_stats,
        }

    staging = Path(staging_dir)
    _ensure_staging_paths_safe(staging)
    resolved_staging = staging.resolve()
    manifest_path = resolved_staging / CRYPTEX_MANIFEST_NAME
    final_records_path = resolved_staging / DSC_VA_MASK_RECORDS_NAME
    final_baseband_records_path = resolved_staging / DSC_BASEBAND_BOOT_STRATEGY_RECORDS_NAME

    if check_only:
        if src_dsc01 is None:
            patch_meta: dict[str, Any] = {
                "applied": False,
                "reason": "absent",
                "target": DSC_SUBCACHE_01_STAGE_RELPATH,
                "recordCount": 0,
                "prePatchHeadSHA256": None,
                "postPatchHeadSHA256": None,
                "recordsPath": None,
            }
        else:
            patch_meta = {
                "applied": False,
                "reason": "check_only_pending" if needs_va_mask_patch else "non_dsc_magic",
                "target": DSC_SUBCACHE_01_STAGE_RELPATH,
                "recordCount": 0,
                "prePatchHeadSHA256": pre_dsc01_head_sha,
                "postPatchHeadSHA256": None,
                "headerBytesHashed": pre_dsc01_bytes_hashed,
                "recordsPath": None,
            }
        if src_dsc19 is None:
            baseband_patch_meta: dict[str, Any] = {
                "applied": False,
                "reason": "absent",
                "target": DSC_SUBCACHE_19_STAGE_RELPATH,
                "recordCount": 0,
                "prePatchHeadSHA256": None,
                "postPatchHeadSHA256": None,
                "recordsPath": None,
            }
        else:
            baseband_patch_meta = {
                "applied": False,
                "reason": "check_only_pending" if needs_baseband_patch else "non_dsc_magic",
                "target": DSC_SUBCACHE_19_STAGE_RELPATH,
                "recordCount": 0,
                "prePatchHeadSHA256": pre_dsc19_head_sha,
                "postPatchHeadSHA256": None,
                "headerBytesHashed": pre_dsc19_bytes_hashed,
                "recordsPath": None,
            }
        manifest = _build_cryptex_manifest(
            resolved_staging=resolved_staging,
            manifest_path=manifest_path,
            resolved_os_root=resolved_os_root,
            os_stats=os_stats,
            dsc_info=dsc_info,
            patch_meta=patch_meta,
            baseband_patch_meta=baseband_patch_meta,
            app_section=app_section,
        )
        return {**manifest, "checkOnly": True}

    # Preflight Swift patcher availability before creating or mutating staging.
    if needs_va_mask_patch or needs_baseband_patch:
        _resolve_liter8_executable(liter8_bin)

    token = uuid.uuid4().hex
    if staging.exists():
        temp_stage_root = staging / f".cryptex-stage-{token}"
    else:
        staging.parent.mkdir(parents=True, exist_ok=True)
        temp_stage_root = staging.parent / f".{staging.name}.cryptex-stage-{token}"

    try:
        (temp_stage_root / "Cryptexes").mkdir(parents=True, exist_ok=False)
        temp_os = temp_stage_root / "Cryptexes" / "OS"
        _copy_validated_tree(os_root, temp_os)

        temp_records = temp_stage_root / DSC_VA_MASK_RECORDS_NAME
        patch_meta = apply_dsc_a12_va_mask_patch(
            temp_stage_root,
            liter8_bin=liter8_bin,
            records_out=temp_records,
        )
        if patch_meta["applied"]:
            patch_meta = {**patch_meta, "recordsPath": str(final_records_path)}

        temp_baseband_records = temp_stage_root / DSC_BASEBAND_BOOT_STRATEGY_RECORDS_NAME
        baseband_patch_meta = apply_dsc_a12_baseband_boot_strategy_patch(
            temp_stage_root,
            liter8_bin=liter8_bin,
            records_out=temp_baseband_records,
        )
        if baseband_patch_meta["applied"]:
            baseband_patch_meta = {**baseband_patch_meta, "recordsPath": str(final_baseband_records_path)}

        extra_dsc_patches: dict[str, dict[str, Any]] = {}
        extra_record_moves: list[tuple[Path, Path, bool]] = []
        dyld_dir = temp_os / DYLD_CACHE_DIR_RELPATH
        has_linkedit = dyld_dir.is_dir() and any(
            p.is_file() and not p.is_symlink() and p.name.endswith(".dyldlinkedit")
            for p in dyld_dir.iterdir()
        )
        if has_linkedit:
            temp_tel_records = temp_stage_root / DSC_TELEPHONY_CAPABILITIES_RECORDS_NAME
            final_tel_records = resolved_staging / DSC_TELEPHONY_CAPABILITIES_RECORDS_NAME
            tel_meta = apply_dsc_a12_telephony_capabilities_patch(
                temp_stage_root,
                liter8_bin=liter8_bin,
                records_out=temp_tel_records,
            )
            if tel_meta["applied"]:
                tel_meta = {**tel_meta, "recordsPath": str(final_tel_records)}
            extra_dsc_patches["dscA12TelephonyCapabilitiesPatch"] = tel_meta
            extra_record_moves.append((temp_tel_records, final_tel_records, bool(tel_meta["applied"])))

        staged_dsc25 = temp_os / DSC_SUBCACHE_25_DATA_RELPATH
        if staged_dsc25.is_file() and not staged_dsc25.is_symlink():
            for key, fn, rec_name in (
                ("dscA12CameraCapsDataPatch", apply_dsc_a12_camera_caps_data_patch, DSC_CAMERA_CAPS_DATA_RECORDS_NAME),
                ("dscA12CameraCapsAVFPatch", apply_dsc_a12_camera_caps_avf_patch, DSC_CAMERA_CAPS_AVF_RECORDS_NAME),
                ("dscA12CameraCapsCMPatch", apply_dsc_a12_camera_caps_cm_patch, DSC_CAMERA_CAPS_CM_RECORDS_NAME),
                # Needs the CFString from the sibling .25.dylddata, so it runs in
                # the same staged_dsc25 block. A12 hybrid only: the anchor is the
                # D33x block, absent on A13 N104 userlands, where it fails closed.
                ("dscA12CameraCVACMPatch", apply_dsc_a12_camera_cva_cm_patch, DSC_CAMERA_CVA_CM_RECORDS_NAME),
            ):
                temp_rec = temp_stage_root / rec_name
                final_rec = resolved_staging / rec_name
                meta = fn(temp_stage_root, liter8_bin=liter8_bin, records_out=temp_rec)
                if meta["applied"]:
                    meta = {**meta, "recordsPath": str(final_rec)}
                extra_dsc_patches[key] = meta
                extra_record_moves.append((temp_rec, final_rec, bool(meta["applied"])))

        staged_dsc69 = temp_os / DSC_SUBCACHE_69_RELPATH
        if staged_dsc69.is_file() and not staged_dsc69.is_symlink():
            temp_sb_records = temp_stage_root / DSC_SPLASHBOARD_PROTCLASS_RECORDS_NAME
            final_sb_records = resolved_staging / DSC_SPLASHBOARD_PROTCLASS_RECORDS_NAME
            sb_meta = apply_dsc_unencrypted_splashboard_protclass_patch(
                temp_stage_root,
                liter8_bin=liter8_bin,
                records_out=temp_sb_records,
            )
            if sb_meta["applied"]:
                sb_meta = {**sb_meta, "recordsPath": str(final_sb_records)}
            extra_dsc_patches["dscUnencryptedSplashBoardProtClassPatch"] = sb_meta
            extra_record_moves.append((temp_sb_records, final_sb_records, bool(sb_meta["applied"])))

        # Normalize patched Round 3-7 DSC subcache modes to 0755 to match stock .01-.18.
        for sc_rel in (
            DSC_SUBCACHE_11_RELPATH,
            DSC_SUBCACHE_13_RELPATH,
            DSC_SUBCACHE_19_RELPATH,
            DSC_SUBCACHE_25_DATA_RELPATH,
            DSC_SUBCACHE_69_RELPATH,
        ):
            staged_sc = temp_os / sc_rel
            if staged_sc.is_file() and not staged_sc.is_symlink():
                os.chmod(staged_sc, 0o755)

        resolved_temp_os = temp_os.resolve(strict=True)
        os_stats = _validate_tree(temp_os, resolved_temp_os, label="Cryptex OS root")
        dsc_info = _inspect_cryptex_dsc(temp_os, resolved_temp_os)

        manifest = _build_cryptex_manifest(
            resolved_staging=resolved_staging,
            manifest_path=manifest_path,
            resolved_os_root=resolved_os_root,
            os_stats=os_stats,
            dsc_info=dsc_info,
            patch_meta=patch_meta,
            baseband_patch_meta=baseband_patch_meta,
            app_section=app_section,
            extra_dsc_patches=extra_dsc_patches or None,
        )

        staging.mkdir(parents=True, exist_ok=True)
        cryptex_parent = staging / "Cryptexes"
        cryptex_parent.mkdir(exist_ok=True)
        _replace_directory_atomically(temp_os, cryptex_parent / "OS", token=token)

        app_target = cryptex_parent / "App"
        if app_root is not None:
            _stage_directory_atomically(app_root, app_target)
        elif app_target.exists():
            if not app_target.is_dir():
                raise HybridRootfsError(f"unexpected non-directory at {app_target}")
            shutil.rmtree(app_target)

        # Explicitly ensure no cryptex1 canary exists in the staged Preboot tree.
        for canary in (staging / "cryptex1", cryptex_parent / "cryptex1"):
            if canary.is_symlink():
                raise HybridRootfsError(f"unexpected canary symlink at {canary}")
            if canary.is_dir():
                shutil.rmtree(canary)
            else:
                canary.unlink(missing_ok=True)

        if patch_meta["applied"]:
            os.replace(temp_records, final_records_path)
        elif final_records_path.exists():
            if final_records_path.is_dir():
                raise HybridRootfsError(
                    f"patch records path is unexpectedly a directory: {final_records_path}"
                )
            final_records_path.unlink(missing_ok=True)

        if baseband_patch_meta["applied"]:
            os.replace(temp_baseband_records, final_baseband_records_path)
        elif final_baseband_records_path.exists():
            if final_baseband_records_path.is_dir():
                raise HybridRootfsError(
                    f"patch records path is unexpectedly a directory: {final_baseband_records_path}"
                )
            final_baseband_records_path.unlink(missing_ok=True)

        for temp_rec, final_rec, applied in extra_record_moves:
            if applied:
                os.replace(temp_rec, final_rec)
            elif final_rec.exists():
                if final_rec.is_dir():
                    raise HybridRootfsError(
                        f"patch records path is unexpectedly a directory: {final_rec}"
                    )
                final_rec.unlink(missing_ok=True)

        _write_json_atomically(manifest_path, manifest)
    finally:
        if temp_stage_root.exists():
            shutil.rmtree(temp_stage_root, ignore_errors=True)

    return {**manifest, "checkOnly": False}


def _collect_validated_files(
    dir_path: Path,
    root: Path,
    resolved_root: Path,
    *,
    label: str,
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Validate subtree containment and compute SHA-256 for every regular file."""
    _validate_tree(dir_path, resolved_root, label=label)
    files: list[dict[str, Any]] = []
    symlinks: list[dict[str, str]] = []

    for current, dirnames, filenames in os.walk(dir_path, followlinks=False):
        dirnames.sort()
        filenames.sort()
        base = Path(current)
        for name in dirnames:
            entry = base / name
            if entry.is_symlink():
                symlinks.append({
                    "relativePath": entry.relative_to(root).as_posix(),
                    "target": os.readlink(entry),
                })
        for name in filenames:
            entry = base / name
            rel = entry.relative_to(root).as_posix()
            if entry.is_symlink():
                symlinks.append({
                    "relativePath": rel,
                    "target": os.readlink(entry),
                })
                continue
            files.append({
                "relativePath": rel,
                "sha256": _sha256_file_checked(entry),
                "size": entry.lstat().st_size,
            })

    files.sort(key=lambda item: item["relativePath"])
    symlinks.sort(key=lambda item: item["relativePath"])
    return files, symlinks


def _scan_agx_bundles(
    boot_rootfs: Path,
    resolved_boot: Path,
    userland_rootfs: Path,
    resolved_userland: Path,
) -> tuple[list[dict[str, Any]], list[str], list[dict[str, Any]]]:
    """Find A12 AGXMetalG11*/AGXMetalA12* bundles present in boot and missing in userland."""
    boot_ext = _resolve_contained_optional_dir(
        boot_rootfs, resolved_boot, EXTENSIONS_DIR_RELPATH, label="boot rootfs"
    )
    userland_ext = _resolve_contained_optional_dir(
        userland_rootfs, resolved_userland, EXTENSIONS_DIR_RELPATH, label="userland rootfs"
    )

    if boot_ext is None:
        return [], [], []

    matched_entries: list[Path] = []
    for entry in sorted(boot_ext.iterdir(), key=lambda p: p.name):
        if any(fnmatch.fnmatch(entry.name, pattern) for pattern in AGX_BUNDLE_PATTERNS):
            matched_entries.append(entry)

    missing_bundles: list[dict[str, Any]] = []
    present_in_both: list[str] = []
    donor_files: list[dict[str, Any]] = []

    for boot_bundle in matched_entries:
        if boot_bundle.is_symlink():
            _check_symlink_containment(
                boot_bundle, boot_rootfs, resolved_boot, label="boot rootfs"
            )
            raise HybridRootfsError(
                f"AGX bundle in boot rootfs must not be a symbolic link: {boot_bundle}"
            )
        if not boot_bundle.is_dir():
            raise HybridRootfsError(
                f"AGX bundle in boot rootfs must be a directory: {boot_bundle}"
            )

        bundle_name = boot_bundle.name
        userland_bundle = userland_ext / bundle_name if userland_ext is not None else None
        if userland_bundle is not None and (userland_bundle.exists() or userland_bundle.is_symlink()):
            if userland_bundle.is_symlink():
                _check_symlink_containment(
                    userland_bundle, userland_rootfs, resolved_userland, label="userland rootfs"
                )
                raise HybridRootfsError(
                    f"AGX bundle in userland rootfs must not be a symbolic link: {userland_bundle}"
                )
            _validate_tree(userland_bundle, resolved_userland, label="userland rootfs")
            present_in_both.append(bundle_name)
            continue

        files, symlinks = _collect_validated_files(
            boot_bundle, boot_rootfs, resolved_boot, label="boot rootfs"
        )
        missing_bundles.append({
            "bundleName": bundle_name,
            "relativePath": boot_bundle.relative_to(boot_rootfs).as_posix(),
            "fileCount": len(files),
            "symlinkCount": len(symlinks),
            "totalBytes": sum(item["size"] for item in files),
            "files": files,
            "symlinks": symlinks,
        })
        for file_entry in files:
            donor_files.append({**file_entry, "category": "agx_metal_bundle"})

    return missing_bundles, present_in_both, donor_files


def _scan_mtl_compiler_delta(
    boot_rootfs: Path,
    resolved_boot: Path,
    userland_rootfs: Path,
    resolved_userland: Path,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Compare MTLCompiler.framework between boot and userland rootfs trees."""
    boot_mtl = _resolve_contained_optional_dir(
        boot_rootfs, resolved_boot, MTL_COMPILER_RELPATH, label="boot rootfs"
    )
    userland_mtl = _resolve_contained_optional_dir(
        userland_rootfs, resolved_userland, MTL_COMPILER_RELPATH, label="userland rootfs"
    )

    if boot_mtl is None:
        return {
            "relativePath": MTL_COMPILER_RELPATH,
            "status": "absent_in_boot",
            "hasDelta": False,
            "missingInUserland": [],
            "modifiedFromBoot": [],
            "onlyInUserland": [],
        }, []

    boot_files, boot_symlinks = _collect_validated_files(
        boot_mtl, boot_rootfs, resolved_boot, label="boot rootfs"
    )

    if userland_mtl is None:
        donor_files = [
            {**entry, "category": "mtl_compiler_framework"}
            for entry in boot_files
        ]
        return {
            "relativePath": MTL_COMPILER_RELPATH,
            "status": "missing_in_userland",
            "hasDelta": True,
            "missingInUserland": boot_files,
            "modifiedFromBoot": [],
            "onlyInUserland": [],
            "bootSymlinks": boot_symlinks,
        }, donor_files

    userland_files, _ = _collect_validated_files(
        userland_mtl, userland_rootfs, resolved_userland, label="userland rootfs"
    )
    boot_by_rel = {item["relativePath"]: item for item in boot_files}
    userland_by_rel = {item["relativePath"]: item for item in userland_files}

    missing_in_userland: list[dict[str, Any]] = []
    modified_from_boot: list[dict[str, Any]] = []
    only_in_userland: list[dict[str, Any]] = []
    donor_files: list[dict[str, Any]] = []

    for rel in sorted(boot_by_rel):
        boot_item = boot_by_rel[rel]
        user_item = userland_by_rel.get(rel)
        if user_item is None:
            missing_in_userland.append(boot_item)
            donor_files.append({**boot_item, "category": "mtl_compiler_framework"})
        elif user_item["sha256"] != boot_item["sha256"]:
            modified_from_boot.append({
                "relativePath": rel,
                "bootSHA256": boot_item["sha256"],
                "bootSize": boot_item["size"],
                "userlandSHA256": user_item["sha256"],
                "userlandSize": user_item["size"],
            })

    for rel in sorted(userland_by_rel):
        if rel not in boot_by_rel:
            only_in_userland.append(userland_by_rel[rel])

    has_delta = bool(missing_in_userland or modified_from_boot or only_in_userland)
    return {
        "relativePath": MTL_COMPILER_RELPATH,
        "status": "delta" if has_delta else "identical",
        "hasDelta": has_delta,
        "missingInUserland": missing_in_userland,
        "modifiedFromBoot": modified_from_boot,
        "onlyInUserland": only_in_userland,
    }, donor_files



def _metallib_fat_slices(path: Path, *, label: str) -> list[dict[str, Any]]:
    """Parse a fat metallib container header into validated slice descriptors."""
    size = path.lstat().st_size
    if size < 8:
        raise HybridRootfsError(f"{label} is too small to be a fat metallib: {path}")
    with path.open("rb") as handle:
        header = handle.read(8)
        magic, nfat = struct.unpack(">II", header)
        if magic not in (METALLIB_FAT_MAGIC, METALLIB_FAT_MAGIC_64):
            raise HybridRootfsError(
                f"{label} is not a fat metallib container (magic=0x{magic:08x}): {path}"
            )
        if nfat == 0 or nfat > 64:
            raise HybridRootfsError(f"{label} has invalid slice count {nfat}: {path}")
        entry_size = 32 if magic == METALLIB_FAT_MAGIC_64 else 20
        raw_entries = handle.read(nfat * entry_size)
    if len(raw_entries) != nfat * entry_size:
        raise HybridRootfsError(f"{label} has a truncated fat header: {path}")
    slices: list[dict[str, Any]] = []
    for index in range(nfat):
        chunk = raw_entries[index * entry_size:(index + 1) * entry_size]
        if magic == METALLIB_FAT_MAGIC_64:
            cputype, cpusubtype, offset, slice_size, align, _reserved = struct.unpack(
                ">IIQQII", chunk
            )
        else:
            cputype, cpusubtype, offset, slice_size, align = struct.unpack(">IIIII", chunk)
        if slice_size == 0 or offset + slice_size > size:
            raise HybridRootfsError(
                f"{label} slice {index} is out of bounds: "
                f"offset=0x{offset:x} size=0x{slice_size:x} file=0x{size:x}"
            )
        slices.append({
            "cputype": cputype,
            "cpusubtype": cpusubtype & 0x00FFFFFF,
            "offset": offset,
            "size": slice_size,
            "align": align,
        })
    return slices


def _boot_has_a12_agx_bundle(boot_rootfs: Path, resolved_boot: Path) -> bool:
    boot_ext = _resolve_contained_optional_dir(
        boot_rootfs, resolved_boot, EXTENSIONS_DIR_RELPATH, label="boot rootfs"
    )
    if boot_ext is None:
        return False
    return any(
        any(fnmatch.fnmatch(entry.name, pattern) for pattern in AGX_BUNDLE_PATTERNS)
        for entry in boot_ext.iterdir()
    )


def _scan_quartzcore_metallib_delta(
    boot_rootfs: Path,
    resolved_boot: Path,
    userland_rootfs: Path,
    resolved_userland: Path,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Transplant the A12/g11p 22H390 QuartzCore metallib over a newer-GPU userland copy."""
    boot_metallib = _resolve_contained_regular_file(
        boot_rootfs,
        resolved_boot,
        QUARTZCORE_METALLIB_RELPATH,
        label="boot rootfs",
        required=False,
    )
    section: dict[str, Any] = {
        "relativePath": QUARTZCORE_FRAMEWORK_RELPATH,
        "metallibRelativePath": QUARTZCORE_METALLIB_RELPATH,
        "targetGpuSubtype": f"0x{A12_G11P_GPU_SUBTYPE:x}",
        "bootGpuSubtypes": [],
        "bootHasAIRSlice": False,
        "userlandGpuSubtypes": [],
        "userlandSHA256": None,
        "userlandSize": None,
        "bootSHA256": None,
        "bootSize": None,
    }
    if boot_metallib is None:
        boot_fw = _resolve_contained_optional_dir(
            boot_rootfs, resolved_boot, QUARTZCORE_FRAMEWORK_RELPATH, label="boot rootfs"
        )
        if boot_fw is not None and _boot_has_a12_agx_bundle(boot_rootfs, resolved_boot):
            raise HybridRootfsError(
                "A12 boot rootfs QuartzCore.framework is missing default.metallib: "
                f"{boot_rootfs / QUARTZCORE_FRAMEWORK_RELPATH}"
            )
        return {**section, "status": "absent_in_boot", "hasDelta": False, "stagedMetallib": False, "pipelinelibStagedCount": 0}, []

    boot_slices = _metallib_fat_slices(boot_metallib, label="boot QuartzCore default.metallib")
    boot_gpu_subtypes = sorted({
        item["cpusubtype"] for item in boot_slices if item["cputype"] == METALLIB_CPU_TYPE_APPLEGPU
    })
    boot_has_air = any(item["cputype"] == METALLIB_CPU_TYPE_AIR for item in boot_slices)
    boot_sha = _sha256_file_checked(boot_metallib)
    boot_size = boot_metallib.lstat().st_size
    section.update({
        "bootSHA256": boot_sha,
        "bootSize": boot_size,
        "bootGpuSubtypes": [f"0x{subtype:x}" for subtype in boot_gpu_subtypes],
        "bootHasAIRSlice": boot_has_air,
    })

    if A12_G11P_GPU_SUBTYPE not in boot_gpu_subtypes:
        if _boot_has_a12_agx_bundle(boot_rootfs, resolved_boot):
            raise HybridRootfsError(
                "A12 boot rootfs QuartzCore default.metallib lacks the APPLEGPU g11p slice "
                f"(cpusubtype 0x{A12_G11P_GPU_SUBTYPE:x}); found {section['bootGpuSubtypes']}"
            )
        return {**section, "status": "non_a12_donor", "hasDelta": False, "stagedMetallib": False, "pipelinelibStagedCount": 0}, []
    if not boot_has_air:
        raise HybridRootfsError(
            "A12 boot rootfs QuartzCore default.metallib lacks the AIR fallback slice: "
            f"{boot_metallib}"
        )

    userland_metallib = _resolve_contained_regular_file(
        userland_rootfs,
        resolved_userland,
        QUARTZCORE_METALLIB_RELPATH,
        label="userland rootfs",
        required=False,
    )
    needs_metallib = True
    if userland_metallib is None:
        status = "missing_in_userland"
    else:
        userland_slices = _metallib_fat_slices(
            userland_metallib, label="userland QuartzCore default.metallib"
        )
        userland_gpu_subtypes = sorted({
            item["cpusubtype"] for item in userland_slices if item["cputype"] == METALLIB_CPU_TYPE_APPLEGPU
        })
        section.update({
            "userlandSHA256": _sha256_file_checked(userland_metallib),
            "userlandSize": userland_metallib.lstat().st_size,
            "userlandGpuSubtypes": [f"0x{subtype:x}" for subtype in userland_gpu_subtypes],
        })
        if A12_G11P_GPU_SUBTYPE in userland_gpu_subtypes:
            status = "a12_slice_present"
            needs_metallib = False
        else:
            status = "a12_slice_missing_in_userland"

    donor_files: list[dict[str, Any]] = []
    if needs_metallib:
        donor_files.append({
            "relativePath": QUARTZCORE_METALLIB_RELPATH,
            "category": "framework_metallib",
            "sha256": boot_sha,
            "size": boot_size,
        })

    boot_pipelinelib = boot_rootfs / QUARTZCORE_PIPELINELIB_RELPATH
    boot_pipelinelib_files: list[dict[str, Any]] = []
    if os.path.lexists(boot_pipelinelib):
        if boot_pipelinelib.is_symlink():
            _check_symlink_containment(
                boot_pipelinelib, boot_rootfs, resolved_boot, label="boot rootfs"
            )
            raise HybridRootfsError(
                f"QuartzCore default.pipelinelib in boot rootfs must not be a symbolic link: {boot_pipelinelib}"
            )
        if boot_pipelinelib.is_dir():
            _validate_tree(boot_pipelinelib, resolved_boot, label="boot rootfs")
            boot_pipelinelib_files, _ = _collect_validated_files(
                boot_pipelinelib, boot_rootfs, resolved_boot, label="boot rootfs"
            )
        elif stat.S_ISREG(boot_pipelinelib.lstat().st_mode):
            boot_pipelinelib_files = [{
                "relativePath": QUARTZCORE_PIPELINELIB_RELPATH,
                "sha256": _sha256_file_checked(boot_pipelinelib),
                "size": boot_pipelinelib.lstat().st_size,
            }]
        else:
            raise HybridRootfsError(
                f"QuartzCore default.pipelinelib in boot rootfs must be a regular file or directory: {boot_pipelinelib}"
            )

    pipelinelib_staged = 0
    for item in boot_pipelinelib_files:
        rel = item["relativePath"]
        user_path = userland_rootfs.joinpath(*_validate_relative_subpath(rel))
        if os.path.lexists(user_path):
            if user_path.is_symlink():
                raise HybridRootfsError(
                    f"userland rootfs {rel} must not be a symbolic link: {user_path}"
                )
            if not user_path.is_file():
                raise HybridRootfsError(
                    f"userland rootfs {rel} must be a regular file: {user_path}"
                )
            if _sha256_file_checked(user_path) == item["sha256"]:
                continue
        donor_files.append({**item, "category": "framework_metallib"})
        pipelinelib_staged += 1

    section.update({
        "status": status,
        "hasDelta": bool(donor_files),
        "stagedMetallib": needs_metallib,
        "pipelinelibStagedCount": pipelinelib_staged,
    })
    return section, donor_files


def _jetsam_token_from_name(filename: str) -> str:
    if not (filename.startswith(JETSAM_PREFIX) and filename.endswith(JETSAM_SUFFIX)):
        raise HybridRootfsError(f"unexpected JetsamProperties filename: {filename}")
    token = filename[len(JETSAM_PREFIX):-len(JETSAM_SUFFIX)]
    if not token:
        raise HybridRootfsError(f"JetsamProperties filename has empty target token: {filename}")
    return token


def _scan_jetsam_plists(
    rootfs: Path,
    resolved_root: Path,
    *,
    label: str,
) -> dict[str, dict[str, Any]]:
    """Collect validated JetsamProperties plists under System/Library/LaunchDaemons."""
    launch_daemons = _resolve_contained_optional_dir(
        rootfs, resolved_root, LAUNCH_DAEMONS_RELPATH, label=label
    )
    if launch_daemons is None:
        return {}

    discovered: dict[str, dict[str, Any]] = {}
    pattern = f"{JETSAM_PREFIX}*{JETSAM_SUFFIX}"
    for entry in sorted(launch_daemons.iterdir(), key=lambda p: p.name):
        if not fnmatch.fnmatch(entry.name, pattern):
            continue
        if entry.is_symlink():
            _check_symlink_containment(entry, rootfs, resolved_root, label=label)
            raise HybridRootfsError(
                f"JetsamProperties plist in {label} must not be a symbolic link: {entry}"
            )
        if not stat.S_ISREG(entry.lstat().st_mode):
            raise HybridRootfsError(
                f"JetsamProperties plist in {label} must be a regular file: {entry}"
            )
        rel_path = entry.relative_to(rootfs).as_posix()
        discovered[entry.name] = {
            "filename": entry.name,
            "boardToken": _jetsam_token_from_name(entry.name),
            "relativePath": rel_path,
            "sha256": _sha256_file_checked(entry),
            "size": entry.lstat().st_size,
        }
    return discovered


def _build_jetsam_section(
    boot_rootfs: Path,
    resolved_boot: Path,
    userland_rootfs: Path,
    resolved_userland: Path,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Compare JetsamProperties plists semantically without hardcoding board names."""
    boot_map = _scan_jetsam_plists(boot_rootfs, resolved_boot, label="boot rootfs")
    userland_map = _scan_jetsam_plists(userland_rootfs, resolved_userland, label="userland rootfs")

    boot_only_names = sorted(set(boot_map) - set(userland_map))
    userland_only_names = sorted(set(userland_map) - set(boot_map))
    shared_names = sorted(set(boot_map) & set(userland_map))

    boot_only = [boot_map[name] for name in boot_only_names]
    userland_only = [userland_map[name] for name in userland_only_names]
    shared = [
        {
            "filename": name,
            "boardToken": boot_map[name]["boardToken"],
            "relativePath": boot_map[name]["relativePath"],
            "bootSHA256": boot_map[name]["sha256"],
            "userlandSHA256": userland_map[name]["sha256"],
        }
        for name in shared_names
    ]

    aliases: list[dict[str, Any]] = []
    if len(boot_only) == 1 and len(userland_only) == 1:
        status = "unique_pair"
        boot_entry = boot_only[0]
        user_entry = userland_only[0]
        aliases.append({
            "bootTarget": boot_entry["relativePath"],
            "bootBoardToken": boot_entry["boardToken"],
            "bootSHA256": boot_entry["sha256"],
            "userlandDonor": user_entry["relativePath"],
            "userlandBoardToken": user_entry["boardToken"],
            "userlandSHA256": user_entry["sha256"],
        })
    elif boot_only and userland_only:
        status = "multi_board_candidates"
    elif boot_only:
        status = "boot_only"
    elif userland_only:
        status = "userland_only"
    else:
        status = "matched"

    donor_files = [
        {
            "relativePath": entry["relativePath"],
            "sha256": entry["sha256"],
            "size": entry["size"],
            "category": "jetsam_properties",
        }
        for entry in boot_only
    ]

    section = {
        "directory": LAUNCH_DAEMONS_RELPATH,
        "status": status,
        "bootOnly": boot_only,
        "userlandOnly": userland_only,
        "shared": shared,
        "aliases": aliases,
    }
    return section, donor_files


def _normalize_donor_entry(raw_entry: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and normalize a donor entry (regular file or safe relative symlink)."""
    if not isinstance(raw_entry, Mapping):
        raise HybridRootfsError(f"donor entry must be a mapping: {raw_entry!r}")
    rel = raw_entry.get("relativePath")
    if not isinstance(rel, str):
        raise HybridRootfsError(f"donor entry missing relativePath: {raw_entry!r}")
    _validate_relative_subpath(rel)
    category = raw_entry.get("category")
    if not isinstance(category, str) or not category:
        raise HybridRootfsError(f"donor entry {rel!r} missing category")

    entry_type = raw_entry.get("entryType", "file")
    normalized = dict(raw_entry)
    normalized["relativePath"] = "/".join(_validate_relative_subpath(rel))

    if entry_type == "symlink":
        target = raw_entry.get("linkTarget")
        if not isinstance(target, str) or not target or "\x00" in target or "\r" in target or "\n" in target:
            raise HybridRootfsError(f"donor symlink {rel!r} has invalid linkTarget: {target!r}")
        if os.path.isabs(target):
            raise HybridRootfsError(f"donor symlink {rel!r} must use a relative target, got {target!r}")
        parent_rel = Path(normalized["relativePath"]).parent
        resolved_norm = os.path.normpath(os.path.join(str(parent_rel), target))
        if resolved_norm == ".." or resolved_norm.startswith("../") or os.path.isabs(resolved_norm):
            raise HybridRootfsError(
                f"donor symlink {rel!r} escapes system root via target {target!r}"
            )
        normalized["entryType"] = "symlink"
        normalized["linkTarget"] = target
        normalized["size"] = 0
        normalized["sha256"] = hashlib.sha256(target.encode("utf-8")).hexdigest()
        return normalized

    if entry_type != "file":
        raise HybridRootfsError(f"unsupported donor entryType {entry_type!r} for {rel!r}")
    sha = raw_entry.get("sha256")
    size = raw_entry.get("size")
    if not isinstance(sha, str) or len(sha) != 64:
        raise HybridRootfsError(f"donor file {rel!r} has invalid sha256: {sha!r}")
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        raise HybridRootfsError(f"donor file {rel!r} has invalid size: {size!r}")
    return normalized


def _merge_donor_entries(
    entry_groups: Sequence[Sequence[Mapping[str, Any]]],
) -> list[dict[str, Any]]:
    """Merge validated donor entries across sections, rejecting conflicting duplicates."""
    merged_by_rel: dict[str, dict[str, Any]] = {}
    for group in entry_groups:
        for raw_entry in group:
            entry = _normalize_donor_entry(raw_entry)
            rel = entry["relativePath"]
            existing = merged_by_rel.get(rel)
            if existing is not None:
                same_type = existing.get("entryType", "file") == entry.get("entryType", "file")
                same_digest = existing["sha256"] == entry["sha256"] and existing["size"] == entry["size"]
                same_link = existing.get("linkTarget") == entry.get("linkTarget")
                if not (same_type and same_digest and same_link):
                    raise HybridRootfsError(
                        f"conflicting duplicate donor overlay path {rel!r} "
                        f"({existing['category']} vs {entry['category']})"
                    )
                continue
            merged_by_rel[rel] = entry
    return sorted(
        merged_by_rel.values(),
        key=lambda item: (item["relativePath"], item["category"]),
    )


def _has_wireless_overlay_inputs(boot_root: Path) -> bool:
    try:
        import hybrid_wireless_overlay
    except ImportError:
        return False
    dext = boot_root / hybrid_wireless_overlay.BCMWLAN_DEXT_RELPATH
    bt = boot_root / hybrid_wireless_overlay.BLUETOOTH_FIRMWARE_DIR_RELPATH
    return dext.exists() or dext.is_symlink() or bt.exists() or bt.is_symlink()


def _collect_wireless_section(
    boot_root: Path,
    resolved_boot: Path,
    userland_root: Path,
    resolved_userland: Path,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    del resolved_boot, resolved_userland
    try:
        import hybrid_wireless_overlay
    except ImportError as exc:
        raise HybridRootfsError(
            f"wireless overlay requested but hybrid_wireless_overlay is unavailable: {exc}"
        ) from exc

    dext_dir = userland_root / hybrid_wireless_overlay.BCMWLAN_DEXT_RELPATH
    dext_bin: Path | None = None
    if dext_dir.exists() or dext_dir.is_symlink():
        dext_bin = userland_root / hybrid_wireless_overlay.BCMWLAN_DEXT_BINARY_RELPATH

    try:
        report = hybrid_wireless_overlay.collect_wireless_overlay_entries(
            boot_root, dext_binary=dext_bin
        )
    except hybrid_wireless_overlay.HybridWirelessOverlayError as exc:
        raise HybridRootfsError(str(exc)) from exc

    donor_files = list(report.get("donorFiles", []))
    section = {k: v for k, v in report.items() if k != "donorFiles"}
    return section, donor_files


def _derive_board_assets_board(boot_root: Path, resolved_boot: Path) -> tuple[str | None, str | None]:
    """Infer one board only from board-exclusive asset roots known to the registry."""
    try:
        import hybrid_board_assets
    except ImportError as exc:
        raise HybridRootfsError(
            f"board assets overlay requested but hybrid_board_assets is unavailable: {exc}"
        ) from exc

    board_roots = {
        name: {rel for _, rel in hybrid_board_assets.asset_roots_for_board(profile)}
        for name, profile in hybrid_board_assets.SUPPORTED_BOARDS.items()
    }
    root_owners: dict[str, set[str]] = {}
    for name, roots in board_roots.items():
        for rel in roots:
            root_owners.setdefault(rel, set()).add(name)
    matches = {
        owner
        for rel, owners in root_owners.items()
        if len(owners) == 1 and os.path.lexists(boot_root / rel)
        for owner in owners
    }

    if len(matches) == 1:
        return next(iter(matches)), None
    if matches:
        return None, f"ambiguous board-specific asset roots in {resolved_boot}: {', '.join(sorted(matches))}"
    return None, f"no unique board-specific asset roots found in {resolved_boot}; pass --board-assets <board>"


def _collect_board_assets_section(
    board: str,
    selection: str,
) -> Callable[[Path, Path, Path, Path], tuple[dict[str, Any], list[dict[str, Any]]]]:
    def _collector(
        boot_root: Path,
        resolved_boot: Path,
        userland_root: Path,
        resolved_userland: Path,
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        del resolved_boot, resolved_userland
        try:
            import hybrid_board_assets
        except ImportError as exc:
            raise HybridRootfsError(
                f"board assets overlay requested but hybrid_board_assets is unavailable: {exc}"
            ) from exc

        try:
            plan = hybrid_board_assets.plan_board_assets(boot_root, userland_root, board)
        except hybrid_board_assets.BoardAssetError as exc:
            raise HybridRootfsError(str(exc)) from exc

        donor_files: list[dict[str, Any]] = []
        for entry in plan.get("files", []):  # type: ignore[union-attr]
            donor_files.append(
                {
                    "relativePath": entry["path"],
                    "category": f"board-assets-{entry['category']}",
                    "size": entry["size"],
                    "sha256": entry["sha256"],
                    "mode": entry["mode"],
                }
            )
        section = {k: v for k, v in plan.items() if k != "files"}
        section.update({"included": True, "selection": selection})
        return section, donor_files

    return _collector


def _has_video_plugin_inputs(boot_root: Path) -> bool:
    for bundle_name, _ in VIDEO_PLUGIN_BUNDLES:
        candidate = boot_root / VIDEO_PLUGINS_DIR_RELPATH / bundle_name
        if candidate.exists() or candidate.is_symlink():
            return True
    return False


def _validate_bundle_info_executable(
    bundle_dir: Path,
    root: Path,
    resolved_root: Path,
    bundle_rel: str,
    *,
    label: str,
) -> str:
    """Read and validate CFBundleExecutable from a donor video plugin bundle Info.plist."""
    info_rel = f"{bundle_rel}/Info.plist"
    info_path = _resolve_contained_regular_file(
        root, resolved_root, info_rel, label=label, required=True
    )
    assert info_path is not None
    try:
        info = plistlib.loads(info_path.read_bytes())
    except (OSError, plistlib.InvalidFileException, ExpatError, ValueError) as exc:
        raise HybridRootfsError(
            f"invalid Info.plist in {label} video plugin {bundle_rel}: {exc}"
        ) from exc
    if not isinstance(info, dict):
        raise HybridRootfsError(
            f"Info.plist in {label} video plugin {bundle_rel} must be a dictionary"
        )
    executable = info.get("CFBundleExecutable")
    if (
        not isinstance(executable, str)
        or not executable
        or "/" in executable
        or "\\" in executable
        or "\x00" in executable
        or executable in (".", "..")
    ):
        raise HybridRootfsError(
            f"invalid CFBundleExecutable {executable!r} in {label} video plugin {bundle_rel}"
        )
    exec_rel = f"{bundle_rel}/{executable}"
    _resolve_contained_regular_file(
        root, resolved_root, exec_rel, label=label, required=True
    )
    if not (bundle_dir / executable).is_file():
        raise HybridRootfsError(
            f"missing CFBundleExecutable {exec_rel} in {label}"
        )
    return exec_rel


def _collect_video_plugins_section(
    boot_root: Path,
    resolved_boot: Path,
    userland_root: Path,
    resolved_userland: Path,
    *,
    require_encoder_bundle: bool = False,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Compare and stage unmodified boot-OS Video/Plug-Ins bundles matching kernel AVE2.

    Always stages the entire bundle (Info.plist, executable, _CodeSignature) when a
    bundle is missing from or differs from userland so CFBundle/CMFactoryFunction
    metadata and binaries never mix across OS versions.
    """
    bundles_report: list[dict[str, Any]] = []
    donor_files: list[dict[str, Any]] = []
    required_files: list[str] = []

    for bundle_name, category in VIDEO_PLUGIN_BUNDLES:
        bundle_rel = f"{VIDEO_PLUGINS_DIR_RELPATH}/{bundle_name}"
        is_encoder = bundle_name == VIDEO_ENCODER_BUNDLE_NAME
        boot_bundle = _resolve_contained_optional_dir(
            boot_root, resolved_boot, bundle_rel, label="boot rootfs"
        )
        if boot_bundle is None:
            if require_encoder_bundle and is_encoder:
                raise HybridRootfsError(
                    f"video plugins overlay requested but boot rootfs is missing {bundle_rel}"
                )
            bundles_report.append({
                "bundleName": bundle_name,
                "relativePath": bundle_rel,
                "category": category,
                "status": "absent_in_boot",
                "staged": False,
                "fileCount": 0,
                "totalBytes": 0,
            })
            continue

        exec_rel = _validate_bundle_info_executable(
            boot_bundle, boot_root, resolved_boot, bundle_rel, label="boot rootfs"
        )
        info_rel = f"{bundle_rel}/Info.plist"
        boot_files, boot_symlinks = _collect_validated_files(
            boot_bundle, boot_root, resolved_boot, label="boot rootfs"
        )
        boot_by_rel = {item["relativePath"]: item for item in boot_files}

        userland_bundle = _resolve_contained_optional_dir(
            userland_root, resolved_userland, bundle_rel, label="userland rootfs"
        )
        missing_in_userland: list[str] = []
        modified_from_boot: list[str] = []
        only_in_userland: list[str] = []

        if userland_bundle is None:
            status = "missing_in_userland"
            missing_in_userland = sorted(boot_by_rel)
            should_stage = True
        else:
            userland_files, _ = _collect_validated_files(
                userland_bundle, userland_root, resolved_userland, label="userland rootfs"
            )
            userland_by_rel = {item["relativePath"]: item for item in userland_files}
            for rel in sorted(boot_by_rel):
                u_item = userland_by_rel.get(rel)
                if u_item is None:
                    missing_in_userland.append(rel)
                elif u_item["sha256"] != boot_by_rel[rel]["sha256"]:
                    modified_from_boot.append(rel)
            only_in_userland = sorted(set(userland_by_rel) - set(boot_by_rel))
            should_stage = bool(missing_in_userland or modified_from_boot)
            status = "delta" if should_stage else "identical"

        if should_stage:
            for item in boot_files:
                donor_files.append({**item, "category": category})
            required_files.extend([info_rel, exec_rel])

        bundles_report.append({
            "bundleName": bundle_name,
            "relativePath": bundle_rel,
            "category": category,
            "status": status,
            "staged": should_stage,
            "executable": exec_rel,
            "fileCount": len(boot_files) if should_stage else 0,
            "totalBytes": sum(item["size"] for item in boot_files) if should_stage else 0,
            "missingInUserlandCount": len(missing_in_userland),
            "modifiedFromBootCount": len(modified_from_boot),
            "onlyInUserland": only_in_userland,
            "bootSymlinks": boot_symlinks,
        })

    section = {
        "schemaVersion": 1,
        "bundles": bundles_report,
        "requiredFiles": sorted(required_files),
        "stagedBundleCount": sum(1 for item in bundles_report if item["staged"]),
        "fileCount": len(donor_files),
        "totalBytes": sum(item["size"] for item in donor_files),
    }
    return section, donor_files


def _make_video_plugins_collector(
    *, require_encoder_bundle: bool
) -> Callable[[Path, Path, Path, Path], tuple[dict[str, Any], list[dict[str, Any]]]]:
    def _collector(
        boot_root: Path,
        resolved_boot: Path,
        userland_root: Path,
        resolved_userland: Path,
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        return _collect_video_plugins_section(
            boot_root,
            resolved_boot,
            userland_root,
            resolved_userland,
            require_encoder_bundle=require_encoder_bundle,
        )

    return _collector


def build_donor_overlay_manifest(
    boot_rootfs: Path,
    userland_rootfs: Path,
    output_path: Path | None = None,
    *,
    extra_collectors: Mapping[
        str,
        Callable[
            [Path, Path, Path, Path],
            tuple[Mapping[str, Any], Sequence[Mapping[str, Any]]],
        ],
    ]
    | None = None,
    include_wireless: bool | None = None,
    include_video_plugins: bool | None = None,
    board_assets_board: str | None = None,
    check_only: bool = False,
) -> dict[str, Any]:
    """Semantically discover A12 donor graphics, Jetsam, and extensible overlay deltas."""
    boot_root = Path(boot_rootfs)
    userland_root = Path(userland_rootfs)
    resolved_boot = _require_directory_root(boot_root, "boot rootfs")
    resolved_userland = _require_directory_root(userland_root, "userland rootfs")

    agx_missing, agx_shared, agx_donor_files = _scan_agx_bundles(
        boot_root, resolved_boot, userland_root, resolved_userland
    )
    mtl_section, mtl_donor_files = _scan_mtl_compiler_delta(
        boot_root, resolved_boot, userland_root, resolved_userland
    )
    framework_metallib_section, framework_metallib_donor_files = _scan_quartzcore_metallib_delta(
        boot_root, resolved_boot, userland_root, resolved_userland
    )
    jetsam_section, jetsam_donor_files = _build_jetsam_section(
        boot_root, resolved_boot, userland_root, resolved_userland
    )

    donor_groups: list[Sequence[Mapping[str, Any]]] = [
        agx_donor_files,
        mtl_donor_files,
        framework_metallib_donor_files,
        jetsam_donor_files,
    ]
    effective_collectors: dict[
        str,
        Callable[
            [Path, Path, Path, Path],
            tuple[Mapping[str, Any], Sequence[Mapping[str, Any]]],
        ],
    ] = dict(extra_collectors or {})
    if "wirelessOverlay" not in effective_collectors and include_wireless is not False:
        if include_wireless is True or _has_wireless_overlay_inputs(boot_root):
            effective_collectors["wirelessOverlay"] = _collect_wireless_section
    if "videoPlugins" not in effective_collectors and include_video_plugins is not False:
        if include_video_plugins is True or _has_video_plugin_inputs(boot_root):
            effective_collectors["videoPlugins"] = _make_video_plugins_collector(
                require_encoder_bundle=(include_video_plugins is True)
            )
    skipped_board_assets: dict[str, Any] | None = None
    if "boardAssets" not in effective_collectors:
        if board_assets_board is not None:
            effective_collectors["boardAssets"] = _collect_board_assets_section(
                board_assets_board, "explicit"
            )
        else:
            resolved_board, reason = _derive_board_assets_board(boot_root, resolved_boot)
            if resolved_board is not None:
                effective_collectors["boardAssets"] = _collect_board_assets_section(
                    resolved_board, "auto"
                )
            else:
                skipped_board_assets = {
                    "schemaVersion": 1,
                    "included": False,
                    "selection": "skipped",
                    "board": None,
                    "reason": reason,
                    "categories": [],
                    "missingCount": 0,
                    "alreadyPresentCount": 0,
                    "totalMissingBytes": 0,
                }

    extra_sections: dict[str, dict[str, Any]] = {}
    if skipped_board_assets is not None:
        extra_sections["boardAssets"] = skipped_board_assets
    if effective_collectors:
        reserved = {
            "schema",
            "bootRootfs",
            "userlandRootfs",
            "agxBundles",
            "mtlCompiler",
            "frameworkMetallib",
            "jetsamProperties",
            "donorFileCount",
            "donorTotalBytes",
            "donorFiles",
            "machoFix",
            "outputPath",
            "checkOnly",
        }
        for section_key, collector in effective_collectors.items():
            if not isinstance(section_key, str) or not section_key or section_key in reserved:
                raise HybridRootfsError(f"invalid overlay collector section key: {section_key!r}")
            section_payload, section_files = collector(
                boot_root, resolved_boot, userland_root, resolved_userland
            )
            if not isinstance(section_payload, Mapping):
                raise HybridRootfsError(
                    f"overlay collector {section_key!r} must return a mapping section"
                )
            extra_sections[section_key] = dict(section_payload)
            donor_groups.append(section_files)

    donor_files = _merge_donor_entries(donor_groups)

    target_output: Path | None = None
    if output_path is not None:
        candidate = Path(output_path)
        if candidate.is_symlink():
            raise HybridRootfsError(f"overlay manifest output must not be a symbolic link: {candidate}")
        if candidate.exists() and candidate.is_dir():
            target_output = candidate / OVERLAY_MANIFEST_NAME
        else:
            target_output = candidate
        if target_output.is_symlink():
            raise HybridRootfsError(
                f"overlay manifest destination must not be a symbolic link: {target_output}"
            )

    manifest: dict[str, Any] = {
        "schema": OVERLAY_SCHEMA,
        "bootRootfs": str(resolved_boot),
        "userlandRootfs": str(resolved_userland),
        "agxBundles": {
            "patterns": list(AGX_BUNDLE_PATTERNS),
            "missingInUserland": agx_missing,
            "presentInBoth": agx_shared,
        },
        "mtlCompiler": mtl_section,
        "frameworkMetallib": framework_metallib_section,
        "jetsamProperties": jetsam_section,
        **extra_sections,
        "donorFileCount": len(donor_files),
        "donorTotalBytes": sum(item["size"] for item in donor_files),
        "donorFiles": donor_files,
    }

    if target_output is not None and not check_only:
        _write_json_atomically(target_output, manifest)

    return {
        **manifest,
        "outputPath": str(target_output.resolve()) if target_output is not None else None,
        "checkOnly": check_only,
    }


def _root_owned_tar_filter(tarinfo: tarfile.TarInfo) -> tarfile.TarInfo:
    """Force root:wheel (uid=0, gid=0) ownership while preserving mode and linkname."""
    tarinfo.uid = 0
    tarinfo.gid = 0
    tarinfo.uname = "root"
    tarinfo.gname = "wheel"
    tarinfo.pax_headers = {}
    return tarinfo


def _collect_tar_entries(
    src_root: Path,
    resolved_src: Path,
    files: Sequence[str] | None,
) -> list[tuple[Path, str]]:
    """Validate and collect deterministic ``(host_path, archive_relpath)`` pairs."""
    entries_by_rel: dict[str, Path] = {}

    if files is None:
        _validate_tree(src_root, resolved_src, label="tar source directory")
        for dirpath, dirnames, filenames in os.walk(src_root, followlinks=False):
            dirnames.sort()
            filenames.sort()
            base = Path(dirpath)
            for name in [*dirnames, *filenames]:
                entry = base / name
                rel = entry.relative_to(src_root).as_posix()
                entries_by_rel[rel] = entry
        return sorted(((path, rel) for rel, path in entries_by_rel.items()), key=lambda item: item[1])

    for raw_rel in files:
        if not isinstance(raw_rel, str):
            raise HybridRootfsError(f"tar file list entry must be a string: {raw_rel!r}")
        parts = _validate_relative_subpath(raw_rel)
        current = src_root
        for index, part in enumerate(parts):
            current = current / part
            is_last = index == len(parts) - 1
            rel = current.relative_to(src_root).as_posix()
            if not is_last:
                if current.is_symlink():
                    _check_symlink_containment(
                        current, src_root, resolved_src, label="tar source directory"
                    )
                    raise HybridRootfsError(
                        f"tar source intermediate component must not be a symbolic link: {current}"
                    )
                if not current.exists():
                    raise HybridRootfsError(f"tar source is missing directory {rel}: {current}")
                if not current.is_dir():
                    raise HybridRootfsError(f"tar source expected directory at {current}")
                try:
                    if not current.resolve(strict=True).is_relative_to(resolved_src):
                        raise HybridRootfsError(f"tar source path escapes root: {current}")
                except (OSError, RuntimeError) as error:
                    raise HybridRootfsError(
                        f"could not resolve tar source directory {current}: {error}"
                    ) from error
                entries_by_rel.setdefault(rel, current)
                continue

            if current.is_symlink():
                _check_symlink_containment(
                    current, src_root, resolved_src, label="tar source directory"
                )
                entries_by_rel[rel] = current
            elif not current.exists():
                raise HybridRootfsError(f"tar source is missing {rel}: {current}")
            else:
                mode = current.lstat().st_mode
                if stat.S_ISDIR(mode):
                    _validate_tree(current, resolved_src, label="tar source directory")
                    entries_by_rel[rel] = current
                    for dirpath, dirnames, filenames in os.walk(current, followlinks=False):
                        dirnames.sort()
                        filenames.sort()
                        sub_base = Path(dirpath)
                        for sub_name in [*dirnames, *filenames]:
                            sub_entry = sub_base / sub_name
                            sub_rel = sub_entry.relative_to(src_root).as_posix()
                            entries_by_rel[sub_rel] = sub_entry
                elif stat.S_ISREG(mode):
                    try:
                        if not current.resolve(strict=True).is_relative_to(resolved_src):
                            raise HybridRootfsError(f"tar source file escapes root: {current}")
                    except (OSError, RuntimeError) as error:
                        raise HybridRootfsError(
                            f"could not resolve tar source file {current}: {error}"
                        ) from error
                    entries_by_rel[rel] = current
                else:
                    raise HybridRootfsError(
                        f"unsupported special file in tar source: {current}"
                    )

    return sorted(((path, rel) for rel, path in entries_by_rel.items()), key=lambda item: item[1])


def _load_manifest_relative_paths(manifest_path: Path) -> list[str]:
    """Load relative paths from an overlay/file-list JSON manifest."""
    if manifest_path.is_symlink():
        raise HybridRootfsError(f"manifest path must not be a symbolic link: {manifest_path}")
    if not manifest_path.is_file():
        raise HybridRootfsError(f"manifest file does not exist: {manifest_path}")
    try:
        loaded = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise HybridRootfsError(f"could not read manifest JSON {manifest_path}: {error}") from error

    raw_items: Any
    if isinstance(loaded, list):
        raw_items = loaded
    elif isinstance(loaded, dict):
        if isinstance(loaded.get("donorFiles"), list):
            raw_items = loaded["donorFiles"]
        elif isinstance(loaded.get("files"), list):
            raw_items = loaded["files"]
        else:
            raise HybridRootfsError(
                f"manifest JSON must contain 'donorFiles' or 'files' array: {manifest_path}"
            )
    else:
        raise HybridRootfsError(f"manifest JSON must be a list or object: {manifest_path}")

    paths: list[str] = []
    for item in raw_items:
        if isinstance(item, str):
            rel = item
        elif isinstance(item, Mapping) and isinstance(item.get("relativePath"), str):
            rel = item["relativePath"]
        else:
            raise HybridRootfsError(
                f"manifest entry must be a relative path string or object with relativePath: {item!r}"
            )
        _validate_relative_subpath(rel)
        paths.append(rel)
    return paths


def _write_tar_entries(tf: tarfile.TarFile, entries: Sequence[tuple[Path, str]]) -> None:
    """Add validated entries to ``tf`` with forced ``root:wheel`` ownership."""
    for host_path, arcname in entries:
        tf.add(
            host_path,
            arcname=arcname,
            recursive=False,
            filter=_root_owned_tar_filter,
        )


def stream_root_owned_tar(
    source_dir: Path | str,
    output_stream: Any = None,
    *,
    files: Sequence[str] | None = None,
    gzip_compress: bool = False,
) -> dict[str, Any]:
    """Stream a ``root:wheel`` (uid=0, gid=0) GNU tar archive to a binary stream."""
    src_root = Path(source_dir)
    resolved_src = _require_directory_root(src_root, "tar source directory")
    entries = _collect_tar_entries(src_root, resolved_src, files)
    stream = sys.stdout.buffer if output_stream is None else output_stream
    mode = "w|gz" if gzip_compress else "w|"

    with tarfile.open(fileobj=stream, mode=mode, format=tarfile.GNU_FORMAT, dereference=False) as tf:
        _write_tar_entries(tf, entries)

    return {
        "output": "-",
        "memberCount": len(entries),
        "gzip": gzip_compress,
        "streamed": True,
    }


def create_root_owned_tar(
    source_dir: Path | str,
    output_tar_path: Path | str | None,
    *,
    files: Sequence[str] | None = None,
    gzip_compress: bool = False,
) -> dict[str, Any]:
    """Create (or stream to ``'-'``) a tar archive with ``uid=0, gid=0, root:wheel`` on every entry.

    Preserves exact file modes and symlink targets while avoiding macOS
    ``hdiutil attach -owners off`` UID 501 (``mobile:staff``) ownership leaks.
    """
    if output_tar_path is None or str(output_tar_path) == "-":
        return stream_root_owned_tar(
            source_dir,
            files=files,
            gzip_compress=gzip_compress,
        )

    src_root = Path(source_dir)
    resolved_src = _require_directory_root(src_root, "tar source directory")
    entries = _collect_tar_entries(src_root, resolved_src, files)

    out_path = Path(output_tar_path)
    if out_path.is_symlink():
        raise HybridRootfsError(f"tar output path must not be a symbolic link: {out_path}")
    if out_path.exists() and out_path.is_dir():
        raise HybridRootfsError(f"tar output path must be a file, not a directory: {out_path}")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    resolved_parent = out_path.parent.resolve(strict=True)
    resolved_out = resolved_parent / out_path.name
    mode = "w:gz" if gzip_compress else "w:"

    temporary: Path | None = None
    try:
        descriptor, temp_name = tempfile.mkstemp(
            prefix=f".{out_path.name}.tmp-",
            dir=resolved_parent,
        )
        os.close(descriptor)
        temporary = Path(temp_name)
        with tarfile.open(
            temporary,
            mode=mode,
            format=tarfile.GNU_FORMAT,
            dereference=False,
        ) as tf:
            _write_tar_entries(tf, entries)
        os.replace(temporary, resolved_out)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)

    return {
        "output": str(resolved_out),
        "memberCount": len(entries),
        "gzip": gzip_compress,
        "streamed": False,
        "size": resolved_out.stat().st_size,
    }


def _stage_donor_entry(
    entry: Mapping[str, Any],
    resolved_boot: Path,
    temp_donor_dir: Path,
) -> None:
    """Stage a validated regular file or relative symlink from ``resolved_boot`` into ``temp_donor_dir``."""
    rel = entry["relativePath"]
    rel_parts = _validate_relative_subpath(rel)
    resolved_stage = temp_donor_dir.resolve(strict=True)
    cur = temp_donor_dir
    for parent_part in rel_parts[:-1]:
        cur = cur / parent_part
        if cur.is_symlink():
            raise HybridRootfsError(f"staged donor parent path must not be a symlink: {cur}")
        if cur.exists() and not cur.is_dir():
            raise HybridRootfsError(f"staged donor parent path is not a directory: {cur}")
        cur.mkdir(exist_ok=True)
    dst = cur / rel_parts[-1]
    if dst.exists() or dst.is_symlink():
        raise HybridRootfsError(f"duplicate staged donor target path: {rel}")
    if not dst.parent.resolve(strict=True).is_relative_to(resolved_stage):
        raise HybridRootfsError(f"staged donor parent escapes staging directory: {rel}")
    entry_type = entry.get("entryType", "file")

    if entry_type == "symlink":
        target = entry["linkTarget"]
        src = resolved_boot.joinpath(*rel_parts)
        if src.is_symlink():
            actual_target = os.readlink(src)
            if actual_target != target:
                raise HybridRootfsError(
                    f"donor symlink target mismatch for {rel}: expected {target!r}, got {actual_target!r}"
                )
        os.symlink(target, dst)
        if os.readlink(dst) != target:
            raise HybridRootfsError(f"staged donor symlink target mismatch for {rel}")
        return

    src_override = entry.get("sourcePath")
    src = Path(src_override) if isinstance(src_override, str) and src_override else resolved_boot.joinpath(*rel_parts)
    if src.is_symlink() or not src.is_file():
        raise HybridRootfsError(f"donor source file is missing or symlinked for {rel}: {src}")
    shutil.copy2(src, dst, follow_symlinks=False)
    actual_sha = sha256_file(dst)
    if actual_sha != entry["sha256"]:
        raise HybridRootfsError(
            f"donor file SHA-256 mismatch after staging {rel}: "
            f"expected {entry['sha256']}, got {actual_sha}"
        )


def _refresh_staged_donor_entries(
    temp_donor_dir: Path,
    overlay: dict[str, Any],
) -> None:
    """Recompute SHA-256 and byte sizes in ``overlay`` after post-stage donor transforms."""
    resolved_stage = temp_donor_dir.resolve(strict=True)
    refreshed: list[dict[str, Any]] = []
    for raw_entry in overlay["donorFiles"]:
        entry = dict(raw_entry)
        entry.pop("sourcePath", None)
        rel = entry["relativePath"]
        rel_parts = _validate_relative_subpath(rel)
        staged = temp_donor_dir.joinpath(*rel_parts)
        entry_type = entry.get("entryType", "file")

        if entry_type == "symlink":
            if not staged.is_symlink():
                raise HybridRootfsError(f"staged donor symlink missing after transforms: {rel}")
            actual_target = os.readlink(staged)
            if actual_target != entry["linkTarget"]:
                raise HybridRootfsError(
                    f"staged donor symlink target changed unexpectedly for {rel}: "
                    f"{actual_target!r} != {entry['linkTarget']!r}"
                )
            refreshed.append(entry)
            continue

        if staged.is_symlink() or not staged.is_file():
            raise HybridRootfsError(f"staged donor file missing or symlinked after transforms: {rel}")
        resolved_staged = staged.resolve(strict=True)
        if not resolved_staged.is_relative_to(resolved_stage):
            raise HybridRootfsError(f"staged donor file escapes staging directory: {rel}")
        actual_sha = _sha256_file_checked(staged)
        actual_size = staged.lstat().st_size
        if actual_sha != entry["sha256"] or actual_size != entry["size"]:
            entry.setdefault("bootSHA256", entry["sha256"])
            entry.setdefault("bootSize", entry["size"])
            entry["sha256"] = actual_sha
            entry["size"] = actual_size
        refreshed.append(entry)

    overlay["donorFiles"] = refreshed
    overlay["donorFileCount"] = len(refreshed)
    overlay["donorTotalBytes"] = sum(item["size"] for item in refreshed)


def _apply_board_asset_capture_completions(
    temp_donor_dir: Path,
    overlay: dict[str, Any],
    resolved_boot: Path,
    resolved_userland: Path,
) -> list[dict[str, Any]]:
    board_meta = overlay.get("boardAssets")
    if not isinstance(board_meta, Mapping) or not board_meta.get("included"):
        return []
    try:
        import hybrid_board_assets
    except ImportError as exc:
        raise HybridRootfsError(
            f"board asset capture completions requested but hybrid_board_assets is unavailable: {exc}"
        ) from exc
    try:
        return hybrid_board_assets.complete_staged_board_assets(
            temp_donor_dir, overlay, resolved_boot, resolved_userland
        )
    except hybrid_board_assets.BoardAssetError as exc:
        raise HybridRootfsError(str(exc)) from exc


def _import_hybrid_macho_fix() -> Any:
    try:
        import hybrid_macho_fix
    except ImportError as exc:
        raise HybridRootfsError(
            f"hybrid_macho_fix module is unavailable: {exc}"
        ) from exc
    return hybrid_macho_fix


def _import_hybrid_virtualaudio_fix() -> Any:
    try:
        import hybrid_virtualaudio_fix
    except ImportError as exc:
        raise HybridRootfsError(
            f"hybrid_virtualaudio_fix module is unavailable: {exc}"
        ) from exc
    return hybrid_virtualaudio_fix


def _resolve_userland_virtualaudio(
    userland_root: Path,
    resolved_userland: Path,
    *,
    required: bool,
) -> Path | None:
    return _resolve_contained_regular_file(
        userland_root,
        resolved_userland,
        VIRTUALAUDIO_RELPATH,
        label="userland rootfs",
        required=required,
    )


def _stage_patched_virtualaudio(
    userland_root: Path,
    resolved_userland: Path,
    temp_donor_dir: Path | None,
    overlay: dict[str, Any],
    *,
    required: bool,
    check_only: bool,
) -> dict[str, Any] | None:
    src = _resolve_userland_virtualaudio(userland_root, resolved_userland, required=required)
    if src is None:
        return None

    vaf = _import_hybrid_virtualaudio_fix()
    try:
        if check_only:
            report = vaf.patch_virtualaudio(
                src,
                src,
                check_only=True,
                resign=False,
                allow_not_applicable=not required,
            )
            return {
                "tool": "hybrid_virtualaudio_fix",
                "relativePath": VIRTUALAUDIO_RELPATH,
                **dict(report),
            }

        assert temp_donor_dir is not None
        for item in overlay["donorFiles"]:
            if item.get("relativePath") == VIRTUALAUDIO_RELPATH:
                if item.get("entryType", "file") == "symlink":
                    raise HybridRootfsError(
                        f"cannot overwrite symlink donor entry with patched VirtualAudio: {VIRTUALAUDIO_RELPATH}"
                    )
                break

        dest = _ensure_safe_staged_target(temp_donor_dir, VIRTUALAUDIO_RELPATH)
        report = vaf.patch_virtualaudio(
            src,
            dest,
            check_only=False,
            resign=True,
            allow_not_applicable=not required,
        )
    except vaf.VirtualAudioFixError as exc:
        raise HybridRootfsError(f"VirtualAudio semantic patch failed ({VIRTUALAUDIO_RELPATH}): {exc}") from exc

    status = report.get("status")
    if status == "not_applicable":
        return {
            "tool": "hybrid_virtualaudio_fix",
            "relativePath": VIRTUALAUDIO_RELPATH,
            **dict(report),
        }

    os.chmod(dest, 0o755)
    sha = _sha256_file_checked(dest)
    size = dest.lstat().st_size

    existing = next(
        (item for item in overlay["donorFiles"] if item.get("relativePath") == VIRTUALAUDIO_RELPATH),
        None,
    )
    if existing is None:
        overlay["donorFiles"].append(
            {
                "relativePath": VIRTUALAUDIO_RELPATH,
                "category": "virtualaudio_fix",
                "entryType": "file",
                "source": "userlandPatched",
                "sha256": sha,
                "size": size,
            }
        )
        overlay["donorFiles"].sort(key=lambda item: item["relativePath"])
    else:
        existing["sha256"] = sha
        existing["size"] = size
        existing["source"] = "userlandPatched"

    return {
        "tool": "hybrid_virtualaudio_fix",
        "relativePath": VIRTUALAUDIO_RELPATH,
        **dict(report),
        "fileSize": size,
        "sha256": sha,
    }


def _resolve_boot_dsc_dir(boot_cryptex_os: Path | str) -> tuple[Path, Path]:
    boot_cryptex_root = Path(boot_cryptex_os)
    resolved_cryptex = _require_directory_root(boot_cryptex_root, "boot Cryptex OS root")
    dsc_dir = _resolve_contained_optional_dir(
        boot_cryptex_root,
        resolved_cryptex,
        DYLD_CACHE_DIR_RELPATH,
        label="boot Cryptex OS root",
    )
    if dsc_dir is None:
        raise HybridRootfsError(
            f"boot Cryptex OS root is missing {DYLD_CACHE_DIR_RELPATH}: {boot_cryptex_root}"
        )
    resolved_dsc = dsc_dir.resolve(strict=True)
    _resolve_contained_regular_file(
        dsc_dir,
        resolved_dsc,
        DSC_PRIMARY_NAME,
        label="boot Cryptex DSC",
        required=True,
    )
    return resolved_cryptex, resolved_dsc


def _ensure_safe_staged_target(temp_donor_dir: Path, rel_path: str) -> Path:
    rel_parts = _validate_relative_subpath(rel_path)
    cur = temp_donor_dir
    for part in rel_parts[:-1]:
        cur = cur / part
        if cur.is_symlink():
            raise HybridRootfsError(
                f"donor staging ancestor directory must not be a symbolic link: {cur}"
            )
        if cur.exists():
            if not cur.is_dir():
                raise HybridRootfsError(
                    f"donor staging ancestor path is not a directory: {cur}"
                )
        else:
            cur.mkdir(mode=0o755)
    dest = cur / rel_parts[-1]
    if dest.is_symlink():
        raise HybridRootfsError(f"staged donor target must not be a symbolic link: {rel_path}")
    if dest.exists() and not dest.is_file():
        raise HybridRootfsError(f"staged donor target is not a regular file: {rel_path}")
    return dest


def _is_thin_macho64(path: Path) -> bool:
    if path.is_symlink() or not path.is_file():
        return False
    with path.open("rb") as handle:
        head = handle.read(4)
    return len(head) == 4 and int.from_bytes(head, "little") == 0xFEEDFACF


def _has_incomplete_agx_a12_bundle(overlay: Mapping[str, Any]) -> bool:
    has_bundle_member = False
    has_binary = False
    bundle_prefix = f"{EXTENSIONS_DIR_RELPATH}/{AGX_A12_BUNDLE_NAME}/"
    for item in overlay.get("donorFiles", ()):
        rel = item.get("relativePath")
        if not isinstance(rel, str):
            continue
        if rel == AGX_A12_IMAGE_RELPATH and item.get("entryType", "file") != "symlink":
            has_binary = True
        elif rel.startswith(bundle_prefix):
            has_bundle_member = True
    return has_bundle_member and not has_binary


def _stage_reconstructed_agx_from_dsc(
    hmf: Any,
    boot_dsc_dir: Path,
    temp_donor_dir: Path,
    overlay: dict[str, Any],
) -> dict[str, Any]:
    dest = _ensure_safe_staged_target(temp_donor_dir, AGX_A12_IMAGE_RELPATH)
    for item in overlay["donorFiles"]:
        if item.get("relativePath") == AGX_A12_IMAGE_RELPATH:
            if item.get("entryType", "file") == "symlink":
                raise HybridRootfsError(
                    f"cannot overwrite symlink donor entry with DSC reconstruction: {AGX_A12_IMAGE_RELPATH}"
                )
            break

    try:
        report = hmf.reconstruct_dsc_macho(
            boot_dsc_dir,
            f"/{AGX_A12_IMAGE_RELPATH}",
            dest,
        )
    except hmf.HybridMachOError as exc:
        raise HybridRootfsError(
            f"failed to reconstruct {AGX_A12_IMAGE_RELPATH} from boot Cryptex DSC: {exc}"
        ) from exc

    os.chmod(dest, 0o755)
    sha = _sha256_file_checked(dest)
    size = dest.lstat().st_size

    existing = next(
        (item for item in overlay["donorFiles"] if item.get("relativePath") == AGX_A12_IMAGE_RELPATH),
        None,
    )
    if existing is None:
        overlay["donorFiles"].append(
            {
                "relativePath": AGX_A12_IMAGE_RELPATH,
                "category": "agx_metal_bundle",
                "entryType": "file",
                "source": "bootCryptexDSC",
                "sha256": sha,
                "size": size,
            }
        )
        overlay["donorFiles"].sort(key=lambda item: item["relativePath"])

    return {
        "relativePath": AGX_A12_IMAGE_RELPATH,
        "sourceImage": report.get("source_image"),
        "fileSize": size,
        "sha256": sha,
        "stats": dict(report.get("stats", {})),
    }


def _apply_default_macho_fixes(
    temp_donor_dir: Path,
    overlay: dict[str, Any],
    *,
    resolved_boot_cryptex: Path | None,
    boot_dsc_dir: Path | None,
) -> dict[str, Any] | None:
    if boot_dsc_dir is None and _has_incomplete_agx_a12_bundle(overlay):
        raise HybridRootfsError(
            f"{AGX_A12_BUNDLE_NAME} is staged without {AGX_A12_IMAGE_RELPATH}; "
            "pass --boot-cryptex-os <boot Cryptex1,SystemOS> to reconstruct it from dyld_shared_cache "
            "(or --no-macho-fix to bypass)"
        )

    hmf = _import_hybrid_macho_fix()
    reconstructed: list[dict[str, Any]] = []
    reconstructed_rels: set[str] = set()
    if boot_dsc_dir is not None:
        reconstructed.append(
            _stage_reconstructed_agx_from_dsc(hmf, boot_dsc_dir, temp_donor_dir, overlay)
        )
        reconstructed_rels.add(AGX_A12_IMAGE_RELPATH)

    repaired: list[dict[str, Any]] = []
    for item in overlay["donorFiles"]:
        if item.get("entryType", "file") == "symlink":
            continue
        rel = item["relativePath"]
        if rel in reconstructed_rels:
            continue
        rel_parts = _validate_relative_subpath(rel)
        staged = temp_donor_dir.joinpath(*rel_parts)
        if not _is_thin_macho64(staged):
            continue
        audit_rep = hmf.audit_macho(staged)
        if not audit_rep.get("ok"):
            try:
                fixed_rep = hmf.fix_macho_segment_layout(staged, staged)
            except hmf.HybridMachOError as exc:
                raise HybridRootfsError(
                    f"failed to repair staged donor Mach-O {rel}: {exc}"
                ) from exc
            os.chmod(staged, 0o755)
            repaired.append(
                {
                    "relativePath": rel,
                    "fileSize": fixed_rep.get("file_size"),
                    "sha256": fixed_rep.get("sha256"),
                    "priorIssues": list(audit_rep.get("issues", [])),
                }
            )

    try:
        audit_results = hmf.audit_tree(temp_donor_dir)
    except hmf.HybridMachOError as exc:
        raise HybridRootfsError(f"staged donor Mach-O audit failed: {exc}") from exc

    resolved_stage = temp_donor_dir.resolve(strict=True)
    audited_entries: list[dict[str, Any]] = []
    for rep in audit_results:
        rel_audited = Path(rep["path"]).resolve(strict=True).relative_to(resolved_stage).as_posix()
        if not rep.get("ok"):
            raise HybridRootfsError(
                f"staged donor Mach-O failed dyld4 audit ({rel_audited}): {rep.get('issues')}"
            )
        audited_entries.append(
            {
                "relativePath": rel_audited,
                "fileSize": rep["file_size"],
                "sha256": rep["sha256"],
                "ok": True,
            }
        )

    if boot_dsc_dir is None and not reconstructed and not repaired and not audited_entries:
        return None

    return {
        "tool": "hybrid_macho_fix",
        "bootCryptexOS": str(resolved_boot_cryptex) if resolved_boot_cryptex is not None else None,
        "bootDscDir": str(boot_dsc_dir) if boot_dsc_dir is not None else None,
        "reconstructedFromDsc": reconstructed,
        "repairedStandalone": repaired,
        "auditedMachOCount": len(audited_entries),
        "auditedMachOs": audited_entries,
        "checkOnly": False,
    }


def _check_default_macho_fixes(
    resolved_boot: Path,
    overlay: Mapping[str, Any],
    *,
    resolved_boot_cryptex: Path | None,
    boot_dsc_dir: Path | None,
) -> dict[str, Any] | None:
    if boot_dsc_dir is None and _has_incomplete_agx_a12_bundle(overlay):
        raise HybridRootfsError(
            f"{AGX_A12_BUNDLE_NAME} requires {AGX_A12_IMAGE_RELPATH}; "
            "pass --boot-cryptex-os <boot Cryptex1,SystemOS> to reconstruct it from dyld_shared_cache "
            "(or --no-macho-fix to bypass)"
        )

    hmf = _import_hybrid_macho_fix()
    reconstruct_targets: list[str] = []
    if boot_dsc_dir is not None:
        try:
            with hmf.DyldSharedCache(boot_dsc_dir) as dsc:
                resolved_img = dsc.find_image_path(f"/{AGX_A12_IMAGE_RELPATH}")
            reconstruct_targets.append(resolved_img)
        except hmf.HybridMachOError as exc:
            raise HybridRootfsError(
                f"boot Cryptex DSC check failed for /{AGX_A12_IMAGE_RELPATH}: {exc}"
            ) from exc

    audited_entries: list[dict[str, Any]] = []
    needs_repair: list[str] = []
    for item in overlay.get("donorFiles", ()):
        if item.get("entryType", "file") == "symlink":
            continue
        rel = item["relativePath"]
        if boot_dsc_dir is not None and rel == AGX_A12_IMAGE_RELPATH:
            continue
        src = resolved_boot.joinpath(*_validate_relative_subpath(rel))
        if not _is_thin_macho64(src):
            continue
        rep = hmf.audit_macho(src)
        audited_entries.append(
            {
                "relativePath": rel,
                "fileSize": rep["file_size"],
                "sha256": rep["sha256"],
                "ok": bool(rep.get("ok")),
                "issues": list(rep.get("issues", [])),
            }
        )
        if not rep.get("ok"):
            if (rep.get("flags", 0) & hmf.MH_DYLIB_IN_CACHE) != 0 or not rep.get("has_chained_fixups"):
                raise HybridRootfsError(
                    f"boot donor Mach-O requires DSC reconstruction ({rel}): {rep.get('issues')}"
                )
            needs_repair.append(rel)

    if boot_dsc_dir is None and not audited_entries:
        return None

    return {
        "tool": "hybrid_macho_fix",
        "bootCryptexOS": str(resolved_boot_cryptex) if resolved_boot_cryptex is not None else None,
        "bootDscDir": str(boot_dsc_dir) if boot_dsc_dir is not None else None,
        "reconstructFromDscTargets": reconstruct_targets,
        "standaloneNeedsRepair": needs_repair,
        "auditedMachOCount": len(audited_entries),
        "auditedMachOs": audited_entries,
        "checkOnly": True,
    }


def prepare_hybrid_bundle(
    boot_rootfs: Path,
    userland_rootfs: Path,
    cryptex_os: Path,
    staging_dir: Path,
    guards: Mapping[str, Any],
    *,
    boot_cryptex_os: Path | None = None,
    cryptex_app: Path | None = None,
    patch_setup_path: Path | None = None,
    liter8_bin: Path | str | None = None,
    extra_collectors: Mapping[
        str,
        Callable[
            [Path, Path, Path, Path],
            tuple[Mapping[str, Any], Sequence[Mapping[str, Any]]],
        ],
    ]
    | None = None,
    macho_fixer: Callable[[Path, list[dict[str, Any]], bool], Mapping[str, Any] | None] | None = None,
    apply_macho_fixes: bool = True,
    include_wireless: bool | None = None,
    include_video_plugins: bool | None = None,
    include_virtualaudio_fix: bool | None = None,
    board_assets_board: str | None = None,
    check_only: bool = False,
) -> dict[str, Any]:
    """Validate userland guards, stage Cryptex1 Preboot, and materialize donor overlay bundle."""
    if not isinstance(staging_dir, Path):
        staging_dir = Path(staging_dir)
    if staging_dir.is_symlink():
        raise HybridRootfsError(f"bundle staging directory must not be a symlink: {staging_dir}")

    resolved_boot_cryptex: Path | None = None
    boot_dsc_dir: Path | None = None
    if boot_cryptex_os is not None:
        resolved_boot_cryptex, boot_dsc_dir = _resolve_boot_dsc_dir(boot_cryptex_os)

    validation = validate_hybrid_userland_rootfs(
        userland_rootfs, guards, patch_setup_path=patch_setup_path
    )
    preboot_dir = staging_dir / "preboot-stage"
    cryptex = plan_cryptex_preboot_staging(
        cryptex_os,
        cryptex_app,
        preboot_dir,
        liter8_bin=liter8_bin,
        check_only=check_only,
    )
    overlay_manifest_path = staging_dir / OVERLAY_MANIFEST_NAME
    # Build in memory first so post-stage Mach-O transforms update digests BEFORE
    # writing hybrid-overlay-manifest.json atomically.
    overlay = build_donor_overlay_manifest(
        boot_rootfs,
        userland_rootfs,
        None,
        extra_collectors=extra_collectors,
        include_wireless=include_wireless,
        include_video_plugins=include_video_plugins,
        board_assets_board=board_assets_board,
        check_only=True,
    )
    overlay.pop("outputPath", None)
    overlay.pop("checkOnly", None)

    resolved_boot = _require_directory_root(boot_rootfs, "boot rootfs")
    resolved_userland = _require_directory_root(userland_rootfs, "userland rootfs")
    donor_stage_dir = staging_dir / "donor-overlay"
    if donor_stage_dir.is_symlink():
        raise HybridRootfsError(f"donor overlay staging dir must not be a symlink: {donor_stage_dir}")
    if donor_stage_dir.exists() and not donor_stage_dir.is_dir():
        raise HybridRootfsError(f"donor overlay staging path must be a directory: {donor_stage_dir}")

    staged_donor_count = 0
    macho_fix_report: dict[str, Any] | None = None
    virtualaudio_fix_report: dict[str, Any] | None = None
    if not check_only:
        staging_dir.mkdir(parents=True, exist_ok=True)
        token = uuid.uuid4().hex
        temp_donor_dir = staging_dir / f".donor-overlay.staging-{token}"
        try:
            temp_donor_dir.mkdir(parents=False, exist_ok=False)
            for entry in overlay["donorFiles"]:
                _stage_donor_entry(entry, resolved_boot, temp_donor_dir)
                staged_donor_count += 1

            _apply_board_asset_capture_completions(
                temp_donor_dir, overlay, resolved_boot, resolved_userland
            )

            if include_virtualaudio_fix is not False:
                va_report = _stage_patched_virtualaudio(
                    Path(userland_rootfs),
                    resolved_userland,
                    temp_donor_dir,
                    overlay,
                    required=(include_virtualaudio_fix is True),
                    check_only=False,
                )
                if va_report is not None:
                    virtualaudio_fix_report = va_report
                    overlay["virtualAudioFix"] = va_report

            if apply_macho_fixes:
                if macho_fixer is not None:
                    if boot_dsc_dir is not None:
                        _stage_reconstructed_agx_from_dsc(
                            _import_hybrid_macho_fix(),
                            boot_dsc_dir,
                            temp_donor_dir,
                            overlay,
                        )
                    raw_report = macho_fixer(temp_donor_dir, overlay["donorFiles"], False)
                    if raw_report is not None:
                        if not isinstance(raw_report, Mapping):
                            raise HybridRootfsError("donor macho fixer must return a mapping or None")
                        macho_fix_report = dict(raw_report)
                        overlay["machoFix"] = macho_fix_report
                else:
                    default_report = _apply_default_macho_fixes(
                        temp_donor_dir,
                        overlay,
                        resolved_boot_cryptex=resolved_boot_cryptex,
                        boot_dsc_dir=boot_dsc_dir,
                    )
                    if default_report is not None:
                        macho_fix_report = default_report
                        overlay["machoFix"] = macho_fix_report

            _refresh_staged_donor_entries(temp_donor_dir, overlay)
            if isinstance(overlay.get("boardAssets"), dict):
                overlay["boardAssets"]["totalMissingBytes"] = sum(
                    int(item["size"])
                    for item in overlay["donorFiles"]
                    if str(item.get("category", "")).startswith("board-assets-")
                )
            _replace_directory_atomically(temp_donor_dir, donor_stage_dir, token=token)
        finally:
            if temp_donor_dir.exists():
                shutil.rmtree(temp_donor_dir, ignore_errors=True)
        _write_json_atomically(overlay_manifest_path, overlay)
    else:
        if include_virtualaudio_fix is not False:
            va_report = _stage_patched_virtualaudio(
                Path(userland_rootfs),
                resolved_userland,
                None,
                overlay,
                required=(include_virtualaudio_fix is True),
                check_only=True,
            )
            if va_report is not None:
                virtualaudio_fix_report = va_report
                overlay["virtualAudioFix"] = va_report
        if apply_macho_fixes:
            if macho_fixer is not None:
                raw_report = macho_fixer(resolved_boot, overlay["donorFiles"], True)
                if raw_report is not None:
                    if not isinstance(raw_report, Mapping):
                        raise HybridRootfsError("donor macho fixer must return a mapping or None")
                    macho_fix_report = dict(raw_report)
                    overlay["machoFix"] = macho_fix_report
            else:
                default_report = _check_default_macho_fixes(
                    resolved_boot,
                    overlay,
                    resolved_boot_cryptex=resolved_boot_cryptex,
                    boot_dsc_dir=boot_dsc_dir,
                )
                if default_report is not None:
                    macho_fix_report = default_report
                    overlay["machoFix"] = macho_fix_report

    bundle: dict[str, Any] = {
        "schema": BUNDLE_SCHEMA,
        "omit_cryptex1_canary": True,
        "applyMachoFixes": apply_macho_fixes,
        "validation": validation,
        "cryptexManifest": str((preboot_dir / CRYPTEX_MANIFEST_NAME).resolve()),
        "overlayManifest": str(overlay_manifest_path.resolve()),
        "donorStageDir": str(donor_stage_dir.resolve()),
        "donorFileCount": overlay["donorFileCount"],
        "donorTotalBytes": overlay["donorTotalBytes"],
        "stagedDonorFiles": len(overlay["donorFiles"]) if not check_only else 0,
        "boardAssets": overlay["boardAssets"],
        "cryptexSummary": {
            "totalFiles": cryptex.get("totalFileCount", 0),
            "totalBytes": cryptex.get("totalBytes", 0),
            "omit_cryptex1_canary": cryptex.get("omit_cryptex1_canary", True),
        },
        "checkOnly": check_only,
    }
    if macho_fix_report is not None:
        bundle["machoFix"] = macho_fix_report
    if virtualaudio_fix_report is not None:
        bundle["virtualAudioFix"] = virtualaudio_fix_report
    bundle_path = staging_dir / BUNDLE_MANIFEST_NAME
    if not check_only:
        _write_json_atomically(bundle_path, bundle)
    return {
        **bundle,
        "bundleManifest": str(bundle_path.resolve()),
    }


def verify_staged_bundle(bundle_dir: Path | str) -> dict[str, Any]:
    """Independently verify a materialized hybrid bundle directory and all staged SHA-256 digests."""
    bdir = Path(bundle_dir)
    resolved_bdir = _require_directory_root(bdir, "hybrid bundle")

    bundle_path = _resolve_contained_regular_file(
        bdir, resolved_bdir, BUNDLE_MANIFEST_NAME, label="hybrid bundle", required=True
    )
    assert bundle_path is not None
    try:
        bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise HybridRootfsError(f"could not parse {bundle_path}: {error}") from error
    if not isinstance(bundle, dict) or bundle.get("schema") != BUNDLE_SCHEMA:
        raise HybridRootfsError(f"unsupported hybrid-bundle.json schema in {bundle_path}")
    if bundle.get("omit_cryptex1_canary") is not True:
        raise HybridRootfsError(f"hybrid-bundle.json must set omit_cryptex1_canary=true: {bundle_path}")
    if bundle.get("checkOnly") is True:
        raise HybridRootfsError(f"hybrid-bundle.json is a --check dry-run manifest: {bundle_path}")

    overlay_path = _resolve_contained_regular_file(
        bdir, resolved_bdir, OVERLAY_MANIFEST_NAME, label="hybrid bundle", required=True
    )
    assert overlay_path is not None
    try:
        overlay = json.loads(overlay_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise HybridRootfsError(f"could not parse {overlay_path}: {error}") from error
    if not isinstance(overlay, dict) or overlay.get("schema") != OVERLAY_SCHEMA:
        raise HybridRootfsError(f"unsupported hybrid-overlay-manifest.json schema in {overlay_path}")

    raw_files = overlay.get("donorFiles")
    if not isinstance(raw_files, list):
        raise HybridRootfsError(f"hybrid-overlay-manifest.json donorFiles must be a list: {overlay_path}")

    donor_dir = _resolve_contained_optional_dir(
        bdir, resolved_bdir, "donor-overlay", label="hybrid bundle"
    )
    if raw_files and donor_dir is None:
        raise HybridRootfsError(f"hybrid bundle declares donor files but donor-overlay is missing: {bdir}")

    verified_files = 0
    verified_symlinks = 0
    total_bytes = 0
    seen_rels: set[str] = set()
    if donor_dir is not None:
        resolved_donor = donor_dir.resolve(strict=True)
        for raw_entry in raw_files:
            entry = _normalize_donor_entry(raw_entry)
            rel = entry["relativePath"]
            if rel in seen_rels:
                raise HybridRootfsError(f"duplicate donorFiles entry {rel!r} in {overlay_path}")
            seen_rels.add(rel)
            rel_parts = _validate_relative_subpath(rel)
            staged = donor_dir.joinpath(*rel_parts)
            if entry.get("entryType", "file") == "symlink":
                if not staged.is_symlink():
                    raise HybridRootfsError(f"missing donor symlink in donor-overlay: {rel}")
                actual_target = os.readlink(staged)
                if actual_target != entry["linkTarget"]:
                    raise HybridRootfsError(
                        f"donor symlink target mismatch for {rel}: {actual_target!r} != {entry['linkTarget']!r}"
                    )
                verified_symlinks += 1
            else:
                resolved_staged = _resolve_contained_regular_file(
                    donor_dir, resolved_donor, rel, label="donor-overlay", required=True
                )
                assert resolved_staged is not None
                actual_sha = _sha256_file_checked(resolved_staged)
                actual_size = resolved_staged.lstat().st_size
                if actual_sha != entry["sha256"] or actual_size != entry["size"]:
                    raise HybridRootfsError(
                        f"donor file verification failed for {rel}: "
                        f"got size={actual_size} sha={actual_sha}, expected size={entry['size']} sha={entry['sha256']}"
                    )
                verified_files += 1
                total_bytes += actual_size

    if len(seen_rels) != bundle.get("donorFileCount"):
        raise HybridRootfsError(
            f"hybrid-bundle.json donorFileCount={bundle.get('donorFileCount')!r} != {len(seen_rels)}"
        )
    if total_bytes != bundle.get("donorTotalBytes"):
        raise HybridRootfsError(
            f"hybrid-bundle.json donorTotalBytes={bundle.get('donorTotalBytes')!r} != {total_bytes}"
        )

    board_assets_meta = overlay.get("boardAssets")
    if board_assets_meta is not None:
        if not isinstance(board_assets_meta, Mapping):
            raise HybridRootfsError(f"hybrid-overlay-manifest.json boardAssets must be an object: {overlay_path}")
        board_entries = [
            entry
            for entry in (_normalize_donor_entry(item) for item in raw_files)
            if isinstance(entry.get("category"), str) and entry["category"].startswith("board-assets-")
        ]
        expected_board_count = board_assets_meta.get("missingCount")
        expected_board_bytes = board_assets_meta.get("totalMissingBytes")
        actual_board_bytes = sum(entry["size"] for entry in board_entries)
        if expected_board_count != len(board_entries):
            raise HybridRootfsError(
                f"boardAssets missingCount={expected_board_count!r} != {len(board_entries)} staged board-assets entries"
            )
        if expected_board_bytes != actual_board_bytes:
            raise HybridRootfsError(
                f"boardAssets totalMissingBytes={expected_board_bytes!r} != {actual_board_bytes}"
            )
        if "included" in board_assets_meta and not isinstance(board_assets_meta.get("included"), bool):
            raise HybridRootfsError(f"hybrid-overlay-manifest.json boardAssets included must be boolean: {overlay_path}")
        if board_assets_meta.get("selection") not in (None, "auto", "explicit", "skipped"):
            raise HybridRootfsError(f"hybrid-overlay-manifest.json boardAssets selection is invalid: {overlay_path}")
        if board_assets_meta.get("selection") == "skipped" and board_entries:
            raise HybridRootfsError(f"hybrid-overlay-manifest.json skipped boardAssets declares staged files: {overlay_path}")
        if isinstance(allowed_cats := board_assets_meta.get("categories"), list):
            allowed_set = {f"board-assets-{cat}" for cat in allowed_cats if isinstance(cat, str)}
            unexpected = sorted({entry["category"] for entry in board_entries if entry["category"] not in allowed_set})
            if unexpected:
                raise HybridRootfsError(
                    f"boardAssets contains unexpected categories in donorFiles: {unexpected}"
                )

    if "boardAssets" in bundle and bundle.get("boardAssets") != overlay.get("boardAssets"):
        raise HybridRootfsError(
            f"hybrid-bundle.json boardAssets does not match hybrid-overlay-manifest.json: {bundle_path}"
        )

    framework_metallib_meta = overlay.get("frameworkMetallib")
    if framework_metallib_meta is not None:
        if not isinstance(framework_metallib_meta, Mapping):
            raise HybridRootfsError(
                f"hybrid-overlay-manifest.json frameworkMetallib must be an object: {overlay_path}"
            )
        metallib_entries = [
            entry
            for entry in (_normalize_donor_entry(item) for item in raw_files)
            if entry.get("category") == "framework_metallib"
        ]
        staged_metallib = next(
            (entry for entry in metallib_entries if entry["relativePath"] == QUARTZCORE_METALLIB_RELPATH),
            None,
        )
        status = framework_metallib_meta.get("status")
        if status in ("a12_slice_missing_in_userland", "missing_in_userland"):
            if staged_metallib is None:
                raise HybridRootfsError(
                    f"frameworkMetallib declares {status} but {QUARTZCORE_METALLIB_RELPATH} is missing from donorFiles"
                )
            if framework_metallib_meta.get("hasDelta") is not True:
                raise HybridRootfsError(
                    "frameworkMetallib declares a missing A12 slice without hasDelta=true"
                )
            if donor_dir is not None:
                staged_path = donor_dir.joinpath(*_validate_relative_subpath(staged_metallib["relativePath"]))
                staged_slices = _metallib_fat_slices(
                    staged_path, label="staged QuartzCore default.metallib"
                )
                staged_gpu_subtypes = {
                    item["cpusubtype"]
                    for item in staged_slices
                    if item["cputype"] == METALLIB_CPU_TYPE_APPLEGPU
                }
                if A12_G11P_GPU_SUBTYPE not in staged_gpu_subtypes:
                    raise HybridRootfsError(
                        "staged QuartzCore default.metallib lacks the required APPLEGPU g11p slice "
                        f"(cpusubtype 0x{A12_G11P_GPU_SUBTYPE:x})"
                    )
        elif staged_metallib is not None:
            raise HybridRootfsError(
                f"frameworkMetallib status {status!r} must not stage {QUARTZCORE_METALLIB_RELPATH}"
            )
        if framework_metallib_meta.get("stagedMetallib") != (staged_metallib is not None):
            raise HybridRootfsError(
                "frameworkMetallib stagedMetallib does not match donorFiles for "
                f"{QUARTZCORE_METALLIB_RELPATH}"
            )

    video_plugins_meta = overlay.get("videoPlugins")
    if video_plugins_meta is not None:
        if not isinstance(video_plugins_meta, Mapping):
            raise HybridRootfsError(
                f"hybrid-overlay-manifest.json videoPlugins must be an object: {overlay_path}"
            )
        video_cats = {cat for _, cat in VIDEO_PLUGIN_BUNDLES}
        video_entries = [
            entry
            for entry in (_normalize_donor_entry(item) for item in raw_files)
            if entry.get("category") in video_cats
        ]
        expected_video_count = video_plugins_meta.get("fileCount")
        expected_video_bytes = video_plugins_meta.get("totalBytes")
        actual_video_bytes = sum(entry["size"] for entry in video_entries)
        if expected_video_count != len(video_entries):
            raise HybridRootfsError(
                f"videoPlugins fileCount={expected_video_count!r} != {len(video_entries)} staged video plugin entries"
            )
        if expected_video_bytes != actual_video_bytes:
            raise HybridRootfsError(
                f"videoPlugins totalBytes={expected_video_bytes!r} != {actual_video_bytes}"
            )
        required_video_files = video_plugins_meta.get("requiredFiles")
        if isinstance(required_video_files, list):
            staged_video_rels = {entry["relativePath"] for entry in video_entries}
            missing_req = sorted(
                rel for rel in required_video_files if isinstance(rel, str) and rel not in staged_video_rels
            )
            if missing_req:
                raise HybridRootfsError(
                    f"videoPlugins is missing required staged files in donorFiles: {missing_req}"
                )

    va_fix_meta = overlay.get("virtualAudioFix")
    if va_fix_meta is not None:
        if not isinstance(va_fix_meta, Mapping):
            raise HybridRootfsError(
                f"hybrid-overlay-manifest.json virtualAudioFix must be an object: {overlay_path}"
            )
        if va_fix_meta.get("status") in ("patched", "already_patched"):
            va_entry = next(
                (
                    entry
                    for entry in (_normalize_donor_entry(item) for item in raw_files)
                    if entry["relativePath"] == VIRTUALAUDIO_RELPATH
                ),
                None,
            )
            if va_entry is None:
                raise HybridRootfsError(
                    f"virtualAudioFix declares patched VirtualAudio but {VIRTUALAUDIO_RELPATH} is missing from donorFiles"
                )
            expected_va_sha = va_fix_meta.get("sha256")
            if isinstance(expected_va_sha, str) and va_entry["sha256"] != expected_va_sha:
                raise HybridRootfsError(
                    f"virtualAudioFix SHA-256 mismatch for {VIRTUALAUDIO_RELPATH}: "
                    f"{va_entry['sha256']} != {expected_va_sha}"
                )

    preboot_dir = _resolve_contained_optional_dir(
        bdir, resolved_bdir, "preboot-stage", label="hybrid bundle"
    )
    cryptex_checked = False
    if preboot_dir is not None:
        resolved_preboot = preboot_dir.resolve(strict=True)
        for canary_rel in ("cryptex1", "Cryptexes/cryptex1"):
            canary = preboot_dir / canary_rel
            if canary.exists() or canary.is_symlink():
                raise HybridRootfsError(f"forbidden cryptex1 canary inside preboot-stage: {canary}")
        cryptex_manifest_path = _resolve_contained_regular_file(
            preboot_dir, resolved_preboot, CRYPTEX_MANIFEST_NAME, label="preboot-stage", required=False
        )
        if cryptex_manifest_path is not None:
            cryptex_manifest = json.loads(cryptex_manifest_path.read_text(encoding="utf-8"))
            if not isinstance(cryptex_manifest, dict) or cryptex_manifest.get("omit_cryptex1_canary") is not True:
                raise HybridRootfsError(f"invalid preboot cryptex manifest: {cryptex_manifest_path}")
            dsc_meta = cryptex_manifest.get("dsc")
            if isinstance(dsc_meta, Mapping) and isinstance(dsc_meta.get("primaryFile"), str):
                primary_rel = f"Cryptexes/OS/{dsc_meta['primaryFile']}"
                primary_file = _resolve_contained_regular_file(
                    preboot_dir, resolved_preboot, primary_rel, label="preboot-stage", required=True
                )
                assert primary_file is not None
                actual_head, _ = _sha256_prefix(primary_file)
                if actual_head != dsc_meta.get("primaryHeaderSHA256"):
                    raise HybridRootfsError(
                        f"staged primary DSC header SHA-256 mismatch in {primary_rel}"
                    )
                va_patch = cryptex_manifest.get("dscA12VAMaskPatch")
                if isinstance(va_patch, Mapping) and va_patch.get("applied") is True:
                    target_rel = va_patch.get("target")
                    if isinstance(target_rel, str):
                        dsc01 = _resolve_contained_regular_file(
                            preboot_dir, resolved_preboot, target_rel, label="preboot-stage", required=True
                        )
                        assert dsc01 is not None
                        actual_01_head, _ = _sha256_prefix(dsc01)
                        if actual_01_head != va_patch.get("postPatchHeadSHA256"):
                            raise HybridRootfsError(
                                f"staged VA-masked subcache .01 header mismatch in {target_rel}"
                            )
                bb_patch = cryptex_manifest.get("dscA12BasebandBootStrategyPatch")
                if isinstance(bb_patch, Mapping) and bb_patch.get("applied") is True:
                    target_rel = bb_patch.get("target")
                    if isinstance(target_rel, str):
                        dsc19 = _resolve_contained_regular_file(
                            preboot_dir, resolved_preboot, target_rel, label="preboot-stage", required=True
                        )
                        assert dsc19 is not None
                        actual_19_head, _ = _sha256_prefix(dsc19)
                        if actual_19_head != bb_patch.get("postPatchHeadSHA256"):
                            raise HybridRootfsError(
                                f"staged baseband-boot-strategy subcache .19 header mismatch in {target_rel}"
                            )
            cryptex_checked = True

    macho_audit_count = 0
    if donor_dir is not None and bundle.get("applyMachoFixes") is not False:
        hmf = _import_hybrid_macho_fix()
        try:
            audit_results = hmf.audit_tree(donor_dir)
        except hmf.HybridMachOError as exc:
            raise HybridRootfsError(f"bundle donor Mach-O audit failed: {exc}") from exc
        for item in audit_results:
            if not item.get("ok"):
                raise HybridRootfsError(
                    f"bundle donor Mach-O failed dyld4 audit ({item['path']}): {item.get('issues')}"
                )
        macho_audit_count = len(audit_results)
        recorded_fix = bundle.get("machoFix")
        if isinstance(recorded_fix, Mapping) and isinstance(recorded_fix.get("auditedMachOCount"), int):
            if macho_audit_count != recorded_fix["auditedMachOCount"]:
                raise HybridRootfsError(
                    f"staged Mach-O count mismatch: got {macho_audit_count}, expected {recorded_fix['auditedMachOCount']}"
                )

    return {
        "verified": True,
        "bundleDir": str(resolved_bdir),
        "donorFileCount": verified_files,
        "donorSymlinkCount": verified_symlinks,
        "donorTotalBytes": total_bytes,
        "machoAuditCount": macho_audit_count,
        "cryptexVerified": cryptex_checked,
    }


def _load_guards_for_cli(args: argparse.Namespace) -> dict[str, Any]:
    guards: dict[str, Any] = {}
    if args.guards_json is not None:
        guards_path = Path(args.guards_json)
        try:
            loaded = json.loads(guards_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise HybridRootfsError(f"could not read guards JSON {guards_path}: {error}") from error
        if not isinstance(loaded, dict):
            raise HybridRootfsError(f"guards JSON must be an object: {guards_path}")
        if "launchdSHA256" not in loaded and isinstance(loaded.get("hybridUserland"), dict):
            loaded = loaded["hybridUserland"]
        guards.update(loaded)

    if args.launchd_sha is not None:
        guards["launchdSHA256"] = args.launchd_sha
    if args.launchd_cache_sha is not None:
        guards["launchdCacheSHA256"] = args.launchd_cache_sha
    if args.launchd_cache_daemons is not None:
        guards["launchdCacheDaemonCount"] = args.launchd_cache_daemons
    if args.setup_methods is not None:
        guards["setupControllerMethodCount"] = args.setup_methods
    if args.product_version is not None:
        guards["productVersion"] = args.product_version
    if args.build is not None:
        guards["build"] = args.build
    return guards


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for host-side hybrid rootfs validation and staging."""
    parser = argparse.ArgumentParser(
        description="Hybrid rootfs validation, Cryptex1 Preboot staging, and donor overlay planner."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate_cmd = subparsers.add_parser(
        "validate-userland",
        help="Validate a mounted hybrid userland rootfs against Swift-reviewed guards.",
    )
    validate_cmd.add_argument("--rootfs", required=True, type=Path, help="Mounted userland rootfs")
    validate_cmd.add_argument("--guards-json", type=Path, help="JSON file with reviewed guard fields")
    validate_cmd.add_argument("--launchd-sha", help="Expected /sbin/launchd SHA-256")
    validate_cmd.add_argument("--launchd-cache-sha", help="Expected launchd.plist SHA-256")
    validate_cmd.add_argument(
        "--launchd-cache-daemons", type=int, help="Expected LaunchDaemons count"
    )
    validate_cmd.add_argument(
        "--setup-methods", type=int, help="Expected Setup controllerNeedsToRun count"
    )
    validate_cmd.add_argument(
        "--patch-setup", type=Path, help="Optional path to device/patch_setup.py"
    )
    validate_cmd.add_argument("--product-version", help="Optional expected ProductVersion")
    validate_cmd.add_argument("--build", help="Optional expected ProductBuildVersion")

    stage_cmd = subparsers.add_parser(
        "stage-cryptex",
        help="Validate and stage (or dry-run plan) unpacked Cryptex1 Preboot layout.",
    )
    stage_cmd.add_argument("--cryptex-os", required=True, type=Path, help="Unpacked Cryptex1,SystemOS root")
    stage_cmd.add_argument("--cryptex-app", type=Path, help="Optional unpacked Cryptex1,AppOS root")
    stage_cmd.add_argument("--staging-dir", required=True, type=Path, help="Preboot staging directory")
    stage_cmd.add_argument(
        "--liter8-bin",
        type=Path,
        help="Optional path to liter8 executable for dsc-a12-va-mask (defaults to LITER8_SELF)",
    )
    stage_cmd.add_argument("--check", action="store_true", help="Dry-run validate without writing")

    overlay_cmd = subparsers.add_parser(
        "donor-overlay",
        help="Discover A12 donor graphics/Jetsam deltas between boot and userland rootfs.",
    )
    overlay_cmd.add_argument("--boot-rootfs", required=True, type=Path, help="Boot IPSW rootfs mount")
    overlay_cmd.add_argument("--userland-rootfs", required=True, type=Path, help="Userland IPSW rootfs mount")
    overlay_cmd.add_argument("--output", type=Path, help="Manifest JSON output path")
    overlay_wl = overlay_cmd.add_mutually_exclusive_group()
    overlay_wl.add_argument(
        "--wireless-overlay",
        dest="include_wireless",
        action="store_const",
        const=True,
        default=None,
        help="Require Wi-Fi/Bluetooth donor overlay collection",
    )
    overlay_wl.add_argument(
        "--no-wireless-overlay",
        dest="include_wireless",
        action="store_const",
        const=False,
        help="Skip Wi-Fi/Bluetooth donor overlay collection",
    )
    overlay_vp = overlay_cmd.add_mutually_exclusive_group()
    overlay_vp.add_argument(
        "--video-plugins",
        dest="include_video_plugins",
        action="store_const",
        const=True,
        default=None,
        help="Require boot-OS AppleVideoEncoder.bundle (and AppleMCTF.bundle if present) overlay collection",
    )
    overlay_vp.add_argument(
        "--no-video-plugins",
        dest="include_video_plugins",
        action="store_const",
        const=False,
        help="Skip boot-OS Video/Plug-Ins overlay collection",
    )
    overlay_cmd.add_argument(
        "--board-assets",
        dest="board_assets_board",
        default=None,
        help="Donor board tag (e.g. D331p); auto-detected from unique registry asset roots when omitted",
    )
    overlay_cmd.add_argument("--check", action="store_true", help="Dry-run without writing manifest")

    bundle_cmd = subparsers.add_parser(
        "prepare-bundle",
        help="Validate userland, stage Cryptex1 Preboot, and materialize donor overlay bundle.",
    )
    bundle_cmd.add_argument("--boot-rootfs", required=True, type=Path, help="Boot IPSW rootfs mount")
    bundle_cmd.add_argument("--userland-rootfs", required=True, type=Path, help="Userland IPSW rootfs mount")
    bundle_cmd.add_argument("--cryptex-os", required=True, type=Path, help="Unpacked Cryptex1,SystemOS root")
    bundle_cmd.add_argument(
        "--boot-cryptex-os",
        type=Path,
        default=None,
        help="Optional unpacked boot OS Cryptex1,SystemOS root (e.g. 22H390 SystemCryptex for DSC Mach-O reconstruction)",
    )
    bundle_cmd.add_argument("--cryptex-app", type=Path, help="Optional unpacked Cryptex1,AppOS root")
    bundle_cmd.add_argument("--staging-dir", required=True, type=Path, help="Hybrid bundle staging directory")
    bundle_cmd.add_argument("--guards-json", type=Path, help="JSON file with reviewed guard fields")
    bundle_cmd.add_argument("--launchd-sha", help="Expected /sbin/launchd SHA-256")
    bundle_cmd.add_argument("--launchd-cache-sha", help="Expected launchd.plist SHA-256")
    bundle_cmd.add_argument("--launchd-cache-daemons", type=int, help="Expected LaunchDaemons count")
    bundle_cmd.add_argument("--setup-methods", type=int, help="Expected Setup controllerNeedsToRun count")
    bundle_cmd.add_argument("--patch-setup", type=Path, help="Optional path to device/patch_setup.py")
    bundle_cmd.add_argument("--product-version", help="Optional expected ProductVersion")
    bundle_cmd.add_argument("--build", help="Optional expected ProductBuildVersion")
    bundle_cmd.add_argument(
        "--liter8-bin",
        type=Path,
        help="Optional path to liter8 executable for dsc-a12-va-mask (defaults to LITER8_SELF)",
    )
    bundle_wl = bundle_cmd.add_mutually_exclusive_group()
    bundle_wl.add_argument(
        "--wireless-overlay",
        dest="include_wireless",
        action="store_const",
        const=True,
        default=None,
        help="Require Wi-Fi/Bluetooth donor overlay collection",
    )
    bundle_wl.add_argument(
        "--no-wireless-overlay",
        dest="include_wireless",
        action="store_const",
        const=False,
        help="Skip Wi-Fi/Bluetooth donor overlay collection",
    )
    bundle_vp = bundle_cmd.add_mutually_exclusive_group()
    bundle_vp.add_argument(
        "--video-plugins",
        dest="include_video_plugins",
        action="store_const",
        const=True,
        default=None,
        help="Require boot-OS AppleVideoEncoder.bundle (and AppleMCTF.bundle if present) overlay collection",
    )
    bundle_vp.add_argument(
        "--no-video-plugins",
        dest="include_video_plugins",
        action="store_const",
        const=False,
        help="Skip boot-OS Video/Plug-Ins overlay collection",
    )
    bundle_mf = bundle_cmd.add_mutually_exclusive_group()
    bundle_mf.add_argument(
        "--macho-fix",
        dest="apply_macho_fixes",
        action="store_const",
        const=True,
        default=True,
        help="Reconstruct/audit donor Mach-O binaries using hybrid_macho_fix (default)",
    )
    bundle_mf.add_argument(
        "--no-macho-fix",
        dest="apply_macho_fixes",
        action="store_const",
        const=False,
        help="Skip automatic donor Mach-O reconstruction/auditing",
    )
    bundle_va = bundle_cmd.add_mutually_exclusive_group()
    bundle_va.add_argument(
        "--virtualaudio-fix",
        dest="include_virtualaudio_fix",
        action="store_const",
        const=True,
        default=None,
        help="Require semantic A12 VirtualAudio patching from userland rootfs into donor overlay",
    )
    bundle_va.add_argument(
        "--no-virtualaudio-fix",
        dest="include_virtualaudio_fix",
        action="store_const",
        const=False,
        help="Skip semantic A12 VirtualAudio patching",
    )
    bundle_cmd.add_argument(
        "--board-assets",
        dest="board_assets_board",
        default=None,
        help="Donor board tag (e.g. D331p); auto-detected from unique registry asset roots when omitted",
    )
    bundle_cmd.add_argument("--check", action="store_true", help="Dry-run without writing files")

    tar_cmd = subparsers.add_parser(
        "pack-root-tar",
        help="Create or stream a root:wheel (uid=0, gid=0) tar archive from a validated directory.",
    )
    tar_cmd.add_argument("--src", required=True, type=Path, help="Source directory to archive")
    tar_cmd.add_argument("--out", required=True, help="Output tar file path or '-' for stdout stream")
    tar_cmd.add_argument(
        "--files-from-manifest",
        type=Path,
        help="Optional JSON manifest selecting relative paths under --src",
    )
    tar_cmd.add_argument("--gzip", action="store_true", help="Compress output archive with gzip")

    verify_cmd = subparsers.add_parser(
        "verify-bundle",
        help="Verify a materialized hybrid bundle directory and all staged SHA-256 digests.",
    )
    verify_cmd.add_argument("--bundle", required=True, type=Path, help="Hybrid bundle staging directory")

    args = parser.parse_args(argv)
    if args.command == "validate-userland":
        guards = _load_guards_for_cli(args)
        result = validate_hybrid_userland_rootfs(
            args.rootfs, guards, patch_setup_path=args.patch_setup
        )
    elif args.command == "stage-cryptex":
        result = plan_cryptex_preboot_staging(
            args.cryptex_os,
            args.cryptex_app,
            args.staging_dir,
            liter8_bin=args.liter8_bin,
            check_only=args.check,
        )
    elif args.command == "donor-overlay":
        result = build_donor_overlay_manifest(
            args.boot_rootfs,
            args.userland_rootfs,
            args.output,
            include_wireless=args.include_wireless,
            include_video_plugins=args.include_video_plugins,
            board_assets_board=args.board_assets_board,
            check_only=args.check,
        )
    elif args.command == "prepare-bundle":
        guards = _load_guards_for_cli(args)
        result = prepare_hybrid_bundle(
            args.boot_rootfs,
            args.userland_rootfs,
            args.cryptex_os,
            args.staging_dir,
            guards,
            boot_cryptex_os=args.boot_cryptex_os,
            cryptex_app=args.cryptex_app,
            patch_setup_path=args.patch_setup,
            liter8_bin=args.liter8_bin,
            apply_macho_fixes=args.apply_macho_fixes,
            include_wireless=args.include_wireless,
            include_video_plugins=args.include_video_plugins,
            include_virtualaudio_fix=args.include_virtualaudio_fix,
            board_assets_board=args.board_assets_board,
            check_only=args.check,
        )
    elif args.command == "pack-root-tar":
        selected_files = (
            _load_manifest_relative_paths(args.files_from_manifest)
            if args.files_from_manifest is not None
            else None
        )
        result = create_root_owned_tar(
            args.src,
            args.out,
            files=selected_files,
            gzip_compress=args.gzip,
        )
        if args.out == "-":
            return 0
    elif args.command == "verify-bundle":
        result = verify_staged_bundle(args.bundle)
    else:
        raise HybridRootfsError(f"unsupported command: {args.command}")

    board_assets = result.get("boardAssets") if isinstance(result, Mapping) else None
    if isinstance(board_assets, Mapping) and board_assets.get("selection") == "skipped":
        print(f"warning: board assets skipped: {board_assets.get('reason')}", file=sys.stderr)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, WorkflowError) as error:
        print(f"[!] {error}", file=sys.stderr)
        sys.exit(1)
