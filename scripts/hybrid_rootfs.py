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
import sys
import tempfile
import uuid
from collections.abc import Mapping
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

EXTENSIONS_DIR_RELPATH = "System/Library/Extensions"
AGX_BUNDLE_PATTERNS = ("AGXMetalG11*.bundle", "AGXMetalA12*.bundle")
MTL_COMPILER_RELPATH = "System/Library/PrivateFrameworks/MTLCompiler.framework"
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
    backup_old = parent / f".{target_dir.name}.previous-{token}"

    try:
        _copy_validated_tree(src_root, temp_stage)
        moved_existing = False
        if target_dir.exists():
            os.replace(target_dir, backup_old)
            moved_existing = True
        try:
            os.replace(temp_stage, target_dir)
        except BaseException:
            if moved_existing and backup_old.exists() and not target_dir.exists():
                os.replace(backup_old, target_dir)
            raise
        if moved_existing and backup_old.exists():
            shutil.rmtree(backup_old)
    finally:
        if temp_stage.exists():
            shutil.rmtree(temp_stage, ignore_errors=True)
        if backup_old.exists() and target_dir.exists():
            shutil.rmtree(backup_old, ignore_errors=True)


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
    ):
        if candidate.is_symlink():
            raise HybridRootfsError(f"staging child must not be a symbolic link: {candidate}")


def plan_cryptex_preboot_staging(
    cryptex_os_root: Path,
    cryptex_app_root: Path | None,
    staging_dir: Path,
    *,
    check_only: bool = False,
) -> dict[str, Any]:
    """Validate and stage (or dry-run plan) unpacked Cryptex1 Preboot trees.

    Omits the ``cryptex1`` canary so iOS 27 ``dyld`` skips ``graftdmg`` when
    booting above the ``22H390`` A12 kernel.
    """
    os_root = Path(cryptex_os_root)
    resolved_os_root = _require_directory_root(os_root, "Cryptex OS root")
    os_stats = _validate_tree(os_root, resolved_os_root, label="Cryptex OS root")
    dsc_info = _inspect_cryptex_dsc(os_root, resolved_os_root)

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

    total_files = os_stats["fileCount"] + (app_section["fileCount"] if app_section else 0)
    total_bytes = os_stats["totalBytes"] + (app_section["totalBytes"] if app_section else 0)

    manifest: dict[str, Any] = {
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
        "dsc": dsc_info,
        "cryptexOS": {
            "sourceRoot": str(resolved_os_root),
            "targetSubpath": "Cryptexes/OS",
            **os_stats,
        },
        "cryptexApp": app_section,
        "totalFileCount": total_files,
        "totalBytes": total_bytes,
    }

    if not check_only:
        staging.mkdir(parents=True, exist_ok=True)
        cryptex_parent = staging / "Cryptexes"
        cryptex_parent.mkdir(exist_ok=True)

        _stage_directory_atomically(os_root, cryptex_parent / "OS")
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

        _write_json_atomically(manifest_path, manifest)

    return {**manifest, "checkOnly": check_only}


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


def build_donor_overlay_manifest(
    boot_rootfs: Path,
    userland_rootfs: Path,
    output_path: Path | None = None,
    *,
    check_only: bool = False,
) -> dict[str, Any]:
    """Semantically discover A12 donor graphics and Jetsam deltas missing in userland."""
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
    jetsam_section, jetsam_donor_files = _build_jetsam_section(
        boot_root, resolved_boot, userland_root, resolved_userland
    )

    donor_files = sorted(
        [*agx_donor_files, *mtl_donor_files, *jetsam_donor_files],
        key=lambda item: (item["relativePath"], item["category"]),
    )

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
        "jetsamProperties": jetsam_section,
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


def prepare_hybrid_bundle(
    boot_rootfs: Path,
    userland_rootfs: Path,
    cryptex_os: Path,
    staging_dir: Path,
    guards: Mapping[str, Any],
    *,
    cryptex_app: Path | None = None,
    patch_setup_path: Path | None = None,
    check_only: bool = False,
) -> dict[str, Any]:
    """Validate userland guards, stage Cryptex1 Preboot, and materialize donor overlay bundle."""
    if not isinstance(staging_dir, Path):
        staging_dir = Path(staging_dir)
    if staging_dir.is_symlink():
        raise HybridRootfsError(f"bundle staging directory must not be a symlink: {staging_dir}")

    validation = validate_hybrid_userland_rootfs(
        userland_rootfs, guards, patch_setup_path=patch_setup_path
    )
    preboot_dir = staging_dir / "preboot-stage"
    cryptex = plan_cryptex_preboot_staging(
        cryptex_os, cryptex_app, preboot_dir, check_only=check_only
    )
    overlay_manifest_path = staging_dir / OVERLAY_MANIFEST_NAME
    overlay = build_donor_overlay_manifest(
        boot_rootfs, userland_rootfs, overlay_manifest_path, check_only=check_only
    )

    resolved_boot = _require_directory_root(boot_rootfs, "boot rootfs")
    donor_stage_dir = staging_dir / "donor-overlay"
    staged_donor_count = 0
    if not check_only:
        staging_dir.mkdir(parents=True, exist_ok=True)
        if donor_stage_dir.is_symlink():
            raise HybridRootfsError(f"donor overlay staging dir must not be a symlink: {donor_stage_dir}")
        donor_stage_dir.mkdir(parents=True, exist_ok=True)
        for entry in overlay["donorFiles"]:
            rel_parts = _validate_relative_subpath(entry["relativePath"])
            src = resolved_boot.joinpath(*rel_parts)
            dst = donor_stage_dir.joinpath(*rel_parts)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            actual_sha = sha256_file(dst)
            if actual_sha != entry["sha256"]:
                raise HybridRootfsError(
                    f"donor file SHA-256 mismatch after staging {entry['relativePath']}: "
                    f"expected {entry['sha256']}, got {actual_sha}"
                )
            staged_donor_count += 1

    bundle: dict[str, Any] = {
        "schema": BUNDLE_SCHEMA,
        "omit_cryptex1_canary": True,
        "validation": validation,
        "cryptexManifest": str((preboot_dir / CRYPTEX_MANIFEST_NAME).resolve()),
        "overlayManifest": str(overlay_manifest_path.resolve()),
        "donorStageDir": str(donor_stage_dir.resolve()),
        "donorFileCount": overlay["donorFileCount"],
        "donorTotalBytes": overlay["donorTotalBytes"],
        "stagedDonorFiles": staged_donor_count if not check_only else 0,
        "cryptexSummary": {
            "totalFiles": cryptex.get("totalFiles", 0),
            "totalBytes": cryptex.get("totalBytes", 0),
            "omit_cryptex1_canary": cryptex.get("omit_cryptex1_canary", True),
        },
        "checkOnly": check_only,
    }
    bundle_path = staging_dir / BUNDLE_MANIFEST_NAME
    if not check_only:
        _write_json_atomically(bundle_path, bundle)
    return {
        **bundle,
        "bundleManifest": str(bundle_path.resolve()),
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
    stage_cmd.add_argument("--check", action="store_true", help="Dry-run validate without writing")

    overlay_cmd = subparsers.add_parser(
        "donor-overlay",
        help="Discover A12 donor graphics/Jetsam deltas between boot and userland rootfs.",
    )
    overlay_cmd.add_argument("--boot-rootfs", required=True, type=Path, help="Boot IPSW rootfs mount")
    overlay_cmd.add_argument("--userland-rootfs", required=True, type=Path, help="Userland IPSW rootfs mount")
    overlay_cmd.add_argument("--output", type=Path, help="Manifest JSON output path")
    overlay_cmd.add_argument("--check", action="store_true", help="Dry-run without writing manifest")

    bundle_cmd = subparsers.add_parser(
        "prepare-bundle",
        help="Validate userland, stage Cryptex1 Preboot, and materialize donor overlay bundle.",
    )
    bundle_cmd.add_argument("--boot-rootfs", required=True, type=Path, help="Boot IPSW rootfs mount")
    bundle_cmd.add_argument("--userland-rootfs", required=True, type=Path, help="Userland IPSW rootfs mount")
    bundle_cmd.add_argument("--cryptex-os", required=True, type=Path, help="Unpacked Cryptex1,SystemOS root")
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
    bundle_cmd.add_argument("--check", action="store_true", help="Dry-run without writing files")

    args = parser.parse_args(argv)
    if args.command == "validate-userland":
        guards = _load_guards_for_cli(args)
        result = validate_hybrid_userland_rootfs(
            args.rootfs, guards, patch_setup_path=args.patch_setup
        )
    elif args.command == "stage-cryptex":
        result = plan_cryptex_preboot_staging(
            args.cryptex_os, args.cryptex_app, args.staging_dir, check_only=args.check
        )
    elif args.command == "donor-overlay":
        result = build_donor_overlay_manifest(
            args.boot_rootfs, args.userland_rootfs, args.output, check_only=args.check
        )
    elif args.command == "prepare-bundle":
        guards = _load_guards_for_cli(args)
        result = prepare_hybrid_bundle(
            args.boot_rootfs,
            args.userland_rootfs,
            args.cryptex_os,
            args.staging_dir,
            guards,
            cryptex_app=args.cryptex_app,
            patch_setup_path=args.patch_setup,
            check_only=args.check,
        )
    else:
        raise HybridRootfsError(f"unsupported command: {args.command}")

    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, WorkflowError) as error:
        print(f"[!] {error}", file=sys.stderr)
        sys.exit(1)
