#!/usr/bin/env python3
"""Host-only standard-library tests for hybrid rootfs validation, Cryptex1 staging,
and A12 donor overlay planning. Never accesses a device, mount, sudo, or network.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import plistlib
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import device_hybrid_provision  # noqa: E402
import hybrid_rootfs  # noqa: E402
from hybrid_rootfs import (  # noqa: E402
    CRYPTEX_MANIFEST_NAME,
    HybridRootfsError,
    OVERLAY_MANIFEST_NAME,
    apply_dsc_a12_camera_cva_cm_patch,
    apply_dsc_a12_va_mask_patch,
    build_donor_overlay_manifest,
    create_root_owned_tar,
    plan_cryptex_preboot_staging,
    prepare_hybrid_bundle,
    validate_hybrid_userland_rootfs,
)
from liter8_workflow import WorkflowError  # noqa: E402


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_file(path: Path, data: bytes) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return sha256_bytes(data)


def make_synthetic_metallib(*, gpu_subtypes: tuple[int, ...] = (), air: bool = True) -> bytes:
    """Build a minimal big-endian fat metallib container with synthetic slices."""
    import struct

    slices: list[tuple[int, int, bytes]] = []
    if air:
        slices.append((0x01000017, 0x0B, b"AIR-SLICE"))
    for subtype in gpu_subtypes:
        slices.append((0x01000013, subtype, b"GPU-SLICE"))
    header_size = 8 + 20 * len(slices)
    data_start = (header_size + 15) & ~15
    entries = bytearray()
    payload = bytearray()
    for cputype, cpusubtype, data in slices:
        offset = data_start + len(payload)
        entries += struct.pack(">IIIII", cputype, cpusubtype, offset, len(data), 4)
        payload += data
        pad = ((len(payload) + 15) & ~15) - len(payload)
        payload += b"\x00" * pad
    header = struct.pack(">II", 0xCAFEBABE, len(slices)) + bytes(entries)
    return header + b"\x00" * (data_start - len(header)) + bytes(payload)


def make_launchd_cache(daemon_count: int, *, binary: bool = True) -> bytes:
    daemons = {
        f"/System/Library/LaunchDaemons/com.apple.fixture{idx}.plist": {
            "Label": f"com.apple.fixture{idx}",
        }
        for idx in range(daemon_count)
    }
    doc = {
        "VersionNumber": 7,
        "LaunchDaemons": daemons,
    }
    fmt = plistlib.FMT_BINARY if binary else plistlib.FMT_XML
    return plistlib.dumps(doc, fmt=fmt)


class ModuleIsolationTests(unittest.TestCase):
    def test_pure_stdlib_without_pyusb(self):
        probe = (
            f"import sys; sys.path.insert(0, {str(SCRIPTS_DIR)!r}); "
            "import hybrid_rootfs; "
            "assert 'usb' not in sys.modules; "
            "assert issubclass(hybrid_rootfs.HybridRootfsError, hybrid_rootfs.WorkflowError)"
        )
        completed = subprocess.run(
            [sys.executable, "-c", probe],
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 0, msg=completed.stderr)


class ValidateHybridUserlandRootfsTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.rootfs = self.root / "userland-rootfs"
        self.rootfs.mkdir()
        self.outside = self.root / "outside"
        self.outside.mkdir()

        self.launchd_bytes = b"\xcf\xfa\xed\xfesynthetic-launchd-24B156"
        self.launchd_sha = write_file(self.rootfs / "sbin/launchd", self.launchd_bytes)
        self.daemon_count = 4
        self.cache_bytes = make_launchd_cache(self.daemon_count, binary=True)
        self.cache_sha = write_file(
            self.rootfs / "System/Library/xpc/launchd.plist", self.cache_bytes
        )
        self.guards = {
            "launchdSHA256": self.launchd_sha,
            "launchdCacheSHA256": self.cache_sha,
            "launchdCacheDaemonCount": self.daemon_count,
        }

    def test_exact_match_passes_binary_and_xml_launchd_cache(self):
        for binary in (True, False):
            with self.subTest(binary=binary):
                cache_bytes = make_launchd_cache(self.daemon_count, binary=binary)
                cache_sha = write_file(
                    self.rootfs / "System/Library/xpc/launchd.plist", cache_bytes
                )
                guards = {**self.guards, "launchdCacheSHA256": cache_sha}
                result = validate_hybrid_userland_rootfs(self.rootfs, guards)
                self.assertEqual(result["launchdSHA256"], self.launchd_sha)
                self.assertEqual(result["launchdCacheSHA256"], cache_sha)
                self.assertEqual(result["launchdCacheDaemonCount"], self.daemon_count)
                self.assertFalse(result["setupVerified"])
                self.assertIsNone(result["setupControllerMethodCount"])

    def test_system_version_guard_matches_and_mismatches(self):
        sv_bytes = plistlib.dumps(
            {"ProductVersion": "27.2.1", "ProductBuildVersion": "24B156"},
            fmt=plistlib.FMT_XML,
        )
        write_file(self.rootfs / "System/Library/CoreServices/SystemVersion.plist", sv_bytes)
        guards = {**self.guards, "productVersion": "27.2.1", "build": "24B156"}
        result = validate_hybrid_userland_rootfs(self.rootfs, guards)
        self.assertEqual(result["productVersion"], "27.2.1")
        self.assertEqual(result["build"], "24B156")

        with self.assertRaisesRegex(WorkflowError, "ProductBuildVersion|build"):
            validate_hybrid_userland_rootfs(
                self.rootfs, {**self.guards, "productVersion": "27.2.1", "build": "22H390"}
            )

    def test_wrong_launchd_hash_fails_closed(self):
        with self.assertRaisesRegex(HybridRootfsError, "launchd SHA-256"):
            validate_hybrid_userland_rootfs(
                self.rootfs, {**self.guards, "launchdSHA256": "0" * 64}
            )

    def test_wrong_launchd_cache_hash_fails_closed(self):
        with self.assertRaisesRegex(WorkflowError, "launchd.plist SHA-256"):
            validate_hybrid_userland_rootfs(
                self.rootfs, {**self.guards, "launchdCacheSHA256": "f" * 64}
            )

    def test_wrong_launchd_cache_daemon_count_fails_closed(self):
        with self.assertRaisesRegex(WorkflowError, "expected 732"):
            validate_hybrid_userland_rootfs(
                self.rootfs, {**self.guards, "launchdCacheDaemonCount": 732}
            )

    def test_rejects_boolean_or_invalid_daemon_count_and_malformed_plist(self):
        for bad_count in (True, False, 0, -1, "abc", None):
            with self.subTest(bad_count=bad_count):
                with self.assertRaises(WorkflowError):
                    validate_hybrid_userland_rootfs(
                        self.rootfs, {**self.guards, "launchdCacheDaemonCount": bad_count}
                    )

        bad_cache = b"not a valid plist"
        bad_sha = write_file(self.rootfs / "System/Library/xpc/launchd.plist", bad_cache)
        with self.assertRaisesRegex(WorkflowError, "usable service cache"):
            validate_hybrid_userland_rootfs(
                self.rootfs, {**self.guards, "launchdCacheSHA256": bad_sha}
            )

    def test_symlink_escape_fails_closed(self):
        outside_launchd = self.outside / "launchd"
        outside_launchd.write_bytes(self.launchd_bytes)
        (self.rootfs / "sbin/launchd").unlink()
        (self.rootfs / "sbin/launchd").symlink_to(outside_launchd)
        with self.assertRaisesRegex(WorkflowError, "escapes|symbolic link"):
            validate_hybrid_userland_rootfs(self.rootfs, self.guards)

        # Restore launchd and test escaping intermediate directory.
        (self.rootfs / "sbin/launchd").unlink()
        (self.rootfs / "sbin/launchd").write_bytes(self.launchd_bytes)
        outside_xpc = self.outside / "xpc"
        outside_xpc.mkdir()
        write_file(outside_xpc / "launchd.plist", self.cache_bytes)
        (self.rootfs / "System/Library/xpc/launchd.plist").unlink()
        (self.rootfs / "System/Library/xpc").rmdir()
        (self.rootfs / "System/Library/xpc").symlink_to(outside_xpc)
        with self.assertRaisesRegex(WorkflowError, "escapes|symbolic link"):
            validate_hybrid_userland_rootfs(self.rootfs, self.guards)

    def test_internal_symlink_for_critical_binary_fails_closed(self):
        internal = self.rootfs / "sbin/real_launchd"
        internal.write_bytes(self.launchd_bytes)
        (self.rootfs / "sbin/launchd").unlink()
        (self.rootfs / "sbin/launchd").symlink_to("real_launchd")
        with self.assertRaisesRegex(WorkflowError, "symbolic link"):
            validate_hybrid_userland_rootfs(self.rootfs, self.guards)

    def test_optional_setup_controller_count(self):
        fake_patcher = self.root / "fake_patch_setup.py"
        fake_patcher.write_text(
            "def discover_targets(data):\n"
            "    return [{'class': 'A'}, {'class': 'B'}]\n",
            encoding="utf-8",
        )
        write_file(self.rootfs / "Applications/Setup.app/Setup", b"synthetic-setup")

        result = validate_hybrid_userland_rootfs(
            self.rootfs,
            {**self.guards, "setupControllerMethodCount": 2},
            patch_setup_path=fake_patcher,
        )
        self.assertTrue(result["setupVerified"])
        self.assertEqual(result["setupControllerMethodCount"], 2)

        with self.assertRaisesRegex(WorkflowError, "controllerNeedsToRun"):
            validate_hybrid_userland_rootfs(
                self.rootfs,
                {**self.guards, "setupControllerMethodCount": 64},
                patch_setup_path=fake_patcher,
            )

        # Real device/patch_setup.py rejects non-Mach-O Setup payload cleanly.
        real_patcher = REPO_ROOT / "device/patch_setup.py"
        with self.assertRaisesRegex(WorkflowError, "malformed or unsupported"):
            validate_hybrid_userland_rootfs(
                self.rootfs,
                {**self.guards, "setupControllerMethodCount": 2},
                patch_setup_path=real_patcher,
            )


class PlanCryptexPrebootStagingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.cryptex_os = self.root / "Cryptex1_SystemOS"
        self.cryptex_app = self.root / "Cryptex1_AppOS"
        self.staging = self.root / "PrebootStaging"
        self.outside = self.root / "outside"
        self.outside.mkdir()

        self.dsc_bytes = b"dyld_v1  arm64e\x00" + b"\xab" * 256
        # Non-arm64e-magic synthetic subcache placeholder for generic staging tests.
        self.subcache_bytes = b"synthetic-subcache01"
        write_file(
            self.cryptex_os / "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e",
            self.dsc_bytes,
        )
        write_file(
            self.cryptex_os / "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e.01",
            self.subcache_bytes,
        )
        write_file(
            self.cryptex_os / "System/Library/Frameworks/Sample.framework/Versions/A/Sample",
            b"sample-fw",
        )
        # Legitimate internal relative framework symlink must be accepted and staged.
        (self.cryptex_os / "System/Library/Frameworks/Sample.framework/Versions/Current").symlink_to("A")

        write_file(self.cryptex_app / "System/Applications/Safari.app/Info.plist", b"safari-info")

    def test_valid_dsc_staging_and_atomic_manifest(self):
        result = plan_cryptex_preboot_staging(self.cryptex_os, self.cryptex_app, self.staging)

        self.assertIs(result["omit_cryptex1_canary"], True)
        self.assertFalse(result["checkOnly"])
        self.assertEqual(result["cryptexOS"]["fileCount"], 3)
        self.assertEqual(result["cryptexOS"]["symlinkCount"], 1)
        self.assertEqual(result["cryptexApp"]["fileCount"], 1)
        self.assertEqual(result["totalFileCount"], 4)
        self.assertEqual(
            result["dsc"]["primaryFile"],
            "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e",
        )
        self.assertEqual(result["dsc"]["primaryHeaderSHA256"], sha256_bytes(self.dsc_bytes))
        self.assertEqual(result["dsc"]["fileCount"], 2)

        self.assertTrue(
            (
                self.staging
                / "Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e"
            ).is_file()
        )
        self.assertTrue(
            (self.staging / "Cryptexes/App/System/Applications/Safari.app/Info.plist").is_file()
        )
        self.assertTrue(
            (
                self.staging
                / "Cryptexes/OS/System/Library/Frameworks/Sample.framework/Versions/Current"
            ).is_symlink()
        )
        self.assertFalse((self.staging / "cryptex1").exists())
        self.assertFalse((self.staging / "Cryptexes/cryptex1").exists())

        manifest_path = self.staging / CRYPTEX_MANIFEST_NAME
        self.assertTrue(manifest_path.is_file())
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertIs(manifest["omit_cryptex1_canary"], True)
        self.assertEqual(manifest["totalFileCount"], 4)
        self.assertEqual(manifest["dsc"]["primaryHeaderSHA256"], sha256_bytes(self.dsc_bytes))
        self.assertEqual(len(manifest["dsc"]["metadataSHA256"]), 64)

    def test_check_only_leaves_staging_dir_untouched(self):
        # Non-existent staging_dir must remain absent.
        dry_run = plan_cryptex_preboot_staging(
            self.cryptex_os, self.cryptex_app, self.staging, check_only=True
        )
        self.assertTrue(dry_run["checkOnly"])
        self.assertIs(dry_run["omit_cryptex1_canary"], True)
        self.assertEqual(dry_run["dsc"]["primaryHeaderSHA256"], sha256_bytes(self.dsc_bytes))
        self.assertFalse(self.staging.exists())

        # Existing staging_dir with pre-existing marker must stay untouched.
        self.staging.mkdir()
        sentinel = self.staging / "sentinel.txt"
        sentinel.write_text("keep-me", encoding="utf-8")
        plan_cryptex_preboot_staging(
            self.cryptex_os, None, self.staging, check_only=True
        )
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep-me")
        self.assertEqual([p.name for p in self.staging.iterdir()], ["sentinel.txt"])

    def test_rerun_idempotent_and_clears_stale_app_and_canary(self):
        plan_cryptex_preboot_staging(self.cryptex_os, self.cryptex_app, self.staging)
        (self.staging / "cryptex1").write_bytes(b"stale")
        (self.staging / "Cryptexes/cryptex1").write_bytes(b"stale")

        first = plan_cryptex_preboot_staging(self.cryptex_os, None, self.staging)
        text1 = (self.staging / CRYPTEX_MANIFEST_NAME).read_text(encoding="utf-8")
        second = plan_cryptex_preboot_staging(self.cryptex_os, None, self.staging)
        text2 = (self.staging / CRYPTEX_MANIFEST_NAME).read_text(encoding="utf-8")

        self.assertEqual(text1, text2)
        self.assertEqual(first, second)
        self.assertFalse((self.staging / "Cryptexes/App").exists())
        self.assertFalse((self.staging / "cryptex1").exists())
        self.assertFalse((self.staging / "Cryptexes/cryptex1").exists())

    def test_missing_or_empty_dsc_fails_closed(self):
        dyld_dir = self.cryptex_os / "System/Library/Caches/com.apple.dyld"
        for f in dyld_dir.iterdir():
            f.unlink()
        with self.assertRaisesRegex(HybridRootfsError, "dyld_shared_cache_"):
            plan_cryptex_preboot_staging(self.cryptex_os, None, self.staging)
        self.assertFalse(self.staging.exists())

        # Empty (0-byte) DSC must fail closed.
        write_file(dyld_dir / "dyld_shared_cache_arm64e", b"")
        with self.assertRaisesRegex(HybridRootfsError, "empty"):
            plan_cryptex_preboot_staging(self.cryptex_os, None, self.staging)
        self.assertFalse(self.staging.exists())

    def test_symlink_and_traversal_escape_fails_closed(self):
        secret = self.outside / "secret.txt"
        secret.write_text("host-secret", encoding="utf-8")

        # Relative parent traversal out of cryptex_os_root
        escape = self.cryptex_os / "System/Library/escape"
        escape.symlink_to("../../../outside/secret.txt")
        with self.assertRaisesRegex(HybridRootfsError, "escapes"):
            plan_cryptex_preboot_staging(self.cryptex_os, None, self.staging)
        self.assertFalse(self.staging.exists())
        escape.unlink()

        # Absolute symlink inside cryptex_os_root
        abs_link = self.cryptex_os / "System/Library/abs"
        abs_link.symlink_to(secret)
        with self.assertRaisesRegex(HybridRootfsError, "absolute symlink"):
            plan_cryptex_preboot_staging(self.cryptex_os, None, self.staging)
        abs_link.unlink()

        # Symlink escape in optional cryptex_app_root
        app_escape = self.cryptex_app / "evil"
        app_escape.symlink_to("../outside/secret.txt")
        with self.assertRaisesRegex(HybridRootfsError, "escapes"):
            plan_cryptex_preboot_staging(self.cryptex_os, self.cryptex_app, self.staging)
        app_escape.unlink()

        # Symlink loop inside cryptex_os_root
        loop_a = self.cryptex_os / "System/Library/loop_a"
        loop_b = self.cryptex_os / "System/Library/loop_b"
        loop_a.symlink_to("loop_b")
        loop_b.symlink_to("loop_a")
        with self.assertRaisesRegex(HybridRootfsError, "cyclic symlink"):
            plan_cryptex_preboot_staging(self.cryptex_os, None, self.staging)
        loop_a.unlink()
        loop_b.unlink()

        # Chained relative symlink escaping root via intermediate link
        sub = self.cryptex_os / "System/Library/sub"
        sub.mkdir()
        (sub / "hop").symlink_to("../../../../outside/secret.txt")
        chain = self.cryptex_os / "System/Library/chain"
        chain.symlink_to("sub/hop")
        with self.assertRaisesRegex(HybridRootfsError, "escapes"):
            plan_cryptex_preboot_staging(self.cryptex_os, None, self.staging)
        chain.unlink()
        (sub / "hop").unlink()
        sub.rmdir()

        # Symlinked staging_dir rejected
        symlink_staging = self.root / "staging-link"
        symlink_staging.symlink_to(self.outside)
        with self.assertRaisesRegex(HybridRootfsError, "symbolic link"):
            plan_cryptex_preboot_staging(self.cryptex_os, None, symlink_staging)

        # Symlinked DSC rejected
        dsc_path = self.cryptex_os / "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e"
        dsc_path.unlink()
        dsc_path.symlink_to("dyld_shared_cache_arm64e.01")
        with self.assertRaisesRegex(HybridRootfsError, "symbolic link"):
            plan_cryptex_preboot_staging(self.cryptex_os, None, self.staging)

    def test_failed_manifest_replace_cleans_temp_and_preserves_prior(self):
        plan_cryptex_preboot_staging(self.cryptex_os, None, self.staging)
        manifest_path = self.staging / CRYPTEX_MANIFEST_NAME
        previous = manifest_path.read_text(encoding="utf-8")

        real_replace = os.replace

        def fail_on_manifest(src, dst):
            if Path(dst) == manifest_path.resolve():
                raise OSError("synthetic disk full")
            return real_replace(src, dst)

        with patch.object(hybrid_rootfs.os, "replace", side_effect=fail_on_manifest):
            with self.assertRaisesRegex(OSError, "synthetic disk full"):
                plan_cryptex_preboot_staging(self.cryptex_os, None, self.staging)

        self.assertEqual(manifest_path.read_text(encoding="utf-8"), previous)
        self.assertFalse(list(self.staging.glob(f".{CRYPTEX_MANIFEST_NAME}.tmp-*")))


class BuildDonorOverlayManifestTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.boot = self.root / "boot-22H390"
        self.userland = self.root / "userland-24B156"
        self.outside = self.root / "outside"
        self.boot.mkdir()
        self.userland.mkdir()
        self.outside.mkdir()

        self.agx_bin_sha = write_file(
            self.boot / "System/Library/Extensions/AGXMetalG11.bundle/AGXMetalG11",
            b"macho-agx-g11",
        )
        self.agx_plist_sha = write_file(
            self.boot / "System/Library/Extensions/AGXMetalG11.bundle/Info.plist",
            b"agx-g11-info",
        )
        self.a12_sha = write_file(
            self.boot / "System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12",
            b"macho-agx-a12",
        )
        # Unrelated newer GPU bundle present only in userland (not scanned as donor).
        write_file(
            self.userland / "System/Library/Extensions/AGXMetalG12.bundle/AGXMetalG12",
            b"macho-agx-g12",
        )

        # MTLCompiler delta: shared identical file, modified file, and boot-only file.
        write_file(
            self.boot / "System/Library/PrivateFrameworks/MTLCompiler.framework/MTLCompiler",
            b"mtl-v18",
        )
        write_file(
            self.userland / "System/Library/PrivateFrameworks/MTLCompiler.framework/MTLCompiler",
            b"mtl-v27",
        )
        self.mtl_g11_sha = write_file(
            self.boot / "System/Library/PrivateFrameworks/MTLCompiler.framework/libG11Backend.dylib",
            b"g11-backend",
        )
        write_file(
            self.userland / "System/Library/PrivateFrameworks/MTLCompiler.framework/libG12Backend.dylib",
            b"g12-backend",
        )

        # JetsamProperties: boot has D331p, userland has D431.
        self.boot_jetsam_sha = write_file(
            self.boot / "System/Library/LaunchDaemons/com.apple.jetsamproperties.D331p.plist",
            b"jetsam-d331p",
        )
        self.userland_jetsam_sha = write_file(
            self.userland / "System/Library/LaunchDaemons/com.apple.jetsamproperties.D431.plist",
            b"jetsam-d431",
        )

    def test_discovers_missing_agx_mtl_delta_and_jetsam_alias_with_exact_hashes(self):
        out_path = self.root / OVERLAY_MANIFEST_NAME
        result = build_donor_overlay_manifest(self.boot, self.userland, out_path)

        self.assertTrue(out_path.is_file())
        written = json.loads(out_path.read_text(encoding="utf-8"))

        missing_names = [b["bundleName"] for b in written["agxBundles"]["missingInUserland"]]
        self.assertEqual(missing_names, ["AGXMetalA12.bundle", "AGXMetalG11.bundle"])

        donor_by_rel = {item["relativePath"]: item for item in written["donorFiles"]}
        self.assertEqual(
            donor_by_rel["System/Library/Extensions/AGXMetalG11.bundle/AGXMetalG11"]["sha256"],
            self.agx_bin_sha,
        )
        self.assertEqual(
            donor_by_rel["System/Library/Extensions/AGXMetalG11.bundle/Info.plist"]["sha256"],
            self.agx_plist_sha,
        )
        self.assertEqual(
            donor_by_rel["System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12"]["sha256"],
            self.a12_sha,
        )
        self.assertEqual(
            donor_by_rel["System/Library/PrivateFrameworks/MTLCompiler.framework/libG11Backend.dylib"]["sha256"],
            self.mtl_g11_sha,
        )
        self.assertEqual(
            donor_by_rel["System/Library/LaunchDaemons/com.apple.jetsamproperties.D331p.plist"]["sha256"],
            self.boot_jetsam_sha,
        )
        self.assertEqual(written["donorFileCount"], 5)

        mtl = written["mtlCompiler"]
        self.assertEqual(mtl["status"], "delta")
        self.assertTrue(mtl["hasDelta"])
        self.assertEqual(len(mtl["missingInUserland"]), 1)
        self.assertEqual(len(mtl["modifiedFromBoot"]), 1)
        self.assertEqual(len(mtl["onlyInUserland"]), 1)

        jetsam = written["jetsamProperties"]
        self.assertEqual(jetsam["status"], "unique_pair")
        self.assertEqual(len(jetsam["aliases"]), 1)
        alias = jetsam["aliases"][0]
        self.assertEqual(
            alias["bootTarget"],
            "System/Library/LaunchDaemons/com.apple.jetsamproperties.D331p.plist",
        )
        self.assertEqual(alias["bootBoardToken"], "D331p")
        self.assertEqual(alias["bootSHA256"], self.boot_jetsam_sha)
        self.assertEqual(
            alias["userlandDonor"],
            "System/Library/LaunchDaemons/com.apple.jetsamproperties.D431.plist",
        )
        self.assertEqual(alias["userlandBoardToken"], "D431")
        self.assertEqual(alias["userlandSHA256"], self.userland_jetsam_sha)
        self.assertEqual(result["donorFileCount"], 5)

    def test_multi_board_jetsam_does_not_guess_single_alias(self):
        write_file(
            self.boot / "System/Library/LaunchDaemons/com.apple.jetsamproperties.D321.plist",
            b"jetsam-d321",
        )
        write_file(
            self.userland / "System/Library/LaunchDaemons/com.apple.jetsamproperties.D421.plist",
            b"jetsam-d421",
        )
        result = build_donor_overlay_manifest(self.boot, self.userland)
        jetsam = result["jetsamProperties"]
        self.assertEqual(jetsam["status"], "multi_board_candidates")
        self.assertEqual(jetsam["aliases"], [])
        self.assertEqual([e["boardToken"] for e in jetsam["bootOnly"]], ["D321", "D331p"])
        self.assertEqual([e["boardToken"] for e in jetsam["userlandOnly"]], ["D421", "D431"])

    def test_check_only_does_not_write_file(self):
        out_path = self.root / OVERLAY_MANIFEST_NAME
        result = build_donor_overlay_manifest(self.boot, self.userland, out_path, check_only=True)
        self.assertTrue(result["checkOnly"])
        self.assertFalse(out_path.exists())
        self.assertEqual(result["donorFileCount"], 5)

    def test_symlink_escape_fails_closed(self):
        secret = self.outside / "secret"
        secret.write_bytes(b"host-secret")

        bad_in_bundle = self.boot / "System/Library/Extensions/AGXMetalG11.bundle/leak"
        bad_in_bundle.symlink_to("../../../../outside/secret")
        with self.assertRaisesRegex(HybridRootfsError, "escapes"):
            build_donor_overlay_manifest(self.boot, self.userland)
        bad_in_bundle.unlink()

        bad_jetsam = self.boot / "System/Library/LaunchDaemons/com.apple.jetsamproperties.D999.plist"
        bad_jetsam.symlink_to(secret)
        with self.assertRaisesRegex(HybridRootfsError, "absolute symlink"):
            build_donor_overlay_manifest(self.boot, self.userland)
        bad_jetsam.unlink()

        bad_mtl = self.userland / "System/Library/PrivateFrameworks/MTLCompiler.framework/escape"
        bad_mtl.symlink_to("../../../../outside/secret")
        with self.assertRaisesRegex(HybridRootfsError, "escapes"):
            build_donor_overlay_manifest(self.boot, self.userland)
        bad_mtl.unlink()

        symlink_out = self.root / "out-link.json"
        symlink_out.symlink_to(secret)
        with self.assertRaisesRegex(HybridRootfsError, "symbolic link"):
            build_donor_overlay_manifest(self.boot, self.userland, symlink_out)

    def test_idempotent_rerun_produces_identical_manifest(self):
        out_path = self.root / OVERLAY_MANIFEST_NAME
        first = build_donor_overlay_manifest(self.boot, self.userland, out_path)
        text1 = out_path.read_text(encoding="utf-8")
        second = build_donor_overlay_manifest(self.boot, self.userland, out_path)
        text2 = out_path.read_text(encoding="utf-8")

        self.assertEqual(text1, text2)
        self.assertEqual(first, second)

    def _write_quartzcore_metallib(self, root: Path, data: bytes, *, pipelinelib: bytes | None = None) -> str:
        sha = write_file(
            root / "System/Library/Frameworks/QuartzCore.framework/default.metallib", data
        )
        if pipelinelib is not None:
            write_file(
                root / "System/Library/Frameworks/QuartzCore.framework/default.pipelinelib/plist.bin",
                pipelinelib,
            )
        return sha

    def test_quartzcore_a12_metallib_transplant_and_existing_a12_copy(self):
        # Userland 24B156 archive has only the A13 (0xd2) APPLEGPU slice; boot has A12 g11p (0x72) + AIR.
        boot_metallib = make_synthetic_metallib(gpu_subtypes=(0x72,), air=True)
        boot_sha = self._write_quartzcore_metallib(
            self.boot, boot_metallib, pipelinelib=b"boot-pipeline-list"
        )
        self._write_quartzcore_metallib(
            self.userland,
            make_synthetic_metallib(gpu_subtypes=(0xD2,), air=True),
            pipelinelib=b"userland-pipeline-list",
        )

        result = build_donor_overlay_manifest(self.boot, self.userland)
        section = result["frameworkMetallib"]
        self.assertEqual(section["status"], "a12_slice_missing_in_userland")
        self.assertTrue(section["hasDelta"])
        self.assertTrue(section["stagedMetallib"])
        self.assertEqual(section["targetGpuSubtype"], "0x72")
        self.assertEqual(section["bootGpuSubtypes"], ["0x72"])
        self.assertEqual(section["userlandGpuSubtypes"], ["0xd2"])
        self.assertEqual(section["bootSHA256"], boot_sha)
        self.assertEqual(section["pipelinelibStagedCount"], 1)

        donor_by_rel = {item["relativePath"]: item for item in result["donorFiles"]}
        qc = donor_by_rel["System/Library/Frameworks/QuartzCore.framework/default.metallib"]
        self.assertEqual(qc["category"], "framework_metallib")
        self.assertEqual(qc["sha256"], boot_sha)
        self.assertEqual(qc["size"], len(boot_metallib))
        pl = donor_by_rel[
            "System/Library/Frameworks/QuartzCore.framework/default.pipelinelib/plist.bin"
        ]
        self.assertEqual(pl["category"], "framework_metallib")
        self.assertEqual(pl["sha256"], sha256_bytes(b"boot-pipeline-list"))

        # A userland copy that already carries the A12 g11p slice is left untouched.
        self._write_quartzcore_metallib(
            self.userland,
            make_synthetic_metallib(gpu_subtypes=(0x72, 0xD2), air=True),
            pipelinelib=b"boot-pipeline-list",
        )
        present = build_donor_overlay_manifest(self.boot, self.userland)
        self.assertEqual(present["frameworkMetallib"]["status"], "a12_slice_present")
        self.assertFalse(present["frameworkMetallib"]["hasDelta"])
        self.assertFalse(present["frameworkMetallib"]["stagedMetallib"])
        present_rels = {item["relativePath"] for item in present["donorFiles"]}
        self.assertNotIn(
            "System/Library/Frameworks/QuartzCore.framework/default.metallib", present_rels
        )

    def test_quartzcore_a12_metallib_fails_closed_on_wrong_or_malformed_archive(self):
        # A12 AGX bundles are present in self.boot; an archive without the g11p slice must fail closed.
        self._write_quartzcore_metallib(
            self.boot, make_synthetic_metallib(gpu_subtypes=(0xD2,), air=True)
        )
        with self.assertRaisesRegex(HybridRootfsError, "lacks the APPLEGPU g11p slice"):
            build_donor_overlay_manifest(self.boot, self.userland)

        # Non-fat / truncated archive must fail closed rather than silently skip.
        write_file(
            self.boot / "System/Library/Frameworks/QuartzCore.framework/default.metallib",
            b"not-a-fat-metallib",
        )
        with self.assertRaisesRegex(HybridRootfsError, "not a fat metallib"):
            build_donor_overlay_manifest(self.boot, self.userland)


class HybridRootfsCliTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.rootfs = self.root / "rootfs"
        self.launchd_sha = write_file(self.rootfs / "sbin/launchd", b"launchd")
        self.cache_sha = write_file(
            self.rootfs / "System/Library/xpc/launchd.plist",
            make_launchd_cache(3),
        )
        self.cryptex = self.root / "cryptex-os"
        write_file(
            self.cryptex / "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e",
            b"dyld_v1  arm64e\x00",
        )

    def test_cli_subcommands_and_error_exit(self):
        guards_file = self.root / "guards.json"
        guards_file.write_text(
            json.dumps({
                "launchdSHA256": self.launchd_sha,
                "launchdCacheSHA256": self.cache_sha,
                "launchdCacheDaemonCount": 3,
            }),
            encoding="utf-8",
        )
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = hybrid_rootfs.main([
                "validate-userland",
                "--rootfs", str(self.rootfs),
                "--guards-json", str(guards_file),
            ])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["launchdCacheDaemonCount"], 3)

        nested_context = self.root / "context.json"
        nested_context.write_text(
            json.dumps({
                "schema": 3,
                "hybridUserland": {
                    "launchdSHA256": self.launchd_sha,
                    "launchdCacheSHA256": self.cache_sha,
                    "launchdCacheDaemonCount": 3,
                },
            }),
            encoding="utf-8",
        )
        buf_nested = io.StringIO()
        with redirect_stdout(buf_nested):
            rc = hybrid_rootfs.main([
                "validate-userland",
                "--rootfs", str(self.rootfs),
                "--guards-json", str(nested_context),
            ])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf_nested.getvalue())["launchdCacheDaemonCount"], 3)

        staging = self.root / "staging"
        with redirect_stdout(io.StringIO()):
            rc = hybrid_rootfs.main([
                "stage-cryptex",
                "--cryptex-os", str(self.cryptex),
                "--staging-dir", str(staging),
                "--check",
            ])
        self.assertEqual(rc, 0)
        self.assertFalse(staging.exists())

        boot = self.root / "boot"
        userland = self.root / "userland"
        agx_sha = write_file(
            boot / "System/Library/Extensions/AGXMetalG11.bundle/AGXMetalG11", b"g11"
        )
        write_file(
            boot / "System/Library/LaunchDaemons/com.apple.jetsamproperties.D331p.plist", b"d331p"
        )
        write_file(
            userland / "System/Library/LaunchDaemons/com.apple.jetsamproperties.D431.plist", b"d431"
        )
        overlay_out = self.root / "overlay.json"
        overlay_buf = io.StringIO()
        with redirect_stdout(overlay_buf):
            rc = hybrid_rootfs.main([
                "donor-overlay",
                "--boot-rootfs", str(boot),
                "--userland-rootfs", str(userland),
                "--output", str(overlay_out),
            ])
        self.assertEqual(rc, 0)
        self.assertTrue(overlay_out.is_file())
        overlay_doc = json.loads(overlay_buf.getvalue())
        self.assertEqual(overlay_doc["donorFileCount"], 2)
        self.assertEqual(overlay_doc["donorFiles"][0]["sha256"], agx_sha)

        script = SCRIPTS_DIR / "hybrid_rootfs.py"
        completed = subprocess.run(
            [
                sys.executable,
                str(script),
                "validate-userland",
                "--rootfs", str(self.rootfs),
                "--launchd-sha", "0" * 64,
                "--launchd-cache-sha", self.cache_sha,
                "--launchd-cache-daemons", "3",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 1)
        self.assertIn("[!]", completed.stderr)


def _write_mock_liter8(
    path: Path,
    *,
    exit_code: int = 0,
    patch_offset: int = 16,
    patch_bytes: bytes = b"\xde\xad\xbe\xef",
    write_records: bool = True,
    records_payload: object = None,
    append_bytes: bytes = b"",
    arg_log: Path | None = None,
    expected_plan: str = "dsc-a12-va-mask",
) -> Path:
    records_obj = (
        [
            {
                "id": "userland.dsc.a12-va-mask-1",
                "component": "userland",
                "offset": patch_offset,
                "originalBytes": "00000000",
                "replacementBytes": patch_bytes.hex(),
                "summary": "mock va-mask patch 1",
                "evidence": ["mock"],
            },
            {
                "id": "userland.dsc.a12-va-mask-2",
                "component": "userland",
                "offset": patch_offset + 4,
                "originalBytes": "11111111",
                "replacementBytes": "22222222",
                "summary": "mock va-mask patch 2",
                "evidence": ["mock"],
            },
        ]
        if records_payload is None
        else records_payload
    )
    script = f"""#!{sys.executable}
import json, sys
from pathlib import Path

argv = sys.argv[1:]
log_path = {str(arg_log)!r}
if log_path != "None":
    Path(log_path).write_text(json.dumps(argv), encoding="utf-8")

if {exit_code} != 0:
    sys.stderr.write("mock liter8 failure\\n")
    sys.exit({exit_code})

assert argv[:3] == ["apply", "userland", {expected_plan!r}], f"unexpected args: {{argv}}"
source = Path(argv[3])
output = Path(argv[4])
rec_idx = argv.index("--records-out")
records_out = Path(argv[rec_idx + 1])

data = bytearray(source.read_bytes())
off = {patch_offset}
rep = {patch_bytes!r}
data[off:off + len(rep)] = rep
data.extend({append_bytes!r})
output.write_bytes(bytes(data))

if {write_records!r}:
    records_out.write_text(json.dumps({records_obj!r}), encoding="utf-8")
sys.exit(0)
"""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(script, encoding="utf-8")
    path.chmod(0o755)
    return path


class DscA12VAMaskPatchTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.cryptex_os = self.root / "Cryptex1_SystemOS"
        self.staging = self.root / "PrebootStaging"
        self.dsc_bytes = b"dyld_v1  arm64e\x00" + b"\x11" * 128
        self.dsc01_bytes = b"dyld_v1  arm64e\x00" + b"\x00" * 64
        write_file(
            self.cryptex_os / "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e",
            self.dsc_bytes,
        )
        self.src_01 = self.cryptex_os / "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e.01"
        write_file(self.src_01, self.dsc01_bytes)

    def test_real_arm64e_subcache_invokes_liter8_and_records_post_patch_digest(self):
        arg_log = self.root / "args.json"
        mock_bin = _write_mock_liter8(
            self.root / "mock-liter8",
            patch_offset=16,
            patch_bytes=b"\xaa\xbb\xcc\xdd",
            append_bytes=b"\xee\xff",
            arg_log=arg_log,
        )
        # Verify read-only 0444 source subcache is also handled cleanly.
        self.src_01.chmod(0o444)
        self.addCleanup(lambda: self.src_01.exists() and self.src_01.chmod(0o644))

        with patch.dict(os.environ, {"LITER8_SELF": str(mock_bin)}):
            result = plan_cryptex_preboot_staging(self.cryptex_os, None, self.staging)

        staged_01 = self.staging / "Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e.01"
        expected_patched = bytearray(self.dsc01_bytes)
        expected_patched[16:20] = b"\xaa\xbb\xcc\xdd"
        expected_patched.extend(b"\xee\xff")
        expected_bytes = bytes(expected_patched)

        self.assertEqual(staged_01.read_bytes(), expected_bytes)
        # Original unpatched source remains untouched.
        self.assertEqual(self.src_01.read_bytes(), self.dsc01_bytes)
        self.assertEqual(stat.S_IMODE(staged_01.lstat().st_mode), 0o444)

        invoked_args = json.loads(arg_log.read_text(encoding="utf-8"))
        self.assertEqual(invoked_args[:3], ["apply", "userland", "dsc-a12-va-mask"])
        self.assertEqual(len(invoked_args), 7)
        self.assertNotEqual(invoked_args[3], invoked_args[4])
        self.assertEqual(invoked_args[5], "--records-out")

        manifest = json.loads((self.staging / CRYPTEX_MANIFEST_NAME).read_text(encoding="utf-8"))
        patch_meta = manifest["dscA12VAMaskPatch"]
        self.assertTrue(patch_meta["applied"])
        self.assertEqual(
            patch_meta["target"],
            "Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e.01",
        )
        self.assertEqual(patch_meta["recordCount"], 2)
        self.assertEqual(patch_meta["prePatchHeadSHA256"], sha256_bytes(self.dsc01_bytes))
        self.assertEqual(patch_meta["postPatchHeadSHA256"], sha256_bytes(expected_bytes))
        self.assertNotEqual(patch_meta["prePatchHeadSHA256"], patch_meta["postPatchHeadSHA256"])
        self.assertEqual(patch_meta["prePatchSize"], len(self.dsc01_bytes))
        self.assertEqual(patch_meta["postPatchSize"], len(expected_bytes))
        records_path = Path(patch_meta["recordsPath"])
        self.assertEqual(records_path, (self.staging / "dsc-a12-va-mask-records.json").resolve())
        self.assertTrue(records_path.is_file())
        self.assertEqual(len(json.loads(records_path.read_text(encoding="utf-8"))), 2)

        subcache_entry = next(
            item
            for item in manifest["dsc"]["files"]
            if item["relativePath"].endswith("dyld_shared_cache_arm64e.01")
        )
        self.assertEqual(subcache_entry["headerSHA256"], sha256_bytes(expected_bytes))
        self.assertEqual(subcache_entry["size"], len(expected_bytes))
        self.assertEqual(result["dsc"]["files"], manifest["dsc"]["files"])

    def test_real_arm64e_subcache_fails_closed_when_liter8_missing_or_invalid(self):
        clean_env = {k: v for k, v in os.environ.items() if k != "LITER8_SELF"}
        with patch.dict(os.environ, clean_env, clear=True):
            with self.assertRaisesRegex(HybridRootfsError, "LITER8_SELF"):
                plan_cryptex_preboot_staging(self.cryptex_os, None, self.staging)
            self.assertFalse(self.staging.exists())

            with self.assertRaisesRegex(HybridRootfsError, "does not exist"):
                plan_cryptex_preboot_staging(
                    self.cryptex_os,
                    None,
                    self.staging,
                    liter8_bin=self.root / "nonexistent-liter8",
                )
            self.assertFalse(self.staging.exists())

            not_exec = self.root / "plain-file"
            not_exec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            not_exec.chmod(0o644)
            with self.assertRaisesRegex(HybridRootfsError, "not executable"):
                plan_cryptex_preboot_staging(
                    self.cryptex_os, None, self.staging, liter8_bin=not_exec
                )
            self.assertFalse(self.staging.exists())

    def test_real_arm64e_subcache_fails_closed_on_nonzero_exit_and_preserves_prior_stage(self):
        good_bin = _write_mock_liter8(self.root / "good-liter8", patch_bytes=b"\xca\xfe\xba\xbe")
        with patch.dict(os.environ, {"LITER8_SELF": str(good_bin)}):
            plan_cryptex_preboot_staging(self.cryptex_os, None, self.staging)

        staged_01 = self.staging / "Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e.01"
        prior_01 = staged_01.read_bytes()
        prior_manifest = (self.staging / CRYPTEX_MANIFEST_NAME).read_text(encoding="utf-8")

        bad_bin = _write_mock_liter8(self.root / "bad-liter8", exit_code=2)
        with patch.dict(os.environ, {"LITER8_SELF": str(bad_bin)}):
            with self.assertRaisesRegex(HybridRootfsError, "status 2"):
                plan_cryptex_preboot_staging(self.cryptex_os, None, self.staging)

        self.assertEqual(staged_01.read_bytes(), prior_01)
        self.assertEqual((self.staging / CRYPTEX_MANIFEST_NAME).read_text(encoding="utf-8"), prior_manifest)
        self.assertFalse(list(self.staging.glob(".cryptex-stage-*")))

    def test_check_only_does_not_mutate_or_require_liter8(self):
        clean_env = {k: v for k, v in os.environ.items() if k != "LITER8_SELF"}
        with patch.dict(os.environ, clean_env, clear=True):
            result = plan_cryptex_preboot_staging(
                self.cryptex_os, None, self.staging, check_only=True
            )
        self.assertTrue(result["checkOnly"])
        self.assertFalse(self.staging.exists())
        self.assertFalse(result["dscA12VAMaskPatch"]["applied"])
        self.assertEqual(result["dscA12VAMaskPatch"]["reason"], "check_only_pending")

    def test_direct_apply_dsc_a12_va_mask_patch_and_bad_records_fail_closed(self):
        stage_direct = self.root / "direct-stage"
        shutil.copytree(self.cryptex_os, stage_direct / "Cryptexes/OS")
        records_out = self.root / "custom-records.json"
        mock_bin = _write_mock_liter8(self.root / "direct-liter8", patch_bytes=b"\x12\x34\x56\x78")

        res = apply_dsc_a12_va_mask_patch(
            stage_direct, liter8_bin=mock_bin, records_out=records_out
        )
        self.assertTrue(res["applied"])
        self.assertEqual(res["recordCount"], 2)
        self.assertEqual(res["recordsPath"], str(records_out.resolve()))
        self.assertTrue(records_out.is_file())

        # Missing records file fails closed.
        no_rec_bin = _write_mock_liter8(self.root / "no-rec-liter8", write_records=False)
        with self.assertRaisesRegex(HybridRootfsError, "without writing patch records"):
            apply_dsc_a12_va_mask_patch(
                stage_direct, liter8_bin=no_rec_bin, records_out=self.root / "missing-rec.json"
            )

        # Non-array records JSON fails closed.
        bad_rec_bin = _write_mock_liter8(
            self.root / "bad-rec-liter8", records_payload={"not": "a-list"}
        )
        with self.assertRaisesRegex(HybridRootfsError, "JSON array"):
            apply_dsc_a12_va_mask_patch(
                stage_direct, liter8_bin=bad_rec_bin, records_out=self.root / "bad-rec.json"
            )

        # Missing Cryptexes/OS fails closed.
        empty_stage = self.root / "empty-stage"
        empty_stage.mkdir()
        with self.assertRaisesRegex(HybridRootfsError, "missing Cryptexes/OS"):
            apply_dsc_a12_va_mask_patch(empty_stage, liter8_bin=mock_bin)


class DscA12CameraCVACMPatchTests(unittest.TestCase):
    """.13 CMCapture CVA pipeline patch is wired through the shared subcache path."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.stage = self.root / "stage"
        self.dsc13 = (
            self.stage
            / "Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e.13"
        )
        self.dsc13_bytes = b"dyld_v1  arm64e\x00" + b"\x13" * 128
        write_file(self.dsc13, self.dsc13_bytes)

    def test_applies_dsc_a12_camera_cva_cm_plan_to_staged_13(self):
        arg_log = self.root / "args.json"
        mock_bin = _write_mock_liter8(
            self.root / "cva-liter8",
            patch_offset=16,
            patch_bytes=b"\x01\x02\x03\x04",
            arg_log=arg_log,
            expected_plan="dsc-a12-camera-cva-cm",
        )
        records_out = self.root / "cva-records.json"

        result = apply_dsc_a12_camera_cva_cm_patch(
            self.stage, liter8_bin=mock_bin, records_out=records_out
        )

        self.assertTrue(result["applied"])
        self.assertEqual(result["recordCount"], 2)
        self.assertEqual(
            result["target"],
            "Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e.13",
        )
        self.assertTrue(records_out.is_file())
        invoked = json.loads(arg_log.read_text(encoding="utf-8"))
        self.assertEqual(invoked[:3], ["apply", "userland", "dsc-a12-camera-cva-cm"])
        self.assertEqual(invoked[3], str(self.dsc13))
        self.assertEqual(invoked[5], "--records-out")
        self.assertEqual(invoked[6], str(records_out.resolve()))

    def test_absent_13_is_reported_not_failed(self):
        self.dsc13.unlink()
        result = apply_dsc_a12_camera_cva_cm_patch(self.stage)
        self.assertFalse(result["applied"])
        self.assertEqual(result["reason"], "absent")

    def test_non_dsc_magic_is_skipped_without_invoking_liter8(self):
        write_file(self.dsc13, b"not-a-dsc" + b"\x00" * 128)
        result = apply_dsc_a12_camera_cva_cm_patch(self.stage)
        self.assertFalse(result["applied"])
        self.assertEqual(result["reason"], "non_dsc_magic")


class RootOwnedTarTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.src = self.root / "overlay-src"
        self.outside = self.root / "outside"
        self.outside.mkdir()

        exec_file = self.src / "System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12"
        write_file(exec_file, b"agx-macho")
        exec_file.chmod(0o755)

        plist_file = self.src / "System/Library/Extensions/AGXMetalA12.bundle/Info.plist"
        write_file(plist_file, b"plist-data")
        plist_file.chmod(0o644)

        suid_file = self.src / "usr/local/bin/helper"
        write_file(suid_file, b"helper-bin")
        suid_file.chmod(0o4755)

        (self.src / "System/Library/Extensions/AGXMetalA12.bundle/Current").symlink_to("Info.plist")

    def test_create_root_owned_tar_forces_uid_gid_root_wheel_and_preserves_modes_and_links(self):
        out_tar = self.root / "out.tar"
        summary = create_root_owned_tar(self.src, out_tar)
        self.assertTrue(out_tar.is_file())
        self.assertFalse(summary["streamed"])
        self.assertGreater(summary["memberCount"], 0)

        members_by_name: dict[str, tarfile.TarInfo] = {}
        with tarfile.open(out_tar, "r:") as tf:
            for member in tf.getmembers():
                self.assertEqual(member.uid, 0, msg=member.name)
                self.assertEqual(member.gid, 0, msg=member.name)
                self.assertEqual(member.uname, "root", msg=member.name)
                self.assertEqual(member.gname, "wheel", msg=member.name)
                members_by_name[member.name] = member

        agx = members_by_name["System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12"]
        self.assertTrue(agx.isreg())
        self.assertEqual(stat.S_IMODE(agx.mode), 0o755)

        plist = members_by_name["System/Library/Extensions/AGXMetalA12.bundle/Info.plist"]
        self.assertTrue(plist.isreg())
        self.assertEqual(stat.S_IMODE(plist.mode), 0o644)

        helper = members_by_name["usr/local/bin/helper"]
        self.assertTrue(helper.isreg())
        self.assertEqual(stat.S_IMODE(helper.mode), 0o4755)

        link = members_by_name["System/Library/Extensions/AGXMetalA12.bundle/Current"]
        self.assertTrue(link.issym())
        self.assertEqual(link.linkname, "Info.plist")

        # Directory entries also carry root:wheel ownership.
        bundle_dir = members_by_name["System/Library/Extensions/AGXMetalA12.bundle"]
        self.assertTrue(bundle_dir.isdir())
        self.assertEqual((bundle_dir.uid, bundle_dir.gid, bundle_dir.uname, bundle_dir.gname), (0, 0, "root", "wheel"))

    def test_pack_root_tar_cli_streams_stdout_with_manifest_filter(self):
        manifest_path = self.root / "hybrid-overlay-manifest.json"
        manifest_path.write_text(
            json.dumps({
                "donorFiles": [
                    {"relativePath": "System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12"},
                    {"relativePath": "System/Library/Extensions/AGXMetalA12.bundle/Info.plist"},
                ]
            }),
            encoding="utf-8",
        )
        script = SCRIPTS_DIR / "hybrid_rootfs.py"
        proc = subprocess.run(
            [
                sys.executable,
                str(script),
                "pack-root-tar",
                "--src", str(self.src),
                "--out", "-",
                "--files-from-manifest", str(manifest_path),
            ],
            capture_output=True,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr.decode("utf-8", errors="replace"))
        self.assertEqual(proc.stderr, b"")

        names: list[str] = []
        with tarfile.open(fileobj=io.BytesIO(proc.stdout), mode="r|") as tf:
            for member in tf:
                self.assertEqual(member.uid, 0, msg=member.name)
                self.assertEqual(member.gid, 0, msg=member.name)
                self.assertEqual(member.uname, "root", msg=member.name)
                self.assertEqual(member.gname, "wheel", msg=member.name)
                names.append(member.name)

        self.assertIn("System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12", names)
        self.assertIn("System/Library/Extensions/AGXMetalA12.bundle/Info.plist", names)
        # Unselected sibling outside manifest must not be included.
        self.assertNotIn("usr/local/bin/helper", names)

    def test_root_tar_rejects_escaping_symlink_and_missing_manifest_file(self):
        secret = self.outside / "secret.txt"
        secret.write_bytes(b"host-secret")
        bad_link = self.src / "System/escape"
        bad_link.symlink_to("../../outside/secret.txt")

        out_tar = self.root / "fail.tar"
        with self.assertRaisesRegex(HybridRootfsError, "escapes"):
            create_root_owned_tar(self.src, out_tar)
        self.assertFalse(out_tar.exists())
        bad_link.unlink()

        with self.assertRaisesRegex(HybridRootfsError, "missing"):
            create_root_owned_tar(self.src, out_tar, files=["System/does-not-exist"])
        self.assertFalse(out_tar.exists())

        # Symlinked output path itself is rejected, while symlinked parent directory (e.g. macOS /tmp) works.
        sym_out = self.root / "out-link.tar"
        sym_out.symlink_to(secret)
        with self.assertRaisesRegex(HybridRootfsError, "symbolic link"):
            create_root_owned_tar(self.src, sym_out)

        real_parent = self.root / "real-parent"
        real_parent.mkdir()
        sym_parent = self.root / "sym-parent"
        sym_parent.symlink_to(real_parent)
        res = create_root_owned_tar(self.src, sym_parent / "nested.tar")
        self.assertTrue((real_parent / "nested.tar").is_file())
        self.assertGreater(res["memberCount"], 0)


class PrepareHybridBundleTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.boot = self.root / "boot-rootfs"
        self.userland = self.root / "userland-rootfs"
        self.cryptex_os = self.root / "cryptex-os"
        self.cryptex_app = self.root / "cryptex-app"
        self.stage = self.root / "hybrid-bundle"

        write_file(
            self.boot / "System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12",
            b"agx-a12-bin",
        )
        write_file(
            self.boot / "System/Library/LaunchDaemons/com.apple.jetsamproperties.D331p.plist",
            b"jetsam-d331p",
        )

        launchd_sha = write_file(self.userland / "sbin/launchd", b"launchd-24B156")
        cache_bytes = make_launchd_cache(3)
        cache_sha = write_file(
            self.userland / "System/Library/xpc/launchd.plist", cache_bytes
        )
        write_file(
            self.userland / "System/Library/CoreServices/SystemVersion.plist",
            plistlib.dumps(
                {"ProductVersion": "27.2.1", "ProductBuildVersion": "24B156"},
                fmt=plistlib.FMT_XML,
            ),
        )
        write_file(
            self.userland / "System/Library/LaunchDaemons/com.apple.jetsamproperties.D431.plist",
            b"jetsam-d431",
        )

        self.dsc01_bytes = b"dyld_v1  arm64e\x00" + b"\x00" * 64
        write_file(
            self.cryptex_os / "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e",
            b"dyld_v1  arm64e\x00" + b"\x11" * 128,
        )
        write_file(
            self.cryptex_os / "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e.01",
            self.dsc01_bytes,
        )
        write_file(
            self.cryptex_app / "System/Applications/Safari.app/Info.plist",
            b"safari",
        )

        self.guards = {
            "launchdSHA256": launchd_sha,
            "launchdCacheSHA256": cache_sha,
            "launchdCacheDaemonCount": 3,
            "productVersion": "27.2.1",
            "build": "24B156",
        }
        self.mock_liter8 = _write_mock_liter8(
            self.root / "mock-liter8",
            patch_offset=16,
            patch_bytes=b"\x99\x88\x77\x66",
        )

    def test_cryptex_summary_total_files_and_va_mask_integration(self):
        dry = prepare_hybrid_bundle(
            self.boot,
            self.userland,
            self.cryptex_os,
            self.stage,
            self.guards,
            cryptex_app=self.cryptex_app,
            check_only=True,
        )
        self.assertEqual(dry["cryptexSummary"]["totalFiles"], 3)
        self.assertGreater(dry["cryptexSummary"]["totalBytes"], 0)
        self.assertFalse(self.stage.exists())

        with patch.dict(os.environ, {"LITER8_SELF": str(self.mock_liter8)}):
            real = prepare_hybrid_bundle(
                self.boot,
                self.userland,
                self.cryptex_os,
                self.stage,
                self.guards,
                cryptex_app=self.cryptex_app,
                check_only=False,
            )

        self.assertEqual(real["cryptexSummary"]["totalFiles"], 3)
        bundle_doc = json.loads((self.stage / "hybrid-bundle.json").read_text(encoding="utf-8"))
        self.assertEqual(bundle_doc["cryptexSummary"]["totalFiles"], 3)

        cryptex_manifest = json.loads(
            (self.stage / "preboot-stage" / CRYPTEX_MANIFEST_NAME).read_text(encoding="utf-8")
        )
        self.assertEqual(
            bundle_doc["cryptexSummary"]["totalFiles"],
            cryptex_manifest["totalFileCount"],
        )
        self.assertTrue(cryptex_manifest["dscA12VAMaskPatch"]["applied"])

    def test_quartzcore_a12_metallib_staged_and_verified(self):
        boot_metallib = make_synthetic_metallib(gpu_subtypes=(0x72,), air=True)
        boot_sha = write_file(
            self.boot / "System/Library/Frameworks/QuartzCore.framework/default.metallib",
            boot_metallib,
        )
        write_file(
            self.userland / "System/Library/Frameworks/QuartzCore.framework/default.metallib",
            make_synthetic_metallib(gpu_subtypes=(0xD2,), air=True),
        )
        with patch.dict(os.environ, {"LITER8_SELF": str(self.mock_liter8)}):
            prepare_hybrid_bundle(
                self.boot,
                self.userland,
                self.cryptex_os,
                self.stage,
                self.guards,
                check_only=False,
            )

        staged = (
            self.stage
            / "donor-overlay/System/Library/Frameworks/QuartzCore.framework/default.metallib"
        )
        self.assertTrue(staged.is_file())
        self.assertEqual(sha256_bytes(staged.read_bytes()), boot_sha)
        overlay = json.loads(
            (self.stage / OVERLAY_MANIFEST_NAME).read_text(encoding="utf-8")
        )
        self.assertEqual(overlay["frameworkMetallib"]["status"], "a12_slice_missing_in_userland")
        verified = hybrid_rootfs.verify_staged_bundle(self.stage)
        self.assertTrue(verified["verified"])

        # Tampering the declared status to hide the staged A12 slice fails closed.
        overlay["frameworkMetallib"]["stagedMetallib"] = False
        (self.stage / OVERLAY_MANIFEST_NAME).write_text(
            json.dumps(overlay), encoding="utf-8"
        )
        with self.assertRaisesRegex(HybridRootfsError, "stagedMetallib"):
            hybrid_rootfs.verify_staged_bundle(self.stage)

    def test_prepare_bundle_prunes_stale_donor_overlay_and_preserves_on_failure(self):
        with patch.dict(os.environ, {"LITER8_SELF": str(self.mock_liter8)}):
            prepare_hybrid_bundle(
                self.boot,
                self.userland,
                self.cryptex_os,
                self.stage,
                self.guards,
                check_only=False,
            )

        stale_file = self.stage / "donor-overlay/System/Library/StaleLeftover.bin"
        write_file(stale_file, b"stale")
        self.assertTrue(stale_file.is_file())

        # Remove AGXMetalA12 from boot so the new donor set shrinks to Jetsam only.
        shutil.rmtree(self.boot / "System/Library/Extensions/AGXMetalA12.bundle")

        with patch.dict(os.environ, {"LITER8_SELF": str(self.mock_liter8)}):
            rerun = prepare_hybrid_bundle(
                self.boot,
                self.userland,
                self.cryptex_os,
                self.stage,
                self.guards,
                check_only=False,
            )

        self.assertEqual(rerun["stagedDonorFiles"], 1)
        self.assertFalse(stale_file.exists())
        self.assertFalse(
            (self.stage / "donor-overlay/System/Library/Extensions/AGXMetalA12.bundle").exists()
        )
        jetsam_dst = (
            self.stage / "donor-overlay/System/Library/LaunchDaemons/com.apple.jetsamproperties.D331p.plist"
        )
        self.assertTrue(jetsam_dst.is_file())

        # Simulated hash mismatch mid-staging must preserve existing donor-overlay cleanly.
        real_sha256 = hybrid_rootfs.sha256_file

        def corrupt_staged_donor_sha(path: Path) -> str:
            if ".donor-overlay.staging-" in str(path):
                return "0" * 64
            return real_sha256(path)

        with (
            patch.dict(os.environ, {"LITER8_SELF": str(self.mock_liter8)}),
            patch.object(hybrid_rootfs, "sha256_file", side_effect=corrupt_staged_donor_sha),
        ):
            with self.assertRaisesRegex(HybridRootfsError, "SHA-256 mismatch"):
                prepare_hybrid_bundle(
                    self.boot,
                    self.userland,
                    self.cryptex_os,
                    self.stage,
                    self.guards,
                    check_only=False,
                )
        self.assertTrue(jetsam_dst.is_file())
        self.assertFalse(list(self.stage.glob(".donor-overlay.*")))

    def test_cli_stage_cryptex_and_prepare_bundle_with_liter8_bin(self):
        stage_cli = self.root / "cli-stage"
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = hybrid_rootfs.main([
                "stage-cryptex",
                "--cryptex-os", str(self.cryptex_os),
                "--staging-dir", str(stage_cli),
                "--liter8-bin", str(self.mock_liter8),
            ])
        self.assertEqual(rc, 0)
        cli_res = json.loads(buf.getvalue())
        self.assertTrue(cli_res["dscA12VAMaskPatch"]["applied"])

        bundle_cli = self.root / "cli-bundle"
        guards_file = self.root / "guards.json"
        guards_file.write_text(json.dumps(self.guards), encoding="utf-8")
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = hybrid_rootfs.main([
                "prepare-bundle",
                "--boot-rootfs", str(self.boot),
                "--userland-rootfs", str(self.userland),
                "--cryptex-os", str(self.cryptex_os),
                "--cryptex-app", str(self.cryptex_app),
                "--staging-dir", str(bundle_cli),
                "--guards-json", str(guards_file),
                "--liter8-bin", str(self.mock_liter8),
            ])
        self.assertEqual(rc2, 0)
        bundle_res = json.loads(buf2.getvalue())
        self.assertEqual(bundle_res["cryptexSummary"]["totalFiles"], 3)
        self.assertEqual(bundle_res["stagedDonorFiles"], 2)


class DeviceHybridProvisionPkgManagerTests(unittest.TestCase):
    def test_resolve_pkg_manager_defaults_and_validation(self):
        self.assertEqual(device_hybrid_provision.resolve_pkg_manager({}), "irisin")
        for valid in ("sileo", "irisin", "both"):
            with self.subTest(valid=valid):
                self.assertEqual(
                    device_hybrid_provision.resolve_pkg_manager({"LITER8_PKG_MANAGER": valid}),
                    valid,
                )
        for bad in ("", "n", "SILEO", "Irisin", "irisin ", "all", "none"):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(WorkflowError, "LITER8_PKG_MANAGER"):
                    device_hybrid_provision.resolve_pkg_manager({"LITER8_PKG_MANAGER": bad})

    def test_run_hybrid_provision_forwards_pkg_manager(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            res_dir = tmp / "res"
            res_dir.joinpath("device").mkdir(parents=True)
            env_dump = tmp / "env.json"
            transplant = res_dir / "device/sshrd_hybrid_transplant.sh"
            transplant.write_text(
                f"#!/bin/zsh\n{sys.executable} -c 'import json, os, sys; open(sys.argv[1], \"w\").write(json.dumps(dict(os.environ)))' {str(env_dump)!r}\n",
                encoding="utf-8",
            )
            transplant.chmod(0o755)

            bundle = tmp / "bundle"
            bundle.mkdir()
            (bundle / "cryptex.json").write_text("{}", encoding="utf-8")
            (bundle / "overlay.json").write_text("{}", encoding="utf-8")
            (bundle / "hybrid-bundle.json").write_text(
                json.dumps({
                    "schema": 1,
                    "omit_cryptex1_canary": True,
                    "checkOnly": False,
                    "cryptexManifest": str(bundle / "cryptex.json"),
                    "overlayManifest": str(bundle / "overlay.json"),
                }),
                encoding="utf-8",
            )

            clean_base = {
                k: v
                for k, v in os.environ.items()
                if k not in ("LITER8_PKG_MANAGER", "LITER8_JB_MODE")
            }
            clean_base.update({
                "LITER8_RESOURCE_DIR": str(res_dir),
                "LITER8_HYBRID_BUNDLE": str(bundle),
            })

            self.assertEqual(device_hybrid_provision.run_hybrid_provision(clean_base), 0)
            captured = json.loads(env_dump.read_text(encoding="utf-8"))
            self.assertEqual(captured["LITER8_PKG_MANAGER"], "irisin")

            for mgr in ("sileo", "irisin", "both"):
                rc = device_hybrid_provision.run_hybrid_provision({
                    **clean_base,
                    "LITER8_PKG_MANAGER": mgr,
                })
                self.assertEqual(rc, 0)
                captured = json.loads(env_dump.read_text(encoding="utf-8"))
                self.assertEqual(captured["LITER8_PKG_MANAGER"], mgr)

            env_dump.unlink()
            with self.assertRaisesRegex(WorkflowError, "LITER8_PKG_MANAGER"):
                device_hybrid_provision.run_hybrid_provision({
                    **clean_base,
                    "LITER8_PKG_MANAGER": "n",
                })
            self.assertFalse(env_dump.exists())


class VirtualAudioBundleIntegrationTests(unittest.TestCase):
    def _build_fixture(self, root: Path, *, include_va: bool = True):
        boot = root / "boot"
        userland = root / "userland"
        cryptex_os = root / "cryptex-os"
        staging = root / "bundle"
        write_file(boot / "System/Library/Extensions/AGXMetalA12.bundle/Info.plist", b"agx-plist")
        write_file(boot / "System/Library/LaunchDaemons/com.apple.jetsamproperties.D331p.plist", b"jetsam")
        write_file(userland / "System/Library/LaunchDaemons/com.apple.jetsamproperties.D431.plist", b"jetsam-u")
        launchd_bytes = b"MOCK-LAUNCHD"
        write_file(userland / "sbin/launchd", launchd_bytes)
        cache_plist = plistlib.dumps({"LaunchDaemons": {"a": {}, "b": {}}})
        write_file(userland / "System/Library/xpc/launchd.plist", cache_plist)
        write_file(
            userland / "System/Library/CoreServices/SystemVersion.plist",
            plistlib.dumps({"ProductVersion": "27.2.1", "ProductBuildVersion": "24B156"}),
        )
        write_file(
            cryptex_os / "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e",
            b"MOCK-DSC-HEADER",
        )
        if include_va:
            write_file(userland / hybrid_rootfs.VIRTUALAUDIO_RELPATH, b"STOCK-24B156-VIRTUALAUDIO")
        guards = {
            "launchdSHA256": sha256_bytes(launchd_bytes),
            "launchdCacheSHA256": sha256_bytes(cache_plist),
            "launchdCacheDaemonCount": 2,
            "productVersion": "27.2.1",
            "build": "24B156",
        }
        return boot, userland, cryptex_os, staging, guards

    def test_prepare_bundle_auto_patches_virtualaudio_and_verify_detects_tamper(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            boot, userland, cryptex_os, staging, guards = self._build_fixture(root, include_va=True)
            patched_payload = b"PATCHED-A12-VIRTUALAUDIO"

            class _FakeVAF:
                class VirtualAudioFixError(RuntimeError):
                    pass

                @staticmethod
                def patch_virtualaudio(src, dst, *, check_only=False, resign=True, allow_not_applicable=False):
                    if check_only:
                        return {"status": "needs_patch", "checkOnly": True, "sha256": sha256_bytes(src.read_bytes())}
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_bytes(patched_payload)
                    return {"status": "patched", "checkOnly": False, "resigned": resign, "sha256": sha256_bytes(patched_payload)}

            with patch.object(hybrid_rootfs, "_import_hybrid_virtualaudio_fix", return_value=_FakeVAF):
                # 1. --check dry-run inspects without materializing
                chk = hybrid_rootfs.prepare_hybrid_bundle(
                    boot, userland, cryptex_os, staging, guards,
                    apply_macho_fixes=False, check_only=True,
                )
                self.assertEqual(chk["virtualAudioFix"]["status"], "needs_patch")
                self.assertFalse((staging / "donor-overlay").exists())

                # 2. Materialize auto-patches VirtualAudio into donor-overlay
                res = hybrid_rootfs.prepare_hybrid_bundle(
                    boot, userland, cryptex_os, staging, guards,
                    apply_macho_fixes=False, check_only=False,
                )
                self.assertEqual(res["virtualAudioFix"]["status"], "patched")
                staged_va = staging / "donor-overlay" / hybrid_rootfs.VIRTUALAUDIO_RELPATH
                self.assertEqual(staged_va.read_bytes(), patched_payload)

                # 3. verify_staged_bundle succeeds
                ver = hybrid_rootfs.verify_staged_bundle(staging)
                self.assertTrue(ver["verified"])

                # 4. Tampering with staged VirtualAudio fails verification
                staged_va.write_bytes(b"TAMPERED-VA")
                with self.assertRaisesRegex(HybridRootfsError, "verification failed"):
                    hybrid_rootfs.verify_staged_bundle(staging)

    def test_prepare_bundle_virtualaudio_skip_and_required_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            boot, userland, cryptex_os, staging, guards = self._build_fixture(root, include_va=False)

            # Auto mode with absent VirtualAudio skips cleanly
            res = hybrid_rootfs.prepare_hybrid_bundle(
                boot, userland, cryptex_os, staging, guards,
                apply_macho_fixes=False,
            )
            self.assertNotIn("virtualAudioFix", res)

            # Explicit --virtualaudio-fix fails closed when VirtualAudio is absent
            with self.assertRaisesRegex(HybridRootfsError, "is missing.*VirtualAudio"):
                hybrid_rootfs.prepare_hybrid_bundle(
                    boot, userland, cryptex_os, root / "bundle2", guards,
                    apply_macho_fixes=False, include_virtualaudio_fix=True,
                )

            # Explicit --no-virtualaudio-fix skips even when VirtualAudio is present
            write_file(userland / hybrid_rootfs.VIRTUALAUDIO_RELPATH, b"STOCK-VA")
            res_skip = hybrid_rootfs.prepare_hybrid_bundle(
                boot, userland, cryptex_os, root / "bundle3", guards,
                apply_macho_fixes=False, include_virtualaudio_fix=False,
            )
            self.assertNotIn("virtualAudioFix", res_skip)
            self.assertFalse((root / "bundle3/donor-overlay" / hybrid_rootfs.VIRTUALAUDIO_RELPATH).exists())

    def test_build_donor_overlay_manifest_drops_dead_va_param_and_sc19_mode_0755(self) -> None:
        import inspect

        sig = inspect.signature(hybrid_rootfs.build_donor_overlay_manifest)
        self.assertNotIn("include_virtualaudio_fix", sig.parameters)

        with tempfile.TemporaryDirectory(prefix="l8-sc19-mode-") as td:
            root = Path(td)
            boot = root / "boot"
            userland = root / "userland"
            cryptex_os = root / "cryptex-os"
            staging = root / "stage"
            dyld_dir = cryptex_os / hybrid_rootfs.DYLD_CACHE_DIR_RELPATH
            write_file(dyld_dir / "dyld_shared_cache_arm64e", b"SYNTH-PRIMARY")
            sc01 = dyld_dir / hybrid_rootfs.DSC_SUBCACHE_01_NAME
            sc19 = dyld_dir / hybrid_rootfs.DSC_SUBCACHE_19_NAME
            write_file(sc01, b"SYNTH-01")
            write_file(sc19, b"SYNTH-19")
            sc01.chmod(0o444)
            sc19.chmod(0o644)
            self.addCleanup(lambda: sc01.exists() and sc01.chmod(0o644))
            hybrid_rootfs.plan_cryptex_preboot_staging(cryptex_os, None, staging)
            staged_01 = staging / hybrid_rootfs.DSC_SUBCACHE_01_STAGE_RELPATH
            staged_19 = staging / hybrid_rootfs.DSC_SUBCACHE_19_STAGE_RELPATH
            self.assertEqual(stat.S_IMODE(staged_01.lstat().st_mode), 0o444)
            self.assertEqual(stat.S_IMODE(staged_19.lstat().st_mode), 0o755)


if __name__ == "__main__":
    unittest.main()
