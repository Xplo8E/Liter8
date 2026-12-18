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
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import hybrid_rootfs  # noqa: E402
from hybrid_rootfs import (  # noqa: E402
    CRYPTEX_MANIFEST_NAME,
    HybridRootfsError,
    OVERLAY_MANIFEST_NAME,
    build_donor_overlay_manifest,
    plan_cryptex_preboot_staging,
    validate_hybrid_userland_rootfs,
)
from liter8_workflow import WorkflowError  # noqa: E402


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_file(path: Path, data: bytes) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return sha256_bytes(data)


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
        self.subcache_bytes = b"dyld_v1  arm64e\x00subcache01"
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


if __name__ == "__main__":
    unittest.main()
