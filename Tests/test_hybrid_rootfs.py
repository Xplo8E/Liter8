#!/usr/bin/env python3
# pyright: reportMissingImports=false
"""Host integration tests for extensible hybrid iOS 27 bundle staging, verification,
and incremental SSHRD deployment/rollback.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import plistlib
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
DEVICE_DIR = REPO_ROOT / "device"
TRANSPLANT_SH = DEVICE_DIR / "sshrd_hybrid_transplant.sh"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import hybrid_rootfs  # noqa: E402
from hybrid_rootfs import (  # noqa: E402
    BUNDLE_MANIFEST_NAME,
    CRYPTEX_MANIFEST_NAME,
    HybridRootfsError,
    OVERLAY_MANIFEST_NAME,
    build_donor_overlay_manifest,
    prepare_hybrid_bundle,
    verify_staged_bundle,
)


def _write_file(path: Path, data: bytes, mode: int | None = None) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    if mode is not None:
        path.chmod(mode)
    return hashlib.sha256(data).hexdigest()


def _make_launchd_cache(daemon_count: int) -> bytes:
    daemons = {
        f"com.apple.test.daemon{i}": {"Label": f"com.apple.test.daemon{i}"}
        for i in range(daemon_count)
    }
    return plistlib.dumps({"LaunchDaemons": daemons}, fmt=plistlib.FMT_BINARY)


def _write_mock_liter8(path: Path, *, patch_offset: int = 16, patch_bytes: bytes = b"\xde\xad\xbe\xef") -> Path:
    script = f"""#!/usr/bin/env python3
import json
import sys
from pathlib import Path

args = sys.argv[1:]
if len(args) < 6 or args[0:3] != ["apply", "userland", "dsc-a12-va-mask"]:
    sys.stderr.write(f"unexpected args: {{args!r}}\\n")
    sys.exit(2)

src = Path(args[3])
dst = Path(args[4])
if "--records-out" not in args:
    sys.exit(3)
records_path = Path(args[args.index("--records-out") + 1])

data = bytearray(src.read_bytes())
patch = {patch_bytes!r}
off = {patch_offset}
if len(data) < off + len(patch):
    data.extend(b"\\x00" * (off + len(patch) - len(data)))
orig = bytes(data[off:off + len(patch)])
data[off:off + len(patch)] = patch
dst.write_bytes(bytes(data))
records_path.write_text(json.dumps([{{
    "offset": off,
    "originalHex": orig.hex(),
    "replacementHex": patch.hex(),
}}]), encoding="utf-8")
"""
    path.write_text(script, encoding="utf-8")
    path.chmod(0o755)
    return path


def _make_signed_universal_macho(tmp_dir: Path, name: str, body: bytes = b"", entitlements_xml: str | None = None) -> Path:
    """Compile and ad-hoc sign a minimal arm64+arm64e Mach-O binary or dylib for host tests."""
    is_dylib = name.endswith(".dylib")
    src = tmp_dir / f"{name}.c"
    out = tmp_dir / name
    out.parent.mkdir(parents=True, exist_ok=True)
    if is_dylib:
        src.write_text(
            f'__attribute__((visibility("default"))) const char *liter8_test_id(void) {{ return "{body.decode("latin1")}"; }}\n',
            encoding="utf-8",
        )
        cmd = [
            "clang",
            "-arch", "arm64",
            "-arch", "arm64e",
            "-dynamiclib",
            "-isysroot",
            subprocess.check_output(["xcrun", "--sdk", "macosx", "--show-sdk-path"], text=True).strip(),
            str(src),
            "-o",
            str(out),
        ]
    else:
        src.write_text(
            f'int main(void) {{ return {len(body) & 0x7f}; }}\n',
            encoding="utf-8",
        )
        cmd = [
            "clang",
            "-arch", "arm64",
            "-arch", "arm64e",
            "-isysroot",
            subprocess.check_output(["xcrun", "--sdk", "macosx", "--show-sdk-path"], text=True).strip(),
            str(src),
            "-o",
            str(out),
        ]
    subprocess.run(cmd, check=True, capture_output=True)

    if entitlements_xml is not None:
        ent_file = tmp_dir / f"{name}.entitlements.plist"
        ent_file.write_text(entitlements_xml, encoding="utf-8")
        subprocess.run(["codesign", "-f", "-s", "-", "--entitlements", str(ent_file), str(out)], check=True, capture_output=True)
    else:
        subprocess.run(["codesign", "-f", "-s", "-", str(out)], check=True, capture_output=True)
    return out


class HybridRootfsExtensibilityTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.boot = self.root / "boot-rootfs"
        self.userland = self.root / "userland-rootfs"
        self.cryptex_os = self.root / "cryptex-os"
        self.stage = self.root / "hybrid-bundle"

        _write_file(
            self.boot / "System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12",
            b"agx-original-bytes",
            mode=0o755,
        )
        _write_file(
            self.boot / "System/Library/LaunchDaemons/com.apple.jetsamproperties.D331p.plist",
            b"jetsam-d331p",
            mode=0o644,
        )

        launchd_sha = _write_file(self.userland / "sbin/launchd", b"launchd-24B156")
        cache_sha = _write_file(
            self.userland / "System/Library/xpc/launchd.plist",
            _make_launchd_cache(3),
        )
        _write_file(
            self.userland / "System/Library/CoreServices/SystemVersion.plist",
            plistlib.dumps(
                {"ProductVersion": "27.2.1", "ProductBuildVersion": "24B156"},
                fmt=plistlib.FMT_XML,
            ),
        )
        _write_file(
            self.userland / "System/Library/LaunchDaemons/com.apple.jetsamproperties.D431.plist",
            b"jetsam-d431",
            mode=0o644,
        )
        _write_file(
            self.cryptex_os / "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e",
            b"dyld_v1  arm64e\x00" + b"\x11" * 128,
        )
        _write_file(
            self.cryptex_os / "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e.01",
            b"dyld_v1  arm64e\x00" + b"\x00" * 64,
        )
        self.guards = {
            "launchdSHA256": launchd_sha,
            "launchdCacheSHA256": cache_sha,
            "launchdCacheDaemonCount": 3,
            "productVersion": "27.2.1",
            "build": "24B156",
        }
        self.mock_liter8 = _write_mock_liter8(self.root / "mock-liter8")

    def test_extra_collectors_merge_symlinks_and_macho_fixer_refreshes_manifest(self) -> None:
        fw_rel = "usr/share/firmware/wifi/C-4364__s-B2/trx.bin"
        fw_bytes = b"wlan-nvram-payload"
        fw_sha = _write_file(self.boot / fw_rel, fw_bytes, mode=0o644)
        sym_rel = "usr/share/firmware/wifi/C-4364__s-B3/trx.bin"
        (self.boot / sym_rel).parent.mkdir(parents=True, exist_ok=True)
        (self.boot / sym_rel).symlink_to("../C-4364__s-B2/trx.bin")

        def collect_wireless(boot_root, resolved_boot, userland_root, resolved_userland):
            section = {"firmwareCount": 1, "symlinkCount": 1}
            entries = [
                {
                    "relativePath": fw_rel,
                    "sha256": fw_sha,
                    "size": len(fw_bytes),
                    "category": "wireless_firmware",
                },
                {
                    "relativePath": sym_rel,
                    "entryType": "symlink",
                    "linkTarget": "../C-4364__s-B2/trx.bin",
                    "category": "wireless_symlink",
                },
            ]
            return section, entries

        def fix_agx(donor_dir: Path, donor_entries: list[dict], dry_run: bool):
            self.assertFalse(dry_run)
            agx_path = donor_dir / "System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12"
            agx_path.write_bytes(b"agx-patched-27-on-18")
            return {"patchedCount": 1, "targets": ["System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12"]}

        res = prepare_hybrid_bundle(
            self.boot,
            self.userland,
            self.cryptex_os,
            self.stage,
            self.guards,
            liter8_bin=self.mock_liter8,
            extra_collectors={"wirelessOverlay": collect_wireless},
            macho_fixer=fix_agx,
        )
        self.assertEqual(res["machoFix"]["patchedCount"], 1)

        overlay_doc = json.loads((self.stage / OVERLAY_MANIFEST_NAME).read_text(encoding="utf-8"))
        self.assertEqual(overlay_doc["wirelessOverlay"], {"firmwareCount": 1, "symlinkCount": 1})
        by_rel = {item["relativePath"]: item for item in overlay_doc["donorFiles"]}

        agx_entry = by_rel["System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12"]
        self.assertEqual(agx_entry["sha256"], hashlib.sha256(b"agx-patched-27-on-18").hexdigest())
        self.assertEqual(agx_entry["size"], len(b"agx-patched-27-on-18"))
        self.assertEqual(agx_entry["bootSHA256"], hashlib.sha256(b"agx-original-bytes").hexdigest())
        self.assertEqual(agx_entry["bootSize"], len(b"agx-original-bytes"))

        sym_entry = by_rel[sym_rel]
        self.assertEqual(sym_entry["entryType"], "symlink")
        self.assertEqual(sym_entry["linkTarget"], "../C-4364__s-B2/trx.bin")
        staged_sym = self.stage / "donor-overlay" / sym_rel
        self.assertTrue(staged_sym.is_symlink())
        self.assertEqual(os.readlink(staged_sym), "../C-4364__s-B2/trx.bin")

        # Boot source rootfs remained untouched.
        self.assertEqual(
            (self.boot / "System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12").read_bytes(),
            b"agx-original-bytes",
        )

        # Both verify_staged_bundle API and CLI verify-bundle succeed.
        verified = verify_staged_bundle(self.stage)
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["donorFileCount"], 3)
        self.assertEqual(verified["donorSymlinkCount"], 1)
        self.assertTrue(verified["cryptexVerified"])

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = hybrid_rootfs.main(["verify-bundle", "--bundle", str(self.stage)])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(buf.getvalue())["verified"])

        # Corrupting a staged donor file or tampering a symlink fails verify_staged_bundle closed.
        staged_agx = self.stage / "donor-overlay/System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12"
        staged_agx.write_bytes(b"corrupt")
        with self.assertRaisesRegex(HybridRootfsError, "verification failed"):
            verify_staged_bundle(self.stage)

        staged_agx.write_bytes(b"agx-patched-27-on-18")
        staged_sym.unlink()
        staged_sym.symlink_to("../other")
        with self.assertRaisesRegex(HybridRootfsError, "symlink target mismatch"):
            verify_staged_bundle(self.stage)

    def test_extra_collectors_reject_reserved_keys_conflicts_and_escaping_symlinks(self) -> None:
        with self.assertRaisesRegex(HybridRootfsError, "invalid overlay collector section key"):
            build_donor_overlay_manifest(
                self.boot,
                self.userland,
                extra_collectors={"donorFiles": lambda *_: ({}, [])},
                check_only=True,
            )

        # Conflicting duplicate relativePath between AGX collector and extra collector fails closed.
        with self.assertRaisesRegex(HybridRootfsError, "conflicting duplicate"):
            build_donor_overlay_manifest(
                self.boot,
                self.userland,
                extra_collectors={
                    "conflict": lambda *_: (
                        {},
                        [
                            {
                                "relativePath": "System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12",
                                "sha256": "a" * 64,
                                "size": 1,
                                "category": "conflict",
                            }
                        ],
                    )
                },
                check_only=True,
            )

        # Escaping relative symlink target and absolute symlink target fail closed.
        for bad_target in ("/etc/passwd", "../../../../escape"):
            with self.subTest(bad_target=bad_target):
                with self.assertRaisesRegex(HybridRootfsError, "relative target|escapes"):
                    build_donor_overlay_manifest(
                        self.boot,
                        self.userland,
                        extra_collectors={
                            "badLink": lambda *_, tgt=bad_target: (
                                {},
                                [
                                    {
                                        "relativePath": "usr/share/bad_link",
                                        "entryType": "symlink",
                                        "linkTarget": tgt,
                                        "category": "wireless_symlink",
                                    }
                                ],
                            )
                        },
                        check_only=True,
                    )

    def test_failed_macho_fixer_preserves_existing_bundle_atomically(self) -> None:
        prepare_hybrid_bundle(
            self.boot,
            self.userland,
            self.cryptex_os,
            self.stage,
            self.guards,
            liter8_bin=self.mock_liter8,
        )
        prior_manifest = (self.stage / OVERLAY_MANIFEST_NAME).read_text(encoding="utf-8")
        prior_bundle = (self.stage / BUNDLE_MANIFEST_NAME).read_text(encoding="utf-8")
        staged_agx = self.stage / "donor-overlay/System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12"
        prior_bytes = staged_agx.read_bytes()

        def failing_fixer(donor_dir: Path, entries: list[dict], dry_run: bool):
            (donor_dir / "System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12").write_bytes(b"half")
            raise HybridRootfsError("simulated macho fix failure")

        with self.assertRaisesRegex(HybridRootfsError, "simulated macho fix failure"):
            prepare_hybrid_bundle(
                self.boot,
                self.userland,
                self.cryptex_os,
                self.stage,
                self.guards,
                liter8_bin=self.mock_liter8,
                macho_fixer=failing_fixer,
            )

        self.assertEqual(staged_agx.read_bytes(), prior_bytes)
        self.assertEqual((self.stage / OVERLAY_MANIFEST_NAME).read_text(encoding="utf-8"), prior_manifest)
        self.assertEqual((self.stage / BUNDLE_MANIFEST_NAME).read_text(encoding="utf-8"), prior_bundle)
        self.assertFalse(list(self.stage.glob(".donor-overlay.staging-*")))

    def test_wireless_overlay_auto_integration_and_dext_validation(self) -> None:
        import hybrid_wireless_overlay as hwo

        # Minimal AGX-only rootfs without wireless assets skips wireless in auto mode,
        # while --wireless-overlay / include_wireless=True fails closed.
        auto_no_wl = build_donor_overlay_manifest(self.boot, self.userland, check_only=True)
        self.assertNotIn("wirelessOverlay", auto_no_wl)
        with self.assertRaisesRegex(HybridRootfsError, "22H390|missing|directory"):
            build_donor_overlay_manifest(
                self.boot, self.userland, include_wireless=True, check_only=True
            )

        # Populate Wi-Fi C-4377 firmware, PlatformConfig plists, and BT BCM4377B2 files in boot rootfs,
        # plus 24B156 dext binary carrying valid (key_sha, bound_sha) IOFileValidation entries in userland.
        dext_dir = self.boot / hwo.BCMWLAN_DEXT_RELPATH
        wifi_items = {
            f"{hwo.BCMWLAN_DEXT_RELPATH}/Firmware/C-4377__s-B1/trx.bin": b"c4377-b1-trx",
            f"{hwo.BCMWLAN_DEXT_RELPATH}/Firmware/C-4377__s-B2/trx.bin": b"c4377-b2-trx",
            f"{hwo.BCMWLAN_DEXT_RELPATH}/PlatformConfig/iOS/aladdink-PlatformConfig.plist": plistlib.dumps({"model": "aladdink"}, fmt=plistlib.FMT_XML),
            f"{hwo.BCMWLAN_DEXT_RELPATH}/PlatformConfig/iOS/geniek-PlatformConfig.plist": plistlib.dumps({"model": "geniek"}, fmt=plistlib.FMT_XML),
        }
        io_records = bytearray(b"\xcf\xfa\xed\xfe" + b"\x00" * 0x1000)
        dext_prefix = f"{hwo.BCMWLAN_DEXT_RELPATH}/"
        for rel, payload in wifi_items.items():
            _write_file(self.boot / rel, payload, mode=0o644)
            key_sha, bound_sha = hwo.sha256_compose_bound(rel[len(dext_prefix) :], payload)
            io_records.extend(key_sha)
            io_records.extend(bound_sha)
        _write_file(self.userland / hwo.BCMWLAN_DEXT_BINARY_RELPATH, bytes(io_records), mode=0o755)
        _write_file(self.userland / f"{hwo.BCMWLAN_DEXT_RELPATH}/Info.plist", b"dext-24-info", mode=0o644)
        _write_file(self.boot / f"{hwo.BLUETOOTH_FIRMWARE_DIR_RELPATH}/BCM4377B2_01.bin", b"bt-fw-bin", mode=0o644)
        _write_file(self.boot / f"{hwo.BLUETOOTH_FIRMWARE_DIR_RELPATH}/BCM4377B2_01.ptb", b"bt-fw-ptb", mode=0o644)
        # 24B156 files that must NEVER be overwritten by 22H390 donor overlay.
        _write_file(self.boot / f"{hwo.BCMWLAN_DEXT_RELPATH}/Firmware/C-4378__s-A1/bad.bin", b"c4378-skip", mode=0o644)
        _write_file(self.boot / f"{hwo.BCMWLAN_DEXT_RELPATH}/com.apple.DriverKit-AppleBCMWLAN", b"22h390-dext-skip", mode=0o755)

        res = prepare_hybrid_bundle(
            self.boot,
            self.userland,
            self.cryptex_os,
            self.stage,
            self.guards,
            liter8_bin=self.mock_liter8,
        )
        overlay = json.loads((self.stage / OVERLAY_MANIFEST_NAME).read_text(encoding="utf-8"))
        self.assertIn("wirelessOverlay", overlay)
        self.assertEqual(overlay["wirelessOverlay"]["wifiFirmwareCount"], 2)
        self.assertEqual(overlay["wirelessOverlay"]["wifiPlatformConfigCount"], 2)
        self.assertEqual(overlay["wirelessOverlay"]["bluetoothFirmwareCount"], 2)
        self.assertEqual(overlay["wirelessOverlay"]["ioFileValidation"]["verifiedCount"], 4)

        donor_rels = {entry["relativePath"] for entry in overlay["donorFiles"]}
        for rel in wifi_items:
            self.assertIn(rel, donor_rels)
            self.assertTrue((self.stage / "donor-overlay" / rel).is_file())
        self.assertNotIn(f"{hwo.BCMWLAN_DEXT_RELPATH}/Firmware/C-4378__s-A1/bad.bin", donor_rels)
        self.assertNotIn(hwo.BCMWLAN_DEXT_BINARY_RELPATH, donor_rels)
        self.assertEqual(res["stagedDonorFiles"], len(overlay["donorFiles"]))
        self.assertTrue(verify_staged_bundle(self.stage)["verified"])

        # CLI --no-wireless-overlay skips wireless collection even when wireless files exist.
        cli_buf = io.StringIO()
        with redirect_stdout(cli_buf):
            rc = hybrid_rootfs.main([
                "donor-overlay",
                "--boot-rootfs", str(self.boot),
                "--userland-rootfs", str(self.userland),
                "--no-wireless-overlay",
                "--check",
            ])
        self.assertEqual(rc, 0)
        self.assertNotIn("wirelessOverlay", json.loads(cli_buf.getvalue()))

        # Mismatched IOFileValidation digest in 24B156 dext fails closed.
        _write_file(self.userland / hwo.BCMWLAN_DEXT_BINARY_RELPATH, b"\xcf\xfa\xed\xfe" + b"\x00" * 0x1000, mode=0o755)
        with self.assertRaisesRegex(HybridRootfsError, "IOFileValidation"):
            build_donor_overlay_manifest(self.boot, self.userland, check_only=True)


class HybridTransplantIncrementalTests(unittest.TestCase):
    def _create_mock_sshrd_env(self, root: Path) -> tuple[Path, dict[str, str], Path]:
        fake_dev = root / "fake-dev-mnt"
        for sub in ("mnt1/usr/lib", "mnt1/usr/local/bin", "mnt2/tmp", "mnt6/Cryptexes"):
            (fake_dev / sub).mkdir(parents=True, exist_ok=True)

        fake_bin = root / "fake_bin"
        fake_bin.mkdir(parents=True, exist_ok=True)

        # Unprivileged host tests cannot chown 0:0; provide no-op chown wrapper on PATH.
        chown_wrapper = fake_bin / "chown"
        chown_wrapper.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        chown_wrapper.chmod(0o755)

        ssh_bin = fake_bin / "mock_ssh.py"
        ssh_bin.write_text(
            f"""#!/usr/bin/env python3
import os
import subprocess
import sys

dev = {str(fake_dev)!r}
cmd = " ".join(sys.argv[1:])
if cmd.strip().startswith("mount "):
    print("/dev/md0 on / (apfs, local, read-only)")
    sys.exit(0)
rewritten = (
    cmd.replace("/mnt1", f"{{dev}}/mnt1")
       .replace("/mnt2", f"{{dev}}/mnt2")
       .replace("/mnt6", f"{{dev}}/mnt6")
)
proc = subprocess.run(["/bin/sh", "-c", rewritten], env=os.environ)
sys.exit(proc.returncode)
""",
            encoding="utf-8",
        )
        ssh_bin.chmod(0o755)

        scp_bin = fake_bin / "mock_scp.py"
        scp_bin.write_text(
            f"""#!/usr/bin/env python3
import shutil
import sys
from pathlib import Path

dev = {str(fake_dev)!r}
src = Path(sys.argv[1])
dst = sys.argv[2]
for prefix in ("/mnt1", "/mnt2", "/mnt6"):
    if dst == prefix or dst.startswith(prefix + "/"):
        dst = dev + dst
        break
Path(dst).parent.mkdir(parents=True, exist_ok=True)
shutil.copy2(src, dst)
""",
            encoding="utf-8",
        )
        scp_bin.chmod(0o755)

        env = os.environ.copy()
        env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
        env["LITER8_SSH_BIN"] = str(ssh_bin)
        env["LITER8_SCP_BIN"] = str(scp_bin)
        env["LITER8_JBROOT_SKIP_UID_CHECK"] = "1"
        return fake_dev, env, fake_bin

    def _run_transplant(self, env: dict[str, str], args: list[str], extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        run_env = {**env, **(extra_env or {})}
        return subprocess.run(
            ["zsh", str(TRANSPLANT_SH), *args],
            cwd=str(REPO_ROOT),
            env=run_env,
            text=True,
            capture_output=True,
        )

    def test_symlink_donor_declarative_pruning_runtime_overlay_sync_cryptex_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_dev, env, _ = self._create_mock_sshrd_env(root)

            # Create valid RootHide jbroot directory name under /mnt2/containers/Bundle/Application.
            # xor of 01,02,03,04,05,06,07 = 00 -> .jbroot-0102030405060700
            jbroot_rel = "containers/Bundle/Application/.jbroot-0102030405060700"
            (fake_dev / "mnt2" / jbroot_rel / "usr/lib/TweakInject").mkdir(parents=True, exist_ok=True)

            # Pre-existing target files/symlinks on System that donor overlay & runtime overlay will replace.
            orig_sym_path = fake_dev / "mnt1/usr/share/firmware/wifi/alias.bin"
            orig_sym_path.parent.mkdir(parents=True, exist_ok=True)
            orig_sym_path.symlink_to("stock_target.bin")

            orig_jetsam = fake_dev / "mnt1/System/Library/LaunchDaemons/com.apple.jetsamproperties.D331p.plist"
            _write_file(orig_jetsam, b"stock-22H390-jetsam", mode=0o644)

            orig_lhook = fake_dev / "mnt1/usr/lib/lhook"
            _write_file(orig_lhook, b"old-lhook-bytes", mode=0o755)

            boot = root / "boot"
            userland = root / "userland"
            cryptex_os = root / "cryptex-os"
            bundle = root / "bundle"
            _write_file(boot / "System/Library/LaunchDaemons/com.apple.jetsamproperties.D331p.plist", b"donor-jetsam-v1", mode=0o644)
            _write_file(boot / "usr/share/firmware/wifi/chip.bin", b"wifi-fw-v1", mode=0o644)
            (boot / "usr/share/firmware/wifi/alias.bin").parent.mkdir(parents=True, exist_ok=True)
            (boot / "usr/share/firmware/wifi/alias.bin").symlink_to("chip.bin")
            (boot / "usr/share/firmware/wifi/new_alias.bin").symlink_to("chip.bin")

            launchd_sha = _write_file(userland / "sbin/launchd", b"launchd-24B156")
            cache_sha = _write_file(userland / "System/Library/xpc/launchd.plist", _make_launchd_cache(2))
            _write_file(
                userland / "System/Library/CoreServices/SystemVersion.plist",
                plistlib.dumps({"ProductVersion": "27.2.1", "ProductBuildVersion": "24B156"}, fmt=plistlib.FMT_XML),
            )
            _write_file(userland / "System/Library/LaunchDaemons/com.apple.jetsamproperties.D431.plist", b"user-d431", mode=0o644)
            _write_file(
                cryptex_os / "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e",
                b"dyld_v1  arm64e\x00" + b"\x22" * 128,
            )
            _write_file(
                cryptex_os / "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e.01",
                b"dyld_v1  arm64e\x00" + b"\x00" * 64,
            )
            guards = {
                "launchdSHA256": launchd_sha,
                "launchdCacheSHA256": cache_sha,
                "launchdCacheDaemonCount": 2,
                "productVersion": "27.2.1",
                "build": "24B156",
            }
            mock_liter8 = _write_mock_liter8(root / "mock-liter8")

            def collect_fw(*_):
                return (
                    {"count": 3},
                    [
                        {
                            "relativePath": "usr/share/firmware/wifi/chip.bin",
                            "sha256": hashlib.sha256(b"wifi-fw-v1").hexdigest(),
                            "size": len(b"wifi-fw-v1"),
                            "category": "wireless_firmware",
                        },
                        {
                            "relativePath": "usr/share/firmware/wifi/alias.bin",
                            "entryType": "symlink",
                            "linkTarget": "chip.bin",
                            "category": "wireless_symlink",
                        },
                        {
                            "relativePath": "usr/share/firmware/wifi/new_alias.bin",
                            "entryType": "symlink",
                            "linkTarget": "chip.bin",
                            "category": "wireless_symlink",
                        },
                    ],
                )

            prepare_hybrid_bundle(
                boot,
                userland,
                cryptex_os,
                bundle,
                guards,
                liter8_bin=mock_liter8,
                extra_collectors={"wirelessOverlay": collect_fw},
            )

            # Build real universal ad-hoc signed runtime binaries for --runtime-dir incremental deployment.
            runtime_dir = root / "runtime-overlay"
            lhook_bin = _make_signed_universal_macho(runtime_dir, "lhook.dylib", b"lhook-v1")
            shim_bin = _make_signed_universal_macho(runtime_dir / "tweaks/TweakInject", "l8roothidehooks.dylib", b"rh-v1")
            _write_file(
                runtime_dir / "tweaks/TweakInject/l8roothidehooks.plist",
                plistlib.dumps({"Filter": {"Executables": ["lsd"]}}, fmt=plistlib.FMT_XML),
                mode=0o644,
            )
            _make_signed_universal_macho(runtime_dir / "tweaks", "libroot.dylib", b"libroot-v1")
            dylib_bin = _make_signed_universal_macho(root / "bins", "l8hybrid27.dylib", b"h27-v1")

            res = self._run_transplant(
                env,
                [
                    "--bundle", str(bundle),
                    "--dylib", str(dylib_bin),
                    "--runtime-dir", str(runtime_dir),
                    "--sync-cryptex",
                ],
                extra_env={"LITER8_JB_MODE": "roothide"},
            )
            self.assertEqual(res.returncode, 0, msg=res.stdout + "\n" + res.stderr)

            # Verify donor files, symlinks, Cryptex, and runtime payloads deployed accurately.
            self.assertEqual(orig_jetsam.read_bytes(), b"donor-jetsam-v1")
            self.assertEqual(os.readlink(orig_sym_path), "chip.bin")
            self.assertEqual(os.readlink(fake_dev / "mnt1/usr/share/firmware/wifi/new_alias.bin"), "chip.bin")
            self.assertEqual((fake_dev / "mnt1/usr/lib/lhook").read_bytes(), lhook_bin.read_bytes())
            self.assertEqual(
                (fake_dev / "mnt2" / jbroot_rel / "usr/lib/TweakInject/l8roothidehooks.dylib").read_bytes(),
                shim_bin.read_bytes(),
            )
            self.assertTrue(
                (fake_dev / "mnt6/Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e.01").is_file()
            )

            # --check must pass immediately after deploy.
            chk = self._run_transplant(
                env,
                [
                    "--bundle", str(bundle),
                    "--dylib", str(dylib_bin),
                    "--runtime-dir", str(runtime_dir),
                    "--check",
                ],
                extra_env={"LITER8_JB_MODE": "roothide"},
            )
            self.assertEqual(chk.returncode, 0, msg=chk.stdout + "\n" + chk.stderr)

            # Corrupt Preboot DSC .01 header -> --check must fail closed.
            mnt6_01 = fake_dev / "mnt6/Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e.01"
            orig_mnt6_01 = mnt6_01.read_bytes()
            mnt6_01.write_bytes(b"corrupted" + orig_mnt6_01[9:])
            chk_bad_dsc = self._run_transplant(
                env,
                ["--bundle", str(bundle), "--check"],
                extra_env={"LITER8_JB_MODE": "roothide"},
            )
            self.assertNotEqual(chk_bad_dsc.returncode, 0)
            self.assertIn("header SHA-256 mismatch", chk_bad_dsc.stderr)
            mnt6_01.write_bytes(orig_mnt6_01)

            # Corrupt runtime TweakInject dylib -> --check must fail closed.
            dev_shim = fake_dev / "mnt2" / jbroot_rel / "usr/lib/TweakInject/l8roothidehooks.dylib"
            dev_shim.write_bytes(b"tampered")
            chk_bad_rt = self._run_transplant(
                env,
                ["--bundle", str(bundle), "--runtime-dir", str(runtime_dir), "--check"],
                extra_env={"LITER8_JB_MODE": "roothide"},
            )
            self.assertNotEqual(chk_bad_rt.returncode, 0)
            self.assertIn("SHA-256 mismatch", chk_bad_rt.stderr)

            # Re-prepare bundle DROPPING chip.bin and new_alias.bin (declarative reconciliation test!).
            prepare_hybrid_bundle(
                boot,
                userland,
                cryptex_os,
                bundle,
                guards,
                liter8_bin=mock_liter8,
                extra_collectors={
                    "wirelessOverlay": lambda *_: (
                        {"count": 1},
                        [
                            {
                                "relativePath": "usr/share/firmware/wifi/alias.bin",
                                "entryType": "symlink",
                                "linkTarget": "chip.bin",
                                "category": "wireless_symlink",
                            }
                        ],
                    )
                },
            )
            reapply = self._run_transplant(
                env,
                ["--bundle", str(bundle), "--runtime-dir", str(runtime_dir)],
                extra_env={"LITER8_JB_MODE": "roothide"},
            )
            self.assertEqual(reapply.returncode, 0, msg=reapply.stdout + "\n" + reapply.stderr)
            # Dropped REMOVE: files/symlinks were cleanly pruned while retained files remain.
            self.assertFalse((fake_dev / "mnt1/usr/share/firmware/wifi/chip.bin").exists())
            self.assertFalse((fake_dev / "mnt1/usr/share/firmware/wifi/new_alias.bin").is_symlink())
            self.assertEqual(os.readlink(orig_sym_path), "chip.bin")
            # Tampered runtime shim was repaired.
            self.assertEqual(dev_shim.read_bytes(), shim_bin.read_bytes())

            # --rollback must restore stock Jetsam plist, stock symlink target, AND stock lhook, while removing new items.
            rb = self._run_transplant(
                env,
                ["--bundle", str(bundle), "--rollback"],
                extra_env={"LITER8_JB_MODE": "roothide"},
            )
            self.assertEqual(rb.returncode, 0, msg=rb.stdout + "\n" + rb.stderr)
            self.assertEqual(orig_jetsam.read_bytes(), b"stock-22H390-jetsam")
            self.assertEqual(os.readlink(orig_sym_path), "stock_target.bin")
            self.assertEqual(orig_lhook.read_bytes(), b"old-lhook-bytes")
            self.assertFalse(dev_shim.exists())
            self.assertFalse((fake_dev / "mnt1/usr/lib/l8hybrid27.dylib").exists())

    def test_runtime_overlay_rejects_ancestor_symlink_under_jbroot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_dev, env, _ = self._create_mock_sshrd_env(root)
            jbroot_dir = fake_dev / "mnt2/containers/Bundle/Application/.jbroot-0102030405060700"
            (jbroot_dir / "usr").mkdir(parents=True, exist_ok=True)
            escape_dir = root / "escaped-lib"
            escape_dir.mkdir(parents=True, exist_ok=True)
            (jbroot_dir / "usr/lib").symlink_to(escape_dir)

            boot = root / "boot"
            userland = root / "userland"
            cryptex_os = root / "cryptex-os"
            bundle = root / "bundle"
            launchd_sha = _write_file(userland / "sbin/launchd", b"launchd-24B156")
            cache_sha = _write_file(userland / "System/Library/xpc/launchd.plist", _make_launchd_cache(1))
            _write_file(
                userland / "System/Library/CoreServices/SystemVersion.plist",
                plistlib.dumps({"ProductVersion": "27.2.1", "ProductBuildVersion": "24B156"}, fmt=plistlib.FMT_XML),
            )
            _write_file(
                cryptex_os / "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e",
                b"dyld_v1  arm64e\x00" + b"\x11" * 128,
            )
            boot.mkdir(parents=True, exist_ok=True)
            prepare_hybrid_bundle(
                boot,
                userland,
                cryptex_os,
                bundle,
                {
                    "launchdSHA256": launchd_sha,
                    "launchdCacheSHA256": cache_sha,
                    "launchdCacheDaemonCount": 1,
                    "productVersion": "27.2.1",
                    "build": "24B156",
                },
            )

            runtime_dir = root / "runtime-overlay"
            _make_signed_universal_macho(runtime_dir / "tweaks", "libroot.dylib", b"libroot")

            res = self._run_transplant(
                env,
                ["--bundle", str(bundle), "--runtime-dir", str(runtime_dir)],
                extra_env={"LITER8_JB_MODE": "roothide"},
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("ancestor", res.stderr)
            self.assertFalse((escape_dir / "libroot.dylib").exists())


class FetchPayloadsOfflineSeedTests(unittest.TestCase):
    def test_offline_ellekit_seed_accepts_verified_deb_and_rejects_tampered_deb(self) -> None:
        real_deb = DEVICE_DIR / "payload-roothide/tweaks/ellekit.deb"
        if not real_deb.is_file():
            self.skipTest("host device/payload-roothide/tweaks/ellekit.deb not populated")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dev = root / "device"
            dev.mkdir()
            (root / "tools").symlink_to(REPO_ROOT / "tools")

            for fname in ("fetch_payloads.sh", "ellekit-roothide.pin", "ellekit.pin", "irisin.pin", "ELLEKIT-LICENSE"):
                shutil.copy2(DEVICE_DIR / fname, dev / fname)
                if fname.endswith(".sh"):
                    (dev / fname).chmod(0o755)

            subprojects = {
                "roothidehooks": ["l8roothidehooks.dylib", "l8roothidehooks.plist"],
                "cfprefshook": ["l8cfprefshook.dylib", "l8cfprefshook.plist"],
                "libroot": ["libroot.dylib"],
                "localauthfix": ["l8localauth.dylib", "l8localauth.plist"],
                "personafix": ["l8persona.dylib", "l8persona.plist"],
                "filesfix": ["l8files.dylib", "l8files.plist"],
                "lsrebuildfix": ["l8lsrebuild.dylib", "l8lsrebuild.plist"],
                "icloudfix": ["l8icloud.dylib", "l8icloud.plist"],
                "cdpfix": ["l8cdp.dylib", "l8cdp.plist"],
                "sepctkd": ["l8ctkd.dylib", "l8ctkd.plist", "l8sepbag"],
                "realactfix": ["l8act.dylib", "l8act.plist"],
                "rebootui": ["l8rebootui.dylib", "l8rebootui.plist"],
            }
            for sub, files in subprojects.items():
                sdir = dev / sub
                sdir.mkdir()
                bsh = sdir / "build.sh"
                bsh.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                bsh.chmod(0o755)
                for fn in files:
                    shutil.copy2(DEVICE_DIR / sub / fn, sdir / fn)

            fake_bin = root / "fake_bin"
            fake_bin.mkdir()
            curl_stub = fake_bin / "curl"
            curl_stub.write_text("#!/bin/sh\nexit 22\n", encoding="utf-8")
            curl_stub.chmod(0o755)

            # Seed pre-staged ellekit.deb with verified SHA-256 and remove build cache.
            staged_deb = dev / "payload-roothide/tweaks/ellekit.deb"
            staged_deb.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(real_deb, staged_deb)

            env = os.environ.copy()
            env["HOME"] = str(root / "empty-home")
            env["XDG_CACHE_HOME"] = str(root / "empty-cache")
            env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
            env["LITER8_JB_MODE"] = "roothide"
            env["LITER8_PKG_MANAGER"] = "irisin"

            res = subprocess.run(
                ["sh", str(dev / "fetch_payloads.sh"), "tweaks"],
                cwd=str(dev),
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(res.returncode, 0, res.stdout + "\n" + res.stderr)
            self.assertIn("seeded ", res.stdout)
            rh_staged = dev / "payload-roothide/tweaks/TweakInject/l8roothidehooks.dylib"
            self.assertTrue(rh_staged.is_file())
            self.assertEqual(
                rh_staged.read_bytes(),
                (DEVICE_DIR / "roothidehooks/l8roothidehooks.dylib").read_bytes(),
            )

            # Tampered staged ellekit.deb must NOT be accepted into payload-roothide/.work when curl fails.
            shutil.rmtree(dev / "payload-roothide/.work", ignore_errors=True)
            rh_staged.unlink()
            staged_deb.write_bytes(b"corrupt-deb-bytes")
            bad = subprocess.run(
                ["sh", str(dev / "fetch_payloads.sh"), "tweaks"],
                cwd=str(dev),
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(bad.returncode, 0, bad.stdout + "\n" + bad.stderr)
            self.assertNotIn("seeded ", bad.stdout)
            self.assertIn("could not reach", bad.stdout + bad.stderr)
            self.assertFalse((dev / "payload-roothide/.work/ellekit_1.2-3_iphoneos-arm64e.deb").exists())
            self.assertFalse(rh_staged.exists())


class FinalizeDpkgAndIrisinTests(unittest.TestCase):
    """Fast /bin/sh-mocked tests for finalize.sh dpkg failure propagation,
    Irisin daemon plist/helper verification, and incremental staged tweak sync.
    """

    def _setup_roothide_finalize_sandbox(self, root: Path, *, with_signed_irisind: bool = False) -> dict[str, object]:
        dev_dir = root / "device"
        tools_dir = root / "tools"
        fake_bin = root / "fake_bin"
        fake_dev_bin = root / "fake_dev_bin"
        dev_root = root / "dev_root"
        for d in (dev_dir, tools_dir, fake_bin, fake_dev_bin, dev_root):
            d.mkdir(parents=True, exist_ok=True)

        for rel in (
            "finalize.sh",
            "askpass-sshpass",
            "irisin.pin",
            "ellekit-roothide.pin",
            "common/jbroot.sh",
            "setup_shell.sh",
            "tweaksign/tweaksign.sh",
            "tweaksign/roothide-fixlinks.sh",
            "tweaksign/liter8-tweaksign.cfg",
            "reboot/l8reboot-wrapper.sh",
        ):
            src = DEVICE_DIR / rel
            dst = dev_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            if src.stat().st_mode & 0o111:
                dst.chmod(0o755)

        for t_src in (REPO_ROOT / "tools").iterdir():
            t_dst = tools_dir / t_src.name
            if not t_dst.exists():
                t_dst.symlink_to(t_src)

        # Create minimal RootHide dev_root tree matching valid .jbroot-0102030405060700.
        jbroot_name = ".jbroot-0102030405060700"
        jbroot = dev_root / "private/var/containers/Bundle/Application" / jbroot_name
        for d in (
            "private/var/dropbear",
            "private/var/mobile/Library/Preferences",
            "private/var/tmp",
            "private/var/root",
            "Applications",
            "usr/local/bin",
        ):
            (dev_root / d).mkdir(parents=True, exist_ok=True)
        (dev_root / "var").symlink_to("private/var")
        (dev_root / "tmp").symlink_to("private/var/tmp")

        for k in ("rsa", "ecdsa", "dss"):
            kf = dev_root / f"private/var/dropbear/dropbear_{k}_host_key"
            kf.write_bytes(b"host-key")
            kf.chmod(0o600)
        (dev_root / "private/var/mobile/jbboot.log").write_text(
            "persona 99 created\nicon read token ready\n", encoding="utf-8"
        )
        (dev_root / "private/var/tmp/sbext.token").write_text("tok", encoding="utf-8")
        (dev_root / "usr/local/bin/l8boot").write_text("#!/bin/sh\n", encoding="utf-8")
        (dev_root / "usr/local/bin/l8boot").chmod(0o755)
        l8reboot_host = DEVICE_DIR / "reboot/l8reboot-wrapper.sh"
        (dev_root / "usr/local/bin/l8reboot").write_text("#!/bin/sh\n", encoding="utf-8")
        (dev_root / "usr/local/bin/l8reboot").chmod(0o755)

        for d in ("bin", "usr/bin", "usr/sbin", "usr/libexec", "sbin", "etc", "usr/lib/ellekit", "usr/lib/TweakInject", "Library/LaunchDaemons", "Applications"):
            (jbroot / d).mkdir(parents=True, exist_ok=True)
        (jbroot / ".jbroot").symlink_to(".")
        (jbroot / ".procursus_strapped").write_bytes(b"")
        (jbroot / ".installed_usbl8r").write_bytes(b"")
        (jbroot / ".thebootstrapped").write_text("5\n", encoding="utf-8")
        (dev_dir / "setup_shell.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (dev_dir / "setup_shell.sh").chmod(0o755)
        (jbroot / "etc/pwd.db").write_bytes(b"pwd-db")
        (jbroot / "etc/spwd.db").write_bytes(b"spwd-db")
        mock_hash = "$6$mocksalt$mockhashvalue/0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdef"
        (jbroot / "etc/master.passwd").write_text(
            f"root:{mock_hash}:0:0::0:0:Admin:/var/root:/usr/bin/zsh\n"
            f"mobile:{mock_hash}:501:501::0:0:Mobile:/var/mobile:/usr/bin/zsh\n",
            encoding="utf-8",
        )
        (jbroot / "etc/profile").write_text(f"export PATH={jbroot}/usr/bin:/bin\n", encoding="utf-8")
        (jbroot / "var/mobile/Library/Preferences").mkdir(parents=True, exist_ok=True)
        (jbroot / "var/mobile/Library").chmod(0o755)
        (jbroot / "var/mobile/Library/Preferences").chmod(0o755)
        (jbroot / "usr/bin/zsh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (jbroot / "usr/bin/zsh").chmod(0o755)
        (jbroot / "bin/sh").write_text("#!/bin/sh\nexec /bin/sh \"$@\"\n", encoding="utf-8")
        (jbroot / "bin/sh").chmod(0o755)

        # Device helper stubs (POSIX sh for speed).
        (jbroot / "usr/bin/lhookctl").write_text("#!/bin/sh\necho 'disabled for this boot'\n", encoding="utf-8")
        (jbroot / "usr/bin/lhookctl").chmod(0o755)
        (jbroot / "usr/bin/killall").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (jbroot / "usr/bin/killall").chmod(0o755)
        (jbroot / "usr/bin/uicache").write_text("#!/bin/sh\n[ \"$1\" = \"-l\" ] && exit 0\nexit 0\n", encoding="utf-8")
        (jbroot / "usr/bin/uicache").chmod(0o755)
        (jbroot / "usr/bin/chown").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (jbroot / "usr/bin/chown").chmod(0o755)
        (jbroot / "usr/bin/chmod").write_text("exec /bin/chmod \"$@\"\n", encoding="utf-8")
        (jbroot / "usr/bin/chmod").chmod(0o755)
        (jbroot / "usr/bin/apt-mark").write_text(
            '#!/bin/sh\nif [ "$1" = "showhold" ]; then echo "$2"; fi\nexit 0\n',
            encoding="utf-8",
        )
        (jbroot / "usr/bin/apt-mark").chmod(0o755)
        (jbroot / "usr/bin/dpkg-deb").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (jbroot / "usr/bin/dpkg-deb").chmod(0o755)
        (jbroot / "usr/bin/ldid").write_text("#!/bin/sh\necho 'CodeDirectory version=20400 flags=0x2(adhoc)'\n", encoding="utf-8")
        (jbroot / "usr/bin/ldid").chmod(0o755)
        (jbroot / "usr/bin/irisin-cli").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (jbroot / "usr/bin/irisin-cli").chmod(0o755)

        # Read irisin.pin to get pinned Irisin deb/app/version values.
        pin_txt = (DEVICE_DIR / "irisin.pin").read_text(encoding="utf-8")
        pin_vars = {}
        for line in pin_txt.splitlines():
            line = line.strip()
            if "=" in line and not line.startswith("#") and line.split("=", 1)[0].isidentifier():
                k, v = line.split("=", 1)
                pin_vars[k] = v.strip().strip('"').strip("'")
        irisin_ver = pin_vars["IRISIN_VER"]
        irisin_deb = f"wiki.qaq.irisin_{irisin_ver}_iphoneos-arm64e.deb"

        # Stage host payload-roothide files using real pinned debs when present.
        pay = dev_dir / "payload-roothide"
        pay.mkdir(parents=True)
        for src_rel, dst_rel in (
            ("payload-roothide/libkrw0-dummy.deb", "libkrw0-dummy.deb"),
            ("payload-roothide/tweaks/ellekit.deb", "tweaks/ellekit.deb"),
            ("payload-roothide/irisin.deb", irisin_deb),
        ):
            src_deb = DEVICE_DIR / src_rel
            dst_deb = pay / dst_rel
            dst_deb.parent.mkdir(parents=True, exist_ok=True)
            if src_deb.is_file():
                shutil.copy2(src_deb, dst_deb)
            else:
                dst_deb.write_bytes(b"deb-payload-" + dst_rel.encode())
        rh_dylib = DEVICE_DIR / "roothidehooks/l8roothidehooks.dylib"
        (pay / "tweaks/TweakInject").mkdir(parents=True)
        for ti_name in ("l8persona", "l8files", "l8lsrebuild", "l8icloud", "l8cdp", "l8localauth", "l8rebootui", "l8cfprefshook"):
            for ext, mode in ((".dylib", 0o755), (".plist", 0o644)):
                s = DEVICE_DIR / f"payload-roothide/tweaks/TweakInject/{ti_name}{ext}"
                if s.is_file():
                    shutil.copy2(s, pay / f"tweaks/TweakInject/{ti_name}{ext}")
                    shutil.copy2(s, jbroot / f"usr/lib/TweakInject/{ti_name}{ext}")
                    (jbroot / f"usr/lib/TweakInject/{ti_name}{ext}").chmod(mode)
        libroot_src = DEVICE_DIR / "libroot/libroot.dylib"
        if libroot_src.is_file():
            shutil.copy2(libroot_src, pay / "tweaks/libroot.dylib")
            shutil.copy2(libroot_src, jbroot / "usr/lib/libroot.dylib")
            (jbroot / "usr/lib/libroot.dylib").chmod(0o755)
        shutil.copy2(rh_dylib, pay / "tweaks/TweakInject/l8roothidehooks.dylib")
        shutil.copy2(DEVICE_DIR / "roothidehooks/l8roothidehooks.plist", pay / "tweaks/TweakInject/l8roothidehooks.plist")

        # Wrap l8reboot binary pin on dev_root so wrapper check succeeds.
        wrapper_sha = hashlib.sha256((DEVICE_DIR / "reboot/l8reboot-wrapper.sh").read_bytes()).hexdigest()
        (dev_root / "private/var/root/.liter8").mkdir(parents=True, exist_ok=True)
        (dev_root / "private/var/root/.liter8/l8reboot.sha256").write_text(wrapper_sha + "\n", encoding="utf-8")
        (jbroot / "usr/bin/l8reboot").write_bytes((DEVICE_DIR / "reboot/l8reboot-wrapper.sh").read_bytes())
        (jbroot / "usr/bin/l8reboot").chmod(0o755)
        (dev_root / "private/var/tmp/.liter8-boot-setup-complete").write_bytes(b"")
        (jbroot / ".liter8-autoenable").write_bytes(b"")
        (jbroot / "Library/dpkg").mkdir(parents=True, exist_ok=True)
        (jbroot / "Library/dpkg/updates").mkdir(parents=True, exist_ok=True)
        (jbroot / "Library/dpkg/status").write_text("", encoding="utf-8")
        (jbroot / "etc/apt/apt.conf.d").mkdir(parents=True, exist_ok=True)

        # Build valid signed universal Mach-O irisin app + real helpers so host + readback checks run authentically.
        real_irisin_app = DEVICE_DIR / "payload-roothide/irisin.app"
        irisin_app = pay / "irisin.app"
        if real_irisin_app.is_dir():
            shutil.copytree(real_irisin_app, irisin_app, symlinks=True)
        else:
            irisin_app.mkdir(parents=True)
            irisin_app.joinpath(".jbroot").symlink_to("../../.jbroot")
            irisin_app.joinpath("Info.plist").write_bytes(
                plistlib.dumps(
                    {
                        "CFBundleExecutable": "irisin",
                        "CFBundleIdentifier": "wiki.qaq.irisin",
                        "IrisinCurrentArchitecture": "iphoneos-arm64e",
                    },
                    fmt=plistlib.FMT_XML,
                )
            )
            irisin_bin_dir = root / "irisin-build"
            irisin_bin_src = irisin_bin_dir / "irisin.c"
            irisin_bin_dir.mkdir(parents=True)
            irisin_bin_src.write_text("int main(void){return 0;}\n", encoding="utf-8")
            irisin_bin = irisin_app / "irisin"
            sdk = subprocess.check_output(["xcrun", "--sdk", "macosx", "--show-sdk-path"], text=True).strip()
            subprocess.run(
                [
                    "clang", "-arch", "arm64", "-arch", "arm64e",
                    "-isysroot", sdk,
                    "-Wl,-rpath,@loader_path/.jbroot/usr/lib",
                    str(irisin_bin_src), "-o", str(irisin_bin),
                ],
                check=True, capture_output=True,
            )
            subprocess.run(["codesign", "-f", "-s", "-", str(irisin_app)], check=True, capture_output=True)
            subprocess.run(["codesign", "-f", "-s", "-", str(irisin_bin)], check=True, capture_output=True)

        # Populate pre-installed ElleKit + Irising/daemon layout on dev_root.
        for ek_name, ek_rel in (
            ("libinjector.dylib", "usr/lib/ellekit/libinjector.dylib"),
            ("MobileSafety.dylib", "usr/lib/ellekit/MobileSafety.dylib"),
            ("libellekit.dylib", "usr/lib/libellekit.dylib"),
        ):
            ek_src = DEVICE_DIR / "payload-roothide/tweaks" / ek_name
            ek_dst = jbroot / ek_rel
            if ek_src.is_file():
                shutil.copy2(ek_src, ek_dst)
            else:
                _make_signed_universal_macho(jbroot, ek_rel, ek_name.encode())
            ek_dst.chmod(0o755)
        (jbroot / "usr/lib/.jbroot").symlink_to("../../.jbroot")
        (jbroot / "usr/lib/ellekit/.jbroot").symlink_to("../../../.jbroot")
        (jbroot / "usr/lib/TweakInject/.jbroot").symlink_to("../../../.jbroot")
        (jbroot / "usr/lib/TweakLoader.dylib").symlink_to("ellekit/libinjector.dylib")
        (jbroot / "usr/lib/TweakInject.dylib").symlink_to("ellekit/libinjector.dylib")
        (jbroot / "usr/lib/libsubstrate.dylib").symlink_to("libellekit.dylib")
        (jbroot / "usr/lib/libhooker.dylib").symlink_to("libellekit.dylib")
        (jbroot / "usr/lib/libblackjack.dylib").symlink_to("libellekit.dylib")
        (jbroot / "Library/Frameworks/CydiaSubstrate.framework").mkdir(parents=True)
        (jbroot / "Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate").symlink_to(
            "../../../usr/lib/libellekit.dylib"
        )
        (jbroot / ".liter8-system-apps-registered").write_bytes(b"")
        (jbroot / ".liter8-autoenable").write_bytes(b"")

        # Install irisin app & signed universal helpers on device (and optionally pad irisind >= 4096B).
        dev_irisin_app = jbroot / "Applications/irisin.app"
        shutil.copytree(irisin_app, dev_irisin_app, symlinks=True)
        (dev_irisin_app / "irisin").chmod(0o755)
        (dev_irisin_app / ".jbroot").unlink()
        (dev_irisin_app / ".jbroot").symlink_to("../../.jbroot")

        plat_ents = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            '<plist version="1.0"><dict><key>platform-application</key><true/></dict></plist>\n'
        )
        for h_rel in ("usr/libexec/irisind", "usr/libexec/irisin-install", "usr/bin/irisin-cli"):
            h_bin = _make_signed_universal_macho(jbroot, h_rel, b"", entitlements_xml=plat_ents)
            h_bin.chmod(0o755)

        if with_signed_irisind:
            (jbroot / "Library/LaunchDaemons/wiki.qaq.irisind.plist").write_text(
                plistlib.dumps(
                    {"Label": "wiki.qaq.irisind", "ProgramArguments": ["/usr/libexec/irisind"]},
                    fmt=plistlib.FMT_XML,
                ).decode("utf-8"),
                encoding="utf-8",
            )

        # Fake dpkg + dpkg-query managing simple marker file, with optional FAILURE trigger.
        dpkg_flag = root / "dpkg_fail.flag"
        dpkg_state = root / "dpkg_installed.txt"
        dpkg_state.write_text(f"ellekit 1.2-3\nlibkrw0-dummy 1.0\nwiki.qaq.irisin hold {irisin_ver}\n", encoding="utf-8")

        (jbroot / "usr/bin/dpkg").write_text(
            f"""#!/bin/sh
if [ "$1" = "-i" ]; then
    if [ -f "{dpkg_flag}" ]; then
        echo "dpkg: error processing archive $2 (--install): simulated error" >&2
        exit 2
    fi
    case "$2" in
        *irisin*) printf 'wiki.qaq.irisin hold {irisin_ver}\\n' >> "{dpkg_state}" ;;
    esac
    exit 0
fi
exit 0
""",
            encoding="utf-8",
        )
        (jbroot / "usr/bin/dpkg").chmod(0o755)
        (jbroot / "usr/bin/dpkg-query").write_text(
            f"""#!/bin/sh
fmt="$2"; pkg="$3"
want_ver=0
case "$fmt" in *Version*) want_ver=1 ;; esac
line=$(grep "^$pkg " "{dpkg_state}" 2>/dev/null | head -n 1 || true)
[ -n "$line" ] || exit 1
if [ "$want_ver" = 1 ]; then
    set -- $line
    eval "echo \\$$#"
    exit 0
fi
case "$line" in
    *" hold "*) echo "hold ok installed" ;;
    *) echo "install ok installed" ;;
esac
exit 0
""",
            encoding="utf-8",
        )
        (jbroot / "usr/bin/dpkg-query").chmod(0o755)

        # Fast POSIX sh fake device binaries and fake SSH/SCP/sshpass.
        (fake_dev_bin / "chown").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (fake_dev_bin / "chown").chmod(0o755)
        (fake_dev_bin / "ps").write_text("#!/bin/sh\necho 'root 42 0.0 0.1 /usr/local/bin/pfwatch'\n", encoding="utf-8")
        (fake_dev_bin / "ps").chmod(0o755)
        (fake_dev_bin / "ls").write_text(
            """#!/bin/sh
has_n=0
for a in "$@"; do
    case "$a" in -*n*) has_n=1 ;; esac
done
if [ "$has_n" = 1 ]; then
    /bin/ls "$@" | /usr/bin/awk '{
        if (NF >= 9 && $3 ~ /^[0-9]+$/ && $4 ~ /^[0-9]+$/) {
            $3 = "0"; $4 = "0";
            if ($0 ~ /var\\/mobile\\/Library/) { $3 = "501"; $4 = "501"; }
        }
        print
    }'
    exit $?
fi
exec /bin/ls "$@"
""",
            encoding="utf-8",
        )
        (fake_dev_bin / "ls").chmod(0o755)

        (fake_bin / "sshpass").write_text('#!/bin/sh\nshift 2\nexec "$@"\n', encoding="utf-8")
        (fake_bin / "sshpass").chmod(0o755)
        (fake_bin / "scp").write_text(
            f"""#!/bin/sh
while [ $# -gt 0 ]; do
    case "$1" in
        -o|-P|-p) shift 2 ;;
        -*) shift ;;
        *) break ;;
    esac
done
src="$1"; dst="${{2#*:}}"
case "$dst" in
    /private/var/*|/var/*|/tmp/*) dst="{dev_root}$dst" ;;
esac
mkdir -p "$(dirname "$dst")"
exec cp "$src" "$dst"
""",
            encoding="utf-8",
        )
        (fake_bin / "scp").chmod(0o755)
        (fake_bin / "ssh").write_text(
            f"""#!/usr/bin/env python3
import os, re, subprocess, sys

dev_root = {str(dev_root)!r}
fake_dev_bin = {str(fake_dev_bin)!r}
args = sys.argv[1:]
i = 0
while i < len(args):
    if args[i] in ("-o", "-p", "-i", "-l", "-F", "-c"):
        i += 2
    elif args[i].startswith("-"):
        i += 1
    else:
        break
cmd = " ".join(args[i + 1 :])
if cmd.strip() == "exit 0":
    sys.exit(0)
if cmd.strip() == "/sbin/mount":
    print("/dev/disk1s1 on / (apfs, local, read-only)")
    print("/dev/disk1s2 on /private/var (apfs, local, journaled)")
    sys.exit(0)

cmd = cmd.replace("/rootfs/var/mobile/jbboot.log", "/var/mobile/jbboot.log")
for prefix in ("/private/var", "/var", "/tmp", "/Applications/Sileo.app", "/usr/local/bin"):
    cmd = re.sub(
        r"(?<![A-Za-z0-9_.-])" + re.escape(prefix) + r"(?=/|\\s|'|$|\\")",
        lambda m: dev_root + m.group(0),
        cmd,
    )
cmd = cmd.replace("/bin/ps aux", f"{{fake_dev_bin}}/ps aux")
env = os.environ.copy()
env["PATH"] = f"{{fake_dev_bin}}:/usr/bin:/bin:/usr/sbin:/sbin"
stdin_data = sys.stdin.buffer.read() if not sys.stdin.isatty() else b""
proc = subprocess.run(["/bin/sh", "-c", cmd], input=stdin_data, env=env)
sys.exit(proc.returncode)
""",
            encoding="utf-8",
        )
        (fake_bin / "ssh").chmod(0o755)

        env = {
            "PATH": f"{fake_bin}:/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": str(root),
            "TMPDIR": str(root / "tmp"),
            "LITER8_JB_MODE": "roothide",
            "LITER8_PKG_MANAGER": "irisin",
        }
        (root / "tmp").mkdir(exist_ok=True)
        return {
            "dev_dir": dev_dir,
            "dev_root": dev_root,
            "jbroot": jbroot,
            "pay": pay,
            "dpkg_flag": dpkg_flag,
            "dpkg_state": dpkg_state,
            "env": env,
        }

    def test_finalize_sync_staged_tweaks_and_dpkg_failure_and_irisin_plist_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            sb = self._setup_roothide_finalize_sandbox(root, with_signed_irisind=True)
            dev_dir = sb["dev_dir"]
            jbroot = sb["jbroot"]
            pay = sb["pay"]
            env = sb["env"]
            dpkg_flag = sb["dpkg_flag"]
            dpkg_state = sb["dpkg_state"]

            assert isinstance(dev_dir, Path) and isinstance(jbroot, Path) and isinstance(pay, Path)
            assert isinstance(env, dict) and isinstance(dpkg_flag, Path) and isinstance(dpkg_state, Path)

            # 1. --check must fail PENDING when device lacks host-staged Track C l8roothidehooks.dylib.
            chk_missing = subprocess.run(
                ["zsh", str(dev_dir / "finalize.sh"), "--check"],
                cwd=str(dev_dir), env=env, text=True, capture_output=True,
            )
            self.assertNotEqual(chk_missing.returncode, 0, chk_missing.stdout + chk_missing.stderr)
            self.assertIn("PENDING:", chk_missing.stdout)
            self.assertIn("l8roothidehooks.dylib", chk_missing.stdout)

            # 2. Apply deploys Track C l8roothidehooks.dylib + verifies SHA-256 readback, then --check passes!
            app_ok = subprocess.run(
                ["zsh", str(dev_dir / "finalize.sh")],
                cwd=str(dev_dir), env=env, text=True, capture_output=True,
            )
            self.assertEqual(app_ok.returncode, 0, app_ok.stdout + "\n" + app_ok.stderr)
            dev_rh = jbroot / "usr/lib/TweakInject/l8roothidehooks.dylib"
            self.assertTrue(dev_rh.is_file())
            self.assertEqual(dev_rh.read_bytes(), (DEVICE_DIR / "roothidehooks/l8roothidehooks.dylib").read_bytes())

            chk_clean = subprocess.run(
                ["zsh", str(dev_dir / "finalize.sh"), "--check"],
                cwd=str(dev_dir), env=env, text=True, capture_output=True,
            )
            self.assertEqual(chk_clean.returncode, 0, chk_clean.stdout + "\n" + chk_clean.stderr)

            # 3. wiki.qaq.irisind.plist containing /var/jb in roothide mode (or missing for >=4096B irisind)
            # fails verify_irisin_helpers in --check cleanly.
            daemon_plist = jbroot / "Library/LaunchDaemons/wiki.qaq.irisind.plist"
            daemon_plist.write_text("<plist><string>/var/jb/usr/libexec/irisind</string></plist>", encoding="utf-8")
            chk_bad_plist = subprocess.run(
                ["zsh", str(dev_dir / "finalize.sh"), "--check"],
                cwd=str(dev_dir), env=env, text=True, capture_output=True,
            )
            self.assertNotEqual(chk_bad_plist.returncode, 0, chk_bad_plist.stdout)

            daemon_plist.unlink()
            chk_no_plist = subprocess.run(
                ["zsh", str(dev_dir / "finalize.sh"), "--check"],
                cwd=str(dev_dir), env=env, text=True, capture_output=True,
            )
            self.assertNotEqual(chk_no_plist.returncode, 0, chk_no_plist.stdout)

            # 4. Non-zero dpkg -i exit status during package install must fail finalize (not masked by tail).
            dpkg_state.write_text("ellekit 1.2-3\nlibkrw0-dummy 1.0\n", encoding="utf-8")
            dpkg_flag.write_text("fail\n", encoding="utf-8")
            bad_dpkg = subprocess.run(
                ["zsh", str(dev_dir / "finalize.sh")],
                cwd=str(dev_dir), env=env, text=True, capture_output=True,
            )
            self.assertNotEqual(bad_dpkg.returncode, 0, bad_dpkg.stdout + bad_dpkg.stderr)
            self.assertIn("failed with status 2", bad_dpkg.stdout + bad_dpkg.stderr)


def _pack_macho_sec(
    sectname: str,
    segname: str,
    addr: int,
    size: int,
    offset: int,
    align_pow2: int = 2,
    flags: int = 0,
) -> bytes:
    return struct.pack(
        "<16s16sQQIIIIIIII",
        sectname.encode("ascii").ljust(16, b"\x00"),
        segname.encode("ascii").ljust(16, b"\x00"),
        addr,
        size,
        offset,
        align_pow2,
        0,
        0,
        flags,
        0,
        0,
        0,
    )


def _pack_macho_seg(
    segname: str,
    vmaddr: int,
    vmsize: int,
    fileoff: int,
    filesize: int,
    maxprot: int,
    initprot: int,
    sections: list[bytes],
    flags: int = 0,
) -> bytes:
    cmdsize = 72 + 80 * len(sections)
    head = struct.pack(
        "<II16sQQQQiiii",
        0x19,  # LC_SEGMENT_64
        cmdsize,
        segname.encode("ascii").ljust(16, b"\x00"),
        vmaddr,
        vmsize,
        fileoff,
        filesize,
        maxprot,
        initprot,
        len(sections),
        flags,
    )
    return head + b"".join(sections)


def _write_minimal_dsc_for_agx(cryptex_root: Path) -> Path:
    """Create a tiny splitless arm64e DSC containing /System/.../AGXMetalA12."""
    dsc_dir = cryptex_root / "System/Library/Caches/com.apple.dyld"
    dsc_dir.mkdir(parents=True, exist_ok=True)
    buf = bytearray(0xC000)
    buf[0:15] = b"dyld_v1  arm64e"
    struct.pack_into("<II", buf, 0x10, 0x200, 2)  # mappingOffset, mappingCount
    struct.pack_into("<Q", buf, 0xE0, 0x180000000)  # sharedRegionStart
    struct.pack_into("<II", buf, 0x138, 0, 0)  # mappingWithSlideCount = 0
    struct.pack_into("<II", buf, 0x188, 0, 0)  # subCacheArrayCount = 0
    struct.pack_into("<II", buf, 0x1C0, 0x240, 1)  # imagesOffset, imagesCount

    # Mappings: RX (0..0x8000) and RO LINKEDIT (0x8000..0xC000)
    struct.pack_into("<QQQII", buf, 0x200, 0x180000000, 0x8000, 0, 5, 5)
    struct.pack_into("<QQQII", buf, 0x220, 0x180008000, 0x4000, 0x8000, 1, 1)

    img_path = b"/System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12\x00"
    struct.pack_into("<QQQII", buf, 0x240, 0x180004000, 0, 0, 0x260, 0)
    buf[0x260:0x260 + len(img_path)] = img_path

    # In-cache Mach-O at file offset 0x4000 (vmaddr 0x180004000)
    text_sec = _pack_macho_sec("__text", "__TEXT", 0x180005000, 4, 0x5000, 2, 0x80000400)
    seg_text = _pack_macho_seg("__TEXT", 0x180004000, 0x4000, 0x4000, 0x4000, 5, 5, [text_sec])
    seg_le = _pack_macho_seg("__LINKEDIT", 0x180008000, 0x4000, 0x8000, 0x100, 1, 1, [])
    lc_sym = struct.pack("<IIIIII", 0x2, 24, 0x8000, 0, 0x8000, 4)
    cmds = seg_text + seg_le + lc_sym
    struct.pack_into(
        "<8I",
        buf,
        0x4000,
        0xFEEDFACF,
        0x0100000C,
        2,
        6,  # MH_DYLIB
        3,
        len(cmds),
        0x80000085,  # MH_DYLIB_IN_CACHE | NOUNDEFS | DYLDLINK | TWOLEVEL
        0,
    )
    buf[0x4020:0x4020 + len(cmds)] = cmds
    struct.pack_into("<I", buf, 0x5000, 0xD65F03C0)  # ret
    buf[0x8000:0x8004] = b"\x00\x00\x00\x00"

    dsc_path = dsc_dir / "dyld_shared_cache_arm64e"
    dsc_path.write_bytes(bytes(buf))
    return dsc_path


def _write_out_of_order_standalone_macho(path: Path) -> None:
    """Create a standalone Mach-O with out-of-order __DATA/__AUTH needing layout fix."""
    # Segments: __TEXT @ 0x0, __AUTH @ 0x8000, __DATA @ 0x4000 (out of VM order!), __LINKEDIT @ 0xC000
    text_sec = _pack_macho_sec("__text", "__TEXT", 0x1000, 4, 0x1000, 2, 0x80000400)
    auth_sec = _pack_macho_sec("__auth_ptr", "__AUTH", 0x8000, 8, 0x4000, 3, 0)
    data_sec = _pack_macho_sec("__data", "__DATA", 0x4000, 8, 0x8000, 3, 0)

    seg_text = _pack_macho_seg("__TEXT", 0x0, 0x4000, 0x0, 0x4000, 5, 5, [text_sec])
    seg_auth = _pack_macho_seg("__AUTH", 0x8000, 0x4000, 0x4000, 0x4000, 3, 3, [auth_sec])
    seg_data = _pack_macho_seg("__DATA", 0x4000, 0x4000, 0x8000, 0x4000, 3, 3, [data_sec])
    # Empty chained fixups payload at fileoff 0xC000 (48 bytes)
    cf_payload = struct.pack("<7I", 0, 28, 44, 44, 0, 1, 0) + struct.pack("<5I", 4, 0, 0, 0, 0)
    seg_le = _pack_macho_seg("__LINKEDIT", 0xC000, 0x4000, 0xC000, len(cf_payload), 1, 1, [])
    lc_cf = struct.pack("<4I", 0x80000034, 16, 0xC000, len(cf_payload))  # LC_DYLD_CHAINED_FIXUPS
    cmds = seg_text + seg_auth + seg_data + seg_le + lc_cf

    buf = bytearray(0xC000 + len(cf_payload))
    struct.pack_into("<8I", buf, 0, 0xFEEDFACF, 0x0100000C, 2, 6, 5, len(cmds), 0x85, 0)
    buf[32:32 + len(cmds)] = cmds
    struct.pack_into("<I", buf, 0x1000, 0xD65F03C0)
    buf[0xC000:0xC000 + len(cf_payload)] = cf_payload
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(buf))


class TrackAMachOIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.boot = self.root / "boot"
        self.userland = self.root / "userland"
        self.cryptex_os = self.root / "cryptex-os"
        self.boot_cryptex_os = self.root / "boot-cryptex-os"
        self.stage = self.root / "bundle"
        self.patch_setup = self.root / "patch_setup.py"

        # Realistic 22H390 layout: AGXMetalA12.bundle has Info.plist + ds.g11p ONLY (no Mach-O in boot OS).
        _write_file(self.boot / "System/Library/Extensions/AGXMetalA12.bundle/Info.plist", b"plist")
        _write_file(self.boot / "System/Library/Extensions/AGXMetalA12.bundle/ds.g11p", b"g11p-firmware")
        _write_file(
            self.boot / "System/Library/LaunchDaemons/com.apple.jetsamproperties.D331.plist",
            b"jetsam-d331",
        )
        _write_file(self.userland / "System/Library/PrivateFrameworks/Setup.framework/Setup", b"setup-24b")
        launchd_sha = _write_file(self.userland / "sbin/launchd", b"launchd-24b")
        cache_sha = _write_file(self.userland / "System/Library/xpc/launchd.plist", _make_launchd_cache(3))
        for i in range(3):
            _write_file(self.userland / f"System/Library/LaunchDaemons/com.apple.d{i}.plist", b"plist")
        _write_file(self.cryptex_os / "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e", b"not-a-real-dsc")
        _write_minimal_dsc_for_agx(self.boot_cryptex_os)

        self.guards = {
            "launchdSHA256": launchd_sha,
            "launchdCacheSHA256": cache_sha,
            "launchdCacheDaemonCount": 3,
        }

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_incomplete_agx_bundle_fails_without_boot_cryptex_and_allows_no_macho_fix_opt_out(self) -> None:
        with self.assertRaisesRegex(HybridRootfsError, "--boot-cryptex-os"):
            prepare_hybrid_bundle(
                self.boot,
                self.userland,
                self.cryptex_os,
                self.stage,
                self.guards,
            )

        opted_out = prepare_hybrid_bundle(
            self.boot,
            self.userland,
            self.cryptex_os,
            self.stage,
            self.guards,
            apply_macho_fixes=False,
        )
        self.assertFalse(opted_out["applyMachoFixes"])
        self.assertNotIn("machoFix", opted_out)
        verified = verify_staged_bundle(self.stage)
        self.assertEqual(verified["machoAuditCount"], 0)

    def test_boot_cryptex_reconstructs_agx_and_repairs_standalone_macho_and_fails_closed(self) -> None:
        # Check-only dry-run validates DSC image presence without writing staging dir.
        dry = prepare_hybrid_bundle(
            self.boot,
            self.userland,
            self.cryptex_os,
            self.stage,
            self.guards,
            boot_cryptex_os=self.boot_cryptex_os,
            check_only=True,
        )
        self.assertTrue(dry["checkOnly"])
        self.assertIn(
            "/System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12",
            dry["machoFix"]["reconstructFromDscTargets"],
        )
        self.assertFalse(self.stage.exists())

        # Include a standalone out-of-order AGXMetalG11 Mach-O to test fix_macho_segment_layout path too.
        _write_out_of_order_standalone_macho(
            self.boot / "System/Library/Extensions/AGXMetalG11.bundle/AGXMetalG11"
        )

        # CLI prepare-bundle --boot-cryptex-os must materialize both reconstructed AGXMetalA12 and repaired G11.
        guards_json = self.root / "guards.json"
        guards_json.write_text(json.dumps(self.guards), encoding="utf-8")
        out = io.StringIO()
        with redirect_stdout(out):
            rc = hybrid_rootfs.main(
                [
                    "prepare-bundle",
                    "--boot-rootfs",
                    str(self.boot),
                    "--userland-rootfs",
                    str(self.userland),
                    "--cryptex-os",
                    str(self.cryptex_os),
                    "--boot-cryptex-os",
                    str(self.boot_cryptex_os),
                    "--staging-dir",
                    str(self.stage),
                    "--guards-json",
                    str(guards_json),
                ]
            )
        self.assertEqual(rc, 0)
        res = json.loads(out.getvalue())
        self.assertEqual(res["machoFix"]["auditedMachOCount"], 2)
        self.assertEqual(len(res["machoFix"]["reconstructedFromDsc"]), 1)
        self.assertEqual(len(res["machoFix"]["repairedStandalone"]), 1)

        staged_agx = self.stage / "donor-overlay/System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12"
        staged_g11p = self.stage / "donor-overlay/System/Library/Extensions/AGXMetalA12.bundle/ds.g11p"
        self.assertTrue(staged_agx.is_file() and not staged_agx.is_symlink())
        self.assertTrue(staged_g11p.is_file() and not staged_g11p.is_symlink())
        self.assertTrue((staged_agx.lstat().st_mode & 0o111) != 0)

        overlay = json.loads((self.stage / "hybrid-overlay-manifest.json").read_text(encoding="utf-8"))
        by_rel = {item["relativePath"]: item for item in overlay["donorFiles"]}
        self.assertEqual(
            by_rel["System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12"]["source"],
            "bootCryptexDSC",
        )
        g11_entry = by_rel["System/Library/Extensions/AGXMetalG11.bundle/AGXMetalG11"]
        self.assertIn("bootSHA256", g11_entry)
        self.assertNotEqual(g11_entry["bootSHA256"], g11_entry["sha256"])

        verified = verify_staged_bundle(self.stage)
        self.assertEqual(verified["machoAuditCount"], 2)

        # Negative: broken Mach-O inside donor-overlay fails verify_staged_bundle even if digest updated.
        broken_bytes = bytearray(staged_agx.read_bytes())
        # Zero out load commands size so header/LC audit fails while keeping MH_MAGIC_64 header.
        struct.pack_into("<I", broken_bytes, 16, 0)
        struct.pack_into("<I", broken_bytes, 20, 0)
        staged_agx.write_bytes(bytes(broken_bytes))
        by_rel["System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12"]["sha256"] = hashlib.sha256(bytes(broken_bytes)).hexdigest()
        by_rel["System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12"]["size"] = len(broken_bytes)
        (self.stage / "hybrid-overlay-manifest.json").write_text(json.dumps(overlay), encoding="utf-8")
        bundle_json = json.loads((self.stage / "hybrid-bundle.json").read_text(encoding="utf-8"))
        bundle_json["donorTotalBytes"] = sum(item["size"] for item in overlay["donorFiles"])
        (self.stage / "hybrid-bundle.json").write_text(json.dumps(bundle_json), encoding="utf-8")
        with self.assertRaisesRegex(HybridRootfsError, "audit"):
            verify_staged_bundle(self.stage)

        # Negative: missing DSC cache rejects cleanly.
        bad_cryptex = self.root / "bad-cryptex"
        bad_cryptex.mkdir()
        with self.assertRaisesRegex(HybridRootfsError, "dyld"):
            prepare_hybrid_bundle(
                self.boot,
                self.userland,
                self.cryptex_os,
                self.root / "stage2",
                self.guards,
                boot_cryptex_os=bad_cryptex,
                check_only=True,
            )


class HybridBoardAssetsBundleVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.boot = self.root / "boot"
        self.userland = self.root / "userland"
        self.cryptex_os = self.root / "cryptex-os"
        self.stage = self.root / "stage"
        self.boot.mkdir()
        self.userland.mkdir()
        self.cryptex_os.mkdir()
        # Minimal valid userland + guards matching other tests.
        launchd_sha = _write_file(self.userland / "sbin/launchd", b"launchd-24B156")
        cache_sha = _write_file(
            self.userland / "System/Library/xpc/launchd.plist",
            _make_launchd_cache(3),
        )
        _write_file(
            self.userland / "System/Library/CoreServices/SystemVersion.plist",
            plistlib.dumps(
                {"ProductVersion": "27.2.1", "ProductBuildVersion": "24B156"},
                fmt=plistlib.FMT_XML,
            ),
        )
        self.guards = {
            "launchdSHA256": launchd_sha,
            "launchdCacheSHA256": cache_sha,
            "launchdCacheDaemonCount": 3,
            "productVersion": "27.2.1",
            "build": "24B156",
        }
        # Minimal cryptex DSC + manifests.
        dsc_dir = self.cryptex_os / "System/Library/Caches/com.apple.dyld"
        _write_file(dsc_dir / "dyld_shared_cache_arm64e", b"dyld_v1   arm64e" + b"\x00" * 64)
        # Minimal AGX bundle so donor overlay runs cleanly.
        _write_file(self.boot / "System/Library/Extensions/AGXMetalA12.bundle/Info.plist", b"plist")
        # Minimal D331p board assets in boot (including IRs/D331p).
        import hybrid_board_assets as hba
        profile = hba.SUPPORTED_BOARDS["D331p"]
        for _, rel in hba.asset_roots_for_board(profile):
            if rel.endswith(".plist") or rel.endswith(".afpp"):
                _write_file(self.boot / rel, f"asset:{rel}".encode("utf-8"))
            else:
                _write_file(self.boot / rel / "sample.bin", f"asset:{rel}".encode("utf-8"))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_verify_staged_bundle_checks_board_assets_consistency(self) -> None:
        prepare_hybrid_bundle(
            self.boot,
            self.userland,
            self.cryptex_os,
            self.stage,
            self.guards,
            apply_macho_fixes=False,
            check_only=False,
        )
        verified = verify_staged_bundle(self.stage)
        self.assertTrue(verified["verified"])

        overlay_path = self.stage / OVERLAY_MANIFEST_NAME
        overlay = json.loads(overlay_path.read_text(encoding="utf-8"))
        self.assertIn("boardAssets", overlay)
        self.assertEqual(overlay["boardAssets"]["board"], "D331p")
        self.assertEqual(overlay["boardAssets"]["selection"], "auto")
        self.assertTrue(overlay["boardAssets"]["included"])
        bundle_doc = json.loads((self.stage / BUNDLE_MANIFEST_NAME).read_text(encoding="utf-8"))
        self.assertEqual(bundle_doc["boardAssets"], overlay["boardAssets"])
        ir_paths = [
            item["relativePath"]
            for item in overlay["donorFiles"]
            if item["category"] == "board-assets-audio"
        ]
        self.assertIn("System/Library/Audio/Tunings/IRs/D331p/sample.bin", ir_paths)
        self.assertIn(
            "System/Library/PrivateFrameworks/SceneIntelligence.framework/h11/sample.bin",
            {item["relativePath"] for item in overlay["donorFiles"]},
        )
        self.assertIn(
            "System/Library/ImagingNetworks/hairnet-v1.H11.espresso.net/sample.bin",
            {item["relativePath"] for item in overlay["donorFiles"]},
        )

        # Negative: tampered boardAssets count fails closed.
        bad_overlay = json.loads(json.dumps(overlay))
        bad_overlay["boardAssets"]["missingCount"] += 1
        overlay_path.write_text(json.dumps(bad_overlay), encoding="utf-8")
        with self.assertRaisesRegex(HybridRootfsError, "boardAssets missingCount"):
            verify_staged_bundle(self.stage)

        # Negative: tampered boardAssets byte total fails closed.
        bad_overlay2 = json.loads(json.dumps(overlay))
        bad_overlay2["boardAssets"]["totalMissingBytes"] += 1
        overlay_path.write_text(json.dumps(bad_overlay2), encoding="utf-8")
        with self.assertRaisesRegex(HybridRootfsError, "boardAssets totalMissingBytes"):
            verify_staged_bundle(self.stage)

        # Negative: unexpected boardAssets category fails closed.
        bad_overlay3 = json.loads(json.dumps(overlay))
        bad_overlay3["boardAssets"]["categories"] = ["camera"]
        overlay_path.write_text(json.dumps(bad_overlay3), encoding="utf-8")
        with self.assertRaisesRegex(HybridRootfsError, "unexpected categories"):
            verify_staged_bundle(self.stage)

    def test_staged_bundle_completes_d331p_capture_sync_base_zoom(self) -> None:
        framework_rel = "System/Library/PrivateFrameworks/CMCapture.framework"
        donor_session = {
            "AVCaptureDevices": [
                {"uniqueName": "Back Camera", "mediaType": "vide"},
                {
                    "uniqueName": "Back Telephoto Camera",
                    "baseCaptureDeviceUniqueName": "Back Camera",
                    "mediaType": "vide",
                },
                {
                    "uniqueName": "Back Dual Camera",
                    "baseCaptureDeviceUniqueName": "Back Camera",
                    "mediaType": "vide",
                    "stillImageDepthDataType": 1,
                    "synchronizedStreamsSwitchOverParameters": {"minFocusDistanceChange": 15},
                    "synchronizedStreamsSlaveFrameRates": {
                        "NominalSlaveFrameRate": 3,
                        "ElevatedSlaveFrameRate": 7,
                    },
                },
            ]
        }
        setup = {
            "TuningParameters": {
                "DefaultSensorIDs": {
                    "PortTypeBack": "0x0403",
                    "PortTypeBackTelephoto": "0x0356",
                },
                "PortTypeBackTelephoto": {
                    "0x0356": {
                        "Calibration": {
                            "defaultFocalLengthWideMicrometers": 4000.0,
                            "defaultFocalLengthTeleMicrometers": 6600.0,
                        }
                    }
                },
            }
        }
        reference = {
            "AVCaptureDevices": [
                {"uniqueName": "Back Camera", "mediaType": "vide"},
                {
                    "uniqueName": "Back Dual Camera",
                    "synchronizedStreamsBaseZoomFactorOverrides": {
                        "PortTypeBackWide": 1.0,
                        "PortTypeBackTelephoto": 1.976,
                    },
                },
            ]
        }
        donor_session_bytes = plistlib.dumps(donor_session, fmt=plistlib.FMT_BINARY)
        _write_file(
            self.boot / framework_rel / "D331p/AVCaptureSession.plist",
            donor_session_bytes,
        )
        _write_file(
            self.boot / framework_rel / "D331p/CameraSetup.plist",
            plistlib.dumps(setup, fmt=plistlib.FMT_BINARY),
        )
        _write_file(
            self.userland / framework_rel / "D431/AVCaptureSession.plist",
            plistlib.dumps(reference, fmt=plistlib.FMT_BINARY),
        )

        prepare_hybrid_bundle(
            self.boot,
            self.userland,
            self.cryptex_os,
            self.stage,
            self.guards,
            apply_macho_fixes=False,
            check_only=False,
        )
        staged_rel = (
            "donor-overlay/System/Library/PrivateFrameworks/CMCapture.framework/"
            "D331p/AVCaptureSession.plist"
        )
        staged_bytes = (self.stage / staged_rel).read_bytes()
        parsed = plistlib.loads(staged_bytes)
        dual = next(
            device
            for device in parsed["AVCaptureDevices"]
            if device.get("uniqueName") == "Back Dual Camera"
        )
        self.assertEqual(
            dual["synchronizedStreamsBaseZoomFactorOverrides"],
            {"PortTypeBackWide": 1.0, "PortTypeBackTelephoto": 2.0},
        )
        self.assertEqual(dual["stillImageDepthDataType"], 1)
        self.assertEqual(
            dual["synchronizedStreamsSwitchOverParameters"]["teleExposureLimitsDisabled"],
            True,
        )

        verified = verify_staged_bundle(self.stage)
        self.assertTrue(verified["verified"])
        overlay = json.loads((self.stage / OVERLAY_MANIFEST_NAME).read_text(encoding="utf-8"))
        entry = next(
            item
            for item in overlay["donorFiles"]
            if item["relativePath"]
            == "System/Library/PrivateFrameworks/CMCapture.framework/D331p/AVCaptureSession.plist"
        )
        self.assertEqual(entry["sha256"], hashlib.sha256(staged_bytes).hexdigest())
        self.assertEqual(
            entry["bootSHA256"], hashlib.sha256(donor_session_bytes).hexdigest()
        )
        self.assertEqual(
            overlay["boardAssets"]["totalMissingBytes"],
            sum(
                item["size"]
                for item in overlay["donorFiles"]
                if item["category"].startswith("board-assets-")
            ),
        )

    def test_staged_bundle_rejects_malformed_d331p_capture_structure(self) -> None:
        framework_rel = "System/Library/PrivateFrameworks/CMCapture.framework"
        bad_session = {
            "AVCaptureDevices": [
                {"uniqueName": "Back Camera", "mediaType": "vide"},
                {
                    "uniqueName": "Back Telephoto Camera",
                    "baseCaptureDeviceUniqueName": "Back Camera",
                    "mediaType": "vide",
                },
                {
                    "uniqueName": "Back Dual Camera",
                    "baseCaptureDeviceUniqueName": "Back Camera",
                    "mediaType": "vide",
                    "synchronizedStreamsSwitchOverParameters": {},
                    "synchronizedStreamsSlaveFrameRates": {},
                    "synchronizedStreamsBaseZoomFactorOverrides": ["unexpected"],
                },
            ]
        }
        _write_file(
            self.boot / framework_rel / "D331p/AVCaptureSession.plist",
            plistlib.dumps(bad_session, fmt=plistlib.FMT_BINARY),
        )
        _write_file(
            self.boot / framework_rel / "D331p/CameraSetup.plist",
            plistlib.dumps(
                {
                    "TuningParameters": {
                        "DefaultSensorIDs": {
                            "PortTypeBack": "0x0403",
                            "PortTypeBackTelephoto": "0x0356",
                        }
                    }
                },
                fmt=plistlib.FMT_BINARY,
            ),
        )
        _write_file(
            self.userland / framework_rel / "D431/AVCaptureSession.plist",
            plistlib.dumps(
                {
                    "AVCaptureDevices": [
                        {
                            "uniqueName": "Back Dual Camera",
                            "synchronizedStreamsBaseZoomFactorOverrides": {
                                "PortTypeBackWide": 1.0,
                                "PortTypeBackTelephoto": 1.976,
                            },
                        }
                    ]
                },
                fmt=plistlib.FMT_BINARY,
            ),
        )
        with self.assertRaisesRegex(HybridRootfsError, "synchronizedStreamsBaseZoomFactorOverrides"):
            prepare_hybrid_bundle(
                self.boot,
                self.userland,
                self.cryptex_os,
                self.stage,
                self.guards,
                apply_macho_fixes=False,
                check_only=False,
            )
        self.assertFalse((self.stage / "donor-overlay").exists())
        self.assertFalse((self.stage / "hybrid-overlay-manifest.json").exists())

    def test_donor_overlay_cli_auto_selects_board_assets(self) -> None:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = hybrid_rootfs.main([
                "donor-overlay",
                "--boot-rootfs", str(self.boot),
                "--userland-rootfs", str(self.userland),
                "--check",
            ])
        self.assertEqual(rc, 0)
        manifest = json.loads(stdout.getvalue())
        self.assertEqual(manifest["boardAssets"]["board"], "D331p")
        self.assertEqual(manifest["boardAssets"]["selection"], "auto")
        self.assertTrue(manifest["boardAssets"]["included"])

    def test_prepare_bundle_cli_auto_selects_board_assets(self) -> None:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = hybrid_rootfs.main([
                "prepare-bundle",
                "--boot-rootfs", str(self.boot),
                "--userland-rootfs", str(self.userland),
                "--cryptex-os", str(self.cryptex_os),
                "--staging-dir", str(self.root / "cli-stage"),
                "--launchd-sha", self.guards["launchdSHA256"],
                "--launchd-cache-sha", self.guards["launchdCacheSHA256"],
                "--launchd-cache-daemons", "3",
                "--product-version", "27.2.1",
                "--build", "24B156",
                "--no-macho-fix",
                "--no-virtualaudio-fix",
                "--check",
            ])
        self.assertEqual(rc, 0)
        result = json.loads(stdout.getvalue())
        self.assertEqual(result["boardAssets"]["board"], "D331p")
        self.assertEqual(result["boardAssets"]["selection"], "auto")

    def test_explicit_board_assets_override_auto_detection(self) -> None:
        import hybrid_board_assets as hba

        for _, rel in hba.asset_roots_for_board(hba.SUPPORTED_BOARDS["D331"]):
            if rel.endswith((".plist", ".afpp")):
                _write_file(self.boot / rel, f"explicit:{rel}".encode())
            else:
                _write_file(self.boot / rel / "explicit.bin", f"explicit:{rel}".encode())

        ambiguous = build_donor_overlay_manifest(self.boot, self.userland, check_only=True)
        self.assertEqual(ambiguous["boardAssets"]["selection"], "skipped")
        self.assertIn("ambiguous", ambiguous["boardAssets"]["reason"])

        overlay = build_donor_overlay_manifest(
            self.boot,
            self.userland,
            board_assets_board="D331",
            check_only=True,
        )
        self.assertEqual(overlay["boardAssets"]["board"], "D331")
        self.assertEqual(overlay["boardAssets"]["selection"], "explicit")
        self.assertTrue(overlay["boardAssets"]["included"])
        paths = {entry["relativePath"] for entry in overlay["donorFiles"]}
        self.assertIn("System/Library/Audio/Tunings/IRs/D331/explicit.bin", paths)
        out = io.StringIO()
        with redirect_stdout(out):
            rc = hybrid_rootfs.main([
                "donor-overlay",
                "--boot-rootfs", str(self.boot),
                "--userland-rootfs", str(self.userland),
                "--board-assets", "D331",
                "--check",
            ])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out.getvalue())["boardAssets"]["selection"], "explicit")

    def test_missing_board_assets_are_recorded_and_warned(self) -> None:
        # A valid board-less boot rootfs produces a visible skip rather than a silent omission.
        no_board_boot = self.root / "no-board-boot"
        no_board_boot.mkdir()
        _write_file(no_board_boot / "System/Library/Extensions/AGXMetalA12.bundle/Info.plist", b"plist")
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            rc = hybrid_rootfs.main([
                "donor-overlay",
                "--boot-rootfs", str(no_board_boot),
                "--userland-rootfs", str(self.userland),
                "--check",
            ])
        self.assertEqual(rc, 0)
        manifest = json.loads(stdout.getvalue())
        self.assertEqual(manifest["boardAssets"]["selection"], "skipped")
        self.assertFalse(manifest["boardAssets"]["included"])
        self.assertIn("pass --board-assets", manifest["boardAssets"]["reason"])
        self.assertIn("board assets skipped", stderr.getvalue())

        bundle = prepare_hybrid_bundle(
            no_board_boot,
            self.userland,
            self.cryptex_os,
            self.root / "skipped-stage",
            self.guards,
            apply_macho_fixes=False,
            include_virtualaudio_fix=False,
        )
        bundle_doc = json.loads((self.root / "skipped-stage" / BUNDLE_MANIFEST_NAME).read_text())
        self.assertEqual(bundle["boardAssets"]["selection"], "skipped")
        self.assertFalse(bundle_doc["boardAssets"]["included"])

    def test_unknown_explicit_board_fails_closed(self) -> None:
        with self.assertRaisesRegex(HybridRootfsError, "Unsupported board"):
            build_donor_overlay_manifest(
                self.boot,
                self.userland,
                board_assets_board="unknown-board",
                check_only=True,
            )


class HybridVideoPluginsOverlayTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.boot = self.root / "boot"
        self.userland = self.root / "userland"
        self.cryptex_os = self.root / "cryptex-os"
        self.stage = self.root / "stage"
        self.boot.mkdir()
        self.userland.mkdir()
        self.cryptex_os.mkdir()

        launchd_sha = _write_file(self.userland / "sbin/launchd", b"launchd-24B156")
        cache_sha = _write_file(
            self.userland / "System/Library/xpc/launchd.plist",
            _make_launchd_cache(3),
        )
        _write_file(
            self.userland / "System/Library/CoreServices/SystemVersion.plist",
            plistlib.dumps(
                {"ProductVersion": "27.2.1", "ProductBuildVersion": "24B156"},
                fmt=plistlib.FMT_XML,
            ),
        )
        self.guards = {
            "launchdSHA256": launchd_sha,
            "launchdCacheSHA256": cache_sha,
            "launchdCacheDaemonCount": 3,
            "productVersion": "27.2.1",
            "build": "24B156",
        }
        dsc_dir = self.cryptex_os / "System/Library/Caches/com.apple.dyld"
        _write_file(dsc_dir / "dyld_shared_cache_arm64e", b"dyld_v1   arm64e" + b"\x00" * 64)
        _write_file(self.boot / "System/Library/Extensions/AGXMetalA12.bundle/Info.plist", b"plist")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_bundle(self, root: Path, name: str, executable: str, tag: bytes) -> None:
        base = root / "System/Library/Video/Plug-Ins" / name
        _write_file(
            base / "Info.plist",
            plistlib.dumps({"CFBundleExecutable": executable, "Tag": tag.decode()}, fmt=plistlib.FMT_BINARY),
        )
        _write_file(base / executable, b"bin-" + tag, mode=0o755)
        _write_file(base / "_CodeSignature/CodeResources", b"sig-" + tag)

    def test_video_plugins_auto_stage_whole_bundles_and_verify(self) -> None:
        self._write_bundle(self.boot, "AppleVideoEncoder.bundle", "AppleVideoEncoder", b"22H390")
        self._write_bundle(self.boot, "AppleMCTF.bundle", "AppleMCTF", b"22H390")
        # Userland differs on both bundles (matching 24B156 vs 22H390).
        self._write_bundle(self.userland, "AppleVideoEncoder.bundle", "AppleVideoEncoder", b"24B156")
        self._write_bundle(self.userland, "AppleMCTF.bundle", "AppleMCTF", b"24B156")

        prepare_hybrid_bundle(
            self.boot,
            self.userland,
            self.cryptex_os,
            self.stage,
            self.guards,
            apply_macho_fixes=False,
            check_only=False,
        )
        verified = verify_staged_bundle(self.stage)
        self.assertTrue(verified["verified"])

        overlay_path = self.stage / OVERLAY_MANIFEST_NAME
        overlay = json.loads(overlay_path.read_text(encoding="utf-8"))
        vp = overlay["videoPlugins"]
        self.assertEqual(vp["stagedBundleCount"], 2)
        self.assertEqual(vp["fileCount"], 6)
        by_rel = {item["relativePath"]: item for item in overlay["donorFiles"]}
        for rel in (
            "System/Library/Video/Plug-Ins/AppleVideoEncoder.bundle/AppleVideoEncoder",
            "System/Library/Video/Plug-Ins/AppleVideoEncoder.bundle/Info.plist",
            "System/Library/Video/Plug-Ins/AppleVideoEncoder.bundle/_CodeSignature/CodeResources",
        ):
            self.assertEqual(by_rel[rel]["category"], "video_encoder_bundle")
        for rel in (
            "System/Library/Video/Plug-Ins/AppleMCTF.bundle/AppleMCTF",
            "System/Library/Video/Plug-Ins/AppleMCTF.bundle/Info.plist",
            "System/Library/Video/Plug-Ins/AppleMCTF.bundle/_CodeSignature/CodeResources",
        ):
            self.assertEqual(by_rel[rel]["category"], "video_plugin_bundle")

        # Verify bundle-level Info.plist came from boot (22H390), not userland (24B156).
        staged_info = plistlib.loads(
            (self.stage / "donor-overlay/System/Library/Video/Plug-Ins/AppleVideoEncoder.bundle/Info.plist").read_bytes()
        )
        self.assertEqual(staged_info["Tag"], "22H390")

        # Negative: tampered videoPlugins fileCount fails closed.
        bad = json.loads(json.dumps(overlay))
        bad["videoPlugins"]["fileCount"] += 1
        overlay_path.write_text(json.dumps(bad), encoding="utf-8")
        with self.assertRaisesRegex(HybridRootfsError, "videoPlugins fileCount"):
            verify_staged_bundle(self.stage)

        # Negative: tampered videoPlugins totalBytes fails closed.
        bad2 = json.loads(json.dumps(overlay))
        bad2["videoPlugins"]["totalBytes"] += 1
        overlay_path.write_text(json.dumps(bad2), encoding="utf-8")
        with self.assertRaisesRegex(HybridRootfsError, "videoPlugins totalBytes"):
            verify_staged_bundle(self.stage)

        # Negative: missing required file in videoPlugins.requiredFiles fails closed.
        bad3 = json.loads(json.dumps(overlay))
        bad3["videoPlugins"]["requiredFiles"].append(
            "System/Library/Video/Plug-Ins/AppleVideoEncoder.bundle/MissingExec"
        )
        overlay_path.write_text(json.dumps(bad3), encoding="utf-8")
        with self.assertRaisesRegex(HybridRootfsError, "missing required staged files"):
            verify_staged_bundle(self.stage)

    def test_video_plugins_opt_out_identical_and_negative_guards(self) -> None:
        # Absent in boot: auto skips; --video-plugins fails closed.
        auto_absent = build_donor_overlay_manifest(self.boot, self.userland, check_only=True)
        self.assertNotIn("videoPlugins", auto_absent)
        with self.assertRaisesRegex(HybridRootfsError, "missing System/Library/Video/Plug-Ins/AppleVideoEncoder.bundle"):
            build_donor_overlay_manifest(
                self.boot, self.userland, include_video_plugins=True, check_only=True
            )

        # Identical bundles are not redundantly staged; --no-video-plugins omits section.
        self._write_bundle(self.boot, "AppleVideoEncoder.bundle", "AppleVideoEncoder", b"same")
        self._write_bundle(self.userland, "AppleVideoEncoder.bundle", "AppleVideoEncoder", b"same")
        ident = build_donor_overlay_manifest(self.boot, self.userland, check_only=True)
        self.assertEqual(ident["videoPlugins"]["stagedBundleCount"], 0)
        self.assertEqual(ident["videoPlugins"]["fileCount"], 0)
        self.assertEqual(ident["videoPlugins"]["bundles"][0]["status"], "identical")
        opt_out = build_donor_overlay_manifest(
            self.boot, self.userland, include_video_plugins=False, check_only=True
        )
        self.assertNotIn("videoPlugins", opt_out)

        # Traversal CFBundleExecutable fails closed.
        bad_boot = self.root / "bad-boot"
        _write_file(bad_boot / "System/Library/Extensions/AGXMetalA12.bundle/Info.plist", b"plist")
        _write_file(
            bad_boot / "System/Library/Video/Plug-Ins/AppleVideoEncoder.bundle/Info.plist",
            plistlib.dumps({"CFBundleExecutable": "../escape"}, fmt=plistlib.FMT_BINARY),
        )
        with self.assertRaisesRegex(HybridRootfsError, "invalid CFBundleExecutable"):
            build_donor_overlay_manifest(bad_boot, self.userland, check_only=True)

        # Missing CFBundleExecutable target fails closed.
        bad_boot2 = self.root / "bad-boot2"
        _write_file(bad_boot2 / "System/Library/Extensions/AGXMetalA12.bundle/Info.plist", b"plist")
        _write_file(
            bad_boot2 / "System/Library/Video/Plug-Ins/AppleVideoEncoder.bundle/Info.plist",
            plistlib.dumps({"CFBundleExecutable": "AppleVideoEncoder"}, fmt=plistlib.FMT_BINARY),
        )
        with self.assertRaisesRegex(HybridRootfsError, "missing System/Library/Video/Plug-Ins/AppleVideoEncoder.bundle/AppleVideoEncoder"):
            build_donor_overlay_manifest(bad_boot2, self.userland, check_only=True)

        # CLI --video-plugins / --no-video-plugins flags work cleanly.
        cli_buf = io.StringIO()
        with redirect_stdout(cli_buf):
            rc = hybrid_rootfs.main([
                "donor-overlay",
                "--boot-rootfs", str(self.boot),
                "--userland-rootfs", str(self.userland),
                "--no-video-plugins",
                "--check",
            ])
        self.assertEqual(rc, 0)
        self.assertNotIn("videoPlugins", json.loads(cli_buf.getvalue()))


if __name__ == "__main__":
    unittest.main(verbosity=2)
