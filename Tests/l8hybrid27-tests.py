#!/usr/bin/env python3
"""Host self-tests, source invariants, and iPhoneOS SDK build checks for l8hybrid27."""

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HYBRID_DIR = ROOT / "device/hybrid27fix"
SRC = HYBRID_DIR / "l8hybrid27.c"
BUILD_SH = HYBRID_DIR / "build.sh"
README = HYBRID_DIR / "README.md"
TOOLS_LDID = ROOT / "tools/ldid_macosx_arm64"


def resolve_ios_sdk() -> str | None:
    env_sdk = os.environ.get("LITER8_IOS_SDK", "").strip()
    if env_sdk:
        return env_sdk if Path(env_sdk).is_dir() else None
    result = subprocess.run(
        ["xcrun", "--sdk", "iphoneos", "--show-sdk-path"],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        return None
    sdk = result.stdout.strip()
    return sdk if sdk and Path(sdk).is_dir() else None


def resolve_ldid() -> str:
    if TOOLS_LDID.exists():
        try:
            probe = subprocess.run([str(TOOLS_LDID), "-v"], capture_output=True, text=True)
        except OSError:
            probe = None
        if probe is not None and "Link Identity Editor" in (probe.stdout + probe.stderr):
            return str(TOOLS_LDID)
    which_ldid = shutil.which("ldid")
    if which_ldid:
        return which_ldid
    raise RuntimeError("No working ldid binary found")


class L8Hybrid27Tests(unittest.TestCase):
    def test_01_build_sh_host_test_only_passes(self) -> None:
        self.assertTrue(os.access(BUILD_SH, os.X_OK), "build.sh must be executable")
        self.assertTrue(README.is_file(), "device/hybrid27fix/README.md must exist")

        syntax = subprocess.run(["sh", "-n", str(BUILD_SH)], capture_output=True, text=True)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

        dylib = HYBRID_DIR / "l8hybrid27.dylib"
        existed_before = dylib.exists()

        res = subprocess.run(
            ["bash", str(BUILD_SH), "--host-test-only"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(
            res.returncode,
            0,
            f"build.sh --host-test-only failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
        )
        self.assertIn("PASS: all l8hybrid27 host tests passed", res.stdout)
        for expected_check in (
            "marker absent: product_type returns stock ENOENT",
            "marker absent: hw.mempath read returns stock ENOENT",
            "marker absent: IOConnectCallScalarMethod does not retry 5->4",
            "stock succeeds: product_type untouched",
            "product_type size query (oldp == NULL) -> len 11",
            "product_type short buffer -> ENOMEM + required len 11",
            "product_type full buffer -> iPhone12,5 + NUL",
            "custom product override N104 honored",
            "64-byte oversized product override falls back to iPhone12,5",
            "hw.mempath read-only synthesizes \"1\" (CTLTYPE_STRING)",
            "hw.mempath write (24A446 launchd path) succeeds",
            "unrelated sysctl preserves ENOENT untouched",
            "IOConnectCallScalarMethod AKS 5->4 retries once and succeeds",
            "IOConnectCallMethod AKS service-conforms 5->4 retries and succeeds",
            "IOConnectCallMethod 22H390 mode 5->4->3 succeeds",
            "IOConnectCallScalarMethod 22H390 mode 5->4->3 preserves outputCnt",
            "AKS all counts rejected returns kIOReturnBadArgument (bounded)",
            "non-AKS client is NOT retried",
            "inputCnt == 6 is NOT retried",
            "non-kIOReturnBadArgument error is NOT retried",
            "IOMFB SwapEnd struct 0x6e0->0x514 translates and succeeds",
            "IOMFB SwapEnd via IOConnectCallMethod (service-conforms) succeeds",
            "IOMFB SwapEnd non-IOMFB client is NOT retried",
            "IOMFB SwapEnd wrong size (0x400) is NOT retried",
            "marker removed: IOMFB SwapEnd stock pass-through",
        ):
            self.assertIn(expected_check, res.stdout)

        if not existed_before:
            self.assertFalse(
                dylib.exists(),
                "--host-test-only must not create device/hybrid27fix/l8hybrid27.dylib",
            )

    def test_02_source_invariants(self) -> None:
        src_text = SRC.read_text()
        no_comments = re.sub(r"/\*.*?\*/", "", src_text, flags=re.DOTALL)
        no_comments = re.sub(r"//.*", "", no_comments)

        self.assertNotIn("MSHookFunction", no_comments)
        self.assertNotIn("EKHook", no_comments)
        self.assertNotIn("Foundation.h", no_comments)
        self.assertNotIn("@interface", no_comments)
        self.assertNotIn("@implementation", no_comments)
        self.assertNotIn("vm_protect", no_comments)
        self.assertNotIn("dynamic_lookup", no_comments)

        self.assertIn("DYLD_INTERPOSE", no_comments)
        self.assertIn("__DATA,__interpose", no_comments)
        self.assertIn('"/private/var/jb/.liter8-hybrid27"', no_comments)
        self.assertIn('"/usr/lib/.liter8-hybrid27-pid1"', no_comments)
        self.assertIn('"/private/var/jb/.liter8-hybrid27-product"', no_comments)
        self.assertIn('"iPhone12,5"', no_comments)
        self.assertIn('"hw.jetsam_properties_product_type"', no_comments)
        self.assertIn('"hw.mempath"', no_comments)
        self.assertIn('"AppleKeyStore"', no_comments)
        self.assertIn('"AppleKeyStoreUserClient"', no_comments)
        self.assertIn('"IOMobileFramebuffer"', no_comments)
        self.assertIn('"IOMobileFramebufferUserClient"', no_comments)

        # Test override env vars must only appear inside LITER8_HYBRID27_TEST blocks.
        parts = no_comments.split("#ifdef LITER8_HYBRID27_TEST")
        self.assertGreaterEqual(len(parts), 2)
        self.assertNotIn("LITER8_HYBRID27_MARKER_PATH", parts[0])
        self.assertNotIn("LITER8_HYBRID27_PRODUCT_PATH", parts[0])
        if "#else" in parts[1]:
            prod_mid = parts[1].split("#else", 1)[1]
            self.assertNotIn("LITER8_HYBRID27_MARKER_PATH", prod_mid)
            self.assertNotIn("LITER8_HYBRID27_PRODUCT_PATH", prod_mid)

    def test_03_ios_sdk_build_and_signature(self) -> None:
        sdk = resolve_ios_sdk()
        if sdk is None:
            self.skipTest("iPhoneOS SDK unavailable (set LITER8_IOS_SDK or install Xcode)")

        with tempfile.TemporaryDirectory(prefix="l8-hybrid27-sdk-") as tmp:
            stage = Path(tmp)
            stage_fix = stage / "device/hybrid27fix"
            stage_tools = stage / "tools"
            stage_fix.mkdir(parents=True)
            stage_tools.mkdir(parents=True)

            for item in HYBRID_DIR.iterdir():
                if item.name.endswith(".dylib"):
                    continue
                shutil.copy2(item, stage_fix / item.name)
            if TOOLS_LDID.exists():
                shutil.copy2(TOOLS_LDID, stage_tools / TOOLS_LDID.name)

            build_res = subprocess.run(
                ["bash", str(stage_fix / "build.sh")],
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                build_res.returncode,
                0,
                f"build.sh failed:\nSTDOUT:\n{build_res.stdout}\nSTDERR:\n{build_res.stderr}",
            )

            built = stage_fix / "l8hybrid27.dylib"
            self.assertTrue(built.is_file(), "build.sh did not produce l8hybrid27.dylib")

            archs = subprocess.check_output(["lipo", "-archs", str(built)], text=True).split()
            self.assertEqual(sorted(archs), ["arm64", "arm64e"])

            cs_dv = subprocess.run(
                ["codesign", "-dv", str(built)], capture_output=True, text=True
            )
            cs_text = cs_dv.stdout + cs_dv.stderr
            self.assertEqual(cs_dv.returncode, 0, cs_text)
            self.assertIn("flags=0x2(adhoc)", cs_text)
            self.assertIn("Identifier=com.liter8.l8hybrid27", cs_text)

            cs_v = subprocess.run(
                ["codesign", "-v", str(built)], capture_output=True, text=True
            )
            self.assertEqual(cs_v.returncode, 0, cs_v.stdout + cs_v.stderr)

            all_strings = subprocess.check_output(["strings", "-a", str(built)], text=True)
            self.assertNotIn("LITER8_HYBRID27_MARKER_PATH", all_strings)
            self.assertNotIn("LITER8_HYBRID27_PRODUCT_PATH", all_strings)
            self.assertNotIn("LITER8_HYBRID27_TEST", all_strings)

            ldid = resolve_ldid()
            for arch in ("arm64", "arm64e"):
                slice_path = stage / f"l8hybrid27.{arch}.dylib"
                subprocess.run(
                    ["lipo", "-thin", arch, str(built), "-output", str(slice_path)],
                    check=True,
                )
                ent_raw = subprocess.check_output([ldid, "-e", str(slice_path)], text=True)
                self.assertEqual(ent_raw.strip(), "")

                install_lines = subprocess.check_output(
                    ["otool", "-arch", arch, "-D", str(built)], text=True
                ).splitlines()
                self.assertEqual(install_lines[-1].strip(), "/usr/lib/l8hybrid27.dylib")

                linked = subprocess.check_output(
                    ["otool", "-arch", arch, "-L", str(built)], text=True
                )
                self.assertIn("/System/Library/Frameworks/IOKit.framework/", linked)
                self.assertIn("/usr/lib/libSystem.B.dylib", linked)
                for forbidden_fw in ("Foundation", "UIKit", "CoreFoundation", "libobjc"):
                    self.assertNotIn(forbidden_fw, linked)

                load_cmds = subprocess.check_output(
                    ["otool", "-arch", arch, "-l", str(built)], text=True
                )
                self.assertIn("sectname __interpose", load_cmds)

                sym_meta = subprocess.check_output(
                    ["nm", "-arch", arch, "-m", str(built)], text=True
                )
                self.assertNotIn("dynamically looked up", sym_meta)

                imports = set(
                    subprocess.check_output(
                        ["nm", "-arch", arch, "-u", str(built)], text=True
                    ).splitlines()
                )
                for forbidden_imp in ("_getenv", "_MSHookFunction", "_EKHook", "_vm_protect", "_mach_vm_protect"):
                    self.assertNotIn(forbidden_imp, imports)


if __name__ == "__main__":
    unittest.main(verbosity=2)
