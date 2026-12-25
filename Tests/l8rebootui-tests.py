#!/usr/bin/env python3
"""Host self-tests, plist/source invariants, and iPhoneOS SDK build tests for device/rebootui/l8rebootui."""

import os
import plistlib
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
REBOOTUI_DIR = ROOT / "device/rebootui"
SRC = REBOOTUI_DIR / "l8rebootui.m"
PLIST = REBOOTUI_DIR / "l8rebootui.plist"
BUILD_SH = REBOOTUI_DIR / "build.sh"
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


class L8RebootUIHostTests(unittest.TestCase):
    def test_01_build_sh_host_test_only_passes(self) -> None:
        self.assertTrue(os.access(BUILD_SH, os.X_OK), "build.sh must be executable")
        syntax = subprocess.run(["sh", "-n", str(BUILD_SH)], capture_output=True, text=True)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

        dylib = REBOOTUI_DIR / "l8rebootui.dylib"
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
        self.assertIn("PASS: all l8rebootui host tests passed", res.stdout)
        self.assertIn(
            "Preferences + writable dir installs all three PSGGeneralController hooks ok",
            res.stdout,
        )
        self.assertIn(
            "iOS 27 stub + missing SwiftUI CV class installs zero hooks and logs error ok",
            res.stdout,
        )
        self.assertIn(
            "iOS 27 stub + missing didMoveToWindow fails closed all-or-nothing ok",
            res.stdout,
        )
        self.assertIn(
            "iOS 27 stub + mismatched SwiftUI selector signature fails closed all-or-nothing ok",
            res.stdout,
        )
        self.assertIn(
            "iOS 27 stub selects swiftui-collectionview backend and latches hooks ok",
            res.stdout,
        )
        self.assertIn(
            "General SwiftUI CV attaches inset-grouped card matching cell metrics and logs ok",
            res.stdout,
        )
        if not existed_before:
            self.assertFalse(dylib.exists(), "--host-test-only must not create l8rebootui.dylib")

    def test_02_filter_plist_strict_preferences_only(self) -> None:
        lint = subprocess.run(["plutil", "-lint", str(PLIST)], capture_output=True, text=True)
        self.assertEqual(lint.returncode, 0, lint.stdout + lint.stderr)

        parsed = plistlib.loads(PLIST.read_bytes())
        self.assertEqual(parsed, {"Filter": {"Executables": ["Preferences"]}})

        raw = PLIST.read_text()
        self.assertNotIn("com.apple.Foundation", raw)
        self.assertNotIn("SpringBoard", raw)
        self.assertNotIn("coreauthd", raw)

    def test_03_build_sh_rejects_broad_or_bad_plist(self) -> None:
        bad_plists = [
            {"Filter": {"Executables": ["Preferences", "SpringBoard"]}},
            {"Filter": {"Bundles": ["com.apple.Foundation"]}},
            {"Filter": {"Executables": []}},
        ]
        for bad in bad_plists:
            with tempfile.TemporaryDirectory(prefix="l8-rebootui-plist-") as tmp:
                stage = Path(tmp) / "device/rebootui"
                stage.mkdir(parents=True)
                shutil.copy2(SRC, stage / SRC.name)
                shutil.copy2(BUILD_SH, stage / BUILD_SH.name)
                (stage / PLIST.name).write_bytes(plistlib.dumps(bad))

                res = subprocess.run(
                    ["bash", str(stage / BUILD_SH.name), "--host-test-only"],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(res.returncode, 0, f"expected plist rejection for {bad}")

    def test_04_source_invariants(self) -> None:
        src_text = SRC.read_text()
        no_comments = re.sub(r"/\*.*?\*/", "", src_text, flags=re.DOTALL)
        no_comments = re.sub(r"//.*", "", no_comments)

        self.assertIsNone(re.search(r"\breboot\s*\(", no_comments))
        self.assertIsNone(re.search(r"\breboot3\s*\(", no_comments))
        self.assertIsNone(re.search(r"\bkill\s*\(", no_comments))
        self.assertIsNone(re.search(r"\bsystem\s*\(", no_comments))
        self.assertIsNone(re.search(r"\bpopen\s*\(", no_comments))
        self.assertNotIn("__interpose", src_text)
        self.assertNotIn("dynamic_lookup", src_text)
        self.assertNotIn("MSHookFunction", src_text)
        self.assertNotRegex(no_comments, r"\b(?:0x48|0x4C)\b")

        self.assertIn('"/private/var/mobile/.liter8-reboot-request"', no_comments)
        self.assertIn('"/private/var/mobile/.liter8-jetsam-request"', no_comments)
        self.assertIn("lhook_jetsam_read_at", no_comments)
        self.assertIn("l8_jbroot_from_dso", no_comments)
        self.assertIn("objc_addLoadImageFunc", no_comments)
        self.assertIn("class_getInstanceMethod", no_comments)
        self.assertIn("method_setImplementation", no_comments)
        self.assertIn("_TtC7SwiftUI30UpdateCoalescingCollectionView", no_comments)
        self.assertIn("backend=legacy", no_comments)
        self.assertIn("backend=swiftui-collectionview", no_comments)
        self.assertIn("backend=none", no_comments)
        self.assertIn("missing; not hooked", no_comments)
        self.assertNotRegex(src_text, r'(?m)^\s*#\s*import\s+[<"](?:UIKit|Preferences|GeneralSettingsUI|PreferencesUI|LocalAuthentication|SwiftUI|CoreGraphics|QuartzCore)')

        build_text = BUILD_SH.read_text()
        self.assertIn('-I "$BASE/../common"', build_text)
        self.assertIn('-I "$BASE/../launchdhook"', build_text)
        self.assertIn("-framework Foundation", build_text)
        for forbidden_fw in ("UIKit", "Preferences", "GeneralSettingsUI", "PreferencesUI", "LocalAuthentication"):
            self.assertIn(forbidden_fw, build_text)

    def test_05_ios_sdk_build_sh_and_signature(self) -> None:
        sdk = resolve_ios_sdk()
        if sdk is None:
            self.skipTest("iPhoneOS SDK unavailable (set LITER8_IOS_SDK or install Xcode)")

        with tempfile.TemporaryDirectory(prefix="l8-rebootui-sdk-") as tmp:
            stage = Path(tmp)
            stage_ui = stage / "device/rebootui"
            stage_tools = stage / "tools"
            stage_ui.mkdir(parents=True)
            stage_tools.mkdir(parents=True)
            (stage / "device/common").mkdir(parents=True)
            (stage / "device/launchdhook").mkdir(parents=True)
            shutil.copy2(ROOT / "device/common/l8_jbroot.h", stage / "device/common/l8_jbroot.h")
            shutil.copy2(ROOT / "device/launchdhook/lhook_jetsam.h", stage / "device/launchdhook/lhook_jetsam.h")

            for item in REBOOTUI_DIR.iterdir():
                if item.name.endswith(".dylib"):
                    continue
                shutil.copy2(item, stage_ui / item.name)
            if TOOLS_LDID.exists():
                shutil.copy2(TOOLS_LDID, stage_tools / TOOLS_LDID.name)

            build_res = subprocess.run(
                [str(stage_ui / "build.sh")],
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                build_res.returncode,
                0,
                f"build.sh failed:\nSTDOUT:\n{build_res.stdout}\nSTDERR:\n{build_res.stderr}",
            )

            built = stage_ui / "l8rebootui.dylib"
            self.assertTrue(built.is_file(), "build.sh did not produce l8rebootui.dylib")

            archs = subprocess.check_output(["lipo", "-archs", str(built)], text=True).split()
            self.assertEqual(sorted(archs), ["arm64", "arm64e"])

            cs_dv = subprocess.run(
                ["codesign", "-dv", str(built)], capture_output=True, text=True
            )
            cs_text = cs_dv.stdout + cs_dv.stderr
            self.assertEqual(cs_dv.returncode, 0, cs_text)
            self.assertIn("flags=0x2(adhoc)", cs_text)
            self.assertIn("Identifier=com.liter8.l8rebootui", cs_text)

            cs_v = subprocess.run(
                ["codesign", "-v", str(built)], capture_output=True, text=True
            )
            self.assertEqual(cs_v.returncode, 0, cs_v.stdout + cs_v.stderr)

            cs_ent = subprocess.run(
                ["codesign", "-d", "--entitlements", ":-", str(built)],
                capture_output=True,
                text=True,
            )
            self.assertNotIn("get-task-allow", cs_ent.stdout)
            self.assertNotIn("task_for_pid-allow", cs_ent.stdout)

            all_strings = subprocess.check_output(["strings", "-a", str(built)], text=True)
            self.assertNotIn("L8_REBOOTUI_REQUEST_PATH", all_strings)
            self.assertNotIn("LITER8_REBOOTUI_JETSAM_REQUEST_PATH", all_strings)
            self.assertNotIn("LITER8_REBOOTUI_JETSAM_CONFIG_PATH", all_strings)
            self.assertIn("_TtC7SwiftUI30UpdateCoalescingCollectionView", all_strings)
            self.assertIn("backend=swiftui-collectionview", all_strings)
            self.assertIn("backend=legacy", all_strings)

            ldid = resolve_ldid()
            for arch in ("arm64", "arm64e"):
                slice_path = stage / f"l8rebootui.{arch}.dylib"
                subprocess.run(
                    ["lipo", "-thin", arch, str(built), "-output", str(slice_path)],
                    check=True,
                )
                ent_raw = subprocess.check_output([ldid, "-e", str(slice_path)], text=True)
                self.assertEqual(ent_raw.strip(), "", f"{arch} slice carries entitlements: {ent_raw!r}")

                install_lines = subprocess.check_output(
                    ["otool", "-arch", arch, "-D", str(built)], text=True
                ).splitlines()
                self.assertEqual(
                    install_lines[-1].strip(),
                    "/var/jb/usr/lib/TweakInject/l8rebootui.dylib",
                )

                linked = subprocess.check_output(
                    ["otool", "-arch", arch, "-L", str(built)], text=True
                )
                self.assertIn(
                    "/System/Library/Frameworks/Foundation.framework/Foundation",
                    linked,
                )
                for forbidden_fw in (
                    "UIKit",
                    "Preferences",
                    "GeneralSettingsUI",
                    "PreferencesUI",
                    "LocalAuthentication",
                    "SwiftUI",
                    "CoreGraphics",
                    "QuartzCore",
                ):
                    self.assertNotIn(forbidden_fw, linked)

                load_cmds = subprocess.check_output(
                    ["otool", "-arch", arch, "-l", str(built)], text=True
                )
                self.assertNotIn("__interpose", load_cmds)

                sym_meta = subprocess.check_output(
                    ["nm", "-arch", arch, "-m", str(built)], text=True
                )
                self.assertNotIn("dynamically looked up", sym_meta)

                imports = set(
                    subprocess.check_output(
                        ["nm", "-arch", arch, "-u", str(built)], text=True
                    ).splitlines()
                )
                self.assertNotIn("_reboot", imports)
                self.assertNotIn("_reboot3", imports)
                self.assertNotIn("_kill", imports)

            # RootHide mode builds with @rpath/l8rebootui.dylib install_name on both slices.
            rh_env = os.environ.copy()
            rh_env["LITER8_JB_MODE"] = "roothide"
            rh_res = subprocess.run(
                [str(stage_ui / "build.sh")],
                capture_output=True,
                text=True,
                env=rh_env,
            )
            self.assertEqual(
                rh_res.returncode,
                0,
                f"roothide build.sh failed:\nSTDOUT:\n{rh_res.stdout}\nSTDERR:\n{rh_res.stderr}",
            )
            for arch in ("arm64", "arm64e"):
                install_lines = subprocess.check_output(
                    ["otool", "-arch", arch, "-D", str(built)], text=True
                ).splitlines()
                self.assertEqual(
                    install_lines[-1].strip(),
                    "@rpath/l8rebootui.dylib",
                )

            # Invalid LITER8_JB_MODE fails closed.
            bad_env = os.environ.copy()
            bad_env["LITER8_JB_MODE"] = "invalid-mode"
            bad_res = subprocess.run(
                [str(stage_ui / "build.sh")],
                capture_output=True,
                text=True,
                env=bad_env,
            )
            self.assertNotEqual(bad_res.returncode, 0)
            self.assertIn("invalid LITER8_JB_MODE", bad_res.stderr)

    def test_06_resolve_ldid_falls_back_on_oserror(self) -> None:
        with (
            patch.object(Path, "exists", return_value=True),
            patch("subprocess.run", side_effect=OSError(86, "Bad CPU type in executable")),
            patch("shutil.which", return_value="/usr/local/bin/ldid"),
        ):
            self.assertEqual(resolve_ldid(), "/usr/local/bin/ldid")


if __name__ == "__main__":
    unittest.main(verbosity=2)
