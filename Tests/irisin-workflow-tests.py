#!/usr/bin/env python3
"""Host and mocked-SSH workflow tests for Irisin (`wiki.qaq.irisin`) integration.

Exercises:
- `device/irisin.pin` parsing in both `rootless` and `roothide` modes
- `scripts/device_provision.py` (`resolve_pkg_manager` & forwarding)
- `device/fetch_payloads.sh` (`LITER8_PKG_MANAGER`, `WANT`, Mach-O/LC_RPATH/entitlement/codesign guards)
- `device/finalize.sh` (`sileo`, `irisin`, and `both` across `rootless` and `roothide`, apply + `--check`)
"""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch


REPO_ROOT = Path(__file__).resolve().parent.parent
DEVICE_SRC = REPO_ROOT / "device"
SCRIPTS = REPO_ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import device_provision  # noqa: E402
from liter8_workflow import WorkflowError  # noqa: E402


EXPECTED_IRISIN_PKG = "wiki.qaq.irisin"
EXPECTED_IRISIN_VER = "5.1.11"
EXPECTED_IRISIN_APP = "irisin.app"
EXPECTED_IRISIN_BIN = "irisin"
EXPECTED_IRISIN_DAEMON = "wiki.qaq.irisind"

EXPECTED_ROOTLESS_DEB = "wiki.qaq.irisin_5.1.11_iphoneos-arm64.deb"
EXPECTED_ROOTLESS_URL = (
    "https://github.com/Lakr233/Irisin/releases/download/v5.1.11/"
    "wiki.qaq.irisin_5.1.11_iphoneos-arm64.deb"
)
EXPECTED_ROOTLESS_SHA = (
    "46d8bc6d341799fbb62946481801cf091483d35e7ac4451c40f8d960e64308db"
)
EXPECTED_ROOTLESS_SIZE = 5232192

EXPECTED_ROOTHIDE_DEB = "wiki.qaq.irisin_5.1.11_iphoneos-arm64e.deb"
EXPECTED_ROOTHIDE_URL = (
    "https://github.com/Lakr233/Irisin/releases/download/v5.1.11/"
    "wiki.qaq.irisin_5.1.11_iphoneos-arm64e.deb"
)
EXPECTED_ROOTHIDE_SHA = (
    "fc2ab90a57c713dae973bad016fd172b03c3637b37f3f70c309aefad24451740"
)
EXPECTED_ROOTHIDE_SIZE = 5232736

VALID_JBROOT_NAME = ".jbroot-0123456789ABCDEF"
APPS_DIR = "/private/var/containers/Bundle/Application"

SILEO_RH_SHA = "ba1e5c2f07e58aadba1acfcff946472de74eb8a7d34fcc79f54101e6c22ff636"
KRW_RH_SHA = "2e0054419a379ba3ca8d42f5769cbdcd1b85e5e753a73cf1204039472e0388b4"
ELLEKIT_RH_SHA = "741d3ffd332290c12b06a28f12e79443132203876d5539c7dd92ad18ab6a14d3"
ELLEKIT_RL_SHA = "e21dc91bdc1be193dc915daecfff45256239b4fe583a36861e662ab1f43906dc"


def write_executable(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)


def _resolve_ios_sdk() -> str | None:
    env_sdk = os.environ.get("LITER8_IOS_SDK", "").strip()
    if env_sdk:
        return env_sdk if Path(env_sdk).is_dir() else None
    res = subprocess.run(
        ["xcrun", "--sdk", "iphoneos", "--show-sdk-path"],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        return None
    sdk = res.stdout.strip()
    return sdk if sdk and Path(sdk).is_dir() else None


def _resolve_real_ldid() -> Path:
    bundled = REPO_ROOT / "tools/ldid_macosx_arm64"
    if bundled.exists():
        try:
            probe = subprocess.run([str(bundled), "-v"], capture_output=True, text=True)
            if "Link Identity Editor" in (probe.stdout + probe.stderr):
                return bundled
        except OSError:
            pass
    which_ldid = shutil.which("ldid")
    if which_ldid:
        return Path(which_ldid)
    raise RuntimeError("No working ldid binary found")


class IrisinPinTests(unittest.TestCase):
    """Verify `device/irisin.pin` parses cleanly in sh and zsh across modes."""

    def _source_pin(self, shell: str, env_vars: dict[str, str]) -> dict[str, str]:
        pin_path = DEVICE_SRC / "irisin.pin"
        keys = (
            "IRISIN_PKG",
            "IRISIN_VER",
            "IRISIN_APP",
            "IRISIN_BIN",
            "IRISIN_DAEMON_LABEL",
            "IRISIN_ROOTLESS_DEB",
            "IRISIN_ROOTLESS_URL",
            "IRISIN_ROOTLESS_SHA",
            "IRISIN_ROOTLESS_SIZE",
            "IRISIN_ROOTHIDE_DEB",
            "IRISIN_ROOTHIDE_URL",
            "IRISIN_ROOTHIDE_SHA",
            "IRISIN_ROOTHIDE_SIZE",
            "IRISIN_ARCH",
            "IRISIN_DEB",
            "IRISIN_URL",
            "IRISIN_SHA",
            "IRISIN_SIZE",
        )
        prints = "\n".join(f'printf "%s=%s\\n" "{k}" "${{{k}-}}"' for k in keys)
        script = f'set -e\n. "{pin_path}"\n{prints}\n'
        env = {"PATH": "/usr/bin:/bin", **env_vars}
        proc = subprocess.run(
            [shell, "-c", script],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        parsed: dict[str, str] = {}
        for line in proc.stdout.splitlines():
            k, v = line.split("=", 1)
            parsed[k] = v
        return parsed

    def test_irisin_pin_resolves_rootless_and_roothide_in_sh_and_zsh(self) -> None:
        mode_cases = [
            ("default_unset", {}, "rootless"),
            ("jb_mode_rootless", {"JB_MODE": "rootless"}, "rootless"),
            ("liter8_jb_mode_roothide", {"LITER8_JB_MODE": "roothide"}, "roothide"),
            ("jb_mode_roothide", {"JB_MODE": "roothide"}, "roothide"),
        ]
        for shell in ("/bin/sh", "/bin/zsh"):
            for label, extra_env, expected_mode in mode_cases:
                with self.subTest(shell=shell, case=label):
                    vals = self._source_pin(shell, extra_env)
                    self.assertEqual(vals["IRISIN_PKG"], EXPECTED_IRISIN_PKG)
                    self.assertEqual(vals["IRISIN_VER"], EXPECTED_IRISIN_VER)
                    self.assertEqual(vals["IRISIN_APP"], EXPECTED_IRISIN_APP)
                    self.assertEqual(vals["IRISIN_BIN"], EXPECTED_IRISIN_BIN)
                    self.assertEqual(vals["IRISIN_DAEMON_LABEL"], EXPECTED_IRISIN_DAEMON)
                    self.assertEqual(vals["IRISIN_ROOTLESS_DEB"], EXPECTED_ROOTLESS_DEB)
                    self.assertEqual(vals["IRISIN_ROOTLESS_URL"], EXPECTED_ROOTLESS_URL)
                    self.assertEqual(vals["IRISIN_ROOTLESS_SHA"], EXPECTED_ROOTLESS_SHA)
                    self.assertEqual(vals["IRISIN_ROOTLESS_SIZE"], str(EXPECTED_ROOTLESS_SIZE))
                    self.assertEqual(vals["IRISIN_ROOTHIDE_DEB"], EXPECTED_ROOTHIDE_DEB)
                    self.assertEqual(vals["IRISIN_ROOTHIDE_URL"], EXPECTED_ROOTHIDE_URL)
                    self.assertEqual(vals["IRISIN_ROOTHIDE_SHA"], EXPECTED_ROOTHIDE_SHA)
                    self.assertEqual(vals["IRISIN_ROOTHIDE_SIZE"], str(EXPECTED_ROOTHIDE_SIZE))

                    if expected_mode == "roothide":
                        self.assertEqual(vals["IRISIN_ARCH"], "iphoneos-arm64e")
                        self.assertEqual(vals["IRISIN_DEB"], EXPECTED_ROOTHIDE_DEB)
                        self.assertEqual(vals["IRISIN_URL"], EXPECTED_ROOTHIDE_URL)
                        self.assertEqual(vals["IRISIN_SHA"], EXPECTED_ROOTHIDE_SHA)
                        self.assertEqual(vals["IRISIN_SIZE"], str(EXPECTED_ROOTHIDE_SIZE))
                    else:
                        self.assertEqual(vals["IRISIN_ARCH"], "iphoneos-arm64")
                        self.assertEqual(vals["IRISIN_DEB"], EXPECTED_ROOTLESS_DEB)
                        self.assertEqual(vals["IRISIN_URL"], EXPECTED_ROOTLESS_URL)
                        self.assertEqual(vals["IRISIN_SHA"], EXPECTED_ROOTLESS_SHA)
                        self.assertEqual(vals["IRISIN_SIZE"], str(EXPECTED_ROOTLESS_SIZE))

    def test_irisin_pin_rejects_invalid_mode(self) -> None:
        pin_path = DEVICE_SRC / "irisin.pin"
        for shell in ("/bin/sh", "/bin/zsh"):
            proc = subprocess.run(
                [shell, "-c", f'. "{pin_path}"'],
                capture_output=True,
                text=True,
                env={"PATH": "/usr/bin:/bin", "JB_MODE": "bogus"},
            )
            self.assertNotEqual(proc.returncode, 0)


class DeviceProvisionPkgManagerTests(unittest.TestCase):
    """Verify `scripts/device_provision.py` package-manager validation & forwarding."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="l8-irisin-prov-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.work = self.root / "work"
        self.source = self.root / "source"
        self.resources = self.root / "resources"
        self.liter8 = self.root / "liter8"
        self.work.mkdir()
        self.source.mkdir()
        (self.resources / "device").mkdir(parents=True)
        (self.resources / "tools").mkdir(parents=True)
        (self.resources / "payloads").mkdir(parents=True)
        self.liter8.touch()

        (self.resources / "payloads/ssh.tar.gz").symlink_to(REPO_ROOT / "payloads/ssh.tar.gz")
        (self.resources / "payloads/oslog").symlink_to(REPO_ROOT / "payloads/oslog")
        (self.resources / "device/bootstrap_1900.tar.zst").symlink_to(
            REPO_ROOT / "device/bootstrap_1900.tar.zst"
        )

        self.context_file = self.work / "context.json"
        self.context_file.write_text(
            json.dumps(
                {
                    "schema": 3,
                    "profileID": "fixture-profile",
                    "sourceRoot": str(self.source),
                    "components": {"iBSS": "Firmware/dfu/iBSS.im4p"},
                    "bootPlan": {
                        "normalIBSSAdditionalPlans": [],
                        "restoreIBSSAdditionalPlans": [],
                        "preservesIM4PCompression": False,
                        "normalBootUsesStaticTrustCache": False,
                        "patchesRestoreIBEC": False,
                        "optionalPassthroughFirmware": [],
                    },
                    "bootArguments": {"restore": "rd=md0 -v", "normal": "-v"},
                    "tss": {
                        "productType": "iPhone12,1",
                        "deviceClass": "n104ap",
                        "boardID": 26,
                        "chipID": 0x8030,
                        "build": "22H390",
                        "productVersion": "18.7.12",
                    },
                }
            ),
            encoding="utf-8",
        )
        self.mount = self.root / "rootfs"
        (self.mount / "sbin").mkdir(parents=True)
        (self.mount / "System/Library/xpc").mkdir(parents=True)
        (self.mount / "sbin/launchd").write_bytes(b"launchd")
        (self.mount / "System/Library/xpc/launchd.plist").write_bytes(b"plist")

        self.base_env = {
            "LITER8_CONTEXT": str(self.context_file),
            "LITER8_SELF": str(self.liter8),
            "LITER8_RESOURCE_DIR": str(self.resources),
            "LITER8_LAUNCHD_SHA": hashlib.sha256(b"launchd").hexdigest(),
            "LITER8_LAUNCHD_CACHE_SHA": hashlib.sha256(b"plist").hexdigest(),
            "LITER8_LAUNCHD_CACHE_DAEMONS": "300",
            "LITER8_SETUP_METHODS": "58",
            "IPSW_ROOT": str(self.mount),
        }

    def test_resolve_pkg_manager_defaults_accepts_valid_and_rejects_invalid(self) -> None:
        self.assertEqual(device_provision.resolve_pkg_manager({}), "sileo")
        for valid in ("sileo", "irisin", "both"):
            with self.subTest(valid=valid):
                self.assertEqual(
                    device_provision.resolve_pkg_manager({"LITER8_PKG_MANAGER": valid}),
                    valid,
                )
        for bad in ("", "SILEO", "Irisin", "irisin ", "zebra", "cydia", "none", "all"):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(WorkflowError, "LITER8_PKG_MANAGER"):
                    device_provision.resolve_pkg_manager({"LITER8_PKG_MANAGER": bad})

    def test_provision_validates_and_forwards_pkg_manager_across_actions(self) -> None:
        for bad in ("", "bogus", "IRISIN", "both "):
            for action in ("bootstrap", "provision", "finalize", "setup-shell", "setup-debugger"):
                with self.subTest(bad=bad, action=action):
                    prev = Path.cwd()
                    try:
                        os.chdir(self.work)
                        env = {
                            **self.base_env,
                            "LITER8_FW_ACTION": action,
                            "LITER8_PKG_MANAGER": bad,
                        }
                        with (
                            patch.dict(os.environ, env, clear=True),
                            patch.object(device_provision, "prepare_runtime") as mock_rt,
                            patch.object(device_provision, "execute") as mock_exec,
                        ):
                            with self.assertRaisesRegex(WorkflowError, "LITER8_PKG_MANAGER"):
                                device_provision.provision()
                        mock_rt.assert_not_called()
                        mock_exec.assert_not_called()
                    finally:
                        os.chdir(prev)

        for env_val, expected in ((None, "sileo"), ("sileo", "sileo"), ("irisin", "irisin"), ("both", "both")):
            for jb_mode in ("rootless", "roothide"):
                for action, expected_scripts in (
                    ("provision", ["fetch_payloads.sh", "install_dropbear.sh", "sshrd_provision.sh"]),
                    ("finalize", ["finalize.sh"]),
                    ("bootstrap", ["install_bootstrap.sh"]),
                ):
                    with self.subTest(env_val=env_val, jb_mode=jb_mode, action=action):
                        prev = Path.cwd()
                        try:
                            os.chdir(self.work)
                            env = {
                                **self.base_env,
                                "LITER8_FW_ACTION": action,
                                "LITER8_JB_MODE": jb_mode,
                            }
                            if env_val is not None:
                                env["LITER8_PKG_MANAGER"] = env_val
                            with (
                                patch.dict(os.environ, env, clear=True),
                                patch.object(device_provision, "execute") as mock_exec,
                                patch.object(device_provision, "validate_rootfs"),
                            ):
                                device_provision.provision()
                            self.assertEqual(
                                [c.args[0].name for c in mock_exec.call_args_list],
                                expected_scripts,
                            )
                            for c in mock_exec.call_args_list:
                                self.assertEqual(
                                    c.kwargs["environment"]["LITER8_PKG_MANAGER"],
                                    expected,
                                )
                        finally:
                            os.chdir(prev)


class FetchPayloadsIrisinTests(unittest.TestCase):
    """Tests for `device/fetch_payloads.sh` Irisin selection, validation, and sanitization."""

    def test_fetch_payloads_rejects_invalid_pkg_manager(self) -> None:
        for bad in ("", "zebra", "IRISIN", "both ", "all"):
            with self.subTest(bad=bad):
                proc = subprocess.run(
                    ["/bin/sh", str(DEVICE_SRC / "fetch_payloads.sh"), "cache"],
                    capture_output=True,
                    text=True,
                    env={"PATH": "/usr/bin:/bin", "LITER8_PKG_MANAGER": bad},
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("invalid LITER8_PKG_MANAGER", proc.stdout + proc.stderr)

    def test_fetch_payloads_selects_expected_default_want_and_preserves_positional_args(self) -> None:
        src = (DEVICE_SRC / "fetch_payloads.sh").read_text(encoding="utf-8")
        # Extract the exact header through `wants()` helper from fetch_payloads.sh.
        start = src.index('JB_MODE="${LITER8_JB_MODE-rootless}"')
        end = src.index("# Assert the boot-critical profile values")
        prelude = src[start:end]

        def eval_want(pkg_manager: str | None, args: list[str]) -> list[str]:
            harness = (
                "set -e\n"
                f'BASE="{DEVICE_SRC}"\n'
                'die() { printf "%s\\n" "$1" >&2; exit 1; }\n'
                'OUT="/tmp/unused-out"\n'
                'WORK="/tmp/unused-work"\n'
                'TOOLS="/tmp/unused-tools"\n'
                'LDID="/usr/bin/true"\n'
                + prelude
                + 'printf "%s\\n" "$WANT"\n'
            )
            env = {"PATH": "/usr/bin:/bin"}
            if pkg_manager is not None:
                env["LITER8_PKG_MANAGER"] = pkg_manager
            proc = subprocess.run(
                ["/bin/sh", "-c", harness, "fetch_payloads.sh", *args],
                capture_output=True,
                text=True,
                env=env,
                check=True,
            )
            return proc.stdout.strip().split()

        self.assertEqual(eval_want(None, [])[0], "sileo")
        self.assertNotIn("irisin", eval_want(None, []))
        self.assertEqual(eval_want("sileo", [])[0], "sileo")
        self.assertNotIn("irisin", eval_want("sileo", []))
        self.assertEqual(eval_want("irisin", [])[0], "irisin")
        self.assertNotIn("sileo", eval_want("irisin", []))
        both_want = eval_want("both", [])
        self.assertIn("sileo", both_want)
        self.assertIn("irisin", both_want)
        # Positional arguments override default WANT cleanly.
        self.assertEqual(eval_want("sileo", ["irisin"]), ["irisin"])
        self.assertEqual(eval_want("irisin", ["sileo"]), ["sileo"])

    def _build_synthetic_irisin_deb(
        self,
        tmp: Path,
        *,
        sdk: str,
        ldid: Path,
        jb_mode: str,
        include_get_task_allow_on: str | None = None,
        info_arch_override: str | None = None,
        include_var_jb_in_roothide: bool = False,
    ) -> Path:
        build = tmp / f"deb_build_{jb_mode}"
        if build.exists():
            shutil.rmtree(build)
        build.mkdir(parents=True)

        prefix = build / "data" if jb_mode == "roothide" else build / "data/var/jb"
        app = prefix / "Applications/irisin.app"
        fw = app / "Frameworks/WCDBSwift.framework"
        fw.mkdir(parents=True)
        (prefix / "usr/libexec").mkdir(parents=True)
        (prefix / "usr/bin").mkdir(parents=True)
        (prefix / "Library/LaunchDaemons").mkdir(parents=True)

        arch = info_arch_override or ("iphoneos-arm64e" if jb_mode == "roothide" else "iphoneos-arm64")
        (app / "Info.plist").write_bytes(
            plistlib.dumps(
                {
                    "CFBundleIdentifier": EXPECTED_IRISIN_PKG,
                    "CFBundleExecutable": EXPECTED_IRISIN_BIN,
                    "CFBundleName": "Irisin",
                    "CFBundlePackageType": "APPL",
                    "IrisinCurrentArchitecture": arch,
                },
                fmt=plistlib.FMT_XML,
            )
        )
        (fw / "Info.plist").write_bytes(
            plistlib.dumps(
                {
                    "CFBundleIdentifier": "com.tencent.WCDBSwift",
                    "CFBundleExecutable": "WCDBSwift",
                    "CFBundlePackageType": "FMWK",
                },
                fmt=plistlib.FMT_XML,
            )
        )

        main_c = build / "main.c"
        main_c.write_text("extern int wcdb_sym(void); int main(void) { return wcdb_sym(); }\n", encoding="utf-8")
        fw_c = build / "fw.c"
        fw_c.write_text("int wcdb_sym(void) { return 0; }\n", encoding="utf-8")
        dylib_c = build / "compat.c"
        dylib_c.write_text("int compat_sym(void) { return 0; }\n", encoding="utf-8")
        helper_c = build / "helper.c"
        helper_c.write_text("int main(void) { return 0; }\n", encoding="utf-8")

        fw_bin = fw / "WCDBSwift"
        subprocess.run(
            [
                "xcrun",
                "clang",
                "-isysroot",
                sdk,
                "-arch",
                "arm64",
                "-miphoneos-version-min=15.0",
                "-dynamiclib",
                "-install_name",
                "@rpath/WCDBSwift.framework/WCDBSwift",
                str(fw_c),
                "-o",
                str(fw_bin),
            ],
            check=True,
        )
        compat_dylib = app / "Frameworks/libswiftCompatibilitySpan.dylib"
        subprocess.run(
            [
                "xcrun",
                "clang",
                "-isysroot",
                sdk,
                "-arch",
                "arm64",
                "-miphoneos-version-min=15.0",
                "-dynamiclib",
                "-install_name",
                "@rpath/libswiftCompatibilitySpan.dylib",
                str(dylib_c),
                "-o",
                str(compat_dylib),
            ],
            check=True,
        )
        irisin_bin = app / EXPECTED_IRISIN_BIN
        subprocess.run(
            [
                "xcrun",
                "clang",
                "-isysroot",
                sdk,
                "-arch",
                "arm64",
                "-miphoneos-version-min=15.0",
                "-Wl,-rpath,/usr/lib/swift",
                "-Wl,-rpath,@executable_path/Frameworks",
                "-Wl,-rpath,/var/jb/usr/lib",
                "-Wl,-rpath,@loader_path/.jbroot/usr/lib",
                str(main_c),
                str(fw_bin),
                "-o",
                str(irisin_bin),
            ],
            check=True,
        )

        irisind_bin = prefix / "usr/libexec/irisind"
        install_bin = prefix / "usr/libexec/irisin-install"
        cli_bin = prefix / "usr/bin/irisin-cli"
        for h in (irisind_bin, install_bin, cli_bin):
            subprocess.run(
                [
                    "xcrun",
                    "clang",
                    "-isysroot",
                    sdk,
                    "-arch",
                    "arm64",
                    "-miphoneos-version-min=15.0",
                    str(helper_c),
                    "-o",
                    str(h),
                ],
                check=True,
            )

        def sign_with_ents(bin_path: Path, ident: str, ents: dict[str, object] | None) -> None:
            if ents is None:
                subprocess.run([str(ldid), f"-I{ident}", "-S", "-Cadhoc", str(bin_path)], check=True)
                return
            ent_file = build / f"{bin_path.name}.ent"
            ent_file.write_bytes(plistlib.dumps(ents, fmt=plistlib.FMT_XML))
            subprocess.run([str(ldid), f"-I{ident}", f"-S{ent_file}", "-Cadhoc", str(bin_path)], check=True)

        irisin_ents: dict[str, object] = {
            "application-identifier": EXPECTED_IRISIN_PKG,
            "platform-application": True,
            "wiki.qaq.irisin.client": True,
            "com.apple.private.security.no-sandbox": True,
            "com.apple.security.exception.mach-lookup.global-name": ["wiki.qaq.irisin.service"],
        }
        if include_get_task_allow_on == "irisin":
            irisin_ents["get-task-allow"] = True

        sign_with_ents(fw_bin, "WCDBSwift", None)
        sign_with_ents(compat_dylib, "libswiftCompatibilitySpan.dylib", None)
        sign_with_ents(irisin_bin, "irisin", irisin_ents)
        for h_name, h_bin in (
            ("irisind", irisind_bin),
            ("irisin-install", install_bin),
            ("irisin-cli", cli_bin),
        ):
            h_ents: dict[str, object] = {"platform-application": True}
            if include_get_task_allow_on == h_name:
                h_ents["get-task-allow"] = True
            sign_with_ents(h_bin, h_name, h_ents)

        (prefix / "Library/LaunchDaemons/wiki.qaq.irisind.plist").write_bytes(
            plistlib.dumps(
                {
                    "Label": EXPECTED_IRISIN_DAEMON,
                    "ProgramArguments": [
                        "/usr/libexec/irisind" if jb_mode == "roothide" else "/var/jb/usr/libexec/irisind"
                    ],
                },
                fmt=plistlib.FMT_XML,
            )
        )
        if jb_mode == "roothide" and include_var_jb_in_roothide:
            (build / "data/var/jb").mkdir(parents=True, exist_ok=True)

        ctrl_dir = build / "ctrl"
        ctrl_dir.mkdir()
        (ctrl_dir / "control").write_text(
            f"Package: {EXPECTED_IRISIN_PKG}\n"
            f"Version: {EXPECTED_IRISIN_VER}\n"
            f"Architecture: {'iphoneos-arm64e' if jb_mode == 'roothide' else 'iphoneos-arm64'}\n",
            encoding="utf-8",
        )
        (build / "debian-binary").write_text("2.0\n", encoding="utf-8")
        ctrl_tar = build / "control.tar.xz"
        data_tar = build / "data.tar.xz"
        with tarfile.open(ctrl_tar, "w:xz") as tf:
            tf.add(ctrl_dir / "control", arcname="./control")
        with tarfile.open(data_tar, "w:xz") as tf:
            for item in sorted((build / "data").iterdir()):
                tf.add(item, arcname=f"./{item.name}")

        deb_name = EXPECTED_ROOTHIDE_DEB if jb_mode == "roothide" else EXPECTED_ROOTLESS_DEB
        deb_path = build / deb_name
        subprocess.run(
            ["ar", "rcS", str(deb_path), "debian-binary", "control.tar.xz", "data.tar.xz"],
            cwd=build,
            check=True,
        )
        return deb_path

    def _run_fetch_irisin(
        self,
        *,
        deb_source: Path,
        ldid: Path,
        jb_mode: str,
        pkg_manager: str = "irisin",
        override_sha: str | None = None,
        override_size: str | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], Path]:
        ws = Path(tempfile.mkdtemp(prefix="l8-fetch-irisin-"))
        self.addCleanup(lambda: shutil.rmtree(ws, ignore_errors=True))
        dev_dir = ws / "device"
        tools_dir = ws / "tools"
        fake_bin = ws / "fake_bin"
        dev_dir.mkdir()
        tools_dir.mkdir()
        fake_bin.mkdir()

        for fname in ("fetch_payloads.sh", "irisin.pin", "ellekit.pin", "ellekit-roothide.pin", "roothide_fixlinks.py"):
            shutil.copy2(DEVICE_SRC / fname, dev_dir / fname)
        (dev_dir / "fetch_payloads.sh").chmod(0o755)
        shutil.copy2(ldid, tools_dir / "ldid_macosx_arm64")
        (tools_dir / "ldid_macosx_arm64").chmod(0o755)

        expected_deb = EXPECTED_ROOTHIDE_DEB if jb_mode == "roothide" else EXPECTED_ROOTLESS_DEB
        expected_sha = override_sha or (EXPECTED_ROOTHIDE_SHA if jb_mode == "roothide" else EXPECTED_ROOTLESS_SHA)
        expected_size = override_size or str(EXPECTED_ROOTHIDE_SIZE if jb_mode == "roothide" else EXPECTED_ROOTLESS_SIZE)

        # Build a tiny valid libkrw0-dummy.deb for RootHide mode runs.
        krw_build = ws / "krw_build"
        (krw_build / "ctrl").mkdir(parents=True)
        (krw_build / "ctrl/control").write_text("Package: libkrw0-dummy\nVersion: 1.0\n", encoding="utf-8")
        (krw_build / "debian-binary").write_text("2.0\n", encoding="utf-8")
        with tarfile.open(krw_build / "control.tar.xz", "w:xz") as tf:
            tf.add(krw_build / "ctrl/control", arcname="./control")
        with tarfile.open(krw_build / "data.tar.xz", "w:xz") as tf:
            pass
        krw_deb = krw_build / "libkrw0-dummy.deb"
        subprocess.run(
            ["ar", "rcS", str(krw_deb), "debian-binary", "control.tar.xz", "data.tar.xz"],
            cwd=krw_build,
            check=True,
        )

        # Fake curl copies our synthetic deb instead of accessing the network.
        write_executable(
            fake_bin / "curl",
            f"""#!/usr/bin/env python3
import shutil, sys
args = sys.argv[1:]
url = args[-1]
out = args[args.index("-o") + 1]
if "irisin" in url:
    shutil.copy2({str(deb_source)!r}, out)
elif "libkrw0-dummy" in url:
    shutil.copy2({str(krw_deb)!r}, out)
else:
    sys.exit(1)
""",
        )
        # Shasum/wc override ONLY for the downloaded deb in .work so size/hash
        # checks still enforce real mismatch failures when overridden.
        write_executable(
            fake_bin / "shasum",
            f"""#!/usr/bin/env python3
import subprocess, sys
args = sys.argv[1:]
if args and args[-1].endswith({("/.work/" + expected_deb)!r}):
    print(f"{expected_sha}  {{args[-1]}}")
    sys.exit(0)
if args and args[-1].endswith("/.work/libkrw0-dummy.deb"):
    print(f"{KRW_RH_SHA}  {{args[-1]}}")
    sys.exit(0)
sys.exit(subprocess.run(["/usr/bin/shasum", *args]).returncode)
""",
        )
        write_executable(
            fake_bin / "wc",
            f"""#!/usr/bin/env python3
import os, subprocess, sys
args = sys.argv[1:]
if args == ["-c"]:
    # Stdin redirection: match exact synthetic deb size only when stdin matches deb bytes.
    data = sys.stdin.buffer.read()
    if data == open({str(deb_source)!r}, "rb").read():
        print({expected_size!r})
        sys.exit(0)
    print(len(data))
    sys.exit(0)
sys.exit(subprocess.run(["/usr/bin/wc", *args]).returncode)
""",
        )

        xz_bin = shutil.which("xz", path=os.environ.get("PATH", "") + ":/opt/homebrew/bin:/usr/local/bin")
        if xz_bin:
            (fake_bin / "xz").symlink_to(xz_bin)
        (fake_bin / "python3").symlink_to(sys.executable)

        env = {
            "PATH": f"{fake_bin}:/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": str(ws),
            "TMPDIR": str(ws),
            "LITER8_JB_MODE": jb_mode,
            "LITER8_PKG_MANAGER": pkg_manager,
        }
        proc = subprocess.run(
            ["/bin/sh", str(dev_dir / "fetch_payloads.sh"), "irisin"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        out_dir = dev_dir / ("payload-roothide" if jb_mode == "roothide" else "payload")
        return proc, out_dir

    def test_fetch_payloads_irisin_real_macho_roothide_and_rootless_and_negative_guards(self) -> None:
        sdk = _resolve_ios_sdk()
        if sdk is None:
            self.skipTest("iPhoneOS SDK unavailable")
        ldid = _resolve_real_ldid()

        with tempfile.TemporaryDirectory(prefix="l8-irisin-deb-") as tmp:
            t = Path(tmp).resolve()

            # 1. RootHide: strips /var/jb/usr/lib, keeps @loader_path/.jbroot/usr/lib,
            #    preserves all entitlements (zero get-task-allow), seals bundle + .jbroot.
            rh_deb = self._build_synthetic_irisin_deb(t, sdk=sdk, ldid=ldid, jb_mode="roothide")
            rh_res, rh_out = self._run_fetch_irisin(deb_source=rh_deb, ldid=ldid, jb_mode="roothide")
            self.assertEqual(rh_res.returncode, 0, rh_res.stdout + rh_res.stderr)

            staged_rh_app = rh_out / EXPECTED_IRISIN_APP
            staged_rh_bin = staged_rh_app / EXPECTED_IRISIN_BIN
            self.assertTrue(staged_rh_app.is_dir())
            self.assertTrue(staged_rh_bin.is_file())
            self.assertEqual(os.readlink(staged_rh_app / ".jbroot"), "../../.jbroot")
            self.assertTrue((rh_out / EXPECTED_ROOTHIDE_DEB).is_file())
            self.assertTrue((rh_out / "irisin.deb").is_file())

            otool_out = subprocess.check_output(["otool", "-l", str(staged_rh_bin)], text=True)
            self.assertIn("@loader_path/.jbroot/usr/lib", otool_out)
            self.assertNotIn("/var/jb", otool_out)

            self.assertEqual(
                subprocess.run(["codesign", "-v", str(staged_rh_app)], capture_output=True).returncode,
                0,
            )
            cs_dv = subprocess.run(["codesign", "-dv", str(staged_rh_bin)], capture_output=True, text=True)
            self.assertIn("flags=0x2(adhoc)", cs_dv.stdout + cs_dv.stderr)

            signed_ents = plistlib.loads(subprocess.check_output([str(ldid), "-e", str(staged_rh_bin)]))
            self.assertNotIn("get-task-allow", signed_ents)
            self.assertTrue(signed_ents.get("platform-application"))
            self.assertTrue(signed_ents.get("wiki.qaq.irisin.client"))
            self.assertIn(
                "wiki.qaq.irisin.service",
                signed_ents.get("com.apple.security.exception.mach-lookup.global-name", []),
            )

            # 2. Rootless: stages payload/irisin.app (no .jbroot) and deb.
            rl_deb = self._build_synthetic_irisin_deb(t, sdk=sdk, ldid=ldid, jb_mode="rootless")
            rl_res, rl_out = self._run_fetch_irisin(deb_source=rl_deb, ldid=ldid, jb_mode="rootless")
            self.assertEqual(rl_res.returncode, 0, rl_res.stdout + rl_res.stderr)
            staged_rl_app = rl_out / EXPECTED_IRISIN_APP
            self.assertTrue((staged_rl_app / EXPECTED_IRISIN_BIN).is_file())
            self.assertFalse((staged_rl_app / ".jbroot").exists())
            self.assertFalse((staged_rl_app / ".jbroot").is_symlink())
            self.assertTrue((rl_out / EXPECTED_ROOTLESS_DEB).is_file())
            self.assertTrue((rl_out / "irisin.deb").is_file())
            self.assertEqual(
                subprocess.run(["codesign", "-v", str(staged_rl_app)], capture_output=True).returncode,
                0,
            )

            # 3. Negative guards:
            # 3a. SHA mismatch
            bad_sha, _ = self._run_fetch_irisin(
                deb_source=rh_deb, ldid=ldid, jb_mode="roothide", override_sha="0" * 64
            )
            self.assertNotEqual(bad_sha.returncode, 0)
            self.assertIn("sha256 mismatch", bad_sha.stdout)

            # 3b. Size mismatch
            bad_size, _ = self._run_fetch_irisin(
                deb_source=rh_deb, ldid=ldid, jb_mode="roothide", override_size="123"
            )
            self.assertNotEqual(bad_size.returncode, 0)
            self.assertIn("size mismatch", bad_size.stdout)

            # 3c. get-task-allow on irisin -> fail closed
            gta_app_deb = self._build_synthetic_irisin_deb(
                t, sdk=sdk, ldid=ldid, jb_mode="roothide", include_get_task_allow_on="irisin"
            )
            bad_gta_app, _ = self._run_fetch_irisin(deb_source=gta_app_deb, ldid=ldid, jb_mode="roothide")
            self.assertNotEqual(bad_gta_app.returncode, 0)
            self.assertIn("entitlement validation failed", bad_gta_app.stdout)

            # 3d. get-task-allow on irisind -> fail closed
            gta_daemon_deb = self._build_synthetic_irisin_deb(
                t, sdk=sdk, ldid=ldid, jb_mode="roothide", include_get_task_allow_on="irisind"
            )
            bad_gta_daemon, _ = self._run_fetch_irisin(deb_source=gta_daemon_deb, ldid=ldid, jb_mode="roothide")
            self.assertNotEqual(bad_gta_daemon.returncode, 0)
            self.assertIn("entitlement check failed", bad_gta_daemon.stdout)

            # 3e. /var/jb layout inside roothide deb -> fail closed
            varjb_deb = self._build_synthetic_irisin_deb(
                t, sdk=sdk, ldid=ldid, jb_mode="roothide", include_var_jb_in_roothide=True
            )
            bad_varjb, _ = self._run_fetch_irisin(deb_source=varjb_deb, ldid=ldid, jb_mode="roothide")
            self.assertNotEqual(bad_varjb.returncode, 0)
            self.assertIn("unexpected /var/jb layout", bad_varjb.stdout)

            # 3f. Wrong IrisinCurrentArchitecture -> fail closed
            arch_deb = self._build_synthetic_irisin_deb(
                t, sdk=sdk, ldid=ldid, jb_mode="roothide", info_arch_override="iphoneos-arm64"
            )
            bad_arch, _ = self._run_fetch_irisin(deb_source=arch_deb, ldid=ldid, jb_mode="roothide")
            self.assertNotEqual(bad_arch.returncode, 0)
            self.assertIn("unexpected Info.plist metadata", bad_arch.stdout)


class FinalizeIrisinTests(unittest.TestCase):
    """Mocked-SSH tests for `device/finalize.sh` across sileo, irisin, and both."""

    def _create_sandbox(self, *, jb_mode: str) -> dict[str, object]:
        tmp = tempfile.TemporaryDirectory(prefix=f"l8-fin-{jb_mode}-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        device_dir = root / "device"
        tools_dir = root / "tools"
        fake_bin = root / "fake_bin"
        fake_dev_bin = root / "fake_dev_bin"
        dev_root = root / "dev_root"
        log_path = root / "finalize_log.jsonl"
        state_file = root / "dpkg_state.json"
        uicache_db_path = root / "uicache_db.json"
        chown_map_path = root / "chown_map.json"

        for d in (device_dir, tools_dir, fake_bin, fake_dev_bin, dev_root):
            d.mkdir(parents=True)
        (dev_root / "private/var/dropbear").mkdir(parents=True)
        (dev_root / "private/var/containers/Bundle/Application").mkdir(parents=True)
        (dev_root / "private/var/mobile").mkdir(parents=True)
        (dev_root / "private/var/tmp").mkdir(parents=True)
        (dev_root / "private/var/root").mkdir(parents=True)
        (dev_root / "var").symlink_to("private/var")
        (dev_root / "tmp").symlink_to("private/var/tmp")
        (dev_root / "Applications").mkdir(parents=True)
        (dev_root / "usr/local/bin").mkdir(parents=True)
        log_path.write_text("", encoding="utf-8")
        state_file.write_text(json.dumps({"installed": {}, "holds": []}), encoding="utf-8")
        uicache_db_path.write_text("[]", encoding="utf-8")
        chown_map_path.write_text("{}", encoding="utf-8")

        for fname in (
            "finalize.sh",
            "askpass-sshpass",
            "ellekit.pin",
            "ellekit-roothide.pin",
            "irisin.pin",
            "common/jbroot.sh",
        ):
            dst = device_dir / fname
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(DEVICE_SRC / fname, dst)
        (device_dir / "finalize.sh").chmod(0o755)
        (device_dir / "askpass-sshpass").chmod(0o755)
        (device_dir / "tweaksign").mkdir(parents=True)
        for f in ("tweaksign.sh", "roothide-fixlinks.sh", "liter8-tweaksign.cfg"):
            shutil.copy2(DEVICE_SRC / "tweaksign" / f, device_dir / "tweaksign" / f)
        (device_dir / "reboot").mkdir(parents=True)
        shutil.copy2(DEVICE_SRC / "reboot/l8reboot-wrapper.sh", device_dir / "reboot/l8reboot-wrapper.sh")
        write_executable(
            device_dir / "setup_shell.sh",
            "#!/bin/sh\nexit 0\n",
        )

        # Fake host tools
        write_executable(
            fake_bin / "otool",
            r"""#!/usr/bin/env python3
import sys
from pathlib import Path
args = sys.argv[1:]
target = Path(args[-1]) if args else None
data = target.read_bytes() if target and target.is_file() else b""
if b"VARJB_RPATH_ONLY" in data:
    rpaths = ["/var/jb/usr/local/lib", "/var/jb/usr/lib"]
elif b"VARJB_WITH_RO_RPATH" in data:
    rpaths = ["@loader_path/.jbroot/usr/local/lib", "@loader_path/.jbroot/usr/lib", "/var/jb/usr/lib"]
elif b"NO_IRISIN_RO_RPATH" in data:
    rpaths = ["/usr/lib/swift"]
elif b"sanitized-irisin" in data:
    rpaths = ["/usr/lib/swift", "@executable_path/Frameworks", "@loader_path/.jbroot/usr/lib"]
elif b"sanitized-8ent-sileo" in data:
    rpaths = ["@loader_path/.jbroot/usr/local/lib", "@loader_path/.jbroot/usr/lib"]
else:
    rpaths = ["/usr/lib/swift"]
print(f"{target}:")
for idx, rp in enumerate(rpaths):
    print(f"Load command {idx}")
    print("          cmd LC_RPATH")
    print("      cmdsize 48")
    print(f"         path {rp} (offset 12)")
""",
        )
        write_executable(
            tools_dir / "ldid_macosx_arm64",
            r"""#!/usr/bin/env python3
import sys
from pathlib import Path
args = sys.argv[1:]
if "-v" in args:
    print("Link Identity Editor")
    sys.exit(1)
if "-e" in args:
    data = Path(args[-1]).read_bytes() if Path(args[-1]).is_file() else b""
    if b"WITH_GET_TASK_ALLOW" in data:
        print('<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>get-task-allow</key><true/><key>platform-application</key><true/></dict></plist>')
    elif b"irisin" in data.lower() or "irisin" in args[-1].lower():
        print('<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>platform-application</key><true/><key>wiki.qaq.irisin.client</key><true/></dict></plist>')
    elif "sileo" in args[-1].lower() or b"sileo" in data.lower() or "givemeroot" in args[-1].lower():
        print('<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>platform-application</key><true/></dict></plist>')
    sys.exit(0)
sys.exit(0)
""",
        )
        write_executable(
            fake_bin / "codesign",
            r"""#!/usr/bin/env python3
import sys
from pathlib import Path
args = sys.argv[1:]
target = Path(args[-1]) if args else None
if target is None or not target.exists():
    sys.exit(1)
if target.is_dir():
    # Bundle check succeeds if main binary is not marked BAD_SIG.
    for cand in (target / "Sileo", target / "irisin"):
        if cand.is_file() and b"BAD_SIG" in cand.read_bytes():
            sys.exit(1)
    sys.exit(0)
data = target.read_bytes()
if b"BAD_SIG" in data:
    sys.exit(1)
if "-dv" in args:
    if b"NON_ADHOC_SIG" in data:
        print("Signature=none\nflags=0x0(none)")
    else:
        print("Signature=adhoc\nflags=0x2(adhoc)")
    sys.exit(0)
sys.exit(0)
""",
        )
        write_executable(fake_bin / "iproxy", "#!/bin/sh\nexit 1\n")

        # Fake SSH rewriting device paths to dev_root
        write_executable(
            fake_bin / "ssh",
            r"""#!/usr/bin/env python3
import json
import os
import re
import subprocess
import sys
from pathlib import Path

dev_root = Path(os.environ["FAKE_FIN_DEV"])
log_path = Path(os.environ["FAKE_FIN_LOG"])
fake_dev_bin = os.environ["FAKE_FIN_BIN"]

args = sys.argv[1:]
i = 0
while i < len(args):
    if args[i] in ("-o", "-p", "-i", "-l", "-F", "-c"):
        i += 2
    elif args[i].startswith("-"):
        i += 1
    else:
        break
remote_cmd = " ".join(args[i + 1 :])

with log_path.open("a", encoding="utf-8") as lf:
    lf.write(json.dumps({"kind": "ssh", "cmd": remote_cmd}) + "\n")

if remote_cmd.strip() == "exit 0":
    sys.exit(0)
if remote_cmd.strip() == "/sbin/mount":
    print("/dev/disk1s1 on / (apfs, local, read-only)")
    print("/dev/disk1s2 on /private/var (apfs, local, journaled)")
    sys.exit(0)

cmd = remote_cmd.replace("/rootfs/var/mobile/jbboot.log", "/var/mobile/jbboot.log")
cmd = cmd.replace(":/var/jb/usr/bin/zsh", "__KEEP_MASTER_ZSH__")
for prefix in (
    "/private/var",
    "/var",
    "/tmp",
    "/Applications/Sileo.app",
    "/Applications/irisin.app",
    "/usr/local/bin",
):
    cmd = re.sub(
        r"(?<![A-Za-z0-9_.-])" + re.escape(prefix) + r"(?=/|\s|'|$|\")",
        lambda m: str(dev_root) + m.group(0),
        cmd,
    )
cmd = cmd.replace("__KEEP_MASTER_ZSH__", ":/var/jb/usr/bin/zsh")
cmd = cmd.replace("/bin/ps aux", f"{fake_dev_bin}/ps aux")
cmd = cmd.replace("/sbin/mount", f"{fake_dev_bin}/mount")

env = os.environ.copy()
env["PATH"] = f"{fake_dev_bin}:{env.get('PATH', '')}"
stdin_data = sys.stdin.buffer.read() if not sys.stdin.isatty() else b""
proc = subprocess.run(["/bin/sh", "-c", cmd], input=stdin_data, env=env)
sys.exit(proc.returncode)
""",
        )

        # Fake device binaries
        write_executable(
            fake_dev_bin / "ls",
            r"""#!/usr/bin/env python3
import json
import os
import subprocess
import sys
from pathlib import Path

args = sys.argv[1:]
p = subprocess.run(["/bin/ls", *args], capture_output=True, text=True)
if p.stderr:
    sys.stderr.write(p.stderr)
if p.returncode != 0:
    sys.exit(p.returncode)
if not any(a.startswith("-") and "n" in a[1:] for a in args):
    sys.stdout.write(p.stdout)
    sys.exit(0)

chown_map_file = os.environ.get("FAKE_FIN_CHOWN_MAP")
chown_map = (
    json.loads(Path(chown_map_file).read_text(encoding="utf-8"))
    if chown_map_file and Path(chown_map_file).is_file()
    else {}
)
targets = [a for a in args if not a.startswith("-")]
out = []
for idx_line, line in enumerate(p.stdout.splitlines(keepends=True)):
    parts = line.split(None, 8)
    if len(parts) >= 9 and parts[2].isdigit() and parts[3].isdigit():
        raw_name = parts[8].rstrip("\n")
        if " -> " in raw_name and parts[0].startswith("l"):
            raw_name = raw_name.split(" -> ", 1)[0]
        lookup_src = (
            raw_name
            if (os.path.exists(raw_name) or os.path.islink(raw_name))
            else (targets[idx_line] if len(targets) > idx_line else raw_name)
        )
        key = os.path.abspath(lookup_src) if os.path.islink(lookup_src) else os.path.realpath(lookup_src)
        uid, gid = chown_map.get(key, ["0", "0"])
        line = f"{parts[0]} {parts[1]} {uid} {gid} {parts[4]} {parts[5]} {parts[6]} {parts[7]} {parts[8]}"
    out.append(line)
sys.stdout.write("".join(out))
""",
        )
        write_executable(fake_dev_bin / "ps", "#!/bin/sh\necho 'root 42 0.0 0.1 /usr/local/bin/pfwatch'\n")
        write_executable(
            fake_dev_bin / "chown",
            r"""#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

args = [a for a in sys.argv[1:] if not a.startswith("-")]
if len(args) < 2:
    sys.exit(0)
owner = args[0]
u_raw, g_raw = owner.split(":", 1) if ":" in owner else (owner, "0")
uid = "0" if u_raw in ("root", "0", "") else ("501" if u_raw == "mobile" else u_raw)
gid = "0" if g_raw in ("wheel", "0", "") else ("501" if g_raw == "mobile" else g_raw)

map_file = Path(os.environ["FAKE_FIN_CHOWN_MAP"])
data = json.loads(map_file.read_text(encoding="utf-8")) if map_file.is_file() else {}
for target in args[1:]:
    if not (os.path.exists(target) or os.path.islink(target)):
        sys.stderr.write(f"chown: {target}: No such file or directory\n")
        sys.exit(1)
    key = os.path.abspath(target) if os.path.islink(target) else os.path.realpath(target)
    data[key] = [uid, gid]
map_file.write_text(json.dumps(data), encoding="utf-8")
""",
        )
        write_executable(
            fake_dev_bin / "sha256sum",
            r"""#!/usr/bin/env python3
import hashlib, sys
for p in sys.argv[1:]:
    with open(p, "rb") as f:
        print(f"{hashlib.sha256(f.read()).hexdigest()}  {p}")
""",
        )

        # Populate common device state
        for k in ("rsa", "ecdsa", "dss"):
            kf = dev_root / f"private/var/dropbear/dropbear_{k}_host_key"
            kf.write_bytes(b"key")
            kf.chmod(0o600)
        (dev_root / "private/var/mobile/jbboot.log").write_text(
            "persona 99 created\nicon read token ready\n", encoding="utf-8"
        )
        (dev_root / "private/var/tmp/sbext.token").write_text("tok", encoding="utf-8")
        write_executable(dev_root / "usr/local/bin/l8boot", "#!/bin/sh\nexit 0\n")
        write_executable(dev_root / "usr/local/bin/l8reboot", "#!/bin/sh\nexit 0\n")

        if jb_mode == "roothide":
            jbroot = dev_root / "private/var/containers/Bundle/Application" / VALID_JBROOT_NAME
            jbroot.mkdir(parents=True, exist_ok=True)
            (jbroot / ".jbroot").symlink_to(".")
            (jbroot / ".procursus_strapped").write_bytes(b"")
            (jbroot / ".installed_usbl8r").write_bytes(b"")
            (jbroot / ".thebootstrapped").write_text("5\n", encoding="utf-8")
            payload_dir = device_dir / "payload-roothide"
        else:
            jbroot = dev_root / "private/var/jb"
            jbroot.mkdir(parents=True, exist_ok=True)
            (jbroot / ".liter8-system-apps-registered").write_bytes(b"")
            payload_dir = device_dir / "payload"

        for d in ("bin", "usr/bin", "usr/sbin", "sbin", "etc", "usr/lib/ellekit", "usr/lib/TweakInject", "usr/share/doc/ellekit"):
            (jbroot / d).mkdir(parents=True, exist_ok=True)
        for tool_name in ("ls", "ps", "chown", "sha256sum"):
            shutil.copy2(fake_dev_bin / tool_name, jbroot / "usr/bin" / tool_name)
        write_executable(jbroot / "bin/sh", '#!/bin/sh\nexec /bin/sh "$@"\n')
        write_executable(jbroot / "usr/bin/zsh", "#!/bin/sh\nexit 0\n")
        (jbroot / "etc/pwd.db").write_bytes(b"pwd")
        (jbroot / "etc/spwd.db").write_bytes(b"spwd")
        shell_path = "/var/jb/usr/bin/zsh" if jb_mode == "rootless" else "/usr/bin/zsh"
        mock_hash = "$6$mocksalt$mockhashvalue/0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdef"
        (jbroot / "etc/master.passwd").write_text(
            f"root:{mock_hash}:0:0::0:0:Admin:/var/root:{shell_path}\n"
            f"mobile:{mock_hash}:501:501::0:0:Mobile:/var/mobile:{shell_path}\n",
            encoding="utf-8",
        )
        write_executable(
            jbroot / "usr/bin/lhookctl",
            "#!/bin/sh\n[ \"$1\" = status ] && echo 'enabled for this boot'\nexit 0\n",
        )
        write_executable(
            jbroot / "usr/bin/killall",
            f'#!/bin/sh\nprintf \'{{"kind":"killall","args":"%s"}}\\n\' "$*" >> "{log_path}"\nexit 0\n',
        )
        write_executable(
            jbroot / "usr/bin/uicache",
            f"""#!/usr/bin/env python3
import json, sys
from pathlib import Path
db_path = Path({str(uicache_db_path)!r})
log_path = Path({str(log_path)!r})
args = sys.argv[1:]
with log_path.open("a", encoding="utf-8") as lf:
    lf.write(json.dumps({{"kind": "uicache", "args": " ".join(args)}}) + "\\n")
if args == ["-l"]:
    for line in (json.loads(db_path.read_text()) if db_path.is_file() else []):
        print(line)
sys.exit(0)
""",
        )
        write_executable(
            jbroot / "usr/bin/ldid",
            """#!/bin/sh
for a in "$@"; do
    [ "$a" = "-h" ] && { echo "CodeDirectory version=20400 flags=0x2(adhoc)"; echo "Identifier=com.liter8.stub"; exit 0; }
done
exit 0
""",
        )
        write_executable(
            jbroot / "usr/bin/dpkg",
            f"""#!/usr/bin/env python3
import json, sys
from pathlib import Path
state_path = Path({str(state_file)!r})
jbroot = Path({str(jbroot)!r})
log_path = Path({str(log_path)!r})
args = sys.argv[1:]
with log_path.open("a", encoding="utf-8") as lf:
    lf.write(json.dumps({{"kind": "dpkg", "args": args}}) + "\\n")
state = json.loads(state_path.read_text())
if args and args[0] == "-i":
    for arg in args[1:]:
        name = Path(arg).name
        if "ellekit" in name:
            state["installed"]["ellekit"] = ("1.2-3" if {jb_mode == 'roothide'!r} else "1.2", "install ok installed")
            for lib in ("ellekit/libinjector.dylib", "ellekit/MobileSafety.dylib", "libellekit.dylib"):
                p = jbroot / "usr/lib" / lib
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"\\xcf\\xfa\\xed\\xfe" + lib.encode())
                p.chmod(0o644)
            (jbroot / "usr/lib/TweakLoader.dylib").unlink(missing_ok=True)
            (jbroot / "usr/lib/TweakLoader.dylib").symlink_to("/usr/lib/ellekit/libinjector.dylib")
            (jbroot / "usr/lib/TweakInject.dylib").unlink(missing_ok=True)
            (jbroot / "usr/lib/TweakInject.dylib").symlink_to("/usr/lib/ellekit/libinjector.dylib")
            for sym in ("libsubstrate.dylib", "libhooker.dylib", "libblackjack.dylib"):
                (jbroot / "usr/lib" / sym).unlink(missing_ok=True)
                (jbroot / "usr/lib" / sym).symlink_to("/usr/lib/libellekit.dylib")
            cs = jbroot / "Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate"
            cs.parent.mkdir(parents=True, exist_ok=True)
            cs.unlink(missing_ok=True)
            cs.symlink_to("/usr/lib/libellekit.dylib")
        elif "libkrw0-dummy" in name:
            state["installed"]["libkrw0-dummy"] = ("1.0", "install ok installed")
        elif "sileo" in name:
            state["installed"]["org.coolstar.sileo"] = ("2.5.1-14", "install ok installed")
            sa = jbroot / "Applications/Sileo.app"
            sa.mkdir(parents=True, exist_ok=True)
            (sa / "Sileo").write_bytes(b"upstream-sileo")
            (sa / "giveMeRoot").write_bytes(b"upstream-gmr")
        elif "irisin" in name:
            state["installed"][{EXPECTED_IRISIN_PKG!r}] = ({EXPECTED_IRISIN_VER!r}, "install ok installed")
            ia = jbroot / "Applications" / {EXPECTED_IRISIN_APP!r}
            ia.mkdir(parents=True, exist_ok=True)
            bin_bytes = b"VARJB_WITH_RO_RPATH" if {jb_mode == 'roothide'!r} else b"rootless-irisin-adhoc"
            (ia / {EXPECTED_IRISIN_BIN!r}).write_bytes(bin_bytes)
            (ia / {EXPECTED_IRISIN_BIN!r}).chmod(0o755)
            (jbroot / "usr/libexec").mkdir(parents=True, exist_ok=True)
            (jbroot / "usr/libexec/irisind").write_bytes(b"irisind")
            (jbroot / "usr/libexec/irisind").chmod(0o755)
            (jbroot / "usr/libexec/irisin-install").write_bytes(b"irisin-install")
            (jbroot / "usr/libexec/irisin-install").chmod(0o755)
            (jbroot / "usr/bin/irisin-cli").write_bytes(b"irisin-cli")
            (jbroot / "usr/bin/irisin-cli").chmod(0o755)
    state_path.write_text(json.dumps(state))
sys.exit(0)
""",
        )
        write_executable(
            jbroot / "usr/bin/dpkg-query",
            f"""#!/usr/bin/env python3
import json, sys
from pathlib import Path
state = json.loads(Path({str(state_file)!r}).read_text())
args = sys.argv[1:]
pkg = args[-1]
fmt = ""
for a in args:
    if a.startswith("-f="):
        fmt = a[3:]
if pkg not in state["installed"]:
    sys.exit(1)
ver, status = state["installed"][pkg]
out = fmt.replace("${{Version}}", ver).replace("${{Status}}", status).replace("\\\\n", "\\n")
sys.stdout.write(out)
""",
        )
        write_executable(
            jbroot / "usr/bin/apt-get",
            f"""#!/usr/bin/env python3
import json, sys
from pathlib import Path
state = json.loads(Path({str(state_file)!r}).read_text())
if "check" in sys.argv[1:]:
    has_pm = ("org.coolstar.sileo" in state["installed"]) or ({EXPECTED_IRISIN_PKG!r} in state["installed"])
    sys.exit(0 if has_pm else 1)
sys.exit(0)
""",
        )
        write_executable(
            jbroot / "usr/bin/apt-mark",
            f"""#!/usr/bin/env python3
import json, sys
from pathlib import Path
state_path = Path({str(state_file)!r})
state = json.loads(state_path.read_text())
args = sys.argv[1:]
if len(args) >= 2 and args[0] == "hold":
    for pkg in args[1:]:
        if pkg not in state["holds"]:
            state["holds"].append(pkg)
    state_path.write_text(json.dumps(state))
elif len(args) >= 1 and args[0] == "showhold":
    want = set(args[1:])
    for pkg in state["holds"]:
        if not want or pkg in want:
            print(pkg)
sys.exit(0)
""",
        )

        # In rootless mode, pre-install ellekit (absent deb -> skipped cleanly) or mark complete.
        if jb_mode == "rootless":
            # Keep tweak stack absent so ellekit/tweaksign complete cleanly; test focuses on Irisin vs Sileo.
            ts_dst = jbroot / "usr/libexec/liter8/tweaksign"
            ts_dst.parent.mkdir(parents=True, exist_ok=True)
            ts_dst.write_bytes((DEVICE_SRC / "tweaksign/tweaksign.sh").read_bytes())
            ts_dst.chmod(0o755)
            cfg_dst = jbroot / "etc/dpkg/dpkg.cfg.d/liter8-tweaksign"
            cfg_dst.parent.mkdir(parents=True, exist_ok=True)
            cfg_dst.write_bytes((DEVICE_SRC / "tweaksign/liter8-tweaksign.cfg").read_bytes())
            cfg_dst.chmod(0o644)
            l8r_dst = jbroot / "usr/bin/l8reboot"
            l8r_dst.write_bytes((DEVICE_SRC / "reboot/l8reboot-wrapper.sh").read_bytes())
            l8r_dst.chmod(0o755)
            (jbroot / ".lhook_autoenable").write_bytes(b"")
            (jbroot / ".lhook_autoenable").chmod(0o644)

        # Stage host payloads
        payload_dir.mkdir(parents=True, exist_ok=True)
        if jb_mode == "roothide":
            for shim in ("l8persona", "l8files", "l8lsrebuild"):
                (jbroot / f"usr/lib/TweakInject/{shim}.dylib").write_bytes(b"shim")
                (jbroot / f"usr/lib/TweakInject/{shim}.plist").write_text("<plist/>", encoding="utf-8")
            (payload_dir / "tweaks").mkdir(parents=True, exist_ok=True)
            (payload_dir / "tweaks/ellekit.deb").write_bytes(b"synthetic-ellekit-rh")
            (payload_dir / "libkrw0-dummy.deb").write_bytes(b"synthetic-krw-rh")
            (payload_dir / "sileo-roothide.deb").write_bytes(b"synthetic-sileo-rh")
            (payload_dir / EXPECTED_ROOTHIDE_DEB).write_bytes(b"synthetic-irisin-rh")
            (payload_dir / "irisin.deb").write_bytes(b"synthetic-irisin-rh")
            sa = payload_dir / "Sileo.app"
            sa.mkdir()
            (sa / "Sileo").write_bytes(b"sanitized-8ent-sileo")
            (sa / "Sileo").chmod(0o755)
            (sa / "giveMeRoot").write_bytes(b"sanitized-gmr")
            (sa / "giveMeRoot").chmod(0o4755)
            ia = payload_dir / EXPECTED_IRISIN_APP
            ia.mkdir()
            (ia / EXPECTED_IRISIN_BIN).write_bytes(b"sanitized-irisin")
            (ia / EXPECTED_IRISIN_BIN).chmod(0o755)
        else:
            (payload_dir / EXPECTED_ROOTLESS_DEB).write_bytes(b"synthetic-irisin-rl")
            (payload_dir / "irisin.deb").write_bytes(b"synthetic-irisin-rl")

        # Sha256 shim matching the synthetic debs above (all other files hashed genuinely).
        sha_shim_dir = root / "sha_shim"
        sha_shim_dir.mkdir()
        write_executable(
            sha_shim_dir / "shasum",
            f"""#!/usr/bin/env python3
import subprocess, sys
args = sys.argv[1:]
target = args[-1] if args and not args[-1].startswith("-") else None
pinned = {{
    "ellekit.deb": {ELLEKIT_RH_SHA!r},
    "libkrw0-dummy.deb": {KRW_RH_SHA!r},
    "sileo-roothide.deb": {SILEO_RH_SHA!r},
    {EXPECTED_ROOTHIDE_DEB!r}: {EXPECTED_ROOTHIDE_SHA!r},
    {EXPECTED_ROOTLESS_DEB!r}: {EXPECTED_ROOTLESS_SHA!r},
    "irisin.deb": {EXPECTED_ROOTHIDE_SHA if jb_mode == 'roothide' else EXPECTED_ROOTLESS_SHA!r},
}}
if target:
    name = target.rsplit("/", 1)[-1]
    if name in pinned:
        print(f"{{pinned[name]}}  {{target}}")
        sys.exit(0)
sys.exit(subprocess.run(["/usr/bin/shasum", *args]).returncode)
""",
        )

        return {
            "root": root,
            "device_dir": device_dir,
            "fake_bin": fake_bin,
            "fake_dev_bin": fake_dev_bin,
            "sha_shim_dir": sha_shim_dir,
            "dev_root": dev_root,
            "jbroot": jbroot,
            "payload_dir": payload_dir,
            "log_path": log_path,
            "state_file": state_file,
            "chown_map_path": chown_map_path,
        }

    def _run_finalize(
        self,
        sb: dict[str, object],
        args: list[str],
        *,
        jb_mode: str,
        pkg_manager: str | None,
        use_sha_shim: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        path_parts = [str(sb["fake_bin"]), "/usr/bin", "/bin", "/usr/sbin", "/sbin"]
        if use_sha_shim:
            path_parts.insert(0, str(sb["sha_shim_dir"]))
        env = {
            "PATH": ":".join(path_parts),
            "HOME": str(sb["root"]),
            "TMPDIR": str(sb["root"] / "tmp"),  # type: ignore[operator]
            "FAKE_FIN_DEV": str(sb["dev_root"]),
            "FAKE_FIN_LOG": str(sb["log_path"]),
            "FAKE_FIN_BIN": str(sb["fake_dev_bin"]),
            "FAKE_FIN_CHOWN_MAP": str(sb["chown_map_path"]),
            "LITER8_JB_MODE": jb_mode,
        }
        (sb["root"] / "tmp").mkdir(exist_ok=True)  # type: ignore[operator]
        if pkg_manager is not None:
            env["LITER8_PKG_MANAGER"] = pkg_manager
        return subprocess.run(
            ["/bin/zsh", str(sb["device_dir"] / "finalize.sh"), *args],  # type: ignore[operator]
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def test_finalize_rejects_invalid_pkg_manager_before_ssh(self) -> None:
        sb = self._create_sandbox(jb_mode="roothide")
        for bad in ("", "SILEO", "Irisin", "zebra", "all"):
            with self.subTest(bad=bad):
                Path(sb["log_path"]).write_text("", encoding="utf-8")  # type: ignore[arg-type]
                res = self._run_finalize(sb, ["--check"], jb_mode="roothide", pkg_manager=bad)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("LITER8_PKG_MANAGER", res.stdout + res.stderr)
                self.assertEqual(Path(sb["log_path"]).read_text(encoding="utf-8"), "")  # type: ignore[arg-type]

    def test_finalize_roothide_sileo_irisin_and_both(self) -> None:
        # 1. sileo only: Sileo installed/verified; Irisin untouched and not required.
        sb_sileo = self._create_sandbox(jb_mode="roothide")
        res = self._run_finalize(sb_sileo, [], jb_mode="roothide", pkg_manager="sileo")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        jb_s = Path(sb_sileo["jbroot"])  # type: ignore[arg-type]
        self.assertTrue((jb_s / "Applications/Sileo.app/Sileo").is_file())
        self.assertFalse((jb_s / "Applications/irisin.app").exists())
        self.assertFalse((jb_s / ".liter8-irisin-registered").exists())
        self.assertTrue((jb_s / ".liter8-sileo-registered").is_file())
        chk = self._run_finalize(sb_sileo, ["--check"], jb_mode="roothide", pkg_manager="sileo")
        self.assertEqual(chk.returncode, 0, chk.stdout + chk.stderr)

        # 2. irisin only: Irisin installed/overlaid/held/registered; Sileo skipped completely.
        sb_irisin = self._create_sandbox(jb_mode="roothide")
        jb_i = Path(sb_irisin["jbroot"])  # type: ignore[arg-type]
        dev_i = Path(sb_irisin["dev_root"])  # type: ignore[arg-type]
        res_i = self._run_finalize(sb_irisin, [], jb_mode="roothide", pkg_manager="irisin")
        self.assertEqual(res_i.returncode, 0, res_i.stdout + res_i.stderr)

        state_i = json.loads(Path(sb_irisin["state_file"]).read_text(encoding="utf-8"))  # type: ignore[arg-type]
        self.assertIn(EXPECTED_IRISIN_PKG, state_i["installed"])
        self.assertIn(EXPECTED_IRISIN_PKG, state_i["holds"])
        self.assertNotIn("org.coolstar.sileo", state_i["installed"])
        self.assertFalse((jb_i / "Applications/Sileo.app").exists())
        self.assertFalse((jb_i / ".liter8-sileo-registered").exists())
        self.assertEqual((jb_i / "Applications/irisin.app/irisin").read_bytes(), b"sanitized-irisin")
        self.assertEqual(os.readlink(jb_i / "Applications/irisin.app/.jbroot"), "../../.jbroot")
        self.assertTrue((jb_i / ".liter8-irisin-registered").is_file())
        events_i = [json.loads(l) for l in Path(sb_irisin["log_path"]).read_text().splitlines() if l.strip()]  # type: ignore[arg-type]
        uc_i = [e["args"] for e in events_i if e["kind"] == "uicache"]
        self.assertTrue(any("-p " in a and "Applications/irisin.app" in a for a in uc_i), uc_i)
        self.assertFalse(any("Sileo.app" in a for a in uc_i), uc_i)

        chk_i = self._run_finalize(sb_irisin, ["--check"], jb_mode="roothide", pkg_manager="irisin")
        self.assertEqual(chk_i.returncode, 0, chk_i.stdout + chk_i.stderr)

        # Negative --check checks for roothide + irisin:
        # 2a. System /Applications/irisin.app leak fails --check
        (dev_i / "Applications/irisin.app").mkdir()
        leak_chk = self._run_finalize(sb_irisin, ["--check"], jb_mode="roothide", pkg_manager="irisin")
        self.assertNotEqual(leak_chk.returncode, 0)
        (dev_i / "Applications/irisin.app").rmdir()

        # 2b. Missing .liter8-irisin-registered fails --check
        (jb_i / ".liter8-irisin-registered").unlink()
        unreg_chk = self._run_finalize(sb_irisin, ["--check"], jb_mode="roothide", pkg_manager="irisin")
        self.assertNotEqual(unreg_chk.returncode, 0)
        self.assertIn("irisin.app has not been registered", unreg_chk.stdout)
        (jb_i / ".liter8-irisin-registered").write_bytes(b"")

        # 2c. Missing hold fails --check
        state_i["holds"] = []
        Path(sb_irisin["state_file"]).write_text(json.dumps(state_i))  # type: ignore[arg-type]
        unheld_chk = self._run_finalize(sb_irisin, ["--check"], jb_mode="roothide", pkg_manager="irisin")
        self.assertNotEqual(unheld_chk.returncode, 0)
        state_i["holds"] = [EXPECTED_IRISIN_PKG]
        Path(sb_irisin["state_file"]).write_text(json.dumps(state_i))  # type: ignore[arg-type]

        # 2d. Wrong version in dpkg fails --check
        state_i["installed"][EXPECTED_IRISIN_PKG] = ["5.1.10", "install ok installed"]
        Path(sb_irisin["state_file"]).write_text(json.dumps(state_i))  # type: ignore[arg-type]
        ver_chk = self._run_finalize(sb_irisin, ["--check"], jb_mode="roothide", pkg_manager="irisin")
        self.assertNotEqual(ver_chk.returncode, 0)
        self.assertIn("expected 5.1.11", ver_chk.stdout)
        state_i["installed"][EXPECTED_IRISIN_PKG] = [EXPECTED_IRISIN_VER, "install ok installed"]
        Path(sb_irisin["state_file"]).write_text(json.dumps(state_i))  # type: ignore[arg-type]

        # 2e. Stale /var/jb LC_RPATH or get-task-allow on device binary fails --check and repairs on apply
        host_bin = Path(sb_irisin["payload_dir"]) / "irisin.app/irisin"  # type: ignore[arg-type]
        host_bak = Path(sb_irisin["root"]) / "irisin.host.bak"  # type: ignore[arg-type]
        shutil.move(str(host_bin), str(host_bak))
        try:
            for bad_bytes in (b"VARJB_WITH_RO_RPATH", b"NO_IRISIN_RO_RPATH", b"WITH_GET_TASK_ALLOW", b"NON_ADHOC_SIG"):
                (jb_i / "Applications/irisin.app/irisin").write_bytes(bad_bytes)
                bad_chk = self._run_finalize(sb_irisin, ["--check"], jb_mode="roothide", pkg_manager="irisin")
                self.assertNotEqual(bad_chk.returncode, 0, bad_bytes)
        finally:
            shutil.move(str(host_bak), str(host_bin))

        repair = self._run_finalize(sb_irisin, [], jb_mode="roothide", pkg_manager="irisin")
        self.assertEqual(repair.returncode, 0, repair.stdout + repair.stderr)
        self.assertEqual((jb_i / "Applications/irisin.app/irisin").read_bytes(), b"sanitized-irisin")

        # 3. both: installs, holds, overlays, and registers BOTH Sileo and Irisin.
        sb_both = self._create_sandbox(jb_mode="roothide")
        jb_b = Path(sb_both["jbroot"])  # type: ignore[arg-type]
        res_b = self._run_finalize(sb_both, [], jb_mode="roothide", pkg_manager="both")
        self.assertEqual(res_b.returncode, 0, res_b.stdout + res_b.stderr)
        self.assertEqual((jb_b / "Applications/Sileo.app/Sileo").read_bytes(), b"sanitized-8ent-sileo")
        self.assertEqual((jb_b / "Applications/irisin.app/irisin").read_bytes(), b"sanitized-irisin")
        self.assertTrue((jb_b / ".liter8-sileo-registered").is_file())
        self.assertTrue((jb_b / ".liter8-irisin-registered").is_file())
        chk_b = self._run_finalize(sb_both, ["--check"], jb_mode="roothide", pkg_manager="both")
        self.assertEqual(chk_b.returncode, 0, chk_b.stdout + chk_b.stderr)

        # In `both` mode, removing only Irisin registration fails --check.
        (jb_b / ".liter8-irisin-registered").unlink()
        chk_b_bad = self._run_finalize(sb_both, ["--check"], jb_mode="roothide", pkg_manager="both")
        self.assertNotEqual(chk_b_bad.returncode, 0)

    def test_finalize_rootless_sileo_irisin_and_both(self) -> None:
        # 1. sileo (unchanged): never touches wiki.qaq.irisin or .liter8-irisin-registered.
        sb_s = self._create_sandbox(jb_mode="rootless")
        jb_s = Path(sb_s["jbroot"])  # type: ignore[arg-type]
        res_s = self._run_finalize(sb_s, [], jb_mode="rootless", pkg_manager="sileo")
        self.assertEqual(res_s.returncode, 0, res_s.stdout + res_s.stderr)
        self.assertFalse((jb_s / "Applications/irisin.app").exists())
        self.assertFalse((jb_s / ".liter8-irisin-registered").exists())
        chk_s = self._run_finalize(sb_s, ["--check"], jb_mode="rootless", pkg_manager="sileo")
        self.assertEqual(chk_s.returncode, 0, chk_s.stdout + chk_s.stderr)

        # 2. irisin: stages deb with SHA-256 readback, dpkg -i, verifies binary, uicache -p, marker.
        sb_i = self._create_sandbox(jb_mode="rootless")
        jb_i = Path(sb_i["jbroot"])  # type: ignore[arg-type]
        # Real SHA check without shim fails closed on synthetic deb!
        bad_sha = self._run_finalize(sb_i, [], jb_mode="rootless", pkg_manager="irisin", use_sha_shim=False)
        self.assertNotEqual(bad_sha.returncode, 0)
        self.assertIn("does not match pinned SHA-256", bad_sha.stdout)

        res_i = self._run_finalize(sb_i, [], jb_mode="rootless", pkg_manager="irisin")
        self.assertEqual(res_i.returncode, 0, res_i.stdout + res_i.stderr)
        state_i = json.loads(Path(sb_i["state_file"]).read_text(encoding="utf-8"))  # type: ignore[arg-type]
        self.assertIn(EXPECTED_IRISIN_PKG, state_i["installed"])
        self.assertTrue((jb_i / "Applications/irisin.app/irisin").is_file())
        self.assertTrue((jb_i / ".liter8-irisin-registered").is_file())
        events_i = [json.loads(l) for l in Path(sb_i["log_path"]).read_text().splitlines() if l.strip()]  # type: ignore[arg-type]
        uc_i = [e["args"] for e in events_i if e["kind"] == "uicache"]
        self.assertTrue(any("-p " in a and "/var/jb/Applications/irisin.app" in a for a in uc_i), uc_i)

        chk_i = self._run_finalize(sb_i, ["--check"], jb_mode="rootless", pkg_manager="irisin")
        self.assertEqual(chk_i.returncode, 0, chk_i.stdout + chk_i.stderr)

        # Negative --check checks in rootless mode:
        # 2a. Non-adhoc or get-task-allow fails --check
        orig_bin = (jb_i / "Applications/irisin.app/irisin").read_bytes()
        for bad_bytes in (b"NON_ADHOC_SIG", b"WITH_GET_TASK_ALLOW", b"BAD_SIG"):
            (jb_i / "Applications/irisin.app/irisin").write_bytes(bad_bytes)
            bad_chk = self._run_finalize(sb_i, ["--check"], jb_mode="rootless", pkg_manager="irisin")
            self.assertNotEqual(bad_chk.returncode, 0, bad_bytes)
        (jb_i / "Applications/irisin.app/irisin").write_bytes(orig_bin)

        # 2b. Wrong version fails --check
        state_i["installed"][EXPECTED_IRISIN_PKG] = ["5.1.10", "install ok installed"]
        Path(sb_i["state_file"]).write_text(json.dumps(state_i))  # type: ignore[arg-type]
        ver_chk = self._run_finalize(sb_i, ["--check"], jb_mode="rootless", pkg_manager="irisin")
        self.assertNotEqual(ver_chk.returncode, 0)
        state_i["installed"][EXPECTED_IRISIN_PKG] = [EXPECTED_IRISIN_VER, "install ok installed"]
        Path(sb_i["state_file"]).write_text(json.dumps(state_i))  # type: ignore[arg-type]

        # 2c. Missing registration marker fails --check
        (jb_i / ".liter8-irisin-registered").unlink()
        unreg_chk = self._run_finalize(sb_i, ["--check"], jb_mode="rootless", pkg_manager="irisin")
        self.assertNotEqual(unreg_chk.returncode, 0)

        # 3. both in rootless mode: installs and verifies Irisin cleanly alongside rootless setup.
        sb_b = self._create_sandbox(jb_mode="rootless")
        jb_b = Path(sb_b["jbroot"])  # type: ignore[arg-type]
        res_b = self._run_finalize(sb_b, [], jb_mode="rootless", pkg_manager="both")
        self.assertEqual(res_b.returncode, 0, res_b.stdout + res_b.stderr)
        self.assertTrue((jb_b / "Applications/irisin.app/irisin").is_file())
        self.assertTrue((jb_b / ".liter8-irisin-registered").is_file())
        chk_b = self._run_finalize(sb_b, ["--check"], jb_mode="rootless", pkg_manager="both")
        self.assertEqual(chk_b.returncode, 0, chk_b.stdout + chk_b.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
