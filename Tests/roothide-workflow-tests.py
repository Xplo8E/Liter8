#!/usr/bin/env python3
"""Host workflow and mocked-SSH tests for RootHide mode (`LITER8_JB_MODE=roothide`).

Exercises `scripts/device_provision.py` and `scripts/device_userspace_reboot.py`
without PyUSB, real SSH, real iproxy, real device mounts, or network access.
"""

from __future__ import annotations

import ast
from contextlib import redirect_stdout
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
import tempfile
import unittest
from unittest.mock import patch


REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = REPO_ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import device_provision  # noqa: E402
import device_roothide  # noqa: E402
import device_userspace_reboot  # noqa: E402
from liter8_workflow import Context, WorkflowError  # noqa: E402


EXPECTED_ROOTHIDE_BOOTSTRAP_SHA256 = (
    "73beee2f377199b522dc5cb201c913119bd80be8aa481d8a7cb1ef4d5b417eb6"
)
VALID_JBROOT_NAME = ".jbroot-0123456789ABCDEF"
# Verify our test fixture constant mathematically:
# 0x01^0x23^0x45^0x67^0x89^0xAB^0xCD = 0x01^0x23=0x22, ^0x45=0x67, ^0x67=0x00,
# ^0x89=0x89, ^0xAB=0x22, ^0xCD=0xEF! So last byte 0xEF matches XOR!
VALID_JBROOT_NAME_2 = ".jbroot-1000000000000010"
# 0x10^0^0^0^0^0^0 = 0x10
BAD_CHECKSUM_JBROOT_NAME = ".jbroot-0123456789ABCDEE"
APPS_DIR = "/private/var/containers/Bundle/Application"

NORMAL_MOUNTS = (
    "/dev/disk1s1 on / (apfs, local, read-only)\n"
    "/dev/disk1s2 on /private/var (apfs, local, journaled)\n"
)
SYNTHETIC_L8REBOOT_BYTES = b"\xcf\xfa\xed\xfe\x00\xff\xfe\x80synthetic-roothide-l8reboot"


class FakeRoothideDevice:
    """Mocked Dropbear SSH + iproxy device for RootHide & rootless userspace reboot."""

    def __init__(
        self,
        test: unittest.TestCase,
        *,
        askpass: Path,
        jbroot_name: str | None = VALID_JBROOT_NAME,
    ) -> None:
        self.test = test
        self.askpass = askpass
        self.host = "localhost"
        self.port = "2222"

        self.var_jb_exists = False
        self.apps_dir_present = True
        self.jbroot_entries: list[tuple[str, str, str]] = []
        if jbroot_name is not None:
            self.jbroot_entries.append(("DIR", "0", f"{APPS_DIR}/{jbroot_name}"))

        self.mounts_output = NORMAL_MOUNTS
        self.l8reboot_executable = True
        self.l8reboot_binary = SYNTHETIC_L8REBOOT_BYTES
        self.l8reboot_sha_bytes = (
            hashlib.sha256(SYNTHETIC_L8REBOOT_BYTES).hexdigest() + "\n"
        ).encode("utf-8")
        self.executable_paths: set[str] = (
            {f"{APPS_DIR}/{jbroot_name}/usr/bin/l8reboot"} if jbroot_name else set()
        )
        self.autoenable_paths: set[str] = (
            {f"{APPS_DIR}/{jbroot_name}/.lhook_autoenable"} if jbroot_name else set()
        )
        self.status_returncode = 0
        self.status_stdout = "JAILBROKEN\neuid=0 lhook_session=off\n"
        self.jbboot_log = "=== jbboot start ===\npersona 99 created\n"
        self.trigger_returncode = 255
        self.ps_output = (
            "root   1 0.0 0.1 /sbin/launchd\n"
            "root  42 0.0 0.1 /usr/local/bin/pfwatch\n"
        )
        self.probe_returncode = 0
        self.probe_raw_override: str | None = None
        self.triggered = False
        self.after_trigger_hook = None
        self.remote_commands: list[str] = []

    def run_ssh(self, command: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        self.test.assertEqual(command[0], str(self.askpass))
        remote_cmd = command[-1]
        self.remote_commands.append(remote_cmd)
        rc, out, err = self._dispatch(remote_cmd)
        return subprocess.CompletedProcess(command, rc, stdout=out, stderr=err)

    def _dispatch(self, remote_cmd: str) -> tuple[int, bytes, bytes]:
        if remote_cmd == "exit 0":
            return 0, b"", b""
        if remote_cmd == "/sbin/mount":
            return 0, self.mounts_output.encode("utf-8"), b""
        if remote_cmd == "test -x /usr/local/bin/l8reboot":
            return (0, b"", b"") if self.l8reboot_executable else (1, b"", b"")
        if "cat /private/var/root/.liter8/l8reboot.sha256" in remote_cmd:
            return 0, self.l8reboot_sha_bytes, b""
        if remote_cmd == "cat /usr/local/bin/l8reboot":
            return 0, self.l8reboot_binary, b""
        if remote_cmd == "/usr/local/bin/l8reboot status":
            return self.status_returncode, self.status_stdout.encode("utf-8"), b""
        if remote_cmd == device_userspace_reboot.JBBOOT_LOG_READ_COMMAND:
            return 0, self.jbboot_log.encode("utf-8"), b""
        if remote_cmd == "/bin/ps aux":
            return 0, self.ps_output.encode("utf-8"), b""
        if remote_cmd == "/usr/local/bin/l8reboot":
            self.triggered = True
            if self.after_trigger_hook is not None:
                self.after_trigger_hook()
            return self.trigger_returncode, b"", b""
        if remote_cmd.startswith("test -x "):
            path = remote_cmd[len("test -x ") :]
            return (0, b"", b"") if path in self.executable_paths else (1, b"", b"")
        if remote_cmd.startswith("test -f "):
            path = remote_cmd[len("test -f ") :]
            return (0, b"", b"") if path in self.autoenable_paths else (1, b"", b"")

        roothide_probe = getattr(device_userspace_reboot, "ROOTHIDE_PROBE_COMMAND", None)
        if roothide_probe is not None and remote_cmd == roothide_probe:
            if self.probe_returncode != 0:
                return self.probe_returncode, b"", b"probe error\n"
            if self.probe_raw_override is not None:
                return 0, self.probe_raw_override.encode("utf-8"), b""
            if self.var_jb_exists:
                return 0, b"CONFLICT:/var/jb\n", b""
            if not self.apps_dir_present:
                return 0, b"NO_APPS_DIR\n", b""
            lines: list[str] = []
            for kind, uid, path in self.jbroot_entries:
                if kind == "DIR":
                    lines.append(f"DIR:{uid}:{path}")
                elif kind == "SYMLINK":
                    lines.append(f"SYMLINK:{path}")
                else:
                    lines.append(f"{kind}:{path}")
            payload = ("\n".join(lines) + "\n") if lines else ""
            return 0, payload.encode("utf-8"), b""

        self.test.fail(f"unexpected remote command: {remote_cmd!r}")
        return 1, b"", b""


class RoothideWorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="l8-roothide-wf-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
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

        # Symlink the real immutable payloads from the repo so sha256 checks run genuinely.
        (self.resources / "payloads/ssh.tar.gz").symlink_to(REPO_ROOT / "payloads/ssh.tar.gz")
        (self.resources / "payloads/oslog").symlink_to(REPO_ROOT / "payloads/oslog")

        self.askpass = self.resources / "device/askpass-sshpass"
        self.askpass.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        self.askpass.chmod(0o755)

        self.context_file = self.work / "context.json"
        self.context_file.write_text(
            json.dumps(
                {
                    "schema": 3,
                    "profileID": "fixture-profile",
                    "sourceRoot": str(self.source),
                    "components": {"iBSS": "Firmware/dfu/iBSS.im4p"},
                    "bootPlan": {
                        "normalIBSSAdditionalPlans": ["ibss-skip-display-init"],
                        "restoreIBSSAdditionalPlans": ["ibss-skip-display-init"],
                        "preservesIM4PCompression": False,
                        "normalBootUsesStaticTrustCache": False,
                        "patchesRestoreIBEC": False,
                        "optionalPassthroughFirmware": [],
                    },
                    "bootArguments": {
                        "restore": "rd=md0 -v fixture",
                        "normal": "-v fixture",
                    },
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
        self.context = Context(
            profile_id="fixture-profile",
            work=self.work,
            source=self.source,
            cfw=self.work / "CFW",
            components={"iBSS": "Firmware/dfu/iBSS.im4p"},
            liter8=self.liter8,
            resources=self.resources,
            product_version="18.7.12",
            build="22H390",
        )
        self.base_env = {
            "LITER8_CONTEXT": str(self.context_file),
            "LITER8_SELF": str(self.liter8),
            "LITER8_RESOURCE_DIR": str(self.resources),
        }

    def _create_valid_rootfs(self) -> tuple[Path, dict[str, str]]:
        mount = self.root / "rootfs-mnt"
        (mount / "sbin").mkdir(parents=True, exist_ok=True)
        (mount / "System/Library/xpc").mkdir(parents=True, exist_ok=True)
        (mount / "Applications/Setup.app").mkdir(parents=True, exist_ok=True)
        (mount / "sbin/launchd").write_bytes(b"launchd-bytes")
        (mount / "System/Library/xpc/launchd.plist").write_bytes(b"plist-bytes")
        launchd_sha = hashlib.sha256(b"launchd-bytes").hexdigest()
        cache_sha = hashlib.sha256(b"plist-bytes").hexdigest()
        return mount, {
            "LITER8_LAUNCHD_SHA": launchd_sha,
            "LITER8_LAUNCHD_CACHE_SHA": cache_sha,
            "LITER8_LAUNCHD_CACHE_DAEMONS": "300",
            "LITER8_SETUP_METHODS": "58",
        }

    def _run_provision(
        self,
        *,
        action: str,
        extra_env: dict[str, str] | None = None,
        mock_rootfs: bool = False,
    ) -> list:
        env = {**self.base_env, "LITER8_FW_ACTION": action}
        if extra_env:
            env.update(extra_env)
        previous_cwd = Path.cwd()
        try:
            os.chdir(self.work)
            with (
                patch.dict(os.environ, env, clear=True),
                patch.object(device_provision, "execute") as mock_execute,
            ):
                if mock_rootfs:
                    mount, guard_env = self._create_valid_rootfs()
                    with (
                        patch.dict(os.environ, {**env, **guard_env, "IPSW_ROOT": str(mount)}, clear=True),
                        patch.object(device_provision, "validate_rootfs"),
                    ):
                        device_provision.provision()
                else:
                    device_provision.provision()
            return list(mock_execute.call_args_list)
        finally:
            os.chdir(previous_cwd)

    def _run_userspace_reboot_main(
        self,
        device: FakeRoothideDevice,
        *,
        env_overrides: dict[str, str | None] | None = None,
    ) -> str:
        env = {**self.base_env, "LITER8_FW_ACTION": "userspace-reboot"}
        if env_overrides:
            for key, value in env_overrides.items():
                if value is None:
                    env.pop(key, None)
                else:
                    env[key] = value
        previous_cwd = Path.cwd()
        stdout = io.StringIO()
        try:
            os.chdir(self.work)
            with (
                patch.dict(os.environ, env, clear=True),
                patch("device_userspace_reboot.subprocess.run", side_effect=device.run_ssh),
                patch("device_userspace_reboot.shutil.which", return_value="/usr/local/bin/iproxy"),
                redirect_stdout(stdout),
            ):
                device_userspace_reboot.main()
        finally:
            os.chdir(previous_cwd)
        return stdout.getvalue()

    def _run_userspace_reboot_core(
        self,
        device: FakeRoothideDevice,
        *,
        check_only: bool = False,
        env_overrides: dict[str, str] | None = None,
        jb_mode: str | None = None,
    ) -> tuple[str, list[float]]:
        clock = [0.0]
        sleeps: list[float] = []

        def fake_sleep(seconds: float) -> None:
            sleeps.append(seconds)
            clock[0] += seconds

        stdout = io.StringIO()
        with (
            patch.dict(os.environ, env_overrides or {}, clear=True),
            patch("device_userspace_reboot.subprocess.run", side_effect=device.run_ssh),
            patch("device_userspace_reboot.shutil.which", return_value="/usr/local/bin/iproxy"),
            redirect_stdout(stdout),
        ):
            kwargs: dict[str, object] = {
                "check_only": check_only,
                "poll_interval": 5.0,
                "timeout": 60.0,
                "sleep_fn": fake_sleep,
                "monotonic_fn": lambda: clock[0],
            }
            if jb_mode is not None:
                kwargs["jb_mode"] = jb_mode
            device_userspace_reboot.userspace_reboot(self.context, **kwargs)
        return stdout.getvalue(), sleeps

    # ------------------------------------------------------------------ hygiene

    def test_no_pyusb_dependency(self) -> None:
        for path in (Path(device_userspace_reboot.__file__), Path(__file__).resolve()):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, {"usb", "restore_cfw"})
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, {"usb", "restore_cfw"})

    # ------------------------------------------------- device_provision.py tests

    def test_device_provision_pins_exact_roothide_bootstrap_sha256(self) -> None:
        self.assertEqual(
            device_provision.ROOTHIDE_BOOTSTRAP_SHA256,
            EXPECTED_ROOTHIDE_BOOTSTRAP_SHA256,
        )

    def test_device_provision_rejects_invalid_jb_mode_fail_closed(self) -> None:
        for bad_mode in ("bogus", "", "ROOTHIDE", "roothide ", "1"):
            for action in ("bootstrap", "provision", "finalize", "setup-shell", "setup-debugger"):
                with self.subTest(bad_mode=bad_mode, action=action):
                    previous_cwd = Path.cwd()
                    try:
                        os.chdir(self.work)
                        env = {
                            **self.base_env,
                            "LITER8_FW_ACTION": action,
                            "LITER8_JB_MODE": bad_mode,
                        }
                        with (
                            patch.dict(os.environ, env, clear=True),
                            patch.object(device_provision, "prepare_runtime") as mock_runtime,
                            patch.object(device_provision, "execute") as mock_execute,
                        ):
                            with self.assertRaisesRegex(WorkflowError, "LITER8_JB_MODE"):
                                device_provision.provision()
                        mock_runtime.assert_not_called()
                        mock_execute.assert_not_called()
                    finally:
                        os.chdir(previous_cwd)

    def test_device_provision_rootless_still_requires_bootstrap_1900_sha256(self) -> None:
        # Missing bootstrap_1900.tar.zst fails closed in default rootless mode.
        with self.assertRaisesRegex(WorkflowError, "bootstrap archive failed"):
            self._run_provision(action="bootstrap")

        # Corrupted bootstrap_1900.tar.zst fails closed.
        (self.resources / "device/bootstrap_1900.tar.zst").write_bytes(b"corrupt")
        with self.assertRaisesRegex(WorkflowError, "bootstrap archive failed"):
            self._run_provision(action="bootstrap", extra_env={"LITER8_JB_MODE": "rootless"})

        # Valid bootstrap_1900.tar.zst succeeds and forwards rootless mode.
        (self.resources / "device/bootstrap_1900.tar.zst").unlink()
        (self.resources / "device/bootstrap_1900.tar.zst").symlink_to(
            REPO_ROOT / "device/bootstrap_1900.tar.zst"
        )
        calls = self._run_provision(action="bootstrap")
        self.assertEqual([c.args[0].name for c in calls], ["install_bootstrap.sh"])
        self.assertEqual(calls[0].kwargs["environment"]["LITER8_JB_MODE"], "rootless")

    def test_device_provision_roothide_allows_deferred_download_when_absent(self) -> None:
        # bootstrap_roothide_1900.tar.zst (and bootstrap_1900.tar.zst) are absent:
        # roothide mode permits deferred download during bootstrap and fetch_payloads (provision),
        # as well as finalize/setup-shell/setup-debugger, while forwarding LITER8_JB_MODE=roothide.
        boot_calls = self._run_provision(
            action="bootstrap", extra_env={"LITER8_JB_MODE": "roothide"}
        )
        self.assertEqual([c.args[0].name for c in boot_calls], ["install_bootstrap.sh"])
        self.assertEqual(boot_calls[0].kwargs["environment"]["LITER8_JB_MODE"], "roothide")

        prov_calls = self._run_provision(
            action="provision",
            extra_env={"LITER8_JB_MODE": "roothide"},
            mock_rootfs=True,
        )
        self.assertEqual(
            [c.args[0].name for c in prov_calls],
            ["fetch_payloads.sh", "install_dropbear.sh", "sshrd_provision.sh"],
        )
        for c in prov_calls:
            self.assertEqual(c.kwargs["environment"]["LITER8_JB_MODE"], "roothide")
            self.assertEqual(c.kwargs["environment"]["LITER8_PKG_MANAGER"], "sileo")

        for action, expected_scripts in (
            ("finalize", ["finalize.sh"]),
            ("setup-shell", ["setup_shell.sh"]),
            ("setup-debugger", ["fetch_payloads.sh", "setup_debugger.sh"]),
        ):
            with self.subTest(action=action):
                calls = self._run_provision(
                    action=action, extra_env={"LITER8_JB_MODE": "roothide"}
                )
                self.assertEqual([c.args[0].name for c in calls], expected_scripts)
                for c in calls:
                    self.assertEqual(c.kwargs["environment"]["LITER8_JB_MODE"], "roothide")
                    self.assertEqual(c.kwargs["environment"]["LITER8_PKG_MANAGER"], "sileo")

    def test_device_provision_roothide_forwards_and_validates_pkg_manager(self) -> None:
        for pkg_manager in ("sileo", "irisin", "both"):
            with self.subTest(pkg_manager=pkg_manager):
                prov_calls = self._run_provision(
                    action="provision",
                    extra_env={"LITER8_JB_MODE": "roothide", "LITER8_PKG_MANAGER": pkg_manager},
                    mock_rootfs=True,
                )
                self.assertEqual(
                    [c.args[0].name for c in prov_calls],
                    ["fetch_payloads.sh", "install_dropbear.sh", "sshrd_provision.sh"],
                )
                for c in prov_calls:
                    self.assertEqual(c.kwargs["environment"]["LITER8_PKG_MANAGER"], pkg_manager)
                fin_calls = self._run_provision(
                    action="finalize",
                    extra_env={"LITER8_JB_MODE": "roothide", "LITER8_PKG_MANAGER": pkg_manager},
                )
                self.assertEqual([c.args[0].name for c in fin_calls], ["finalize.sh"])
                self.assertEqual(fin_calls[0].kwargs["environment"]["LITER8_PKG_MANAGER"], pkg_manager)

        for bad_pm in ("bogus", "", "IRISIN", "irisin "):
            with self.subTest(bad_pm=bad_pm):
                previous_cwd = Path.cwd()
                try:
                    os.chdir(self.work)
                    env = {
                        **self.base_env,
                        "LITER8_FW_ACTION": "finalize",
                        "LITER8_JB_MODE": "roothide",
                        "LITER8_PKG_MANAGER": bad_pm,
                    }
                    with (
                        patch.dict(os.environ, env, clear=True),
                        patch.object(device_provision, "prepare_runtime") as mock_runtime,
                        patch.object(device_provision, "execute") as mock_execute,
                    ):
                        with self.assertRaisesRegex(WorkflowError, "LITER8_PKG_MANAGER"):
                            device_provision.provision()
                    mock_runtime.assert_not_called()
                    mock_execute.assert_not_called()
                finally:
                    os.chdir(previous_cwd)

    def test_device_provision_roothide_rejects_corrupted_archive_and_accepts_pinned_hash(self) -> None:
        roothide_archive = self.resources / "device/bootstrap_roothide_1900.tar.zst"
        roothide_archive.write_bytes(b"corrupted-roothide-bootstrap")

        # Real sha256_file rejects mismatched content in source/device.
        with self.assertRaisesRegex(WorkflowError, "roothide bootstrap archive failed"):
            self._run_provision(action="bootstrap", extra_env={"LITER8_JB_MODE": "roothide"})

        # Broken symlink also fails closed.
        roothide_archive.unlink()
        roothide_archive.symlink_to(self.root / "nonexistent.tar.zst")
        with self.assertRaisesRegex(WorkflowError, "roothide bootstrap archive failed"):
            self._run_provision(action="bootstrap", extra_env={"LITER8_JB_MODE": "roothide"})

        # Corrupted cached archive left in device-runtime/workflow fails closed too.
        roothide_archive.unlink()
        staged_workflow = self.work / "device-runtime/workflow"
        staged_workflow.mkdir(parents=True, exist_ok=True)
        (staged_workflow / "bootstrap_roothide_1900.tar.zst").write_bytes(b"tampered-stage")
        with self.assertRaisesRegex(WorkflowError, "roothide bootstrap archive failed"):
            self._run_provision(action="bootstrap", extra_env={"LITER8_JB_MODE": "roothide"})
        (staged_workflow / "bootstrap_roothide_1900.tar.zst").unlink()

        # When sha256_file matches ROOTHIDE_BOOTSTRAP_SHA256, prepare_runtime succeeds and copies it.
        roothide_archive.write_bytes(b"valid-placeholder")
        real_sha256 = device_provision.sha256_file

        def selective_sha(path: Path) -> str:
            if path.name == "bootstrap_roothide_1900.tar.zst":
                return EXPECTED_ROOTHIDE_BOOTSTRAP_SHA256
            return real_sha256(path)

        with patch.object(device_provision, "sha256_file", side_effect=selective_sha):
            calls = self._run_provision(
                action="bootstrap", extra_env={"LITER8_JB_MODE": "roothide"}
            )
        self.assertEqual([c.args[0].name for c in calls], ["install_bootstrap.sh"])
        self.assertEqual(calls[0].kwargs["environment"]["LITER8_JB_MODE"], "roothide")
        self.assertTrue((staged_workflow / "bootstrap_roothide_1900.tar.zst").is_file())

    # ------------------------------------------ device_userspace_reboot.py tests

    def test_jbrand_and_jbroot_name_validation(self) -> None:
        self.assertEqual(device_userspace_reboot.jbrand_checksum(0x0123456789ABCDEF), 0xEF)
        self.assertTrue(device_userspace_reboot.is_valid_jbroot_name(VALID_JBROOT_NAME))
        self.assertTrue(device_userspace_reboot.is_valid_jbroot_name(VALID_JBROOT_NAME_2))
        # High bytes XOR to 0x00 with non-zero full 64-bit value is valid.
        self.assertTrue(device_userspace_reboot.is_valid_jbroot_name(".jbroot-0101000000000000"))

        invalid_names = (
            "",
            ".jbroot-0000000000000000",  # zero jbrand forbidden
            BAD_CHECKSUM_JBROOT_NAME,  # bad XOR checksum
            ".jbroot-0123456789abcdef",  # lowercase hex forbidden
            ".jbroot-0123456789ABCDE",   # too short
            ".jbroot-0123456789ABCDEF0", # too long
            ".jbroot-0123456789ABCDEF ", # trailing space
            "jbroot-0123456789ABCDEF",   # missing leading dot
            "../.jbroot-0123456789ABCDEF",
            ".jbroot-0123456789ABCDEF/usr",
            ".jbroot-GGGGGGGGGGGGGGGG",
        )
        for name in invalid_names:
            with self.subTest(name=name):
                self.assertFalse(device_userspace_reboot.is_valid_jbroot_name(name))

    def test_userspace_reboot_rejects_invalid_jb_mode(self) -> None:
        for bad_mode in ("bogus", "", "ROOTHIDE"):
            with self.subTest(bad_mode=bad_mode):
                device = FakeRoothideDevice(self, askpass=self.askpass)
                with self.assertRaisesRegex(WorkflowError, "LITER8_JB_MODE"):
                    self._run_userspace_reboot_main(
                        device, env_overrides={"LITER8_JB_MODE": bad_mode}
                    )
                self.assertEqual(device.remote_commands, [])

                with self.assertRaisesRegex(WorkflowError, "LITER8_JB_MODE"):
                    self._run_userspace_reboot_core(device, check_only=True, jb_mode=bad_mode)
                self.assertEqual(device.remote_commands, [])

    def test_userspace_reboot_rootless_mode_keeps_exact_var_jb_probes(self) -> None:
        for env_mode in (None, "rootless"):
            with self.subTest(env_mode=env_mode):
                device = FakeRoothideDevice(self, askpass=self.askpass, jbroot_name=None)
                device.executable_paths = {"/var/jb/usr/bin/l8reboot"}
                device.autoenable_paths = {"/var/jb/.lhook_autoenable"}
                overrides = {"LITER8_JB_MODE": env_mode} if env_mode is not None else None
                out = self._run_userspace_reboot_main(
                    device,
                    env_overrides={**(overrides or {}), "LITER8_CHECK_ONLY": "1"},
                )
                self.assertIn("test -x /var/jb/usr/bin/l8reboot", device.remote_commands)
                self.assertIn("/var/jb/usr/bin/l8reboot present and executable", out)
                self.assertNotIn(
                    device_userspace_reboot.ROOTHIDE_PROBE_COMMAND,
                    device.remote_commands,
                )

    def test_roothide_check_mode_discovers_unique_jbroot_and_verifies_wrapper(self) -> None:
        device = FakeRoothideDevice(self, askpass=self.askpass, jbroot_name=VALID_JBROOT_NAME)
        out = self._run_userspace_reboot_main(
            device,
            env_overrides={"LITER8_JB_MODE": "roothide", "LITER8_CHECK_ONLY": "1"},
        )
        expected_jbroot = f"{APPS_DIR}/{VALID_JBROOT_NAME}"
        self.assertIn(f"test -x {expected_jbroot}/usr/bin/l8reboot", device.remote_commands)
        self.assertNotIn("test -x /var/jb/usr/bin/l8reboot", device.remote_commands)
        self.assertNotIn("/usr/local/bin/l8reboot", device.remote_commands)
        self.assertIn(f"{expected_jbroot}/usr/bin/l8reboot present and executable", out)
        self.assertIn(expected_jbroot, out)

        # Missing wrapper inside <jbroot> fails closed.
        device_missing_wrap = FakeRoothideDevice(
            self, askpass=self.askpass, jbroot_name=VALID_JBROOT_NAME
        )
        device_missing_wrap.executable_paths.clear()
        with self.assertRaisesRegex(WorkflowError, f"{expected_jbroot}/usr/bin/l8reboot"):
            self._run_userspace_reboot_core(
                device_missing_wrap, check_only=True, jb_mode="roothide"
            )

    def test_roothide_full_reboot_uses_jbroot_autoenable_and_completes(self) -> None:
        for autoenable in (True, False):
            with self.subTest(autoenable=autoenable):
                device = FakeRoothideDevice(
                    self, askpass=self.askpass, jbroot_name=VALID_JBROOT_NAME
                )
                expected_jbroot = f"{APPS_DIR}/{VALID_JBROOT_NAME}"
                if not autoenable:
                    device.autoenable_paths.clear()
                device.after_trigger_hook = lambda dev=device: setattr(
                    dev,
                    "jbboot_log",
                    "=== jbboot start ===\npersona 99 created\n=== jbboot start ===\n",
                )
                out, sleeps = self._run_userspace_reboot_core(
                    device, check_only=False, jb_mode="roothide"
                )
                self.assertEqual(sleeps, [5.0])
                self.assertTrue(device.triggered)
                self.assertIn(f"test -f {expected_jbroot}/.lhook_autoenable", device.remote_commands)
                self.assertNotIn("test -f /var/jb/.lhook_autoenable", device.remote_commands)
                self.assertNotIn("test -x /var/jb/usr/bin/l8reboot", device.remote_commands)
                if autoenable:
                    self.assertIn(f"{expected_jbroot}/.lhook_autoenable is present", out)
                else:
                    self.assertIn(f"{expected_jbroot}/.lhook_autoenable is absent", out)
                self.assertIn("userspace reboot complete", out)

    def test_roothide_fails_closed_on_mixed_mode_missing_duplicate_bad_xor_symlink_or_nonroot(
        self,
    ) -> None:
        expected_jbroot = f"{APPS_DIR}/{VALID_JBROOT_NAME}"

        cases: list[tuple[str, dict[str, object], str]] = [
            (
                "var_jb_exists_alone",
                {"var_jb_exists": True, "jbroot_entries": []},
                r"/var/jb exists",
            ),
            (
                "var_jb_coexists_with_valid_jbroot",
                {
                    "var_jb_exists": True,
                    "jbroot_entries": [("DIR", "0", expected_jbroot)],
                },
                r"/var/jb exists",
            ),
            (
                "zero_jbroots",
                {"jbroot_entries": []},
                r"no valid RootHide \.jbroot-",
            ),
            (
                "apps_dir_missing",
                {"apps_dir_present": False, "jbroot_entries": []},
                r"applications directory is missing",
            ),
            (
                "two_valid_jbroots",
                {
                    "jbroot_entries": [
                        ("DIR", "0", expected_jbroot),
                        ("DIR", "0", f"{APPS_DIR}/{VALID_JBROOT_NAME_2}"),
                    ]
                },
                r"multiple RootHide \.jbroot-",
            ),
            (
                "bad_xor_checksum",
                {
                    "jbroot_entries": [
                        ("DIR", "0", f"{APPS_DIR}/{BAD_CHECKSUM_JBROOT_NAME}")
                    ]
                },
                r"invalid RootHide jbroot directory name",
            ),
            (
                "lowercase_hex_name",
                {
                    "jbroot_entries": [
                        ("DIR", "0", f"{APPS_DIR}/.jbroot-0123456789abcdef")
                    ]
                },
                r"invalid RootHide jbroot directory name",
            ),
            (
                "symlink_jbroot",
                {"jbroot_entries": [("SYMLINK", expected_jbroot)]},
                r"must not be a symbolic link",
            ),
            (
                "symlink_alongside_valid_jbroot",
                {
                    "jbroot_entries": [
                        ("DIR", "0", expected_jbroot),
                        ("SYMLINK", f"{APPS_DIR}/{VALID_JBROOT_NAME_2}"),
                    ]
                },
                r"must not be a symbolic link",
            ),
            (
                "non_root_owned_jbroot",
                {"jbroot_entries": [("DIR", "501", expected_jbroot)]},
                r"not root-owned",
            ),
            (
                "regular_file_jbroot",
                {"jbroot_entries": [("OTHER", expected_jbroot)]},
                r"not a directory",
            ),
            (
                "probe_nonzero_exit",
                {"probe_returncode": 1},
                r"failed to probe RootHide jbroot",
            ),
            (
                "unexpected_probe_line",
                {"probe_raw_override": "GARBAGE_LINE\n"},
                r"unexpected RootHide probe output",
            ),
        ]

        for label, mutations, pattern in cases:
            for check_only in (True, False):
                with self.subTest(case=label, check_only=check_only):
                    device = FakeRoothideDevice(self, askpass=self.askpass, jbroot_name=None)
                    for attr, value in mutations.items():
                        if attr == "jbroot_entries":
                            normalized = [
                                (entry[0], entry[1], entry[2])
                                if len(entry) == 3
                                else (entry[0], "0", entry[1])
                                for entry in value  # type: ignore[union-attr]
                            ]
                            device.jbroot_entries = normalized
                        else:
                            setattr(device, attr, value)

                    with self.assertRaisesRegex(WorkflowError, pattern):
                        self._run_userspace_reboot_core(
                            device, check_only=check_only, jb_mode="roothide"
                        )
                    self.assertFalse(device.triggered)
                    self.assertNotIn("/usr/local/bin/l8reboot", device.remote_commands)

    def test_roothide_fails_closed_if_var_jb_appears_post_reboot(self) -> None:
        device = FakeRoothideDevice(self, askpass=self.askpass, jbroot_name=VALID_JBROOT_NAME)

        def create_var_jb_during_reboot() -> None:
            device.jbboot_log = "=== jbboot start ===\n=== jbboot start ===\n"
            device.var_jb_exists = True

        device.after_trigger_hook = create_var_jb_during_reboot
        with self.assertRaisesRegex(WorkflowError, r"/var/jb exists"):
            self._run_userspace_reboot_core(device, check_only=False, jb_mode="roothide")

    def test_roothide_probe_shell_script_real_sh_execution(self) -> None:
        """Execute the real POSIX probe shell logic under /bin/sh against temp dirs."""
        probe_cmd = device_userspace_reboot.ROOTHIDE_PROBE_COMMAND
        # Verify unmodified command passes /bin/sh syntax check.
        syntax = subprocess.run(["/bin/sh", "-n", "-c", probe_cmd], capture_output=True)
        self.assertEqual(syntax.returncode, 0, syntax.stderr.decode("utf-8", errors="replace"))

        with tempfile.TemporaryDirectory(prefix="l8-sh-probe-") as tmp:
            root = Path(tmp).resolve()
            fake_var_jb = root / "var/jb"
            fake_priv_var_jb = root / "private/var/jb"
            fake_apps = root / "private/var/containers/Bundle/Application"
            fake_apps.mkdir(parents=True)

            # Rewrite the hardcoded device paths in a single pass to our temp sandbox paths.
            replacements = {
                "/private/var/containers/Bundle/Application": str(fake_apps),
                "/private/var/jb": str(fake_priv_var_jb),
                "/var/jb": str(fake_var_jb),
            }
            path_re = re.compile("|".join(re.escape(k) for k in replacements))
            test_cmd = path_re.sub(lambda m: replacements[m.group(0)], probe_cmd)

            def run_real_probe(cmd: str) -> device_userspace_reboot.SshResult:
                self.assertEqual(cmd, probe_cmd)
                proc = subprocess.run(["/bin/sh", "-c", test_cmd], capture_output=True)
                return device_userspace_reboot.SshResult(
                    proc.returncode, proc.stdout, proc.stderr
                )

            with patch.object(device_userspace_reboot, "ROOTHIDE_APPS_DIR", str(fake_apps)):
                # 1. Empty apps dir (only a normal 36-char App Store UUID dir) -> fails closed (0 jbroots).
                (fake_apps / "11111111-2222-3333-4444-555555555555").mkdir()
                with self.assertRaisesRegex(WorkflowError, r"no valid RootHide \.jbroot-"):
                    device_userspace_reboot.resolve_roothide_jbroot(run_real_probe)

                # 2. Dangling symlink at /var/jb -> fails closed!
                fake_var_jb.parent.mkdir(parents=True)
                fake_var_jb.symlink_to(root / "does-not-exist")
                with self.assertRaisesRegex(WorkflowError, r"/var/jb exists"):
                    device_userspace_reboot.resolve_roothide_jbroot(run_real_probe)
                fake_var_jb.unlink()

                # 2b. Directory at /private/var/jb -> fails closed!
                fake_priv_var_jb.mkdir(parents=True)
                with self.assertRaisesRegex(WorkflowError, r"/private/var/jb exists"):
                    device_userspace_reboot.resolve_roothide_jbroot(run_real_probe)
                fake_priv_var_jb.rmdir()

                # 3. Symlink .jbroot-* -> fails closed!
                sym_target = root / "outside"
                sym_target.mkdir()
                sym_jb = fake_apps / VALID_JBROOT_NAME
                sym_jb.symlink_to(sym_target)
                with self.assertRaisesRegex(WorkflowError, r"must not be a symbolic link"):
                    device_userspace_reboot.resolve_roothide_jbroot(run_real_probe)
                sym_jb.unlink()

                # 4. Real directory with invalid XOR checksum -> fails closed!
                bad_dir = fake_apps / BAD_CHECKSUM_JBROOT_NAME
                bad_dir.mkdir()
                with self.assertRaisesRegex(WorkflowError, r"invalid RootHide jbroot"):
                    device_userspace_reboot.resolve_roothide_jbroot(run_real_probe)
                bad_dir.rmdir()

                # 5. Real directory with valid name, uid check patched to current user for unprivileged host test.
                good_dir = fake_apps / VALID_JBROOT_NAME
                good_dir.mkdir()
                with patch.object(
                    device_userspace_reboot,
                    "ROOTHIDE_REQUIRED_UID",
                    str(os.geteuid()),
                ):
                    resolved = device_userspace_reboot.resolve_roothide_jbroot(run_real_probe)
                    self.assertEqual(resolved, str(good_dir))

                    # 6. Second valid directory -> fails closed!
                    good_dir2 = fake_apps / VALID_JBROOT_NAME_2
                    good_dir2.mkdir()
                    with self.assertRaisesRegex(WorkflowError, r"multiple RootHide \.jbroot-"):
                        device_userspace_reboot.resolve_roothide_jbroot(run_real_probe)


class DeviceRootHideCommandTests(unittest.TestCase):
    """Mocked-SSH unit tests for `scripts/device_roothide.py`."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="l8-dev-rh-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        self.resources = self.root / "resources"
        (self.resources / "device").mkdir(parents=True)
        self.askpass = self.resources / "device/askpass-sshpass"
        self.askpass.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        self.askpass.chmod(0o755)
        self.source = self.root / "source"
        self.source.mkdir(parents=True)
        self.liter8 = self.root / "liter8"
        self.liter8.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        self.liter8.chmod(0o755)
        self.ctx_path = self.root / "context.json"
        self.ctx_path.write_text(
            json.dumps({
                "schema": 3,
                "profileID": "ios27-test-n104ap",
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
                "bootArguments": {
                    "restore": "rd=md0 -v fixture",
                    "normal": "-v fixture",
                },
                "tss": {
                    "productType": "iPhone12,1",
                    "deviceClass": "n104ap",
                    "boardID": 4,
                    "chipID": 32816,
                    "build": "24B5110a",
                    "productVersion": "27.0",
                },
            }),
            encoding="utf-8",
        )
        self.base_env = {
            "LITER8_RESOURCE_DIR": str(self.resources),
            "LITER8_CONTEXT": str(self.ctx_path),
            "LITER8_SELF": str(self.liter8),
            "LITER8_SSH_HOST": "localhost",
            "LITER8_SSH_PORT": "2222",
        }

    def _run_with_mock_ssh(self, env_extra: dict[str, str], handler):
        env = {**self.base_env, **env_extra}
        calls: list[str] = []

        def fake_run(cmd, **kwargs):
            remote = cmd[-1]
            calls.append(remote)
            rc, out, err = handler(remote)
            return subprocess.CompletedProcess(cmd, rc, stdout=out.encode(), stderr=err.encode())

        buf = io.StringIO()
        with patch.dict(os.environ, env, clear=False), \
             patch.object(device_roothide.subprocess, "run", side_effect=fake_run), \
             redirect_stdout(buf):
            device_roothide.run_roothide()
        return calls, buf.getvalue()

    def test_status_varclean_rerandomize_and_blacklist(self) -> None:
        jb = f"{APPS_DIR}/{VALID_JBROOT_NAME}"

        def handler(remote: str):
            if remote == "exit 0":
                return 0, "", ""
            if remote == "/sbin/mount":
                return 0, NORMAL_MOUNTS, ""
            if remote == device_userspace_reboot.ROOTHIDE_PROBE_COMMAND:
                return 0, f"DIR:0:{jb}\n", ""
            if remote == "test -x /usr/local/bin/l8roothide":
                return 0, "", ""
            if remote == "/usr/local/bin/l8roothide status":
                return 0, "mode: roothide\nleaks: 0\n", ""
            if remote == "/usr/local/bin/l8roothide varclean --check":
                return 0, "varclean check: 0 trace(s) found\n", ""
            if remote == "/usr/local/bin/l8roothide rerandomize --check":
                return 0, f"rerandomize check: OK (current={VALID_JBROOT_NAME})\n", ""
            if remote == "/usr/local/bin/l8roothide rerandomize --reboot":
                return 255, f"rerandomized: {VALID_JBROOT_NAME} -> {VALID_JBROOT_NAME_2}\n", ""
            if remote == f"{jb}/usr/bin/lhookctl blacklist mode whitelist":
                return 0, "whitelist\n", ""
            if remote == f"{jb}/usr/bin/lhookctl blacklist add com.example.bank":
                return 0, "", ""
            return 1, "", f"unexpected: {remote}"

        _, out = self._run_with_mock_ssh({"LITER8_ROOTHIDE_SUBCMD": "status"}, handler)
        self.assertIn("mode: roothide", out)

        _, out = self._run_with_mock_ssh(
            {"LITER8_ROOTHIDE_SUBCMD": "varclean", "LITER8_CHECK_ONLY": "1"}, handler
        )
        self.assertIn("0 trace(s) found", out)

        _, out = self._run_with_mock_ssh(
            {"LITER8_ROOTHIDE_SUBCMD": "rerandomize", "LITER8_CHECK_ONLY": "1"}, handler
        )
        self.assertIn("rerandomize check: OK", out)

        _, out = self._run_with_mock_ssh(
            {"LITER8_ROOTHIDE_SUBCMD": "rerandomize", "LITER8_ROOTHIDE_REBOOT": "1"}, handler
        )
        self.assertIn("userspace reboot triggered", out)

        _, out = self._run_with_mock_ssh(
            {"LITER8_ROOTHIDE_SUBCMD": "blacklist", "LITER8_ROOTHIDE_ARG1": "mode", "LITER8_ROOTHIDE_ARG2": "whitelist"},
            handler,
        )
        self.assertIn("whitelist", out)

        self._run_with_mock_ssh(
            {"LITER8_ROOTHIDE_SUBCMD": "blacklist", "LITER8_ROOTHIDE_ARG1": "add", "LITER8_ROOTHIDE_ARG2": "com.example.bank"},
            handler,
        )

    def test_refuses_sshrd_and_conflicts_fail_closed(self) -> None:
        def sshrd_handler(remote: str):
            if remote == "exit 0":
                return 0, "", ""
            if remote == "/sbin/mount":
                return 0, "/dev/md0 on / (hfs, local)\n", ""
            return 1, "", ""

        with self.assertRaisesRegex(WorkflowError, r"SSHRD"):
            self._run_with_mock_ssh({"LITER8_ROOTHIDE_SUBCMD": "status"}, sshrd_handler)

        def conflict_handler(remote: str):
            if remote == "exit 0":
                return 0, "", ""
            if remote == "/sbin/mount":
                return 0, NORMAL_MOUNTS, ""
            if remote == device_userspace_reboot.ROOTHIDE_PROBE_COMMAND:
                return 0, "CONFLICT:/var/jb\n", ""
            return 1, "", ""

        with self.assertRaisesRegex(WorkflowError, r"/var/jb exists"):
            self._run_with_mock_ssh({"LITER8_ROOTHIDE_SUBCMD": "status"}, conflict_handler)

        def missing_helper_handler(remote: str):
            if remote == "exit 0":
                return 0, "", ""
            if remote == "/sbin/mount":
                return 0, NORMAL_MOUNTS, ""
            if remote == device_userspace_reboot.ROOTHIDE_PROBE_COMMAND:
                return 0, f"DIR:0:{APPS_DIR}/{VALID_JBROOT_NAME}\n", ""
            if remote == "test -x /usr/local/bin/l8roothide":
                return 1, "", ""
            return 1, "", ""

        with self.assertRaisesRegex(WorkflowError, r"l8roothide is missing"):
            self._run_with_mock_ssh({"LITER8_ROOTHIDE_SUBCMD": "status"}, missing_helper_handler)

        with self.assertRaisesRegex(WorkflowError, r"whitespace or control"):
            device_roothide._validate_token("bad entry", "blacklist entry")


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


EXPECTED_CONTAINER_ENTITLEMENTS = {
    "platform-application": True,
    "com.apple.private.security.no-container": True,
    "com.apple.private.security.storage.AppBundles": True,
    "com.apple.private.security.storage.AppDataContainers": True,
}
EXPECTED_REBOOT_ENTITLEMENTS = {
    **EXPECTED_CONTAINER_ENTITLEMENTS,
    "com.apple.private.xpc.launchd.userspace-reboot": True,
}


class L8RoothideHelperAndEntitlementTests(unittest.TestCase):
    """Host unit tests for l8roothide varclean and System helper entitlements."""

    def test_varclean_catches_trollstorelite_and_ighostvt_residuals_and_check_is_readonly(self) -> None:
        if os.uname().sysname != "Darwin" or shutil.which("xcrun") is None:
            self.skipTest("macOS xcrun required to compile host l8roothide test binary")

        with tempfile.TemporaryDirectory(prefix="l8-rh-varclean-") as tmp:
            root = Path(tmp).resolve()
            var_root = root / "var"
            apps_dir = var_root / "containers/Bundle/Application"
            ag_dir = var_root / "mobile/Containers/Shared/AppGroup"
            tmp_dir = var_root / "tmp"
            var_jb = var_root / "jb"

            jb_prim = apps_dir / VALID_JBROOT_NAME
            jb_sec = ag_dir / VALID_JBROOT_NAME
            jb_prim.mkdir(parents=True)
            (jb_sec / "var").mkdir(parents=True)
            tmp_dir.mkdir(parents=True)

            # Residuals targeted by Bug 2 secondary
            residual_dirs = [
                var_root / "mobile/Library/Caches/com.opa334.TrollStoreLite",
                var_root / "mobile/Library/Caches/wiki.qaq.iGhostVT",
                var_root / "mobile/Library/Saved Application State/com.opa334.TrollStoreLite.savedState",
                var_root / "mobile/Library/Saved Application State/wiki.qaq.iGhostVT.savedState",
                var_root / "mobile/Library/SplashBoard/Snapshots/com.opa334.TrollStoreLite",
                var_root / "mobile/Library/SplashBoard/Snapshots/wiki.qaq.iGhostVT",
            ]
            for d in residual_dirs:
                d.mkdir(parents=True)
                (d / "marker.dat").write_text("residual", encoding="utf-8")

            prefs_dir = var_root / "mobile/Library/Preferences"
            prefs_dir.mkdir(parents=True)
            residual_files = [
                prefs_dir / "com.opa334.TrollStoreLite.plist",
                prefs_dir / "wiki.qaq.iGhostVT.plist",
            ]
            for f in residual_files:
                f.write_bytes(b"plist-residual")

            # Protected Apple & Liter8 paths that must NEVER be touched
            (var_root / "dropbear").mkdir(parents=True)
            protected_files = [
                var_root / "dropbear/host_key",
                var_root / "mobile/jbboot.log",
                tmp_dir / "sbext.token",
                prefs_dir / "com.apple.Preferences.plist",
                prefs_dir / "com.liter8.passcode.db",
            ]
            for pf in protected_files:
                pf.write_text("KEEP", encoding="utf-8")
            protected_dirs = [
                var_root / "mobile/Library/Caches/com.apple.Safari",
                var_root / "mobile/Library/Saved Application State/com.apple.mobilesafari.savedState",
                var_root / "mobile/Library/SplashBoard/Snapshots/com.apple.Preferences",
            ]
            for pd in protected_dirs:
                pd.mkdir(parents=True)
                (pd / "keep.dat").write_text("KEEP", encoding="utf-8")

            bin_path = root / "l8roothide"
            subprocess.run(
                [
                    "xcrun",
                    "clang",
                    "-std=c99",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-O2",
                    "-DL8_JBROOT_SKIP_UID_CHECK",
                    "-DL8_RH_SKIP_SUBPROCESSES",
                    f'-DL8_RH_VAR_ROOT="{var_root}"',
                    f'-DL8_RH_TMP_DIR="{tmp_dir}"',
                    f'-DL8_JBROOT_APPS_DIR="{apps_dir}"',
                    f'-DL8_JBROOT_APPGROUP_DIR="{ag_dir}"',
                    f'-DL8_JBROOT_VAR_JB_PATH="{var_jb}"',
                    f'-DL8_RH_IOS_APPS_PREFIX="{apps_dir}"',
                    f'-DL8_RH_IOS_APPGROUP_PREFIX="{ag_dir}"',
                    "-I",
                    str(REPO_ROOT / "device/common"),
                    "-I",
                    str(REPO_ROOT / "device/launchdhook"),
                    str(REPO_ROOT / "device/roothide/l8roothide.c"),
                    "-o",
                    str(bin_path),
                ],
                check=True,
            )

            # 1. --check is strictly read-only and reports all 8 orphaned residuals
            chk = subprocess.run([str(bin_path), "varclean", "--check"], capture_output=True, text=True)
            self.assertEqual(chk.returncode, 0, chk.stdout + chk.stderr)
            self.assertIn("varclean check: 8 trace(s) found", chk.stdout)
            for p in [*residual_dirs, *residual_files]:
                self.assertIn(f"TRACE: {p}", chk.stdout)
                self.assertTrue(p.exists(), f"--check mutated {p}")
            for p in [*protected_files, *protected_dirs]:
                self.assertNotIn(str(p), chk.stdout)

            # 2. varclean removes all 8 residuals and preserves protected paths + .jbroot-*
            run = subprocess.run([str(bin_path), "varclean"], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("8 found, 8 cleaned, 0 failed", run.stdout)
            for p in [*residual_dirs, *residual_files]:
                self.assertFalse(p.exists(), f"residual left behind: {p}")
            self.assertTrue(jb_prim.is_dir())
            self.assertTrue(jb_sec.is_dir())
            for pf in protected_files:
                self.assertEqual(pf.read_text(encoding="utf-8"), "KEEP")
            for pd in protected_dirs:
                self.assertEqual((pd / "keep.dat").read_text(encoding="utf-8"), "KEEP")

            # 3. Second varclean is an idempotent no-op
            again = subprocess.run([str(bin_path), "varclean"], capture_output=True, text=True)
            self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
            self.assertIn("0 found, 0 cleaned, 0 failed", again.stdout)

            # 4. Mixed-mode conflict refuses varclean without removing residual
            var_jb.mkdir()
            (prefs_dir / "com.opa334.TrollStoreLite.plist").write_bytes(b"keep")
            mixed = subprocess.run([str(bin_path), "varclean"], capture_output=True, text=True)
            self.assertNotEqual(mixed.returncode, 0)
            self.assertIn("cannot discover jailbreak root", mixed.stderr)
            self.assertTrue((prefs_dir / "com.opa334.TrollStoreLite.plist").exists())

            # 5. Pure rootless mode refuses varclean without removing residual
            shutil.rmtree(jb_prim)
            refused = subprocess.run([str(bin_path), "varclean"], capture_output=True, text=True)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("refusing to run in rootless mode", refused.stderr)
            self.assertTrue((prefs_dir / "com.opa334.TrollStoreLite.plist").exists())

    def test_system_helper_build_scripts_produce_expected_slices_and_entitlements(self) -> None:
        sdk = _resolve_ios_sdk()
        if sdk is None:
            self.skipTest("iPhoneOS SDK unavailable")
        ldid = _resolve_real_ldid()

        with tempfile.TemporaryDirectory(prefix="l8-helpers-sdk-") as tmp:
            stage = Path(tmp).resolve()
            shutil.copytree(REPO_ROOT / "device/common", stage / "device/common")
            shutil.copy2(REPO_ROOT / "device/build-common.sh", stage / "device/build-common.sh")
            shutil.copytree(REPO_ROOT / "device/launchdhook", stage / "device/launchdhook")
            shutil.copytree(REPO_ROOT / "device/boothelper", stage / "device/boothelper")
            shutil.copytree(REPO_ROOT / "device/reboot", stage / "device/reboot")
            shutil.copytree(REPO_ROOT / "device/roothide", stage / "device/roothide")
            (stage / "tools").mkdir()
            shutil.copy2(ldid, stage / "tools/ldid_macosx_arm64")

            specs = [
                ("boothelper", "l8boot", "com.liter8.l8boot", EXPECTED_CONTAINER_ENTITLEMENTS),
                ("reboot", "l8reboot", "com.liter8.l8reboot", EXPECTED_REBOOT_ENTITLEMENTS),
                ("roothide", "l8roothide", "com.liter8.l8roothide", EXPECTED_CONTAINER_ENTITLEMENTS),
            ]
            for subdir, bin_name, ident, expected_ents in specs:
                with self.subTest(helper=bin_name):
                    out_bin = stage / "device" / subdir / bin_name
                    if out_bin.exists():
                        out_bin.unlink()
                    res = subprocess.run(
                        [str(stage / "device" / subdir / "build.sh")],
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                    self.assertTrue(out_bin.is_file())

                    archs = subprocess.check_output(["lipo", "-archs", str(out_bin)], text=True).split()
                    self.assertEqual(sorted(archs), ["arm64", "arm64e"])

                    cs_dv = subprocess.run(["codesign", "-dv", str(out_bin)], capture_output=True, text=True)
                    cs_text = cs_dv.stdout + cs_dv.stderr
                    self.assertEqual(cs_dv.returncode, 0, cs_text)
                    self.assertIn("flags=0x2(adhoc)", cs_text)
                    self.assertIn(f"Identifier={ident}", cs_text)
                    self.assertEqual(subprocess.run(["codesign", "-v", str(out_bin)]).returncode, 0)

                    cs_ent = subprocess.check_output(
                        ["codesign", "-d", "--entitlements", "-", "--xml", str(out_bin)],
                        stderr=subprocess.DEVNULL,
                    )
                    self.assertEqual(plistlib.loads(cs_ent), expected_ents)

                    for arch in ("arm64", "arm64e"):
                        slice_path = stage / f"{bin_name}.{arch}"
                        subprocess.run(
                            ["lipo", "-thin", arch, str(out_bin), "-output", str(slice_path)],
                            check=True,
                        )
                        raw = subprocess.check_output([str(ldid), "-e", str(slice_path)])
                        self.assertEqual(plistlib.loads(raw), expected_ents)


class ProvisionHelperEntitlementTests(unittest.TestCase):
    """Exercise sshrd_provision.sh entitlement checks with real ldid/codesign/lipo."""

    _tmp_dir: tempfile.TemporaryDirectory[str] | None = None
    _base_bins: dict[str, Path] = {}
    _ldid: Path

    @classmethod
    def setUpClass(cls) -> None:
        sdk = _resolve_ios_sdk()
        if sdk is None:
            raise unittest.SkipTest("iPhoneOS SDK unavailable")
        cls._ldid = _resolve_real_ldid()
        cls._tmp_dir = tempfile.TemporaryDirectory(prefix="l8-prov-ent-")
        root = Path(cls._tmp_dir.name).resolve()

        exec_src = root / "stub_exec.c"
        exec_src.write_text("int main(void) { return 0; }\n", encoding="utf-8")
        exec_base = root / "exec_base"
        subprocess.run(
            [
                "xcrun",
                "clang",
                "-isysroot",
                sdk,
                "-arch",
                "arm64",
                "-arch",
                "arm64e",
                "-miphoneos-version-min=15.0",
                "-O2",
                str(exec_src),
                "-o",
                str(exec_base),
            ],
            check=True,
        )

        dylib_src = root / "stub_dylib.c"
        dylib_src.write_text(
            "#include <unistd.h>\n"
            "static pid_t my_getpid(void) { return getpid(); }\n"
            "__attribute__((used, section(\"__DATA,__interpose\")))\n"
            "static struct { const void *n; const void *o; } _i[] = { { (void *)my_getpid, (void *)getpid } };\n",
            encoding="utf-8",
        )
        dylib_base = root / "dylib_base.dylib"
        subprocess.run(
            [
                "xcrun",
                "clang",
                "-isysroot",
                sdk,
                "-arch",
                "arm64",
                "-arch",
                "arm64e",
                "-miphoneos-version-min=15.0",
                "-dynamiclib",
                "-O2",
                str(dylib_src),
                "-o",
                str(dylib_base),
            ],
            check=True,
        )
        cls._base_bins = {"exec": exec_base, "dylib": dylib_base}

    @classmethod
    def tearDownClass(cls) -> None:
        if cls._tmp_dir is not None:
            cls._tmp_dir.cleanup()

    def _sign_copy(
        self,
        kind: str,
        dst: Path,
        ident: str,
        entitlements: dict[str, bool] | None,
    ) -> None:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(self._base_bins[kind], dst)
        cmd = [str(self._ldid), f"-I{ident}", "-Cadhoc"]
        if entitlements is not None:
            ent_file = dst.with_suffix(dst.suffix + ".ent.tmp")
            ent_file.write_bytes(plistlib.dumps(entitlements, fmt=plistlib.FMT_XML))
            cmd.append(f"-S{ent_file}")
        else:
            cmd.append("-S")
            ent_file = None
        cmd.append(str(dst))
        try:
            subprocess.run(cmd, check=True)
        finally:
            if ent_file is not None and ent_file.exists():
                ent_file.unlink()
        dst.chmod(0o755)

    def _make_workspace(self, tmp_root: Path, *, jb_mode: str = "roothide") -> dict[str, object]:
        device_dir = tmp_root / "device"
        tools_dir = tmp_root / "tools"
        fake_bin = tmp_root / "fake_bin"
        mnt1 = tmp_root / "vols/disk1s1"
        mnt2 = tmp_root / "vols/disk1s2"
        mnt6 = tmp_root / "vols/disk1s6"
        rootfs = tmp_root / "rootfs"
        for d in (device_dir, tools_dir, fake_bin, mnt1, mnt2, mnt6, rootfs):
            d.mkdir(parents=True)

        repo_dev = REPO_ROOT / "device"
        for name in (
            "sshrd_provision.sh",
            "askpass-sshpass",
            "apfs_role.py",
            "patch_launchd_cache.py",
            "add_jbboot.py",
            "add_ddi_services.py",
            "patch_watchdogd_job.py",
            "ellekit.pin",
            "ellekit-roothide.pin",
            "common/jbroot.sh",
        ):
            dst = device_dir / name
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(repo_dev / name, dst)
            if os.access(repo_dev / name, os.X_OK):
                dst.chmod(0o755)
        (device_dir / "launchdhook").mkdir()
        (device_dir / "launchdhook/lhook.deny").write_text("launchd\n", encoding="utf-8")
        (device_dir / "launchdhook/verify_diff.py").write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n", encoding="utf-8")
        (device_dir / "launchdhook/verify_diff.py").chmod(0o755)
        (device_dir / "patch_setup.py").write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n", encoding="utf-8")
        (device_dir / "patch_setup.py").chmod(0o755)
        (device_dir / "userland_fixups.py").write_text(
            "#!/usr/bin/env python3\nimport shutil, sys\n"
            "if len(sys.argv) >= 6 and sys.argv[1] == 'binary':\n"
            "    shutil.copyfile(sys.argv[3], sys.argv[4])\n"
            "    open(sys.argv[5], 'w').write('[]\\n')\nsys.exit(0)\n",
            encoding="utf-8",
        )
        (device_dir / "userland_fixups.py").chmod(0o755)

        shutil.copy2(self._ldid, tools_dir / "ldid_macosx_arm64")
        for tool_name, content in (
            ("gtar", "#!/bin/sh\necho 'tar (GNU tar) 1.35'\n"),
            ("timeout", '#!/bin/sh\nshift; exec "$@"\n'),
            ("sync", "#!/bin/sh\nexit 0\n"),
            ("chown", "#!/bin/sh\nexit 0\n"),
            ("mount_apfs", "#!/bin/sh\nexit 0\n"),
            ("iproxy", "#!/bin/sh\nexit 1\n"),
            (
                "mount",
                "#!/bin/sh\n"
                "echo 'md0 on / (hfs, local, read-only)'\n"
                "echo '/dev/disk1s1 on /mnt1 (apfs, local)'\n"
                "echo '/dev/disk1s2 on /mnt2 (apfs, local)'\n"
                "echo '/dev/disk1s6 on /mnt6 (apfs, local, read-only)'\n",
            ),
            (
                "ioreg",
                "#!/bin/sh\ncat <<'EOF'\n"
                '+-o System@1 <class AppleAPFSVolume, id 0x1>\n  "Role" = ("System")\n  "BSD Name" = "disk1s1"\n'
                '+-o Data@2 <class AppleAPFSVolume, id 0x2>\n  "Role" = ("Data")\n  "BSD Name" = "disk1s2"\n'
                '+-o Preboot@6 <class AppleAPFSVolume, id 0x6>\n  "Role" = ("Preboot")\n  "BSD Name" = "disk1s6"\n'
                "EOF\n",
            ),
            (
                "ls",
                "#!/usr/bin/env python3\nimport subprocess, sys\n"
                "p = subprocess.run(['/bin/ls', *sys.argv[1:]], capture_output=True, text=True)\n"
                "if p.stderr: sys.stderr.write(p.stderr)\n"
                "if p.returncode != 0: sys.exit(p.returncode)\n"
                "if any(a.startswith('-') and 'n' in a[1:] for a in sys.argv[1:]):\n"
                "    out = []\n"
                "    for line in p.stdout.splitlines(keepends=True):\n"
                "        parts = line.split(None, 4)\n"
                "        if len(parts) >= 5 and parts[2].isdigit():\n"
                "            idx = line.find(parts[2], len(parts[0]) + len(parts[1]))\n"
                "            line = line[:idx] + '0' + line[idx + len(parts[2]):]\n"
                "        out.append(line)\n"
                "    sys.stdout.write(''.join(out))\n"
                "else:\n"
                "    sys.stdout.write(p.stdout)\n",
            ),
        ):
            p = fake_bin / tool_name
            p.write_text(content, encoding="utf-8")
            p.chmod(0o755)
        shutil.copy2(fake_bin / "gtar", tools_dir / "gtar")

        ssh_script = fake_bin / "ssh"
        ssh_script.write_text(
            "#!/bin/sh\n"
            "while [ $# -gt 0 ]; do case \"$1\" in -o|-p) shift 2 ;; *) break ;; esac; done\n"
            "shift\n"
            "cmd=\"$*\"\n"
            "translated=$(printf '%s' \"$cmd\" | /usr/bin/sed \\\n"
            "  -e 's# on /mnt# on __KEEP_MNT__#g' \\\n"
            "  -e 's#/mnt1#__MNT1__#g' \\\n"
            "  -e 's#/mnt2#__MNT2__#g' \\\n"
            "  -e 's#/mnt6#__MNT6__#g' \\\n"
            "  -e 's#__KEEP_MNT__#/mnt#g' \\\n"
            "  -e 's#/sbin/mount_apfs#__BIN__/mount_apfs#g' \\\n"
            "  -e 's#/sbin/mount#__BIN__/mount#g' \\\n"
            "  -e 's#/usr/sbin/ioreg#__BIN__/ioreg#g' \\\n"
            "  -e 's#/usr/sbin/chown#__BIN__/chown#g')\n"
            "PATH=\"__BIN__:/usr/bin:/bin:/usr/sbin:/sbin\"\n"
            "export PATH\n"
            "exec /bin/sh -c \"$translated\"\n"
            .replace("__MNT1__", str(mnt1))
            .replace("__MNT2__", str(mnt2))
            .replace("__MNT6__", str(mnt6))
            .replace("__BIN__", str(fake_bin)),
            encoding="utf-8",
        )
        ssh_script.chmod(0o755)

        sys.path.insert(0, str(repo_dev))
        from add_ddi_services import CACHE_KEY as DDI_KEY, DDI_SERVICES_JOB  # noqa: E402
        from add_jbboot import CACHE_KEY as JB_KEY, JBBOOT_JOB  # noqa: E402
        from patch_launchd_cache import CACHE_KEY as DB_KEY, DROPBEAR_JOB  # noqa: E402

        cache_doc = {
            "LaunchDaemons": {
                "/System/Library/LaunchDaemons/com.apple.watchdogd.plist": {
                    "Label": "com.apple.watchdogd",
                    "ProgramArguments": ["/usr/libexec/watchdogd"],
                    "MachServices": {"com.apple.watchdogd.optin.registration": True},
                },
                DB_KEY: dict(DROPBEAR_JOB),
                JB_KEY: dict(JBBOOT_JOB),
                DDI_KEY: dict(DDI_SERVICES_JOB),
            }
        }
        (mnt1 / "System/Library/xpc").mkdir(parents=True)
        (mnt1 / "System/Library/xpc/launchd.plist").write_bytes(plistlib.dumps(cache_doc, fmt=plistlib.FMT_BINARY))
        (mnt1 / "System/Library/xpc/launchd.plist.sig").write_bytes(b"sig")

        (mnt6 / "sep-firmware.img4").write_bytes(b"sep")
        for app in ("Camera", "MobileSafari", "Calculator", "Maps", "Photos"):
            (mnt1 / f"Applications/{app}.app").mkdir(parents=True)
        setup_dir = mnt1 / "Applications/Setup.app"
        setup_dir.mkdir(parents=True)
        self._sign_copy("exec", setup_dir / "Setup", "com.apple.purplebuddy", None)
        shutil.copy2(setup_dir / "Setup", setup_dir / "Setup.orig")

        (mnt1 / "bin").mkdir()
        (mnt1 / "bin/sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (mnt1 / "bin/sh").chmod(0o755)
        for dp in (
            mnt1 / "System/Library/Frameworks/LocalAuthentication.framework/Support/coreauthd",
            mnt1 / "usr/libexec/mobileactivationd",
            mnt1 / "System/Library/Frameworks/CryptoTokenKit.framework/ctkd",
            mnt1 / "usr/libexec/lockdownd",
            mnt1 / "usr/libexec/remotepairingdeviced",
            mnt1 / "usr/sbin/wifid",
            mnt1 / "System/Library/Frameworks/CoreTelephony.framework/Support/CommCenter",
        ):
            dp.parent.mkdir(parents=True, exist_ok=True)
            dp.write_bytes(b"daemon")
            dp.with_name(dp.name + ".orig").write_bytes(b"daemon")

        payload_dir = device_dir / ("payload-roothide" if jb_mode == "roothide" else "payload")
        payload_dir.mkdir(parents=True)
        (mnt1 / "usr/lib").mkdir(parents=True, exist_ok=True)
        for dylib in (
            "l8pair.dylib",
            "l8remotepairing.dylib",
            "l8coreauth.dylib",
            "l8fdr.dylib",
            "l8wifi.dylib",
            "l8keychain.dylib",
            "l8trustd.dylib",
            "l8usermanager.dylib",
        ):
            self._sign_copy("dylib", payload_dir / dylib, f"com.liter8.{dylib}", None)
            shutil.copy2(payload_dir / dylib, mnt1 / "usr/lib" / dylib)

        for marker in (
            mnt1 / "usr/lib/.liter8-fdr-sik-bypass",
            mnt1 / "usr/lib/.liter8-remotepairing-fallback",
            mnt1 / "usr/lib/.liter8-wifi-credentials",
            mnt1 / "usr/lib/.liter8-keychain",
            mnt1 / "usr/lib/.liter8-trustd",
            mnt1 / "usr/lib/.liter8-usermanager",
            mnt2 / "root/Library/Lockdown/.liter8-pairing-fallback",
        ):
            marker.parent.mkdir(parents=True, exist_ok=True)
            marker.write_bytes(b"")
            marker.chmod(0o644)
        (mnt2 / "root/Library/Lockdown/liter8_pairing_key.der").write_bytes(b"der")

        (mnt1 / "usr/libexec").mkdir(parents=True, exist_ok=True)
        (mnt1 / "usr/libexec/securityd").write_bytes(
            b"\x00" * 32 + b"\x18\x00\x00\x80" + b"\x00" * 20 + b"/usr/lib/l8keychain.dylib\x00"
        )
        (mnt1 / "usr/libexec/trustd").write_bytes(
            b"\x00" * 32 + b"\x18\x00\x00\x80" + b"\x00" * 20 + b"/usr/lib/l8trustd.dylib\x00"
        )
        (mnt1 / "usr/libexec/usermanagerd").write_bytes(
            b"\x00" * 32 + b"\x18\x00\x00\x80" + b"\x00" * 20 + b"/usr/lib/l8usermanager.dylib\x00"
        )
        (mnt1 / "private/etc").mkdir(parents=True, exist_ok=True)
        (mnt1 / "private/etc/passwd").write_text("_securityd:*:0:0::/var/empty:/usr/bin/false\n", encoding="utf-8")
        (mnt2 / "Keychains").mkdir(parents=True, exist_ok=True)
        (mnt2 / "Keychains/l8keychain.master").write_bytes(b"k" * 32)
        (mnt2 / "Keychains/l8keychain.master").chmod(0o600)
        (mnt2 / "db/com.apple.xpc.launchd").mkdir(parents=True, exist_ok=True)
        (mnt2 / "db/com.apple.xpc.launchd/disabled.plist").write_bytes(b"disabled")
        (device_dir / "t8030_apticket.der").write_bytes(b"ticket")
        (mnt1 / "private/etc/resolv.conf").write_text("nameserver 1.1.1.1\n", encoding="utf-8")

        if jb_mode == "roothide":
            jbroot = mnt2 / "containers/Bundle/Application" / VALID_JBROOT_NAME
            jbroot.mkdir(parents=True)
            (jbroot / ".jbroot").symlink_to(".")
            (jbroot / "bin").mkdir()
            (jbroot / "bin/.jbroot").symlink_to("../.jbroot")
            (jbroot / "usr/bin").mkdir(parents=True)
            (jbroot / "usr/bin/.jbroot").symlink_to("../../.jbroot")
            (jbroot / "etc").mkdir()
            (jbroot / "etc/lhook.deny").write_text("launchd\n", encoding="utf-8")
            (jbroot / ".installed_usbl8r").write_bytes(b"")
            (jbroot / "usr/bin/uicache").write_bytes(b"uicache")
            (jbroot / "usr/bin/uicache").chmod(0o755)
            sileo_app = jbroot / "Applications/Sileo.app"
            sileo_app.mkdir(parents=True)
            (sileo_app / "giveMeRoot").write_bytes(b"gmr")
            (sileo_app / "giveMeRoot").chmod(0o4755)
            (sileo_app / ".jbroot").symlink_to("../../.jbroot")

            # RootHide ElleKit / TweakInject layout
            (jbroot / "usr/lib/ellekit").mkdir(parents=True)
            (jbroot / "usr/lib/TweakInject").mkdir(parents=True)
            (jbroot / "usr/share/doc/ellekit").mkdir(parents=True)
            (jbroot / "Library/Frameworks/CydiaSubstrate.framework").mkdir(parents=True)
            (jbroot / "usr/lib/.jbroot").symlink_to("../../.jbroot")
            (jbroot / "usr/lib/ellekit/.jbroot").symlink_to("../../../.jbroot")
            (jbroot / "usr/lib/TweakInject/.jbroot").symlink_to("../../../.jbroot")
            (jbroot / "usr/lib/TweakLoader.dylib").symlink_to("ellekit/libinjector.dylib")
            (jbroot / "usr/lib/TweakInject.dylib").symlink_to("ellekit/libinjector.dylib")
            (jbroot / "usr/lib/libsubstrate.dylib").symlink_to("libellekit.dylib")
            (jbroot / "usr/lib/libhooker.dylib").symlink_to("libellekit.dylib")
            (jbroot / "usr/lib/libblackjack.dylib").symlink_to("libellekit.dylib")
            (jbroot / "Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate").symlink_to("../../../usr/lib/libellekit.dylib")
        else:
            jbroot = mnt2 / "jb"
            (jbroot / "usr/bin").mkdir(parents=True)
            (jbroot / "etc").mkdir(parents=True)
            (jbroot / "etc/lhook.deny").write_text("launchd\n", encoding="utf-8")
            (jbroot / ".installed_usbl8r").write_bytes(b"")
            (mnt1 / "Applications/Sileo.app").mkdir(parents=True)
            (mnt1 / "Applications/Sileo.app/giveMeRoot").write_bytes(b"gmr")
            (mnt1 / "Applications/Sileo.app/giveMeRoot").chmod(0o4755)
            (payload_dir / "uicache").write_bytes(b"uicache27")
            (jbroot / "usr/bin/uicache").write_bytes(b"uicache27")

        # Populate host & device tweaks (including l8sepbag with container entitlements)
        host_tw = payload_dir / "tweaks"
        (host_tw / "TweakInject").mkdir(parents=True)
        for fname, dev_rel, mode in (
            ("libinjector.dylib", "usr/lib/ellekit/libinjector.dylib", 0o755),
            ("MobileSafety.dylib", "usr/lib/ellekit/MobileSafety.dylib", 0o755),
        ):
            self._sign_copy("dylib", host_tw / fname, f"com.liter8.{fname}", None)
            dst = jbroot / dev_rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(host_tw / fname, dst)
            dst.chmod(mode)
        if jb_mode == "roothide":
            for fname, dev_rel in (
                ("libellekit.dylib", "usr/lib/libellekit.dylib"),
                ("libroot.dylib", "usr/lib/libroot.dylib"),
            ):
                self._sign_copy("dylib", host_tw / fname, f"com.liter8.{fname}", None)
                shutil.copy2(host_tw / fname, jbroot / dev_rel)
            tweak_names = (
                "l8localauth", "l8persona", "l8files", "l8lsrebuild", "l8icloud",
                "l8cdp", "l8ctkd", "l8act", "l8rebootui", "l8roothidehooks", "l8cfprefshook",
                "l8measure",
            )
        else:
            shutil.copy2(host_tw / "libinjector.dylib", jbroot / "usr/lib/TweakLoader.dylib")
            tweak_names = (
                "l8localauth", "l8persona", "l8files", "l8lsrebuild", "l8icloud",
                "l8cdp", "l8ctkd", "l8act", "l8rebootui", "l8measure",
            )
        (host_tw / "LICENSE").write_text("BSD-3-Clause\n", encoding="utf-8")
        (host_tw / "LICENSE").chmod(0o644)
        (jbroot / "usr/share/doc/ellekit").mkdir(parents=True, exist_ok=True)
        shutil.copy2(host_tw / "LICENSE", jbroot / "usr/share/doc/ellekit/LICENSE")
        (jbroot / "usr/share/doc/ellekit/LICENSE").chmod(0o644)

        self._sign_copy("exec", host_tw / "l8sepbag", "com.liter8.l8sepbag", EXPECTED_CONTAINER_ENTITLEMENTS)
        shutil.copy2(host_tw / "l8sepbag", jbroot / "usr/bin/l8sepbag")

        (jbroot / "usr/lib/TweakInject").mkdir(parents=True, exist_ok=True)
        for tname in tweak_names:
            self._sign_copy("dylib", host_tw / f"TweakInject/{tname}.dylib", f"com.liter8.{tname}", None)
            shutil.copy2(host_tw / f"TweakInject/{tname}.dylib", jbroot / f"usr/lib/TweakInject/{tname}.dylib")
            pl = host_tw / f"TweakInject/{tname}.plist"
            pl.write_bytes(plistlib.dumps({"Filter": {"Bundles": ["com.apple.springboard"]}}))
            pl.chmod(0o644)
            shutil.copy2(pl, jbroot / f"usr/lib/TweakInject/{tname}.plist")
            (jbroot / f"usr/lib/TweakInject/{tname}.plist").chmod(0o644)

        (mnt1 / "usr/local/bin").mkdir(parents=True, exist_ok=True)
        jbboot_hp = device_dir / "boot/jbboot.sh"
        jbboot_hp.parent.mkdir(parents=True, exist_ok=True)
        jbboot_hp.write_text("#!/bin/sh\n", encoding="utf-8")
        jbboot_hp.chmod(0o755)
        shutil.copy2(jbboot_hp, mnt1 / "usr/local/bin/jbboot.sh")
        for rel, dev_p, ident in (
            ("spawnprobe/personaalloc", mnt1 / "usr/local/bin/personaalloc", "com.liter8.personaalloc"),
            ("photoforce/pfwatch", mnt1 / "usr/local/bin/pfwatch", "com.liter8.pfwatch"),
            ("photoforce/pfruntimeprobe", jbroot / "usr/bin/pfruntimeprobe", "com.liter8.pfruntimeprobe"),
        ):
            self._sign_copy("exec", device_dir / rel, ident, None)
            shutil.copy2(device_dir / rel, dev_p)
        if jb_mode == "roothide":
            (jbroot / "bin").mkdir(parents=True, exist_ok=True)
            shutil.copy2(jbboot_hp, jbroot / "bin/jbboot.sh")

        self._sign_copy("exec", device_dir / "ddiwatch/ddiwatch", "com.liter8.ddiwatch", None)
        shutil.copy2(device_dir / "ddiwatch/ddiwatch", mnt1 / "usr/local/bin/ddiwatch")

        self._sign_copy("exec", device_dir / "boothelper/l8boot", "com.liter8.l8boot", EXPECTED_CONTAINER_ENTITLEMENTS)
        shutil.copy2(device_dir / "boothelper/l8boot", mnt1 / "usr/local/bin/l8boot")

        self._sign_copy("exec", device_dir / "reboot/l8reboot", "com.liter8.l8reboot", EXPECTED_REBOOT_ENTITLEMENTS)
        shutil.copy2(device_dir / "reboot/l8reboot", mnt1 / "usr/local/bin/l8reboot")
        (mnt2 / "root/.liter8").mkdir(parents=True, exist_ok=True)
        (mnt2 / "root/.liter8").chmod(0o700)
        pin = mnt2 / "root/.liter8/l8reboot.sha256"
        pin.write_text(hashlib.sha256((device_dir / "reboot/l8reboot").read_bytes()).hexdigest() + "\n", encoding="utf-8")
        pin.chmod(0o600)

        if jb_mode == "roothide":
            self._sign_copy("exec", device_dir / "roothide/l8roothide", "com.liter8.l8roothide", EXPECTED_CONTAINER_ENTITLEMENTS)
            shutil.copy2(device_dir / "roothide/l8roothide", mnt1 / "usr/local/bin/l8roothide")

        launchd_orig = b"synthetic-stock-launchd"
        (payload_dir / "launchd.orig").write_bytes(launchd_orig)
        self._sign_copy("exec", payload_dir / "launchd.hooked", "com.apple.xpc.launchd", None)
        (mnt1 / "sbin").mkdir(parents=True, exist_ok=True)
        shutil.copy2(payload_dir / "launchd.hooked", mnt1 / "sbin/launchd")
        (mnt1 / "sbin/launchd").chmod(0o755)
        (mnt1 / "sbin/launchd.bak").write_bytes(launchd_orig)
        (mnt1 / "sbin/launchd.bak").chmod(0o755)

        self._sign_copy("dylib", payload_dir / "lhook.dylib", "com.liter8.lhook", None)
        shutil.copy2(payload_dir / "lhook.dylib", mnt1 / "usr/lib/lhook")
        self._sign_copy("dylib", payload_dir / "systemhook.dylib", "com.liter8.systemhook", None)
        shutil.copy2(payload_dir / "systemhook.dylib", mnt1 / "usr/lib/systemhook.dylib")
        self._sign_copy("exec", payload_dir / "sbextissue", "com.liter8.sbextissue", None)
        shutil.copy2(payload_dir / "sbextissue", mnt1 / "usr/local/bin/sbextissue")
        self._sign_copy("exec", payload_dir / "lhookctl", "com.liter8.lhookctl", EXPECTED_CONTAINER_ENTITLEMENTS)
        shutil.copy2(payload_dir / "lhookctl", jbroot / "usr/bin/lhookctl")

        env = {
            "PATH": f"{fake_bin}:/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": str(tmp_root),
            "TMPDIR": str(tmp_root / "tmp"),
            "IPSW_ROOT": str(rootfs),
            "LITER8_SELF": "/usr/bin/true",
            "LITER8_LAUNCHD_SHA": hashlib.sha256(launchd_orig).hexdigest(),
            "LITER8_LAUNCHD_CACHE_SHA": "0" * 64,
            "LITER8_LAUNCHD_CACHE_DAEMONS": "1",
            "LITER8_SETUP_METHODS": "5",
            "LITER8_JB_MODE": jb_mode,
        }
        (tmp_root / "tmp").mkdir(exist_ok=True)
        return {
            "device_dir": device_dir,
            "mnt1": mnt1,
            "mnt2": mnt2,
            "jbroot": jbroot,
            "payload_dir": payload_dir,
            "env": env,
        }

    def test_sshrd_provision_check_verifies_real_helper_entitlements_and_rejects_missing(self) -> None:
        with tempfile.TemporaryDirectory(prefix="l8-prov-rh-") as tmp:
            ws = self._make_workspace(Path(tmp).resolve(), jb_mode="roothide")
            prov = ws["device_dir"] / "sshrd_provision.sh"  # type: ignore[operator]
            env = ws["env"]  # type: ignore[assignment]
            mnt1 = ws["mnt1"]  # type: ignore[assignment]
            jbroot = ws["jbroot"]  # type: ignore[assignment]
            device_dir = ws["device_dir"]  # type: ignore[assignment]
            payload_dir = ws["payload_dir"]  # type: ignore[assignment]

            # 1. Valid entitled helpers pass --check
            ok_res = subprocess.run([str(prov), "--check"], env=env, capture_output=True, text=True)
            self.assertEqual(ok_res.returncode, 0, ok_res.stdout + ok_res.stderr)
            self.assertRegex(ok_res.stdout, r"l8boot System\s+OK")
            self.assertRegex(ok_res.stdout, r"l8roothide System\s+OK")
            self.assertRegex(ok_res.stdout, r"l8reboot System\s+OK")
            self.assertRegex(ok_res.stdout, r"lhookctl\s+OK")

            # 2. Missing AppDataContainers on any of l8boot/l8roothide/l8reboot/lhookctl fails --check
            partial_container = {
                "platform-application": True,
                "com.apple.private.security.no-container": True,
                "com.apple.private.security.storage.AppBundles": True,
            }
            partial_reboot = {
                **partial_container,
                "com.apple.private.xpc.launchd.userspace-reboot": True,
            }
            cases = [
                (
                    "l8boot_missing_AppDataContainers",
                    device_dir / "boothelper/l8boot",
                    mnt1 / "usr/local/bin/l8boot",
                    "com.liter8.l8boot",
                    partial_container,
                    EXPECTED_CONTAINER_ENTITLEMENTS,
                    "l8boot System",
                ),
                (
                    "l8roothide_missing_AppDataContainers",
                    device_dir / "roothide/l8roothide",
                    mnt1 / "usr/local/bin/l8roothide",
                    "com.liter8.l8roothide",
                    partial_container,
                    EXPECTED_CONTAINER_ENTITLEMENTS,
                    "l8roothide System",
                ),
                (
                    "l8reboot_missing_AppDataContainers",
                    device_dir / "reboot/l8reboot",
                    mnt1 / "usr/local/bin/l8reboot",
                    "com.liter8.l8reboot",
                    partial_reboot,
                    EXPECTED_REBOOT_ENTITLEMENTS,
                    "l8reboot System",
                ),
                (
                    "lhookctl_missing_AppDataContainers",
                    payload_dir / "lhookctl",
                    jbroot / "usr/bin/lhookctl",
                    "com.liter8.lhookctl",
                    partial_container,
                    EXPECTED_CONTAINER_ENTITLEMENTS,
                    "lhookctl",
                ),
            ]
            for label, host_bin, dev_bin, ident, bad_ents, good_ents, note_label in cases:
                with self.subTest(case=label):
                    self._sign_copy("exec", host_bin, ident, bad_ents)
                    shutil.copy2(host_bin, dev_bin)
                    if dev_bin == mnt1 / "usr/local/bin/l8reboot":
                        pin = ws["mnt2"] / "root/.liter8/l8reboot.sha256"  # type: ignore[operator]
                        pin.write_text(hashlib.sha256(host_bin.read_bytes()).hexdigest() + "\n", encoding="utf-8")
                    bad_res = subprocess.run([str(prov), "--check"], env=env, capture_output=True, text=True)
                    self.assertNotEqual(bad_res.returncode, 0, bad_res.stdout)
                    self.assertRegex(bad_res.stdout, rf"{re.escape(note_label)}\s+MISMATCH")

                    self._sign_copy("exec", host_bin, ident, good_ents)
                    shutil.copy2(host_bin, dev_bin)
                    if dev_bin == mnt1 / "usr/local/bin/l8reboot":
                        pin = ws["mnt2"] / "root/.liter8/l8reboot.sha256"  # type: ignore[operator]
                        pin.write_text(hashlib.sha256(host_bin.read_bytes()).hexdigest() + "\n", encoding="utf-8")

            # 3. Missing /mnt1/usr/local/bin/l8roothide in roothide mode fails --check
            (mnt1 / "usr/local/bin/l8roothide").unlink()
            abs_res = subprocess.run([str(prov), "--check"], env=env, capture_output=True, text=True)
            self.assertNotEqual(abs_res.returncode, 0, abs_res.stdout)
            self.assertRegex(abs_res.stdout, r"l8roothide System\s+ABSENT")

            # 4. Injection preflight fails if lhookctl lacks AppDataContainers or dylib carries entitlement
            self._sign_copy("exec", payload_dir / "lhookctl", "com.liter8.lhookctl", partial_container)
            bad_inj = subprocess.run([str(prov), "injection"], env=env, capture_output=True, text=True)
            self.assertNotEqual(bad_inj.returncode, 0)
            self.assertIn("missing com.apple.private.security.storage.AppDataContainers entitlement", bad_inj.stdout)
            self._sign_copy("exec", payload_dir / "lhookctl", "com.liter8.lhookctl", EXPECTED_CONTAINER_ENTITLEMENTS)

            self._sign_copy("dylib", payload_dir / "lhook.dylib", "com.liter8.lhook", {"platform-application": True})
            bad_inj_dylib = subprocess.run([str(prov), "injection"], env=env, capture_output=True, text=True)
            self.assertNotEqual(bad_inj_dylib.returncode, 0)
            self.assertIn("unexpectedly carries entitlements", bad_inj_dylib.stdout)
            self._sign_copy("dylib", payload_dir / "lhook.dylib", "com.liter8.lhook", None)

            # 5. Tweaks preflight and --check fail closed if l8sepbag lacks AppBundles/AppDataContainers
            self._sign_copy("exec", payload_dir / "tweaks/l8sepbag", "com.liter8.l8sepbag", partial_container)
            bad_tw = subprocess.run([str(prov), "tweaks"], env=env, capture_output=True, text=True)
            self.assertNotEqual(bad_tw.returncode, 0)
            self.assertIn("missing com.apple.private.security.storage.AppDataContainers entitlement", bad_tw.stdout)

            shutil.copy2(payload_dir / "tweaks/l8sepbag", jbroot / "usr/bin/l8sepbag")
            bad_tw_chk = subprocess.run([str(prov), "--check"], env=env, capture_output=True, text=True)
            self.assertNotEqual(bad_tw_chk.returncode, 0)
            self.assertRegex(bad_tw_chk.stdout, r"tweak loader set\s+MISMATCH .*l8sepbag")
            self._sign_copy("exec", payload_dir / "tweaks/l8sepbag", "com.liter8.l8sepbag", EXPECTED_CONTAINER_ENTITLEMENTS)
            shutil.copy2(payload_dir / "tweaks/l8sepbag", jbroot / "usr/bin/l8sepbag")

            # 6. jbtools preflight fails closed if l8boot, l8roothide, or l8reboot lacks required entitlements
            for helper_rel, ident, bad_ents, missing_key in (
                ("boothelper/l8boot", "com.liter8.l8boot", partial_container, "AppDataContainers"),
                ("roothide/l8roothide", "com.liter8.l8roothide", partial_container, "AppDataContainers"),
                ("reboot/l8reboot", "com.liter8.l8reboot", EXPECTED_CONTAINER_ENTITLEMENTS, "userspace-reboot"),
            ):
                with self.subTest(jbtools_helper=helper_rel):
                    self._sign_copy("exec", device_dir / helper_rel, ident, bad_ents)
                    bad_jb = subprocess.run([str(prov), "jbtools"], env=env, capture_output=True, text=True)
                    self.assertNotEqual(bad_jb.returncode, 0)
                    self.assertIn(missing_key, bad_jb.stdout)
                    good_ents = EXPECTED_REBOOT_ENTITLEMENTS if "l8reboot" in helper_rel else EXPECTED_CONTAINER_ENTITLEMENTS
                    self._sign_copy("exec", device_dir / helper_rel, ident, good_ents)

    def test_sshrd_provision_rootless_check_does_not_false_fail_without_l8roothide(self) -> None:
        with tempfile.TemporaryDirectory(prefix="l8-prov-rl-") as tmp:
            ws = self._make_workspace(Path(tmp).resolve(), jb_mode="rootless")
            prov = ws["device_dir"] / "sshrd_provision.sh"  # type: ignore[operator]
            env = ws["env"]  # type: ignore[assignment]
            self.assertFalse((ws["device_dir"] / "roothide/l8roothide").exists())  # type: ignore[operator]
            res = subprocess.run([str(prov), "--check"], env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertNotIn("l8roothide System", res.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
