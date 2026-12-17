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
import re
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
        if remote_cmd == "if [ -f /var/mobile/jbboot.log ]; then cat /var/mobile/jbboot.log; fi":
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
        (mount / "sbin").mkdir(parents=True)
        (mount / "System/Library/xpc").mkdir(parents=True)
        (mount / "Applications/Setup.app").mkdir(parents=True)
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
