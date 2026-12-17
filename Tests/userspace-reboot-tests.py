#!/usr/bin/env python3
"""Mocked-SSH workflow tests for scripts/device_userspace_reboot.py.

Runs standalone without PyUSB, real SSH, real iproxy, or sleep delays.
"""

from __future__ import annotations

import ast
from collections.abc import Callable
from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import device_userspace_reboot  # noqa: E402
from device_userspace_reboot import SshResult, userspace_reboot  # noqa: E402
from liter8_workflow import Context, WorkflowError  # noqa: E402


NORMAL_MOUNTS = (
    "/dev/disk1s1 on / (apfs, local, read-only)\n"
    "/dev/disk1s2 on /private/var (apfs, local, journaled)\n"
)
SSHRD_MOUNTS = (
    "md0 on / (hfs, local, read-only)\n"
    "/dev/disk1s1 on /mnt1 (apfs, local)\n"
)
SYNTHETIC_L8REBOOT_BYTES = b"\xcf\xfa\xed\xfe\x00\xff\xfe\x80synthetic-l8reboot-macho"


class FakePopen:
    """In-memory stand-in for an owned `iproxy 2222:22` child process."""

    def __init__(self, command: list[str], **kwargs: object) -> None:
        self.command = list(command)
        self.kwargs = dict(kwargs)
        self.returncode: int | None = None
        self.terminated = False
        self.killed = False
        self.waited = False

    def poll(self) -> int | None:
        return self.returncode

    def terminate(self) -> None:
        self.terminated = True
        if self.returncode is None:
            self.returncode = -15

    def kill(self) -> None:
        self.killed = True
        if self.returncode is None:
            self.returncode = -9

    def wait(self, timeout: float | None = None) -> int:
        self.waited = True
        if self.returncode is None:
            self.returncode = 0
        return self.returncode


class FakeDevice:
    """Deterministic device + Dropbear SSH state machine."""

    def __init__(self, test: unittest.TestCase, *, askpass: Path, host: str = "localhost", port: str = "2222") -> None:
        self.test = test
        self.askpass = askpass
        self.host = host
        self.port = port

        self.ssh_reachable = True
        self.iproxy_fixes_reachability = True
        self.mounts_output = NORMAL_MOUNTS
        self.l8reboot_executable = True
        self.l8reboot_binary: bytes | None = SYNTHETIC_L8REBOOT_BYTES
        self.l8reboot_sha_bytes: bytes | None = (
            hashlib.sha256(SYNTHETIC_L8REBOOT_BYTES).hexdigest() + "\n"
        ).encode("utf-8")
        self.wrapper_executable = True
        self.status_returncode = 0
        self.status_stdout = "JAILBROKEN\neuid=0 lhook_session=off\n"
        self.jbboot_log: str | None = "=== jbboot start ===\npersona 99 created\n"
        self.autoenable_present = True
        self.trigger_returncode = 255
        self.trigger_stderr = ""
        self.ps_returncode = 0
        self.ps_output = (
            "root   1 0.0 0.1 /sbin/launchd\n"
            "root  42 0.0 0.1 /usr/local/bin/pfwatch\n"
        )
        self.poll_mount_sequence: list[tuple[int, str]] | None = None
        self.after_trigger_hook: Callable[[], None] | None = None

        self.triggered = False
        self.remote_commands: list[str] = []
        self.subprocess_commands: list[list[str]] = []
        self.iproxies: list[FakePopen] = []

    def spawn_iproxy(self, command: list[str], **kwargs: object) -> FakePopen:
        self.test.assertEqual(command[1:], ["2222:22"])
        self.test.assertIs(kwargs.get("stdin"), subprocess.DEVNULL)
        self.test.assertIs(kwargs.get("stdout"), subprocess.DEVNULL)
        self.test.assertIs(kwargs.get("stderr"), subprocess.DEVNULL)
        proc = FakePopen(command, **kwargs)
        self.iproxies.append(proc)
        if self.iproxy_fixes_reachability:
            self.ssh_reachable = True
        return proc

    def has_active_iproxy(self) -> bool:
        return any(proc.poll() is None for proc in self.iproxies)

    def run_ssh(self, command: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        self.subprocess_commands.append(list(command))
        self.test.assertIs(kwargs.get("stdin"), subprocess.DEVNULL)
        self.test.assertIs(kwargs.get("stdout"), subprocess.PIPE)
        self.test.assertIs(kwargs.get("stderr"), subprocess.PIPE)

        self.test.assertEqual(command[0], str(self.askpass))
        self.test.assertEqual(command[1], "-p")
        self.test.assertEqual(command[3], "ssh")
        self.test.assertEqual(
            command[4:-2],
            [
                "-p",
                self.port,
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "ConnectTimeout=5",
                "-o",
                "HostKeyAlgorithms=+ecdsa-sha2-nistp521",
                "-o",
                "Ciphers=+aes128-ctr",
            ],
        )
        self.test.assertEqual(command[-2], f"root@{self.host}")
        remote_cmd = command[-1]
        self.remote_commands.append(remote_cmd)

        rc, out, err = self._dispatch(remote_cmd)
        return subprocess.CompletedProcess(command, rc, stdout=out, stderr=err)

    def _dispatch(self, remote_cmd: str) -> tuple[int, bytes, bytes]:
        if remote_cmd == "exit 0":
            return (0, b"", b"") if self.ssh_reachable else (255, b"", b"Connection refused\n")

        if remote_cmd == "/sbin/mount":
            if self.triggered and self.poll_mount_sequence is not None:
                if self.poll_mount_sequence:
                    rc, text = self.poll_mount_sequence.pop(0)
                    return rc, text.encode("utf-8"), b""
                return 255, b"", b"Connection refused\n"
            if not self.ssh_reachable:
                return 255, b"", b"Connection refused\n"
            return 0, self.mounts_output.encode("utf-8"), b""

        if remote_cmd == "test -x /usr/local/bin/l8reboot":
            return (0, b"", b"") if self.l8reboot_executable else (1, b"", b"")

        if "cat /private/var/root/.liter8/l8reboot.sha256" in remote_cmd:
            if self.l8reboot_sha_bytes is None:
                return 1, b"", b""
            return 0, self.l8reboot_sha_bytes, b""

        if remote_cmd == "cat /usr/local/bin/l8reboot":
            if self.l8reboot_binary is None:
                return 1, b"", b"No such file\n"
            return 0, self.l8reboot_binary, b""

        if remote_cmd == "test -x /var/jb/usr/bin/l8reboot":
            return (0, b"", b"") if self.wrapper_executable else (1, b"", b"")

        if remote_cmd == "/usr/local/bin/l8reboot status":
            return self.status_returncode, self.status_stdout.encode("utf-8"), b""

        if remote_cmd == "if [ -f /var/mobile/jbboot.log ]; then cat /var/mobile/jbboot.log; fi":
            if self.jbboot_log is None:
                return 0, b"", b""
            return 0, self.jbboot_log.encode("utf-8"), b""

        if remote_cmd == "test -f /var/jb/.lhook_autoenable":
            return (0, b"", b"") if self.autoenable_present else (1, b"", b"")

        if remote_cmd == "/usr/local/bin/l8reboot":
            self.triggered = True
            if self.after_trigger_hook is not None:
                self.after_trigger_hook()
            return self.trigger_returncode, b"", self.trigger_stderr.encode("utf-8")

        if remote_cmd == "ps aux":
            return self.ps_returncode, self.ps_output.encode("utf-8"), b""

        self.test.fail(f"unexpected remote command: {remote_cmd!r}")
        return 1, b"", b""


class UserspaceRebootTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="l8-userspace-reboot-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.work = self.root / "work"
        self.source = self.root / "source"
        self.resources = self.root / "resources"
        self.liter8 = self.root / "liter8"
        self.work.mkdir()
        self.source.mkdir()
        (self.resources / "device").mkdir(parents=True)
        self.liter8.touch()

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
        self.base_env = {
            "LITER8_CONTEXT": str(self.context_file),
            "LITER8_SELF": str(self.liter8),
            "LITER8_RESOURCE_DIR": str(self.resources),
            "LITER8_FW_ACTION": "userspace-reboot",
        }
        self.context = Context(
            profile_id="fixture-profile",
            work=self.work,
            source=self.source,
            cfw=self.work / "CFW",
            components={"iBSS": "Firmware/dfu/iBSS.im4p"},
            liter8=self.liter8,
            resources=self.resources,
        )

    def _run_main(self, device: FakeDevice, *, env_overrides: dict[str, str | None] | None = None) -> str:
        env = dict(self.base_env)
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
                patch("device_userspace_reboot.subprocess.Popen", side_effect=device.spawn_iproxy),
                patch("device_userspace_reboot.shutil.which", return_value="/usr/local/bin/iproxy"),
                redirect_stdout(stdout),
            ):
                device_userspace_reboot.main()
        finally:
            os.chdir(previous_cwd)
        return stdout.getvalue()

    def _run_core(
        self,
        device: FakeDevice,
        *,
        check_only: bool = False,
        poll_interval: float = 5.0,
        timeout: float = 600.0,
        host: str | None = None,
        port: str | None = None,
        iproxy_path: str | None = "/usr/local/bin/iproxy",
    ) -> tuple[str, list[float]]:
        clock = [0.0]
        sleeps: list[float] = []

        def fake_sleep(seconds: float) -> None:
            sleeps.append(seconds)
            clock[0] += seconds

        def fake_monotonic() -> float:
            return clock[0]

        stdout = io.StringIO()
        with (
            patch.dict(os.environ, {}, clear=True),
            patch("device_userspace_reboot.subprocess.run", side_effect=device.run_ssh),
            patch("device_userspace_reboot.subprocess.Popen", side_effect=device.spawn_iproxy),
            patch("device_userspace_reboot.shutil.which", return_value=iproxy_path),
            redirect_stdout(stdout),
        ):
            userspace_reboot(
                self.context,
                check_only=check_only,
                host=host,
                port=port,
                poll_interval=poll_interval,
                timeout=timeout,
                sleep_fn=fake_sleep,
                monotonic_fn=fake_monotonic,
            )
        return stdout.getvalue(), sleeps

    def test_no_pyusb_dependency(self) -> None:
        for path in (Path(device_userspace_reboot.__file__), Path(__file__).resolve()):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, {"usb", "restore_cfw"}, f"{path} imports {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, {"usb", "restore_cfw"}, f"{path} imports {node.module}")

    def test_check_mode_passes_and_never_invokes_reboot(self) -> None:
        device = FakeDevice(self, askpass=self.askpass)
        output = self._run_main(device, env_overrides={"LITER8_CHECK_ONLY": "1"})

        self.assertNotIn("/usr/local/bin/l8reboot", device.remote_commands)
        self.assertIn("/usr/local/bin/l8reboot status", device.remote_commands)
        self.assertIn("--check", output)
        self.assertIn("readiness only", output)
        self.assertIn("does NOT prove hardware reboot3 execution", output)
        self.assertNotIn(device_userspace_reboot._DROPBEAR_PASSWORD, output)
        self.assertEqual(device.iproxies, [])

    def test_refuses_wrong_or_missing_action(self) -> None:
        for bad_action in (None, "", "boot", "finalize"):
            with self.subTest(action=bad_action):
                device = FakeDevice(self, askpass=self.askpass)
                with self.assertRaisesRegex(WorkflowError, "unexpected userspace reboot action"):
                    self._run_main(device, env_overrides={"LITER8_FW_ACTION": bad_action})
                self.assertEqual(device.remote_commands, [])

    def test_refuses_missing_or_non_executable_askpass(self) -> None:
        device = FakeDevice(self, askpass=self.askpass)
        self.askpass.chmod(0o644)
        with self.assertRaisesRegex(WorkflowError, "askpass"):
            self._run_core(device, check_only=True)
        self.assertEqual(device.remote_commands, [])

        self.askpass.unlink()
        with self.assertRaisesRegex(WorkflowError, "askpass"):
            self._run_core(device, check_only=True)
        self.assertEqual(device.remote_commands, [])

    def test_refuses_sshrd_mode(self) -> None:
        device = FakeDevice(self, askpass=self.askpass)
        device.mounts_output = SSHRD_MOUNTS
        with self.assertRaisesRegex(WorkflowError, r"SSHRD \(md0 on /\)"):
            self._run_core(device, check_only=True)
        self.assertNotIn("/usr/local/bin/l8reboot", device.remote_commands)
        self.assertNotIn("/usr/local/bin/l8reboot status", device.remote_commands)

    def test_refuses_when_l8reboot_status_not_jailbroken(self) -> None:
        for rc, out in (
            (1, "NOT_JAILBROKEN\neuid=0 lhook_session=off\n"),
            (0, "NOT_JAILBROKEN\neuid=0 lhook_session=off\n"),
            (1, "JAILBROKEN\neuid=0 lhook_session=off\n"),
            (0, ""),
        ):
            with self.subTest(returncode=rc, stdout=out):
                device = FakeDevice(self, askpass=self.askpass)
                device.status_returncode = rc
                device.status_stdout = out
                with self.assertRaisesRegex(WorkflowError, "status check failed"):
                    self._run_core(device, check_only=False)
                self.assertNotIn("/usr/local/bin/l8reboot", device.remote_commands)

    def test_refuses_when_l8reboot_sha256_mismatches_or_empty(self) -> None:
        device = FakeDevice(self, askpass=self.askpass)
        device.l8reboot_sha_bytes = ("0" * 64 + "\n").encode("utf-8")
        with self.assertRaisesRegex(WorkflowError, "SHA-256 mismatch"):
            self._run_core(device, check_only=True)
        self.assertNotIn("/usr/local/bin/l8reboot", device.remote_commands)

        empty_device = FakeDevice(self, askpass=self.askpass)
        empty_device.l8reboot_binary = b""
        empty_device.l8reboot_sha_bytes = (
            hashlib.sha256(b"").hexdigest() + "\n"
        ).encode("utf-8")
        with self.assertRaisesRegex(WorkflowError, "empty"):
            self._run_core(empty_device, check_only=True)

    def test_refuses_when_l8reboot_sha256_missing_or_malformed(self) -> None:
        cases: list[bytes | None] = [
            None,
            b"",
            b"deadbeef\n",
            ("A" * 64 + "\n").encode("utf-8"),
            ("a" * 64 + "\n" + "a" * 64 + "\n").encode("utf-8"),
            ("a" * 64 + "  l8reboot\n").encode("utf-8"),
            b"\xff\xfe\xfd\n",
        ]
        for pin_bytes in cases:
            with self.subTest(pin_bytes=pin_bytes):
                device = FakeDevice(self, askpass=self.askpass)
                device.l8reboot_sha_bytes = pin_bytes
                with self.assertRaises(WorkflowError):
                    self._run_core(device, check_only=True)
                self.assertNotIn("/usr/local/bin/l8reboot", device.remote_commands)

    def test_refuses_when_l8reboot_binary_or_wrapper_missing(self) -> None:
        device_bin = FakeDevice(self, askpass=self.askpass)
        device_bin.l8reboot_executable = False
        with self.assertRaisesRegex(WorkflowError, "/usr/local/bin/l8reboot"):
            self._run_core(device_bin, check_only=True)
        self.assertNotIn("/usr/local/bin/l8reboot", device_bin.remote_commands)

        device_wrap = FakeDevice(self, askpass=self.askpass)
        device_wrap.wrapper_executable = False
        with self.assertRaisesRegex(WorkflowError, "/var/jb/usr/bin/l8reboot"):
            self._run_core(device_wrap, check_only=True)
        self.assertNotIn("/usr/local/bin/l8reboot", device_wrap.remote_commands)

    def test_refuses_immediately_without_polling_when_l8reboot_exits_1(self) -> None:
        device = FakeDevice(self, askpass=self.askpass)
        device.trigger_returncode = 1
        device.trigger_stderr = "l8reboot: refusing userspace reboot: kernel is not Liter8-patched\n"

        sleeps: list[float] = []
        with (
            patch.dict(os.environ, {}, clear=True),
            patch("device_userspace_reboot.subprocess.run", side_effect=device.run_ssh),
            patch("device_userspace_reboot.subprocess.Popen", side_effect=device.spawn_iproxy),
            redirect_stdout(io.StringIO()),
        ):
            with self.assertRaisesRegex(WorkflowError, "refused userspace reboot"):
                userspace_reboot(
                    self.context,
                    sleep_fn=sleeps.append,
                    monotonic_fn=lambda: 0.0,
                )
        self.assertEqual(sleeps, [])
        self.assertEqual(device.remote_commands.count("/sbin/mount"), 1)

    def test_normal_mode_succeeds_on_disconnect_and_poll_2(self) -> None:
        for trigger_rc, autoenable in ((255, True), (255, False), (0, True)):
            with self.subTest(trigger_rc=trigger_rc, autoenable=autoenable):
                device = FakeDevice(self, askpass=self.askpass)
                device.trigger_returncode = trigger_rc
                device.autoenable_present = autoenable
                device.poll_mount_sequence = [(255, ""), (0, NORMAL_MOUNTS)]

                def on_trigger(dev: FakeDevice = device) -> None:
                    dev.jbboot_log = (
                        "=== jbboot start ===\npersona 99 created\n"
                        "=== jbboot start ===\npersona 99 created\n"
                    )

                device.after_trigger_hook = on_trigger
                output, sleeps = self._run_core(device, poll_interval=5.0, timeout=600.0)

                self.assertEqual(sleeps, [5.0, 5.0])
                self.assertIn("start count incremented: 1 -> 2", output)
                self.assertIn("pfwatch is running", output)
                self.assertIn("JAILBROKEN", output)
                if autoenable:
                    self.assertIn("/var/jb/.lhook_autoenable is present", output)
                else:
                    self.assertIn("/var/jb/.lhook_autoenable is absent", output)
                self.assertNotIn(device_userspace_reboot._DROPBEAR_PASSWORD, output)

    def test_normal_mode_fails_closed_when_jbboot_log_did_not_increment(self) -> None:
        for initial_log in ("=== jbboot start ===\npersona 99 created\n", None):
            with self.subTest(initial_log=initial_log):
                device = FakeDevice(self, askpass=self.askpass)
                device.jbboot_log = initial_log
                device.poll_mount_sequence = [(0, NORMAL_MOUNTS)]
                with self.assertRaisesRegex(WorkflowError, "did not increment"):
                    self._run_core(device)

    def test_normal_mode_fails_closed_when_pfwatch_absent_after_reboot(self) -> None:
        device = FakeDevice(self, askpass=self.askpass)
        device.poll_mount_sequence = [(0, NORMAL_MOUNTS)]
        device.ps_output = "root   1 0.0 0.1 /sbin/launchd\n"
        device.after_trigger_hook = lambda: setattr(
            device,
            "jbboot_log",
            "=== jbboot start ===\n=== jbboot start ===\n",
        )
        with self.assertRaisesRegex(WorkflowError, "pfwatch is not running"):
            self._run_core(device)

    def test_normal_mode_fails_closed_when_post_reboot_status_not_jailbroken(self) -> None:
        device = FakeDevice(self, askpass=self.askpass)
        device.poll_mount_sequence = [(0, NORMAL_MOUNTS)]

        def on_trigger() -> None:
            device.status_returncode = 1
            device.status_stdout = "NOT_JAILBROKEN\neuid=0 lhook_session=off\n"
            device.jbboot_log = "=== jbboot start ===\n=== jbboot start ===\n"

        device.after_trigger_hook = on_trigger
        with self.assertRaisesRegex(WorkflowError, "status check failed"):
            self._run_core(device)

    def test_normal_mode_fails_closed_when_post_reboot_returns_in_sshrd(self) -> None:
        device = FakeDevice(self, askpass=self.askpass)
        device.poll_mount_sequence = [(0, SSHRD_MOUNTS)]
        with self.assertRaisesRegex(WorkflowError, r"SSHRD \(md0 on /\)"):
            self._run_core(device, poll_interval=5.0, timeout=600.0)

    def test_normal_mode_fails_closed_on_dropbear_poll_timeout(self) -> None:
        device = FakeDevice(self, askpass=self.askpass)
        device.poll_mount_sequence = []
        with self.assertRaisesRegex(WorkflowError, "timed out after 15s"):
            self._run_core(device, poll_interval=5.0, timeout=15.0)
        # 1 preflight /sbin/mount + 3 poll attempts (t=5, 10, 15).
        self.assertEqual(device.remote_commands.count("/sbin/mount"), 4)

    def test_normal_mode_tolerates_transient_ssh_timeout_during_polling(self) -> None:
        device = FakeDevice(self, askpass=self.askpass)
        device.after_trigger_hook = lambda: setattr(
            device,
            "jbboot_log",
            "=== jbboot start ===\n=== jbboot start ===\n",
        )
        poll_calls = 0

        def flaky_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
            nonlocal poll_calls
            if device.triggered and command[-1] == "/sbin/mount":
                poll_calls += 1
                if poll_calls == 1:
                    raise subprocess.TimeoutExpired(cmd=command, timeout=30)
                return subprocess.CompletedProcess(
                    command, 0, stdout=NORMAL_MOUNTS.encode("utf-8"), stderr=b""
                )
            return device.run_ssh(command, **kwargs)

        clock = [0.0]

        def fake_sleep(seconds: float) -> None:
            clock[0] += seconds

        stdout = io.StringIO()
        with (
            patch.dict(os.environ, {}, clear=True),
            patch("device_userspace_reboot.subprocess.run", side_effect=flaky_run),
            patch("device_userspace_reboot.subprocess.Popen", side_effect=device.spawn_iproxy),
            redirect_stdout(stdout),
        ):
            userspace_reboot(
                self.context,
                poll_interval=5.0,
                timeout=60.0,
                sleep_fn=fake_sleep,
                monotonic_fn=lambda: clock[0],
            )
        self.assertEqual(poll_calls, 2)
        self.assertIn("userspace reboot complete", stdout.getvalue())

    def test_iproxy_terminated_in_finally_on_preflight_failure(self) -> None:
        device = FakeDevice(self, askpass=self.askpass)
        device.ssh_reachable = False
        device.status_returncode = 1
        device.status_stdout = "NOT_JAILBROKEN\neuid=0 lhook_session=off\n"

        with self.assertRaisesRegex(WorkflowError, "status check failed"):
            self._run_core(device, check_only=False)

        self.assertEqual(len(device.iproxies), 1)
        self.assertTrue(device.iproxies[0].terminated)
        self.assertTrue(device.iproxies[0].waited)
        self.assertIsNotNone(device.iproxies[0].poll())

    def test_iproxy_terminated_on_keyboard_interrupt(self) -> None:
        device = FakeDevice(self, askpass=self.askpass)
        device.ssh_reachable = False
        device.poll_mount_sequence = []

        def interrupt_on_poll(seconds: float) -> None:
            if device.triggered:
                raise KeyboardInterrupt

        with (
            patch.dict(os.environ, {}, clear=True),
            patch("device_userspace_reboot.subprocess.run", side_effect=device.run_ssh),
            patch("device_userspace_reboot.subprocess.Popen", side_effect=device.spawn_iproxy),
            patch("device_userspace_reboot.shutil.which", return_value="/usr/local/bin/iproxy"),
            redirect_stdout(io.StringIO()),
        ):
            with self.assertRaises(KeyboardInterrupt):
                userspace_reboot(
                    self.context,
                    sleep_fn=interrupt_on_poll,
                    monotonic_fn=lambda: 0.0,
                )

        self.assertEqual(len(device.iproxies), 1)
        self.assertTrue(device.iproxies[0].terminated)
        self.assertTrue(device.iproxies[0].waited)
        self.assertIsNotNone(device.iproxies[0].poll())

    def test_iproxy_restarted_on_disconnect_and_terminated_in_finally(self) -> None:
        device = FakeDevice(self, askpass=self.askpass)
        device.ssh_reachable = False
        device.poll_mount_sequence = [(255, ""), (0, NORMAL_MOUNTS)]

        def on_trigger() -> None:
            # Simulate owned iproxy dying on USB/Dropbear teardown.
            device.iproxies[0].returncode = 1
            device.jbboot_log = "=== jbboot start ===\n=== jbboot start ===\n"

        device.after_trigger_hook = on_trigger
        output, sleeps = self._run_core(device, poll_interval=5.0, timeout=600.0)

        self.assertIn("userspace reboot complete", output)
        self.assertEqual(len(device.iproxies), 2)
        for proc in device.iproxies:
            self.assertTrue(proc.waited)
            self.assertIsNotNone(proc.poll())
        self.assertTrue(device.iproxies[1].terminated)
        # Initial 2s settle + poll1 (5s) + iproxy restart 2s settle + poll2 (5s)
        self.assertEqual(sleeps, [2.0, 5.0, 2.0, 5.0])

    def test_remote_host_or_port_does_not_start_iproxy(self) -> None:
        device = FakeDevice(self, askpass=self.askpass, host="192.0.2.10", port="2223")
        device.ssh_reachable = False
        with self.assertRaisesRegex(WorkflowError, "cannot reach root@192.0.2.10 on port 2223"):
            self._run_core(device, host="192.0.2.10", port="2223")
        self.assertEqual(device.iproxies, [])

    def test_missing_iproxy_fails_closed_when_probe_fails(self) -> None:
        device = FakeDevice(self, askpass=self.askpass)
        device.ssh_reachable = False
        with self.assertRaisesRegex(WorkflowError, "iproxy not found"):
            self._run_core(device, iproxy_path=None)

    def test_password_never_leaks_on_subprocess_errors(self) -> None:
        secret = device_userspace_reboot._DROPBEAR_PASSWORD

        def timeout_on_mount(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
            if command[-1] == "exit 0":
                return subprocess.CompletedProcess(command, 0, stdout=b"", stderr=b"")
            raise subprocess.TimeoutExpired(cmd=command, timeout=30)

        with (
            patch.dict(os.environ, {}, clear=True),
            patch("device_userspace_reboot.subprocess.run", side_effect=timeout_on_mount),
        ):
            with self.assertRaisesRegex(WorkflowError, "timed out") as ctx:
                userspace_reboot(self.context, check_only=True, host="192.0.2.5", port="2223")
            self.assertNotIn(secret, str(ctx.exception))

        def oserror_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
            raise OSError(2, f"synthetic failure {secret}")

        with (
            patch.dict(os.environ, {}, clear=True),
            patch("device_userspace_reboot.subprocess.run", side_effect=oserror_run),
        ):
            with self.assertRaisesRegex(WorkflowError, "failed to execute SSH command") as ctx:
                userspace_reboot(self.context, check_only=True, host="192.0.2.5", port="2223")
            self.assertNotIn(secret, str(ctx.exception))

    def test_ssh_runner_injection_interface(self) -> None:
        calls: list[str] = []

        def runner(cmd: str) -> SshResult:
            calls.append(cmd)
            if cmd in ("exit 0", "test -x /usr/local/bin/l8reboot", "test -x /var/jb/usr/bin/l8reboot"):
                return SshResult(0, b"")
            if cmd == "/sbin/mount":
                return SshResult(0, NORMAL_MOUNTS.encode("utf-8"))
            if "l8reboot.sha256" in cmd:
                return SshResult(
                    0,
                    (hashlib.sha256(SYNTHETIC_L8REBOOT_BYTES).hexdigest() + "\n").encode("utf-8"),
                )
            if cmd == "cat /usr/local/bin/l8reboot":
                return SshResult(0, SYNTHETIC_L8REBOOT_BYTES)
            if cmd == "/usr/local/bin/l8reboot status":
                return SshResult(0, b"JAILBROKEN\neuid=0 lhook_session=off\n")
            raise AssertionError(f"unexpected cmd: {cmd}")

        out = io.StringIO()
        with redirect_stdout(out):
            userspace_reboot(self.context, check_only=True, ssh_runner=runner)
        self.assertIn("does NOT prove hardware reboot3 execution", out.getvalue())
        self.assertNotIn("/usr/local/bin/l8reboot", calls)


if __name__ == "__main__":
    unittest.main(verbosity=2)
