#!/usr/bin/env python3
"""Behavioral tests for tools/logdev oslog path resolution with mocked sshdev."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
LOGDEV = REPO_ROOT / "tools" / "logdev"


def make_mock_sshdev(directory: Path, probe_stdout: str, probe_rc: int = 0) -> tuple[Path, Path]:
    log_file = directory / "calls.log"
    script = directory / "sshdev"
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import os, sys\n"
        f"with open({str(log_file)!r}, 'a', encoding='utf-8') as f:\n"
        "    f.write(sys.argv[1] + '\\n---END---\\n')\n"
        "cmd = sys.argv[1]\n"
        "if 'for c in /private/var/root/oslog' in cmd:\n"
        f"    sys.stdout.write({probe_stdout!r})\n"
        f"    sys.exit({probe_rc})\n"
        "sys.stdout.write('STREAM_OK:' + cmd + '\\n')\n",
        encoding="utf-8",
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return script, log_file


class LogdevTests(unittest.TestCase):
    def test_help_prints_usage_without_ssh(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(LOGDEV), "--help"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("usage: logdev", proc.stdout)
        self.assertIn("/private/var/root/oslog", proc.stdout)

    def test_explicit_env_override_skips_probe_and_quotes_args(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sshdev, log_file = make_mock_sshdev(Path(td), "/should/not/be/used\n")
            env = {
                **os.environ,
                "LITER8_SSHDEV": str(sshdev),
                "LITER8_DEVICE_OSLOG": "/custom/path/os log",
            }
            proc = subprocess.run(
                [sys.executable, str(LOGDEV), "--info", "-p", "foo;bar"],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            calls = log_file.read_text(encoding="utf-8").split("\n---END---\n")
            calls = [c for c in calls if c]
            self.assertEqual(len(calls), 1)
            self.assertIn("'/custom/path/os log' --info -p 'foo;bar'", proc.stdout)
            self.assertEqual(proc.stderr, "")

    def test_prefers_private_var_root_oslog(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sshdev, log_file = make_mock_sshdev(Path(td), "/private/var/root/oslog\n")
            env = {**os.environ, "LITER8_SSHDEV": str(sshdev)}
            env.pop("LITER8_DEVICE_OSLOG", None)
            proc = subprocess.run(
                [sys.executable, str(LOGDEV), "--info"],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            calls = [c for c in log_file.read_text(encoding="utf-8").split("\n---END---\n") if c]
            self.assertEqual(len(calls), 2)
            self.assertIn("/private/var/root/oslog --info", proc.stdout)
            self.assertEqual(proc.stderr, "")

    def test_reports_fallback_to_jbroot_oslog(self) -> None:
        jb_path = "/private/var/containers/Bundle/Application/.jbroot-TEST/var/mobile/oslog"
        with tempfile.TemporaryDirectory() as td:
            sshdev, _ = make_mock_sshdev(Path(td), f"{jb_path}\n")
            env = {**os.environ, "LITER8_SSHDEV": str(sshdev)}
            env.pop("LITER8_DEVICE_OSLOG", None)
            proc = subprocess.run(
                [sys.executable, str(LOGDEV), "--debug"],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn(f"{jb_path} --debug", proc.stdout)
            self.assertIn(f"fallback oslog path: {jb_path}", proc.stderr)

    def test_probe_failure_warns_and_tries_default(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sshdev, _ = make_mock_sshdev(Path(td), "", probe_rc=1)
            env = {**os.environ, "LITER8_SSHDEV": str(sshdev)}
            env.pop("LITER8_DEVICE_OSLOG", None)
            proc = subprocess.run(
                [sys.executable, str(LOGDEV), "--info"],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("could not find executable oslog on device", proc.stderr)
            self.assertIn("/private/var/root/oslog --info", proc.stdout)

    def test_probe_oserror_warns_and_falls_back_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            non_exec = Path(td) / "sshdev"
            non_exec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            # Not executable -> OSError on subprocess.run / execv; verify no traceback in probe
            import importlib.util
            from importlib.machinery import SourceFileLoader

            loader = SourceFileLoader("logdev_mod", str(LOGDEV))
            spec = importlib.util.spec_from_loader("logdev_mod", loader)
            mod = importlib.util.module_from_spec(spec)
            assert spec.loader is not None
            spec.loader.exec_module(mod)
            result = mod.resolve_device_oslog(str(non_exec), None)
            self.assertEqual(result, "/private/var/root/oslog")

    def test_probe_timeout_warns_and_falls_back_without_traceback(self) -> None:
        import importlib.util
        from importlib.machinery import SourceFileLoader
        from unittest import mock

        loader = SourceFileLoader("logdev_mod", str(LOGDEV))
        spec = importlib.util.spec_from_loader("logdev_mod", loader)
        mod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(mod)
        with mock.patch.object(
            mod.subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired(cmd=["sshdev", "probe"], timeout=15),
        ):
            result = mod.resolve_device_oslog("/mock/sshdev", None)
        self.assertEqual(result, "/private/var/root/oslog")


if __name__ == "__main__":
    unittest.main()
